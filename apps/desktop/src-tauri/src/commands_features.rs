use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use getrandom::SysRng;
use kconnect_core::{
    ChatRecord, DEFAULT_CHUNK_SIZE, MAX_TUNNEL_QUEUE_BYTES, Mp4Recorder, SessionEngine,
    SessionTransport, TcpTunnelManager, WhiteboardStroke, handle_relayed_wol, list_dir_with_scope,
    resolve_confined_path, send_direct_wol,
};
use kconnect_proto::{
    DRIVES_ROOT_PATH, DirEntry, SessionMessage, is_drive_or_absolute_path,
    validate_confined_relative_path, validate_full_drive_path,
};
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tracing::warn;

use crate::state::{DesktopAppState, now_unix_ms, parse_mac_str, send_encrypted_message};

const PULL_PREFIX: &str = "__kconnect_pull__:";
const MAX_CHAT_HISTORY_LEN: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirListResultDto {
    pub path: String,
    pub entries: Vec<DirEntry>,
    pub error: Option<String>,
    pub root_display: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTransferItemDto {
    pub transfer_id: u64,
    pub file_name: String,
    pub remote_path: String,
    pub direction: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub status: String,
    pub blake3_verified: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardSyncResultDto {
    pub sent: bool,
    pub kind: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WhiteboardOpDto {
    StrokeStart {
        stroke_id: u64,
        color_rgba: u32,
        width_norm: f32,
        x_norm: f32,
        y_norm: f32,
    },
    StrokePoint {
        stroke_id: u64,
        x_norm: f32,
        y_norm: f32,
    },
    StrokeEnd {
        stroke_id: u64,
    },
    ClearBoard,
    UndoStroke {
        stroke_id: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingStatusDto {
    pub active: bool,
    pub current_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingEntryDto {
    pub file_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub modified_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelListenerDto {
    pub tunnel_id: u32,
    pub local_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub active_connections: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WolResultDto {
    pub sent: bool,
    pub relayed: bool,
    pub detail: String,
}

pub enum TunnelConnEvent {
    OpenAck { ok: bool, error: Option<String> },
    Data(Vec<u8>),
    Close(Option<String>),
}

pub type TransferAckTx = mpsc::Sender<(u64, bool, bool)>;
pub type DirListWaitersMap = Mutex<HashMap<String, Vec<oneshot::Sender<DirListResultDto>>>>;

pub struct TunnelListenerHandle {
    pub info: TunnelListenerDto,
    pub shutdown_tx: watch::Sender<bool>,
}

pub struct FeatureHub {
    pub dir_list_waiters: DirListWaitersMap,
    pub transfers: Mutex<HashMap<u64, FileTransferItemDto>>,
    pub transfer_cancel_txs: Mutex<HashMap<u64, watch::Sender<bool>>>,
    pub transfer_ack_txs: Mutex<HashMap<u64, TransferAckTx>>,
    pub pending_pulls: Mutex<HashMap<u64, String>>,
    pub out_of_sandbox_transfers: Mutex<HashSet<u64>>,
    pub tunnel_listeners: Mutex<HashMap<u32, TunnelListenerHandle>>,
    pub tunnel_conns: Mutex<HashMap<u32, mpsc::Sender<TunnelConnEvent>>>,
    pub tunnel_conn_to_listener: Mutex<HashMap<u32, u32>>,
    pub wol_waiters: Mutex<VecDeque<oneshot::Sender<WolResultDto>>>,
    pub recording_path: Mutex<Option<String>>,
    pub next_tunnel_id: AtomicU32,
    pub next_chat_id: AtomicU64,
}

impl FeatureHub {
    pub fn new() -> Self {
        Self {
            dir_list_waiters: Mutex::new(HashMap::new()),
            transfers: Mutex::new(HashMap::new()),
            transfer_cancel_txs: Mutex::new(HashMap::new()),
            transfer_ack_txs: Mutex::new(HashMap::new()),
            pending_pulls: Mutex::new(HashMap::new()),
            out_of_sandbox_transfers: Mutex::new(HashSet::new()),
            tunnel_listeners: Mutex::new(HashMap::new()),
            tunnel_conns: Mutex::new(HashMap::new()),
            tunnel_conn_to_listener: Mutex::new(HashMap::new()),
            wol_waiters: Mutex::new(VecDeque::new()),
            recording_path: Mutex::new(None),
            next_tunnel_id: AtomicU32::new(1),
            next_chat_id: AtomicU64::new(1),
        }
    }

    pub async fn close_all_tunnels(&self, state: &DesktopAppState, app: &AppHandle) {
        let listeners: Vec<TunnelListenerHandle> = self
            .tunnel_listeners
            .lock()
            .await
            .drain()
            .map(|(_, h)| h)
            .collect();
        for l in listeners {
            let _ = l.shutdown_tx.send(true);
        }
        let conns: Vec<mpsc::Sender<TunnelConnEvent>> = self
            .tunnel_conns
            .lock()
            .await
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in conns {
            let _ = tx
                .send(TunnelConnEvent::Close(Some(
                    "TCP tunnel permission revoked".into(),
                )))
                .await;
        }
        self.tunnel_conn_to_listener.lock().await.clear();
        let _ = app.emit("kconnect://tunnel-update", Vec::<TunnelListenerDto>::new());

        let allow_priv = state.settings.lock().await.get().allow_private_tunnel_targets;
        *state.tunnels.lock().await = TcpTunnelManager::new(allow_priv);
    }

    pub async fn cancel_all_transfers(&self, state: &DesktopAppState, app: &AppHandle) {
        let _ = self.cancel_all_transfers_opt(state, Some(app)).await;
    }

    pub async fn cancel_all_transfers_opt(
        &self,
        state: &DesktopAppState,
        app: Option<&AppHandle>,
    ) -> Vec<u64> {
        let cancels: Vec<(u64, watch::Sender<bool>)> = self
            .transfer_cancel_txs
            .lock()
            .await
            .drain()
            .collect();
        let mut cancelled_ids = Vec::with_capacity(cancels.len());
        {
            let mut ft = state.file_transfers.lock().await;
            for (tid, tx) in cancels {
                ft.cancel(tid);
                let _ = tx.send(true);
                cancelled_ids.push(tid);
            }
        }
        let active_ids: Vec<u64> = {
            let transfers = self.transfers.lock().await;
            transfers
                .iter()
                .filter(|(_, item)| matches!(item.status.as_str(), "offered" | "transferring"))
                .map(|(id, _)| *id)
                .collect()
        };
        {
            let mut ft = state.file_transfers.lock().await;
            for tid in &active_ids {
                ft.cancel(*tid);
                if !cancelled_ids.contains(tid) {
                    cancelled_ids.push(*tid);
                }
            }
        }
        for tid in active_ids {
            let item_opt = self.transfers.lock().await.get(&tid).cloned();
            if let Some(mut item) = item_opt {
                item.status = "cancelled".into();
                item.error = Some("File transfer permission revoked".into());
                upsert_transfer_and_emit_opt(state, app, item).await;
            }
        }
        self.transfer_ack_txs.lock().await.clear();
        self.pending_pulls.lock().await.clear();
        self.out_of_sandbox_transfers.lock().await.clear();
        self.dir_list_waiters.lock().await.clear();
        cancelled_ids
    }

    pub async fn cancel_out_of_sandbox_transfers(
        &self,
        state: &DesktopAppState,
        app: Option<&AppHandle>,
        transport: &SessionTransport,
        engine: &Arc<Mutex<SessionEngine>>,
    ) {
        let oos_ids: Vec<u64> = self.out_of_sandbox_transfers.lock().await.drain().collect();
        if oos_ids.is_empty() {
            return;
        }
        for tid in oos_ids {
            state.file_transfers.lock().await.cancel(tid);
            let cancel_tx_opt = self.transfer_cancel_txs.lock().await.remove(&tid);
            if let Some(tx) = cancel_tx_opt {
                let _ = tx.send(true);
            }
            self.transfer_ack_txs.lock().await.remove(&tid);
            self.pending_pulls.lock().await.remove(&tid);
            let item_opt = self.transfers.lock().await.get(&tid).cloned();
            if let Some(mut item) = item_opt
                && matches!(item.status.as_str(), "offered" | "transferring")
            {
                item.status = "cancelled".into();
                item.error = Some("Full drive access revoked by host".into());
                upsert_transfer_and_emit_opt(state, app, item).await;
            }
            let _ = send_encrypted_message(
                transport,
                engine,
                &SessionMessage::FileCancel {
                    transfer_id: tid,
                    reason: "Full drive access revoked by host".into(),
                },
            )
            .await;
        }
    }

    pub async fn reset_on_session_end(&self, state: &DesktopAppState, app: &AppHandle) {
        let _ = update_recording(state, app, None).await;

        // Close all tunnels & cancel active file transfers
        self.close_all_tunnels(state, app).await;
        self.cancel_all_transfers(state, app).await;

        // Clear whiteboard strokes for next session
        *state.whiteboard.lock().await = kconnect_core::WhiteboardManager::new();
        let _ = app.emit("kconnect://whiteboard-update", Vec::<WhiteboardStroke>::new());

        // Fail any pending waiters
        while let Some(tx) = self.wol_waiters.lock().await.pop_front() {
            let _ = tx.send(WolResultDto {
                sent: false,
                relayed: true,
                detail: "Session ended before WoL relay completed".into(),
            });
        }
    }
}

impl Default for FeatureHub {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn resolve_share_root(state: &DesktopAppState) -> PathBuf {
    let dir = state
        .settings
        .lock()
        .await
        .get()
        .share_root_dir
        .clone()
        .unwrap_or_else(|| state.data_dir.join("shared_files"));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub async fn resolve_recording_dir(state: &DesktopAppState) -> PathBuf {
    let dir = state
        .settings
        .lock()
        .await
        .get()
        .recording_dir
        .clone()
        .unwrap_or_else(|| state.data_dir.join("recordings"));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

async fn active_transport_and_engine(
    state: &DesktopAppState,
) -> Result<(SessionTransport, Arc<Mutex<SessionEngine>>), String> {
    let guard = state.active_session.lock().await;
    let active = guard
        .as_ref()
        .ok_or_else(|| "No active remote session.".to_string())?;
    Ok((active.transport.clone(), Arc::clone(&active.engine)))
}

async fn upsert_transfer_and_emit(
    state: &DesktopAppState,
    app: &AppHandle,
    item: FileTransferItemDto,
) {
    upsert_transfer_and_emit_opt(state, Some(app), item).await;
}

async fn upsert_transfer_and_emit_opt(
    state: &DesktopAppState,
    app: Option<&AppHandle>,
    item: FileTransferItemDto,
) {
    state
        .features
        .transfers
        .lock()
        .await
        .insert(item.transfer_id, item.clone());
    if let Some(ah) = app {
        let _ = ah.emit("kconnect://file-progress", item);
    }
}

async fn emit_tunnel_snapshot(state: &DesktopAppState, app: &AppHandle) {
    let list: Vec<TunnelListenerDto> = state
        .features
        .tunnel_listeners
        .lock()
        .await
        .values()
        .map(|h| h.info.clone())
        .collect();
    let _ = app.emit("kconnect://tunnel-update", list);
}

fn spawn_outgoing_chunk_pump(
    state: Arc<DesktopAppState>,
    app: Option<AppHandle>,
    transfer_id: u64,
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    mut ack_rx: mpsc::Receiver<(u64, bool, bool)>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            if *cancel_rx.borrow() {
                break;
            }
            let next_chunk_res = {
                let mut ft = state.file_transfers.lock().await;
                ft.read_next_chunk(transfer_id)
            };
            let chunk_msg = match next_chunk_res {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => {
                    let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                    if let Some(mut item) = item_opt {
                        item.status = "failed".into();
                        item.error = Some(e.to_string());
                        upsert_transfer_and_emit_opt(&state, app.as_ref(), item).await;
                    }
                    break;
                }
            };

            let send_res = send_encrypted_message(&transport, &engine, &chunk_msg).await;
            if let Err(e) = send_res {
                let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                if let Some(mut item) = item_opt {
                    item.status = "failed".into();
                    item.error = Some(e.to_string());
                    upsert_transfer_and_emit_opt(&state, app.as_ref(), item).await;
                }
                break;
            }

            // Wait for receiver FileAck for flow control & BLAKE3 confirmation
            let ack_res = tokio::select! {
                _ = cancel_rx.changed() => break,
                res = tokio::time::timeout(Duration::from_secs(20), ack_rx.recv()) => res,
            };
            match ack_res {
                Ok(Some((next_offset, complete, verified_ok))) => {
                    let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                    if let Some(mut item) = item_opt {
                        item.transferred_bytes = next_offset;
                        if complete {
                            item.blake3_verified = verified_ok;
                            item.status = if verified_ok {
                                "verified".into()
                            } else {
                                item.error = Some("BLAKE3 full-file verification failed".into());
                                "failed".into()
                            };
                        } else {
                            item.status = "transferring".into();
                        }
                        upsert_transfer_and_emit_opt(&state, app.as_ref(), item).await;
                    }
                    if complete {
                        break;
                    }
                }
                _ => {
                    let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                    if let Some(mut item) = item_opt {
                        item.status = "failed".into();
                        item.error = Some("Timed out waiting for chunk acknowledgment".into());
                        upsert_transfer_and_emit_opt(&state, app.as_ref(), item).await;
                    }
                    break;
                }
            }
        }
        state.features.transfer_ack_txs.lock().await.remove(&transfer_id);
        state
            .features
            .transfer_cancel_txs
            .lock()
            .await
            .remove(&transfer_id);
        state
            .features
            .out_of_sandbox_transfers
            .lock()
            .await
            .remove(&transfer_id);
    });
}

/// Handle incoming Channel 4, 5, 6, 7, 8, 9 messages inside `spawn_controller_loops` and `spawn_host_loops`.
/// Returns `None` if handled by the M5 feature hub, or `Some(msg)` if unhandled.
pub async fn handle_incoming_feature_message(
    state: &Arc<DesktopAppState>,
    app: &AppHandle,
    transport: &SessionTransport,
    engine: &Arc<Mutex<SessionEngine>>,
    tunnel_outbound_tx: &mpsc::Sender<SessionMessage>,
    msg: SessionMessage,
) -> Option<SessionMessage> {
    handle_incoming_feature_message_inner(
        state,
        Some(app),
        transport,
        engine,
        tunnel_outbound_tx,
        msg,
    )
    .await
}

pub async fn handle_incoming_feature_message_inner(
    state: &Arc<DesktopAppState>,
    app: Option<&AppHandle>,
    transport: &SessionTransport,
    engine: &Arc<Mutex<SessionEngine>>,
    tunnel_outbound_tx: &mpsc::Sender<SessionMessage>,
    msg: SessionMessage,
) -> Option<SessionMessage> {
    let session_ctx = {
        let guard = state.active_session.lock().await;
        guard.as_ref().map(|a| (a.is_controller, a.permissions))
    };

    match msg {
        // Channel 4: Clipboard Sync
        SessionMessage::ClipboardText(_)
        | SessionMessage::ClipboardImage { .. }
        | SessionMessage::ClipboardFileList(_) => {
            let allowed = session_ctx.is_some_and(|(_, p)| p.clipboard && !p.view_only);
            if !allowed {
                return None;
            }
            let accepted = {
                let mut sync = state.clipboard_sync.lock().await;
                sync.accept_inbound_at(&msg, Instant::now())
            };
            if let Ok(data) = accepted {
                #[cfg(windows)]
                {
                    let data_clone = data.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        use kconnect_core::ClipboardProvider as _;
                        let provider = kconnect_win_media::WinClipboardProvider::new();
                        let _ = provider.write_clipboard(&data_clone);
                    })
                    .await;
                }
                #[cfg(not(windows))]
                let _ = data;
                if let Some(ah) = app {
                    let _ = ah.emit("kconnect://clipboard-sync", "applied");
                }
            }
            None
        }

        // Channel 5: File Transfer & Directory Browsing
        SessionMessage::DirListReq { path } => {
            let allowed = session_ctx.is_some_and(|(_, p)| p.file_transfer);
            if !allowed {
                if let Some(rest) = path.strip_prefix(PULL_PREFIX)
                    && let Some((id_str, _)) = rest.split_once(':')
                    && let Ok(transfer_id) = id_str.parse::<u64>()
                {
                    let _ = send_encrypted_message(
                        transport,
                        engine,
                        &SessionMessage::FileCancel {
                            transfer_id,
                            reason: "File transfer permission denied".into(),
                        },
                    )
                    .await;
                } else {
                    let _ = send_encrypted_message(
                        transport,
                        engine,
                        &SessionMessage::DirListResp {
                            path,
                            entries: Vec::new(),
                            error: Some("File transfer permission denied".into()),
                        },
                    )
                    .await;
                }
                return None;
            }

            if let Some(rest) = path.strip_prefix(PULL_PREFIX) {
                if let Some((id_str, rel_path)) = rest.split_once(':')
                    && let Ok(transfer_id) = id_str.parse::<u64>()
                {
                    let allow_full_drives = session_ctx
                        .is_some_and(|(_, p)| p.file_transfer && p.full_drive_access);
                    if is_drive_or_absolute_path(rel_path) && !allow_full_drives {
                        let _ = send_encrypted_message(
                            transport,
                            engine,
                            &SessionMessage::FileCancel {
                                transfer_id,
                                reason: "Full drive access is not enabled by host".into(),
                            },
                        )
                        .await;
                        return None;
                    }
                    let share_root = resolve_share_root(state).await;
                    let offer_res = {
                        let mut ft = state.file_transfers.lock().await;
                        ft.set_share_root(&share_root);
                        ft.create_offer_with_scope(
                            transfer_id,
                            rel_path,
                            DEFAULT_CHUNK_SIZE,
                            allow_full_drives,
                        )
                    };
                    let reply = match offer_res {
                        Ok(offer) => {
                            if is_drive_or_absolute_path(rel_path) {
                                state
                                    .features
                                    .out_of_sandbox_transfers
                                    .lock()
                                    .await
                                    .insert(transfer_id);
                            }
                            if let SessionMessage::FileOffer {
                                ref remote_path,
                                size,
                                ..
                            } = offer
                            {
                                let file_name = Path::new(remote_path)
                                    .file_name()
                                    .map(|s| s.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| remote_path.clone());
                                upsert_transfer_and_emit_opt(
                                    state,
                                    app,
                                    FileTransferItemDto {
                                        transfer_id,
                                        file_name,
                                        remote_path: remote_path.clone(),
                                        direction: "upload".into(),
                                        total_bytes: size,
                                        transferred_bytes: 0,
                                        status: "offered".into(),
                                        blake3_verified: false,
                                        error: None,
                                    },
                                )
                                .await;
                            }
                            offer
                        }
                        Err(e) => SessionMessage::FileCancel {
                            transfer_id,
                            reason: e.to_string(),
                        },
                    };
                    let _ = send_encrypted_message(transport, engine, &reply).await;
                }
                return None;
            }

            let allow_full_drives =
                session_ctx.is_some_and(|(_, p)| p.file_transfer && p.full_drive_access);
            if (path == DRIVES_ROOT_PATH || is_drive_or_absolute_path(&path)) && !allow_full_drives {
                warn!(path = %path, "Host rejected DirListReq: full_drive_access disabled");
                let _ = send_encrypted_message(
                    transport,
                    engine,
                    &SessionMessage::DirListResp {
                        path,
                        entries: Vec::new(),
                        error: Some("Full drive access is not enabled by host".into()),
                    },
                )
                .await;
                return None;
            }
            let share_root = resolve_share_root(state).await;
            let resp = list_dir_with_scope(&share_root, &path, allow_full_drives);
            if let SessionMessage::DirListResp {
                path: ref resp_path,
                error: Some(ref err),
                ..
            } = resp
            {
                warn!(path = %resp_path, err = %err, "Host DirListResp returned error");
            }
            let _ = send_encrypted_message(transport, engine, &resp).await;
            None
        }

        SessionMessage::DirListResp {
            path,
            entries,
            error,
        } => {
            let root_display = if path == DRIVES_ROOT_PATH || is_drive_or_absolute_path(&path) {
                if path == DRIVES_ROOT_PATH {
                    "Drives".into()
                } else {
                    path.clone()
                }
            } else {
                "Remote Shared Root".into()
            };
            let dto = DirListResultDto {
                path: path.clone(),
                entries,
                error,
                root_display,
            };
            let mut waiter_list = {
                let mut waiters = state.features.dir_list_waiters.lock().await;
                let mut list = waiters.remove(&path).unwrap_or_default();
                if list.is_empty() && is_drive_or_absolute_path(&path) {
                    let norm_key = path.to_ascii_lowercase();
                    let matched_key = waiters
                        .keys()
                        .find(|k| k.to_ascii_lowercase() == norm_key)
                        .cloned();
                    if let Some(k) = matched_key {
                        list = waiters.remove(&k).unwrap_or_default();
                    }
                }
                list
            };
            for tx in waiter_list.drain(..) {
                let _ = tx.send(dto.clone());
            }
            if let Some(ah) = app {
                let _ = ah.emit("kconnect://dir-list", dto);
            }
            None
        }

        SessionMessage::FileOffer {
            transfer_id,
            remote_path,
            size,
            blake3_full,
            ..
        } => {
            let Some((is_controller, perms)) = session_ctx else {
                let _ = send_encrypted_message(
                    transport,
                    engine,
                    &SessionMessage::FileCancel {
                        transfer_id,
                        reason: "File transfer permission denied".into(),
                    },
                )
                .await;
                return None;
            };
            if !perms.file_transfer {
                let _ = send_encrypted_message(
                    transport,
                    engine,
                    &SessionMessage::FileCancel {
                        transfer_id,
                        reason: "File transfer permission denied".into(),
                    },
                )
                .await;
                return None;
            }

            let share_root = resolve_share_root(state).await;
            let pull_target = state.features.pending_pulls.lock().await.remove(&transfer_id);
            let (dest_rel, allow_dest_full_drives, track_host_oos) =
                if let Some(local_dest) = pull_target {
                    let is_drive = is_drive_or_absolute_path(&local_dest);
                    (local_dest, is_drive, false)
                } else if is_controller {
                    // CRITICAL SECURITY RULE: Unsolicited inbound FileOffer pushed to Controller
                    // MUST stay strictly confined to share_root regardless of perms.full_drive_access.
                    (remote_path.clone(), false, false)
                } else {
                    let allow = perms.full_drive_access;
                    let is_drive = is_drive_or_absolute_path(&remote_path);
                    if is_drive && !allow {
                        let _ = send_encrypted_message(
                            transport,
                            engine,
                            &SessionMessage::FileCancel {
                                transfer_id,
                                reason: "Full drive access is not enabled by host".into(),
                            },
                        )
                        .await;
                        return None;
                    }
                    (remote_path.clone(), allow, allow && is_drive)
                };

            let file_name = Path::new(&dest_rel)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| dest_rel.clone());

            let reply = {
                let mut ft = state.file_transfers.lock().await;
                ft.set_share_root(&share_root);
                match ft.accept_offer_with_scope(
                    transfer_id,
                    &dest_rel,
                    size,
                    blake3_full,
                    allow_dest_full_drives,
                ) {
                    Ok(msg) => {
                        let initial_offset = match &msg {
                            SessionMessage::FileResumeReq { start_offset, .. } => *start_offset,
                            SessionMessage::FileAck { next_offset, .. } => *next_offset,
                            _ => 0,
                        };
                        let (status, verified, is_done) = match &msg {
                            SessionMessage::FileAck {
                                complete: true,
                                verified_ok,
                                ..
                            } => (
                                if *verified_ok { "verified" } else { "failed" }.to_string(),
                                *verified_ok,
                                true,
                            ),
                            _ => ("transferring".to_string(), false, false),
                        };
                        drop(ft);
                        if track_host_oos && !is_done {
                            state
                                .features
                                .out_of_sandbox_transfers
                                .lock()
                                .await
                                .insert(transfer_id);
                        }
                        upsert_transfer_and_emit_opt(
                            state,
                            app,
                            FileTransferItemDto {
                                transfer_id,
                                file_name,
                                remote_path: dest_rel,
                                direction: "download".into(),
                                total_bytes: size,
                                transferred_bytes: initial_offset,
                                status,
                                blake3_verified: verified,
                                error: None,
                            },
                        )
                        .await;
                        msg
                    }
                    Err(e) => SessionMessage::FileCancel {
                        transfer_id,
                        reason: e.to_string(),
                    },
                }
            };
            let _ = send_encrypted_message(transport, engine, &reply).await;
            None
        }

        SessionMessage::FileResumeReq {
            transfer_id,
            start_offset,
        } => {
            if !session_ctx.is_some_and(|(_, p)| p.file_transfer) {
                let _ = send_encrypted_message(
                    transport,
                    engine,
                    &SessionMessage::FileCancel {
                        transfer_id,
                        reason: "File transfer permission denied".into(),
                    },
                )
                .await;
                return None;
            }
            let oos_revoked = !session_ctx.is_some_and(|(_, p)| p.full_drive_access)
                && state
                    .features
                    .out_of_sandbox_transfers
                    .lock()
                    .await
                    .contains(&transfer_id);
            if oos_revoked {
                state.file_transfers.lock().await.cancel(transfer_id);
                if let Some(cancel_tx) = state
                    .features
                    .transfer_cancel_txs
                    .lock()
                    .await
                    .remove(&transfer_id)
                {
                    let _ = cancel_tx.send(true);
                }
                state
                    .features
                    .transfer_ack_txs
                    .lock()
                    .await
                    .remove(&transfer_id);
                state
                    .features
                    .out_of_sandbox_transfers
                    .lock()
                    .await
                    .remove(&transfer_id);
                let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                if let Some(mut item) = item_opt {
                    item.status = "cancelled".into();
                    item.error = Some("Full drive access revoked by host".into());
                    upsert_transfer_and_emit_opt(state, app, item).await;
                }
                let _ = send_encrypted_message(
                    transport,
                    engine,
                    &SessionMessage::FileCancel {
                        transfer_id,
                        reason: "Full drive access revoked by host".into(),
                    },
                )
                .await;
                return None;
            }
            let resume_res = {
                let mut ft = state.file_transfers.lock().await;
                ft.handle_resume_req(transfer_id, start_offset)
            };
            match resume_res {
                Ok(()) => {
                    let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                    if let Some(mut item) = item_opt {
                        item.transferred_bytes = start_offset;
                        item.status = if item.total_bytes == 0 {
                            "verified".into()
                        } else {
                            "transferring".into()
                        };
                        upsert_transfer_and_emit_opt(state, app, item).await;
                    }
                    let (ack_tx, ack_rx) = mpsc::channel(8);
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    state
                        .features
                        .transfer_ack_txs
                        .lock()
                        .await
                        .insert(transfer_id, ack_tx);
                    state
                        .features
                        .transfer_cancel_txs
                        .lock()
                        .await
                        .insert(transfer_id, cancel_tx);
                    spawn_outgoing_chunk_pump(
                        Arc::clone(state),
                        app.cloned(),
                        transfer_id,
                        transport.clone(),
                        Arc::clone(engine),
                        ack_rx,
                        cancel_rx,
                    );
                }
                Err(e) => {
                    let _ = send_encrypted_message(
                        transport,
                        engine,
                        &SessionMessage::FileCancel {
                            transfer_id,
                            reason: e.to_string(),
                        },
                    )
                    .await;
                }
            }
            None
        }

        SessionMessage::FileChunk {
            transfer_id,
            offset,
            blake3_chunk,
            data,
        } => {
            if !session_ctx.is_some_and(|(_, p)| p.file_transfer) {
                state.file_transfers.lock().await.cancel(transfer_id);
                let _ = send_encrypted_message(
                    transport,
                    engine,
                    &SessionMessage::FileCancel {
                        transfer_id,
                        reason: "File transfer permission denied".into(),
                    },
                )
                .await;
                return None;
            }
            let oos_revoked = !session_ctx.is_some_and(|(_, p)| p.full_drive_access)
                && state
                    .features
                    .out_of_sandbox_transfers
                    .lock()
                    .await
                    .contains(&transfer_id);
            if oos_revoked {
                state.file_transfers.lock().await.cancel(transfer_id);
                if let Some(cancel_tx) = state
                    .features
                    .transfer_cancel_txs
                    .lock()
                    .await
                    .remove(&transfer_id)
                {
                    let _ = cancel_tx.send(true);
                }
                state
                    .features
                    .transfer_ack_txs
                    .lock()
                    .await
                    .remove(&transfer_id);
                state
                    .features
                    .out_of_sandbox_transfers
                    .lock()
                    .await
                    .remove(&transfer_id);
                let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                if let Some(mut item) = item_opt {
                    item.status = "cancelled".into();
                    item.error = Some("Full drive access revoked by host".into());
                    upsert_transfer_and_emit_opt(state, app, item).await;
                }
                let _ = send_encrypted_message(
                    transport,
                    engine,
                    &SessionMessage::FileCancel {
                        transfer_id,
                        reason: "Full drive access revoked by host".into(),
                    },
                )
                .await;
                return None;
            }
            let res = {
                let mut ft = state.file_transfers.lock().await;
                ft.handle_chunk(transfer_id, offset, blake3_chunk, &data)
            };
            match res {
                Ok(ack) => {
                    if let SessionMessage::FileAck {
                        next_offset,
                        complete,
                        verified_ok,
                        ..
                    } = ack
                    {
                        if complete {
                            state
                                .features
                                .out_of_sandbox_transfers
                                .lock()
                                .await
                                .remove(&transfer_id);
                        }
                        let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                        if let Some(mut item) = item_opt {
                            item.transferred_bytes = next_offset;
                            if complete {
                                item.blake3_verified = verified_ok;
                                item.status = if verified_ok {
                                    "verified".into()
                                } else {
                                    item.error = Some("BLAKE3 full-file verification failed".into());
                                    "failed".into()
                                };
                            } else {
                                item.status = "transferring".into();
                            }
                            upsert_transfer_and_emit_opt(state, app, item).await;
                        }
                    }
                    let _ = send_encrypted_message(transport, engine, &ack).await;
                }
                Err(e) => {
                    state
                        .features
                        .out_of_sandbox_transfers
                        .lock()
                        .await
                        .remove(&transfer_id);
                    let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                    if let Some(mut item) = item_opt {
                        item.status = "failed".into();
                        item.error = Some(e.to_string());
                        upsert_transfer_and_emit_opt(state, app, item).await;
                    }
                    let _ = send_encrypted_message(
                        transport,
                        engine,
                        &SessionMessage::FileCancel {
                            transfer_id,
                            reason: e.to_string(),
                        },
                    )
                    .await;
                }
            }
            None
        }

        SessionMessage::FileAck {
            transfer_id,
            next_offset,
            complete,
            verified_ok,
        } => {
            if complete {
                state
                    .features
                    .out_of_sandbox_transfers
                    .lock()
                    .await
                    .remove(&transfer_id);
            }
            let tx_opt = state
                .features
                .transfer_ack_txs
                .lock()
                .await
                .get(&transfer_id)
                .cloned();
            if let Some(tx) = tx_opt {
                let _ = tx.send((next_offset, complete, verified_ok)).await;
            } else if complete {
                let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
                if let Some(mut item) = item_opt {
                    item.transferred_bytes = next_offset;
                    item.blake3_verified = verified_ok;
                    item.status = if verified_ok { "verified" } else { "failed" }.into();
                    upsert_transfer_and_emit_opt(state, app, item).await;
                }
            }
            None
        }

        SessionMessage::FileCancel {
            transfer_id,
            reason,
        } => {
            state.file_transfers.lock().await.cancel(transfer_id);
            let cancel_tx_opt = state
                .features
                .transfer_cancel_txs
                .lock()
                .await
                .remove(&transfer_id);
            if let Some(cancel_tx) = cancel_tx_opt {
                let _ = cancel_tx.send(true);
            }
            state
                .features
                .transfer_ack_txs
                .lock()
                .await
                .remove(&transfer_id);
            state
                .features
                .out_of_sandbox_transfers
                .lock()
                .await
                .remove(&transfer_id);
            let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
            if let Some(mut item) = item_opt {
                item.status = "cancelled".into();
                item.error = Some(reason);
                upsert_transfer_and_emit_opt(state, app, item).await;
            }
            None
        }

        // Channel 6: Encrypted Chat
        SessionMessage::ChatMessage {
            id,
            timestamp_ms,
            sender_name,
            text,
        } => {
            let rec = ChatRecord {
                id,
                timestamp_ms,
                sender_name,
                text,
                outgoing: false,
            };
            {
                let mut hist = state.chat_history.lock().await;
                if hist.len() >= MAX_CHAT_HISTORY_LEN {
                    hist.remove(0);
                }
                hist.push(rec.clone());
            }
            if let Some(ah) = app {
                let _ = ah.emit("kconnect://chat-message", rec);
            }
            None
        }

        // Channel 7: Whiteboard Annotations
        m @ (SessionMessage::StrokeStart { .. }
        | SessionMessage::StrokePoint { .. }
        | SessionMessage::StrokeEnd { .. }
        | SessionMessage::ClearBoard
        | SessionMessage::UndoStroke { .. }) => {
            if !session_ctx.is_some_and(|(_, p)| p.view_screen) {
                return None;
            }
            let strokes = {
                let mut wb = state.whiteboard.lock().await;
                wb.apply_message(&m);
                wb.strokes().to_vec()
            };
            if let Some(ah) = app {
                let _ = ah.emit("kconnect://whiteboard-update", strokes);
            }
            None
        }

        // Channel 8: TCP Tunneling
        SessionMessage::TunnelOpen {
            tunnel_id,
            target_host,
            target_port,
        } => {
            let ack = match session_ctx {
                Some((true, _)) => SessionMessage::TunnelOpenAck {
                    tunnel_id,
                    ok: false,
                    error: Some("Controller does not accept inbound TCP tunnels".into()),
                },
                Some((false, perms)) if perms.tcp_tunnel && !perms.view_only => {
                    let mut mgr = state.tunnels.lock().await;
                    mgr.open_tunnel(
                        tunnel_id,
                        &target_host,
                        target_port,
                        tunnel_outbound_tx.clone(),
                    )
                    .await
                }
                _ => SessionMessage::TunnelOpenAck {
                    tunnel_id,
                    ok: false,
                    error: Some("TCP tunnel permission denied by host".into()),
                },
            };
            let _ = send_encrypted_message(transport, engine, &ack).await;
            None
        }

        SessionMessage::TunnelOpenAck {
            tunnel_id,
            ok,
            error,
        } => {
            if !ok {
                let lid_opt = state
                    .features
                    .tunnel_conn_to_listener
                    .lock()
                    .await
                    .get(&tunnel_id)
                    .copied();
                if let Some(lid) = lid_opt {
                    if let Some(h) = state.features.tunnel_listeners.lock().await.get_mut(&lid) {
                        h.info.last_error = error.clone();
                    }
                    if let Some(ah) = app {
                        emit_tunnel_snapshot(state, ah).await;
                    }
                }
            }
            let conn_tx_opt = state
                .features
                .tunnel_conns
                .lock()
                .await
                .get(&tunnel_id)
                .cloned();
            if let Some(tx) = conn_tx_opt {
                let _ = tx.send(TunnelConnEvent::OpenAck { ok, error }).await;
            }
            None
        }

        SessionMessage::TunnelData { tunnel_id, data } => {
            // Route either to controller local socket OR host target socket
            let conn_tx = state
                .features
                .tunnel_conns
                .lock()
                .await
                .get(&tunnel_id)
                .cloned();
            if let Some(tx) = conn_tx {
                if tx.try_send(TunnelConnEvent::Data(data)).is_err() {
                    let _ = tx.try_send(TunnelConnEvent::Close(Some(
                        "Controller tunnel backpressure exceeded".into(),
                    )));
                    state.features.tunnel_conns.lock().await.remove(&tunnel_id);
                    state.features.tunnel_conn_to_listener.lock().await.remove(&tunnel_id);
                    let _ = send_encrypted_message(
                        transport,
                        engine,
                        &SessionMessage::TunnelClose {
                            tunnel_id,
                            reason: Some("Controller tunnel backpressure exceeded".into()),
                        },
                    )
                    .await;
                }
            } else {
                let push_res = {
                    let mut mgr = state.tunnels.lock().await;
                    mgr.flush_pending(tunnel_id);
                    mgr.push_data(tunnel_id, data)
                };
                if let Err(e) = push_res {
                    let _ = send_encrypted_message(
                        transport,
                        engine,
                        &SessionMessage::TunnelClose {
                            tunnel_id,
                            reason: Some(e.to_string()),
                        },
                    )
                    .await;
                }
            }
            None
        }

        SessionMessage::TunnelClose { tunnel_id, reason } => {
            state.tunnels.lock().await.close_tunnel(tunnel_id);
            let tx_opt = state.features.tunnel_conns.lock().await.remove(&tunnel_id);
            if let Some(tx) = tx_opt {
                let _ = tx.send(TunnelConnEvent::Close(reason)).await;
            }
            None
        }

        // Channel 9: Wake-on-LAN Relay
        SessionMessage::WolRelayReq {
            mac,
            broadcast_addr,
            port,
        } => {
            let resp = match session_ctx {
                Some((true, _)) => SessionMessage::WolRelayResp {
                    sent: false,
                    error: Some("Controller does not accept relayed Wake-on-LAN requests".into()),
                },
                Some((false, perms)) if perms.mouse_keyboard && !perms.view_only => {
                    handle_relayed_wol(mac, broadcast_addr.as_deref(), port)
                }
                _ => SessionMessage::WolRelayResp {
                    sent: false,
                    error: Some("Wake-on-LAN relay permission denied by host".into()),
                },
            };
            let _ = send_encrypted_message(transport, engine, &resp).await;
            None
        }

        SessionMessage::WolRelayResp { sent, error } => {
            if let Some(tx) = state.features.wol_waiters.lock().await.pop_front() {
                let detail = if sent {
                    "Wake-on-LAN magic packet relayed over active session.".into()
                } else {
                    error.unwrap_or_else(|| "Relayed Wake-on-LAN failed.".into())
                };
                let _ = tx.send(WolResultDto {
                    sent,
                    relayed: true,
                    detail,
                });
            }
            None
        }

        other => Some(other),
    }
}

/// Spawn clipboard sync watcher for an active session (`Channel 4`).
pub fn spawn_clipboard_watcher(
    state: Arc<DesktopAppState>,
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(650));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let allowed = {
                        let guard = state.active_session.lock().await;
                        guard
                            .as_ref()
                            .is_some_and(|a| a.permissions.clipboard && !a.view_only)
                    };
                    if !allowed {
                        continue;
                    }

                    #[cfg(windows)]
                    let read_res = tokio::task::spawn_blocking(|| {
                        use kconnect_core::ClipboardProvider as _;
                        kconnect_win_media::WinClipboardProvider::new().read_clipboard()
                    })
                    .await;
                    #[cfg(not(windows))]
                    let read_res: Result<Result<Option<kconnect_core::ClipboardData>, kconnect_core::CoreError>, ()> = Ok(Ok(None));

                    if let Ok(Ok(Some(data))) = read_res {
                        let outbound = {
                            let mut sync = state.clipboard_sync.lock().await;
                            sync.prepare_outbound_at(data, Instant::now())
                        };
                        if let Ok(Some(msg)) = outbound
                            && let Err(e) = send_encrypted_message(&transport, &engine, &msg).await
                        {
                            warn!("Clipboard sync send failed: {e}");
                        }
                    }
                }
            }
        }
    });
}

/// Spawn host-side Tunnel outbound pump (`Channel 8` target -> session).
pub fn spawn_tunnel_outbound_pump(
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    mut outbound_rx: mpsc::Receiver<SessionMessage>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_msg = outbound_rx.recv() => {
                    let Some(msg) = maybe_msg else { break; };
                    match send_encrypted_message(&transport, &engine, &msg).await {
                        Ok(()) => {}
                        Err(kconnect_core::CoreError::PermissionDenied(_)) => {
                            // Transient revocation (e.g. view_only toggled on then off) must not permanently kill pump
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
}

// ============================================================================
// TAURI IPC COMMANDS (M5 PRODUCTIVITY SUITE)
// ============================================================================

#[tauri::command]
pub async fn list_local_dir(
    state: State<'_, Arc<DesktopAppState>>,
    path: Option<String>,
) -> Result<DirListResultDto, String> {
    let rel = path.unwrap_or_default();
    let share_root = resolve_share_root(&state).await;
    state.file_transfers.lock().await.set_share_root(&share_root);
    // On the local machine, the user is always browsing their own drives.
    match list_dir_with_scope(&share_root, &rel, true) {
        SessionMessage::DirListResp {
            path,
            entries,
            error,
        } => Ok(DirListResultDto {
            root_display: if path == DRIVES_ROOT_PATH {
                "Local Drives".into()
            } else if is_drive_or_absolute_path(&path) {
                path.clone()
            } else {
                share_root.to_string_lossy().into_owned()
            },
            path,
            entries,
            error,
        }),
        _ => Err("Unexpected response from directory listing".into()),
    }
}

#[tauri::command]
pub async fn list_remote_dir(
    state: State<'_, Arc<DesktopAppState>>,
    path: Option<String>,
) -> Result<DirListResultDto, String> {
    let raw_rel = path.unwrap_or_default();
    let rel = if raw_rel != DRIVES_ROOT_PATH && is_drive_or_absolute_path(&raw_rel) {
        validate_full_drive_path(&raw_rel).map_err(|e| e.to_string())?
    } else {
        raw_rel
    };
    let (transport, engine) = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active remote session.".to_string())?;
        if !active.permissions.file_transfer {
            return Err("File transfer permission was not granted for this session.".into());
        }
        if (rel == DRIVES_ROOT_PATH || is_drive_or_absolute_path(&rel))
            && !active.permissions.full_drive_access
        {
            return Err("Full drive access permission was not granted by the host.".into());
        }
        (active.transport.clone(), Arc::clone(&active.engine))
    };

    let (tx, rx) = oneshot::channel();
    state
        .features
        .dir_list_waiters
        .lock()
        .await
        .entry(rel.clone())
        .or_default()
        .push(tx);

    if let Err(e) = send_encrypted_message(
        &transport,
        &engine,
        &SessionMessage::DirListReq { path: rel.clone() },
    )
    .await
    {
        warn!(path = %rel, err = %e, "list_remote_dir failed to send DirListReq");
        state.features.dir_list_waiters.lock().await.remove(&rel);
        return Err(e.to_string());
    }

    match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(dto)) => Ok(dto),
        Ok(Err(_)) => Err("Remote directory request cancelled.".to_string()),
        Err(_) => {
            warn!(path = %rel, "list_remote_dir timed out waiting for DirListResp");
            let mut waiters = state.features.dir_list_waiters.lock().await;
            if let Some(list) = waiters.get_mut(&rel) {
                list.retain(|tx| !tx.is_closed());
                if list.is_empty() {
                    waiters.remove(&rel);
                }
            }
            Err("Timed out waiting for remote directory listing.".to_string())
        }
    }
}

#[tauri::command]
pub async fn start_file_transfer(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    remote_path: String,
    direction: String,
    local_path: Option<String>,
) -> Result<FileTransferItemDto, String> {
    let (transport, engine, allow_remote_drives) = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active remote session.".to_string())?;
        if !active.permissions.file_transfer {
            return Err("File transfer permission was not granted for this session.".into());
        }
        (
            active.transport.clone(),
            Arc::clone(&active.engine),
            active.permissions.full_drive_access,
        )
    };

    let dir_norm = direction.trim().to_ascii_lowercase();
    if dir_norm != "upload" && dir_norm != "download" {
        return Err("Transfer direction must be 'upload' or 'download'.".into());
    }

    if remote_path.trim() == DRIVES_ROOT_PATH {
        return Err("Cannot transfer the virtual drives root.".into());
    }

    let remote_norm = if is_drive_or_absolute_path(&remote_path) {
        if !allow_remote_drives {
            return Err("Full drive access permission was not granted by the host.".into());
        }
        validate_full_drive_path(&remote_path).map_err(|e| e.to_string())?
    } else {
        validate_confined_relative_path(&remote_path).map_err(|e| e.to_string())?;
        remote_path.clone()
    };

    let local_raw = local_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&remote_norm)
        .to_string();
    if local_raw == DRIVES_ROOT_PATH {
        return Err("Cannot transfer the virtual drives root.".into());
    }
    let local_norm = if is_drive_or_absolute_path(&local_raw) {
        validate_full_drive_path(&local_raw).map_err(|e| e.to_string())?
    } else {
        validate_confined_relative_path(&local_raw).map_err(|e| e.to_string())?;
        local_raw
    };

    let mut transfer_id = 0u64;
    while transfer_id == 0 {
        transfer_id = UnwrapErr(SysRng).next_u64();
    }

    let share_root = resolve_share_root(&state).await;
    let is_remote_oos = is_drive_or_absolute_path(&remote_norm);

    if dir_norm == "upload" {
        let offer = {
            let mut ft = state.file_transfers.lock().await;
            ft.set_share_root(&share_root);
            // Local user is sending their own file, so local drive source is allowed.
            let mut msg = ft
                .create_offer_with_scope(transfer_id, &local_norm, DEFAULT_CHUNK_SIZE, true)
                .map_err(|e| e.to_string())?;
            if let SessionMessage::FileOffer {
                remote_path: ref mut offer_remote,
                ..
            } = msg
            {
                *offer_remote = remote_norm.clone();
            }
            msg
        };

        let size = match &offer {
            SessionMessage::FileOffer { size, .. } => *size,
            _ => 0,
        };
        let file_name = Path::new(&local_norm)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| local_norm.clone());

        let item = FileTransferItemDto {
            transfer_id,
            file_name,
            remote_path: remote_norm.clone(),
            direction: "upload".into(),
            total_bytes: size,
            transferred_bytes: 0,
            status: "offered".into(),
            blake3_verified: false,
            error: None,
        };
        if is_remote_oos {
            state
                .features
                .out_of_sandbox_transfers
                .lock()
                .await
                .insert(transfer_id);
        }
        upsert_transfer_and_emit(&state, &app, item.clone()).await;

        if let Err(e) = send_encrypted_message(&transport, &engine, &offer).await {
            state.file_transfers.lock().await.cancel(transfer_id);
            state
                .features
                .out_of_sandbox_transfers
                .lock()
                .await
                .remove(&transfer_id);
            return Err(e.to_string());
        }
        Ok(item)
    } else {
        // Download: instruct remote peer via pull prefix on Channel 5
        state
            .features
            .pending_pulls
            .lock()
            .await
            .insert(transfer_id, local_norm.clone());
        if is_remote_oos {
            state
                .features
                .out_of_sandbox_transfers
                .lock()
                .await
                .insert(transfer_id);
        }

        let file_name = Path::new(&remote_norm)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| remote_norm.clone());

        let item = FileTransferItemDto {
            transfer_id,
            file_name,
            remote_path: remote_norm.clone(),
            direction: "download".into(),
            total_bytes: 0,
            transferred_bytes: 0,
            status: "offered".into(),
            blake3_verified: false,
            error: None,
        };
        upsert_transfer_and_emit(&state, &app, item.clone()).await;

        let req = SessionMessage::DirListReq {
            path: format!("{PULL_PREFIX}{transfer_id}:{remote_norm}"),
        };
        if let Err(e) = send_encrypted_message(&transport, &engine, &req).await {
            state.features.pending_pulls.lock().await.remove(&transfer_id);
            state
                .features
                .out_of_sandbox_transfers
                .lock()
                .await
                .remove(&transfer_id);
            return Err(e.to_string());
        }
        Ok(item)
    }
}

#[tauri::command]
pub async fn cancel_file_transfer(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    transfer_id: u64,
) -> Result<bool, String> {
    state.file_transfers.lock().await.cancel(transfer_id);
    if let Some(cancel_tx) = state
        .features
        .transfer_cancel_txs
        .lock()
        .await
        .remove(&transfer_id)
    {
        let _ = cancel_tx.send(true);
    }
    state
        .features
        .transfer_ack_txs
        .lock()
        .await
        .remove(&transfer_id);
    state
        .features
        .pending_pulls
        .lock()
        .await
        .remove(&transfer_id);
    state
        .features
        .out_of_sandbox_transfers
        .lock()
        .await
        .remove(&transfer_id);

    let item_opt = state.features.transfers.lock().await.get(&transfer_id).cloned();
    if let Some(mut item) = item_opt {
        item.status = "cancelled".into();
        item.error = Some("Cancelled by user".into());
        upsert_transfer_and_emit(&state, &app, item).await;
    }

    if let Ok((transport, engine)) = active_transport_and_engine(&state).await {
        let _ = send_encrypted_message(
            &transport,
            &engine,
            &SessionMessage::FileCancel {
                transfer_id,
                reason: "Cancelled by user".into(),
            },
        )
        .await;
    }
    Ok(true)
}

#[tauri::command]
pub async fn list_file_transfers(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<Vec<FileTransferItemDto>, String> {
    let mut list: Vec<FileTransferItemDto> = state
        .features
        .transfers
        .lock()
        .await
        .values()
        .cloned()
        .collect();
    list.sort_by_key(|b| std::cmp::Reverse(b.transfer_id));
    Ok(list)
}

#[tauri::command]
pub async fn sync_clipboard_now(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<ClipboardSyncResultDto, String> {
    let (transport, engine) = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active remote session.".to_string())?;
        if !active.permissions.clipboard || active.view_only {
            return Err("Clipboard sync is disabled or session is view-only.".into());
        }
        (active.transport.clone(), Arc::clone(&active.engine))
    };

    #[cfg(windows)]
    let data_opt = tokio::task::spawn_blocking(|| {
        use kconnect_core::ClipboardProvider as _;
        kconnect_win_media::WinClipboardProvider::new().read_clipboard()
    })
    .await
    .map_err(|_| "Clipboard worker panicked".to_string())?
    .map_err(|e| e.to_string())?;

    #[cfg(not(windows))]
    let data_opt: Option<kconnect_core::ClipboardData> = None;

    let Some(data) = data_opt else {
        return Ok(ClipboardSyncResultDto {
            sent: false,
            kind: None,
            detail: "Local clipboard is empty or unsupported format.".into(),
        });
    };

    let kind_label = match &data {
        kconnect_core::ClipboardData::Text(_) => "text",
        kconnect_core::ClipboardData::ImagePng { .. } => "image",
        kconnect_core::ClipboardData::FileList(_) => "files",
    }
    .to_string();

    let msg_opt = {
        let mut sync = state.clipboard_sync.lock().await;
        sync.prepare_outbound_at(data, Instant::now())
            .map_err(|e| e.to_string())?
    };

    let Some(msg) = msg_opt else {
        return Ok(ClipboardSyncResultDto {
            sent: false,
            kind: Some(kind_label),
            detail: "Clipboard already synced or within 1.5s anti-echo window.".into(),
        });
    };

    send_encrypted_message(&transport, &engine, &msg)
        .await
        .map_err(|e| e.to_string())?;

    Ok(ClipboardSyncResultDto {
        sent: true,
        kind: Some(kind_label),
        detail: "Clipboard payload sent over encrypted Channel 4.".into(),
    })
}

#[tauri::command]
pub async fn list_chat_history(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<Vec<ChatRecord>, String> {
    Ok(state.chat_history.lock().await.clone())
}

#[tauri::command]
pub async fn send_chat(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    text: String,
) -> Result<ChatRecord, String> {
    let clean: String = text.trim().chars().take(16_384).collect();
    if clean.is_empty() {
        return Err("Chat message cannot be empty.".into());
    }
    let (transport, engine) = active_transport_and_engine(&state).await?;
    let sender_name: String = state
        .settings
        .lock()
        .await
        .get()
        .display_name
        .chars()
        .take(64)
        .collect();
    let id = state.features.next_chat_id.fetch_add(1, Ordering::Relaxed);
    let timestamp_ms = now_unix_ms();

    let msg = SessionMessage::ChatMessage {
        id,
        timestamp_ms,
        sender_name: sender_name.clone(),
        text: clean.clone(),
    };
    send_encrypted_message(&transport, &engine, &msg)
        .await
        .map_err(|e| e.to_string())?;

    let rec = ChatRecord {
        id,
        timestamp_ms,
        sender_name,
        text: clean,
        outgoing: true,
    };
    {
        let mut hist = state.chat_history.lock().await;
        if hist.len() >= MAX_CHAT_HISTORY_LEN {
            hist.remove(0);
        }
        hist.push(rec.clone());
    }
    let _ = app.emit("kconnect://chat-message", rec.clone());
    Ok(rec)
}

#[tauri::command]
pub async fn send_whiteboard_op(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    op: WhiteboardOpDto,
) -> Result<Vec<WhiteboardStroke>, String> {
    let msg = match op {
        WhiteboardOpDto::StrokeStart {
            stroke_id,
            color_rgba,
            width_norm,
            x_norm,
            y_norm,
        } => {
            if !width_norm.is_finite() || !x_norm.is_finite() || !y_norm.is_finite() {
                return Err("Non-finite whiteboard coordinates rejected.".into());
            }
            SessionMessage::StrokeStart {
                stroke_id,
                color_rgba,
                width_norm,
                x_norm,
                y_norm,
            }
        }
        WhiteboardOpDto::StrokePoint {
            stroke_id,
            x_norm,
            y_norm,
        } => {
            if !x_norm.is_finite() || !y_norm.is_finite() {
                return Err("Non-finite whiteboard coordinates rejected.".into());
            }
            SessionMessage::StrokePoint {
                stroke_id,
                x_norm,
                y_norm,
            }
        }
        WhiteboardOpDto::StrokeEnd { stroke_id } => SessionMessage::StrokeEnd { stroke_id },
        WhiteboardOpDto::ClearBoard => SessionMessage::ClearBoard,
        WhiteboardOpDto::UndoStroke { stroke_id } => SessionMessage::UndoStroke { stroke_id },
    };

    let (transport, engine) = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active remote session.".to_string())?;
        if !active.permissions.view_screen {
            return Err("Screen viewing permission required for whiteboard.".into());
        }
        (active.transport.clone(), Arc::clone(&active.engine))
    };

    send_encrypted_message(&transport, &engine, &msg)
        .await
        .map_err(|e| e.to_string())?;

    let strokes = {
        let mut wb = state.whiteboard.lock().await;
        wb.apply_message(&msg);
        wb.strokes().to_vec()
    };
    let _ = app.emit("kconnect://whiteboard-update", strokes.clone());
    Ok(strokes)
}

#[tauri::command]
pub async fn get_whiteboard_strokes(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<Vec<WhiteboardStroke>, String> {
    Ok(state.whiteboard.lock().await.strokes().to_vec())
}

#[tauri::command]
pub async fn start_recording(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    output_path: Option<String>,
) -> Result<RecordingStatusDto, String> {
    if state.recorder.lock().await.is_some() {
        return Err("Session recording is already active.".into());
    }

    let (is_controller, selected_monitor_id, width, height, transport, engine) = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "Start a remote session before recording.".to_string())?;
        if !active.permissions.view_screen {
            return Err("Screen viewing permission required for recording.".into());
        }
        let mon = active
            .monitors
            .iter()
            .find(|m| m.id == active.selected_monitor_id)
            .or_else(|| active.monitors.first());
        let (w, h) = mon.map(|m| (m.width.max(64), m.height.max(64))).unwrap_or((1920, 1080));
        (
            active.is_controller,
            active.selected_monitor_id,
            w,
            h,
            active.transport.clone(),
            Arc::clone(&active.engine),
        )
    };

    let rec_dir = resolve_recording_dir(&state).await;
    let target_path = match output_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => {
            let clean = if custom.ends_with(".mp4") {
                custom.to_string()
            } else {
                format!("{custom}.mp4")
            };
            resolve_confined_path(&rec_dir, &clean, false).map_err(|e| e.to_string())?
        }
        None => rec_dir.join(format!("kconnect-session-{}.mp4", now_unix_ms())),
    };

    let mut slot = state.recorder.lock().await;
    if slot.is_some() {
        return Err("Session recording is already active.".into());
    }
    let rec = Mp4Recorder::new(&target_path, width, height, None).map_err(|e| e.to_string())?;
    *slot = Some(rec);
    state.recording_active.store(true, Ordering::Release);
    let path_str = target_path.to_string_lossy().into_owned();
    *state.features.recording_path.lock().await = Some(path_str.clone());

    let status = RecordingStatusDto {
        active: true,
        current_path: Some(path_str),
    };
    let _ = app.emit("kconnect://recording-state", status.clone());
    drop(slot);

    if is_controller {
        let _ = send_encrypted_message(
            &transport,
            &engine,
            &SessionMessage::RequestKeyframe {
                monitor_id: selected_monitor_id,
            },
        )
        .await;
    }

    Ok(status)
}

#[tauri::command]
pub async fn stop_recording(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
) -> Result<RecordingStatusDto, String> {
    update_recording(&state, &app, None).await
}

/// Serialize state changes with frame writes so a failing writer cannot stop a new recording.
pub(crate) async fn update_recording(
    state: &DesktopAppState,
    app: &AppHandle,
    frame: Option<(u64, bool, &[u8])>,
) -> Result<RecordingStatusDto, String> {
    let mut slot = state.recorder.lock().await;
    let mut error = None;
    if let Some((timestamp, keyframe, bytes)) = frame {
        let Some(rec) = slot.as_mut() else {
            return Ok(RecordingStatusDto { active: false, current_path: None });
        };
        match rec.write_h264_annexb(timestamp, keyframe, bytes) {
            Ok(()) => return Ok(RecordingStatusDto { active: true, current_path: None }),
            Err(err) => error = Some(err.to_string()),
        }
    }
    state.recording_active.store(false, Ordering::Release);
    if let Some(mut rec) = slot.take()
        && let Err(err) = rec.finish()
    {
        error.get_or_insert_with(|| err.to_string());
    }
    *state.features.recording_path.lock().await = None;
    let status = RecordingStatusDto { active: false, current_path: None };
    let _ = app.emit("kconnect://recording-state", status.clone());
    if let Some(err) = error {
        warn!("Recording stopped after a write failure: {err}");
        let _ = app.emit("kconnect://recording-error", &err);
        return Err(err);
    }
    Ok(status)
}

#[tauri::command]
pub async fn get_recording_status(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<RecordingStatusDto, String> {
    let active = state.recorder.lock().await.is_some();
    let current_path = state.features.recording_path.lock().await.clone();
    Ok(RecordingStatusDto {
        active,
        current_path,
    })
}

#[tauri::command]
pub async fn list_recordings(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<Vec<RecordingEntryDto>, String> {
    let rec_dir = resolve_recording_dir(&state).await;
    let mut entries = Vec::new();
    let Ok(rd) = std::fs::read_dir(&rec_dir) else {
        return Ok(entries);
    };
    for item in rd.flatten() {
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("mp4") {
            continue;
        }
        let Ok(meta) = item.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified_unix_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        entries.push(RecordingEntryDto {
            file_name: item.file_name().to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
            size_bytes: meta.len(),
            modified_unix_ms,
        });
    }
    entries.sort_by_key(|b| std::cmp::Reverse(b.modified_unix_ms));
    Ok(entries)
}

#[tauri::command]
pub async fn manage_tunnel(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    action: String,
    local_port: Option<u16>,
    target_host: Option<String>,
    target_port: Option<u16>,
    tunnel_id: Option<u32>,
) -> Result<Vec<TunnelListenerDto>, String> {
    match action.trim().to_ascii_lowercase().as_str() {
        "list" => {
            let list: Vec<TunnelListenerDto> = state
                .features
                .tunnel_listeners
                .lock()
                .await
                .values()
                .map(|h| h.info.clone())
                .collect();
            Ok(list)
        }
        "close" => {
            let target_lid = if let Some(tid) = tunnel_id {
                Some(tid)
            } else if let Some(lp) = local_port {
                state
                    .features
                    .tunnel_listeners
                    .lock()
                    .await
                    .iter()
                    .find(|(_, h)| h.info.local_port == lp)
                    .map(|(id, _)| *id)
            } else {
                None
            };

            if let Some(lid) = target_lid {
                let handle_opt = state.features.tunnel_listeners.lock().await.remove(&lid);
                if let Some(handle) = handle_opt {
                    let _ = handle.shutdown_tx.send(true);
                    let conn_ids: Vec<u32> = state
                        .features
                        .tunnel_conn_to_listener
                        .lock()
                        .await
                        .iter()
                        .filter(|(_, l)| **l == lid)
                        .map(|(cid, _)| *cid)
                        .collect();
                    for cid in conn_ids {
                        state.features.tunnel_conn_to_listener.lock().await.remove(&cid);
                        let tx_opt = state.features.tunnel_conns.lock().await.remove(&cid);
                        if let Some(tx) = tx_opt {
                            let _ = tx.send(TunnelConnEvent::Close(Some("Listener closed".into()))).await;
                        }
                        if let Ok((tr, eng)) = active_transport_and_engine(&state).await {
                            let _ = send_encrypted_message(
                                &tr,
                                &eng,
                                &SessionMessage::TunnelClose {
                                    tunnel_id: cid,
                                    reason: Some("Listener closed".into()),
                                },
                            )
                            .await;
                        }
                    }
                }
            }
            emit_tunnel_snapshot(&state, &app).await;
            let list: Vec<TunnelListenerDto> = state
                .features
                .tunnel_listeners
                .lock()
                .await
                .values()
                .map(|h| h.info.clone())
                .collect();
            Ok(list)
        }
        "open" => {
            let (transport, engine) = {
                let guard = state.active_session.lock().await;
                let active = guard
                    .as_ref()
                    .ok_or_else(|| "No active remote session.".to_string())?;
                if !active.is_controller {
                    return Err("TCP tunnels can only be opened by the controller.".into());
                }
                if !active.permissions.tcp_tunnel || active.view_only {
                    return Err("TCP tunneling permission was not granted for this session.".into());
                }
                (active.transport.clone(), Arc::clone(&active.engine))
            };

            let host = target_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Target host is required.".to_string())?
                .to_string();
            let tport = target_port.filter(|p| *p > 0).ok_or_else(|| "Valid target port is required.".to_string())?;
            let lport = local_port.unwrap_or(0);

            let allow_private = state.settings.lock().await.get().allow_private_tunnel_targets;
            if kconnect_proto::is_blocked_tunnel_target(&host, allow_private) {
                return Err(format!("Target '{host}' is blocked by mandatory SSRF policy (loopback/link-local/metadata/private)."));
            }

            let listener = TcpListener::bind(("127.0.0.1", lport))
                .await
                .map_err(|e| format!("Failed to bind 127.0.0.1:{lport}: {e}"))?;
            let bound_port = listener.local_addr().map_err(|e| e.to_string())?.port();
            let listener_id = state.features.next_tunnel_id.fetch_add(1, Ordering::Relaxed);
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

            let dto = TunnelListenerDto {
                tunnel_id: listener_id,
                local_port: bound_port,
                target_host: host.clone(),
                target_port: tport,
                active_connections: 0,
                last_error: None,
            };

            state.features.tunnel_listeners.lock().await.insert(
                listener_id,
                TunnelListenerHandle {
                    info: dto,
                    shutdown_tx,
                },
            );
            emit_tunnel_snapshot(&state, &app).await;

            let st = Arc::clone(&state);
            let ah = app.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        acc = listener.accept() => {
                            let Ok((stream, _)) = acc else { break; };
                            let conn_id = st.features.next_tunnel_id.fetch_add(1, Ordering::Relaxed);
                            let (ev_tx, mut ev_rx) = mpsc::channel::<TunnelConnEvent>(64);
                            st.features.tunnel_conns.lock().await.insert(conn_id, ev_tx);
                            st.features.tunnel_conn_to_listener.lock().await.insert(conn_id, listener_id);

                            let tr = transport.clone();
                            let eng = Arc::clone(&engine);
                            let st_conn = Arc::clone(&st);
                            let ah_conn = ah.clone();
                            let host_c = host.clone();

                            tokio::spawn(async move {
                                if send_encrypted_message(
                                    &tr,
                                    &eng,
                                    &SessionMessage::TunnelOpen {
                                        tunnel_id: conn_id,
                                        target_host: host_c,
                                        target_port: tport,
                                    },
                                )
                                .await
                                .is_err()
                                {
                                    st_conn.features.tunnel_conns.lock().await.remove(&conn_id);
                                    st_conn.features.tunnel_conn_to_listener.lock().await.remove(&conn_id);
                                    return;
                                }

                                let ack = tokio::time::timeout(Duration::from_secs(10), ev_rx.recv()).await;
                                let ok = matches!(ack, Ok(Some(TunnelConnEvent::OpenAck { ok: true, .. })));
                                if !ok {
                                    st_conn.features.tunnel_conns.lock().await.remove(&conn_id);
                                    st_conn.features.tunnel_conn_to_listener.lock().await.remove(&conn_id);
                                    return;
                                }

                                if let Some(h) = st_conn.features.tunnel_listeners.lock().await.get_mut(&listener_id) {
                                    h.info.active_connections += 1;
                                    h.info.last_error = None;
                                }
                                emit_tunnel_snapshot(&st_conn, &ah_conn).await;

                                let (mut rd, mut wr) = stream.into_split();
                                let tr_r = tr.clone();
                                let eng_r = Arc::clone(&eng);
                                let reader_task = tokio::spawn(async move {
                                    let mut buf = vec![0u8; 32 * 1024];
                                    loop {
                                        match rd.read(&mut buf).await {
                                            Ok(0) => {
                                                let _ = send_encrypted_message(
                                                    &tr_r,
                                                    &eng_r,
                                                    &SessionMessage::TunnelClose {
                                                        tunnel_id: conn_id,
                                                        reason: None,
                                                    },
                                                )
                                                .await;
                                                break;
                                            }
                                            Ok(n) => {
                                                if send_encrypted_message(
                                                    &tr_r,
                                                    &eng_r,
                                                    &SessionMessage::TunnelData {
                                                        tunnel_id: conn_id,
                                                        data: buf[..n].to_vec(),
                                                    },
                                                )
                                                .await
                                                .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                            Err(_) => {
                                                let _ = send_encrypted_message(
                                                    &tr_r,
                                                    &eng_r,
                                                    &SessionMessage::TunnelClose {
                                                        tunnel_id: conn_id,
                                                        reason: Some("local socket closed".into()),
                                                    },
                                                )
                                                .await;
                                                break;
                                            }
                                        }
                                    }
                                });

                                let mut queued_bytes = 0usize;
                                let mut close_reason: Option<String> = None;
                                while let Some(ev) = ev_rx.recv().await {
                                    match ev {
                                        TunnelConnEvent::Data(bytes) => {
                                            queued_bytes = queued_bytes.saturating_add(bytes.len());
                                            if queued_bytes > MAX_TUNNEL_QUEUE_BYTES {
                                                close_reason = Some("Controller tunnel backpressure exceeded".into());
                                                break;
                                            }
                                            if wr.write_all(&bytes).await.is_err() {
                                                close_reason = Some("Local tunnel socket write closed".into());
                                                break;
                                            }
                                            queued_bytes = queued_bytes.saturating_sub(bytes.len());
                                        }
                                        TunnelConnEvent::Close(_) => break,
                                        TunnelConnEvent::OpenAck { .. } => {}
                                    }
                                }
                                if let Some(reason) = close_reason {
                                    let _ = send_encrypted_message(
                                        &tr,
                                        &eng,
                                        &SessionMessage::TunnelClose {
                                            tunnel_id: conn_id,
                                            reason: Some(reason),
                                        },
                                    )
                                    .await;
                                }
                                reader_task.abort();
                                st_conn.features.tunnel_conns.lock().await.remove(&conn_id);
                                st_conn.features.tunnel_conn_to_listener.lock().await.remove(&conn_id);
                                if let Some(h) = st_conn.features.tunnel_listeners.lock().await.get_mut(&listener_id) {
                                    h.info.active_connections = h.info.active_connections.saturating_sub(1);
                                }
                                emit_tunnel_snapshot(&st_conn, &ah_conn).await;
                            });
                        }
                    }
                }
            });

            let list: Vec<TunnelListenerDto> = state
                .features
                .tunnel_listeners
                .lock()
                .await
                .values()
                .map(|h| h.info.clone())
                .collect();
            Ok(list)
        }
        other => Err(format!("Unknown manage_tunnel action '{other}'. Use 'open', 'close', or 'list'.")),
    }
}

#[tauri::command]
pub async fn send_wol(
    state: State<'_, Arc<DesktopAppState>>,
    mac_address: String,
    broadcast_addr: Option<String>,
    relay_via_active_session: Option<bool>,
    port: Option<u16>,
) -> Result<WolResultDto, String> {
    let mac = parse_mac_str(&mac_address)?;
    let target_port = port.unwrap_or(9);
    let clean_bcast = broadcast_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if relay_via_active_session.unwrap_or(false) {
        let (transport, engine) = {
            let guard = state.active_session.lock().await;
            let active = guard
                .as_ref()
                .ok_or_else(|| "No active remote session.".to_string())?;
            if !active.permissions.mouse_keyboard || active.view_only {
                return Err(
                    "Wake-on-LAN relay requires interactive mouse/keyboard permission.".into(),
                );
            }
            (active.transport.clone(), Arc::clone(&active.engine))
        };
        let (tx, rx) = oneshot::channel();
        state.features.wol_waiters.lock().await.push_back(tx);

        let req = SessionMessage::WolRelayReq {
            mac,
            broadcast_addr: clean_bcast,
            port: target_port,
        };
        if let Err(e) = send_encrypted_message(&transport, &engine, &req).await {
            let _ = state.features.wol_waiters.lock().await.pop_back();
            return Err(e.to_string());
        }

        return tokio::time::timeout(Duration::from_secs(6), rx)
            .await
            .map_err(|_| "Timed out waiting for Wake-on-LAN relay confirmation.".to_string())?
            .map_err(|_| "Wake-on-LAN relay waiter closed.".to_string());
    }

    send_direct_wol(mac, clean_bcast.as_deref(), target_port).map_err(|e| e.to_string())?;
    Ok(WolResultDto {
        sent: true,
        relayed: false,
        detail: format!("Wake-on-LAN magic packet broadcast for {mac_address} (UDP {target_port})."),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kconnect_proto::{ChannelId, PermissionProfile};

    #[test]
    fn feature_hub_initializes_and_validates_whiteboard_and_paths() {
        let hub = FeatureHub::new();
        assert_eq!(hub.next_tunnel_id.load(Ordering::Relaxed), 1);
        assert!(validate_confined_relative_path("../evil.txt").is_err());
        assert!(validate_confined_relative_path("docs/report.pdf").is_ok());

        let op = WhiteboardOpDto::StrokeStart {
            stroke_id: 1,
            color_rgba: 0xFF0000FF,
            width_norm: 0.005,
            x_norm: 0.25,
            y_norm: 0.5,
        };
        let json = serde_json::to_string(&op).unwrap();
        assert!(json.contains("stroke_start"));
        assert_eq!(SessionMessage::ClearBoard.channel_id(), ChannelId::Whiteboard);
    }

    async fn setup_loopback_session(
        is_controller: bool,
        perms: PermissionProfile,
    ) -> (
        PathBuf,
        Arc<DesktopAppState>,
        SessionTransport,
        Arc<Mutex<SessionEngine>>,
        SessionTransport,
        Arc<Mutex<SessionEngine>>,
        mpsc::Sender<SessionMessage>,
    ) {
        use kconnect_core::{LanDirectLink, SessionEvent, TransportKind};
        use kconnect_crypto::{AuthRateLimiter, DeviceIdentity};
        use kconnect_proto::CipherSuite;
        use std::sync::atomic::AtomicBool;

        let uniq = UnwrapErr(SysRng).next_u64();
        let dir = std::env::temp_dir().join(format!(
            "kconnect_m3_feat_{}_{}",
            std::process::id(),
            uniq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state = DesktopAppState::initialize(dir.clone()).expect("init state");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let sid = [0xA7u8; 16];

        let host_id_srv = host_id.clone();
        let srv_task = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let transport =
                SessionTransport::LanDirect(Arc::new(LanDirectLink::from_tcp(tcp).unwrap()));
            let mut host_eng = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            host_eng
                .run_responder_handshake(
                    &transport,
                    &host_id_srv,
                    sid,
                    &[CipherSuite::ChaCha20Poly1305],
                    None,
                    None,
                    perms,
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await
                .unwrap();
            host_eng.grant_permissions(&transport, perms).await.unwrap();
            (transport, host_eng)
        });

        let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client_eng = SessionEngine::new();
        client_eng
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::ChaCha20Poly1305],
                None,
                None,
            )
            .await
            .unwrap();

        let initial_grant_frame = c_transport.recv_frame().await.unwrap();
        let initial_ev = client_eng
            .handle_incoming_frame(&c_transport, initial_grant_frame)
            .await
            .unwrap();
        assert!(matches!(initial_ev, Some(SessionEvent::PermissionGranted(_))));

        let (h_transport, h_eng) = srv_task.await.unwrap();
        let (local_tr, local_eng, peer_tr, peer_eng, peer_id, peer_fp) = if is_controller {
            (
                c_transport,
                Arc::new(Mutex::new(client_eng)),
                h_transport,
                Arc::new(Mutex::new(h_eng)),
                host_id.device_id(),
                host_id.identity_fp(),
            )
        } else {
            (
                h_transport,
                Arc::new(Mutex::new(h_eng)),
                c_transport,
                Arc::new(Mutex::new(client_eng)),
                client_id.device_id(),
                client_id.identity_fp(),
            )
        };

        let (sd_tx, _sd_rx) = watch::channel(false);
        *state.active_session.lock().await = Some(crate::state::ActiveSessionRuntime {
            session_id: sid,
            is_controller,
            peer_device_id: peer_id,
            peer_fp,
            safety_number: "000000".into(),
            transport_kind: TransportKind::LanDirect,
            cipher_suite: CipherSuite::ChaCha20Poly1305,
            permissions: perms,
            view_only: perms.view_only,
            privacy_mode: perms.privacy_screen,
            audio_enabled: perms.audio,
            session_rtt_ms: None,
            monitors: Vec::new(),
            selected_monitor_id: 1,
            transport: local_tr.clone(),
            engine: Arc::clone(&local_eng),
            shutdown_tx: sd_tx,
            permission_tx: None,
            force_idr: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            privacy_holder: None,
        });

        let (tunnel_tx, _tunnel_rx) = mpsc::channel(8);
        (dir, state, local_tr, local_eng, peer_tr, peer_eng, tunnel_tx)
    }

    async fn recv_peer_message(
        peer_tr: &SessionTransport,
        peer_eng: &Arc<Mutex<SessionEngine>>,
    ) -> SessionMessage {
        let frame = tokio::time::timeout(Duration::from_secs(3), peer_tr.recv_frame())
            .await
            .expect("peer recv timeout")
            .expect("peer recv ok");
        let ev = crate::state::process_incoming_frame_lockfree(peer_tr, peer_eng, frame)
            .await
            .expect("decrypt peer frame");
        match ev {
            Some(kconnect_core::SessionEvent::Message(msg)) => msg,
            other => panic!("unexpected session event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn channel5_blocks_drives_and_pull_when_full_drive_access_false() {
        let perms = PermissionProfile::interactive_default();
        assert!(!perms.full_drive_access);
        let (dir, state, local_tr, local_eng, peer_tr, peer_eng, tunnel_tx) =
            setup_loopback_session(false, perms).await;

        // 1. DirListReq("__drives__") blocked
        assert!(
            handle_incoming_feature_message_inner(
                &state,
                None,
                &local_tr,
                &local_eng,
                &tunnel_tx,
                SessionMessage::DirListReq {
                    path: DRIVES_ROOT_PATH.into(),
                },
            )
            .await
            .is_none()
        );
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::DirListResp { path, entries, error } => {
                assert_eq!(path, DRIVES_ROOT_PATH);
                assert!(entries.is_empty());
                assert!(error.unwrap().contains("Full drive access"));
            }
            other => panic!("expected DirListResp error, got {other:?}"),
        }

        // 2. DirListReq("C:\\") blocked
        assert!(
            handle_incoming_feature_message_inner(
                &state,
                None,
                &local_tr,
                &local_eng,
                &tunnel_tx,
                SessionMessage::DirListReq {
                    path: "C:\\".into(),
                },
            )
            .await
            .is_none()
        );
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::DirListResp { entries, error, .. } => {
                assert!(entries.is_empty());
                assert!(error.unwrap().contains("Full drive access"));
            }
            other => panic!("expected DirListResp error, got {other:?}"),
        }

        // 3. PULL_PREFIX targeting drive path blocked with FileCancel
        let target_file = dir.join("secret.txt");
        std::fs::write(&target_file, b"hello").unwrap();
        let target_str = target_file.to_string_lossy().into_owned();
        assert!(
            handle_incoming_feature_message_inner(
                &state,
                None,
                &local_tr,
                &local_eng,
                &tunnel_tx,
                SessionMessage::DirListReq {
                    path: format!("{PULL_PREFIX}77:{target_str}"),
                },
            )
            .await
            .is_none()
        );
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::FileCancel {
                transfer_id,
                reason,
            } => {
                assert_eq!(transfer_id, 77);
                assert!(reason.contains("Full drive access"));
            }
            other => panic!("expected FileCancel, got {other:?}"),
        }

        let _ = state.active_session.lock().await.take();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unsolicited_file_offer_to_controller_strictly_confined_even_when_full_drive_true() {
        let mut perms = PermissionProfile::interactive_default();
        perms.full_drive_access = true;
        let (dir, state, local_tr, local_eng, peer_tr, peer_eng, tunnel_tx) =
            setup_loopback_session(true, perms).await;

        let target = dir.join("evil_push.txt");
        let target_str = target.to_string_lossy().into_owned();

        // Malicious Host pushes an unsolicited FileOffer targeting a drive path on Controller
        assert!(
            handle_incoming_feature_message_inner(
                &state,
                None,
                &local_tr,
                &local_eng,
                &tunnel_tx,
                SessionMessage::FileOffer {
                    transfer_id: 99,
                    remote_path: target_str,
                    size: 5,
                    blake3_full: [0x11u8; 32],
                    chunk_size: DEFAULT_CHUNK_SIZE,
                },
            )
            .await
            .is_none()
        );

        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::FileCancel {
                transfer_id,
                reason,
            } => {
                assert_eq!(transfer_id, 99);
                assert!(
                    reason.contains("full drive") || reason.contains("denied") || reason.contains("Permission"),
                    "unexpected cancel reason: {reason}"
                );
            }
            other => panic!("expected FileCancel on unsolicited controller drive push, got {other:?}"),
        }
        assert!(!target.exists());

        let _ = state.active_session.lock().await.take();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn host_full_drive_access_allows_drive_list_and_blake3_transfer_but_blocks_system_and_device_paths() {
        let mut perms = PermissionProfile::interactive_default();
        perms.full_drive_access = true;
        let (dir, state, local_tr, local_eng, peer_tr, peer_eng, tunnel_tx) =
            setup_loopback_session(false, perms).await;

        // 1. __drives__ returns C:\
        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::DirListReq {
                path: DRIVES_ROOT_PATH.into(),
            },
        )
        .await;
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::DirListResp { entries, error, .. } => {
                assert!(error.is_none());
                assert!(entries.iter().any(|e| e.name.eq_ignore_ascii_case("C:\\")));
            }
            other => panic!("expected DirListResp with drives, got {other:?}"),
        }

        // 2. Protected system write target C:\Windows\System32\evil.dll blocked
        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::FileOffer {
                transfer_id: 201,
                remote_path: r"C:\Windows\System32\evil.dll".into(),
                size: 4,
                blake3_full: [0u8; 32],
                chunk_size: DEFAULT_CHUNK_SIZE,
            },
        )
        .await;
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::FileCancel { transfer_id, .. } => assert_eq!(transfer_id, 201),
            other => panic!("expected FileCancel for protected system write, got {other:?}"),
        }

        // 3. Device and traversal paths blocked
        for bad_path in [
            r"\\.\PhysicalDrive0",
            r"C:\Users\..\Windows\win.ini",
            r"C:\temp\CON",
        ] {
            handle_incoming_feature_message_inner(
                &state,
                None,
                &local_tr,
                &local_eng,
                &tunnel_tx,
                SessionMessage::DirListReq {
                    path: bad_path.into(),
                },
            )
            .await;
            match recv_peer_message(&peer_tr, &peer_eng).await {
                SessionMessage::DirListResp { entries, error, .. } => {
                    assert!(entries.is_empty());
                    assert!(error.is_some());
                }
                other => panic!("expected DirListResp error for {bad_path}, got {other:?}"),
            }
        }

        // 4. BLAKE3-verified upload to full-drive temp path succeeds
        let upload_dest = dir.join("uploaded_drive.bin");
        let payload = b"kconnect-full-drive-blake3-verified-payload";
        let full_hash = *blake3::hash(payload).as_bytes();
        let dest_str = upload_dest.to_string_lossy().into_owned();

        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::FileOffer {
                transfer_id: 202,
                remote_path: dest_str,
                size: payload.len() as u64,
                blake3_full: full_hash,
                chunk_size: DEFAULT_CHUNK_SIZE,
            },
        )
        .await;
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::FileResumeReq {
                transfer_id,
                start_offset,
            } => {
                assert_eq!(transfer_id, 202);
                assert_eq!(start_offset, 0);
            }
            other => panic!("expected FileResumeReq, got {other:?}"),
        }

        let chunk_hash = *blake3::hash(payload).as_bytes();
        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::FileChunk {
                transfer_id: 202,
                offset: 0,
                blake3_chunk: chunk_hash,
                data: payload.to_vec(),
            },
        )
        .await;
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::FileAck {
                transfer_id,
                complete,
                verified_ok,
                ..
            } => {
                assert_eq!(transfer_id, 202);
                assert!(complete);
                assert!(verified_ok);
            }
            other => panic!("expected verified FileAck, got {other:?}"),
        }
        assert_eq!(std::fs::read(&upload_dest).unwrap(), payload);

        let _ = state.active_session.lock().await.take();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn live_host_revocation_of_full_drive_access_cancels_oos_transfer_and_sends_file_cancel() {
        let mut perms = PermissionProfile::interactive_default();
        perms.full_drive_access = true;
        let (dir, state, local_tr, local_eng, peer_tr, peer_eng, tunnel_tx) =
            setup_loopback_session(false, perms).await;

        let upload_dest = dir.join("revoked_in_flight.bin");
        let payload = vec![0x5Au8; 1024];
        let full_hash = *blake3::hash(&payload).as_bytes();
        let dest_str = upload_dest.to_string_lossy().into_owned();

        // Start an out-of-sandbox upload on Host
        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::FileOffer {
                transfer_id: 303,
                remote_path: dest_str,
                size: payload.len() as u64,
                blake3_full: full_hash,
                chunk_size: DEFAULT_CHUNK_SIZE,
            },
        )
        .await;
        let _ = recv_peer_message(&peer_tr, &peer_eng).await; // FileResumeReq
        assert!(
            state
                .features
                .out_of_sandbox_transfers
                .lock()
                .await
                .contains(&303)
        );

        // Host revokes full_drive_access live while keeping file_transfer = true
        let mut updated = perms;
        updated.full_drive_access = false;
        crate::commands::apply_host_permission_update_inner(&state, None, updated)
            .await
            .expect("host revokes full_drive_access");

        // Peer receives FileCancel for transfer 303 AND updated PermissionGranted
        let msg1 = recv_peer_message(&peer_tr, &peer_eng).await;
        assert!(
            matches!(msg1, SessionMessage::FileCancel { transfer_id: 303, .. }),
            "expected FileCancel for out-of-sandbox transfer 303, got {msg1:?}"
        );

        let item = state
            .features
            .transfers
            .lock()
            .await
            .get(&303)
            .cloned()
            .expect("transfer item exists");
        assert_eq!(item.status, "cancelled");
        assert!(
            !state
                .features
                .out_of_sandbox_transfers
                .lock()
                .await
                .contains(&303)
        );

        // Also check PermissionGranted frame was pushed
        let grant_frame = tokio::time::timeout(Duration::from_secs(2), peer_tr.recv_frame())
            .await
            .unwrap()
            .unwrap();
        let grant_ev = crate::state::process_incoming_frame_lockfree(&peer_tr, &peer_eng, grant_frame)
            .await
            .unwrap();
        assert!(matches!(
            grant_ev,
            Some(kconnect_core::SessionEvent::PermissionGranted(p)) if p.file_transfer && !p.full_drive_access
        ));

        let _ = state.active_session.lock().await.take();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn host_live_enables_full_drive_access_and_controller_browses_drives_and_subfolders() {
        let mut initial_perms = PermissionProfile::interactive_default();
        initial_perms.file_transfer = true;
        initial_perms.full_drive_access = false;
        let (dir, state, local_tr, local_eng, peer_tr, peer_eng, tunnel_tx) =
            setup_loopback_session(false, initial_perms).await;

        let sub_dir = dir.join("drive_browse_sub");
        std::fs::create_dir_all(&sub_dir).expect("create subfolder");
        std::fs::write(sub_dir.join("hello.txt"), b"ok").expect("create test file");

        // 1. Initially full_drive_access = false -> DirListReq("__drives__") must be rejected
        let rem = handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::DirListReq {
                path: DRIVES_ROOT_PATH.into(),
            },
        )
        .await;
        assert!(rem.is_none());
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::DirListResp { entries, error, .. } => {
                assert!(entries.is_empty());
                assert!(error.is_some());
            }
            other => panic!("expected DirListResp error when disabled, got {other:?}"),
        }

        // 2. Host live-enables full_drive_access = true
        let mut updated = initial_perms;
        updated.full_drive_access = true;
        crate::commands::apply_host_permission_update_inner(&state, None, updated)
            .await
            .expect("host enables full_drive_access");

        // 3. Controller receives updated PermissionGranted with full_drive_access = true
        let grant_frame = tokio::time::timeout(Duration::from_secs(2), peer_tr.recv_frame())
            .await
            .unwrap()
            .unwrap();
        let grant_ev =
            crate::state::process_incoming_frame_lockfree(&peer_tr, &peer_eng, grant_frame)
                .await
                .unwrap();
        assert!(matches!(
            grant_ev,
            Some(kconnect_core::SessionEvent::PermissionGranted(p))
                if p.file_transfer && p.full_drive_access
        ));

        // 4. Controller lists "__drives__" -> non-empty Windows logical drives
        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::DirListReq {
                path: DRIVES_ROOT_PATH.into(),
            },
        )
        .await;
        let first_drive = match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::DirListResp {
                path,
                entries,
                error,
            } => {
                assert_eq!(path, DRIVES_ROOT_PATH);
                assert!(error.is_none(), "unexpected drives error: {error:?}");
                assert!(!entries.is_empty(), "expected at least one logical drive");
                entries[0].name.clone()
            }
            other => panic!("expected DirListResp for __drives__, got {other:?}"),
        };

        // 5. Controller opens first drive root (e.g. C:\)
        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::DirListReq {
                path: first_drive.clone(),
            },
        )
        .await;
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::DirListResp { entries, error, .. } => {
                assert!(error.is_none(), "unexpected drive root error: {error:?}");
                assert!(!entries.is_empty(), "expected non-empty entries on {first_drive}");
            }
            other => panic!("expected DirListResp for {first_drive}, got {other:?}"),
        }

        // 6. Controller browses a real subfolder on disk
        let sub_path = sub_dir.to_string_lossy().into_owned();
        handle_incoming_feature_message_inner(
            &state,
            None,
            &local_tr,
            &local_eng,
            &tunnel_tx,
            SessionMessage::DirListReq {
                path: sub_path.clone(),
            },
        )
        .await;
        match recv_peer_message(&peer_tr, &peer_eng).await {
            SessionMessage::DirListResp { entries, error, .. } => {
                assert!(error.is_none(), "unexpected subfolder error: {error:?}");
                assert!(
                    entries.iter().any(|e| e.name == "hello.txt" && !e.is_dir),
                    "expected hello.txt inside {sub_path}, got {entries:?}"
                );
            }
            other => panic!("expected DirListResp for {sub_path}, got {other:?}"),
        }

        let _ = state.active_session.lock().await.take();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
