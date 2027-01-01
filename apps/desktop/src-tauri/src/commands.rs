use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use getrandom::SysRng;
use kconnect_core::{
    AddressBookEntry, AppSettings, LanDirectLink, SessionEngine, SessionEvent, SessionTransport,
};
use kconnect_crypto::UnattendedVerifier;
use kconnect_proto::{DeviceId, PermissionProfile, ServerMode, SessionMessage};
use rand_core::{TryRng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State, ipc};
use tokio::sync::Mutex;

use crate::ipc_client::{ServiceStatusDto, query_service_status, try_start_service};
use crate::state::{
    AddressBookEntryDto, DesktopAppState, InputEventDto, InviteQrDto, LanPeerDto,
    LocalDeskInfoDto, ServerProfileDto, ServerTestResultDto, SessionStateDto,
    TofuKeyChangedPayload, activate_session_runtime, address_book_to_dto,
    bring_main_window_to_front, build_qr_svg, decode_spk_b64u, format_transport_kind,
    hex_decode_32, hex_encode, initiate_wan_session_transport, lan_peer_to_dto, parse_mac_str,
    release_main_window_topmost, send_encrypted_message, server_to_dto,
};
use crate::state::DEFAULT_DIRECT_LISTEN_PORT;

#[derive(Debug, Clone, Deserialize)]
pub struct AddServerManualArgs {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub spk_b64u: String,
    pub mode: String,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertContactArgs {
    pub device_id: String,
    pub identity_fp_hex: Option<String>,
    pub label: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub mac_address: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConnectToPeerArgs {
    pub target: String,
    pub unattended_password: Option<String>,
    pub view_only: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectResultDto {
    pub status: String,
    pub state: SessionStateDto,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RespondIncomingArgs {
    pub accept: bool,
    pub granted: Option<PermissionProfile>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SafetyNumberDto {
    pub peer_device_id: String,
    pub peer_fp_hex: String,
    pub safety_number: String,
    pub trusted_in_address_book: bool,
}

#[tauri::command]
pub async fn get_local_desk_info(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<LocalDeskInfoDto, String> {
    Ok(state.local_desk_info().await)
}

#[tauri::command]
pub async fn set_display_name(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    display_name: String,
) -> Result<LocalDeskInfoDto, String> {
    let trimmed = display_name.trim().to_string();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Display name must be between 1 and 64 characters.".into());
    }
    let (lan_enabled, listen_port) = {
        let mut guard = state.settings.lock().await;
        let mut updated = guard.get().clone();
        updated.display_name = trimmed.clone();
        guard.update(updated.clone()).map_err(|e| e.to_string())?;
        (
            updated.lan_discovery_enabled,
            state.direct_listen_port.load(Ordering::Relaxed),
        )
    };
    if lan_enabled {
        state
            .restart_lan_discovery(&trimmed, listen_port, app)
            .await;
    }
    Ok(state.local_desk_info().await)
}

#[tauri::command]
pub async fn set_unattended_password(
    state: State<'_, Arc<DesktopAppState>>,
    password: Option<String>,
    enabled: bool,
) -> Result<LocalDeskInfoDto, String> {
    if let Some(pw) = password {
        let clean = pw.trim();
        if clean.len() < 8 {
            return Err("Unattended access password must be at least 8 characters.".into());
        }
        let verifier = UnattendedVerifier::from_password(clean).map_err(|e| e.to_string())?;
        let raw = verifier.to_bytes();
        state
            .keystore
            .store("unattended_verifier", raw.as_ref())
            .map_err(|e| e.to_string())?;
        crate::ipc_client::try_sync_unattended_password(clean);
        *state.unattended_verifier.lock().await = Some(verifier);
    } else if !enabled && state.unattended_verifier.lock().await.is_none() {
        // Disabling without configuring is a no-op
    }

    {
        let mut guard = state.settings.lock().await;
        let mut updated = guard.get().clone();
        updated.unattended_enabled = enabled;
        guard.update(updated).map_err(|e| e.to_string())?;
    }

    Ok(state.local_desk_info().await)
}

#[tauri::command]
pub async fn list_servers(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<Vec<ServerProfileDto>, String> {
    let srv = state.servers.lock().await;
    let active_id = srv.active_id().map(str::to_string);
    Ok(srv
        .list()
        .iter()
        .map(|p| server_to_dto(p, active_id.as_deref()))
        .collect())
}

#[tauri::command]
pub async fn get_server_status(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<crate::state::ServerConnectionStatusDto, String> {
    Ok(state.server_status.lock().await.clone())
}

#[tauri::command]
pub async fn add_server_from_uri(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    uri: String,
) -> Result<ServerProfileDto, String> {
    let (dto, should_restart) = {
        let mut srv = state.servers.lock().await;
        let was_empty = srv.active_id().is_none();
        let added = srv
            .add_from_invite_uri(uri.trim(), &*state.keystore)
            .map_err(|e| e.to_string())?;
        let active_id = srv.active_id().map(str::to_string);
        let is_active = active_id.as_deref() == Some(added.id.as_str());
        (server_to_dto(&added, active_id.as_deref()), was_empty || is_active)
    };
    if should_restart {
        state.restart_signaling_daemon(app).await;
    }
    Ok(dto)
}

#[tauri::command]
pub async fn add_server_manual(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    args: AddServerManualArgs,
) -> Result<ServerProfileDto, String> {
    let spk = decode_spk_b64u(&args.spk_b64u)?;
    let mode = match args.mode.trim().to_ascii_lowercase().as_str() {
        "private" => ServerMode::Private,
        "open" => ServerMode::Open,
        _ => return Err("Server mode must be 'private' or 'open'.".into()),
    };
    let (dto, should_restart) = {
        let mut srv = state.servers.lock().await;
        let was_empty = srv.active_id().is_none();
        let added = srv
            .add_manual(
                args.name,
                args.host,
                args.port,
                spk,
                mode,
                args.token.as_deref(),
                &*state.keystore,
            )
            .map_err(|e| e.to_string())?;
        let active_id = srv.active_id().map(str::to_string);
        let is_active = active_id.as_deref() == Some(added.id.as_str());
        (server_to_dto(&added, active_id.as_deref()), was_empty || is_active)
    };
    if should_restart {
        state.restart_signaling_daemon(app).await;
    }
    Ok(dto)
}

#[tauri::command]
pub async fn remove_server(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    server_id: String,
) -> Result<bool, String> {
    let (removed, was_active) = {
        let mut srv = state.servers.lock().await;
        let was_active = srv.active_id() == Some(server_id.as_str());
        let rem = srv
            .remove(&server_id, &*state.keystore)
            .map_err(|e| e.to_string())?;
        (rem, was_active)
    };
    if removed && was_active {
        state.restart_signaling_daemon(app).await;
    }
    Ok(removed)
}

#[tauri::command]
pub async fn set_active_server(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    server_id: String,
) -> Result<Vec<ServerProfileDto>, String> {
    {
        let mut srv = state.servers.lock().await;
        srv.set_active(&server_id).map_err(|e| e.to_string())?;
    }
    state.restart_signaling_daemon(app).await;
    list_servers(state).await
}

#[tauri::command]
pub async fn test_server_connection(
    state: State<'_, Arc<DesktopAppState>>,
    server_id: String,
) -> Result<ServerTestResultDto, String> {
    state
        .test_server(&server_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn generate_invite_qr(
    state: State<'_, Arc<DesktopAppState>>,
    server_id: String,
    include_token: Option<bool>,
) -> Result<InviteQrDto, String> {
    let uri = {
        let srv = state.servers.lock().await;
        let profile = srv
            .get(&server_id)
            .ok_or_else(|| "Server profile not found.".to_string())?;
        let token = if include_token.unwrap_or(true) {
            srv.load_token(&server_id, &*state.keystore)
                .map_err(|e| e.to_string())?
                .map(|z| z.to_string())
        } else {
            None
        };
        profile
            .to_invite_uri(token)
            .map_err(|e| e.to_string())?
            .to_uri_string()
            .map_err(|e| e.to_string())?
    };
    let svg = build_qr_svg(&uri)?;
    Ok(InviteQrDto { uri, svg })
}

#[tauri::command]
pub async fn list_lan_peers(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<Vec<LanPeerDto>, String> {
    let guard = state.lan_service.lock().await;
    if let Some(svc) = guard.as_ref() {
        Ok(svc.peers().into_iter().map(lan_peer_to_dto).collect())
    } else {
        Ok(state
            .lan_cache
            .list()
            .into_iter()
            .map(lan_peer_to_dto)
            .collect())
    }
}

#[tauri::command]
pub async fn list_address_book(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<Vec<AddressBookEntryDto>, String> {
    let ab = state.address_book.lock().await;
    Ok(ab.list().iter().map(address_book_to_dto).collect())
}

#[tauri::command]
pub async fn upsert_contact(
    state: State<'_, Arc<DesktopAppState>>,
    args: UpsertContactArgs,
) -> Result<AddressBookEntryDto, String> {
    let device_id = DeviceId::from_display_str(&args.device_id).map_err(|e| e.to_string())?;
    let identity_fp = match args.identity_fp_hex.as_deref().map(str::trim) {
        Some(h) if !h.is_empty() => Some(hex_decode_32(h)?),
        _ => {
            let ab = state.address_book.lock().await;
            ab.expected_fp(device_id)
        }
    };
    let mac_address = match args.mac_address.as_deref().map(str::trim) {
        Some(m) if !m.is_empty() => Some(parse_mac_str(m)?),
        _ => None,
    };
    let existing_last = {
        let ab = state.address_book.lock().await;
        ab.get(device_id).and_then(|e| e.last_connected_unix_ms)
    };
    let entry = AddressBookEntry {
        device_id,
        identity_fp,
        label: if args.label.trim().is_empty() {
            device_id.formatted()
        } else {
            args.label.trim().to_string()
        },
        tags: args
            .tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        favorite: args.favorite,
        mac_address,
        notes: args.notes.filter(|n| !n.trim().is_empty()),
        last_connected_unix_ms: existing_last,
    };
    let dto = address_book_to_dto(&entry);
    let mut ab = state.address_book.lock().await;
    ab.upsert(entry).map_err(|e| e.to_string())?;
    Ok(dto)
}

#[tauri::command]
pub async fn delete_contact(
    state: State<'_, Arc<DesktopAppState>>,
    device_id: String,
) -> Result<bool, String> {
    let dev = DeviceId::from_display_str(&device_id).map_err(|e| e.to_string())?;
    let mut ab = state.address_book.lock().await;
    ab.delete(dev).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_session_state(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<SessionStateDto, String> {
    Ok(state.session_state_dto().await)
}

struct ConnectProgressGuard<'a>(&'a AtomicBool);

impl Drop for ConnectProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub async fn connect_to_peer(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    args: ConnectToPeerArgs,
) -> Result<ConnectResultDto, String> {
    if state.active_session.lock().await.is_some()
        || state.pending_incoming.lock().await.is_some()
        || state.pending_tofu.lock().await.is_some()
    {
        return Err("A session or verification prompt is already active. Resolve or disconnect first.".into());
    }

    if state
        .connect_in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Another connection attempt is already in progress.".into());
    }
    let _connect_guard = ConnectProgressGuard(&state.connect_in_progress);

    let raw = args.target.trim();
    if raw.is_empty() {
        return Err("Enter a 9-digit Device ID or host:port to connect.".into());
    }
    if raw.starts_with("kconnect://") {
        return Err(
            "That looks like a server invite URI. Import it in the Servers tab to add a self-hosted relay."
                .into(),
        );
    }

    // Parse target formats:
    // 1) "123 456 789@192.168.1.50:7446"
    // 2) "192.168.1.50:7446" or "192.168.1.50"
    // 3) "123 456 789" / "123456789"
    let (target_device_id, direct_addr_opt): (DeviceId, Option<SocketAddr>) =
        if let Some((dev_part, addr_part)) = raw.split_once('@') {
            let dev = DeviceId::from_display_str(dev_part).map_err(|e| e.to_string())?;
            let sa = parse_socket_addr_with_default_port(addr_part, DEFAULT_DIRECT_LISTEN_PORT)?;
            (dev, Some(sa))
        } else if raw.contains('.') || raw.contains(':') {
            let sa = parse_socket_addr_with_default_port(raw, DEFAULT_DIRECT_LISTEN_PORT)?;
            let lan_peers = list_lan_peers(state.clone()).await?;
            let matched_dev = if let Some(found) = lan_peers
                .iter()
                .find(|p| p.addr.parse::<SocketAddr>().ok().is_some_and(|a| a.ip() == sa.ip()))
            {
                DeviceId::from_display_str(&found.device_id).map_err(|e| e.to_string())?
            } else if sa.ip().is_loopback() && sa.port() == state.direct_listen_port.load(Ordering::Relaxed) {
                state.identity.device_id()
            } else {
                return Err(
                    "For direct IP connections without LAN discovery, specify <DeviceID>@<ip:port> so Hybrid PQC can verify the peer's identity."
                        .into(),
                );
            };
            (matched_dev, Some(sa))
        } else {
            let dev = DeviceId::from_display_str(raw).map_err(|e| e.to_string())?;
            let lan_peers = list_lan_peers(state.clone()).await?;
            let found_addr = lan_peers
                .iter()
                .find(|p| p.device_id == dev.formatted())
                .and_then(|p| p.addr.parse::<SocketAddr>().ok());
            (dev, found_addr)
        };

    let mut session_id = [0u8; 16];
    UnwrapErr(SysRng)
        .try_fill_bytes(&mut session_id)
        .map_err(|_| "OS RNG failed".to_string())?;

    let mut stopped_signaling = false;
    let _ = app.emit(
        "kconnect://session-state",
        SessionStateDto {
            state: "connecting_server".to_string(),
            is_controller: true,
            peer_device_id: Some(target_device_id.formatted()),
            detail: None,
            ..Default::default()
        },
    );
    let transport = if let Some(addr) = direct_addr_opt {
        let link = LanDirectLink::connect(addr, Duration::from_secs(4))
            .await
            .map_err(|e| format!("LAN direct connect to {addr} failed: {e}"))?;
        SessionTransport::LanDirect(Arc::new(link))
    } else {
        stopped_signaling = true;
        match initiate_wan_session_transport(&state, target_device_id, session_id).await {
            Ok(t) => t,
            Err(e) => {
                state.ensure_signaling_daemon(app.clone()).await;
                return Err(e);
            }
        }
    };

    let expected_fp = {
        let ab = state.address_book.lock().await;
        ab.expected_fp(target_device_id)
    };
    let ciphers = {
        let s = state.settings.lock().await;
        s.get().preferred_ciphers.clone()
    };

    let mut engine = SessionEngine::new();
    let events = match engine
        .run_initiator_handshake(
            &transport,
            &state.identity,
            session_id,
            target_device_id,
            ciphers,
            expected_fp,
            args.unattended_password.as_deref(),
        )
        .await
    {
        Ok(evs) => evs,
        Err(e) => {
            if stopped_signaling {
                state.ensure_signaling_daemon(app.clone()).await;
            }
            return Err(e.to_string());
        }
    };

    for ev in events {
        if let SessionEvent::TofuKeyChangedAlert {
            peer_device_id,
            expected_fp,
            actual_fp,
            safety_number,
        } = ev
        {
            let mut requested = PermissionProfile::interactive_default();
            if args.view_only.unwrap_or(false) {
                requested.view_only = true;
                requested.mouse_keyboard = false;
            }
            let payload = TofuKeyChangedPayload {
                session_id_hex: hex_encode(&session_id),
                peer_device_id: peer_device_id.formatted(),
                expected_fp_hex: hex_encode(&expected_fp),
                actual_fp_hex: hex_encode(&actual_fp),
                safety_number: safety_number.clone(),
                is_incoming: false,
            };
            *state.pending_tofu.lock().await = Some(crate::state::PendingTofuSession {
                session_id,
                is_incoming: false,
                peer_device_id,
                expected_fp,
                actual_fp,
                safety_number,
                transport_kind: transport.kind(),
                requested,
                transport,
                engine: Arc::new(Mutex::new(engine)),
            });
            let _ = app.emit("kconnect://tofu-key-changed", payload);
            state.emit_session_state(&app).await;
            return Ok(ConnectResultDto {
                status: "tofu_blocked".to_string(),
                state: state.session_state_dto().await,
            });
        }
    }

    let peer_fp = engine.peer_fp().unwrap_or([0u8; 32]);
    let safety_number = engine.safety_number().unwrap_or_default().to_string();

    let mut requested = PermissionProfile::interactive_default();
    if args.view_only.unwrap_or(false) {
        requested.view_only = true;
        requested.mouse_keyboard = false;
    }

    let res = complete_initiator_grant_flow(
        Arc::clone(&state),
        app.clone(),
        session_id,
        target_device_id,
        peer_fp,
        safety_number,
        transport,
        engine,
        requested,
    )
    .await;

    if res.is_err() && stopped_signaling {
        state.ensure_signaling_daemon(app).await;
    }
    res
}

#[allow(clippy::too_many_arguments)]
async fn complete_initiator_grant_flow(
    state: Arc<DesktopAppState>,
    app: AppHandle,
    session_id: [u8; 16],
    target_device_id: DeviceId,
    peer_fp: [u8; 32],
    safety_number: String,
    transport: SessionTransport,
    mut engine: SessionEngine,
    requested: PermissionProfile,
) -> Result<ConnectResultDto, String> {
    // Only send PermissionRequest if host hasn't already sent PermissionGrant (unattended)
    let _ = app.emit(
        "kconnect://session-state",
        SessionStateDto {
            state: "awaiting_approval".to_string(),
            session_id_hex: Some(hex_encode(&session_id)),
            is_controller: true,
            peer_device_id: Some(target_device_id.formatted()),
            transport_kind: Some(format_transport_kind(transport.kind()).to_string()),
            detail: None,
            ..Default::default()
        },
    );
    let _ = engine
        .send_message(&transport, &SessionMessage::PermissionRequest { requested })
        .await;

    let granted = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            let frame = transport.recv_frame().await.map_err(|e| e.to_string())?;
            match engine
                .handle_incoming_frame(&transport, frame)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(SessionEvent::PermissionGranted(g)) => return Ok(g),
                Some(SessionEvent::PermissionRejected(reason)) => {
                    return Err(format!("Remote host declined session: {reason}"));
                }
                Some(SessionEvent::Disconnected(reason)) => {
                    return Err(format!("Disconnected before approval: {reason}"));
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| "Timed out waiting for remote host approval.".to_string())??;

    // Pin first-seen peer fingerprint in address book if not yet present
    {
        let mut ab = state.address_book.lock().await;
        if ab.expected_fp(target_device_id).is_none() {
            let _ = ab.pin_identity_fp(target_device_id, peer_fp, None);
        }
    }

    let engine_arc = Arc::new(Mutex::new(engine));
    activate_session_runtime(
        Arc::clone(&state),
        app,
        session_id,
        true,
        target_device_id,
        peer_fp,
        safety_number,
        transport,
        engine_arc,
        granted,
    )
    .await;

    Ok(ConnectResultDto {
        status: "active".to_string(),
        state: state.session_state_dto().await,
    })
}

#[tauri::command]
pub async fn respond_incoming_session(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    args: RespondIncomingArgs,
) -> Result<SessionStateDto, String> {
    release_main_window_topmost(&app);
    let pending = state
        .pending_incoming
        .lock()
        .await
        .take()
        .ok_or_else(|| "No pending incoming session request.".to_string())?;

    if !args.accept {
        let mut eng = pending.engine.lock().await;
        let _ = eng
            .reject_permissions(
                &pending.transport,
                args.reason.unwrap_or_else(|| "Declined by user".to_string()),
            )
            .await;
        state.emit_session_state(&app).await;
        return Ok(state.session_state_dto().await);
    }

    let granted = normalize_permissions(args.granted.unwrap_or(pending.requested));
    {
        let mut eng = pending.engine.lock().await;
        eng.grant_permissions(&pending.transport, granted)
            .await
            .map_err(|e| e.to_string())?;
    }

    // Pin first-seen caller fingerprint in address book if new
    {
        let mut ab = state.address_book.lock().await;
        if ab.expected_fp(pending.peer_device_id).is_none() {
            let _ = ab.pin_identity_fp(pending.peer_device_id, pending.peer_fp, None);
        }
    }

    activate_session_runtime(
        Arc::clone(&state),
        app,
        pending.session_id,
        false,
        pending.peer_device_id,
        pending.peer_fp,
        pending.safety_number,
        pending.transport,
        pending.engine,
        granted,
    )
    .await;

    Ok(state.session_state_dto().await)
}

#[tauri::command]
pub async fn disconnect_session(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
) -> Result<SessionStateDto, String> {
    if let Some(pending_tofu) = state.pending_tofu.lock().await.take() {
        let mut eng = pending_tofu.engine.lock().await;
        let _ = eng
            .send_message(
                &pending_tofu.transport,
                &SessionMessage::Disconnect {
                    reason: "Rejected due to TOFU key change".into(),
                },
            )
            .await;
    }

    if let Some(pending) = state.pending_incoming.lock().await.take() {
        let mut eng = pending.engine.lock().await;
        let _ = eng
            .reject_permissions(&pending.transport, "Cancelled".into())
            .await;
    }

    if let Some(active) = state.active_session.lock().await.take() {
        let _ = send_encrypted_message(
            &active.transport,
            &active.engine,
            &SessionMessage::Disconnect {
                reason: "Session closed by user".into(),
            },
        )
        .await;
        let _ = active.shutdown_tx.send(true);
    }

    state.emit_session_state(&app).await;
    state.ensure_signaling_daemon(app).await;
    Ok(state.session_state_dto().await)
}

#[tauri::command]
pub async fn get_safety_number(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<SafetyNumberDto, String> {
    if let Some(active) = state.active_session.lock().await.as_ref() {
        let ab = state.address_book.lock().await;
        let trusted = ab
            .expected_fp(active.peer_device_id)
            .is_some_and(|fp| fp == active.peer_fp);
        return Ok(SafetyNumberDto {
            peer_device_id: active.peer_device_id.formatted(),
            peer_fp_hex: hex_encode(&active.peer_fp),
            safety_number: active.safety_number.clone(),
            trusted_in_address_book: trusted,
        });
    }
    if let Some(tofu) = state.pending_tofu.lock().await.as_ref() {
        return Ok(SafetyNumberDto {
            peer_device_id: tofu.peer_device_id.formatted(),
            peer_fp_hex: hex_encode(&tofu.actual_fp),
            safety_number: tofu.safety_number.clone(),
            trusted_in_address_book: false,
        });
    }
    Err("No active session for Safety Number inspection.".into())
}

#[tauri::command]
pub async fn mark_peer_trusted(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
) -> Result<SessionStateDto, String> {
    if let Some(pending) = state.pending_tofu.lock().await.take() {
        {
            let mut ab = state.address_book.lock().await;
            ab.pin_identity_fp(pending.peer_device_id, pending.actual_fp, None)
                .map_err(|e| e.to_string())?;
        }
        if pending.is_incoming {
            {
                let mut eng = pending.engine.lock().await;
                eng.override_tofu_block_ready().map_err(|e| e.to_string())?;
            }
            *state.pending_incoming.lock().await = Some(crate::state::PendingIncomingSession {
                session_id: pending.session_id,
                peer_device_id: pending.peer_device_id,
                peer_fp: pending.actual_fp,
                safety_number: pending.safety_number.clone(),
                transport_kind: pending.transport_kind,
                requested: pending.requested,
                transport: pending.transport,
                engine: pending.engine,
            });
            let _ = app.emit(
                "kconnect://incoming-session",
                crate::state::IncomingSessionPayload {
                    session_id_hex: hex_encode(&pending.session_id),
                    peer_device_id: pending.peer_device_id.formatted(),
                    peer_fp_hex: hex_encode(&pending.actual_fp),
                    safety_number: pending.safety_number,
                    transport_kind: format_transport_kind(pending.transport_kind).to_string(),
                    requested: pending.requested,
                },
            );
            bring_main_window_to_front(&app);
            state.emit_session_state(&app).await;
            return Ok(state.session_state_dto().await);
        } else {
            let mut eng = Arc::try_unwrap(pending.engine)
                .map_err(|_| "Engine still borrowed".to_string())?
                .into_inner();
            eng.override_tofu_block_and_send_finish(&pending.transport)
                .await
                .map_err(|e| e.to_string())?;
            let res = complete_initiator_grant_flow(
                Arc::clone(&state),
                app.clone(),
                pending.session_id,
                pending.peer_device_id,
                pending.actual_fp,
                pending.safety_number,
                pending.transport,
                eng,
                pending.requested,
            )
            .await;
            if res.is_err() {
                state.ensure_signaling_daemon(app).await;
            }
            return Ok(res?.state);
        }
    }

    if let Some(active) = state.active_session.lock().await.as_ref() {
        let mut ab = state.address_book.lock().await;
        ab.pin_identity_fp(active.peer_device_id, active.peer_fp, None)
            .map_err(|e| e.to_string())?;
        return Ok(state.session_state_dto().await);
    }

    Err("No active or blocked peer to trust.".into())
}

pub fn normalize_permissions(mut permissions: PermissionProfile) -> PermissionProfile {
    if permissions.view_only {
        permissions.mouse_keyboard = false;
    } else if !permissions.mouse_keyboard {
        permissions.view_only = true;
    }
    if !permissions.file_transfer {
        permissions.full_drive_access = false;
    }
    permissions
}

pub(crate) async fn apply_host_permission_update_inner(
    state: &DesktopAppState,
    app: Option<&AppHandle>,
    raw_permissions: PermissionProfile,
) -> Result<SessionStateDto, String> {
    let permissions = normalize_permissions(raw_permissions);
    let (transport, engine, input_revoked, tunnels_revoked, files_revoked, full_drive_revoked) = {
        let mut guard = state.active_session.lock().await;
        let active = guard
            .as_mut()
            .ok_or_else(|| "No active session.".to_string())?;
        if active.is_controller {
            return Err("Only the remote host can modify session permissions.".into());
        }

        let prev_full_drive = active.permissions.full_drive_access;
        active.permissions = permissions;
        active.view_only = permissions.view_only;
        active.audio_enabled = permissions.audio;
        active.privacy_mode = permissions.privacy_screen;

        if let Some(tx) = active.permission_tx.as_ref() {
            let _ = tx.send(permissions);
        }

        #[cfg(windows)]
        if let Some(holder) = active.privacy_holder.as_ref()
            && let Ok(mut pg) = holder.lock()
            && let Some(pc) = pg.as_mut()
        {
            use kconnect_core::PrivacyController as _;
            let _ = pc.set_privacy_screen(permissions.privacy_screen);
        }

        (
            active.transport.clone(),
            Arc::clone(&active.engine),
            !permissions.mouse_keyboard || permissions.view_only,
            !permissions.tcp_tunnel || permissions.view_only,
            !permissions.file_transfer,
            prev_full_drive && !permissions.full_drive_access,
        )
    };

    if input_revoked {
        #[cfg(windows)]
        {
            use kconnect_core::InputInjector as _;
            let _ = crate::ipc_client::try_inject_elevated_input(&SessionMessage::ReleaseAllKeys);
            let _ = kconnect_win_media::WinInputInjector::new().release_all_keys();
        }
    }

    if tunnels_revoked {
        if let Some(ah) = app {
            state.features.close_all_tunnels(state, ah).await;
        } else {
            let allow_priv = state.settings.lock().await.get().allow_private_tunnel_targets;
            *state.tunnels.lock().await = kconnect_core::TcpTunnelManager::new(allow_priv);
        }
    }

    if files_revoked {
        let cancelled_ids = state.features.cancel_all_transfers_opt(state, app).await;
        for tid in cancelled_ids {
            let _ = send_encrypted_message(
                &transport,
                &engine,
                &SessionMessage::FileCancel {
                    transfer_id: tid,
                    reason: "File transfer permission revoked".into(),
                },
            )
            .await;
        }
    } else if full_drive_revoked {
        state
            .features
            .cancel_out_of_sandbox_transfers(state, app, &transport, &engine)
            .await;
    }

    let frames = {
        let mut eng = engine.lock().await;
        eng.prepare_permission_grant(permissions)
            .map_err(|e| e.to_string())?
    };

    for (kind, payload, ch) in frames {
        transport
            .send_frame(kind, &payload, ch)
            .await
            .map_err(|e| e.to_string())?;
    }

    if let Some(ah) = app {
        state.emit_session_state(ah).await;
    }
    Ok(state.session_state_dto().await)
}

#[tauri::command]
pub async fn select_monitor(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    monitor_id: u32,
) -> Result<SessionStateDto, String> {
    let (transport, engine, is_controller, force_idr) = {
        let mut guard = state.active_session.lock().await;
        let active = guard
            .as_mut()
            .ok_or_else(|| "No active session.".to_string())?;
        if !active.permissions.view_screen {
            return Err("Screen viewing permission was not granted for this session.".into());
        }
        active.selected_monitor_id = monitor_id;
        (
            active.transport.clone(),
            Arc::clone(&active.engine),
            active.is_controller,
            Arc::clone(&active.force_idr),
        )
    };
    if is_controller {
        send_encrypted_message(
            &transport,
            &engine,
            &SessionMessage::SelectMonitor { monitor_id },
        )
        .await
        .map_err(|e| e.to_string())?;
    } else {
        force_idr.store(true, Ordering::Relaxed);
    }
    state.emit_session_state(&app).await;
    Ok(state.session_state_dto().await)
}

#[tauri::command]
pub async fn update_session_permissions(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    permissions: PermissionProfile,
) -> Result<SessionStateDto, String> {
    apply_host_permission_update_inner(&state, Some(&app), permissions).await
}

#[tauri::command]
pub async fn toggle_view_only(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    view_only: bool,
) -> Result<SessionStateDto, String> {
    let mut perms = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active session.".to_string())?;
        if active.is_controller {
            return Err("Only the remote host can modify session permissions.".into());
        }
        active.permissions
    };
    perms.view_only = view_only;
    perms.mouse_keyboard = !view_only;
    apply_host_permission_update_inner(&state, Some(&app), perms).await
}

#[tauri::command]
pub async fn toggle_audio(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    enabled: bool,
) -> Result<SessionStateDto, String> {
    let mut perms = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active session.".to_string())?;
        if active.is_controller {
            return Err("Only the remote host can modify session permissions.".into());
        }
        active.permissions
    };
    perms.audio = enabled;
    apply_host_permission_update_inner(&state, Some(&app), perms).await
}

#[tauri::command]
pub async fn toggle_privacy_mode(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    enabled: bool,
) -> Result<SessionStateDto, String> {
    let mut perms = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active session.".to_string())?;
        if active.is_controller {
            return Err("Only the remote host can modify session permissions.".into());
        }
        active.permissions
    };
    perms.privacy_screen = enabled;
    apply_host_permission_update_inner(&state, Some(&app), perms).await
}

#[tauri::command]
pub async fn request_keyframe(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<(), String> {
    let (transport, engine, is_controller, monitor_id, force_idr) = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active session.".to_string())?;
        if !active.permissions.view_screen {
            return Err("Screen viewing permission was not granted for this session.".into());
        }
        (
            active.transport.clone(),
            Arc::clone(&active.engine),
            active.is_controller,
            active.selected_monitor_id,
            Arc::clone(&active.force_idr),
        )
    };
    if is_controller {
        send_encrypted_message(
            &transport,
            &engine,
            &SessionMessage::RequestKeyframe { monitor_id },
        )
        .await
        .map_err(|e| e.to_string())?;
    } else {
        force_idr.store(true, Ordering::Relaxed);
    }
    Ok(())
}

#[tauri::command]
pub async fn set_keyboard_grab(
    state: State<'_, Arc<DesktopAppState>>,
    active: bool,
    resume_from_escape: Option<bool>,
) -> Result<bool, String> {
    if !active {
        state.viewport_grab_wanted.store(false, Ordering::Release);
        #[cfg(windows)]
        return Ok(kconnect_win_media::set_keyboard_grab_enabled(false));
        #[cfg(not(windows))]
        return Ok(false);
    }
    let allowed = {
        let guard = state.active_session.lock().await;
        guard
            .as_ref()
            .is_some_and(|a| a.is_controller && a.permissions.mouse_keyboard && !a.view_only)
    };
    state.viewport_grab_wanted.store(allowed, Ordering::Release);
    #[cfg(windows)]
    {
        let should_enable = allowed && kconnect_win_media::is_target_window_active();
        let enabled = kconnect_win_media::set_keyboard_grab_enabled_with_resume(
            should_enable,
            resume_from_escape.unwrap_or(false),
        );
        if kconnect_win_media::is_keyboard_grab_escape_paused() {
            state.viewport_grab_wanted.store(false, Ordering::Release);
        }
        Ok(enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = resume_from_escape;
        Ok(false)
    }
}

#[tauri::command]
pub async fn send_input_event(
    state: State<'_, Arc<DesktopAppState>>,
    event: InputEventDto,
) -> Result<(), String> {
    let (transport, engine, can_input) = {
        let guard = state.active_session.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "No active session.".to_string())?;
        let allowed = active.permissions.mouse_keyboard && !active.view_only;
        (
            active.transport.clone(),
            Arc::clone(&active.engine),
            allowed,
        )
    };
    if !can_input {
        return Ok(());
    }

    let msg = match event {
        InputEventDto::MouseMove {
            x_norm,
            y_norm,
            monitor_id,
        } => SessionMessage::MouseMove {
            x_norm,
            y_norm,
            monitor_id,
        },
        InputEventDto::MouseButton { button, pressed } => {
            SessionMessage::MouseButton { button, pressed }
        }
        InputEventDto::MouseWheel { delta_x, delta_y } => {
            SessionMessage::MouseWheel { delta_x, delta_y }
        }
        InputEventDto::KeyEvent {
            scan_code,
            vk_code,
            extended,
            pressed,
        } => SessionMessage::KeyEvent {
            scan_code,
            vk_code,
            extended,
            pressed,
        },
        InputEventDto::ReleaseAllKeys => SessionMessage::ReleaseAllKeys,
    };

    send_encrypted_message(&transport, &engine, &msg)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_settings(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<AppSettings, String> {
    Ok(state.settings.lock().await.get().clone())
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, Arc<DesktopAppState>>,
    app: AppHandle,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let (was_lan, old_name) = {
        let g = state.settings.lock().await;
        (g.get().lan_discovery_enabled, g.get().display_name.clone())
    };
    {
        let mut g = state.settings.lock().await;
        g.update(settings.clone()).map_err(|e| e.to_string())?;
    }
    let listen_port = state.direct_listen_port.load(Ordering::Relaxed);
    if !settings.lan_discovery_enabled && was_lan {
        state.stop_lan_discovery().await;
    } else if settings.lan_discovery_enabled && (!was_lan || old_name != settings.display_name) {
        state
            .restart_lan_discovery(&settings.display_name, listen_port, app)
            .await;
    }
    Ok(settings)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallStatusDto {
    pub tcp_7446_allowed: bool,
    pub udp_7444_allowed: bool,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub network_profiles: Vec<String>,
    pub vpn_detected: bool,
    pub supported: bool,
    pub detail: String,
}

#[cfg(windows)]
fn query_windows_firewall_status(tcp_port: u16) -> FirewallStatusDto {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const UDP_PORT: u16 = 7444;

    let script = r#"
$tcp = $false;
$udp = $false;
$rTcp = Get-NetFirewallRule -DisplayName 'K-Connect LAN TCP' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' -and $_.Direction -eq 'Inbound' };
if ($rTcp) { $tcp = $true }
$rUdp = Get-NetFirewallRule -DisplayName 'K-Connect LAN UDP' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' -and $_.Direction -eq 'Inbound' };
if ($rUdp) { $udp = $true }
$profs = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.InterfaceAlias): $([string]$_.NetworkCategory)" });
$vpn = $false;
foreach ($p in (Get-NetConnectionProfile -ErrorAction SilentlyContinue)) {
  if ($p.InterfaceAlias -match 'VPN|WireGuard|Windscribe|Tailscale|ZeroTier|TAP|TUN|IKEv2|OpenVPN|Clash|V2Ray|Proton|Mullvad') { $vpn = $true }
}
@{ tcp = $tcp; udp = $udp; profiles = $profs; vpn = $vpn } | ConvertTo-Json -Compress
"#;

    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let tcp_ok = v.get("tcp").and_then(|x| x.as_bool()).unwrap_or(false);
                let udp_ok = v.get("udp").and_then(|x| x.as_bool()).unwrap_or(false);
                let vpn = v.get("vpn").and_then(|x| x.as_bool()).unwrap_or(false);
                let profiles = v
                    .get("profiles")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item.as_str().map(String::from))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let detail = if tcp_ok && udp_ok {
                    format!("TCP {tcp_port} & UDP {UDP_PORT} allowed")
                } else {
                    format!("Missing inbound rules (TCP {tcp_port}: {tcp_ok}, UDP {UDP_PORT}: {udp_ok})")
                };
                return FirewallStatusDto {
                    tcp_7446_allowed: tcp_ok,
                    udp_7444_allowed: udp_ok,
                    tcp_port,
                    udp_port: UDP_PORT,
                    network_profiles: profiles,
                    vpn_detected: vpn,
                    supported: true,
                    detail,
                };
            }
            FirewallStatusDto {
                tcp_7446_allowed: false,
                udp_7444_allowed: false,
                tcp_port,
                udp_port: UDP_PORT,
                network_profiles: Vec::new(),
                vpn_detected: false,
                supported: true,
                detail: "Could not parse Windows Firewall status".into(),
            }
        }
        Ok(o) => FirewallStatusDto {
            tcp_7446_allowed: false,
            udp_7444_allowed: false,
            tcp_port,
            udp_port: UDP_PORT,
            network_profiles: Vec::new(),
            vpn_detected: false,
            supported: true,
            detail: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        },
        Err(e) => FirewallStatusDto {
            tcp_7446_allowed: false,
            udp_7444_allowed: false,
            tcp_port,
            udp_port: UDP_PORT,
            network_profiles: Vec::new(),
            vpn_detected: false,
            supported: true,
            detail: format!("PowerShell unavailable: {e}"),
        },
    }
}

#[cfg(not(windows))]
fn query_windows_firewall_status(tcp_port: u16) -> FirewallStatusDto {
    FirewallStatusDto {
        tcp_7446_allowed: true,
        udp_7444_allowed: true,
        tcp_port,
        udp_port: 7444,
        network_profiles: Vec::new(),
        vpn_detected: false,
        supported: false,
        detail: "Windows Firewall configuration is Windows-only".into(),
    }
}

#[tauri::command]
pub async fn get_firewall_status(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<FirewallStatusDto, String> {
    let tcp_port = state.direct_listen_port.load(Ordering::Relaxed);
    tokio::task::spawn_blocking(move || query_windows_firewall_status(tcp_port))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn configure_windows_firewall(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<FirewallStatusDto, String> {
    let tcp_port = state.direct_listen_port.load(Ordering::Relaxed);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const UDP_PORT: u16 = 7444;

        // `tcp_port` is strictly a validated u16 integer and all rule names are constants.
        let inner_cmd = format!(
            "Remove-NetFirewallRule -DisplayName 'K-Connect LAN TCP' -ErrorAction SilentlyContinue; \
             Remove-NetFirewallRule -DisplayName 'K-Connect LAN UDP' -ErrorAction SilentlyContinue; \
             New-NetFirewallRule -DisplayName 'K-Connect LAN TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {tcp_port} -Profile Any | Out-Null; \
             New-NetFirewallRule -DisplayName 'K-Connect LAN UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {UDP_PORT} -Profile Any | Out-Null"
        );
        let launch = format!(
            "Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile -NonInteractive -Command \"{inner_cmd}\"'"
        );

        let status_res = tokio::task::spawn_blocking(move || {
            let run = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &launch])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let err_msg = match run {
                Ok(o) if o.status.success() => None,
                Ok(o) => Some(String::from_utf8_lossy(&o.stderr).trim().to_string()),
                Err(e) => Some(e.to_string()),
            };
            let mut dto = query_windows_firewall_status(tcp_port);
            if let Some(msg) = err_msg
                && (!dto.tcp_7446_allowed || !dto.udp_7444_allowed)
                && !msg.is_empty()
            {
                dto.detail = msg;
            }
            dto
        })
        .await
        .map_err(|e| e.to_string())?;

        Ok(status_res)
    }
    #[cfg(not(windows))]
    {
        Ok(query_windows_firewall_status(tcp_port))
    }
}

#[tauri::command]
pub async fn get_service_status() -> Result<ServiceStatusDto, String> {
    Ok(query_service_status())
}

#[tauri::command]
pub async fn install_or_start_service() -> Result<ServiceStatusDto, String> {
    try_start_service()
}

#[tauri::command]
pub async fn attach_video_channel(
    state: State<'_, Arc<DesktopAppState>>,
    channel: ipc::Channel<ipc::InvokeResponseBody>,
    prefer_h264: Option<bool>,
    prefer_yuv: Option<bool>,
) -> Result<(), String> {
    state
        .video_prefer_h264
        .store(prefer_h264.unwrap_or(false), Ordering::Release);
    state
        .video_prefer_yuv
        .store(prefer_yuv.unwrap_or(false), Ordering::Release);
    {
        let mut guard = state
            .video_channel
            .lock()
            .map_err(|_| "video channel lock poisoned".to_string())?;
        *guard = Some(channel);
    }

    let keyframe_target = {
        let guard = state.active_session.lock().await;
        guard.as_ref().and_then(|active| {
            if active.is_controller && active.permissions.view_screen {
                Some((
                    active.transport.clone(),
                    Arc::clone(&active.engine),
                    active.selected_monitor_id,
                ))
            } else {
                None
            }
        })
    };
    if let Some((transport, engine, monitor_id)) = keyframe_target {
        let _ = send_encrypted_message(
            &transport,
            &engine,
            &SessionMessage::RequestKeyframe { monitor_id },
        )
        .await;
    }
    Ok(())
}

fn parse_socket_addr_with_default_port(raw: &str, default_port: u16) -> Result<SocketAddr, String> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!("Invalid host/IP address: '{raw}'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ActiveSessionRuntime;
    use kconnect_core::{LanDirectLink, TransportKind};
    use kconnect_crypto::{AuthRateLimiter, DeviceIdentity};
    use kconnect_proto::CipherSuite;
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    #[test]
    fn permission_normalization_keeps_view_only_and_mouse_keyboard_consistent() {
        let mut p1 = PermissionProfile::interactive_default();
        p1.view_only = true;
        p1.mouse_keyboard = true;
        let n1 = normalize_permissions(p1);
        assert!(n1.view_only);
        assert!(!n1.mouse_keyboard);

        let mut p2 = PermissionProfile::interactive_default();
        p2.view_only = false;
        p2.mouse_keyboard = false;
        let n2 = normalize_permissions(p2);
        assert!(n2.view_only);
        assert!(!n2.mouse_keyboard);

        let p3 = PermissionProfile::interactive_default();
        let n3 = normalize_permissions(p3);
        assert!(!n3.view_only);
        assert!(n3.mouse_keyboard);
    }

    #[tokio::test]
    async fn host_authoritative_permission_updates_reject_controller_and_push_host_grants() {
        let dir = std::env::temp_dir().join(format!("kconnect_m3_cmds_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = DesktopAppState::initialize(dir.clone()).expect("init state");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let sid = [0x91u8; 16];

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
                    PermissionProfile::interactive_default(),
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await
                .unwrap();
            host_eng
                .grant_permissions(&transport, PermissionProfile::interactive_default())
                .await
                .unwrap();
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

        // 1. Controller runtime MUST be rejected from mutating permissions
        let (sd_ctrl_tx, _sd_ctrl_rx) = watch::channel(false);
        *state.active_session.lock().await = Some(ActiveSessionRuntime {
            session_id: sid,
            is_controller: true,
            peer_device_id: host_id.device_id(),
            peer_fp: host_id.identity_fp(),
            safety_number: "000000".into(),
            transport_kind: TransportKind::LanDirect,
            cipher_suite: CipherSuite::ChaCha20Poly1305,
            permissions: PermissionProfile::interactive_default(),
            view_only: false,
            privacy_mode: false,
            audio_enabled: true,
            session_rtt_ms: None,
            monitors: Vec::new(),
            selected_monitor_id: 1,
            transport: c_transport.clone(),
            engine: Arc::new(Mutex::new(client_eng)),
            shutdown_tx: sd_ctrl_tx,
            permission_tx: None,
            force_idr: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            privacy_holder: None,
        });
        let err = apply_host_permission_update_inner(
            &state,
            None,
            PermissionProfile {
                view_only: true,
                mouse_keyboard: true,
                ..PermissionProfile::interactive_default()
            },
        )
        .await
        .expect_err("controller cannot mutate permissions");
        assert!(err.contains("Only the remote host"));

        // Extract client engine back for verifying live host push
        let ctrl_runtime = state.active_session.lock().await.take().unwrap();
        let client_eng_arc = ctrl_runtime.engine;

        // 2. Host runtime MUST normalize permissions, notify watch channel, update engine, and push PermissionGrant
        let (sd_host_tx, _sd_host_rx) = watch::channel(false);
        let (perm_tx, mut perm_rx) = watch::channel(PermissionProfile::interactive_default());
        *state.active_session.lock().await = Some(ActiveSessionRuntime {
            session_id: sid,
            is_controller: false,
            peer_device_id: client_id.device_id(),
            peer_fp: client_id.identity_fp(),
            safety_number: "000000".into(),
            transport_kind: TransportKind::LanDirect,
            cipher_suite: CipherSuite::ChaCha20Poly1305,
            permissions: PermissionProfile::interactive_default(),
            view_only: false,
            privacy_mode: false,
            audio_enabled: true,
            session_rtt_ms: None,
            monitors: Vec::new(),
            selected_monitor_id: 1,
            transport: h_transport,
            engine: Arc::new(Mutex::new(h_eng)),
            shutdown_tx: sd_host_tx,
            permission_tx: Some(perm_tx),
            force_idr: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            privacy_holder: None,
        });

        let mut updated = PermissionProfile::interactive_default();
        updated.view_only = true;
        updated.mouse_keyboard = true; // Must be normalized to false!
        updated.audio = false;
        updated.tcp_tunnel = false;

        let dto = apply_host_permission_update_inner(&state, None, updated)
            .await
            .expect("host updates permissions");
        assert!(dto.view_only);
        assert!(!dto.audio_enabled);
        let p = dto.permissions.unwrap();
        assert!(p.view_only);
        assert!(!p.mouse_keyboard);
        assert!(!p.audio);
        assert!(!p.tcp_tunnel);

        // Live watch channel notified
        assert!(perm_rx.has_changed().unwrap());
        let watched = *perm_rx.borrow_and_update();
        assert!(watched.view_only && !watched.mouse_keyboard && !watched.audio);

        // Controller receives live PermissionGrant push
        let pushed_frame = c_transport.recv_frame().await.unwrap();
        let ev = client_eng_arc
            .lock()
            .await
            .handle_incoming_frame(&c_transport, pushed_frame)
            .await
            .unwrap();
        assert!(matches!(
            ev,
            Some(SessionEvent::PermissionGranted(g)) if g.view_only && !g.mouse_keyboard && !g.audio && !g.tcp_tunnel
        ));

        let _ = state.active_session.lock().await.take();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
