pub mod commands;
pub mod commands_features;
pub mod ipc_client;
pub mod state;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};

use kconnect_proto::SessionMessage;
use tauri::Manager;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::state::{DesktopAppState, send_encrypted_message};

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
struct RotatingFileWriter {
    path: PathBuf,
    file: Arc<StdMutex<Option<fs::File>>>,
}

impl RotatingFileWriter {
    fn open(path: PathBuf) -> Self {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::metadata(&path).is_ok_and(|m| m.len() >= MAX_LOG_BYTES) {
            let prev = path.with_extension("log.1");
            let _ = fs::rename(&path, prev);
        }
        let file = OpenOptions::new().create(true).append(true).open(&path).ok();
        Self {
            path,
            file: Arc::new(StdMutex::new(file)),
        }
    }
}

struct RotatingFileGuard(Arc<StdMutex<Option<fs::File>>>, PathBuf);

impl Write for RotatingFileGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut guard) = self.0.lock() {
            if let Some(f) = guard.as_mut() {
                if f.metadata().is_ok_and(|m| m.len() >= MAX_LOG_BYTES) {
                    *guard = None;
                    let prev = self.1.with_extension("log.1");
                    let _ = fs::rename(&self.1, prev);
                    *guard = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&self.1)
                        .ok();
                }
            }
            if let Some(f) = guard.as_mut() {
                let _ = f.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Ok(mut guard) = self.0.lock()
            && let Some(f) = guard.as_mut()
        {
            let _ = f.flush();
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = RotatingFileGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingFileGuard(Arc::clone(&self.file), self.path.clone())
    }
}

fn default_log_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join("io.kconnect.desktop")
                .join("kconnect.log");
        }
    }
    std::env::temp_dir().join("kconnect-desktop").join("kconnect.log")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let file_writer = RotatingFileWriter::open(default_log_path());
    let file_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(file_writer);
    let stderr_layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(stderr_layer)
        .with(file_layer)
        .try_init();

    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app
                .path()
                .app_local_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("kconnect-desktop"));

            let app_state = DesktopAppState::initialize(data_dir)
                .map_err(|e| std::io::Error::other(e.to_string()))?;

            if let Some(window) = app.get_webview_window("main") {
                #[cfg(target_os = "windows")]
                {
                    if let Ok(hwnd) = window.hwnd() {
                        kconnect_win_media::set_keyboard_grab_hwnd(hwnd.0 as isize);
                    }
                    if window_vibrancy::apply_mica(&window, None).is_err() {
                        let _ = window_vibrancy::apply_acrylic(&window, Some((242, 242, 247, 180)));
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = window_vibrancy::apply_vibrancy(
                        &window,
                        window_vibrancy::NSVisualEffectMaterial::Sidebar,
                        None,
                        None,
                    );
                }
            }

            let state_bg = Arc::clone(&app_state);
            let handle_bg = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let _ = state_bg.start_background_services(handle_bg).await;
            });

            app.manage(app_state);
            Ok(())
        })
        .on_window_event(|window, event| {
            #[cfg(target_os = "windows")]
            if window.label() == "main" {
                match event {
                    tauri::WindowEvent::Focused(false) => {
                        let active_now = kconnect_win_media::is_target_window_active();
                        if !active_now {
                            kconnect_win_media::set_keyboard_grab_enabled(false);
                        }
                        if let Some(state) = window
                            .app_handle()
                            .try_state::<Arc<DesktopAppState>>()
                            .map(|s| Arc::clone(&*s))
                        {
                            tauri::async_runtime::spawn(async move {
                                let ctrl = {
                                    let guard = state.active_session.lock().await;
                                    guard.as_ref().and_then(|a| {
                                        if a.is_controller
                                            && a.permissions.mouse_keyboard
                                            && !a.view_only
                                        {
                                            Some((a.transport.clone(), Arc::clone(&a.engine)))
                                        } else {
                                            None
                                        }
                                    })
                                };
                                if let Some((transport, engine)) = ctrl {
                                    if !active_now {
                                        let _ = send_encrypted_message(
                                            &transport,
                                            &engine,
                                            &SessionMessage::ReleaseAllKeys,
                                        )
                                        .await;
                                    }
                                    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                                    if !kconnect_win_media::is_target_window_active() {
                                        kconnect_win_media::set_keyboard_grab_enabled(false);
                                        let _ = send_encrypted_message(
                                            &transport,
                                            &engine,
                                            &SessionMessage::ReleaseAllKeys,
                                        )
                                        .await;
                                    }
                                } else if !active_now {
                                    kconnect_win_media::set_keyboard_grab_enabled(false);
                                }
                            });
                        }
                    }
                    tauri::WindowEvent::Focused(true) => {
                        if let Some(state) = window.app_handle().try_state::<Arc<DesktopAppState>>()
                            && state.viewport_grab_wanted.load(Ordering::Acquire)
                            && !kconnect_win_media::is_keyboard_grab_escape_paused()
                            && !window.is_minimized().unwrap_or(false)
                            && kconnect_win_media::is_target_window_active()
                        {
                            if let Ok(guard) = state.active_session.try_lock() {
                                if guard.as_ref().is_some_and(|a| {
                                    a.is_controller
                                        && a.permissions.mouse_keyboard
                                        && !a.view_only
                                }) {
                                    kconnect_win_media::set_keyboard_grab_enabled(true);
                                }
                            } else {
                                let state_c = Arc::clone(&*state);
                                let win_c = window.clone();
                                tauri::async_runtime::spawn(async move {
                                    let is_ctrl_allowed = state_c
                                        .active_session
                                        .lock()
                                        .await
                                        .as_ref()
                                        .is_some_and(|a| {
                                            a.is_controller
                                                && a.permissions.mouse_keyboard
                                                && !a.view_only
                                        });
                                    if is_ctrl_allowed
                                        && state_c.viewport_grab_wanted.load(Ordering::Acquire)
                                        && !kconnect_win_media::is_keyboard_grab_escape_paused()
                                        && !win_c.is_minimized().unwrap_or(false)
                                        && kconnect_win_media::is_target_window_active()
                                    {
                                        kconnect_win_media::set_keyboard_grab_enabled(true);
                                    }
                                });
                            }
                        }
                    }
                    tauri::WindowEvent::Resized(_) => {
                        if window.is_minimized().unwrap_or(false) {
                            kconnect_win_media::set_keyboard_grab_enabled(false);
                            if let Some(state) = window
                                .app_handle()
                                .try_state::<Arc<DesktopAppState>>()
                                .map(|s| Arc::clone(&*s))
                            {
                                tauri::async_runtime::spawn(async move {
                                    let ctrl = {
                                        let guard = state.active_session.lock().await;
                                        guard.as_ref().and_then(|a| {
                                            if a.is_controller
                                                && a.permissions.mouse_keyboard
                                                && !a.view_only
                                            {
                                                Some((a.transport.clone(), Arc::clone(&a.engine)))
                                            } else {
                                                None
                                            }
                                        })
                                    };
                                    if let Some((transport, engine)) = ctrl {
                                        let _ = send_encrypted_message(
                                            &transport,
                                            &engine,
                                            &SessionMessage::ReleaseAllKeys,
                                        )
                                        .await;
                                    }
                                });
                            }
                        }
                    }
                    tauri::WindowEvent::Destroyed => {
                        kconnect_win_media::set_keyboard_grab_enabled(false);
                        kconnect_win_media::uninstall_keyboard_grab_hook();
                    }
                    _ => {}
                }
            }
            #[cfg(not(target_os = "windows"))]
            let _ = (window, event);
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_local_desk_info,
            commands::set_display_name,
            commands::set_unattended_password,
            commands::list_servers,
            commands::get_server_status,
            commands::add_server_from_uri,
            commands::add_server_manual,
            commands::remove_server,
            commands::set_active_server,
            commands::test_server_connection,
            commands::generate_invite_qr,
            commands::list_lan_peers,
            commands::list_address_book,
            commands::upsert_contact,
            commands::delete_contact,
            commands::get_session_state,
            commands::connect_to_peer,
            commands::respond_incoming_session,
            commands::disconnect_session,
            commands::get_safety_number,
            commands::mark_peer_trusted,
            commands::select_monitor,
            commands::update_session_permissions,
            commands::toggle_view_only,
            commands::toggle_audio,
            commands::toggle_privacy_mode,
            commands::request_keyframe,
            commands::set_keyboard_grab,
            commands::send_input_event,
            commands::get_settings,
            commands::update_settings,
            commands::get_firewall_status,
            commands::configure_windows_firewall,
            commands::get_service_status,
            commands::install_or_start_service,
            commands::attach_video_channel,
            commands_features::list_local_dir,
            commands_features::list_remote_dir,
            commands_features::start_file_transfer,
            commands_features::cancel_file_transfer,
            commands_features::list_file_transfers,
            commands_features::sync_clipboard_now,
            commands_features::list_chat_history,
            commands_features::send_chat,
            commands_features::send_whiteboard_op,
            commands_features::get_whiteboard_strokes,
            commands_features::start_recording,
            commands_features::stop_recording,
            commands_features::get_recording_status,
            commands_features::list_recordings,
            commands_features::manage_tunnel,
            commands_features::send_wol,
        ])
        .run(tauri::generate_context!())
        .expect("error while running K-Connect desktop application");
}
