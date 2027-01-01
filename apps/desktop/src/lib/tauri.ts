import { Channel, invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AddressBookEntry,
  AppSettings,
  FirewallStatus,
  IncomingSessionPayload,
  InputEventPayload,
  InviteQr,
  LanPeer,
  LocalDeskInfo,
  PermissionProfile,
  SafetyNumber,
  ServerConnectionStatus,
  ServerProfile,
  ServerTestResult,
  ServiceStatus,
  SessionState,
  TofuKeyChangedPayload,
} from "./types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function callTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error(
      "Desktop backend unavailable in browser preview mode. Launch inside Tauri desktop shell."
    );
  }
  return invoke<T>(cmd, args);
}

const EMPTY_SESSION: SessionState = {
  state: "idle",
  session_id_hex: null,
  is_controller: false,
  peer_device_id: null,
  peer_fp_hex: null,
  safety_number: null,
  transport_kind: null,
  cipher_suite: null,
  monitors: [],
  selected_monitor_id: 1,
  permissions: null,
  view_only: false,
  privacy_mode: false,
  audio_enabled: true,
  session_rtt_ms: null,
  detail: null,
};

export const desktopApi = {
  async getLocalDeskInfo(): Promise<LocalDeskInfo> {
    if (!isTauriRuntime()) {
      return {
        device_id: "--- --- ---",
        identity_fp_hex: "",
        display_name: "Browser Preview (No Tauri Shell)",
        direct_listen_port: 7446,
        unattended_configured: false,
        unattended_enabled: false,
        lan_discovery_enabled: false,
        pqc_algorithms: "X25519+ML-KEM-768 / Ed25519+ML-DSA-65",
      };
    }
    return callTauri<LocalDeskInfo>("get_local_desk_info");
  },

  setDisplayName(displayName: string): Promise<LocalDeskInfo> {
    return callTauri("set_display_name", { displayName });
  },

  setUnattendedPassword(password: string | null, enabled: boolean): Promise<LocalDeskInfo> {
    return callTauri("set_unattended_password", { password, enabled });
  },

  async listServers(): Promise<ServerProfile[]> {
    if (!isTauriRuntime()) return [];
    return callTauri("list_servers");
  },

  async getServerStatus(): Promise<ServerConnectionStatus> {
    if (!isTauriRuntime()) {
      return {
        server_id: null,
        server_name: null,
        state: "no_server",
        rtt_ms: null,
        detail: null,
      };
    }
    return callTauri("get_server_status");
  },

  addServerFromUri(uri: string): Promise<ServerProfile> {
    return callTauri("add_server_from_uri", { uri });
  },

  addServerManual(args: {
    name: string;
    host: string;
    port: number;
    spk_b64u: string;
    mode: "private" | "open";
    token: string | null;
  }): Promise<ServerProfile> {
    return callTauri("add_server_manual", { args });
  },

  removeServer(serverId: string): Promise<boolean> {
    return callTauri("remove_server", { serverId });
  },

  setActiveServer(serverId: string): Promise<ServerProfile[]> {
    return callTauri("set_active_server", { serverId });
  },

  testServerConnection(serverId: string): Promise<ServerTestResult> {
    return callTauri("test_server_connection", { serverId });
  },

  generateInviteQr(serverId: string, includeToken = true): Promise<InviteQr> {
    return callTauri("generate_invite_qr", { serverId, includeToken });
  },

  async listLanPeers(): Promise<LanPeer[]> {
    if (!isTauriRuntime()) return [];
    return callTauri("list_lan_peers");
  },

  async listAddressBook(): Promise<AddressBookEntry[]> {
    if (!isTauriRuntime()) return [];
    return callTauri("list_address_book");
  },

  upsertContact(args: {
    device_id: string;
    identity_fp_hex?: string | null;
    label: string;
    tags: string[];
    favorite: boolean;
    mac_address?: string | null;
    notes?: string | null;
  }): Promise<AddressBookEntry> {
    return callTauri("upsert_contact", { args });
  },

  deleteContact(deviceId: string): Promise<boolean> {
    return callTauri("delete_contact", { deviceId });
  },

  async getSessionState(): Promise<SessionState> {
    if (!isTauriRuntime()) return EMPTY_SESSION;
    return callTauri("get_session_state");
  },

  connectToPeer(args: {
    target: string;
    unattended_password?: string | null;
    view_only?: boolean;
  }): Promise<{ status: string; state: SessionState }> {
    return callTauri("connect_to_peer", { args });
  },

  respondIncomingSession(args: {
    accept: boolean;
    granted?: PermissionProfile | null;
    reason?: string | null;
  }): Promise<SessionState> {
    return callTauri("respond_incoming_session", { args });
  },

  disconnectSession(): Promise<SessionState> {
    return callTauri("disconnect_session");
  },

  getSafetyNumber(): Promise<SafetyNumber> {
    return callTauri("get_safety_number");
  },

  markPeerTrusted(): Promise<SessionState> {
    return callTauri("mark_peer_trusted");
  },

  selectMonitor(monitorId: number): Promise<SessionState> {
    return callTauri("select_monitor", { monitorId });
  },

  toggleViewOnly(viewOnly: boolean): Promise<SessionState> {
    return callTauri("toggle_view_only", { viewOnly });
  },

  toggleAudio(enabled: boolean): Promise<SessionState> {
    return callTauri("toggle_audio", { enabled });
  },

  togglePrivacyMode(enabled: boolean): Promise<SessionState> {
    return callTauri("toggle_privacy_mode", { enabled });
  },

  updateSessionPermissions(permissions: PermissionProfile): Promise<SessionState> {
    return callTauri("update_session_permissions", { permissions });
  },

  requestKeyframe(): Promise<void> {
    if (!isTauriRuntime()) return Promise.resolve();
    return callTauri("request_keyframe");
  },

  setKeyboardGrab(active: boolean, resumeFromEscape?: boolean): Promise<boolean> {
    if (!isTauriRuntime()) return Promise.resolve(false);
    return callTauri<boolean>("set_keyboard_grab", {
      active,
      resumeFromEscape: resumeFromEscape ?? false,
    });
  },

  sendInputEvent(event: InputEventPayload): Promise<void> {
    if (!isTauriRuntime()) return Promise.resolve();
    return callTauri("send_input_event", { event });
  },

  async getSettings(): Promise<AppSettings> {
    if (!isTauriRuntime()) {
      return {
        display_name: "K-Connect Desk",
        share_root_dir: null,
        recording_dir: null,
        allow_private_tunnel_targets: false,
        target_fps: 60,
        max_bitrate_kbps: 16000,
        unattended_enabled: false,
        privacy_on_unattended: false,
        lan_discovery_enabled: true,
        default_full_drive_access: false,
        ui_template: "floating-island",
        theme: "dark",
        language: "fa",
        schema_version: 2,
        preferred_ciphers: ["ChaCha20Poly1305", "Aes256Gcm"],
      };
    }
    return callTauri("get_settings");
  },

  updateSettings(settings: AppSettings): Promise<AppSettings> {
    return callTauri("update_settings", { settings });
  },

  async getServiceStatus(): Promise<ServiceStatus> {
    if (!isTauriRuntime()) {
      return {
        installed: false,
        running: false,
        running_as_system: false,
        on_secure_desktop: false,
        active_console_session_id: null,
        detail: "Preview mode (Windows SCM status available in desktop build).",
      };
    }
    return callTauri("get_service_status");
  },

  installOrStartService(): Promise<ServiceStatus> {
    return callTauri("install_or_start_service");
  },

  async getFirewallStatus(): Promise<FirewallStatus> {
    if (!isTauriRuntime()) {
      return {
        tcp_7446_allowed: false,
        udp_7444_allowed: false,
        tcp_port: 7446,
        udp_port: 7444,
        network_profiles: ["Ethernet: Public"],
        vpn_detected: true,
        supported: true,
        detail: "Preview mode",
      };
    }
    return callTauri("get_firewall_status");
  },

  configureWindowsFirewall(): Promise<FirewallStatus> {
    return callTauri("configure_windows_firewall");
  },

  async attachVideoChannel(
    onFrame: (packet: ArrayBuffer) => void,
    preferH264 = false,
    preferYuv = false
  ): Promise<void> {
    if (!isTauriRuntime()) return;
    const channel = new Channel<ArrayBuffer>();
    channel.onmessage = (buf) => {
      if (buf instanceof ArrayBuffer) {
        onFrame(buf);
      } else if (ArrayBuffer.isView(buf)) {
        const view = buf as ArrayBufferView;
        const copy = view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength);
        onFrame(copy as ArrayBuffer);
      }
    };
    return callTauri("attach_video_channel", { channel, preferH264, preferYuv });
  },

  async subscribeEvents(handlers: {
    onRecordingError?: (error: string) => void;
    onSessionState?: (state: SessionState) => void;
    onIncomingSession?: (payload: IncomingSessionPayload) => void;
    onTofuKeyChanged?: (payload: TofuKeyChangedPayload) => void;
    onLanPeers?: (peers: LanPeer[]) => void;
    onKeyboardGrabChanged?: (payload: { enabled: boolean; reason?: string }) => void;
    onServerStatus?: (status: ServerConnectionStatus) => void;
  }): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const unlisteners: UnlistenFn[] = [];
    if (handlers.onRecordingError) {
      unlisteners.push(await listen<string>("kconnect://recording-error", (e) =>
        handlers.onRecordingError?.(e.payload)
      ));
    }
    if (handlers.onSessionState) {
      unlisteners.push(
        await listen<SessionState>("kconnect://session-state", (e) =>
          handlers.onSessionState?.(e.payload)
        )
      );
    }
    if (handlers.onIncomingSession) {
      unlisteners.push(
        await listen<IncomingSessionPayload>("kconnect://incoming-session", (e) =>
          handlers.onIncomingSession?.(e.payload)
        )
      );
    }
    if (handlers.onTofuKeyChanged) {
      unlisteners.push(
        await listen<TofuKeyChangedPayload>("kconnect://tofu-key-changed", (e) =>
          handlers.onTofuKeyChanged?.(e.payload)
        )
      );
    }
    if (handlers.onLanPeers) {
      unlisteners.push(
        await listen<LanPeer[]>("kconnect://lan-peers", (e) =>
          handlers.onLanPeers?.(e.payload)
        )
      );
    }
    if (handlers.onKeyboardGrabChanged) {
      unlisteners.push(
        await listen<{ enabled: boolean; reason?: string }>(
          "kconnect://keyboard-grab-changed",
          (e) => handlers.onKeyboardGrabChanged?.(e.payload)
        )
      );
    }
    if (handlers.onServerStatus) {
      unlisteners.push(
        await listen<ServerConnectionStatus>("kconnect://server-status", (e) =>
          handlers.onServerStatus?.(e.payload)
        )
      );
    }
    return () => {
      unlisteners.forEach((fn) => fn());
    };
  },
};
