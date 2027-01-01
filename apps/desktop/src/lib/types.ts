export type NavTab =
  | "desk"
  | "lan"
  | "address_book"
  | "servers"
  | "settings"
  | "files"
  | "recordings"
  | "chat";

export interface LocalDeskInfo {
  device_id: string;
  identity_fp_hex: string;
  display_name: string;
  direct_listen_port: number;
  unattended_configured: boolean;
  unattended_enabled: boolean;
  lan_discovery_enabled: boolean;
  pqc_algorithms: string;
}

export interface ServerProfile {
  id: string;
  name: string;
  host: string;
  port: number;
  spk_b64u: string;
  mode: "private" | "open";
  has_token: boolean;
  is_active: boolean;
  last_rtt_ms: number | null;
}

export type ServerConnectionState =
  | "no_server"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "disconnected";

export interface ServerConnectionStatus {
  server_id: string | null;
  server_name: string | null;
  state: ServerConnectionState;
  rtt_ms: number | null;
  detail: string | null;
}

export interface ServerTestResult {
  server_id: string;
  rtt_ms: number;
  accepted: boolean;
  reason: string | null;
  observed_tcp_addr: string;
  udp_stun_port: number;
  tls_kex: string;
}

export interface InviteQr {
  uri: string;
  svg: string;
}

export interface LanPeer {
  device_id: string;
  identity_fp_hex: string;
  display_name: string;
  addr: string;
  listen_port: number;
  last_seen_unix_ms: number;
  pqc_verified: boolean;
}

export interface AddressBookEntry {
  device_id: string;
  identity_fp_hex: string | null;
  label: string;
  tags: string[];
  favorite: boolean;
  mac_address: string | null;
  notes: string | null;
  last_connected_unix_ms: number | null;
}

export interface PermissionProfile {
  view_screen: boolean;
  mouse_keyboard: boolean;
  audio: boolean;
  clipboard: boolean;
  file_transfer: boolean;
  privacy_screen: boolean;
  tcp_tunnel: boolean;
  view_only: boolean;
  full_drive_access: boolean;
}

export interface MonitorInfo {
  id: number;
  name: string;
  width: number;
  height: number;
  x: number;
  y: number;
  is_primary: boolean;
}

export interface SessionState {
  state:
    | "idle"
    | "connecting"
    | "connecting_server"
    | "handshaking"
    | "tofu_blocked"
    | "awaiting_permission"
    | "awaiting_approval"
    | "active"
    | "disconnected";
  session_id_hex: string | null;
  is_controller: boolean;
  peer_device_id: string | null;
  peer_fp_hex: string | null;
  safety_number: string | null;
  transport_kind: string | null;
  cipher_suite: string | null;
  monitors: MonitorInfo[];
  selected_monitor_id: number;
  permissions: PermissionProfile | null;
  view_only: boolean;
  privacy_mode: boolean;
  audio_enabled: boolean;
  session_rtt_ms?: number | null;
  detail: string | null;
}

export interface IncomingSessionPayload {
  session_id_hex: string;
  peer_device_id: string;
  peer_fp_hex: string;
  safety_number: string;
  transport_kind: string;
  requested: PermissionProfile;
}

export interface TofuKeyChangedPayload {
  session_id_hex: string;
  peer_device_id: string;
  expected_fp_hex: string;
  actual_fp_hex: string;
  safety_number: string;
  is_incoming: boolean;
}

export interface SafetyNumber {
  peer_device_id: string;
  peer_fp_hex: string;
  safety_number: string;
  trusted_in_address_book: boolean;
}

export interface ServiceStatus {
  installed: boolean;
  running: boolean;
  running_as_system: boolean;
  on_secure_desktop: boolean;
  active_console_session_id: number | null;
  detail: string;
}

export interface FirewallStatus {
  tcp_7446_allowed: boolean;
  udp_7444_allowed: boolean;
  tcp_port: number;
  udp_port: number;
  network_profiles: string[];
  vpn_detected: boolean;
  supported: boolean;
  detail: string;
}

export type UiTemplate = "floating-island" | "porcelain-studio";
export type UiTheme = "dark" | "light";
export type UiLanguage = "fa" | "en";

export interface AppSettings {
  display_name: string;
  share_root_dir: string | null;
  recording_dir: string | null;
  allow_private_tunnel_targets: boolean;
  target_fps: number;
  max_bitrate_kbps: number;
  unattended_enabled: boolean;
  privacy_on_unattended: boolean;
  lan_discovery_enabled: boolean;
  default_full_drive_access: boolean;
  ui_template?: UiTemplate;
  theme?: UiTheme;
  language?: UiLanguage;
  schema_version?: number;
  preferred_ciphers: Array<"ChaCha20Poly1305" | "Aes256Gcm">;
}

export type MouseBtn = "Left" | "Right" | "Middle" | "X1" | "X2";

export type InputEventPayload =
  | { kind: "mouse_move"; x_norm: number; y_norm: number; monitor_id: number }
  | { kind: "mouse_button"; button: MouseBtn; pressed: boolean }
  | { kind: "mouse_wheel"; delta_x: number; delta_y: number }
  | { kind: "key_event"; scan_code: number; vk_code: number; extended: boolean; pressed: boolean }
  | { kind: "release_all_keys" };
