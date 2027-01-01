import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { isTauriRuntime } from "../lib/tauri";

export interface DirEntryDto {
  name: string;
  is_dir: boolean;
  size: number;
  modified_unix_ms: number;
}

export interface DirListResultDto {
  path: string;
  entries: DirEntryDto[];
  error: string | null;
  root_display: string;
}

export interface FileTransferItemDto {
  transfer_id: number;
  file_name: string;
  remote_path: string;
  direction: "upload" | "download";
  total_bytes: number;
  transferred_bytes: number;
  status: "offered" | "transferring" | "verified" | "failed" | "cancelled";
  blake3_verified: boolean;
  error: string | null;
}

export interface ClipboardSyncResultDto {
  sent: boolean;
  kind: string | null;
  detail: string;
}

export interface ChatRecordDto {
  id: number;
  timestamp_ms: number;
  sender_name: string;
  text: string;
  outgoing: boolean;
}

export interface BoardPointDto {
  x_norm: number;
  y_norm: number;
}

export interface WhiteboardStrokeDto {
  stroke_id: number;
  color_rgba: number;
  width_norm: number;
  points: BoardPointDto[];
  finished: boolean;
}

export type WhiteboardOpPayload =
  | {
      kind: "stroke_start";
      stroke_id: number;
      color_rgba: number;
      width_norm: number;
      x_norm: number;
      y_norm: number;
    }
  | {
      kind: "stroke_point";
      stroke_id: number;
      x_norm: number;
      y_norm: number;
    }
  | { kind: "stroke_end"; stroke_id: number }
  | { kind: "clear_board" }
  | { kind: "undo_stroke"; stroke_id: number };

export interface RecordingStatusDto {
  active: boolean;
  current_path: string | null;
}

export interface RecordingEntryDto {
  file_name: string;
  path: string;
  size_bytes: number;
  modified_unix_ms: number;
}

export interface TunnelListenerDto {
  tunnel_id: number;
  local_port: number;
  target_host: string;
  target_port: number;
  active_connections: number;
  last_error: string | null;
}

export interface WolResultDto {
  sent: boolean;
  relayed: boolean;
  detail: string;
}

async function callFeature<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error("Desktop backend unavailable in browser preview mode.");
  }
  return invoke<T>(cmd, args);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = bytes / 1024;
  let idx = 0;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx += 1;
  }
  return `${v.toFixed(v >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function formatTimestamp(unixMs: number): string {
  if (!unixMs) return "—";
  try {
    return new Date(unixMs).toLocaleString([], {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return "—";
  }
}

export const featuresApi = {
  async listLocalDir(path = ""): Promise<DirListResultDto> {
    if (!isTauriRuntime()) {
      return { path, entries: [], error: null, root_display: "Shared Folder (Preview)" };
    }
    return callFeature("list_local_dir", { path });
  },

  listRemoteDir(path = ""): Promise<DirListResultDto> {
    return callFeature("list_remote_dir", { path });
  },

  startFileTransfer(args: {
    remotePath: string;
    direction: "upload" | "download";
    localPath?: string;
  }): Promise<FileTransferItemDto> {
    return callFeature("start_file_transfer", {
      remotePath: args.remotePath,
      direction: args.direction,
      localPath: args.localPath ?? null,
    });
  },

  cancelFileTransfer(transferId: number): Promise<boolean> {
    return callFeature("cancel_file_transfer", { transferId });
  },

  async listFileTransfers(): Promise<FileTransferItemDto[]> {
    if (!isTauriRuntime()) return [];
    return callFeature("list_file_transfers");
  },

  syncClipboardNow(): Promise<ClipboardSyncResultDto> {
    return callFeature("sync_clipboard_now");
  },

  async listChatHistory(): Promise<ChatRecordDto[]> {
    if (!isTauriRuntime()) return [];
    return callFeature("list_chat_history");
  },

  sendChat(text: string): Promise<ChatRecordDto> {
    return callFeature("send_chat", { text });
  },

  sendWhiteboardOp(op: WhiteboardOpPayload): Promise<WhiteboardStrokeDto[]> {
    return callFeature("send_whiteboard_op", { op });
  },

  async getWhiteboardStrokes(): Promise<WhiteboardStrokeDto[]> {
    if (!isTauriRuntime()) return [];
    return callFeature("get_whiteboard_strokes");
  },

  startRecording(outputPath?: string): Promise<RecordingStatusDto> {
    return callFeature("start_recording", { outputPath: outputPath ?? null });
  },

  stopRecording(): Promise<RecordingStatusDto> {
    return callFeature("stop_recording");
  },

  async getRecordingStatus(): Promise<RecordingStatusDto> {
    if (!isTauriRuntime()) return { active: false, current_path: null };
    return callFeature("get_recording_status");
  },

  async listRecordings(): Promise<RecordingEntryDto[]> {
    if (!isTauriRuntime()) return [];
    return callFeature("list_recordings");
  },

  async manageTunnel(args: {
    action: "open" | "close" | "list";
    localPort?: number;
    targetHost?: string;
    targetPort?: number;
    tunnelId?: number;
  }): Promise<TunnelListenerDto[]> {
    if (!isTauriRuntime() && args.action === "list") return [];
    return callFeature("manage_tunnel", {
      action: args.action,
      localPort: args.localPort ?? null,
      targetHost: args.targetHost ?? null,
      targetPort: args.targetPort ?? null,
      tunnelId: args.tunnelId ?? null,
    });
  },

  sendWol(args: {
    macAddress: string;
    broadcastAddr?: string | null;
    relayViaActiveSession?: boolean;
    port?: number;
  }): Promise<WolResultDto> {
    return callFeature("send_wol", {
      macAddress: args.macAddress,
      broadcastAddr: args.broadcastAddr ?? null,
      relayViaActiveSession: args.relayViaActiveSession ?? false,
      port: args.port ?? null,
    });
  },

  async subscribeFeatureEvents(handlers: {
    onFileProgress?: (item: FileTransferItemDto) => void;
    onChatMessage?: (msg: ChatRecordDto) => void;
    onWhiteboardUpdate?: (strokes: WhiteboardStrokeDto[]) => void;
    onRecordingError?: (error: string) => void;
    onRecordingState?: (status: RecordingStatusDto) => void;
    onTunnelUpdate?: (tunnels: TunnelListenerDto[]) => void;
  }): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const unlisteners: UnlistenFn[] = [];
    if (handlers.onFileProgress) {
      unlisteners.push(
        await listen<FileTransferItemDto>("kconnect://file-progress", (e) =>
          handlers.onFileProgress?.(e.payload)
        )
      );
    }
    if (handlers.onChatMessage) {
      unlisteners.push(
        await listen<ChatRecordDto>("kconnect://chat-message", (e) =>
          handlers.onChatMessage?.(e.payload)
        )
      );
    }
    if (handlers.onWhiteboardUpdate) {
      unlisteners.push(
        await listen<WhiteboardStrokeDto[]>("kconnect://whiteboard-update", (e) =>
          handlers.onWhiteboardUpdate?.(e.payload)
        )
      );
    }
    if (handlers.onRecordingError) {
      unlisteners.push(await listen<string>("kconnect://recording-error", (e) =>
        handlers.onRecordingError?.(e.payload)
      ));
    }
    if (handlers.onRecordingState) {
      unlisteners.push(
        await listen<RecordingStatusDto>("kconnect://recording-state", (e) =>
          handlers.onRecordingState?.(e.payload)
        )
      );
    }
    if (handlers.onTunnelUpdate) {
      unlisteners.push(
        await listen<TunnelListenerDto[]>("kconnect://tunnel-update", (e) =>
          handlers.onTunnelUpdate?.(e.payload)
        )
      );
    }
    return () => {
      unlisteners.forEach((u) => u());
    };
  },
};
