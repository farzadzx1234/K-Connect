import {
  AlertCircle,
  ChevronDown,
  Circle,
  Clipboard,
  Eye,
  FolderSync,
  HardDrive,
  Keyboard,
  Loader2,
  Lock,
  MessageSquare,
  Minimize2,
  Monitor,
  MousePointerClick,
  Network,
  PenTool,
  PhoneOff,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Volume2,
  X,
} from "lucide-react";
import {
  useEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type MutableRefObject,
  type WheelEvent,
} from "react";
import { featuresApi } from "../features/api";
import { featureSlots } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import { desktopApi } from "../lib/tauri";
import type { MouseBtn, PermissionProfile, SessionState } from "../lib/types";

interface SessionViewportProps {
  session: SessionState;
  onSelectMonitor: (id: number) => void;
  onUpdatePermissions: (permissions: PermissionProfile) => Promise<void>;
  onShowSafetyNumber: () => void;
  onMinimize: () => void;
  onDisconnect: () => void;
}

type HostToggleKey =
  | "mouse_keyboard"
  | "audio"
  | "privacy_screen"
  | "clipboard"
  | "file_transfer"
  | "full_drive_access"
  | "tcp_tunnel";

const H264_PROBE_CODECS = [
  "avc1.42E028",
  "avc1.420028",
  "avc1.4D4028",
  "avc1.640028",
  "avc1.42E01F",
];

function parseAvcCodecFromAnnexB(data: Uint8Array): string | null {
  const len = data.byteLength;
  let i = 0;
  while (i + 4 < len) {
    let nalStart = -1;
    if (data[i] === 0 && data[i + 1] === 0) {
      if (data[i + 2] === 1) {
        nalStart = i + 3;
      } else if (i + 3 < len && data[i + 2] === 0 && data[i + 3] === 1) {
        nalStart = i + 4;
      }
    }
    if (nalStart !== -1 && nalStart + 3 < len) {
      const nalType = data[nalStart] & 0x1f;
      if (nalType === 7) {
        const profileIdc = data[nalStart + 1];
        const constraintFlags = data[nalStart + 2];
        const levelIdc = data[nalStart + 3];
        const hex = (n: number) => n.toString(16).toUpperCase().padStart(2, "0");
        return `avc1.${hex(profileIdc)}${hex(constraintFlags)}${hex(levelIdc)}`;
      }
      i = nalStart;
    } else {
      i += 1;
    }
  }
  return null;
}

interface FpsStats {
  frames: number;
  lastSampleAt: number;
  codec: "H264" | "SW" | null;
}

function SessionFpsBadge({
  isController,
  statsRef,
  fpsUnit,
}: {
  isController: boolean;
  statsRef: MutableRefObject<FpsStats>;
  fpsUnit: string;
}) {
  const [display, setDisplay] = useState<{ fps: number; codec: "H264" | "SW" | null }>({
    fps: 0,
    codec: null,
  });

  useEffect(() => {
    if (!isController) {
      setDisplay({ fps: 0, codec: null });
      return;
    }
    const timer = window.setInterval(() => {
      const now = performance.now();
      const counter = statsRef.current;
      const elapsed = now - counter.lastSampleAt;
      if (elapsed >= 250) {
        const nextFps = Math.round((counter.frames * 1000) / elapsed);
        counter.frames = 0;
        counter.lastSampleAt = now;
        setDisplay((prev) =>
          prev.fps === nextFps && prev.codec === counter.codec
            ? prev
            : { fps: nextFps, codec: counter.codec }
        );
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [isController, statsRef]);

  if (!isController || display.fps <= 0) {
    return null;
  }

  return (
    <span className="status-pill status-gray kc-telemetry-pill">
      <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <span dir="ltr" className="ltr-num" style={{ unicodeBidi: "isolate" }}>
          {display.fps}
        </span>
        <span>{fpsUnit}</span>
        {display.codec ? (
          <span dir="ltr" className="ltr-num" style={{ unicodeBidi: "isolate" }}>
            · {display.codec}
          </span>
        ) : null}
      </span>
    </span>
  );
}

const CODE_TO_AT_SCANCODE: Record<string, [number, boolean]> = {
  Escape: [0x01, false],
  Digit1: [0x02, false],
  Digit2: [0x03, false],
  Digit3: [0x04, false],
  Digit4: [0x05, false],
  Digit5: [0x06, false],
  Digit6: [0x07, false],
  Digit7: [0x08, false],
  Digit8: [0x09, false],
  Digit9: [0x0a, false],
  Digit0: [0x0b, false],
  Minus: [0x0c, false],
  Equal: [0x0d, false],
  Backspace: [0x0e, false],
  Tab: [0x0f, false],
  KeyQ: [0x10, false],
  KeyW: [0x11, false],
  KeyE: [0x12, false],
  KeyR: [0x13, false],
  KeyT: [0x14, false],
  KeyY: [0x15, false],
  KeyU: [0x16, false],
  KeyI: [0x17, false],
  KeyO: [0x18, false],
  KeyP: [0x19, false],
  BracketLeft: [0x1a, false],
  BracketRight: [0x1b, false],
  Enter: [0x1c, false],
  ControlLeft: [0x1d, false],
  KeyA: [0x1e, false],
  KeyS: [0x1f, false],
  KeyD: [0x20, false],
  KeyF: [0x21, false],
  KeyG: [0x22, false],
  KeyH: [0x23, false],
  KeyJ: [0x24, false],
  KeyK: [0x25, false],
  KeyL: [0x26, false],
  Semicolon: [0x27, false],
  Quote: [0x28, false],
  Backquote: [0x29, false],
  ShiftLeft: [0x2a, false],
  Backslash: [0x2b, false],
  KeyZ: [0x2c, false],
  KeyX: [0x2d, false],
  KeyC: [0x2e, false],
  KeyV: [0x2f, false],
  KeyB: [0x30, false],
  KeyN: [0x31, false],
  KeyM: [0x32, false],
  Comma: [0x33, false],
  Period: [0x34, false],
  Slash: [0x35, false],
  ShiftRight: [0x36, false],
  NumpadMultiply: [0x37, false],
  AltLeft: [0x38, false],
  Space: [0x39, false],
  CapsLock: [0x3a, false],
  F1: [0x3b, false],
  F2: [0x3c, false],
  F3: [0x3d, false],
  F4: [0x3e, false],
  F5: [0x3f, false],
  F6: [0x40, false],
  F7: [0x41, false],
  F8: [0x42, false],
  F9: [0x43, false],
  F10: [0x44, false],
  NumLock: [0x45, false],
  ScrollLock: [0x46, false],
  Numpad7: [0x47, false],
  Numpad8: [0x48, false],
  Numpad9: [0x49, false],
  NumpadSubtract: [0x4a, false],
  Numpad4: [0x4b, false],
  Numpad5: [0x4c, false],
  Numpad6: [0x4d, false],
  NumpadAdd: [0x4e, false],
  Numpad1: [0x4f, false],
  Numpad2: [0x50, false],
  Numpad3: [0x51, false],
  Numpad0: [0x52, false],
  NumpadDecimal: [0x53, false],
  IntlBackslash: [0x56, false],
  F11: [0x57, false],
  F12: [0x58, false],
  NumpadEnter: [0x1c, true],
  ControlRight: [0x1d, true],
  NumpadDivide: [0x35, true],
  AltRight: [0x38, true],
  Home: [0x47, true],
  ArrowUp: [0x48, true],
  PageUp: [0x49, true],
  ArrowLeft: [0x4b, true],
  ArrowRight: [0x4d, true],
  End: [0x4f, true],
  ArrowDown: [0x50, true],
  PageDown: [0x51, true],
  Insert: [0x52, true],
  Delete: [0x53, true],
  MetaLeft: [0x5b, true],
  MetaRight: [0x5c, true],
  ContextMenu: [0x5d, true],
};

function isEditableElement(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  const tag = el.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
}

function mapMouseButton(btn: number): MouseBtn {
  switch (btn) {
    case 0:
      return "Left";
    case 1:
      return "Middle";
    case 2:
      return "Right";
    case 3:
      return "X1";
    case 4:
      return "X2";
    default:
      return "Left";
  }
}

function localizeTransport(kind: string | null, isFa: boolean): string {
  if (!kind) return isFa ? "رمزنگاری‌شده" : "PQC";
  if (!isFa) return kind;
  if (kind.toLowerCase().includes("lan")) return "شبکه محلی";
  if (kind.toLowerCase().includes("quic") || kind.toLowerCase().includes("p2p")) return "اتصال مستقیم";
  return "رله امن";
}

function rttStatusClass(rttMs: number): string {
  if (rttMs < 80) return "status-green";
  if (rttMs < 200) return "status-blue";
  return "status-orange";
}

export function SessionViewport({
  session,
  onSelectMonitor,
  onUpdatePermissions,
  onShowSafetyNumber,
  onMinimize,
  onDisconnect,
}: SessionViewportProps) {
  const { t, lang } = useI18n();
  const isFa = lang === "fa";

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const cachedImageDataRef = useRef<ImageData | null>(null);
  const decoderRef = useRef<VideoDecoder | null>(null);
  const h264ActiveRef = useRef(false);
  const waitingForKeyframeRef = useRef(true);
  const fallbackTriggeredRef = useRef(false);
  const lastMoveSentAtRef = useRef(0);
  const heldButtonsRef = useRef<Set<MouseBtn>>(new Set());
  const nativeGrabActiveRef = useRef(false);
  const grabPausedByEscapeRef = useRef(false);
  const syncGrabRef = useRef<((enable: boolean, resumeFromEscape?: boolean) => void) | null>(null);
  const hasFrameRef = useRef(false);
  const fpsCounterRef = useRef<FpsStats>({ frames: 0, lastSampleAt: 0, codec: null });
  const permPopoverRef = useRef<HTMLDivElement | null>(null);

  const [overlay, setOverlay] = useState<"files" | "chat" | "whiteboard" | "tunnels" | null>(null);
  const [recording, setRecording] = useState(false);
  const [hasFrame, setHasFrame] = useState(false);
  const [grabPausedByEscape, setGrabPausedByEscape] = useState(false);
  const [permPopoverOpen, setPermPopoverOpen] = useState(false);
  const [optimisticPerms, setOptimisticPerms] = useState<PermissionProfile | null>(null);
  const [pendingPermKey, setPendingPermKey] = useState<HostToggleKey | null>(null);
  const [permError, setPermError] = useState<string | null>(null);

  const basePerms: PermissionProfile = session.permissions ?? {
    view_screen: true,
    mouse_keyboard: !session.view_only,
    audio: session.audio_enabled,
    clipboard: true,
    file_transfer: true,
    privacy_screen: session.privacy_mode,
    tcp_tunnel: false,
    view_only: session.view_only,
    full_drive_access: false,
  };
  const effectivePerms = optimisticPerms ?? basePerms;

  useEffect(() => {
    setOptimisticPerms(null);
  }, [session.permissions, session.view_only, session.audio_enabled, session.privacy_mode]);

  useEffect(() => {
    void featuresApi.getRecordingStatus().then((st) => setRecording(st.active)).catch(() => {});
    let unsubRec: (() => void) | undefined;
    featuresApi
      .subscribeFeatureEvents({
        onRecordingState: (st) => setRecording(st.active),
      })
      .then((fn) => {
        unsubRec = fn;
      })
      .catch(() => {});
    return () => {
      unsubRec?.();
    };
  }, []);

  // Auto-close any open tool overlay (and stop recording on controller) if Host revokes permission live
  useEffect(() => {
    if (overlay === "files" && !effectivePerms.file_transfer) {
      setOverlay(null);
    } else if (overlay === "whiteboard" && !effectivePerms.view_screen) {
      setOverlay(null);
    } else if (
      overlay === "tunnels" &&
      (!effectivePerms.tcp_tunnel || effectivePerms.view_only || session.view_only)
    ) {
      setOverlay(null);
    }
    if (session.is_controller && recording && !effectivePerms.view_screen) {
      void featuresApi.stopRecording().then((st) => setRecording(st.active)).catch(() => {});
    }
  }, [
    overlay,
    recording,
    session.is_controller,
    session.view_only,
    effectivePerms.file_transfer,
    effectivePerms.view_screen,
    effectivePerms.tcp_tunnel,
    effectivePerms.view_only,
  ]);

  // Close Host permissions popover on outside click or Escape
  useEffect(() => {
    if (!permPopoverOpen) return;
    const handlePointerDown = (e: globalThis.MouseEvent) => {
      if (permPopoverRef.current && !permPopoverRef.current.contains(e.target as Node)) {
        setPermPopoverOpen(false);
      }
    };
    const handleKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") {
        setPermPopoverOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [permPopoverOpen]);

  // High-FPS Zero-Copy WebCodecs ("KC26") + Direct RGBA Fallback Pipeline
  useEffect(() => {
    if (!session.is_controller) {
      return;
    }

    let disposed = false;
    let droppedDeltaCount = 0;
    let queueDropCount = 0;
    let lastKeyframeReqAt = 0;
    let hasDecodedH264Frame = false;
    let activeHwMode: HardwareAcceleration = "prefer-hardware";
    let activeCodecConfig: { codec: string; width: number; height: number } | null = null;
    let stallTimer1: number | undefined;
    let stallTimer2: number | undefined;

    h264ActiveRef.current = false;
    waitingForKeyframeRef.current = true;
    fallbackTriggeredRef.current = false;
    hasFrameRef.current = false;
    fpsCounterRef.current = { frames: 0, lastSampleAt: performance.now(), codec: null };
    setHasFrame(false);

    const markFrameRendered = (codec: "H264" | "SW") => {
      if (!hasFrameRef.current) {
        hasFrameRef.current = true;
        setHasFrame(true);
      }
      fpsCounterRef.current.frames += 1;
      fpsCounterRef.current.codec = codec;
    };

    const get2dContext = (canvas: HTMLCanvasElement): CanvasRenderingContext2D | null => {
      let ctx = ctxRef.current;
      if (!ctx || ctx.canvas !== canvas) {
        ctx =
          canvas.getContext("2d", { alpha: false, desynchronized: true }) ??
          canvas.getContext("2d", { alpha: false });
        ctxRef.current = ctx;
      }
      return ctx;
    };

    const drawRgbaPacket = (packet: ArrayBuffer) => {
      if (disposed) return;
      const canvas = canvasRef.current;
      if (!canvas || packet.byteLength < 8) return;
      const view = new DataView(packet);
      const width = view.getUint32(0, true);
      const height = view.getUint32(4, true);
      const byteCount = width * height * 4;
      if (width === 0 || height === 0 || packet.byteLength < 8 + byteCount) return;

      const pixels = new Uint8ClampedArray(packet, 8, byteCount);
      let cached = cachedImageDataRef.current;
      if (!cached || cached.width !== width || cached.height !== height) {
        cached = new ImageData(width, height);
        cachedImageDataRef.current = cached;
      }
      cached.data.set(pixels);

      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      const ctx = get2dContext(canvas);
      if (!ctx) return;

      ctx.putImageData(cached, 0, 0);
      markFrameRendered("SW");
    };

    const closeDecoder = () => {
      const dec = decoderRef.current;
      decoderRef.current = null;
      activeCodecConfig = null;
      if (dec && dec.state !== "closed") {
        try {
          dec.close();
        } catch {
          // Ignore close errors
        }
      }
    };

    const probeCodecForMode = async (
      hwMode: HardwareAcceleration,
      preferred?: string
    ): Promise<string | null> => {
      if (
        typeof window === "undefined" ||
        !("VideoDecoder" in window) ||
        typeof VideoDecoder.isConfigSupported !== "function"
      ) {
        return null;
      }
      const list = preferred
        ? [preferred, ...H264_PROBE_CODECS.filter((c) => c !== preferred)]
        : H264_PROBE_CODECS;
      for (const candidate of list) {
        try {
          const support = await VideoDecoder.isConfigSupported({
            codec: candidate,
            optimizeForLatency: true,
            hardwareAcceleration: hwMode,
          });
          if (support.supported) {
            return support.config?.codec ?? candidate;
          }
        } catch {
          // Try next profile
        }
      }
      return null;
    };

    const createH264Decoder = (
      codec: string,
      hwMode: HardwareAcceleration,
      width = 0,
      height = 0
    ): VideoDecoder => {
      const decoder = new VideoDecoder({
        output: (videoFrame) => {
          try {
            if (disposed) return;
            hasDecodedH264Frame = true;
            const canvas = canvasRef.current;
            if (!canvas) return;
            const w = videoFrame.displayWidth || videoFrame.codedWidth;
            const h = videoFrame.displayHeight || videoFrame.codedHeight;
            if (w > 0 && h > 0 && (canvas.width !== w || canvas.height !== h)) {
              canvas.width = w;
              canvas.height = h;
            }
            const ctx = get2dContext(canvas);
            if (ctx) {
              ctx.drawImage(videoFrame, 0, 0);
              markFrameRendered("H264");
            }
          } finally {
            videoFrame.close();
          }
        },
        error: () => {
          void handleDecoderFailure();
        },
      });

      const cfg: VideoDecoderConfig = {
        codec,
        optimizeForLatency: true,
        hardwareAcceleration: hwMode,
      };
      if (width > 0 && height > 0) {
        cfg.codedWidth = width;
        cfg.codedHeight = height;
      }
      decoder.configure(cfg);
      decoderRef.current = decoder;
      activeCodecConfig = { codec, width, height };
      return decoder;
    };

    const triggerSoftwareFallback = async () => {
      if (disposed || fallbackTriggeredRef.current) return;
      fallbackTriggeredRef.current = true;
      h264ActiveRef.current = false;
      waitingForKeyframeRef.current = true;
      closeDecoder();
      setPermError(null);
      try {
        await desktopApi.attachVideoChannel(handlePacket, false);
        await desktopApi.requestKeyframe();
      } catch {
        // Ignore teardown races
      }
    };

    let switchingHwMode = false;
    const handleDecoderFailure = async () => {
      if (disposed || fallbackTriggeredRef.current || switchingHwMode) return;
      if (stallTimer1 !== undefined) {
        window.clearTimeout(stallTimer1);
        stallTimer1 = undefined;
      }
      if (stallTimer2 !== undefined) {
        window.clearTimeout(stallTimer2);
        stallTimer2 = undefined;
      }
      if (activeHwMode === "prefer-hardware") {
        switchingHwMode = true;
        try {
          const fallbackCodec = await probeCodecForMode(
            "no-preference",
            activeCodecConfig?.codec
          );
          if (disposed) return;
          if (fallbackCodec) {
            closeDecoder();
            activeHwMode = "no-preference";
            hasDecodedH264Frame = false;
            waitingForKeyframeRef.current = true;
            droppedDeltaCount = 0;
            queueDropCount = 0;
            createH264Decoder(fallbackCodec, "no-preference");
            await desktopApi.requestKeyframe().catch(() => {});
            stallTimer2 = window.setTimeout(() => {
              if (!disposed && h264ActiveRef.current && !hasDecodedH264Frame) {
                void triggerSoftwareFallback();
              }
            }, 3500);
            return;
          }
        } catch {
          // Fall through to RGBA IPC fallback
        } finally {
          switchingHwMode = false;
        }
      }
      void triggerSoftwareFallback();
    };

    const handlePacket = (packet: ArrayBuffer) => {
      if (disposed) return;

      if (packet.byteLength >= 4) {
        const magic = new Uint8Array(packet, 0, 4);
        const isKc26 =
          magic[0] === 0x4b &&
          magic[1] === 0x43 &&
          magic[2] === 0x32 &&
          magic[3] === 0x36;

        if (isKc26) {
          if (!h264ActiveRef.current) {
            return;
          }
          if (packet.byteLength <= 21) return;

          const view = new DataView(packet);
          const width = view.getUint32(4, true);
          const height = view.getUint32(8, true);
          const tsLow = view.getUint32(12, true);
          const tsHigh = view.getUint32(16, true);
          const timestampUs = tsHigh * 4294967296 + tsLow;
          const isKeyframe = view.getUint8(20) === 1;
          if (width === 0 || height === 0) return;

          const dec = decoderRef.current;
          if (!dec || dec.state === "closed") {
            void handleDecoderFailure();
            return;
          }

          if (!isKeyframe && (waitingForKeyframeRef.current || dec.decodeQueueSize > 3)) {
            if (dec.decodeQueueSize > 3) {
              waitingForKeyframeRef.current = true;
              queueDropCount += 1;
            } else {
              droppedDeltaCount += 1;
            }
            const now = performance.now();
            if (
              (queueDropCount > 10 || droppedDeltaCount >= 3) &&
              now - lastKeyframeReqAt > 1000
            ) {
              lastKeyframeReqAt = now;
              droppedDeltaCount = 0;
              queueDropCount = 0;
              void desktopApi.requestKeyframe().catch(() => {});
            }
            return;
          }

          const nalPayload = new Uint8Array(packet, 21);

          if (isKeyframe) {
            droppedDeltaCount = 0;
            queueDropCount = 0;
            waitingForKeyframeRef.current = false;

            const spsCodec = parseAvcCodecFromAnnexB(nalPayload);
            const targetCodec = spsCodec ?? activeCodecConfig?.codec ?? "avc1.42E028";
            if (
              !activeCodecConfig ||
              activeCodecConfig.codec !== targetCodec ||
              activeCodecConfig.width !== width ||
              activeCodecConfig.height !== height
            ) {
              try {
                dec.configure({
                  codec: targetCodec,
                  codedWidth: width,
                  codedHeight: height,
                  optimizeForLatency: true,
                  hardwareAcceleration: activeHwMode,
                });
                activeCodecConfig = { codec: targetCodec, width, height };
              } catch {
                void handleDecoderFailure();
                return;
              }
            }
          }

          if (dec.state !== "configured") {
            void handleDecoderFailure();
            return;
          }

          try {
            const chunk = new EncodedVideoChunk({
              type: isKeyframe ? "key" : "delta",
              timestamp: timestampUs,
              data: nalPayload,
            });
            dec.decode(chunk);
          } catch {
            void handleDecoderFailure();
          }
          return;
        }
      }

      drawRgbaPacket(packet);
    };

    const startPipeline = async () => {
      let useH264 = false;
      let probedCodec = "avc1.42E028";

      const hwCodec = await probeCodecForMode("prefer-hardware");
      if (hwCodec) {
        useH264 = true;
        activeHwMode = "prefer-hardware";
        probedCodec = hwCodec;
      } else {
        const swCodec = await probeCodecForMode("no-preference");
        if (swCodec) {
          useH264 = true;
          activeHwMode = "no-preference";
          probedCodec = swCodec;
        }
      }

      if (disposed) return;

      if (useH264) {
        try {
          createH264Decoder(probedCodec, activeHwMode);
          h264ActiveRef.current = true;
        } catch {
          closeDecoder();
          useH264 = false;
          h264ActiveRef.current = false;
        }
      }

      if (disposed) {
        closeDecoder();
        return;
      }

      await desktopApi.attachVideoChannel(handlePacket, useH264).catch(() => {});
      if (useH264 && !disposed) {
        stallTimer1 = window.setTimeout(() => {
          if (!disposed && h264ActiveRef.current && !hasDecodedH264Frame) {
            void desktopApi.requestKeyframe().catch(() => {});
          }
        }, 2000);
        stallTimer2 = window.setTimeout(() => {
          if (!disposed && h264ActiveRef.current && !hasDecodedH264Frame) {
            void handleDecoderFailure();
          }
        }, 4500);
      }
    };

    void startPipeline();

    return () => {
      disposed = true;
      if (stallTimer1 !== undefined) window.clearTimeout(stallTimer1);
      if (stallTimer2 !== undefined) window.clearTimeout(stallTimer2);
      h264ActiveRef.current = false;
      waitingForKeyframeRef.current = true;
      closeDecoder();
      cachedImageDataRef.current = null;
      ctxRef.current = null;
    };
  }, [session.is_controller, session.session_id_hex]);

  const canSendInput =
    session.is_controller &&
    effectivePerms.view_screen &&
    effectivePerms.mouse_keyboard &&
    !effectivePerms.view_only &&
    !session.view_only;

  const normalizedCoords = (e: MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
    // Account for object-fit: contain letterboxing so remote cursor stays pixel-accurate
    const contentAspect =
      canvas.width > 0 && canvas.height > 0 ? canvas.width / canvas.height : rect.width / rect.height;
    const boxAspect = rect.width / rect.height;
    let drawW = rect.width;
    let drawH = rect.height;
    let offX = 0;
    let offY = 0;
    if (boxAspect > contentAspect) {
      drawW = rect.height * contentAspect;
      offX = (rect.width - drawW) / 2;
    } else if (boxAspect < contentAspect) {
      drawH = rect.width / contentAspect;
      offY = (rect.height - drawH) / 2;
    }
    return {
      x: Math.max(0, Math.min(1, (e.clientX - rect.left - offX) / Math.max(1, drawW))),
      y: Math.max(0, Math.min(1, (e.clientY - rect.top - offY) / Math.max(1, drawH))),
    };
  };

  // Global OS-level keyboard grab (Windows WH_KEYBOARD_LL) + JS fallback while controlling remote desk
  useEffect(() => {
    grabPausedByEscapeRef.current = false;
    setGrabPausedByEscape(false);

    if (!canSendInput) {
      nativeGrabActiveRef.current = false;
      syncGrabRef.current = null;
      void desktopApi.setKeyboardGrab(false).catch(() => {});
      return;
    }
    canvasRef.current?.focus({ preventScroll: true });

    let cancelled = false;
    let lastGrabState: boolean | null = null;
    const syncGrab = (enable: boolean, resumeFromEscape = false) => {
      if (grabPausedByEscapeRef.current && !resumeFromEscape) {
        if (lastGrabState === false) return;
        enable = false;
      }
      if (resumeFromEscape) {
        grabPausedByEscapeRef.current = false;
        setGrabPausedByEscape(false);
        lastGrabState = null;
      } else if (lastGrabState === enable) {
        return;
      }
      lastGrabState = enable;
      void desktopApi
        .setKeyboardGrab(enable, resumeFromEscape)
        .then((active) => {
          if (!cancelled) {
            nativeGrabActiveRef.current = active;
          }
        })
        .catch(() => {
          if (!cancelled) {
            nativeGrabActiveRef.current = false;
            lastGrabState = null;
          }
        });
    };
    syncGrabRef.current = syncGrab;

    syncGrab(
      document.hasFocus() &&
        !isEditableElement(document.activeElement) &&
        !grabPausedByEscapeRef.current
    );

    let unlistenGrabChanged: (() => void) | undefined;
    void desktopApi
      .subscribeEvents({
        onKeyboardGrabChanged: (payload) => {
          if (cancelled) return;
          if (!payload.enabled && payload.reason === "escape_chord") {
            grabPausedByEscapeRef.current = true;
            nativeGrabActiveRef.current = false;
            lastGrabState = false;
            heldButtonsRef.current.clear();
            setGrabPausedByEscape(true);
          } else if (!payload.enabled) {
            nativeGrabActiveRef.current = false;
            lastGrabState = false;
          } else {
            grabPausedByEscapeRef.current = false;
            nativeGrabActiveRef.current = true;
            lastGrabState = true;
            setGrabPausedByEscape(false);
          }
        },
      })
      .then((fn) => {
        if (cancelled) {
          fn();
        } else {
          unlistenGrabChanged = fn;
        }
      })
      .catch(() => {});

    const onFocusIn = (e: FocusEvent) => {
      if (grabPausedByEscapeRef.current) return;
      if (isEditableElement(e.target)) {
        syncGrab(false);
      } else {
        syncGrab(document.hasFocus());
      }
    };
    const onFocusOut = () => {
      window.setTimeout(() => {
        if (!cancelled && !grabPausedByEscapeRef.current) {
          syncGrab(
            document.hasFocus() &&
              !isEditableElement(document.activeElement) &&
              !grabPausedByEscapeRef.current
          );
        }
      }, 0);
    };
    const onWindowFocus = () => {
      if (grabPausedByEscapeRef.current) return;
      syncGrab(document.hasFocus() && !isEditableElement(document.activeElement));
    };

    // When WH_KEYBOARD_LL is active, it swallows and forwards keys directly; JS fallback runs ONLY
    // when native grab is inactive AND not paused by the Ctrl+Alt+Shift+Esc escape chord.
    const dispatchKey = (e: globalThis.KeyboardEvent, pressed: boolean) => {
      if (grabPausedByEscapeRef.current || nativeGrabActiveRef.current) {
        return;
      }
      if (isEditableElement(e.target) || isEditableElement(document.activeElement)) {
        return;
      }
      const mapped = CODE_TO_AT_SCANCODE[e.code];
      const scanCode = mapped ? mapped[0] : 0;
      const extended = mapped
        ? mapped[1]
        : e.location === 3 ||
          e.code.startsWith("Arrow") ||
          e.code === "Insert" ||
          e.code === "Delete" ||
          e.code === "Home" ||
          e.code === "End" ||
          e.code === "PageUp" ||
          e.code === "PageDown" ||
          e.code === "ControlRight" ||
          e.code === "AltRight" ||
          e.code === "MetaLeft" ||
          e.code === "MetaRight" ||
          e.code === "NumpadEnter" ||
          e.code === "NumpadDivide";
      const vkCode = e.keyCode && e.keyCode !== 229 ? e.keyCode : 0;
      if (scanCode === 0 && vkCode === 0) return;
      e.preventDefault();
      e.stopPropagation();
      void desktopApi
        .sendInputEvent({
          kind: "key_event",
          scan_code: scanCode,
          vk_code: vkCode,
          extended,
          pressed,
        })
        .catch(() => {});
    };

    const onKeyDown = (e: globalThis.KeyboardEvent) => dispatchKey(e, true);
    const onKeyUp = (e: globalThis.KeyboardEvent) => dispatchKey(e, false);
    const onWindowMouseUp = (e: globalThis.MouseEvent) => {
      const btn = mapMouseButton(e.button);
      if (!heldButtonsRef.current.has(btn)) return;
      heldButtonsRef.current.delete(btn);
      void desktopApi
        .sendInputEvent({ kind: "mouse_button", button: btn, pressed: false })
        .catch(() => {});
    };
    const onBlur = () => {
      heldButtonsRef.current.clear();
      syncGrab(false);
      void desktopApi.sendInputEvent({ kind: "release_all_keys" }).catch(() => {});
    };

    window.addEventListener("focusin", onFocusIn, true);
    window.addEventListener("focusout", onFocusOut, true);
    window.addEventListener("focus", onWindowFocus);
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("keyup", onKeyUp, true);
    window.addEventListener("mouseup", onWindowMouseUp, true);
    window.addEventListener("blur", onBlur);
    return () => {
      cancelled = true;
      unlistenGrabChanged?.();
      syncGrabRef.current = null;
      nativeGrabActiveRef.current = false;
      grabPausedByEscapeRef.current = false;
      void desktopApi.setKeyboardGrab(false).catch(() => {});
      window.removeEventListener("focusin", onFocusIn, true);
      window.removeEventListener("focusout", onFocusOut, true);
      window.removeEventListener("focus", onWindowFocus);
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("keyup", onKeyUp, true);
      window.removeEventListener("mouseup", onWindowMouseUp, true);
      window.removeEventListener("blur", onBlur);
    };
  }, [canSendInput, session.session_id_hex]);

  const handleMouseMove = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!canSendInput) return;
    const now = performance.now();
    // 60Hz mouse tracking on low-latency LAN, 40Hz on higher-RTT WAN
    const minIntervalMs = (session.session_rtt_ms ?? 999) < 35 ? 16 : 25;
    if (now - lastMoveSentAtRef.current < minIntervalMs) return;
    lastMoveSentAtRef.current = now;
    const { x, y } = normalizedCoords(e);
    void desktopApi
      .sendInputEvent({
        kind: "mouse_move",
        x_norm: x,
        y_norm: y,
        monitor_id: session.selected_monitor_id,
      })
      .catch(() => {});
  };

  const handleMouseDown = (e: MouseEvent<HTMLCanvasElement>) => {
    canvasRef.current?.focus({ preventScroll: true });
    if (!canSendInput) return;
    if (grabPausedByEscapeRef.current) {
      syncGrabRef.current?.(true, true);
    }
    const btn = mapMouseButton(e.button);
    heldButtonsRef.current.add(btn);
    void desktopApi
      .sendInputEvent({
        kind: "mouse_button",
        button: btn,
        pressed: true,
      })
      .catch(() => {});
  };

  const handleMouseUp = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!canSendInput) return;
    const btn = mapMouseButton(e.button);
    heldButtonsRef.current.delete(btn);
    void desktopApi
      .sendInputEvent({
        kind: "mouse_button",
        button: btn,
        pressed: false,
      })
      .catch(() => {});
  };

  const handleWheel = (e: WheelEvent<HTMLCanvasElement>) => {
    if (!canSendInput) return;
    // Normalize DOM deltaMode to Win32 WHEEL_DELTA units (120 per notch)
    const scale = e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 360 : 1.2;
    const dx = Math.round(-e.deltaX * scale);
    const dy = Math.round(-e.deltaY * scale);
    if (dx === 0 && dy === 0) return;
    void desktopApi
      .sendInputEvent({
        kind: "mouse_wheel",
        delta_x: dx,
        delta_y: dy,
      })
      .catch(() => {});
  };

  const handleKey = (e: KeyboardEvent<HTMLCanvasElement>, pressed: boolean) => {
    // Handled globally by the capture-phase window listener above so Persian/IME and unfocused canvas always work.
    if (!canSendInput || grabPausedByEscapeRef.current) return;
    e.preventDefault();
    void pressed;
  };

  const handleHostToggle = async (key: HostToggleKey) => {
    if (session.is_controller || pendingPermKey !== null) return;
    const nextVal = !effectivePerms[key];
    const nextPerms: PermissionProfile = {
      ...effectivePerms,
      [key]: nextVal,
      ...(key === "mouse_keyboard" ? { view_only: !nextVal } : {}),
      ...(key === "full_drive_access" && nextVal ? { file_transfer: true } : {}),
      ...(key === "file_transfer" && !nextVal ? { full_drive_access: false } : {}),
    };
    setPendingPermKey(key);
    setPermError(null);
    setOptimisticPerms(nextPerms);
    try {
      await onUpdatePermissions(nextPerms);
      setOptimisticPerms(null);
    } catch (err) {
      setOptimisticPerms(null);
      setPermError(err instanceof Error && err.message ? err.message : t.permUpdateFailed);
    } finally {
      setPendingPermKey(null);
    }
  };

  const hostPermissionItems: Array<{
    key: HostToggleKey;
    label: string;
    icon: typeof MousePointerClick;
  }> = [
    { key: "mouse_keyboard", label: t.permMouseKeyboardLabel, icon: MousePointerClick },
    { key: "audio", label: t.permAudioLabel, icon: Volume2 },
    { key: "privacy_screen", label: t.permPrivacyLabel, icon: Lock },
    { key: "clipboard", label: t.permClipboardLabel, icon: Clipboard },
    { key: "file_transfer", label: t.permFileTransferLabel, icon: FolderSync },
    { key: "full_drive_access", label: t.permFullDriveAccessLabel, icon: HardDrive },
    { key: "tcp_tunnel", label: t.permTcpTunnelLabel, icon: Network },
  ];

  const FilesOverlay = featureSlots.SessionFilesOverlay;
  const ChatOverlay = featureSlots.SessionChatOverlay;
  const WhiteboardOverlay = featureSlots.SessionWhiteboardOverlay;
  const TunnelOverlay = featureSlots.SessionTunnelOverlay;

  const handleToggleRecording = () => {
    if (!effectivePerms.view_screen) return;
    if (recording) {
      void featuresApi.stopRecording().then((st) => setRecording(st.active)).catch(() => {});
    } else {
      void featuresApi.startRecording().then((st) => setRecording(st.active)).catch(() => {});
    }
  };

  const canUseFiles = effectivePerms.file_transfer;
  const canUseBoard = effectivePerms.view_screen;
  const canUseTunnels =
    session.is_controller &&
    effectivePerms.tcp_tunnel &&
    !effectivePerms.view_only &&
    !session.view_only;
  const canUseRecord = effectivePerms.view_screen;

  return (
    <div className="session-viewport" role="region" aria-label={t.activeSession}>
      <div className="glass-chrome session-minibar" role="toolbar" aria-label={t.sessionControlsAria}>
        <span className="status-pill status-green">
          <ShieldCheck size={13} aria-hidden="true" />
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <span>{localizeTransport(session.transport_kind, isFa)}</span>
            <span>·</span>
            <span dir="ltr" className="mono ltr-num" style={{ unicodeBidi: "isolate" }}>
              {session.peer_device_id}
            </span>
          </span>
        </span>

        {session.session_rtt_ms != null && (
          <span
            className={`status-pill kc-telemetry-pill ${rttStatusClass(session.session_rtt_ms)}`}
            title={isFa ? "تاخیر رفت‌وبرگشت نشست" : "Live session RTT"}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              <span dir="ltr" className="ltr-num" style={{ unicodeBidi: "isolate" }}>
                {session.session_rtt_ms}
              </span>
              <span>{t.rttUnitMs}</span>
            </span>
          </span>
        )}

        <SessionFpsBadge
          isController={session.is_controller}
          statsRef={fpsCounterRef}
          fpsUnit={t.fpsUnit}
        />

        {canSendInput && grabPausedByEscape && (
          <button
            type="button"
            className="status-pill status-orange"
            style={{ border: "1px solid var(--border-strong)", cursor: "pointer" }}
            onClick={() => {
              canvasRef.current?.focus({ preventScroll: true });
              syncGrabRef.current?.(true, true);
            }}
            title={t.grabResumeHint}
          >
            <Keyboard size={12} aria-hidden="true" />
            <span>{`${t.grabPausedNotice} — ${t.grabResumeHint}`}</span>
          </button>
        )}

        {session.is_controller && (
          <div className="kc-readonly-badges" aria-label={t.grantedPermissions}>
            <span className={`status-pill ${canSendInput ? "status-green" : "status-orange"}`}>
              {canSendInput ? <MousePointerClick size={12} aria-hidden="true" /> : <Eye size={12} aria-hidden="true" />}
              <span>{canSendInput ? t.fullControl : t.viewOnly}</span>
            </span>
            {effectivePerms.audio && (
              <span className="status-pill status-blue">
                <Volume2 size={12} aria-hidden="true" />
                <span>{t.permAudioLabel}</span>
              </span>
            )}
            {effectivePerms.clipboard && (
              <span className="status-pill status-gray">
                <Clipboard size={12} aria-hidden="true" />
                <span>{t.permClipboardLabel}</span>
              </span>
            )}
            {effectivePerms.file_transfer && (
              <span className="status-pill status-gray">
                <FolderSync size={12} aria-hidden="true" />
                <span>{t.permFileTransferLabel}</span>
              </span>
            )}
            {effectivePerms.file_transfer && effectivePerms.full_drive_access && (
              <span className="status-pill status-blue">
                <HardDrive size={12} aria-hidden="true" />
                <span>{t.permFullDriveAccessLabel}</span>
              </span>
            )}
            {effectivePerms.tcp_tunnel && !effectivePerms.view_only && !session.view_only && (
              <span className="status-pill status-blue">
                <Network size={12} aria-hidden="true" />
                <span>{t.permTcpTunnelLabel}</span>
              </span>
            )}
            {(effectivePerms.privacy_screen || session.privacy_mode) && (
              <span className="status-pill status-orange">
                <Lock size={12} aria-hidden="true" />
                <span>{t.permPrivacyLabel}</span>
              </span>
            )}
          </div>
        )}

        {session.is_controller && session.monitors.length > 1 && effectivePerms.view_screen && (
          <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            <Monitor size={14} aria-hidden="true" />
            <select
              className="matte-input"
              style={{ minHeight: 28, width: "auto", padding: "2px 8px", fontSize: 12 }}
              value={session.selected_monitor_id}
              onChange={(e) => onSelectMonitor(Number.parseInt(e.target.value, 10))}
            >
              {session.monitors.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name} ({m.width}x{m.height})
                </option>
              ))}
            </select>
          </div>
        )}

        {!session.is_controller && (
          <div className="kc-session-perm-anchor" ref={permPopoverRef}>
            <button
              type="button"
              className="btn btn-secondary"
              style={{
                minHeight: 28,
                fontSize: 12,
                borderColor: permPopoverOpen ? "var(--border-accent)" : undefined,
              }}
              aria-expanded={permPopoverOpen}
              aria-haspopup="dialog"
              onClick={() => setPermPopoverOpen((v) => !v)}
            >
              <SlidersHorizontal size={13} aria-hidden="true" />
              <span>{t.permissionsBtn}</span>
              <ChevronDown size={13} aria-hidden="true" />
            </button>

            {permPopoverOpen && (
              <div
                className="glass-chrome kc-session-popover"
                role="dialog"
                aria-label={t.permissionsTitle}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ fontSize: 12.5, fontWeight: 700 }}>{t.permissionsTitle}</span>
                  <span className="status-pill status-blue" style={{ minHeight: 20, fontSize: 10.5 }}>
                    {effectivePerms.mouse_keyboard && !effectivePerms.view_only ? t.interactive : t.viewOnly}
                  </span>
                </div>
                <div className="secondary-text" style={{ fontSize: 11.5 }}>
                  {t.hostPermissionsHint}
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {hostPermissionItems.map((item) => {
                    const Icon = item.icon;
                    const checked = effectivePerms[item.key];
                    const busy = pendingPermKey === item.key;
                    return (
                      <div key={item.key} className={`kc-perm-row${checked ? " is-on" : ""}`}>
                        <div className="kc-perm-label">
                          <Icon
                            size={14}
                            style={{ color: checked ? "var(--accent-text)" : "var(--label-3)", flexShrink: 0 }}
                            aria-hidden="true"
                          />
                          <span>{item.label}</span>
                        </div>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={checked}
                          aria-label={item.label}
                          className="switch"
                          disabled={pendingPermKey !== null}
                          aria-busy={busy}
                          onClick={() => void handleHostToggle(item.key)}
                        >
                          <span className="switch-thumb" />
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}

        {canUseFiles && (
          <button
            type="button"
            className="btn btn-secondary"
            style={{ minHeight: 28, fontSize: 12 }}
            onClick={() => setOverlay((o) => (o === "files" ? null : "files"))}
          >
            <FolderSync size={13} aria-hidden="true" />
            <span>{t.filesBtn}</span>
          </button>
        )}

        <button
          type="button"
          className="btn btn-secondary"
          style={{ minHeight: 28, fontSize: 12 }}
          onClick={() => setOverlay((o) => (o === "chat" ? null : "chat"))}
        >
          <MessageSquare size={13} aria-hidden="true" />
          <span>{t.chatBtn}</span>
        </button>

        {canUseBoard && (
          <button
            type="button"
            className="btn btn-secondary"
            style={{ minHeight: 28, fontSize: 12 }}
            onClick={() => setOverlay((o) => (o === "whiteboard" ? null : "whiteboard"))}
          >
            <PenTool size={13} aria-hidden="true" />
            <span>{t.boardBtn}</span>
          </button>
        )}

        {canUseTunnels && (
          <button
            type="button"
            className="btn btn-secondary"
            style={{ minHeight: 28, fontSize: 12 }}
            onClick={() => setOverlay((o) => (o === "tunnels" ? null : "tunnels"))}
          >
            <Network size={13} aria-hidden="true" />
            <span>{t.tunnelsBtn}</span>
          </button>
        )}

        {canUseRecord && (
          <button
            type="button"
            className={recording ? "btn btn-destructive" : "btn btn-secondary"}
            style={{ minHeight: 28, fontSize: 12 }}
            onClick={handleToggleRecording}
          >
            {recording ? (
              <Square size={12} fill="currentColor" aria-hidden="true" />
            ) : (
              <Circle size={12} fill="currentColor" aria-hidden="true" />
            )}
            <span>{recording ? t.stopRecBtn : t.recordBtn}</span>
          </button>
        )}

        <button
          type="button"
          className="btn btn-secondary"
          style={{ minHeight: 28, fontSize: 12 }}
          onClick={onShowSafetyNumber}
        >
          <ShieldCheck size={13} aria-hidden="true" />
          <span>{t.safetyNumBtn}</span>
        </button>

        <button
          type="button"
          className="btn btn-secondary"
          style={{ minHeight: 28, fontSize: 12 }}
          onClick={onMinimize}
        >
          <Minimize2 size={13} aria-hidden="true" />
          <span>{t.dashboardBtn}</span>
        </button>

        <button
          type="button"
          className="btn btn-destructive"
          style={{ minHeight: 28, fontSize: 12 }}
          onClick={onDisconnect}
        >
          <PhoneOff size={13} aria-hidden="true" />
          <span>{t.disconnectBtn}</span>
        </button>
      </div>

      {permError && (
        <div role="alert" className="kc-session-error">
          <AlertCircle size={14} aria-hidden="true" />
          <span>{permError}</span>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            style={{ width: 22, height: 22, minWidth: 22, minHeight: 22, color: "inherit" }}
            onClick={() => setPermError(null)}
            aria-label={t.dismissError}
          >
            <X size={13} />
          </button>
        </div>
      )}

      <div className="session-canvas-wrap">
        {session.is_controller ? (
          <>
            <canvas
              ref={canvasRef}
              tabIndex={0}
              className="session-canvas"
              onMouseMove={handleMouseMove}
              onMouseDown={handleMouseDown}
              onMouseUp={handleMouseUp}
              onWheel={handleWheel}
              onContextMenu={(e) => e.preventDefault()}
              onKeyDown={(e) => handleKey(e, true)}
              onKeyUp={(e) => handleKey(e, false)}
              onBlur={() => {
                heldButtonsRef.current.clear();
                syncGrabRef.current?.(false);
                if (canSendInput) {
                  void desktopApi.sendInputEvent({ kind: "release_all_keys" }).catch(() => {});
                }
              }}
            />
            {(!hasFrame || !effectivePerms.view_screen) && (
              <div
                className="matte-card"
                style={{
                  position: "absolute",
                  textAlign: "center",
                  maxWidth: 380,
                  padding: "24px 28px",
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  gap: 10,
                }}
              >
                {effectivePerms.view_screen ? (
                  <>
                    <Loader2 size={26} className="kc-spinner" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                    <div style={{ fontWeight: 700, fontSize: 14.5 }}>{t.waitingFrameTitle}</div>
                    <div className="secondary-text">
                      {t.waitingFrameDesc}{" "}
                      <span dir="ltr" className="mono ltr-num" style={{ display: "inline-block" }}>
                        {session.peer_device_id}
                      </span>
                    </div>
                  </>
                ) : (
                  <>
                    <Lock size={26} style={{ color: "var(--orange)" }} aria-hidden="true" />
                    <div style={{ fontWeight: 700, fontSize: 14.5 }}>{t.screenPausedByHost}</div>
                  </>
                )}
              </div>
            )}
          </>
        ) : (
          <div className="matte-card kc-host-card">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <ShieldCheck size={24} style={{ color: "var(--green)", flexShrink: 0 }} aria-hidden="true" />
                <div>
                  <h2 className="title-2">{t.sharingDeskTitle}</h2>
                  <div className="secondary-text" style={{ marginTop: 2, display: "flex", alignItems: "center", gap: 6 }}>
                    <span dir="ltr" className="mono ltr-num" style={{ unicodeBidi: "isolate" }}>
                      {session.peer_device_id}
                    </span>
                    <span>·</span>
                    <span>{localizeTransport(session.transport_kind, isFa)}</span>
                  </div>
                </div>
              </div>
              <span className={`status-pill ${effectivePerms.mouse_keyboard && !effectivePerms.view_only ? "status-green" : "status-orange"}`}>
                {effectivePerms.mouse_keyboard && !effectivePerms.view_only ? t.interactive : t.viewOnly}
              </span>
            </div>

            <p className="secondary-text" style={{ margin: 0 }}>
              {t.sharingDeskDesc}
            </p>

            <div className="kc-host-perm-grid" role="group" aria-label={t.permissionsTitle}>
              {hostPermissionItems.map((item) => {
                const Icon = item.icon;
                const checked = effectivePerms[item.key];
                const busy = pendingPermKey === item.key;
                return (
                  <div key={item.key} className={`kc-perm-row${checked ? " is-on" : ""}`}>
                    <div className="kc-perm-label">
                      <Icon
                        size={14}
                        style={{ color: checked ? "var(--accent-text)" : "var(--label-3)", flexShrink: 0 }}
                        aria-hidden="true"
                      />
                      <span>{item.label}</span>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={checked}
                      aria-label={item.label}
                      className="switch"
                      disabled={pendingPermKey !== null}
                      aria-busy={busy}
                      onClick={() => void handleHostToggle(item.key)}
                    >
                      <span className="switch-thumb" />
                    </button>
                  </div>
                );
              })}
            </div>

            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, paddingTop: 4 }}>
              <span className="secondary-text" style={{ fontSize: 11.5 }}>
                {isFa
                  ? "کاربر متصل نمی‌تواند روی این پنجره کلیک کند یا دسترسی‌ها را تغییر دهد."
                  : "Remote user cannot click or change permissions in this window."}
              </span>
              <button type="button" className="btn btn-destructive" onClick={onDisconnect}>
                <PhoneOff size={14} aria-hidden="true" />
                <span>{t.stopSharing}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {overlay === "files" && canUseFiles && FilesOverlay && (
        <FilesOverlay session={session} onClose={() => setOverlay(null)} />
      )}
      {overlay === "chat" && ChatOverlay && (
        <ChatOverlay session={session} onClose={() => setOverlay(null)} />
      )}
      {overlay === "whiteboard" && canUseBoard && WhiteboardOverlay && (
        <WhiteboardOverlay session={session} onClose={() => setOverlay(null)} />
      )}
      {overlay === "tunnels" && canUseTunnels && TunnelOverlay && (
        <TunnelOverlay session={session} onClose={() => setOverlay(null)} />
      )}
    </div>
  );
}
