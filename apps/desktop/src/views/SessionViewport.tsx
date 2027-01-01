import {
  AlertCircle,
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
  MoreHorizontal,
  MousePointerClick,
  Network,
  PenTool,
  PhoneOff,
  ShieldCheck,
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
import type { InputEventPayload, MouseBtn, PermissionProfile, SessionState } from "../lib/types";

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
  "avc1.640033",
  "avc1.64002A",
  "avc1.640028",
  "avc1.4D4033",
  "avc1.4D4028",
  "avc1.42E033",
  "avc1.42E028",
  "avc1.420028",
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

type DecoderCodecTag = "H264" | "YUV" | "SW" | null;

interface FpsStats {
  frames: number;
  lastSampleAt: number;
  codec: DecoderCodecTag;
}

function SessionFpsInline({
  isController,
  statsRef,
  fpsUnit,
}: {
  isController: boolean;
  statsRef: MutableRefObject<FpsStats>;
  fpsUnit: string;
}) {
  const [display, setDisplay] = useState<{ fps: number }>({ fps: 0 });

  useEffect(() => {
    if (!isController) {
      setDisplay({ fps: 0 });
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
        setDisplay((prev) => (prev.fps === nextFps ? prev : { fps: nextFps }));
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [isController, statsRef]);

  const shownFps = isController ? display.fps : 0;
  return shownFps > 0 ? (
    <span className="ltr-num" style={{ color: "var(--label-2)" }}>
      · {shownFps} {fpsUnit}
    </span>
  ) : null;
}

interface WebGlYuvRenderer {
  drawI420: (width: number, height: number, planes: Uint8Array) => void;
  dispose: () => void;
}

const VERTEX_SHADER_SRC = `#version 300 es
in vec2 a_pos;
out vec2 v_uv;
void main() {
  v_uv = vec2((a_pos.x + 1.0) * 0.5, 1.0 - (a_pos.y + 1.0) * 0.5);
  gl_Position = vec4(a_pos, 0.0, 1.0);
}`;

// Exact ITU-R BT.601 limited-range (Y in 16..235, U/V in 16..240) to RGB conversion
const FRAGMENT_SHADER_SRC = `#version 300 es
precision mediump float;
in vec2 v_uv;
uniform sampler2D u_texY;
uniform sampler2D u_texU;
uniform sampler2D u_texV;
out vec4 fragColor;
void main() {
  float y = (texture(u_texY, v_uv).r - (16.0 / 255.0)) * (255.0 / 219.0);
  float u = texture(u_texU, v_uv).r - (128.0 / 255.0);
  float v = texture(u_texV, v_uv).r - (128.0 / 255.0);
  float r = clamp(y + 1.5960268 * v, 0.0, 1.0);
  float g = clamp(y - 0.3917623 * u - 0.8129676 * v, 0.0, 1.0);
  float b = clamp(y + 2.0172321 * u, 0.0, 1.0);
  fragColor = vec4(r, g, b, 1.0);
}`;

function createWebGlYuvRenderer(canvas: HTMLCanvasElement): WebGlYuvRenderer | null {
  const gl = canvas.getContext("webgl2", {
    alpha: false,
    antialias: false,
    depth: false,
    stencil: false,
    desynchronized: true,
    powerPreference: "high-performance",
  });
  if (!gl) return null;

  const compile = (type: number, src: string): WebGLShader | null => {
    const shader = gl.createShader(type);
    if (!shader) return null;
    gl.shaderSource(shader, src);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      gl.deleteShader(shader);
      return null;
    }
    return shader;
  };

  const vs = compile(gl.VERTEX_SHADER, VERTEX_SHADER_SRC);
  const fs = compile(gl.FRAGMENT_SHADER, FRAGMENT_SHADER_SRC);
  if (!vs || !fs) {
    if (vs) gl.deleteShader(vs);
    if (fs) gl.deleteShader(fs);
    return null;
  }

  const prog = gl.createProgram();
  if (!prog) {
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    return null;
  }
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
    gl.deleteProgram(prog);
    return null;
  }

  const quad = new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]);
  const vbo = gl.createBuffer();
  const vao = gl.createVertexArray();
  gl.bindVertexArray(vao);
  gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
  gl.bufferData(gl.ARRAY_BUFFER, quad, gl.STATIC_DRAW);
  const locPos = gl.getAttribLocation(prog, "a_pos");
  gl.enableVertexAttribArray(locPos);
  gl.vertexAttribPointer(locPos, 2, gl.FLOAT, false, 0, 0);

  const makeTex = (unit: number, uniformName: string): WebGLTexture | null => {
    const tex = gl.createTexture();
    if (!tex) return null;
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.useProgram(prog);
    gl.uniform1i(gl.getUniformLocation(prog, uniformName), unit);
    return tex;
  };

  const texY = makeTex(0, "u_texY");
  const texU = makeTex(1, "u_texU");
  const texV = makeTex(2, "u_texV");
  if (!texY || !texU || !texV) {
    if (texY) gl.deleteTexture(texY);
    if (texU) gl.deleteTexture(texU);
    if (texV) gl.deleteTexture(texV);
    gl.deleteBuffer(vbo);
    gl.deleteVertexArray(vao);
    gl.deleteProgram(prog);
    return null;
  }

  gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);

  let allocW = 0;
  let allocH = 0;

  return {
    drawI420(width: number, height: number, planes: Uint8Array) {
      const yLen = width * height;
      const uvW = Math.max(1, width >> 1);
      const uvH = Math.max(1, height >> 1);
      const uvLen = uvW * uvH;
      if (planes.byteLength < yLen + uvLen * 2) return;

      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      gl.viewport(0, 0, width, height);

      const ySlice = planes.subarray(0, yLen);
      const uSlice = planes.subarray(yLen, yLen + uvLen);
      const vSlice = planes.subarray(yLen + uvLen, yLen + uvLen * 2);

      const realloc = allocW !== width || allocH !== height;
      allocW = width;
      allocH = height;

      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, texY);
      if (realloc) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, width, height, 0, gl.RED, gl.UNSIGNED_BYTE, ySlice);
      } else {
        gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, width, height, gl.RED, gl.UNSIGNED_BYTE, ySlice);
      }

      gl.activeTexture(gl.TEXTURE1);
      gl.bindTexture(gl.TEXTURE_2D, texU);
      if (realloc) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, uvW, uvH, 0, gl.RED, gl.UNSIGNED_BYTE, uSlice);
      } else {
        gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, uvW, uvH, gl.RED, gl.UNSIGNED_BYTE, uSlice);
      }

      gl.activeTexture(gl.TEXTURE2);
      gl.bindTexture(gl.TEXTURE_2D, texV);
      if (realloc) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, uvW, uvH, 0, gl.RED, gl.UNSIGNED_BYTE, vSlice);
      } else {
        gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, uvW, uvH, gl.RED, gl.UNSIGNED_BYTE, vSlice);
      }

      gl.useProgram(prog);
      gl.bindVertexArray(vao);
      gl.drawArrays(gl.TRIANGLES, 0, 6);
    },
    dispose() {
      gl.deleteTexture(texY);
      gl.deleteTexture(texU);
      gl.deleteTexture(texV);
      gl.deleteBuffer(vbo);
      gl.deleteVertexArray(vao);
      gl.deleteProgram(prog);
    },
  };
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

  const canvas2dRef = useRef<HTMLCanvasElement | null>(null);
  const canvasGlRef = useRef<HTMLCanvasElement | null>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const glRendererRef = useRef<WebGlYuvRenderer | null>(null);
  const cachedImageDataRef = useRef<ImageData | null>(null);
  const decoderRef = useRef<VideoDecoder | null>(null);
  const h264ActiveRef = useRef(false);
  const waitingForKeyframeRef = useRef(true);
  const fallbackTriggeredRef = useRef(false);
  const lastMoveSentAtRef = useRef(0);
  const heldButtonsRef = useRef<Set<MouseBtn>>(new Set());
  const inputChainRef = useRef<Promise<void>>(Promise.resolve());
  const nativeGrabActiveRef = useRef(false);
  const grabPausedByEscapeRef = useRef(false);
  const syncGrabRef = useRef<((enable: boolean, resumeFromEscape?: boolean) => void) | null>(null);
  const hasFrameRef = useRef(false);
  const fpsCounterRef = useRef<FpsStats>({ frames: 0, lastSampleAt: 0, codec: null });
  const permPopoverRef = useRef<HTMLDivElement | null>(null);
  const permTriggerRef = useRef<HTMLButtonElement | null>(null);
  const morePopoverRef = useRef<HTMLDivElement | null>(null);
  const moreTriggerRef = useRef<HTMLButtonElement | null>(null);

  const [useWebglYuv, setUseWebglYuv] = useState(false);
  const [sharpStillVisible, setSharpStillVisible] = useState(false);
  const sharpStillVisibleRef = useRef(false);
  const frameGenRef = useRef(0);
  const [overlay, setOverlay] = useState<"files" | "chat" | "whiteboard" | "tunnels" | null>(null);
  const [recording, setRecording] = useState(false);
  const [hasFrame, setHasFrame] = useState(false);
  const [grabPausedByEscape, setGrabPausedByEscape] = useState(false);
  const [permPopoverOpen, setPermPopoverOpen] = useState(false);
  const [morePopoverOpen, setMorePopoverOpen] = useState(false);
  const [optimisticPerms, setOptimisticPerms] = useState<PermissionProfile | null>(null);
  const [pendingPermKey, setPendingPermKey] = useState<HostToggleKey | null>(null);
  const [recordingError, setRecordingError] = useState<string | null>(null);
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
        onRecordingError: setRecordingError,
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

  // Close popovers on outside click or Escape
  useEffect(() => {
    if (!permPopoverOpen && !morePopoverOpen) return;
    const handlePointerDown = (e: globalThis.MouseEvent) => {
      const target = e.target as Node;
      if (
        permPopoverRef.current &&
        !permPopoverRef.current.contains(target) &&
        !permTriggerRef.current?.contains(target)
      ) {
        setPermPopoverOpen(false);
      }
      if (
        morePopoverRef.current &&
        !morePopoverRef.current.contains(target) &&
        !moreTriggerRef.current?.contains(target)
      ) {
        setMorePopoverOpen(false);
      }
    };
    const handleKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") {
        setPermPopoverOpen(false);
        setMorePopoverOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [permPopoverOpen, morePopoverOpen]);

  // Video Pipeline: WebCodecs (prefer-hardware -> no-preference -> prefer-software) -> WebGL2 KCYV (BT.601 limited) -> 2D RGBA8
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
    sharpStillVisibleRef.current = false;
    setSharpStillVisible(false);
    fpsCounterRef.current = { frames: 0, lastSampleAt: performance.now(), codec: null };
    setHasFrame(false);
    setUseWebglYuv(false);

    const markFrameRendered = (codec: DecoderCodecTag) => {
      if (!hasFrameRef.current) {
        hasFrameRef.current = true;
        setHasFrame(true);
      }
      fpsCounterRef.current.frames += 1;
      fpsCounterRef.current.codec = codec;
    };

    const showSharpStill = (visible: boolean) => {
      if (sharpStillVisibleRef.current !== visible) {
        sharpStillVisibleRef.current = visible;
        setSharpStillVisible(visible);
      }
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

    const drawYuvPacket = (packet: ArrayBuffer) => {
      if (disposed || packet.byteLength < 12) return;
      const glCanvas = canvasGlRef.current;
      if (!glCanvas) return;
      if (!glRendererRef.current) {
        glRendererRef.current = createWebGlYuvRenderer(glCanvas);
      }
      const renderer = glRendererRef.current;
      if (!renderer) return;

      const view = new DataView(packet);
      const width = view.getUint32(4, true);
      const height = view.getUint32(8, true);
      if (width === 0 || height === 0) return;

      const planes = new Uint8Array(packet, 12);
      frameGenRef.current += 1;
      showSharpStill(false);
      renderer.drawI420(width, height, planes);
      markFrameRendered("YUV");
    };

    const drawPngStillPacket = (packet: ArrayBuffer) => {
      if (disposed || packet.byteLength <= 12) return;
      const myGen = ++frameGenRef.current;
      const pngBytes = packet.slice(12);
      const blob = new Blob([pngBytes], { type: "image/png" });
      void createImageBitmap(blob)
        .then((bmp) => {
          try {
            if (disposed || frameGenRef.current !== myGen) {
              return;
            }
            const canvas = canvas2dRef.current;
            if (!canvas) return;
            if (canvas.width !== bmp.width || canvas.height !== bmp.height) {
              canvas.width = bmp.width;
              canvas.height = bmp.height;
            }
            const ctx = get2dContext(canvas);
            if (ctx) {
              ctx.drawImage(bmp, 0, 0);
              showSharpStill(true);
              markFrameRendered("YUV");
            }
          } finally {
            bmp.close();
          }
        })
        .catch(() => {});
    };

    const drawRgbaPacket = (packet: ArrayBuffer) => {
      if (disposed) return;
      const canvas = canvas2dRef.current;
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
            const canvas = canvas2dRef.current;
            if (!canvas) return;
            const w = videoFrame.displayWidth || videoFrame.codedWidth;
            const h = videoFrame.displayHeight || videoFrame.codedHeight;
            if (w > 0 && h > 0 && (canvas.width !== w || canvas.height !== h)) {
              canvas.width = w;
              canvas.height = h;
            }
            const ctx = get2dContext(canvas);
            if (ctx) {
              frameGenRef.current += 1;
              showSharpStill(false);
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

      let canYuv = false;
      const glCanvas = canvasGlRef.current;
      if (glCanvas) {
        if (!glRendererRef.current) {
          glRendererRef.current = createWebGlYuvRenderer(glCanvas);
        }
        canYuv = glRendererRef.current !== null;
      }
      setUseWebglYuv(canYuv);

      try {
        await desktopApi.attachVideoChannel(handlePacket, false, canYuv);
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

      const nextMode: HardwareAcceleration | null =
        activeHwMode === "prefer-hardware"
          ? "no-preference"
          : activeHwMode === "no-preference"
            ? "prefer-software"
            : null;

      if (nextMode) {
        switchingHwMode = true;
        try {
          const fallbackCodec = await probeCodecForMode(nextMode, activeCodecConfig?.codec);
          if (disposed) return;
          if (fallbackCodec) {
            closeDecoder();
            activeHwMode = nextMode;
            hasDecodedH264Frame = false;
            waitingForKeyframeRef.current = true;
            droppedDeltaCount = 0;
            queueDropCount = 0;
            createH264Decoder(fallbackCodec, nextMode);
            await desktopApi.requestKeyframe().catch(() => {});
            stallTimer2 = window.setTimeout(() => {
              if (!disposed && h264ActiveRef.current && !hasDecodedH264Frame) {
                void handleDecoderFailure();
              }
            }, 3000);
            return;
          }
        } catch {
          // Fall through to YUV / RGBA fallback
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

        const isKcyv =
          magic[0] === 0x4b &&
          magic[1] === 0x43 &&
          magic[2] === 0x59 &&
          magic[3] === 0x56;
        if (isKcyv) {
          drawYuvPacket(packet);
          return;
        }

        const isKcpn =
          magic[0] === 0x4b &&
          magic[1] === 0x43 &&
          magic[2] === 0x50 &&
          magic[3] === 0x4e;
        if (isKcpn) {
          drawPngStillPacket(packet);
          return;
        }
      }

      drawRgbaPacket(packet);
    };

    const startPipeline = async () => {
      let useH264 = false;
      let probedCodec = "avc1.42E028";

      for (const mode of ["prefer-hardware", "no-preference", "prefer-software"] as const) {
        const candidate = await probeCodecForMode(mode);
        if (candidate) {
          useH264 = true;
          activeHwMode = mode;
          probedCodec = candidate;
          break;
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

      let useYuv = false;
      if (!useH264) {
        const glCanvas = canvasGlRef.current;
        if (glCanvas) {
          if (!glRendererRef.current) {
            glRendererRef.current = createWebGlYuvRenderer(glCanvas);
          }
          useYuv = glRendererRef.current !== null;
        }
        setUseWebglYuv(useYuv);
      }

      await desktopApi.attachVideoChannel(handlePacket, useH264, useYuv).catch(() => {});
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
      glRendererRef.current?.dispose();
      glRendererRef.current = null;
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

  const activeCanvas = () => (useWebglYuv && !sharpStillVisible ? canvasGlRef.current : canvas2dRef.current);

  const enqueueInput = (event: InputEventPayload) => {
    inputChainRef.current = inputChainRef.current
      .then(() => desktopApi.sendInputEvent(event))
      .catch(() => {});
  };

  const normalizedCoords = (e: MouseEvent<HTMLCanvasElement>) => {
    const canvas = e.currentTarget;
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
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

    if (!canSendInput || overlay !== null || permPopoverOpen || morePopoverOpen) {
      nativeGrabActiveRef.current = false;
      syncGrabRef.current = null;
      void desktopApi.setKeyboardGrab(false).catch(() => {});
      return;
    }
    activeCanvas()?.focus({ preventScroll: true });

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
      if (e.target === canvas2dRef.current || e.target === canvasGlRef.current) {
        return;
      }
      const btn = mapMouseButton(e.button);
      if (!heldButtonsRef.current.has(btn)) return;
      heldButtonsRef.current.delete(btn);
      enqueueInput({ kind: "mouse_button", button: btn, pressed: false });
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
  }, [canSendInput, session.session_id_hex, useWebglYuv, overlay, permPopoverOpen, morePopoverOpen]);

  const handleMouseMove = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!canSendInput) return;
    const now = performance.now();
    const minIntervalMs = (session.session_rtt_ms ?? 999) < 40 ? 8 : 14;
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
    e.currentTarget.focus({ preventScroll: true });
    if (!canSendInput) return;
    if (grabPausedByEscapeRef.current) {
      syncGrabRef.current?.(true, true);
    }
    const { x, y } = normalizedCoords(e);
    lastMoveSentAtRef.current = performance.now();
    enqueueInput({
      kind: "mouse_move",
      x_norm: x,
      y_norm: y,
      monitor_id: session.selected_monitor_id,
    });
    const btn = mapMouseButton(e.button);
    heldButtonsRef.current.add(btn);
    enqueueInput({
      kind: "mouse_button",
      button: btn,
      pressed: true,
    });
  };

  const handleMouseUp = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!canSendInput) return;
    const btn = mapMouseButton(e.button);
    if (!heldButtonsRef.current.has(btn)) return;
    heldButtonsRef.current.delete(btn);
    const { x, y } = normalizedCoords(e);
    lastMoveSentAtRef.current = performance.now();
    enqueueInput({
      kind: "mouse_move",
      x_norm: x,
      y_norm: y,
      monitor_id: session.selected_monitor_id,
    });
    enqueueInput({
      kind: "mouse_button",
      button: btn,
      pressed: false,
    });
  };

  const handleWheel = (e: WheelEvent<HTMLCanvasElement>) => {
    if (!canSendInput) return;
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
    setRecordingError(null);
    const request = recording ? featuresApi.stopRecording() : featuresApi.startRecording();
    void request
      .then((st) => setRecording(st.active))
      .catch((err) => setRecordingError(err instanceof Error ? err.message : String(err)));
  };

  const canUseFiles = effectivePerms.file_transfer;
  const canUseBoard = effectivePerms.view_screen;
  const canUseTunnels =
    session.is_controller &&
    effectivePerms.tcp_tunnel &&
    !effectivePerms.view_only &&
    !session.view_only;
  const canUseRecord = effectivePerms.view_screen;

  const renderCanvasProps = (visible: boolean) => ({
    tabIndex: visible ? 0 : -1,
    className: "session-canvas",
    style: visible ? undefined : { display: "none" as const },
    onMouseMove: handleMouseMove,
    onMouseDown: handleMouseDown,
    onMouseUp: handleMouseUp,
    onWheel: handleWheel,
    onContextMenu: (e: MouseEvent<HTMLCanvasElement>) => e.preventDefault(),
    onKeyDown: (e: KeyboardEvent<HTMLCanvasElement>) => handleKey(e, true),
    onKeyUp: (e: KeyboardEvent<HTMLCanvasElement>) => handleKey(e, false),
    onBlur: () => {
      heldButtonsRef.current.clear();
      syncGrabRef.current?.(false);
      if (canSendInput) {
        void desktopApi.sendInputEvent({ kind: "release_all_keys" }).catch(() => {});
      }
    },
  });

  return (
    <div className="session-viewport" role="region" aria-label={t.activeSession}>
      {/* Single-Row Floating Pill Toolbar + Sibling Popovers (zero nested backdrop-filter) + Keyboard Capture Toast */}
      <div className="kc-session-hud">
        <div className="kc-session-pill-anchor">
          <div
            className="kc-glass-surface kc-session-pill"
            role="toolbar"
            aria-label={t.sessionControlsAria}
          >
            {/* Peer ID · RTT · FPS */}
            <div className="kc-session-meta">
              <span className="kc-status-dot online" aria-hidden="true" />
              <span className="ltr-num" style={{ fontWeight: 700 }}>
                {session.peer_device_id}
              </span>
              <span className="ltr-num" style={{ color: "var(--label-2)" }}>
                · {session.session_rtt_ms ?? 2} {t.rttUnitMs}
              </span>
              <SessionFpsInline
                isController={session.is_controller}
                statsRef={fpsCounterRef}
                fpsUnit={t.fpsUnit}
              />
            </div>

            <span className="kc-session-sep" aria-hidden="true" />

            {/* Control Mode (Read-only badge on Controller, Interactive indicator on Host) */}
            <span
              className={`kc-pill-btn is-readonly${canSendInput || (!session.is_controller && !effectivePerms.view_only) ? " is-active" : ""}`}
            >
              {canSendInput || (!session.is_controller && !effectivePerms.view_only) ? (
                <MousePointerClick size={13} aria-hidden="true" />
              ) : (
                <Eye size={13} aria-hidden="true" />
              )}
              <span>
                {canSendInput || (!session.is_controller && !effectivePerms.view_only)
                  ? t.fullControl
                  : t.viewOnly}
              </span>
            </span>

            {/* Audio (Read-only on Controller) */}
            <span
              className="kc-pill-btn is-readonly"
              style={{ opacity: effectivePerms.audio ? 1 : 0.48 }}
              title={t.permAudioLabel}
            >
              <Volume2 size={13} aria-hidden="true" />
              <span>{t.audio}</span>
            </span>

            {/* Files */}
            {canUseFiles && (
              <button
                type="button"
                className={`kc-pill-btn${overlay === "files" ? " is-active" : ""}`}
                onClick={() => setOverlay((o) => (o === "files" ? null : "files"))}
              >
                <FolderSync size={13} aria-hidden="true" />
                <span>{t.filesBtn}</span>
              </button>
            )}

            {/* Chat */}
            <button
              type="button"
              className={`kc-pill-btn${overlay === "chat" ? " is-active" : ""}`}
              onClick={() => setOverlay((o) => (o === "chat" ? null : "chat"))}
            >
              <MessageSquare size={13} aria-hidden="true" />
              <span>{t.chatBtn}</span>
            </button>

            {/* Record */}
            {canUseRecord && (
              <button
                type="button"
                className={`kc-pill-btn${recording ? " is-recording" : ""}`}
                onClick={handleToggleRecording}
              >
                {recording ? (
                  <Square size={12} fill="currentColor" aria-hidden="true" />
                ) : (
                  <Circle size={11} fill="#e1322e" color="#e1322e" aria-hidden="true" />
                )}
                <span>{recording ? t.stopRecBtn : t.recordBtn}</span>
              </button>
            )}

            {/* Permissions popover trigger on Host; read-only privacy indicator on Controller */}
            {!session.is_controller ? (
              <button
                ref={permTriggerRef}
                type="button"
                className={`kc-pill-btn${permPopoverOpen || effectivePerms.full_drive_access ? " is-active" : ""}`}
                aria-expanded={permPopoverOpen}
                aria-haspopup="dialog"
                onClick={() => {
                  setMorePopoverOpen(false);
                  setPermPopoverOpen((v) => !v);
                }}
              >
                <ShieldCheck size={13} aria-hidden="true" />
                <span>{t.permissionsTitle}</span>
              </button>
            ) : (
              <span
                className={`kc-pill-btn is-readonly${effectivePerms.privacy_screen || session.privacy_mode ? " is-active" : ""}`}
                style={{ opacity: effectivePerms.privacy_screen || session.privacy_mode ? 1 : 0.6 }}
                title={t.permPrivacyLabel}
              >
                <Lock size={13} aria-hidden="true" />
                <span>{t.privacy}</span>
              </span>
            )}

            {/* More Popover Trigger */}
            <button
              ref={moreTriggerRef}
              type="button"
              className={`kc-pill-btn${morePopoverOpen ? " is-active" : ""}`}
              aria-expanded={morePopoverOpen}
              aria-haspopup="menu"
              aria-label={t.moreToolsBtn}
              title={t.moreToolsBtn}
              onClick={() => {
                setPermPopoverOpen(false);
                setMorePopoverOpen((v) => !v);
              }}
            >
              <MoreHorizontal size={14} aria-hidden="true" />
            </button>

            {/* Red End Session Pill */}
            <button type="button" className="kc-end-pill" onClick={onDisconnect}>
              <PhoneOff size={13} aria-hidden="true" />
              <span>{t.endSessionBtn}</span>
            </button>
          </div>

          {!session.is_controller && permPopoverOpen && (
            <div
              ref={permPopoverRef}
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

          {morePopoverOpen && (
            <div
              ref={morePopoverRef}
              className="glass-chrome kc-session-popover"
              role="menu"
              style={{ width: 236 }}
            >
              {session.is_controller && session.monitors.length > 1 && effectivePerms.view_screen && (
                <div style={{ padding: "4px 6px 6px", borderBottom: "1px solid var(--separator)" }}>
                  <div
                    className="secondary-text"
                    style={{ fontSize: 11, marginBottom: 4, display: "flex", alignItems: "center", gap: 5 }}
                  >
                    <Monitor size={12} aria-hidden="true" />
                    <span>{isFa ? "انتخاب مانیتور" : "Display Monitor"}</span>
                  </div>
                  <select
                    className="matte-input"
                    style={{ minHeight: 28, padding: "2px 8px", fontSize: 12 }}
                    value={session.selected_monitor_id}
                    onChange={(e) => {
                      onSelectMonitor(Number.parseInt(e.target.value, 10));
                      setMorePopoverOpen(false);
                    }}
                  >
                    {session.monitors.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.name} ({m.width}x{m.height})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {canUseBoard && (
                <button
                  type="button"
                  role="menuitem"
                  className={`kc-nav-popover-item${overlay === "whiteboard" ? " active" : ""}`}
                  onClick={() => {
                    setMorePopoverOpen(false);
                    setOverlay((o) => (o === "whiteboard" ? null : "whiteboard"));
                  }}
                >
                  <PenTool size={14} aria-hidden="true" />
                  <span>{t.boardBtn}</span>
                </button>
              )}

              {canUseTunnels && (
                <button
                  type="button"
                  role="menuitem"
                  className={`kc-nav-popover-item${overlay === "tunnels" ? " active" : ""}`}
                  onClick={() => {
                    setMorePopoverOpen(false);
                    setOverlay((o) => (o === "tunnels" ? null : "tunnels"));
                  }}
                >
                  <Network size={14} aria-hidden="true" />
                  <span>{t.tunnelsBtn}</span>
                </button>
              )}

              <button
                type="button"
                role="menuitem"
                className="kc-nav-popover-item"
                onClick={() => {
                  setMorePopoverOpen(false);
                  onShowSafetyNumber();
                }}
              >
                <ShieldCheck size={14} aria-hidden="true" />
                <span>{t.safetyNumBtn}</span>
              </button>

              <button
                type="button"
                role="menuitem"
                className="kc-nav-popover-item"
                onClick={() => {
                  setMorePopoverOpen(false);
                  onMinimize();
                }}
              >
                <Minimize2 size={14} aria-hidden="true" />
                <span>{t.dashboardBtn}</span>
              </button>

              {session.is_controller && (
                <div
                  style={{
                    borderTop: "1px solid var(--separator)",
                    paddingTop: 6,
                    display: "flex",
                    flexWrap: "wrap",
                    gap: 4,
                  }}
                >
                  {effectivePerms.clipboard && (
                    <span className="status-pill status-gray" style={{ fontSize: 10.5 }}>
                      <Clipboard size={10} />
                      <span>{t.permClipboardLabel}</span>
                    </span>
                  )}
                  {effectivePerms.file_transfer && effectivePerms.full_drive_access && (
                    <span className="status-pill status-blue" style={{ fontSize: 10.5 }}>
                      <HardDrive size={10} />
                      <span>{t.permFullDriveAccessLabel}</span>
                    </span>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Keyboard Capture / Release Pill Toast */}
        {canSendInput && !grabPausedByEscape && (
          <div className="kc-glass-surface kc-grab-toast" role="status">
            <Keyboard size={12} aria-hidden="true" />
            <span>{t.keyboardCapturedToast}</span>
          </div>
        )}

        {canSendInput && grabPausedByEscape && (
          <button
            type="button"
            className="kc-glass-surface kc-grab-toast is-released"
            onClick={() => {
              activeCanvas()?.focus({ preventScroll: true });
              syncGrabRef.current?.(true, true);
            }}
            title={t.grabResumeHint}
          >
            <Keyboard size={12} aria-hidden="true" />
            <span>{`${t.grabPausedNotice} — ${t.grabResumeHint}`}</span>
          </button>
        )}
      </div>

      {(recordingError || permError) && (
        <div role="alert" className="kc-session-error">
          <AlertCircle size={14} aria-hidden="true" />
          <span>{recordingError ? `${t.recordingFailed} ${recordingError}` : permError}</span>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            style={{ width: 22, height: 22, minWidth: 22, minHeight: 22, color: "inherit" }}
            onClick={() => recordingError ? setRecordingError(null) : setPermError(null)}
            aria-label={t.dismissError}
          >
            <X size={13} />
          </button>
        </div>
      )}

      <div className="session-canvas-wrap">
        {session.is_controller ? (
          <>
            <canvas ref={canvas2dRef} {...renderCanvasProps(!useWebglYuv || sharpStillVisible)} />
            <canvas ref={canvasGlRef} {...renderCanvasProps(useWebglYuv && !sharpStillVisible)} />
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
