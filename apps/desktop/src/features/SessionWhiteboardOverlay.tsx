import { PenTool, RotateCcw, Trash2, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type PointerEvent } from "react";
import type { FeatureOverlayProps } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import { featuresApi, type WhiteboardStrokeDto } from "./api";

const PALETTE = [
  { labelFa: "قرمز", labelEn: "Red", rgba: 0xff3b30ff, css: "#ff3b30" },
  { labelFa: "آبی", labelEn: "Blue", rgba: 0x007affff, css: "#007aff" },
  { labelFa: "سبز", labelEn: "Green", rgba: 0x34c759ff, css: "#34c759" },
  { labelFa: "نارنجی", labelEn: "Orange", rgba: 0xff9500ff, css: "#ff9500" },
  { labelFa: "سفید", labelEn: "White", rgba: 0xffffffff, css: "#ffffff" },
];

const WIDTHS = [
  { labelFa: "نازک", labelEn: "Fine", value: 0.0028 },
  { labelFa: "متوسط", labelEn: "Med", value: 0.0055 },
  { labelFa: "ضخیم", labelEn: "Bold", value: 0.011 },
];

function rgbaToCss(rgba: number): string {
  const r = (rgba >>> 24) & 0xff;
  const g = (rgba >>> 16) & 0xff;
  const b = (rgba >>> 8) & 0xff;
  const a = (rgba & 0xff) / 255;
  return `rgba(${r}, ${g}, ${b}, ${a.toFixed(3)})`;
}

export function SessionWhiteboardOverlay({ session, onClose }: FeatureOverlayProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [strokes, setStrokes] = useState<WhiteboardStrokeDto[]>([]);
  const [color, setColor] = useState<number>(PALETTE[0].rgba);
  const [widthNorm, setWidthNorm] = useState<number>(WIDTHS[1].value);
  const activeStrokeId = useRef<number | null>(null);
  const ownStrokeIds = useRef<number[]>([]);
  const lastPointSentAt = useRef<number>(0);

  const canDraw = session.state === "active" && (session.permissions?.view_screen ?? false);

  const redraw = useCallback((list: WhiteboardStrokeDto[]) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const targetW = Math.max(1, Math.floor(rect.width * dpr));
    const targetH = Math.max(1, Math.floor(rect.height * dpr));
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.lineCap = "round";
    ctx.lineJoin = "round";

    for (const s of list) {
      if (s.points.length === 0) continue;
      ctx.strokeStyle = rgbaToCss(s.color_rgba);
      ctx.fillStyle = ctx.strokeStyle;
      ctx.lineWidth = Math.max(1.5, s.width_norm * canvas.width);
      if (s.points.length === 1) {
        ctx.beginPath();
        ctx.arc(
          s.points[0].x_norm * canvas.width,
          s.points[0].y_norm * canvas.height,
          ctx.lineWidth / 2,
          0,
          Math.PI * 2
        );
        ctx.fill();
        continue;
      }
      ctx.beginPath();
      ctx.moveTo(s.points[0].x_norm * canvas.width, s.points[0].y_norm * canvas.height);
      for (let i = 1; i < s.points.length; i += 1) {
        ctx.lineTo(s.points[i].x_norm * canvas.width, s.points[i].y_norm * canvas.height);
      }
      ctx.stroke();
    }
  }, []);

  useEffect(() => {
    void featuresApi.getWhiteboardStrokes().then(setStrokes).catch(() => {});
    let unsub: (() => void) | undefined;
    featuresApi
      .subscribeFeatureEvents({
        onWhiteboardUpdate: (next) => {
          setStrokes(next);
        },
      })
      .then((fn) => {
        unsub = fn;
      })
      .catch(() => {});
    return () => {
      unsub?.();
    };
  }, []);

  useEffect(() => {
    redraw(strokes);
  }, [strokes, redraw]);

  useEffect(() => {
    const onResize = () => redraw(strokes);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [strokes, redraw]);

  const toNorm = (e: PointerEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
    return {
      x: Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width)),
      y: Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height)),
    };
  };

  const handlePointerDown = (e: PointerEvent<HTMLCanvasElement>) => {
    if (!canDraw) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    const { x, y } = toNorm(e);
    const strokeId = Date.now() * 1000 + Math.floor(Math.random() * 1000);
    activeStrokeId.current = strokeId;
    ownStrokeIds.current.push(strokeId);
    lastPointSentAt.current = performance.now();

    void featuresApi
      .sendWhiteboardOp({
        kind: "stroke_start",
        stroke_id: strokeId,
        color_rgba: color,
        width_norm: widthNorm,
        x_norm: x,
        y_norm: y,
      })
      .then(setStrokes)
      .catch(() => {});
  };

  const handlePointerMove = (e: PointerEvent<HTMLCanvasElement>) => {
    const sid = activeStrokeId.current;
    if (sid === null || !canDraw) return;
    const now = performance.now();
    if (now - lastPointSentAt.current < 16) return;
    lastPointSentAt.current = now;
    const { x, y } = toNorm(e);

    void featuresApi
      .sendWhiteboardOp({
        kind: "stroke_point",
        stroke_id: sid,
        x_norm: x,
        y_norm: y,
      })
      .then(setStrokes)
      .catch(() => {});
  };

  const handlePointerUp = () => {
    const sid = activeStrokeId.current;
    if (sid === null) return;
    activeStrokeId.current = null;
    void featuresApi
      .sendWhiteboardOp({
        kind: "stroke_end",
        stroke_id: sid,
      })
      .then(setStrokes)
      .catch(() => {});
  };

  const handleUndo = () => {
    const lastId = ownStrokeIds.current.pop() ?? strokes[strokes.length - 1]?.stroke_id;
    if (!lastId) return;
    void featuresApi
      .sendWhiteboardOp({ kind: "undo_stroke", stroke_id: lastId })
      .then(setStrokes)
      .catch(() => {});
  };

  const handleClear = () => {
    ownStrokeIds.current = [];
    void featuresApi
      .sendWhiteboardOp({ kind: "clear_board" })
      .then(setStrokes)
      .catch(() => {});
  };

  return (
    <>
      <canvas
        ref={canvasRef}
        aria-label={isFa ? "بوم طراحی روی صفحه" : "Interactive Remote Annotation Canvas"}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerUp}
        style={{
          position: "fixed",
          inset: 0,
          width: "100%",
          height: "100%",
          zIndex: 45,
          cursor: canDraw ? "crosshair" : "default",
          touchAction: "none",
        }}
      />

      <div
        className="glass-chrome"
        role="toolbar"
        aria-label={isFa ? "ابزارهای وایت‌برد" : "Whiteboard Annotation Tools"}
        style={{
          position: "fixed",
          bottom: 18,
          left: "50%",
          transform: "translateX(-50%)",
          zIndex: 55,
          borderRadius: "var(--radius-pill)",
          padding: "6px 12px",
          display: "flex",
          alignItems: "center",
          gap: 10,
          flexWrap: "wrap",
          maxWidth: "calc(100vw - 32px)",
        }}
      >
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 600, fontSize: 12 }}>
          <PenTool size={14} style={{ color: "var(--accent)" }} aria-hidden="true" />
          <span>{isFa ? "تخته یادداشت" : "Board"}</span>
        </span>

        <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }} role="group" aria-label={isFa ? "رنگ قلم" : "Pen Color"}>
          {PALETTE.map((c) => {
            const selected = color === c.rgba;
            return (
              <button
                key={c.labelEn}
                type="button"
                aria-label={isFa ? `رنگ ${c.labelFa}` : `Pen color ${c.labelEn}`}
                aria-pressed={selected}
                onClick={() => setColor(c.rgba)}
                style={{
                  width: 28,
                  height: 28,
                  borderRadius: "50%",
                  border: selected ? "2px solid var(--accent)" : "1px solid var(--separator)",
                  background: c.css,
                  cursor: "pointer",
                  padding: 0,
                }}
              />
            );
          })}
        </div>

        <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }} role="group" aria-label={isFa ? "ضخامت خط" : "Stroke Width"}>
          {WIDTHS.map((w) => (
            <button
              key={w.labelEn}
              type="button"
              className={widthNorm === w.value ? "btn btn-primary" : "btn btn-secondary"}
              style={{ minHeight: 28, fontSize: 12, padding: "0 8px" }}
              onClick={() => setWidthNorm(w.value)}
            >
              {isFa ? w.labelFa : w.labelEn}
            </button>
          ))}
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          style={{ minHeight: 28, fontSize: 12 }}
          onClick={handleUndo}
          disabled={strokes.length === 0}
        >
          <RotateCcw size={13} />
          <span>{isFa ? "برگشت" : "Undo"}</span>
        </button>

        <button
          type="button"
          className="btn btn-destructive"
          style={{ minHeight: 28, fontSize: 12 }}
          onClick={handleClear}
          disabled={strokes.length === 0}
        >
          <Trash2 size={13} />
          <span>{isFa ? "پاک کردن" : "Clear"}</span>
        </button>

        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onClose}
          aria-label={isFa ? "بستن تخته یادداشت" : "Close Whiteboard"}
        >
          <X size={16} />
        </button>
      </div>
    </>
  );
}
