import { MessageSquare, X } from "lucide-react";
import type { FeatureOverlayProps } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import { ChatTranscriptPanel } from "./ChatTranscriptPanel";

export function SessionChatOverlay({ session, onClose }: FeatureOverlayProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";

  return (
    <aside
      className="glass-chrome"
      role="dialog"
      aria-label={isFa ? "گفتگوی رمزنگاری‌شده" : "Session Encrypted Chat"}
      style={{
        position: "fixed",
        top: 66,
        right: 16,
        bottom: 16,
        width: "min(380px, calc(100vw - 32px))",
        zIndex: 55,
        borderRadius: "var(--radius-lg)",
        padding: 16,
        display: "flex",
        flexDirection: "column",
        gap: 12,
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <MessageSquare size={17} style={{ color: "var(--accent)" }} aria-hidden="true" />
          <h2 className="title-2">{isFa ? "گفتگوی امن" : "Encrypted Chat"}</h2>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onClose}
          aria-label={isFa ? "بستن پنجره گفتگو" : "Close Chat overlay"}
        >
          <X size={16} />
        </button>
      </div>

      <div style={{ flex: 1, minHeight: 0 }}>
        <ChatTranscriptPanel session={session} compact />
      </div>
    </aside>
  );
}
