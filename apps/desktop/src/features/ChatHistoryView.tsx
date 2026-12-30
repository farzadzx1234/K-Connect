import { ShieldCheck } from "lucide-react";
import type { FeatureTabProps } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import { ChatTranscriptPanel } from "./ChatTranscriptPanel";

export function ChatHistoryView({ session }: FeatureTabProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, height: "100%" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <div>
          <h1 className="title-1">{isFa ? "تاریخچه گفتگو" : "Chat History"}</h1>
          <div className="secondary-text">
            {isFa
              ? "پیام‌های رمزنگاری‌شده سرتاسری که با کلید نشست شما محافظت می‌شوند."
              : "End-to-end encrypted Channel 6 messaging authenticated with your Hybrid PQC session key."}
          </div>
        </div>
        <span className="status-pill status-green">
          <ShieldCheck size={13} aria-hidden="true" />
          <span>{isFa ? "کانال رمزنگاری‌شده ۶" : "Channel 6 E2EE"}</span>
        </span>
      </div>

      <ChatTranscriptPanel session={session} />
    </div>
  );
}
