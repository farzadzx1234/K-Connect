import { MessageSquare, Send } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useI18n } from "../lib/i18n";
import type { SessionState } from "../lib/types";
import { featuresApi, formatTimestamp, type ChatRecordDto } from "./api";

interface ChatTranscriptPanelProps {
  session: SessionState;
  compact?: boolean;
}

export function ChatTranscriptPanel({ session, compact = false }: ChatTranscriptPanelProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";

  const [messages, setMessages] = useState<ChatRecordDto[]>([]);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    void featuresApi.listChatHistory().then(setMessages).catch(() => {});
    let unsub: (() => void) | undefined;
    featuresApi
      .subscribeFeatureEvents({
        onChatMessage: (rec) => {
          setMessages((prev) => {
            if (prev.some((m) => m.id === rec.id && m.outgoing === rec.outgoing && m.timestamp_ms === rec.timestamp_ms)) {
              return prev;
            }
            return [...prev, rec];
          });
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
    bottomRef.current?.scrollIntoView({ behavior: "auto" });
  }, [messages.length]);

  const isSessionActive = session.state === "active";

  const handleSend = async (e: FormEvent) => {
    e.preventDefault();
    const clean = draft.trim();
    if (!clean || !isSessionActive) return;
    setSending(true);
    setError(null);
    try {
      await featuresApi.sendChat(clean);
      setDraft("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12, height: "100%" }}>
      <div
        className="matte-card"
        style={{
          flex: 1,
          minHeight: compact ? 220 : 320,
          maxHeight: compact ? "none" : "58vh",
          overflowY: "auto",
          padding: 14,
          display: "flex",
          flexDirection: "column",
          gap: 10,
        }}
      >
        {messages.length === 0 ? (
          <div style={{ margin: "auto", textAlign: "center", padding: 20 }}>
            <MessageSquare size={26} style={{ color: "var(--label-2)", marginBottom: 8 }} aria-hidden="true" />
            <div style={{ fontWeight: 600, marginBottom: 4 }}>
              {isFa ? "هنوز پیامی ثبت نشده است" : "No Encrypted Messages Yet"}
            </div>
            <div className="secondary-text">
              {isSessionActive
                ? isFa
                  ? `ارسال پیام رمزنگاری‌شده به دستگاه ${session.peer_device_id}`
                  : `Send an end-to-end encrypted Channel 6 message to ${session.peer_device_id}.`
                : isFa
                ? "پیام‌های ردوبدل‌شده در طول نشست‌های راه‌دور اینجا نمایش داده می‌شوند."
                : "Messages exchanged during remote sessions appear here."}
            </div>
          </div>
        ) : (
          messages.map((m, i) => (
            <div
              key={`${m.id}-${m.timestamp_ms}-${i}`}
              style={{
                display: "flex",
                flexDirection: "column",
                alignItems: m.outgoing ? "flex-end" : "flex-start",
              }}
            >
              <div
                className="matte-cell"
                style={{
                  maxWidth: "84%",
                  padding: "8px 12px",
                  background: m.outgoing ? "var(--status-blue-bg)" : "var(--bg-2)",
                  borderColor: m.outgoing ? "var(--accent)" : "var(--separator)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    marginBottom: 3,
                  }}
                >
                  <span style={{ fontWeight: 600, fontSize: 11 }}>{m.sender_name}</span>
                  <span className="secondary-text" style={{ fontSize: 10 }}>
                    {formatTimestamp(m.timestamp_ms)}
                  </span>
                </div>
                <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{m.text}</div>
              </div>
            </div>
          ))
        )}
        <div ref={bottomRef} />
      </div>

      {error && (
        <div className="secondary-text" style={{ color: "var(--status-red-fg)" }}>
          {error}
        </div>
      )}

      <form
        onSubmit={handleSend}
        style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}
      >
        <input
          className="matte-input"
          placeholder={
            isSessionActive
              ? isFa
                ? "پیام رمزنگاری‌شده خود را بنویسید…"
                : "Write an encrypted message…"
              : isFa
              ? "برای ارسال پیام، به یک دستگاه متصل شوید"
              : "Connect to a remote peer to send messages"
          }
          disabled={!isSessionActive || sending}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          aria-label={isFa ? "متن پیام" : "Chat message"}
        />
        <button
          type="submit"
          className="btn btn-primary"
          disabled={!isSessionActive || sending || !draft.trim()}
        >
          <Send size={14} />
          <span>{isFa ? "ارسال" : "Send"}</span>
        </button>
      </form>
    </div>
  );
}
