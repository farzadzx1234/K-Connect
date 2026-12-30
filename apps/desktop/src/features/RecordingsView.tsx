import { Circle, FileVideo, RefreshCw, Square, Video } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import type { FeatureTabProps } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import {
  featuresApi,
  formatBytes,
  formatTimestamp,
  type RecordingEntryDto,
  type RecordingStatusDto,
} from "./api";

export function RecordingsView({ session }: FeatureTabProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";

  const [status, setStatus] = useState<RecordingStatusDto>({
    active: false,
    current_path: null,
  });
  const [recordings, setRecordings] = useState<RecordingEntryDto[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [st, list] = await Promise.all([
        featuresApi.getRecordingStatus(),
        featuresApi.listRecordings(),
      ]);
      setStatus(st);
      setRecordings(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
    let unsub: (() => void) | undefined;
    featuresApi
      .subscribeFeatureEvents({
        onRecordingState: (next) => {
          setStatus(next);
          if (!next.active) {
            void featuresApi.listRecordings().then(setRecordings).catch(() => {});
          }
        },
      })
      .then((fn) => {
        unsub = fn;
      })
      .catch(() => {});
    return () => {
      unsub?.();
    };
  }, [refresh]);

  const handleToggleRecording = async () => {
    setBusy(true);
    setError(null);
    try {
      if (status.active) {
        const next = await featuresApi.stopRecording();
        setStatus(next);
        setRecordings(await featuresApi.listRecordings());
      } else {
        const next = await featuresApi.startRecording();
        setStatus(next);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const isSessionActive = session.state === "active";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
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
          <h1 className="title-1">{isFa ? "ضبط نشست‌ها" : "Session Recordings"}</h1>
          <div className="secondary-text">
            {isFa
              ? "فایل‌های ویدیویی ضبط‌شده به‌صورت محلی در پوشه ضبط‌ها ذخیره می‌شوند."
              : "Standard H.264 MP4 container recordings saved locally in your recordings folder."}
          </div>
        </div>
        <button type="button" className="btn btn-secondary" onClick={() => void refresh()}>
          <RefreshCw size={14} />
          <span>{isFa ? "به‌روزرسانی" : "Refresh"}</span>
        </button>
      </div>

      {/* Live Recording Control Card */}
      <section className="matte-card" aria-label={isFa ? "کنترل ضبط" : "Recording Controls"}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <Video size={20} style={{ color: "var(--accent)" }} aria-hidden="true" />
            <div>
              <div style={{ fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
                <span>{isFa ? "ضبط‌کننده ویدیوی نشست" : "MP4 Session Recorder"}</span>
                {status.active ? (
                  <span className="status-pill status-red">
                    <Circle size={10} fill="currentColor" aria-hidden="true" />
                    <span>{isFa ? "در حال ضبط" : "Recording Active"}</span>
                  </span>
                ) : (
                  <span className="status-pill status-gray">
                    <Square size={10} aria-hidden="true" />
                    <span>{isFa ? "آماده" : "Idle"}</span>
                  </span>
                )}
              </div>
              <div className="secondary-text" style={{ marginTop: 2 }}>
                {status.active && status.current_path
                  ? isFa
                    ? `در حال ذخیره در مسیر ${status.current_path}`
                    : `Writing to ${status.current_path}`
                  : isSessionActive
                  ? isFa
                    ? `آماده ضبط نشست فعال با ${session.peer_device_id}`
                    : `Ready to record active session with ${session.peer_device_id}.`
                  : isFa
                  ? "برای شروع ضبط ویدیو، ابتدا یک نشست راه‌دور برقرار کنید."
                  : "Start a remote desktop session to begin recording H.264 video to MP4."}
              </div>
            </div>
          </div>

          {status.active ? (
            <button
              type="button"
              className="btn btn-destructive"
              disabled={busy}
              onClick={() => void handleToggleRecording()}
            >
              <Square size={13} fill="currentColor" />
              <span>{isFa ? "توقف ضبط" : "Stop Recording"}</span>
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !isSessionActive}
              onClick={() => void handleToggleRecording()}
            >
              <Circle size={13} fill="currentColor" />
              <span>{isFa ? "شروع ضبط" : "Start Recording"}</span>
            </button>
          )}
        </div>
        {error && (
          <div className="secondary-text" style={{ color: "var(--status-red-fg)", marginTop: 8 }}>
            {error}
          </div>
        )}
      </section>

      {/* Saved Recordings List */}
      <section className="matte-card" style={{ padding: 0, overflow: "hidden" }} aria-label={isFa ? "فایل‌های ضبط‌شده" : "Saved MP4 Recordings"}>
        <div
          style={{
            padding: "12px 16px",
            borderBottom: "1px solid var(--separator)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          <span style={{ fontWeight: 600 }}>{isFa ? "ضبط‌های ذخیره‌شده" : "Saved Recordings"}</span>
          <span className="secondary-text">
            {isFa ? `${recordings.length} فایل` : `${recordings.length} file(s)`}
          </span>
        </div>

        {recordings.length === 0 ? (
          <div style={{ textAlign: "center", padding: "32px 24px" }}>
            <FileVideo size={28} style={{ color: "var(--label-2)", marginBottom: 8 }} aria-hidden="true" />
            <div style={{ fontWeight: 600, marginBottom: 4 }}>
              {isFa ? "هنوز ویدیویی ضبط نشده است" : "No MP4 Recordings Yet"}
            </div>
            <div className="secondary-text">
              {isFa
                ? "می‌توانید از اینجا یا از نوار شناور نشست فعال ضبط را شروع کنید."
                : "Start recording from here or the floating session mini-bar during any active session."}
            </div>
          </div>
        ) : (
          recordings.map((rec, idx) => (
            <div
              key={rec.path}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
                padding: "12px 16px",
                borderTop: idx > 0 ? "1px solid var(--separator)" : "none",
                flexWrap: "wrap",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                <FileVideo size={17} style={{ color: "var(--accent)", flexShrink: 0 }} aria-hidden="true" />
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 600 }}>{rec.file_name}</div>
                  <div
                    className="secondary-text mono"
                    style={{
                      fontSize: 11,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {rec.path}
                  </div>
                </div>
              </div>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 12 }}>
                <span className="status-pill status-gray">{formatBytes(rec.size_bytes)}</span>
                <span className="secondary-text">{formatTimestamp(rec.modified_unix_ms)}</span>
              </div>
            </div>
          ))
        )}
      </section>
    </div>
  );
}
