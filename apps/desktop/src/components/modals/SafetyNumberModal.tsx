import { CheckCircle2, ShieldCheck, X } from "lucide-react";
import { useI18n } from "../../lib/i18n";
import type { SafetyNumber } from "../../lib/types";

interface SafetyNumberModalProps {
  info: SafetyNumber;
  busy: boolean;
  onMarkTrusted: () => void;
  onClose: () => void;
}

export function SafetyNumberModal({
  info,
  busy,
  onMarkTrusted,
  onClose,
}: SafetyNumberModalProps) {
  const { t } = useI18n();

  return (
    <div className="modal-scrim" role="dialog" aria-modal="true" aria-labelledby="sas-title">
      <div className="glass-chrome modal-sheet">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            marginBottom: 14,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <ShieldCheck size={20} style={{ color: "var(--brand)" }} aria-hidden="true" />
            <h2 id="sas-title" className="title-2">
              {t.sasTitle}
            </h2>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            onClick={onClose}
            aria-label={t.closeBtn}
          >
            <X size={16} />
          </button>
        </div>

        <p className="secondary-text" style={{ marginTop: 0, marginBottom: 14 }}>
          {t.sasBody}{" "}
          <strong className="mono" style={{ color: "var(--label)" }}>
            {info.peer_device_id}
          </strong>
        </p>

        <div className="matte-card" style={{ padding: 16, textAlign: "center", marginBottom: 14 }}>
          <div
            className="mono"
            style={{
              fontSize: 19,
              fontWeight: 700,
              letterSpacing: "0.08em",
              lineHeight: 1.7,
              wordSpacing: "10px",
              color: "var(--label)",
            }}
          >
            {info.safety_number}
          </div>
          <div
            className="mono secondary-text"
            style={{ marginTop: 10, fontSize: 11, wordBreak: "break-all" }}
          >
            {t.fingerprintLabel}: {info.peer_fp_hex}
          </div>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          {info.trusted_in_address_book ? (
            <span className="status-pill status-green">
              <CheckCircle2 size={14} aria-hidden="true" />
              <span>{t.sasPinned}</span>
            </span>
          ) : (
            <button type="button" className="btn btn-primary" disabled={busy} onClick={onMarkTrusted}>
              <CheckCircle2 size={15} />
              <span>{t.sasMarkTrusted}</span>
            </button>
          )}
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            {t.doneBtn}
          </button>
        </div>
      </div>
    </div>
  );
}
