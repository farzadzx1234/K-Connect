import { AlertTriangle, ShieldAlert } from "lucide-react";
import { useI18n } from "../../lib/i18n";
import type { TofuKeyChangedPayload } from "../../lib/types";

interface TofuAlertModalProps {
  alert: TofuKeyChangedPayload;
  busy: boolean;
  onDisconnect: () => void;
  onTrustNewKey: () => void;
}

export function TofuAlertModal({
  alert,
  busy,
  onDisconnect,
  onTrustNewKey,
}: TofuAlertModalProps) {
  const { t } = useI18n();

  return (
    <div className="modal-scrim" role="alertdialog" aria-modal="true" aria-labelledby="tofu-title">
      <div className="glass-chrome modal-sheet">
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
          <span
            style={{
              width: 34,
              height: 34,
              borderRadius: 8,
              background: "var(--status-red-bg)",
              color: "var(--status-red-fg)",
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              flexShrink: 0,
            }}
            aria-hidden="true"
          >
            <ShieldAlert size={20} />
          </span>
          <div>
            <h2 id="tofu-title" className="title-2" style={{ color: "var(--status-red-fg)" }}>
              {t.tofuTitle}
            </h2>
            <div className="secondary-text">
              {t.tofuSubtitle} <span className="mono">{alert.peer_device_id}</span>
            </div>
          </div>
        </div>

        <p style={{ margin: "0 0 12px", fontSize: 13 }}>{t.tofuBody}</p>

        <div className="matte-card" style={{ padding: 14, marginBottom: 16 }}>
          <div style={{ marginBottom: 10 }}>
            <div className="secondary-text" style={{ fontWeight: 600 }}>
              {t.tofuPrevFp}
            </div>
            <div className="mono" style={{ fontSize: 11, wordBreak: "break-all", marginTop: 2 }}>
              {alert.expected_fp_hex}
            </div>
          </div>
          <div style={{ marginBottom: 10 }}>
            <div className="secondary-text" style={{ fontWeight: 600 }}>
              {t.tofuNewFp}
            </div>
            <div
              className="mono"
              style={{
                fontSize: 11,
                wordBreak: "break-all",
                marginTop: 2,
                color: "var(--status-red-fg)",
              }}
            >
              {alert.actual_fp_hex}
            </div>
          </div>
          <div>
            <div className="secondary-text" style={{ fontWeight: 600 }}>
              {t.sasLabel}
            </div>
            <div className="mono" style={{ fontSize: 13, fontWeight: 600, marginTop: 2 }}>
              {alert.safety_number}
            </div>
          </div>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <button type="button" className="btn btn-secondary" disabled={busy} onClick={onTrustNewKey}>
            <AlertTriangle size={14} />
            <span>{t.tofuTrustBtn}</span>
          </button>

          <button type="button" className="btn btn-destructive" disabled={busy} onClick={onDisconnect}>
            <span>{t.tofuDisconnectBtn}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
