import { Check, Copy, QrCode, X } from "lucide-react";
import { useState } from "react";
import { useI18n } from "../../lib/i18n";
import type { InviteQr } from "../../lib/types";

interface InviteQrModalProps {
  serverName: string;
  qr: InviteQr;
  onClose: () => void;
}

export function InviteQrModal({ serverName, qr, onClose }: InviteQrModalProps) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(qr.uri);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback ignored if clipboard blocked
    }
  };

  return (
    <div className="modal-scrim" role="dialog" aria-modal="true" aria-labelledby="qr-title">
      <div className="glass-chrome modal-sheet">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            marginBottom: 14,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <QrCode size={18} style={{ color: "var(--brand)" }} aria-hidden="true" />
            <h2 id="qr-title" className="title-2">
              {t.qrTitlePrefix} {serverName}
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
          {t.qrDesc}
        </p>

        <div
          style={{
            background: "#ffffff",
            borderRadius: 10,
            padding: 16,
            display: "flex",
            justifyContent: "center",
            marginBottom: 14,
            border: "1px solid var(--separator)",
          }}
          dangerouslySetInnerHTML={{ __html: qr.svg }}
        />

        <div
          className="matte-card mono"
          style={{
            padding: 10,
            fontSize: 11,
            wordBreak: "break-all",
            marginBottom: 14,
          }}
        >
          {qr.uri}
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
          <button type="button" className="btn btn-primary" onClick={handleCopy}>
            {copied ? <Check size={14} /> : <Copy size={14} />}
            <span>{copied ? t.copiedUri : t.copyUri}</span>
          </button>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            {t.closeBtn}
          </button>
        </div>
      </div>
    </div>
  );
}
