import {
  Check,
  ChevronDown,
  ChevronUp,
  Clipboard,
  FolderSync,
  HardDrive,
  Lock,
  Monitor,
  MousePointerClick,
  Network,
  ShieldCheck,
  Volume2,
  X,
} from "lucide-react";
import { useState } from "react";
import { useI18n } from "../../lib/i18n";
import type { IncomingSessionPayload, PermissionProfile } from "../../lib/types";
import { BrandMark } from "../Sidebar";

interface IncomingSessionModalProps {
  incoming: IncomingSessionPayload;
  defaultFullDriveAccess?: boolean;
  busy: boolean;
  onAccept: (granted: PermissionProfile) => void;
  onDecline: () => void;
}

function localizeTransport(kind: string, isFa: boolean): string {
  if (!isFa) return kind;
  if (kind.toLowerCase().includes("lan")) return "شبکه محلی";
  if (kind.toLowerCase().includes("quic") || kind.toLowerCase().includes("p2p")) return "اتصال مستقیم";
  return "رله امن";
}

export function IncomingSessionModal({
  incoming,
  defaultFullDriveAccess = false,
  busy,
  onAccept,
  onDecline,
}: IncomingSessionModalProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";
  const [perms, setPerms] = useState<PermissionProfile>(() => ({
    ...incoming.requested,
    full_drive_access: defaultFullDriveAccess,
    file_transfer: defaultFullDriveAccess ? true : incoming.requested.file_transfer,
  }));
  const [showSecurityCode, setShowSecurityCode] = useState(false);

  const items: Array<{
    key: keyof Omit<PermissionProfile, "view_only">;
    label: string;
    icon: typeof Monitor;
  }> = [
    { key: "view_screen", label: isFa ? "مشاهده صفحه" : "View screen", icon: Monitor },
    { key: "mouse_keyboard", label: isFa ? "ماوس و کیبورد" : "Input control", icon: MousePointerClick },
    { key: "audio", label: isFa ? "صدای سیستم" : "Audio", icon: Volume2 },
    { key: "clipboard", label: isFa ? "کلیپ‌بورد" : "Clipboard", icon: Clipboard },
    { key: "file_transfer", label: isFa ? "انتقال فایل" : "File transfer", icon: FolderSync },
    { key: "full_drive_access", label: isFa ? "دسترسی کامل درایوها" : "Full drive access", icon: HardDrive },
    { key: "privacy_screen", label: isFa ? "پرده حریم خصوصی" : "Privacy mode", icon: Lock },
    { key: "tcp_tunnel", label: isFa ? "تونل شبکه" : "TCP tunnel", icon: Network },
  ];

  const toggle = (key: keyof Omit<PermissionProfile, "view_only">) => {
    setPerms((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      if (key === "mouse_keyboard") {
        next.view_only = !next.mouse_keyboard;
      }
      if (key === "full_drive_access" && next.full_drive_access) {
        next.file_transfer = true;
      }
      if (key === "file_transfer" && !next.file_transfer) {
        next.full_drive_access = false;
      }
      return next;
    });
  };

  return (
    <div className="modal-scrim" role="dialog" aria-modal="true" aria-labelledby="inc-title">
      <div
        className="modal-sheet"
        style={{
          maxWidth: 420,
          padding: 0,
          overflow: "hidden",
          display: "flex",
          flexDirection: "column",
          borderTop: "3px solid var(--brand)",
        }}
      >
        {/* Crisp Compact Header */}
        <div
          style={{
            padding: "16px 20px 14px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            borderBottom: "1px solid var(--separator)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 11 }}>
            <BrandMark size={34} />
            <div>
              <h2 id="inc-title" className="title-2" style={{ fontSize: 15 }}>
                {isFa ? "درخواست اتصال ورودی" : "Incoming Session"}
              </h2>
              <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 2 }}>
                <span className="mono" style={{ fontWeight: 700, fontSize: 17, color: "var(--accent-text)", letterSpacing: "0.04em" }}>
                  {incoming.peer_device_id}
                </span>
              </div>
            </div>
          </div>

          <span className="status-pill status-blue">
            <ShieldCheck size={13} aria-hidden="true" />
            <span>{localizeTransport(incoming.transport_kind, isFa)}</span>
          </span>
        </div>

        {/* Compact Icon Permission Chips — Zero Scrollbar! */}
        <div style={{ padding: "14px 20px", display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: "var(--label-2)" }}>
            {isFa ? "مجوزهای دسترسی در این نشست:" : "Permissions for this session:"}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
              gap: 8,
            }}
          >
            {items.map((item) => {
              const Icon = item.icon;
              const on = perms[item.key];
              return (
                <button
                  key={item.key}
                  type="button"
                  aria-pressed={on}
                  onClick={() => toggle(item.key)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 8,
                    height: 36,
                    paddingInline: 10,
                    borderRadius: "var(--radius-sm)",
                    border: `1px solid ${on ? "var(--border-accent)" : "var(--separator)"}`,
                    background: on ? "var(--brand-soft)" : "var(--surface-input)",
                    color: on ? "var(--label)" : "var(--label-2)",
                    fontFamily: "inherit",
                    fontSize: 12,
                    fontWeight: on ? 600 : 500,
                    cursor: "pointer",
                    textAlign: "start",
                    transition: "all 0.14s ease",
                  }}
                >
                  <Icon
                    size={14}
                    style={{ color: on ? "var(--accent-text)" : "var(--label-3)", flexShrink: 0 }}
                    aria-hidden="true"
                  />
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {item.label}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Collapsible Security Code */}
          <div
            style={{
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--separator)",
              background: "var(--surface-input)",
              overflow: "hidden",
            }}
          >
            <button
              type="button"
              onClick={() => setShowSecurityCode((v) => !v)}
              style={{
                width: "100%",
                padding: "7px 12px",
                border: "none",
                background: "transparent",
                color: "var(--label-2)",
                fontFamily: "inherit",
                fontSize: 11.5,
                fontWeight: 600,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                cursor: "pointer",
              }}
            >
              <span>{isFa ? "کد امنیتی تایید هویت" : "Verify Safety Number"}</span>
              {showSecurityCode ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
            </button>
            {showSecurityCode && (
              <div style={{ padding: "0 12px 10px", textAlign: "center" }}>
                <div className="mono" style={{ fontSize: 13, fontWeight: 700, letterSpacing: "0.06em", color: "var(--label)" }}>
                  {incoming.safety_number}
                </div>
                <div className="mono secondary-text" style={{ fontSize: 10.5, marginTop: 4 }}>
                  {incoming.peer_fp_hex.slice(0, 12)}…{incoming.peer_fp_hex.slice(-8)}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Crisp Footer Actions */}
        <div
          style={{
            padding: "12px 20px 16px",
            borderTop: "1px solid var(--separator)",
            display: "grid",
            gridTemplateColumns: "1fr 1.35fr",
            gap: 10,
          }}
        >
          <button
            type="button"
            className="btn btn-secondary"
            style={{ minHeight: 38, color: "var(--status-red-fg)" }}
            disabled={busy}
            onClick={onDecline}
          >
            <X size={15} />
            <span>{isFa ? "رد کردن" : "Decline"}</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            style={{ minHeight: 38 }}
            disabled={busy}
            onClick={() => onAccept(perms)}
          >
            <Check size={15} />
            <span>{isFa ? "پذیرفتن اتصال" : "Accept"}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
