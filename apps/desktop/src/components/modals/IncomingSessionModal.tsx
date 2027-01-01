import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clipboard,
  Eye,
  FolderSync,
  HardDrive,
  Lock,
  MousePointerClick,
  Network,
  ShieldCheck,
  Volume2,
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

function localizeTransport(kind: string, isFa: boolean, directLanTag: string): string {
  const lower = kind.toLowerCase();
  if (lower.includes("lan")) return directLanTag;
  if (lower.includes("quic") || lower.includes("p2p")) return isFa ? "اتصال مستقیم" : "Direct P2P";
  return isFa ? "رله امن" : "Private Relay";
}

export function IncomingSessionModal({
  incoming,
  defaultFullDriveAccess = false,
  busy,
  onAccept,
  onDecline,
}: IncomingSessionModalProps) {
  const { t, lang } = useI18n();
  const isFa = lang === "fa";

  const [perms, setPerms] = useState<PermissionProfile>(() => ({
    ...incoming.requested,
    full_drive_access: defaultFullDriveAccess,
    file_transfer: defaultFullDriveAccess ? true : incoming.requested.file_transfer,
  }));
  const [advancedOpen, setAdvancedOpen] = useState(false);

  const primaryItems: Array<{
    key: keyof Omit<PermissionProfile, "view_only" | "privacy_screen" | "tcp_tunnel">;
    label: string;
    subtitle?: string;
    icon: typeof Eye;
  }> = [
    { key: "view_screen", label: isFa ? "مشاهده صفحه نمایش" : "Screen View", icon: Eye },
    { key: "mouse_keyboard", label: isFa ? "ماوس و کیبورد" : "Mouse & Keyboard", icon: MousePointerClick },
    { key: "audio", label: isFa ? "صدای سیستم" : "System Audio", icon: Volume2 },
    { key: "clipboard", label: isFa ? "همگام‌سازی کلیپ‌بورد" : "Clipboard Sync", icon: Clipboard },
    { key: "file_transfer", label: isFa ? "فایل‌های اشتراکی" : "Shared Files", icon: FolderSync },
    {
      key: "full_drive_access",
      label: isFa ? "دسترسی کامل درایوها" : "Full Drive Access",
      subtitle: t.offByDefaultSub,
      icon: HardDrive,
    },
  ];

  const advancedItems: Array<{
    key: "privacy_screen" | "tcp_tunnel";
    label: string;
    icon: typeof Lock;
  }> = [
    { key: "privacy_screen", label: t.permPrivacyLabel, icon: Lock },
    { key: "tcp_tunnel", label: t.permTcpTunnelLabel, icon: Network },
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
      <div className="modal-sheet kc-incoming-sheet">
        {/* Header: Real BrandMark + Title + Peer ID · Transport + PQC Verified */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0 }}>
            <BrandMark size={38} />
            <div style={{ minWidth: 0 }}>
              <h2 id="inc-title" className="title-2" style={{ fontSize: 16 }}>
                {isFa ? "درخواست اتصال ورودی" : "Incoming Connection"}
              </h2>
              <div
                className="secondary-text"
                style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 2, fontSize: 12 }}
              >
                <span className="ltr-num" style={{ fontWeight: 600, color: "var(--label)" }}>
                  {incoming.peer_device_id}
                </span>
                <span>·</span>
                <span>{localizeTransport(incoming.transport_kind, isFa, t.directLanTag)}</span>
              </div>
            </div>
          </div>

          <span className="status-pill status-green">
            <ShieldCheck size={13} aria-hidden="true" />
            <span>{t.pqcVerifiedChip}</span>
          </span>
        </div>

        {/* Grouped Security Code Strip */}
        <div className="kc-sas-strip" title={incoming.peer_fp_hex}>
          <span className="secondary-text" style={{ fontSize: 11.5, fontWeight: 600, whiteSpace: "nowrap" }}>
            {t.securityCodeStripLabel}
          </span>
          <span
            className="mono ltr-num"
            style={{
              fontSize: 12,
              fontWeight: 700,
              letterSpacing: "0.02em",
              wordSpacing: "3px",
              color: "var(--label)",
            }}
          >
            {incoming.safety_number}
          </span>
          <CheckCircle2 size={16} style={{ color: "var(--status-green-fg)", flexShrink: 0 }} aria-hidden="true" />
        </div>

        {/* 6 Primary Permission Toggle Rows */}
        <div className="kc-incoming-list" role="group" aria-label={t.choosePermissions}>
          {primaryItems.map((item) => {
            const Icon = item.icon;
            const on = perms[item.key];
            return (
              <div key={item.key} className="kc-incoming-row">
                <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                  <Icon
                    size={16}
                    style={{ color: on ? "var(--accent-text)" : "var(--label-2)", flexShrink: 0 }}
                    aria-hidden="true"
                  />
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13, fontWeight: 600, color: "var(--label)" }}>
                      {item.label}
                    </div>
                    {item.subtitle && (
                      <div className="secondary-text" style={{ fontSize: 11 }}>
                        {item.subtitle}
                      </div>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  data-permission={item.key}
                  aria-checked={on}
                  aria-label={item.label}
                  className="switch"
                  onClick={() => toggle(item.key)}
                >
                  <span className="switch-thumb" />
                </button>
              </div>
            );
          })}
        </div>

        {/* Collapsed-by-default Advanced Permissions Disclosure Row */}
        <div className="kc-incoming-list">
          <button
            type="button"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen((v) => !v)}
            style={{
              width: "100%",
              padding: "9px 14px",
              border: "none",
              background: "transparent",
              color: "var(--label-2)",
              fontFamily: "inherit",
              fontSize: 12,
              fontWeight: 600,
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              cursor: "pointer",
            }}
          >
            <span>{t.advancedPermissionsLabel}</span>
            {advancedOpen ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          </button>

          {advancedOpen &&
            advancedItems.map((item) => {
              const Icon = item.icon;
              const on = perms[item.key];
              return (
                <div key={item.key} className="kc-incoming-row">
                  <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                    <Icon
                      size={16}
                      style={{ color: on ? "var(--accent-text)" : "var(--label-2)", flexShrink: 0 }}
                      aria-hidden="true"
                    />
                    <span style={{ fontSize: 13, fontWeight: 600, color: "var(--label)" }}>
                      {item.label}
                    </span>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    data-permission={item.key}
                    aria-checked={on}
                    aria-label={item.label}
                    className="switch"
                    onClick={() => toggle(item.key)}
                  >
                    <span className="switch-thumb" />
                  </button>
                </div>
              );
            })}
        </div>

        {/* Footer Actions */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 1.35fr",
            gap: 10,
            paddingTop: 2,
          }}
        >
          <button
            type="button"
            className="btn btn-secondary"
            style={{ minHeight: 40, borderRadius: "var(--radius-pill)" }}
            disabled={busy}
            onClick={onDecline}
          >
            {t.declineBtn}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            style={{ minHeight: 40, borderRadius: "var(--radius-pill)" }}
            disabled={busy}
            onClick={() => onAccept(perms)}
          >
            {t.acceptAndConnectBtn}
          </button>
        </div>
      </div>
    </div>
  );
}
