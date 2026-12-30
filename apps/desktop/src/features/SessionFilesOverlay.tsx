import { FolderSync, HardDrive, X } from "lucide-react";
import type { FeatureOverlayProps } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import { FileTransferWorkspace } from "./FileTransferWorkspace";

export function SessionFilesOverlay({ session, onClose }: FeatureOverlayProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";
  const fullDriveActive =
    session.state === "active" &&
    (session.permissions?.file_transfer ?? false) &&
    (session.permissions?.full_drive_access ?? false);

  return (
    <aside
      className="glass-chrome"
      role="dialog"
      aria-label={isFa ? "انتقال فایل نشست" : "Session File Transfers"}
      style={{
        position: "fixed",
        top: 112,
        insetInlineEnd: 16,
        bottom: 16,
        width: "min(480px, calc(100vw - 32px))",
        zIndex: 55,
        borderRadius: "var(--radius-lg)",
        padding: 16,
        display: "flex",
        flexDirection: "column",
        gap: 12,
        overflow: "hidden",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          flexShrink: 0,
          minWidth: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flexWrap: "wrap" }}>
          <FolderSync size={17} style={{ color: "var(--accent)", flexShrink: 0 }} aria-hidden="true" />
          <h2 className="title-2">{isFa ? "انتقال فایل" : "File Transfer"}</h2>
          {fullDriveActive && (
            <span className="status-pill status-blue" style={{ minHeight: 20, fontSize: 10.5 }}>
              <HardDrive size={11} aria-hidden="true" />
              <span>{isFa ? "دسترسی کامل درایوها" : "Full Drive Access"}</span>
            </span>
          )}
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onClose}
          aria-label={isFa ? "بستن پنجره انتقال فایل" : "Close File Transfer overlay"}
        >
          <X size={16} />
        </button>
      </div>

      <div style={{ flex: 1, minWidth: 0, overflowY: "auto", overflowX: "hidden", paddingInlineEnd: 2 }}>
        <FileTransferWorkspace session={session} compact />
      </div>
    </aside>
  );
}
