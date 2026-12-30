import { HardDrive, ShieldCheck } from "lucide-react";
import type { FeatureTabProps } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import { FileTransferWorkspace } from "./FileTransferWorkspace";

export function FileTransfersView({ session }: FeatureTabProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";
  const fullDriveActive =
    session.state === "active" &&
    (session.permissions?.file_transfer ?? false) &&
    (session.permissions?.full_drive_access ?? false);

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
          <h1 className="title-1">{isFa ? "انتقال فایل" : "File Transfers"}</h1>
          <div className="secondary-text">
            {isFa
              ? "مرورگر دوپنلی پوشه اشتراک‌گذاری و درایوهای مجاز با راستی‌آزمایی یکپارچگی و ادامه فایل‌های ناتمام."
              : "Dual-pane shared folder & authorized drive browser with BLAKE3 chunk verification and .part resume."}
          </div>
        </div>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {fullDriveActive && (
            <span className="status-pill status-blue">
              <HardDrive size={13} aria-hidden="true" />
              <span>{isFa ? "دسترسی کامل درایوها" : "Full Drive Access"}</span>
            </span>
          )}
          <span className="status-pill status-green">
            <ShieldCheck size={13} aria-hidden="true" />
            <span>{isFa ? "کانال رمزنگاری‌شده ۵" : "Channel 5 E2EE"}</span>
          </span>
        </div>
      </div>

      <FileTransferWorkspace session={session} />
    </div>
  );
}
