import {
  Check,
  Copy,
  FileUp,
  FolderOpen,
  KeyRound,
  Lock,
  Mic,
  Monitor,
  MonitorSmartphone,
  Radar,
  Server,
  ShieldCheck,
  Star,
  Wifi,
} from "lucide-react";
import { useI18n } from "../lib/i18n";
import type {
  AddressBookEntry,
  LanPeer,
  LocalDeskInfo,
  NavTab,
  ServerProfile,
} from "../lib/types";

interface DeskViewProps {
  deskInfo: LocalDeskInfo;
  activeServer: ServerProfile | null;
  lanPeers: LanPeer[];
  addressBook: AddressBookEntry[];
  viewMode: "grid" | "list";
  connecting: boolean;
  copiedId: boolean;
  onCopyId: () => void;
  onConnect: (target: string) => void;
  onToggleFavorite: (entry: AddressBookEntry) => Promise<void>;
  onFocusAddress: () => void;
  onToggleSetPw: () => void;
  onOpenSafetyOrBook: () => void;
  onNavigate: (tab: NavTab) => void;
}

const WALL_CLASSES = ["w0", "w1", "w2", "w3"] as const;

export function DeskView({
  deskInfo,
  activeServer,
  lanPeers,
  addressBook,
  viewMode,
  connecting,
  copiedId,
  onCopyId,
  onConnect,
  onToggleFavorite,
  onFocusAddress,
  onToggleSetPw,
  onOpenSafetyOrBook,
  onNavigate,
}: DeskViewProps) {
  const { t, lang } = useI18n();

  const allPeers: Array<{
    key: string;
    label: string;
    deviceId: string;
    target: string;
    favorite: boolean;
    entry?: AddressBookEntry;
    wall: "w0" | "w1" | "w2" | "w3";
  }> = [];

  for (const c of addressBook) {
    allPeers.push({
      key: `ab-${c.device_id}`,
      label: c.label,
      deviceId: c.device_id,
      target: c.device_id,
      favorite: c.favorite,
      entry: c,
      wall: WALL_CLASSES[allPeers.length % 4],
    });
  }

  for (const p of lanPeers) {
    if (allPeers.some((x) => x.deviceId === p.device_id)) continue;
    allPeers.push({
      key: `lan-${p.identity_fp_hex}`,
      label: p.display_name,
      deviceId: p.device_id,
      target: `${p.device_id}@${p.addr}`,
      favorite: false,
      wall: WALL_CLASSES[allPeers.length % 4],
    });
  }

  return (
    <div className="kc-container">
      {/* Compact Hero Address Card inside Home page (NOT an extra chrome bar) */}
      <section className="kc-hero-card" aria-label={t.thisDesk}>
        <div className="kc-hero-id-group">
          <span className="kc-hero-label">
            {lang === "fa" ? "آدرس شما" : "Your Address"}
          </span>

          <span
            className="kc-hero-id"
            onClick={onCopyId}
            title={t.copyId}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onCopyId();
              }
            }}
          >
            {deskInfo.device_id}
          </span>
        </div>

        <div className="kc-hero-actions">
          <button
            type="button"
            className="kc-hero-icon-btn"
            onClick={onCopyId}
            title={copiedId ? t.copied : t.copyId}
            aria-label={t.copyId}
          >
            {copiedId ? <Check size={16} style={{ color: "var(--green)" }} /> : <Copy size={16} />}
          </button>

          <button
            type="button"
            className="kc-hero-icon-btn"
            onClick={onToggleSetPw}
            title={deskInfo.unattended_configured ? t.changePassword : t.setPassword}
            aria-label={deskInfo.unattended_configured ? t.changePassword : t.setPassword}
          >
            <Lock size={16} />
          </button>

          <button
            type="button"
            className="kc-invite-pill"
            onClick={() => onNavigate("servers")}
          >
            {lang === "fa" ? "دعوت" : "Invite"}
          </button>
        </div>
      </section>

      {/* Concept 1: 2×5 Quick Actions Grid — 100% Pure Persian in FA mode */}
      <section aria-label={lang === "fa" ? "اقدامات سریع" : "Quick Actions"}>
        <div className="kc-section-head">
          <h2 className="kc-section-title">
            {lang === "fa" ? "اقدامات سریع" : "Quick Actions"}
          </h2>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {/* Row 1: 5 Rich Signature Feature Tiles */}
          <div className="kc-tiles-row">
            <button
              type="button"
              className="kc-tile-top kc-tile-v1"
              onClick={() => onNavigate("settings")}
            >
              <svg
                viewBox="0 0 240 120"
                preserveAspectRatio="none"
                className="kc-tile-wave"
                aria-hidden="true"
              >
                <path
                  d="M0 68 C 55 24, 125 98, 240 32 L 240 120 L 0 120 Z"
                  fill="rgba(133, 206, 209, 0.16)"
                />
                <path
                  d="M25 18 C 95 66, 155 12, 240 58 L 240 0 L 25 0 Z"
                  fill="rgba(62, 168, 174, 0.18)"
                />
                <path
                  d="M0 54 C 75 18, 145 86, 240 18"
                  stroke="rgba(133, 206, 209, 0.65)"
                  strokeWidth="2.4"
                  fill="none"
                />
              </svg>
              <div style={{ flex: 1 }} />
              <div className="kc-tile-body">
                <div className="kc-tile-title">
                  {lang === "fa" ? "کی‌کانکت نسخه ۱" : "K-Connect v1"}
                </div>
                <span className="kc-tile-pill-cta">
                  {lang === "fa" ? "بیشتر بدانید" : "Learn more"}
                </span>
              </div>
            </button>

            <button
              type="button"
              className="kc-tile-top kc-tile-server"
              onClick={() => onNavigate("servers")}
            >
              <div className="kc-tile-icons">
                <Server size={20} strokeWidth={1.9} />
              </div>
              <div className="kc-tile-body">
                <div className="kc-tile-title">
                  {lang === "fa" ? "سرور اختصاصی" : "Self-Hosted Server"}
                </div>
                <div className="kc-tile-sub">
                  {activeServer
                    ? activeServer.last_rtt_ms !== null
                      ? lang === "fa"
                        ? `متصل · ${activeServer.last_rtt_ms} میلی‌ثانیه`
                        : `${activeServer.name} · ${activeServer.last_rtt_ms} ms`
                      : activeServer.name
                    : lang === "fa"
                    ? "افزودن سرور و لینک دعوت"
                    : "Add your kconnect:// relay"}
                </div>
              </div>
            </button>

            <button
              type="button"
              className="kc-tile-top kc-tile-lan"
              onClick={() => onNavigate("lan")}
            >
              <div className="kc-tile-icons">
                <Radar size={20} strokeWidth={1.9} />
                <Wifi size={16} strokeWidth={1.9} />
              </div>
              <div className="kc-tile-body">
                <div className="kc-tile-title">
                  {lang === "fa" ? "کشف شبکه محلی" : "LAN Discovery"}
                </div>
                <div className="kc-tile-sub">
                  {lanPeers.length > 0
                    ? lang === "fa"
                      ? `${lanPeers.length} دستگاه آنلاین`
                      : `${lanPeers.length} desk(s) online`
                    : lang === "fa"
                    ? "یافتن دستگاه‌های شبکه محلی"
                    : "Find nearby desks on Wi-Fi"}
                </div>
              </div>
            </button>

            <button
              type="button"
              className="kc-tile-top kc-tile-record"
              onClick={() => onNavigate("recordings")}
            >
              <div className="kc-tile-icons">
                <Monitor size={20} strokeWidth={1.9} />
                <div className="kc-tile-rec-group">
                  <Mic size={16} strokeWidth={1.9} />
                  <span className="kc-rec-dot" aria-hidden="true" />
                </div>
              </div>
              <div className="kc-tile-body">
                <div className="kc-tile-title">
                  {lang === "fa" ? "ضبط صفحه" : "Record Screen"}
                </div>
                <div className="kc-tile-sub">
                  {lang === "fa" ? "مشاهده و مدیریت ضبط‌ها" : "View local MP4 recordings"}
                </div>
              </div>
            </button>

            <button
              type="button"
              className="kc-tile-top kc-tile-pqc"
              onClick={() => onNavigate("settings")}
              title={deskInfo.pqc_algorithms}
            >
              <div className="kc-tile-icons">
                <ShieldCheck size={20} strokeWidth={1.9} />
                <KeyRound size={17} strokeWidth={1.9} />
              </div>
              <div className="kc-tile-body">
                <div className="kc-tile-title">
                  {lang === "fa" ? "رمزنگاری کوانتومی" : "Hybrid PQC"}
                </div>
                <div className="kc-tile-sub">
                  {lang === "fa" ? "حفاظت ترکیبی فعال" : "X25519 + ML-KEM-768"}
                </div>
              </div>
            </button>
          </div>

          {/* Row 2: 5 Sleek Duotone Guide Tiles */}
          <div className="kc-tiles-row">
            <button
              type="button"
              className="kc-tile-guide kc-guide-connect"
              onClick={onFocusAddress}
            >
              <MonitorSmartphone size={28} strokeWidth={1.55} />
              <span>
                {lang === "fa" ? "اتصال به میز کار راه دور" : "Connect to a remote desk"}
              </span>
            </button>

            <button
              type="button"
              className="kc-tile-guide kc-guide-unattended"
              onClick={onToggleSetPw}
            >
              <KeyRound size={28} strokeWidth={1.55} />
              <span>
                {lang === "fa" ? "تنظیم دسترسی بدون حضور" : "Unattended access setup"}
              </span>
            </button>

            <button
              type="button"
              className="kc-tile-guide kc-guide-sas"
              onClick={onOpenSafetyOrBook}
            >
              <ShieldCheck size={28} strokeWidth={1.55} />
              <span>
                {lang === "fa" ? "بررسی کد امنیتی" : "Verify Safety Number"}
              </span>
            </button>

            <button
              type="button"
              className="kc-tile-guide kc-guide-files"
              onClick={() => onNavigate("files")}
            >
              <FileUp size={28} strokeWidth={1.55} />
              <span>
                {lang === "fa" ? "اشتراک‌گذاری امن فایل" : "Share files securely"}
              </span>
            </button>

            <button
              type="button"
              className="kc-tile-guide kc-guide-privacy"
              onClick={() => onNavigate("settings")}
            >
              <Lock size={28} strokeWidth={1.55} />
              <span>
                {lang === "fa" ? "حریم خصوصی و قفل صفحه" : "Privacy & lock screen"}
              </span>
            </button>
          </div>
        </div>
      </section>

      {/* Bottom Recent Sessions Section */}
      <section aria-label={lang === "fa" ? "نشست‌های اخیر" : "Recent Sessions"}>
        <div className="kc-section-head">
          <h2 className="kc-section-title">
            {lang === "fa" ? "نشست‌های اخیر" : "Recent Sessions"}
          </h2>
          <button
            type="button"
            className="kc-section-link"
            onClick={() => onNavigate("address_book")}
          >
            {lang === "fa" ? "مشاهده همه" : "Show all"}
          </button>
        </div>

        {allPeers.length === 0 ? (
          <div
            className="matte-card"
            style={{
              padding: "18px 20px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <FolderOpen size={18} style={{ color: "var(--accent-text)", flexShrink: 0 }} />
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>
                  {lang === "fa" ? "هنوز نشستی ثبت نشده است" : "No recent sessions yet"}
                </div>
                <div className="secondary-text" style={{ fontSize: 12 }}>
                  {lang === "fa"
                    ? "شناسه مقصد را در نوار بالا بزنید یا دستگاه‌ها را در دفترچه آدرس ذخیره کنید."
                    : "Enter a remote address above or save peers in your Address Book."}
                </div>
              </div>
            </div>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => onNavigate("address_book")}
            >
              {t.openAddressBook}
            </button>
          </div>
        ) : viewMode === "grid" ? (
          <div className="kc-recent-grid">
            {allPeers.map((peer) => (
              <article
                key={peer.key}
                className="kc-recent-card"
                title={peer.label}
                onClick={() => !connecting && onConnect(peer.target)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onConnect(peer.target);
                  }
                }}
              >
                <div className={`kc-recent-art ${peer.wall}`}>
                  <span className="kc-status-dot online" aria-hidden="true" />
                  {peer.entry && (
                    <button
                      type="button"
                      className="kc-recent-star"
                      aria-label={peer.favorite ? t.unpinFavoriteAria : t.pinFavoriteAria}
                      onClick={(e) => {
                        e.stopPropagation();
                        void onToggleFavorite(peer.entry!);
                      }}
                    >
                      <Star
                        size={12}
                        fill={peer.favorite ? "#f5c451" : "none"}
                        color={peer.favorite ? "#f5c451" : "#ffffff"}
                      />
                    </button>
                  )}
                </div>
                <div className="kc-recent-idbar">
                  <span className="mono">{peer.deviceId}</span>
                  <span
                    style={{
                      fontSize: 10.5,
                      color: "rgba(255,255,255,0.68)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      maxWidth: 78,
                    }}
                  >
                    {peer.label}
                  </span>
                </div>
              </article>
            ))}
          </div>
        ) : (
          <div className="kc-recent-list">
            {allPeers.map((peer) => (
              <div key={peer.key} className="kc-recent-list-row">
                <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                  <span className="kc-status-dot online" aria-hidden="true" />
                  <span style={{ fontWeight: 600 }}>{peer.label}</span>
                  <span className="mono secondary-text">{peer.deviceId}</span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  {peer.entry && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-icon"
                      aria-label={peer.favorite ? t.unpinFavoriteAria : t.pinFavoriteAria}
                      onClick={() => void onToggleFavorite(peer.entry!)}
                    >
                      <Star
                        size={14}
                        fill={peer.favorite ? "var(--orange)" : "none"}
                        color={peer.favorite ? "var(--orange)" : "var(--label-2)"}
                      />
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-primary"
                    style={{ minHeight: 28 }}
                    disabled={connecting}
                    onClick={() => onConnect(peer.target)}
                  >
                    {t.connectAction}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
