import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronLeft,
  ChevronRight,
  ClipboardPaste,
  Copy,
  FolderSync,
  KeyRound,
  Link2,
  Lock,
  Monitor,
  ShieldCheck,
  Star,
  UserPlus,
  Video,
} from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { useI18n } from "../lib/i18n";
import type {
  AddressBookEntry,
  LanPeer,
  LocalDeskInfo,
  NavTab,
  ServerProfile,
  UiTemplate,
} from "../lib/types";

interface DeskViewProps {
  template: UiTemplate;
  deskInfo: LocalDeskInfo;
  activeServer: ServerProfile | null;
  lanPeers: LanPeer[];
  addressBook: AddressBookEntry[];
  viewMode: "grid" | "list";
  connecting: boolean;
  copiedId: boolean;
  onCopyId: () => void;
  onConnect: (target: string, unattendedPassword?: string) => void;
  onToggleFavorite: (entry: AddressBookEntry) => Promise<void>;
  onFocusAddress: () => void;
  onToggleSetPw: () => void;
  onOpenSafetyOrBook: () => void;
  onNavigate: (tab: NavTab) => void;
}

const WALL_CLASSES = ["w0", "w1", "w2", "w3"] as const;

export function DeskView({
  template,
  deskInfo,
  activeServer,
  lanPeers,
  addressBook,
  connecting,
  copiedId,
  onCopyId,
  onConnect,
  onToggleFavorite,
  onToggleSetPw,
  onOpenSafetyOrBook,
  onNavigate,
}: DeskViewProps) {
  const { t, lang, dir } = useI18n();
  const isFa = lang === "fa";
  const ConnectArrow = dir === "rtl" ? ArrowLeft : ArrowRight;
  const RowChevron = dir === "rtl" ? ChevronLeft : ChevronRight;

  const [remoteTarget, updateTarget] = useState("");
  const [showRemotePw, setShowRemotePw] = useState(false);
  const [remotePw, setRemotePw] = useState("");
  const setRemoteTarget = (next: string) => {
    if (next !== remoteTarget) setRemotePw("");
    updateTarget(next);
  };
  const toggleRemotePassword = () => {
    setRemotePw("");
    setShowRemotePw((visible) => !visible);
  };
  const remoteInputRef = useRef<HTMLInputElement | null>(null);

  const allPeers: Array<{
    key: string;
    label: string;
    deviceId: string;
    target: string;
    subtitle: string;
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
      subtitle: activeServer
        ? isFa
          ? `رله · ${c.device_id}`
          : `Relay · ${c.device_id}`
        : c.device_id,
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
      subtitle: isFa ? `شبکه محلی · ${p.addr}` : `LAN · ${p.addr}`,
      favorite: false,
      wall: WALL_CLASSES[allPeers.length % 4],
    });
  }

  const handlePaste = async () => {
    try {
      const clip = await navigator.clipboard.readText();
      if (clip.trim()) {
        setRemoteTarget(clip.trim());
      }
    } catch {
      // Clipboard read denied in unprivileged browser context
    }
  };

  const handleSubmitConnect = (e: FormEvent) => {
    e.preventDefault();
    const target = remoteTarget.trim();
    if (!target) {
      remoteInputRef.current?.focus();
      return;
    }
    onConnect(target, showRemotePw && remotePw ? remotePw : undefined);
  };

  if (template === "porcelain-studio") {
    return (
      <div className="ps-home-stack">
        {/* Centered Porcelain Hero */}
        <section className="ps-hero-center" aria-label={t.thisDesk}>
          <div className="fi-eyebrow">{t.yourDeskEyebrow}</div>

          <div
            className="ps-desk-id ltr-num"
            role="button"
            tabIndex={0}
            title={t.copyId}
            onClick={onCopyId}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onCopyId();
              }
            }}
          >
            {deskInfo.device_id}
          </div>

          <div className="ps-chips-row">
            <button type="button" className="ps-chip is-accent" onClick={onCopyId}>
              {copiedId ? <Check size={13} /> : <Copy size={13} />}
              <span>{copiedId ? t.copied : t.copyId}</span>
            </button>

            <button
              type="button"
              className="ps-chip"
              onClick={() => onNavigate("servers")}
            >
              <Link2 size={13} />
              <span>{t.inviteLinkBtn}</span>
            </button>

            <span className="ps-chip" style={{ cursor: "default" }} title={deskInfo.pqc_algorithms}>
              <ShieldCheck size={13} style={{ color: "var(--status-green-fg)" }} />
              <span>{t.pqcVerifiedChip}</span>
            </span>

            <button type="button" className="ps-chip" onClick={onToggleSetPw}>
              <span
                className={`kc-status-dot${deskInfo.unattended_configured ? " online" : ""}`}
                style={{ width: 6, height: 6 }}
                aria-hidden="true"
              />
              <span>{deskInfo.unattended_configured ? t.unattendedOnChip : t.unattendedOffChip}</span>
            </button>
          </div>

          {/* Floating Pill Connect Bar */}
          <form
            onSubmit={handleSubmitConnect}
            className="ps-connect-pill-form"
            aria-label={t.remoteDeskEyebrow}
          >
            <div className="kc-glass-surface ps-connect-pill">
              <Monitor size={17} style={{ color: "var(--label-2)", flexShrink: 0 }} aria-hidden="true" />
              <input
                ref={remoteInputRef}
                type="text"
                className="kc-address-input"
                placeholder={t.enterAddressShort}
                aria-label={t.addressPlaceholder}
                value={remoteTarget}
                onChange={(e) => setRemoteTarget(e.target.value)}
              />
              <button
                type="button"
                className="fi-paste-btn"
                onClick={() => void handlePaste()}
                title={`${t.pasteBtn} (Ctrl+V)`}
              >
                <ClipboardPaste size={12} aria-hidden="true" />
                <span>{t.pasteBtn}</span>
              </button>
              <button
                type="button"
                className="fi-paste-btn"
                style={{
                  color: showRemotePw ? "var(--accent-text)" : "var(--label-2)",
                  borderColor: showRemotePw ? "var(--border-accent)" : "var(--separator)",
                }}
                onClick={toggleRemotePassword}
                title={t.passwordToggleTitle}
                aria-label={t.passwordToggleTitle}
              >
                <KeyRound size={12} />
              </button>
              <button
                type="submit"
                className="ps-connect-cta"
                disabled={connecting}
              >
                <span>{connecting ? t.connectingBtn : t.connectBtn}</span>
                <ConnectArrow size={15} />
              </button>
            </div>

            {showRemotePw && (
              <div style={{ width: "100%", maxWidth: 420 }}>
                <input
                  type="password"
                  className="matte-input"
                  placeholder={t.unattendedPwPlaceholder}
                  aria-label={t.unattendedPwLabel}
                  value={remotePw}
                  onChange={(e) => setRemotePw(e.target.value)}
                />
              </div>
            )}
          </form>
        </section>

        {/* Quick Connect 3-Column Grid */}
        <section className="ps-quick-section" aria-label={t.quickConnectTitle}>
          <div className="fi-section-head">
            <h2 className="fi-section-title">{t.quickConnectTitle}</h2>
            <button
              type="button"
              className="ps-footer-link"
              onClick={() => onNavigate("address_book")}
            >
              {t.viewAll}
            </button>
          </div>

          {allPeers.length === 0 ? (
            <div
              className="matte-card"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
                flexWrap: "wrap",
              }}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{t.emptyAllTitle}</div>
                <div className="secondary-text">{t.emptyAllDesc}</div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => onNavigate("lan")}>
                  {t.openLanScan}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => onNavigate("address_book")}
                >
                  {t.openAddressBook}
                </button>
              </div>
            </div>
          ) : (
            <div className="ps-quick-grid">
              {allPeers.slice(0, 6).map((peer, idx) => (
                <article
                  key={peer.key}
                  className="ps-quick-card"
                  role="button"
                  tabIndex={0}
                  onClick={() => !connecting && onConnect(peer.target)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      if (!connecting) onConnect(peer.target);
                    }
                  }}
                >
                  <div className={`ps-quick-preview ${peer.wall}`}>
                    <span
                      className="ltr-num"
                      style={{
                        fontSize: 11,
                        fontWeight: 600,
                        color: "#ffffff",
                        background: "rgba(8, 22, 26, 0.56)",
                        padding: "2px 8px",
                        borderRadius: 9999,
                      }}
                    >
                      {peer.deviceId}
                    </span>
                    {peer.entry && (
                      <button
                        type="button"
                        aria-label={peer.favorite ? t.unpinFavoriteAria : t.pinFavoriteAria}
                        onClick={(e) => {
                          e.stopPropagation();
                          void onToggleFavorite(peer.entry!);
                        }}
                        style={{
                          width: 24,
                          height: 24,
                          borderRadius: "50%",
                          border: "none",
                          background: "rgba(8, 22, 26, 0.52)",
                          color: "#ffffff",
                          display: "inline-flex",
                          alignItems: "center",
                          justifyContent: "center",
                          cursor: "pointer",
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

                  <div className="ps-quick-body">
                    <div style={{ minWidth: 0 }}>
                      <div
                        style={{
                          fontWeight: 600,
                          fontSize: 13.5,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {peer.label}
                      </div>
                      <div
                        className="secondary-text"
                        style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5 }}
                      >
                        <span className="kc-status-dot online" style={{ width: 6, height: 6 }} />
                        <span className="ltr-num">{peer.subtitle}</span>
                      </div>
                    </div>

                    {idx === 0 ? (
                      <span
                        className="ps-chip"
                        style={{ height: 28, paddingInline: 11, fontSize: 11.5, color: "var(--label)" }}
                      >
                        <span>{t.connectAction}</span>
                        <ConnectArrow size={13} />
                      </span>
                    ) : (
                      <RowChevron size={16} style={{ color: "var(--label-2)", flexShrink: 0 }} />
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        {/* Minimal Footer Quick Links */}
        <footer className="ps-footer-links" aria-label={isFa ? "میانبرها" : "Quick Links"}>
          <button type="button" className="ps-footer-link" onClick={() => onNavigate("files")}>
            <FolderSync size={14} />
            <span>{t.navFiles}</span>
          </button>
          <button type="button" className="ps-footer-link" onClick={() => onNavigate("recordings")}>
            <Video size={14} />
            <span>{t.navRecordings}</span>
          </button>
          <button type="button" className="ps-footer-link" onClick={() => onNavigate("settings")}>
            <Lock size={14} />
            <span>{t.privacyScreenShort}</span>
          </button>
          <button type="button" className="ps-footer-link" onClick={onOpenSafetyOrBook}>
            <ShieldCheck size={14} />
            <span>{t.securityCodeShort}</span>
          </button>
        </footer>
      </div>
    );
  }

  /* ========================================================================
     TEMPLATE 1: FLOATING ISLAND STUDIO (Default)
     ======================================================================== */
  return (
    <div className="fi-home-stack">
      {/* Split Liquid Glass Hero Island */}
      <section className="kc-glass-surface fi-hero-island" aria-label={t.thisDesk}>
        {/* Start Column: THIS DESK */}
        <div className="fi-hero-col">
          <div className="fi-eyebrow">{t.thisDeskEyebrow}</div>

          <div
            className="fi-desk-id ltr-num"
            role="button"
            tabIndex={0}
            title={t.copyId}
            onClick={onCopyId}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onCopyId();
              }
            }}
          >
            {deskInfo.device_id}
          </div>

          <div className="fi-pill-row">
            <button type="button" className="fi-chip-btn" onClick={onCopyId}>
              {copiedId ? <Check size={13} style={{ color: "var(--status-green-fg)" }} /> : <Copy size={13} />}
              <span>{copiedId ? t.copied : t.copyId}</span>
            </button>
            <button type="button" className="fi-chip-btn" onClick={() => onNavigate("servers")}>
              <UserPlus size={13} />
              <span>{isFa ? "دعوت" : "Invite"}</span>
            </button>
          </div>

          <div className="fi-pqc-foot" title={deskInfo.pqc_algorithms}>
            <ShieldCheck size={14} style={{ color: "var(--status-green-fg)" }} aria-hidden="true" />
            <span>{t.endToEndPqcReady}</span>
          </div>
        </div>

        <div className="fi-hero-divider" aria-hidden="true" />

        {/* End Column: REMOTE DESK */}
        <div className="fi-hero-col">
          <div className="fi-eyebrow">{t.remoteDeskEyebrow}</div>

          <form onSubmit={handleSubmitConnect} className="fi-remote-form">
            <div className="fi-input-box">
              <input
                ref={remoteInputRef}
                type="text"
                className="kc-address-input"
                placeholder={t.enterAddressShort}
                aria-label={t.addressPlaceholder}
                value={remoteTarget}
                onChange={(e) => setRemoteTarget(e.target.value)}
              />
              <button
                type="button"
                className="fi-paste-btn"
                onClick={() => void handlePaste()}
                title={`${t.pasteBtn} (Ctrl+V)`}
              >
                <ClipboardPaste size={12} aria-hidden="true" />
                <span>{t.pasteBtn}</span>
              </button>
              <button
                type="button"
                className="fi-paste-btn"
                style={{
                  paddingInline: 7,
                  color: showRemotePw ? "var(--accent-text)" : "var(--label-2)",
                  borderColor: showRemotePw ? "var(--border-accent)" : "var(--separator)",
                }}
                onClick={toggleRemotePassword}
                title={t.passwordToggleTitle}
                aria-label={t.passwordToggleTitle}
              >
                <KeyRound size={12} />
              </button>
            </div>

            {showRemotePw && (
              <input
                type="password"
                className="matte-input"
                placeholder={t.unattendedPwPlaceholder}
                aria-label={t.unattendedPwLabel}
                value={remotePw}
                onChange={(e) => setRemotePw(e.target.value)}
              />
            )}

            <button
              type="submit"
              className="fi-cta-btn"
              disabled={connecting}
            >
              <span>{connecting ? t.connectingBtn : t.connectToDeskCta}</span>
              <ConnectArrow size={16} />
            </button>
          </form>
        </div>
      </section>

      {/* Recent & Nearby 2-Column Matte Cards */}
      <section aria-label={t.recentAndNearby}>
        <div className="fi-section-head">
          <h2 className="fi-section-title">{t.recentAndNearby}</h2>
          <span className="secondary-text ltr-num" style={{ fontSize: 12 }}>
            {allPeers.length > 0
              ? isFa
                ? `${allPeers.length} دستگاه`
                : `${allPeers.length} available`
              : t.viewAll}
          </span>
        </div>

        {allPeers.length === 0 ? (
          <div
            className="matte-card"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
            }}
          >
            <div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{t.emptyAllTitle}</div>
              <div className="secondary-text">{t.emptyAllDesc}</div>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => onNavigate("lan")}>
                {t.openLanScan}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onNavigate("address_book")}
              >
                {t.openAddressBook}
              </button>
            </div>
          </div>
        ) : (
          <div className="fi-recent-grid">
            {allPeers.slice(0, 4).map((peer) => (
              <div
                key={peer.key}
                className="fi-recent-card"
                role="button"
                tabIndex={0}
                onClick={() => !connecting && onConnect(peer.target)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    if (!connecting) onConnect(peer.target);
                  }
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0 }}>
                  <div className={`fi-recent-thumb ${peer.wall}`}>
                    <Monitor size={16} aria-hidden="true" />
                  </div>
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontWeight: 600,
                        fontSize: 13.5,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {peer.label}
                    </div>
                    <div
                      className="secondary-text"
                      style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5 }}
                    >
                      <span className="kc-status-dot online" style={{ width: 6, height: 6 }} />
                      <span className="ltr-num">{peer.subtitle}</span>
                    </div>
                  </div>
                </div>

                <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                  {peer.entry && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-icon"
                      style={{ width: 28, height: 28, minWidth: 28 }}
                      aria-label={peer.favorite ? t.unpinFavoriteAria : t.pinFavoriteAria}
                      onClick={(e) => {
                        e.stopPropagation();
                        void onToggleFavorite(peer.entry!);
                      }}
                    >
                      <Star
                        size={13}
                        fill={peer.favorite ? "#f5c451" : "none"}
                        color={peer.favorite ? "#f5c451" : "var(--label-2)"}
                      />
                    </button>
                  )}
                  <RowChevron size={16} style={{ color: "var(--label-2)" }} />
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Bottom Floating Quick-Action Pill Dock */}
      <div className="fi-bottom-dock-wrap">
        <div className="kc-glass-surface fi-bottom-dock" role="toolbar" aria-label={isFa ? "ابزارهای سریع" : "Quick Tools"}>
          <button type="button" className="fi-dock-btn" onClick={() => onNavigate("files")}>
            <FolderSync size={14} />
            <span>{t.navFiles}</span>
          </button>
          <button type="button" className="fi-dock-btn" onClick={onToggleSetPw}>
            <KeyRound size={14} />
            <span>{t.unattendedAccess}</span>
          </button>
          <button type="button" className="fi-dock-btn" onClick={() => onNavigate("settings")}>
            <Lock size={14} />
            <span>{t.privacyScreenShort}</span>
          </button>
          <button type="button" className="fi-dock-btn" onClick={onOpenSafetyOrBook}>
            <ShieldCheck size={14} />
            <span>{t.securityCodeShort}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
