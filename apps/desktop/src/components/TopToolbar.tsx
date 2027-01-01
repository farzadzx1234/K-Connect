import {
  ArrowLeft,
  ArrowRight,
  Globe,
  KeyRound,
  Moon,
  Sun,
} from "lucide-react";
import { useState, type FormEvent, type RefObject } from "react";
import { useI18n } from "../lib/i18n";
import type { NavTab, ServerProfile, SessionState, UiTemplate } from "../lib/types";
import { BrandMark, Sidebar, type OverviewFilter } from "./Sidebar";

interface TopToolbarProps {
  template: UiTemplate;
  activeTab: NavTab;
  viewMode: "grid" | "list";
  lanPeerCount: number;
  serverCount: number;
  session: SessionState;
  activeServer: ServerProfile | null;
  connecting: boolean;
  theme: "light" | "dark";
  addressInputRef?: RefObject<HTMLInputElement | null>;
  onSelectTab: (tab: NavTab) => void;
  onSelectOverviewFilter: (f: OverviewFilter) => void;
  onToggleViewMode: (mode: "grid" | "list") => void;
  onToggleTheme: () => void;
  onQuickConnect: (target: string, unattendedPassword?: string) => void;
  onReturnToSession: () => void;
  onGoHome: () => void;
  onOpenServers: () => void;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
}

/** Unified Studio Header: Logo + Centered Floating Nav Pill + Relay Status + Theme/Lang Controls */
export function TopToolbar({
  template,
  activeTab,
  viewMode,
  lanPeerCount,
  serverCount,
  session,
  activeServer,
  connecting,
  theme,
  addressInputRef,
  onSelectTab,
  onSelectOverviewFilter,
  onToggleViewMode,
  onToggleTheme,
  onQuickConnect,
  onReturnToSession,
  onGoHome,
  onOpenServers,
  searchQuery,
  onSearchQueryChange,
}: TopToolbarProps) {
  const { t, lang, dir, toggleLang } = useI18n();
  const [addressInput, setAddressInput] = useState("");
  const [showPwRow, setShowPwRow] = useState(false);
  const [pw, setPw] = useState("");

  const isFa = lang === "fa";
  const ConnectArrow = dir === "rtl" ? ArrowLeft : ArrowRight;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const val = addressInput.trim() || searchQuery.trim();
    if (!val) {
      addressInputRef?.current?.focus();
      return;
    }
    onQuickConnect(val, pw.trim() || undefined);
  };

  const relayLabel = activeServer
    ? activeServer.last_rtt_ms !== null
      ? isFa
        ? `${template === "porcelain-studio" ? "PQ-TLS" : "رله امن"} · ${activeServer.last_rtt_ms} ms`
        : `${template === "porcelain-studio" ? "PQ-TLS" : "Private Relay"} · ${activeServer.last_rtt_ms} ms`
      : isFa
        ? "سرور متصل"
        : template === "porcelain-studio"
          ? "PQ-TLS Online"
          : "Private Relay"
    : t.lanOnlyShort;

  return (
    <header className="kc-header-wrap">
      <div className="kc-topbar">
        <button
          type="button"
          className="kc-brand-btn"
          onClick={onGoHome}
          title={isFa ? "بازگشت به خانه" : "Go Home"}
        >
          <BrandMark size={28} />
          <span className="kc-brand-label">{t.appName}</span>
        </button>

        <Sidebar
          activeTab={activeTab}
          viewMode={viewMode}
          onSelectTab={onSelectTab}
          onSelectOverviewFilter={onSelectOverviewFilter}
          onToggleViewMode={onToggleViewMode}
          lanPeerCount={lanPeerCount}
          serverCount={serverCount}
        />

        <div className="kc-topbar-right">
          {session.state === "active" && (
            <button
              type="button"
              className="kc-relay-pill is-online"
              onClick={onReturnToSession}
            >
              <span className="kc-status-dot online" aria-hidden="true" />
              <span className="ltr-num">{session.peer_device_id}</span>
            </button>
          )}

          <button
            type="button"
            className={`kc-relay-pill${activeServer ? " is-online" : ""}`}
            onClick={onOpenServers}
            title={activeServer ? `${activeServer.host}:${activeServer.port}` : t.manageServers}
          >
            <span className={`kc-status-dot${activeServer ? " online" : ""}`} aria-hidden="true" />
            <span className="kc-relay-pill-text ltr-num">{relayLabel}</span>
          </button>

          <button
            type="button"
            className="kc-util-btn"
            onClick={onToggleTheme}
            title={t.themeToggleTitle}
            aria-label={t.themeToggleTitle}
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>

          <button
            type="button"
            className="kc-util-btn"
            onClick={toggleLang}
            title={isFa ? "تغییر زبان به انگلیسی" : "Switch to Persian"}
            aria-label={isFa ? "تغییر زبان به انگلیسی" : "Switch to Persian"}
          >
            <Globe size={15} />
            <span>{isFa ? "EN" : "فا"}</span>
          </button>
        </div>
      </div>

      {activeTab !== "desk" && (
        <div className="kc-subnav-bar">
          <form onSubmit={handleSubmit} className="kc-subnav-connect" aria-label={t.addressPlaceholder}>
            <div className="kc-subnav-input-wrap">
              <span
                className={`kc-status-dot${activeServer ? " online" : ""}`}
                aria-hidden="true"
              />
              <input
                ref={addressInputRef}
                type="text"
                className="kc-address-input"
                placeholder={t.enterAddressShort}
                aria-label={t.addressPlaceholder}
                value={addressInput}
                onChange={(e) => {
                  setAddressInput(e.target.value);
                  onSearchQueryChange(e.target.value);
                }}
              />
              <button
                type="button"
                className="kc-util-btn"
                style={{
                  height: 24,
                  minWidth: 24,
                  padding: 0,
                  border: "none",
                  background: "transparent",
                  color: showPwRow ? "var(--accent-text)" : "var(--label-2)",
                }}
                onClick={() => setShowPwRow((v) => !v)}
                title={t.passwordToggleTitle}
                aria-label={t.passwordToggleTitle}
              >
                <KeyRound size={14} />
              </button>
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              style={{ borderRadius: "var(--radius-pill)", minHeight: 34, paddingInline: 14 }}
              disabled={connecting}
              title={t.connectBtn}
              aria-label={t.connectBtn}
            >
              <span>{t.connectBtn}</span>
              <ConnectArrow size={15} />
            </button>
          </form>
        </div>
      )}

      {activeTab !== "desk" && showPwRow && (
        <div className="kc-pw-drawer">
          <label
            htmlFor="top-unattended-pw"
            className="secondary-text"
            style={{ fontWeight: 600, whiteSpace: "nowrap" }}
          >
            {t.unattendedPwLabel}
          </label>
          <input
            id="top-unattended-pw"
            type="password"
            className="matte-input"
            style={{ maxWidth: 320, minHeight: 30 }}
            placeholder={t.unattendedPwPlaceholder}
            value={pw}
            onChange={(e) => setPw(e.target.value)}
          />
        </div>
      )}
    </header>
  );
}
