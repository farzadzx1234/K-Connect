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
import type { ServerProfile, SessionState } from "../lib/types";
import { BrandMark } from "./Sidebar";

interface TopToolbarProps {
  session: SessionState;
  activeServer: ServerProfile | null;
  connecting: boolean;
  theme: "light" | "dark";
  addressInputRef?: RefObject<HTMLInputElement | null>;
  onToggleTheme: () => void;
  onQuickConnect: (target: string, unattendedPassword?: string) => void;
  onReturnToSession: () => void;
  onGoHome: () => void;
  onOpenServers: () => void;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
}

/** Single unified top header — merges logo, address bar, relay status & toggles into ONE clean bar */
export function TopToolbar({
  session,
  activeServer,
  connecting,
  theme,
  addressInputRef,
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

  const ConnectArrow = dir === "rtl" ? ArrowLeft : ArrowRight;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const val = addressInput.trim() || searchQuery.trim();
    if (!val) return;
    onQuickConnect(val, pw.trim() || undefined);
  };

  return (
    <header style={{ display: "flex", flexDirection: "column", flexShrink: 0 }}>
      <div className="kc-topbar">
        <button
          type="button"
          className="kc-brand-btn"
          onClick={onGoHome}
          title={lang === "fa" ? "بازگشت به خانه" : "Go Home"}
        >
          <BrandMark size={26} />
          <span className="kc-brand-label">{t.appName}</span>
        </button>

        <form onSubmit={handleSubmit} className="kc-address-form" aria-label={t.addressPlaceholder}>
          <div className="kc-address-box">
            <span
              className={`kc-status-dot${activeServer ? " online" : ""}`}
              title={activeServer ? activeServer.name : t.statusLanOnly}
              aria-hidden="true"
            />
            <input
              ref={addressInputRef}
              type="text"
              className="kc-address-input"
              placeholder={
                lang === "fa"
                  ? "شناسه یا آدرس مقصد را وارد کنید"
                  : "Enter Remote Address"
              }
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
            className="kc-arrow-submit"
            disabled={connecting || (!addressInput.trim() && !searchQuery.trim())}
            title={t.connectBtn}
            aria-label={t.connectBtn}
          >
            <ConnectArrow size={17} strokeWidth={2.2} />
          </button>
        </form>

        <div className="kc-topbar-right">
          {session.state === "active" && (
            <button
              type="button"
              className="kc-relay-pill"
              style={{ borderColor: "var(--border-accent)", color: "var(--accent-text)" }}
              onClick={onReturnToSession}
            >
              <span className="kc-status-dot online" aria-hidden="true" />
              <span className="ltr-num">{session.peer_device_id}</span>
            </button>
          )}

          <button
            type="button"
            className="kc-relay-pill"
            onClick={onOpenServers}
            title={activeServer ? `${activeServer.host}:${activeServer.port}` : t.manageServers}
          >
            <span className={`kc-status-dot${activeServer ? " online" : ""}`} aria-hidden="true" />
            <span className="kc-relay-pill-text">
              {activeServer
                ? activeServer.last_rtt_ms !== null
                  ? lang === "fa"
                    ? `رله · ${activeServer.last_rtt_ms} میلی‌ثانیه`
                    : `Relay · ${activeServer.last_rtt_ms} ms`
                  : lang === "fa"
                  ? "سرور متصل"
                  : "Relay Online"
                : lang === "fa"
                ? "شبکه محلی"
                : "LAN Only"}
            </span>
          </button>

          <button
            type="button"
            className="kc-util-btn"
            onClick={toggleLang}
            title={lang === "fa" ? "تغییر زبان به انگلیسی" : "Switch to Persian"}
            aria-label={lang === "fa" ? "تغییر زبان به انگلیسی" : "Switch to Persian"}
          >
            <Globe size={15} />
            <span>{lang === "fa" ? "انگلیسی" : "فا"}</span>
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
        </div>
      </div>

      {showPwRow && (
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
