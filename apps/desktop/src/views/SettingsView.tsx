import { Globe, Moon, Save, Shield, ShieldAlert, ShieldCheck, ShieldOff, Sun } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useI18n } from "../lib/i18n";
import type { AppSettings, FirewallStatus, ServiceStatus } from "../lib/types";

interface SettingsViewProps {
  settings: AppSettings;
  serviceStatus: ServiceStatus;
  firewallStatus: FirewallStatus | null;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  onSaveSettings: (next: AppSettings) => Promise<void>;
  onStartService: () => Promise<void>;
  onConfigureFirewall: () => Promise<void>;
}

export function SettingsView({
  settings,
  serviceStatus,
  firewallStatus,
  theme,
  onToggleTheme,
  onSaveSettings,
  onStartService,
  onConfigureFirewall,
}: SettingsViewProps) {
  const { t, lang, setLang } = useI18n();
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [saving, setSaving] = useState(false);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [configuringFw, setConfiguringFw] = useState(false);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedBanner(null);
    try {
      await onSaveSettings(draft);
      setSavedBanner(t.settingsSaved);
    } catch (err) {
      setSavedBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h1 className="title-1">{t.settingsTitle}</h1>
        <div className="secondary-text">{t.settingsSubtitle}</div>
      </div>

      {/* Language & Theme Card */}
      <section className="matte-card">
        <h2 className="title-2" style={{ marginBottom: 12 }}>
          {t.appearanceSectionTitle}
        </h2>
        <div className="grid-2">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Globe size={16} style={{ color: "var(--brand)" }} />
              <span style={{ fontWeight: 500 }}>{t.languageLabel}</span>
            </div>
            <div style={{ display: "inline-flex", gap: 4 }}>
              <button
                type="button"
                className={lang === "fa" ? "btn btn-primary" : "btn btn-secondary"}
                onClick={() => setLang("fa")}
              >
                فارسی
              </button>
              <button
                type="button"
                className={lang === "en" ? "btn btn-primary" : "btn btn-secondary"}
                onClick={() => setLang("en")}
              >
                English
              </button>
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              {theme === "dark" ? <Moon size={16} style={{ color: "var(--brand)" }} /> : <Sun size={16} style={{ color: "var(--brand)" }} />}
              <span style={{ fontWeight: 500 }}>{t.themeLabel}</span>
            </div>
            <button type="button" className="btn btn-secondary" onClick={onToggleTheme}>
              {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
              <span>{theme === "dark" ? t.themeLight : t.themeDark}</span>
            </button>
          </div>
        </div>
      </section>

      <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <section className="matte-card">
          <h2 className="title-2" style={{ marginBottom: 12 }}>
            {t.mediaSectionTitle}
          </h2>
          <div className="grid-2">
            <div>
              <label htmlFor="set-name" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.deskNameField}
              </label>
              <input
                id="set-name"
                className="matte-input"
                value={draft.display_name}
                onChange={(e) => setDraft({ ...draft, display_name: e.target.value })}
              />
            </div>
            <div>
              <label htmlFor="set-fps" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.fpsField}
              </label>
              <select
                id="set-fps"
                className="matte-input"
                value={draft.target_fps}
                onChange={(e) =>
                  setDraft({ ...draft, target_fps: Number.parseInt(e.target.value, 10) })
                }
              >
                <option value={15}>{t.fps15}</option>
                <option value={30}>{t.fps30}</option>
                <option value={60}>{t.fps60}</option>
              </select>
            </div>
            <div>
              <label htmlFor="set-bitrate" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.bitrateField}
              </label>
              <input
                id="set-bitrate"
                type="number"
                min={500}
                max={30000}
                step={500}
                className="matte-input mono"
                value={draft.max_bitrate_kbps}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    max_bitrate_kbps: Number.parseInt(e.target.value, 10) || 16000,
                  })
                }
              />
            </div>
            <div>
              <label htmlFor="set-share" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.shareRootField}
              </label>
              <input
                id="set-share"
                className="matte-input mono"
                placeholder={t.shareRootPlaceholder}
                value={draft.share_root_dir ?? ""}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    share_root_dir: e.target.value.trim() || null,
                  })
                }
              />
            </div>
          </div>
        </section>

        <section className="matte-card">
          <h2 className="title-2" style={{ marginBottom: 12 }}>
            {t.securitySectionTitle}
          </h2>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
              <div>
                <div style={{ fontWeight: 500 }}>{t.lanToggleTitle}</div>
                <div className="secondary-text">{t.lanToggleDesc}</div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.lan_discovery_enabled}
                aria-label={t.lanToggleTitle}
                className="switch"
                onClick={() =>
                  setDraft({ ...draft, lan_discovery_enabled: !draft.lan_discovery_enabled })
                }
              >
                <span className="switch-thumb" />
              </button>
            </div>

            <div
              style={{
                borderTop: "1px solid var(--separator)",
                paddingTop: 12,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
              }}
            >
              <div>
                <div style={{ fontWeight: 500 }}>{t.privacyToggleTitle}</div>
                <div className="secondary-text">{t.privacyToggleDesc}</div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.privacy_on_unattended}
                aria-label={t.privacyToggleTitle}
                className="switch"
                onClick={() =>
                  setDraft({ ...draft, privacy_on_unattended: !draft.privacy_on_unattended })
                }
              >
                <span className="switch-thumb" />
              </button>
            </div>

            <div
              style={{
                borderTop: "1px solid var(--separator)",
                paddingTop: 12,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
              }}
            >
              <div>
                <div style={{ fontWeight: 500 }}>{t.tunnelToggleTitle}</div>
                <div className="secondary-text">{t.tunnelToggleDesc}</div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.allow_private_tunnel_targets}
                aria-label={t.tunnelToggleTitle}
                className="switch"
                onClick={() =>
                  setDraft({
                    ...draft,
                    allow_private_tunnel_targets: !draft.allow_private_tunnel_targets,
                  })
                }
              >
                <span className="switch-thumb" />
              </button>
            </div>

            <div
              style={{
                borderTop: "1px solid var(--separator)",
                paddingTop: 12,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
              }}
            >
              <div>
                <div style={{ fontWeight: 500 }}>{t.fullDriveDefaultTitle}</div>
                <div className="secondary-text">{t.fullDriveDefaultDesc}</div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.default_full_drive_access ?? false}
                aria-label={t.fullDriveDefaultTitle}
                className="switch"
                onClick={() =>
                  setDraft({
                    ...draft,
                    default_full_drive_access: !(draft.default_full_drive_access ?? false),
                  })
                }
              >
                <span className="switch-thumb" />
              </button>
            </div>
          </div>
        </section>

        {firewallStatus?.supported && (
          <section className="matte-card">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: "1 1 260px" }}>
                {firewallStatus.tcp_7446_allowed && firewallStatus.udp_7444_allowed ? (
                  <ShieldCheck size={18} style={{ color: "var(--brand)", flexShrink: 0 }} aria-hidden="true" />
                ) : (
                  <ShieldAlert size={18} style={{ color: "var(--label-2)", flexShrink: 0 }} aria-hidden="true" />
                )}
                <div style={{ minWidth: 0 }}>
                  <h2 className="title-2">{t.firewallSectionTitle}</h2>
                  <div className="secondary-text">
                    {t.firewallRulesDesc}{" "}
                    (
                    <span className="mono" dir="ltr" style={{ display: "inline-block", unicodeBidi: "isolate" }}>
                      {`TCP ${firewallStatus.tcp_port} / UDP ${firewallStatus.udp_port}`}
                    </span>
                    )
                  </div>
                  {firewallStatus.vpn_detected && (
                    <div className="secondary-text" style={{ marginTop: 4 }}>
                      {t.firewallVpnWarning}
                    </div>
                  )}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                {firewallStatus.tcp_7446_allowed && firewallStatus.udp_7444_allowed ? (
                  <span className="status-pill status-green">
                    <ShieldCheck size={13} />
                    <span>{t.firewallAllowedBadge}</span>
                  </span>
                ) : (
                  <span className="status-pill status-gray">
                    <ShieldAlert size={13} />
                    <span>{t.firewallMissingBadge}</span>
                  </span>
                )}
                <button
                  type="button"
                  className={
                    firewallStatus.tcp_7446_allowed && firewallStatus.udp_7444_allowed
                      ? "btn btn-secondary"
                      : "btn btn-primary"
                  }
                  disabled={configuringFw}
                  onClick={async () => {
                    setConfiguringFw(true);
                    try {
                      await onConfigureFirewall();
                    } finally {
                      setConfiguringFw(false);
                    }
                  }}
                >
                  {configuringFw ? t.firewallConfiguring : t.firewallConfigureBtn}
                </button>
              </div>
            </div>
          </section>
        )}

        <section className="matte-card">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Shield size={18} style={{ color: "var(--brand)" }} aria-hidden="true" />
              <div>
                <h2 className="title-2">{t.serviceSectionTitle}</h2>
                <div className="secondary-text">{serviceStatus.detail}</div>
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              {serviceStatus.running_as_system ? (
                <span className="status-pill status-green">
                  <ShieldCheck size={13} />
                  <span>{t.serviceActiveBadge}</span>
                </span>
              ) : (
                <span className="status-pill status-gray">
                  <ShieldOff size={13} />
                  <span>{serviceStatus.installed ? t.serviceStopped : t.serviceNotInstalled}</span>
                </span>
              )}
              {!serviceStatus.running_as_system && (
                <button type="button" className="btn btn-secondary" onClick={onStartService}>
                  {t.startService}
                </button>
              )}
            </div>
          </div>
        </section>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
          <div className="secondary-text">{savedBanner ?? ""}</div>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            <Save size={14} />
            <span>{saving ? t.saving : t.saveSettings}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
