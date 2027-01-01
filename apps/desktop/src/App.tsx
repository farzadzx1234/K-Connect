import { AlertCircle, CheckCircle2, KeyRound, Loader2, X } from "lucide-react";
import { Component, useCallback, useEffect, useMemo, useRef, useState, type ErrorInfo, type FormEvent, type ReactNode } from "react";
import { type OverviewFilter } from "./components/Sidebar";
import { TopToolbar } from "./components/TopToolbar";
import { IncomingSessionModal } from "./components/modals/IncomingSessionModal";
import { InviteQrModal } from "./components/modals/InviteQrModal";
import { SafetyNumberModal } from "./components/modals/SafetyNumberModal";
import { TofuAlertModal } from "./components/modals/TofuAlertModal";
import { useI18n } from "./lib/i18n";
import { desktopApi, isTauriRuntime } from "./lib/tauri";
import type {
  AddressBookEntry,
  AppSettings,
  FirewallStatus,
  IncomingSessionPayload,
  InviteQr,
  LanPeer,
  LocalDeskInfo,
  NavTab,
  PermissionProfile,
  SafetyNumber,
  ServerConnectionStatus,
  ServerProfile,
  ServiceStatus,
  SessionState,
  TofuKeyChangedPayload,
  UiTemplate,
} from "./lib/types";
import { AddressBookView } from "./views/AddressBookView";
import { DeskView } from "./views/DeskView";
import { FeaturePlaceholderView } from "./views/FeaturePlaceholderView";
import { LanDiscoveryView } from "./views/LanDiscoveryView";
import { ServersView } from "./views/ServersView";
import { SessionViewport } from "./views/SessionViewport";
import { SettingsView } from "./views/SettingsView";

const STORAGE_THEME_KEY = "kconnect.theme";
const STORAGE_TEMPLATE_KEY = "kconnect.template";

interface ViewportErrorBoundaryProps {
  isFa: boolean;
  onDisconnect: () => void;
  children: ReactNode;
}

interface ViewportErrorBoundaryState {
  errorMessage: string | null;
}

class SessionViewportErrorBoundary extends Component<
  ViewportErrorBoundaryProps,
  ViewportErrorBoundaryState
> {
  state: ViewportErrorBoundaryState = { errorMessage: null };

  static getDerivedStateFromError(error: Error): ViewportErrorBoundaryState {
    return { errorMessage: error?.message || "Unexpected rendering error" };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("SessionViewport crashed:", error, info.componentStack);
  }

  render() {
    if (this.state.errorMessage) {
      return (
        <div className="session-viewport" role="alert">
          <div className="session-canvas-wrap">
            <div className="matte-card" style={{ maxWidth: 420, padding: 24, textAlign: "center", display: "flex", flexDirection: "column", gap: 12, alignItems: "center" }}>
              <AlertCircle size={28} style={{ color: "var(--red)" }} />
              <div style={{ fontWeight: 700, fontSize: 15 }}>
                {this.props.isFa ? "خطا در نمایش صفحه اشتراک‌گذاری" : "Session viewport error"}
              </div>
              <div className="secondary-text" dir="ltr" style={{ fontSize: 12, wordBreak: "break-word" }}>
                {this.state.errorMessage}
              </div>
              <button
                type="button"
                className="btn btn-destructive"
                onClick={() => {
                  this.setState({ errorMessage: null });
                  this.props.onDisconnect();
                }}
              >
                {this.props.isFa ? "بستن و بازگشت" : "Close session"}
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function App() {
  const { t, lang, setLang } = useI18n();
  const isFa = lang === "fa";
  const initialParams =
    typeof window !== "undefined" ? new URLSearchParams(window.location.search) : null;
  const queryTemplate = initialParams?.get("template");
  const queryTheme = initialParams?.get("theme");
  const queryLang = initialParams?.get("lang");
  const queryPreview = initialParams?.get("preview");

  const [activeTab, setActiveTab] = useState<NavTab>(
    () => (initialParams?.get("tab") as NavTab | null) ?? "desk"
  );
  const [template, setTemplate] = useState<UiTemplate>(() => {
    if (queryTemplate === "floating-island" || queryTemplate === "porcelain-studio") {
      return queryTemplate;
    }
    if (typeof window !== "undefined") {
      const saved = window.localStorage.getItem(STORAGE_TEMPLATE_KEY);
      if (saved === "floating-island" || saved === "porcelain-studio") return saved;
    }
    return "floating-island";
  });
  const [theme, setTheme] = useState<"light" | "dark">(() => {
    if (queryTheme === "light" || queryTheme === "dark") return queryTheme;
    if (typeof window !== "undefined") {
      const saved = window.localStorage.getItem(STORAGE_THEME_KEY);
      if (saved === "light" || saved === "dark") return saved;
    }
    return "dark";
  });

  const [searchQuery, setSearchQuery] = useState("");
  const [, setOverviewFilter] = useState<OverviewFilter>("all");
  const [viewMode, setViewMode] = useState<"grid" | "list">("grid");
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [heroCopied, setHeroCopied] = useState(false);
  const [heroSetPw, setHeroSetPw] = useState(false);
  const [heroPwDraft, setHeroPwDraft] = useState("");
  const [heroMsg, setHeroMsg] = useState<string | null>(null);
  const addressInputRef = useRef<HTMLInputElement | null>(null);

  const [deskInfo, setDeskInfo] = useState<LocalDeskInfo>({
    device_id: "--- --- ---",
    identity_fp_hex: "",
    display_name: "K-Connect Desk",
    direct_listen_port: 7446,
    unattended_configured: false,
    unattended_enabled: false,
    lan_discovery_enabled: true,
    pqc_algorithms: "X25519+ML-KEM-768 / Ed25519+ML-DSA-65",
  });
  const [servers, setServers] = useState<ServerProfile[]>([]);
  const [serverStatus, setServerStatus] = useState<ServerConnectionStatus>({
    server_id: null,
    server_name: null,
    state: "no_server",
    rtt_ms: null,
    detail: null,
  });
  const [lanPeers, setLanPeers] = useState<LanPeer[]>([]);
  const [addressBook, setAddressBook] = useState<AddressBookEntry[]>([]);
  const [settings, setSettings] = useState<AppSettings>({
    display_name: "K-Connect Desk",
    share_root_dir: null,
    recording_dir: null,
    allow_private_tunnel_targets: false,
    target_fps: 60,
    max_bitrate_kbps: 16000,
    unattended_enabled: false,
    privacy_on_unattended: false,
    lan_discovery_enabled: true,
    default_full_drive_access: false,
    ui_template: "floating-island",
    theme: "dark",
    language: "fa",
    schema_version: 2,
    preferred_ciphers: ["ChaCha20Poly1305", "Aes256Gcm"],
  });
  const [serviceStatus, setServiceStatus] = useState<ServiceStatus>({
    installed: false,
    running: false,
    running_as_system: false,
    on_secure_desktop: false,
    active_console_session_id: null,
    detail: "Checking service status…",
  });
  const [firewallStatus, setFirewallStatus] = useState<FirewallStatus | null>(null);
  const [session, setSession] = useState<SessionState>({
    state: "idle",
    session_id_hex: null,
    is_controller: false,
    peer_device_id: null,
    peer_fp_hex: null,
    safety_number: null,
    transport_kind: null,
    cipher_suite: null,
    monitors: [],
    selected_monitor_id: 1,
    permissions: null,
    view_only: false,
    privacy_mode: false,
    audio_enabled: true,
    session_rtt_ms: null,
    detail: null,
  });

  const prevSessionStateRef = useRef<SessionState["state"]>("idle");
  const hydratedSettingsRef = useRef(false);
  const [connecting, setConnecting] = useState(false);
  const [connectTarget, setConnectTarget] = useState<string | null>(null);
  const [modalBusy, setModalBusy] = useState(false);
  const [inSessionView, setInSessionView] = useState(true);
  const [incomingModal, setIncomingModal] = useState<IncomingSessionPayload | null>(() => {
    if (!isTauriRuntime() && queryPreview === "incoming") {
      return {
        session_id_hex: "00112233445566778899aabbccddeeff",
        peer_device_id: "601 349 537",
        peer_fp_hex: "9a4f82c1d0e5b41a7f23180c9e44221100aabbccddeeff112233445566778899",
        safety_number: "98504 27932 90135 54559 41208 66319",
        transport_kind: "LanDirect",
        requested: {
          view_screen: true,
          mouse_keyboard: true,
          audio: true,
          clipboard: true,
          file_transfer: true,
          privacy_screen: false,
          tcp_tunnel: false,
          view_only: false,
          full_drive_access: false,
        },
      };
    }
    return null;
  });
  const [tofuModal, setTofuModal] = useState<TofuKeyChangedPayload | null>(null);
  const [safetyModal, setSafetyModal] = useState<SafetyNumber | null>(null);
  const [qrModal, setQrModal] = useState<{ name: string; qr: InviteQr } | null>(null);

  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.setAttribute("data-template", template);
    if (initialParams) {
      if (initialParams.get("reducedTransparency") === "1") {
        document.documentElement.setAttribute("data-reduced-transparency", "true");
      }
      if (initialParams.get("reducedMotion") === "1") {
        document.documentElement.setAttribute("data-reduced-motion", "true");
      }
    }
  }

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    if (!queryTheme) {
      try {
        window.localStorage.setItem(STORAGE_THEME_KEY, theme);
      } catch {
        // Ignore storage errors
      }
    }
  }, [theme, queryTheme]);

  useEffect(() => {
    document.documentElement.setAttribute("data-template", template);
    if (!queryTemplate) {
      try {
        window.localStorage.setItem(STORAGE_TEMPLATE_KEY, template);
      } catch {
        // Ignore storage errors
      }
    }
  }, [template, queryTemplate]);

  const persistAppearancePatch = useCallback(
    (patch: Partial<Pick<AppSettings, "ui_template" | "theme" | "language">>) => {
      setSettings((prev) => {
        const next: AppSettings = { ...prev, ...patch };
        if (isTauriRuntime() && hydratedSettingsRef.current) {
          void desktopApi.updateSettings(next).catch(() => {});
        }
        return next;
      });
    },
    []
  );

  // Persist language selection changes made from TopToolbar or SettingsView
  useEffect(() => {
    if (!isTauriRuntime() || !hydratedSettingsRef.current) return;
    if (queryLang === "fa" || queryLang === "en") return;
    persistAppearancePatch({ language: lang });
  }, [lang, queryLang, persistAppearancePatch]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === "light" ? "dark" : "light";
      persistAppearancePatch({ theme: next });
      return next;
    });
  }, [persistAppearancePatch]);

  const handleSelectTemplate = useCallback(
    (next: UiTemplate) => {
      setTemplate(next);
      persistAppearancePatch({ ui_template: next });
    },
    [persistAppearancePatch]
  );

  const refreshAll = useCallback(async () => {
    try {
      const [desk, srv, srvStatus, lan, ab, st, svc, sess, fw] = await Promise.all([
        desktopApi.getLocalDeskInfo(),
        desktopApi.listServers(),
        desktopApi.getServerStatus().catch(() => null),
        desktopApi.listLanPeers(),
        desktopApi.listAddressBook(),
        desktopApi.getSettings(),
        desktopApi.getServiceStatus(),
        desktopApi.getSessionState(),
        desktopApi.getFirewallStatus().catch(() => null),
      ]);
      setDeskInfo(desk);
      setServers(srv);
      if (srvStatus) {
        setServerStatus(srvStatus);
      }
      setLanPeers(lan);
      setAddressBook(ab);
      setSettings(st);
      if (isTauriRuntime()) {
        hydratedSettingsRef.current = true;
        if (!queryTemplate && (st.ui_template === "floating-island" || st.ui_template === "porcelain-studio")) {
          setTemplate(st.ui_template);
        }
        if (!queryTheme && (st.theme === "dark" || st.theme === "light")) {
          setTheme(st.theme);
        }
        if (!queryLang && (st.language === "fa" || st.language === "en")) {
          setLang(st.language);
        }
      } else if (queryPreview === "session") {
        setSession({
          state: "active",
          session_id_hex: "00112233445566778899aabbccddeeff",
          is_controller: true,
          peer_device_id: "923 047 150",
          peer_fp_hex: "9a4f82c1d0e5b41a",
          safety_number: "98504 27932 90135 54559 41208 66319",
          transport_kind: "LanDirect",
          cipher_suite: "ChaCha20Poly1305",
          monitors: [{ id: 1, name: "Display 1", width: 1920, height: 1080, x: 0, y: 0, is_primary: true }],
          selected_monitor_id: 1,
          permissions: {
            view_screen: true,
            mouse_keyboard: true,
            audio: true,
            clipboard: true,
            file_transfer: true,
            privacy_screen: false,
            tcp_tunnel: false,
            view_only: false,
            full_drive_access: false,
          },
          view_only: false,
          privacy_mode: false,
          audio_enabled: true,
          session_rtt_ms: 2,
          detail: null,
        });
        setInSessionView(true);
      }
      setServiceStatus(svc);
      setFirewallStatus(fw);
      if (isTauriRuntime() || queryPreview !== "session") {
        prevSessionStateRef.current = sess.state;
        setSession(sess);
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  }, [queryTemplate, queryTheme, queryLang, queryPreview, setLang]);

  useEffect(() => {
    void refreshAll();
    let unsub: (() => void) | undefined;
    desktopApi
      .subscribeEvents({
        onRecordingError: (err) => setBannerError(`${t.recordingFailed} ${err}`),
        onSessionState: (next) => {
          const prev = prevSessionStateRef.current;
          prevSessionStateRef.current = next.state;
          setSession(next);
          if (next.state === "active") {
            setIncomingModal(null);
            setTofuModal(null);
            if (prev !== "active") {
              setInSessionView(true);
            }
          } else if (next.state === "idle" || next.state === "disconnected") {
            setIncomingModal(null);
            setTofuModal(null);
            setSafetyModal(null);
            if (next.state === "disconnected") {
              setConnecting(false);
              setConnectTarget(null);
              if (next.detail) {
                setBannerError(next.detail);
              }
            }
          }
        },
        onIncomingSession: (payload) => setIncomingModal(payload),
        onTofuKeyChanged: (payload) => setTofuModal(payload),
        onLanPeers: (peers) => setLanPeers(peers),
        onServerStatus: (status) => setServerStatus(status),
      })
      .then((fn) => {
        unsub = fn;
      })
      .catch(() => {});

    return () => {
      unsub?.();
    };
  }, [refreshAll, t.recordingFailed]);

  const activeServer = useMemo(
    () => servers.find((s) => s.is_active) ?? null,
    [servers]
  );

  const handleConnect = async (target: string, unattendedPassword?: string) => {
    setBannerError(null);
    setConnectTarget(target);
    setConnecting(true);
    try {
      const res = await desktopApi.connectToPeer({
        target,
        unattended_password: unattendedPassword ?? null,
      });
      setSession(res.state);
      if (res.state.state === "active") {
        setInSessionView(true);
        const ab = await desktopApi.listAddressBook();
        setAddressBook(ab);
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setConnecting(false);
      setConnectTarget(null);
    }
  };

  const handleAcceptIncoming = async (granted: PermissionProfile) => {
    setModalBusy(true);
    setBannerError(null);
    try {
      const next = await desktopApi.respondIncomingSession({ accept: true, granted });
      setSession(next);
      setIncomingModal(null);
      setInSessionView(true);
      setAddressBook(await desktopApi.listAddressBook());
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const handleDeclineIncoming = async () => {
    setModalBusy(true);
    try {
      const next = await desktopApi.respondIncomingSession({
        accept: false,
        reason: "Declined by host user",
      });
      setSession(next);
      setIncomingModal(null);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const handleTrustNewTofuKey = async () => {
    setModalBusy(true);
    setBannerError(null);
    try {
      const next = await desktopApi.markPeerTrusted();
      setSession(next);
      setTofuModal(null);
      setAddressBook(await desktopApi.listAddressBook());
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const handleDisconnect = async () => {
    setModalBusy(true);
    try {
      const next = await desktopApi.disconnectSession();
      setSession(next);
      setTofuModal(null);
      setIncomingModal(null);
      setSafetyModal(null);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const handleShowSafetyNumber = async () => {
    try {
      setSafetyModal(await desktopApi.getSafetyNumber());
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCopyDeskId = async () => {
    try {
      await navigator.clipboard.writeText(deskInfo.device_id);
      setHeroCopied(true);
      setTimeout(() => setHeroCopied(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  };

  const handleSaveHeroPw = async (e: FormEvent) => {
    e.preventDefault();
    setHeroMsg(null);
    try {
      setDeskInfo(await desktopApi.setUnattendedPassword(heroPwDraft, true));
      setHeroPwDraft("");
      setHeroSetPw(false);
      setHeroMsg(t.pwSavedMsg);
    } catch (err) {
      setHeroMsg(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <>
      <div className="kc-shell">
        <TopToolbar
          template={template}
          activeTab={activeTab}
          viewMode={viewMode}
          lanPeerCount={lanPeers.length}
          serverCount={servers.length}
          session={session}
          activeServer={activeServer}
          serverStatus={serverStatus}
          connecting={connecting}
          theme={theme}
          addressInputRef={addressInputRef}
          onSelectTab={setActiveTab}
          onSelectOverviewFilter={setOverviewFilter}
          onToggleViewMode={setViewMode}
          onToggleTheme={toggleTheme}
          onQuickConnect={(target, pw) => void handleConnect(target, pw)}
          onReturnToSession={() => setInSessionView(true)}
          onGoHome={() => {
            setOverviewFilter("all");
            setActiveTab("desk");
          }}
          onOpenServers={() => setActiveTab("servers")}
          searchQuery={searchQuery}
          onSearchQueryChange={setSearchQuery}
        />

        {bannerError && (
          <div role="alert" className="kc-error-ribbon">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <AlertCircle size={14} />
              <span>{bannerError}</span>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-icon"
              style={{ width: 24, height: 24, minWidth: 24, minHeight: 24 }}
              onClick={() => setBannerError(null)}
              aria-label={t.dismissError}
            >
              <X size={13} />
            </button>
          </div>
        )}

        {(heroSetPw || heroMsg) && (
          <div className="kc-pw-drawer">
            {heroSetPw && (
              <form onSubmit={(e) => void handleSaveHeroPw(e)} style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <KeyRound size={13} style={{ color: "var(--accent-text)" }} />
                <span className="secondary-text" style={{ fontWeight: 600 }}>{t.unattendedAccess}:</span>
                <input
                  type="password"
                  className="matte-input"
                  style={{ maxWidth: 240, minHeight: 30 }}
                  placeholder={t.newPwPlaceholder}
                  value={heroPwDraft}
                  onChange={(e) => setHeroPwDraft(e.target.value)}
                />
                <button type="submit" className="btn btn-primary" style={{ minHeight: 30 }}>
                  {t.save}
                </button>
                <button type="button" className="btn btn-ghost" style={{ minHeight: 30 }} onClick={() => setHeroSetPw(false)}>
                  {t.cancel}
                </button>
              </form>
            )}
            {heroMsg && <span className="secondary-text">{heroMsg}</span>}
          </div>
        )}

        <main className="kc-scroll">
          <div className="kc-container">
            {activeTab === "desk" && (
              <DeskView
                template={template}
                deskInfo={deskInfo}
                activeServer={activeServer}
                lanPeers={lanPeers}
                addressBook={addressBook}
                viewMode={viewMode}
                connecting={connecting}
                copiedId={heroCopied}
                onCopyId={() => void handleCopyDeskId()}
                onConnect={(target, pw) => void handleConnect(target, pw)}
                onToggleFavorite={async (entry) => {
                  await desktopApi.upsertContact({
                    device_id: entry.device_id,
                    label: entry.label,
                    tags: entry.tags,
                    favorite: !entry.favorite,
                    mac_address: entry.mac_address,
                    notes: entry.notes,
                  });
                  setAddressBook(await desktopApi.listAddressBook());
                }}
                onFocusAddress={() => addressInputRef.current?.focus()}
                onToggleSetPw={() => {
                  setHeroSetPw((v) => !v);
                  setHeroMsg(null);
                }}
                onOpenSafetyOrBook={() => {
                  if (session.state === "active") {
                    void handleShowSafetyNumber();
                  } else {
                    setActiveTab("address_book");
                  }
                }}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "lan" && (
              <LanDiscoveryView
                peers={lanPeers}
                lanDiscoveryEnabled={settings.lan_discovery_enabled}
                firewallStatus={firewallStatus}
                onRefresh={() => {
                  desktopApi.listLanPeers().then(setLanPeers).catch(() => {});
                  desktopApi.getFirewallStatus().then(setFirewallStatus).catch(() => {});
                }}
                onConnect={(target) => void handleConnect(target)}
                onConfigureFirewall={async () => {
                  try {
                    setFirewallStatus(await desktopApi.configureWindowsFirewall());
                  } catch (err) {
                    setBannerError(err instanceof Error ? err.message : String(err));
                  }
                }}
                onOpenSettings={() => setActiveTab("settings")}
              />
            )}

            {activeTab === "address_book" && (
              <AddressBookView
                entries={addressBook}
                searchQuery={searchQuery}
                onUpsert={async (args) => {
                  await desktopApi.upsertContact(args);
                  setAddressBook(await desktopApi.listAddressBook());
                }}
                onDelete={async (id) => {
                  await desktopApi.deleteContact(id);
                  setAddressBook(await desktopApi.listAddressBook());
                }}
                onConnect={(id) => void handleConnect(id)}
              />
            )}

            {activeTab === "servers" && (
              <ServersView
                servers={servers}
                serverStatus={serverStatus}
                onAddUri={async (uri) => {
                  await desktopApi.addServerFromUri(uri);
                  setServers(await desktopApi.listServers());
                }}
                onAddManual={async (args) => {
                  await desktopApi.addServerManual(args);
                  setServers(await desktopApi.listServers());
                }}
                onRemove={async (id) => {
                  await desktopApi.removeServer(id);
                  setServers(await desktopApi.listServers());
                }}
                onSetActive={async (id) => {
                  setServers(await desktopApi.setActiveServer(id));
                }}
                onTest={async (id) => {
                  const res = await desktopApi.testServerConnection(id);
                  setServers(await desktopApi.listServers());
                  return res;
                }}
                onShowQr={async (srv) => {
                  const qr = await desktopApi.generateInviteQr(srv.id, true);
                  setQrModal({ name: srv.name, qr });
                }}
              />
            )}

            {activeTab === "settings" && (
              <SettingsView
                settings={settings}
                serviceStatus={serviceStatus}
                firewallStatus={firewallStatus}
                template={template}
                theme={theme}
                onSelectTemplate={handleSelectTemplate}
                onToggleTheme={toggleTheme}
                onSaveSettings={async (next) => {
                  const merged: AppSettings = {
                    ...next,
                    ui_template: next.ui_template ?? template,
                    theme,
                    language: lang,
                  };
                  setSettings(await desktopApi.updateSettings(merged));
                  setDeskInfo(await desktopApi.getLocalDeskInfo());
                }}
                onStartService={async () => {
                  setServiceStatus(await desktopApi.installOrStartService());
                }}
                onConfigureFirewall={async () => {
                  try {
                    setFirewallStatus(await desktopApi.configureWindowsFirewall());
                  } catch (err) {
                    setBannerError(err instanceof Error ? err.message : String(err));
                  }
                }}
              />
            )}

            {(activeTab === "files" || activeTab === "recordings" || activeTab === "chat") && (
              <FeaturePlaceholderView
                tab={activeTab}
                session={session}
                onNavigateDesk={() => setActiveTab("desk")}
              />
            )}
          </div>
        </main>
      </div>

      {session.state === "active" && inSessionView && (
        <SessionViewportErrorBoundary isFa={isFa} onDisconnect={() => void handleDisconnect()}>
          <SessionViewport
            session={session}
            onSelectMonitor={(id) =>
              void desktopApi
                .selectMonitor(id)
                .then(setSession)
                .catch((err) => setBannerError(err instanceof Error ? err.message : String(err)))
            }
            onUpdatePermissions={async (perms) => {
              const next = await desktopApi.updateSessionPermissions(perms);
              setSession(next);
            }}
            onShowSafetyNumber={() => void handleShowSafetyNumber()}
            onMinimize={() => setInSessionView(false)}
            onDisconnect={() => void handleDisconnect()}
          />
        </SessionViewportErrorBoundary>
      )}

      {connecting && session.state !== "active" && !tofuModal && (
        <div className="modal-scrim" role="dialog" aria-modal="true" aria-live="polite">
          <div
            className="modal-sheet"
            style={{
              maxWidth: 400,
              padding: "24px 26px",
              textAlign: "center",
              borderTop: "3px solid var(--brand)",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              gap: 14,
            }}
          >
            <Loader2 size={30} className="kc-spinner" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
            <div>
              <h2 className="title-2" style={{ fontSize: 15.5, marginBottom: 4 }}>
                {session.state === "awaiting_approval" || session.state === "awaiting_permission"
                  ? isFa
                    ? "درخواست اتصال به کاربر ارسال شد"
                    : "Session request sent"
                  : isFa
                  ? "در حال اتصال به سرور…"
                  : "Connecting to server…"}
              </h2>
              <div className="secondary-text">
                {session.state === "awaiting_approval" || session.state === "awaiting_permission"
                  ? isFa
                    ? "در انتظار تایید درخواست توسط کاربر مقصد"
                    : "Waiting for remote user approval"
                  : isFa
                  ? "در حال برقراری ارتباط امن رمزنگاری‌شده"
                  : "Establishing encrypted connection"}
              </div>
              <div
                className="mono"
                style={{
                  marginTop: 8,
                  fontSize: 17,
                  fontWeight: 700,
                  color: "var(--accent-text)",
                  letterSpacing: "0.05em",
                }}
              >
                {session.peer_device_id ?? connectTarget}
              </div>
            </div>

            {/* 3-Step Live Stage Indicator */}
            {(() => {
              const awaiting =
                session.state === "awaiting_approval" || session.state === "awaiting_permission";
              return (
                <div style={{ display: "flex", flexDirection: "column", gap: 6, width: "100%", textAlign: "start", fontSize: 12 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, color: awaiting ? "var(--status-green-fg)" : "var(--label)" }}>
                    {awaiting ? <CheckCircle2 size={14} /> : <Loader2 size={14} className="kc-spinner" />}
                    <span>{isFa ? "اتصال به سرور و رمزنگاری امن" : "Connect to server"}</span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, color: awaiting ? "var(--label)" : "var(--label-3)" }}>
                    {awaiting ? <Loader2 size={14} className="kc-spinner" /> : <span style={{ width: 14, display: "inline-block", textAlign: "center" }}>•</span>}
                    <span>{isFa ? "ارسال درخواست و انتظار تایید کاربر" : "Wait for user approval"}</span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--label-3)" }}>
                    <span style={{ width: 14, display: "inline-block", textAlign: "center" }}>•</span>
                    <span>{isFa ? "در انتظار دریافت تصویر میز کار" : "Wait for desktop image"}</span>
                  </div>
                </div>
              );
            })()}

            <button
              type="button"
              className="btn btn-secondary"
              style={{ marginTop: 4, minHeight: 34, paddingInline: 20 }}
              onClick={() => {
                setConnecting(false);
                setConnectTarget(null);
                void handleDisconnect();
              }}
            >
              <X size={14} />
              <span>{isFa ? "لغو اتصال" : "Cancel"}</span>
            </button>
          </div>
        </div>
      )}

      {incomingModal && (
        <IncomingSessionModal
          incoming={incomingModal}
          defaultFullDriveAccess={settings.default_full_drive_access ?? false}
          busy={modalBusy}
          onAccept={(perms) => void handleAcceptIncoming(perms)}
          onDecline={() => void handleDeclineIncoming()}
        />
      )}

      {tofuModal && (
        <TofuAlertModal
          alert={tofuModal}
          busy={modalBusy}
          onDisconnect={() => void handleDisconnect()}
          onTrustNewKey={() => void handleTrustNewTofuKey()}
        />
      )}

      {safetyModal && (
        <SafetyNumberModal
          info={safetyModal}
          busy={modalBusy}
          onMarkTrusted={() => void handleTrustNewTofuKey()}
          onClose={() => setSafetyModal(null)}
        />
      )}

      {qrModal && (
        <InviteQrModal
          serverName={qrModal.name}
          qr={qrModal.qr}
          onClose={() => setQrModal(null)}
        />
      )}
    </>
  );
}

export default App;
