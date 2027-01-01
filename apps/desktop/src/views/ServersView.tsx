import {
  Activity,
  CheckCircle2,
  Link,
  Plus,
  QrCode,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { useI18n } from "../lib/i18n";
import type { ServerConnectionStatus, ServerProfile, ServerTestResult } from "../lib/types";

interface ServersViewProps {
  servers: ServerProfile[];
  serverStatus: ServerConnectionStatus;
  onAddUri: (uri: string) => Promise<void>;
  onAddManual: (args: {
    name: string;
    host: string;
    port: number;
    spk_b64u: string;
    mode: "private" | "open";
    token: string | null;
  }) => Promise<void>;
  onRemove: (id: string) => Promise<void>;
  onSetActive: (id: string) => Promise<void>;
  onTest: (id: string) => Promise<ServerTestResult>;
  onShowQr: (server: ServerProfile) => Promise<void>;
}

export function ServersView({
  servers,
  serverStatus,
  onAddUri,
  onAddManual,
  onRemove,
  onSetActive,
  onTest,
  onShowQr,
}: ServersViewProps) {
  const { t, lang } = useI18n();
  const isFa = lang === "fa";
  const [inviteUri, setInviteUri] = useState("");
  const [showManual, setShowManual] = useState(false);
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("7443");
  const [spk, setSpk] = useState("");
  const [mode, setMode] = useState<"private" | "open">("private");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ServerTestResult>>({});
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleImportUri = async (e: FormEvent) => {
    e.preventDefault();
    if (!inviteUri.trim()) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      await onAddUri(inviteUri.trim());
      setInviteUri("");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleManualSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setBusy(true);
    try {
      const p = Number.parseInt(port, 10);
      if (!Number.isFinite(p) || p < 1 || p > 65535) {
        throw new Error(t.portError);
      }
      await onAddManual({
        name: name.trim(),
        host: host.trim(),
        port: p,
        spk_b64u: spk.trim(),
        mode,
        token: token.trim() || null,
      });
      setName("");
      setHost("");
      setPort("7443");
      setSpk("");
      setToken("");
      setShowManual(false);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleTest = async (id: string) => {
    setTestingId(id);
    setErrorMsg(null);
    try {
      const res = await onTest(id);
      setTestResults((prev) => ({ ...prev, [id]: res }));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div>
          <h1 className="title-1">{t.srvTitle}</h1>
          <div className="secondary-text">{t.srvSubtitle}</div>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => setShowManual((v) => !v)}
        >
          <Plus size={14} />
          <span>{showManual ? t.hideManual : t.addManually}</span>
        </button>
      </div>

      {/* Import kconnect:// URI Card */}
      <section className="matte-card" aria-label={t.importUriTitle}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
          <Link size={16} style={{ color: "var(--brand)" }} aria-hidden="true" />
          <h2 className="title-2">{t.importUriTitle}</h2>
        </div>
        <p className="secondary-text" style={{ marginTop: 0, marginBottom: 12 }}>
          {t.importUriDesc}
        </p>
        <form onSubmit={handleImportUri} style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <input
            type="text"
            className="matte-input mono"
            style={{ flex: 1, minWidth: 260 }}
            placeholder="kconnect://relay.yourdomain.example:7443?spk=...&mode=private"
            value={inviteUri}
            onChange={(e) => setInviteUri(e.target.value)}
            aria-label={t.importUriTitle}
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={busy || !inviteUri.trim()}
          >
            {t.importServerBtn}
          </button>
        </form>
        {errorMsg && (
          <div
            className="status-pill status-red"
            style={{ marginTop: 10, borderRadius: 6, padding: "6px 10px" }}
            role="alert"
          >
            <ShieldAlert size={14} />
            <span>{errorMsg}</span>
          </div>
        )}
      </section>

      {showManual && (
        <section className="matte-card" aria-label={t.manualFormTitle}>
          <h2 className="title-2" style={{ marginBottom: 12 }}>
            {t.manualFormTitle}
          </h2>
          <form onSubmit={handleManualSubmit} className="grid-2">
            <div>
              <label htmlFor="srv-name" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.labelField}
              </label>
              <input
                id="srv-name"
                className="matte-input"
                placeholder={isFa ? "رله دفتر" : "Office Relay"}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="srv-host" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.hostField}
              </label>
              <input
                id="srv-host"
                className="matte-input mono"
                placeholder="relay.example.com"
                required
                value={host}
                onChange={(e) => setHost(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="srv-port" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.portField}
              </label>
              <input
                id="srv-port"
                type="number"
                className="matte-input mono"
                value={port}
                onChange={(e) => setPort(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="srv-mode" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.modeField}
              </label>
              <select
                id="srv-mode"
                className="matte-input"
                value={mode}
                onChange={(e) => setMode(e.target.value as "private" | "open")}
              >
                <option value="private">{t.modePrivate}</option>
                <option value="open">{t.modeOpen}</option>
              </select>
            </div>
            <div style={{ gridColumn: "1 / -1" }}>
              <label htmlFor="srv-spk" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.spkField}
              </label>
              <input
                id="srv-spk"
                className="matte-input mono"
                required
                placeholder={t.spkPlaceholder}
                value={spk}
                onChange={(e) => setSpk(e.target.value)}
              />
            </div>
            {mode === "private" && (
              <div style={{ gridColumn: "1 / -1" }}>
                <label htmlFor="srv-tok" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                  {t.tokenField}
                </label>
                <input
                  id="srv-tok"
                  type="password"
                  className="matte-input mono"
                  placeholder={t.tokenPlaceholder}
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                />
              </div>
            )}
            <div style={{ gridColumn: "1 / -1", display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setShowManual(false)}>
                {t.cancel}
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {t.saveServer}
              </button>
            </div>
          </form>
        </section>
      )}

      {servers.length === 0 ? (
        <section className="matte-card" style={{ textAlign: "center", padding: "32px 24px" }}>
          <Server size={30} style={{ color: "var(--label-3)", marginBottom: 10 }} aria-hidden="true" />
          <h2 className="title-2" style={{ marginBottom: 6 }}>
            {t.noServersTitle}
          </h2>
          <p className="secondary-text" style={{ maxWidth: 480, margin: "0 auto" }}>
            {t.noServersDesc}
          </p>
        </section>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {servers.map((srv) => {
            const test = testResults[srv.id];
            return (
              <section key={srv.id} className="matte-card">
                <div
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    justifyContent: "space-between",
                    gap: 12,
                    flexWrap: "wrap",
                  }}
                >
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <h3 className="title-2">{srv.name}</h3>
                      {srv.is_active && (() => {
                        const liveState =
                          serverStatus.server_id === srv.id ? serverStatus.state : "disconnected";
                        if (liveState === "connected") {
                          return (
                            <span className="status-pill status-green">
                              <CheckCircle2 size={13} aria-hidden="true" />
                              <span>{isFa ? "متصل" : "Connected"}</span>
                            </span>
                          );
                        }
                        if (liveState === "connecting" || liveState === "reconnecting") {
                          return (
                            <span className="status-pill status-orange">
                              <Activity size={13} aria-hidden="true" />
                              <span>{isFa ? "در حال اتصال…" : "Connecting…"}</span>
                            </span>
                          );
                        }
                        return (
                          <span
                            className="status-pill status-red"
                            title={serverStatus.detail ?? undefined}
                          >
                            <ShieldAlert size={13} aria-hidden="true" />
                            <span>{isFa ? "سرور قطع است" : "Offline"}</span>
                          </span>
                        );
                      })()}
                      <span className="status-pill status-blue">
                        <ShieldCheck size={13} aria-hidden="true" />
                        <span>{srv.mode === "private" ? t.privateTokenBadge : t.openModeBadge}</span>
                      </span>
                      {srv.last_rtt_ms !== null && (
                        <span className="status-pill status-gray">
                          <Activity size={13} aria-hidden="true" />
                          <span>{isFa ? `${srv.last_rtt_ms} میلی‌ثانیه` : `${srv.last_rtt_ms} ms RTT`}</span>
                        </span>
                      )}
                    </div>
                    {srv.is_active &&
                      serverStatus.server_id === srv.id &&
                      serverStatus.state === "disconnected" &&
                      serverStatus.detail && (
                        <div className="secondary-text" style={{ color: "var(--status-red-fg)", marginTop: 4, fontSize: 11.5 }}>
                          {serverStatus.detail}
                        </div>
                      )}
                    <div className="secondary-text mono" style={{ marginTop: 6 }}>
                      {srv.host}:{srv.port} · {isFa ? "کلید:" : "SPK:"} {srv.spk_b64u.slice(0, 14)}…
                    </div>
                  </div>

                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      disabled={testingId === srv.id}
                      onClick={() => handleTest(srv.id)}
                    >
                      <Activity size={14} />
                      <span>{testingId === srv.id ? t.testing : t.testConnection}</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => onShowQr(srv)}
                    >
                      <QrCode size={14} />
                      <span>{t.inviteQr}</span>
                    </button>
                    {!srv.is_active && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={() => onSetActive(srv.id)}
                      >
                        {t.setActive}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-destructive"
                      onClick={() => onRemove(srv.id)}
                      aria-label={`${t.remove} ${srv.name}`}
                    >
                      <Trash2 size={14} />
                      <span>{t.remove}</span>
                    </button>
                  </div>
                </div>

                {test && (
                  <div
                    style={{
                      marginTop: 12,
                      paddingTop: 10,
                      borderTop: "1px solid var(--separator)",
                      display: "flex",
                      alignItems: "center",
                      gap: 10,
                      flexWrap: "wrap",
                    }}
                  >
                    {test.accepted ? (
                      <span className="status-pill status-green">
                        <ShieldCheck size={13} />
                        <span>
                          {isFa
                            ? `${t.verifiedLabel} · ${test.rtt_ms} میلی‌ثانیه`
                            : `${t.verifiedLabel} · ${test.tls_kex} · SPK OK · ${test.rtt_ms} ms`}
                        </span>
                      </span>
                    ) : (
                      <span className="status-pill status-red">
                        <ShieldAlert size={13} />
                        <span>
                          {t.rejectedLabel}: {test.reason ?? (isFa ? "خطا در احراز هویت" : "Auth failed")}
                        </span>
                      </span>
                    )}
                    <span className="secondary-text mono">
                      {isFa ? `پورت ${test.udp_stun_port}` : `STUN UDP :${test.udp_stun_port}`} · {test.observed_tcp_addr}
                    </span>
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
