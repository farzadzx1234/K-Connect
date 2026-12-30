import { Network, Plus, ShieldAlert, Trash2, X } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import type { FeatureOverlayProps } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import { featuresApi, type TunnelListenerDto } from "./api";

export function SessionTunnelOverlay({ session, onClose }: FeatureOverlayProps) {
  const { lang } = useI18n();
  const isFa = lang === "fa";

  const [tunnels, setTunnels] = useState<TunnelListenerDto[]>([]);
  const [localPort, setLocalPort] = useState("18080");
  const [targetHost, setTargetHost] = useState("");
  const [targetPort, setTargetPort] = useState("80");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canTunnel =
    session.state === "active" &&
    session.is_controller &&
    (session.permissions?.tcp_tunnel ?? false) &&
    !session.view_only;

  const refresh = useCallback(async () => {
    try {
      setTunnels(await featuresApi.manageTunnel({ action: "list" }));
    } catch {
      // Ignore in preview
    }
  }, []);

  useEffect(() => {
    void refresh();
    let unsub: (() => void) | undefined;
    featuresApi
      .subscribeFeatureEvents({
        onTunnelUpdate: setTunnels,
      })
      .then((fn) => {
        unsub = fn;
      })
      .catch(() => {});
    return () => {
      unsub?.();
    };
  }, [refresh]);

  const handleOpen = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const lp = Number.parseInt(localPort, 10) || 0;
      const tp = Number.parseInt(targetPort, 10);
      const next = await featuresApi.manageTunnel({
        action: "open",
        localPort: lp,
        targetHost: targetHost.trim(),
        targetPort: tp,
      });
      setTunnels(next);
      setTargetHost("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCloseTunnel = async (tunnelId: number) => {
    setError(null);
    try {
      setTunnels(await featuresApi.manageTunnel({ action: "close", tunnelId }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <aside
      className="glass-chrome"
      role="dialog"
      aria-label={isFa ? "انتقال پورت شبکه" : "TCP Port Forwarding Tunnels"}
      style={{
        position: "fixed",
        top: 66,
        right: 16,
        bottom: 16,
        width: "min(400px, calc(100vw - 32px))",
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
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Network size={17} style={{ color: "var(--accent)" }} aria-hidden="true" />
          <h2 className="title-2">{isFa ? "تونل‌سازی پورت" : "TCP Port Forwarding"}</h2>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onClose}
          aria-label={isFa ? "بستن پنجره تونل" : "Close Tunnels overlay"}
        >
          <X size={16} />
        </button>
      </div>

      <div style={{ flex: 1, overflowY: "auto", display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="matte-cell" style={{ padding: "8px 12px", display: "flex", gap: 8, alignItems: "flex-start" }}>
          <ShieldAlert size={15} style={{ color: "var(--orange)", flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <div className="secondary-text" style={{ fontSize: 11.5 }}>
            {isFa
              ? "آدرس‌های داخلی سیستم، پیوند محلی و متادیتای ابری برای امنیت بیشتر به‌صورت خودکار مسدود می‌شوند."
              : "Channel 8 enforces strict SSRF blocking (loopback, link-local, and cloud metadata endpoints blocked) and a 2 MiB per-tunnel backpressure limit."}
          </div>
        </div>

        {!canTunnel ? (
          <div className="matte-card" style={{ textAlign: "center", padding: 18 }}>
            <div style={{ fontWeight: 600, marginBottom: 4 }}>
              {isFa ? "تونل شبکه در دسترس نیست" : "TCP Tunneling Unavailable"}
            </div>
            <div className="secondary-text">
              {!session.is_controller
                ? isFa
                  ? "فقط کنترل‌کننده نشست می‌تواند تونل پورت باز کند."
                  : "Only the session controller can initiate TCP port forwards."
                : session.view_only
                ? isFa
                  ? "برای باز کردن تونل، از حالت فقط‌مشاهده خارج شوید."
                  : "Switch out of View-Only mode to open tunnels."
                : isFa
                ? "دستگاه مقصد مجوز تونل‌سازی را در این نشست صادر نکرده است."
                : "Remote host did not grant TCP Tunnel permission for this session."}
            </div>
          </div>
        ) : (
          <form onSubmit={handleOpen} className="matte-card" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
              <div>
                <label htmlFor="tun-lport" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                  {isFa ? "پورت محلی" : "Local Port (127.0.0.1)"}
                </label>
                <input
                  id="tun-lport"
                  type="number"
                  min={0}
                  max={65535}
                  className="matte-input mono"
                  value={localPort}
                  onChange={(e) => setLocalPort(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="tun-tport" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                  {isFa ? "پورت مقصد" : "Target Port"}
                </label>
                <input
                  id="tun-tport"
                  type="number"
                  min={1}
                  max={65535}
                  required
                  className="matte-input mono"
                  value={targetPort}
                  onChange={(e) => setTargetPort(e.target.value)}
                />
              </div>
            </div>

            <div>
              <label htmlFor="tun-thost" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {isFa ? "میزبان یا نشانی آی‌پی مقصد" : "Remote Target Host / IP"}
              </label>
              <input
                id="tun-thost"
                required
                className="matte-input mono"
                placeholder={isFa ? "مثال: 93.184.216.34" : "93.184.216.34 or intranet.corp"}
                value={targetHost}
                onChange={(e) => setTargetHost(e.target.value)}
              />
            </div>

            {error && (
              <div className="secondary-text" style={{ color: "var(--status-red-fg)" }}>
                {error}
              </div>
            )}

            <button type="submit" className="btn btn-primary" disabled={busy}>
              <Plus size={14} />
              <span>{busy ? (isFa ? "در حال اتصال…" : "Binding…") : isFa ? "باز کردن تونل" : "Open Tunnel"}</span>
            </button>
          </form>
        )}

        <section className="matte-card" style={{ padding: 0, overflow: "hidden" }} aria-label={isFa ? "تونل‌های فعال" : "Active Tunnels"}>
          <div style={{ padding: "10px 14px", borderBottom: "1px solid var(--separator)", fontWeight: 600 }}>
            {isFa ? `تونل‌های فعال (${tunnels.length})` : `Active Listeners (${tunnels.length})`}
          </div>
          {tunnels.length === 0 ? (
            <div className="secondary-text" style={{ padding: 14, textAlign: "center" }}>
              {isFa ? "هیچ تونل محلی فعالی وجود ندارد." : "No local port forwards active."}
            </div>
          ) : (
            tunnels.map((t, idx) => (
              <div
                key={t.tunnel_id}
                style={{
                  padding: "10px 14px",
                  borderTop: idx > 0 ? "1px solid var(--separator)" : "none",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                    127.0.0.1:{t.local_port} → {t.target_host}:{t.target_port}
                  </div>
                  <div className="secondary-text" style={{ fontSize: 11 }}>
                    {isFa ? `${t.active_connections} اتصال فعال` : `${t.active_connections} active connection(s)`}
                  </div>
                  {t.last_error && (
                    <div className="secondary-text" style={{ color: "var(--status-red-fg)", fontSize: 11 }}>
                      {t.last_error}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  className="btn btn-ghost btn-icon"
                  onClick={() => void handleCloseTunnel(t.tunnel_id)}
                  aria-label={isFa ? `بستن تونل پورت ${t.local_port}` : `Close tunnel on port ${t.local_port}`}
                >
                  <Trash2 size={15} style={{ color: "var(--status-red-fg)" }} />
                </button>
              </div>
            ))
          )}
        </section>
      </div>
    </aside>
  );
}
