import { ArrowLeft, ArrowRight, Radar, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { useI18n } from "../lib/i18n";
import type { FirewallStatus, LanPeer } from "../lib/types";

interface LanDiscoveryViewProps {
  peers: LanPeer[];
  lanDiscoveryEnabled: boolean;
  firewallStatus: FirewallStatus | null;
  onRefresh: () => void;
  onConnect: (target: string) => void;
  onConfigureFirewall: () => Promise<void>;
  onOpenSettings: () => void;
}

export function LanDiscoveryView({
  peers,
  lanDiscoveryEnabled,
  firewallStatus,
  onRefresh,
  onConnect,
  onConfigureFirewall,
  onOpenSettings,
}: LanDiscoveryViewProps) {
  const { t, dir } = useI18n();
  const ConnectArrow = dir === "rtl" ? ArrowLeft : ArrowRight;
  const [configuringFw, setConfiguringFw] = useState(false);

  const fwMissing =
    Boolean(firewallStatus?.supported) &&
    (!firewallStatus?.tcp_7446_allowed || !firewallStatus?.udp_7444_allowed);
  const showBanner = fwMissing || !lanDiscoveryEnabled || Boolean(firewallStatus?.vpn_detected);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <div>
          <h1 className="title-1">{t.lanTitle}</h1>
          <div className="secondary-text">{t.lanSubtitle}</div>
        </div>
        <button type="button" className="btn btn-secondary" onClick={onRefresh}>
          <RefreshCw size={14} />
          <span>{t.refresh}</span>
        </button>
      </div>

      {showBanner && (
        <section
          className="matte-card"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            flexWrap: "wrap",
            padding: "12px 14px",
          }}
        >
          <div style={{ display: "flex", alignItems: "flex-start", gap: 10, minWidth: 0, flex: "1 1 260px" }}>
            <ShieldAlert size={18} style={{ color: "var(--brand)", flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
              {fwMissing && (
                <div style={{ fontWeight: 600, fontSize: 13 }}>
                  {t.firewallMissingBadge}{" "}
                  <span className="secondary-text" style={{ fontWeight: 500 }}>
                    (
                    <span className="mono" dir="ltr" style={{ display: "inline-block", unicodeBidi: "isolate" }}>
                      {`TCP ${firewallStatus?.tcp_port ?? 7446} / UDP ${firewallStatus?.udp_port ?? 7444}`}
                    </span>
                    )
                  </span>
                </div>
              )}
              {!lanDiscoveryEnabled && (
                <div className="secondary-text">{t.firewallLanOffHint}</div>
              )}
              {firewallStatus?.vpn_detected && (
                <div className="secondary-text">{t.firewallVpnWarning}</div>
              )}
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
            {!lanDiscoveryEnabled && (
              <button type="button" className="btn btn-secondary" onClick={onOpenSettings}>
                {t.firewallOpenSettings}
              </button>
            )}
            {fwMissing && (
              <button
                type="button"
                className="btn btn-primary"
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
            )}
          </div>
        </section>
      )}

      {peers.length === 0 ? (
        <section className="matte-card" style={{ textAlign: "center", padding: "32px 24px" }}>
          <Radar size={30} style={{ color: "var(--label-3)", marginBottom: 10 }} aria-hidden="true" />
          <h2 className="title-2" style={{ marginBottom: 6 }}>
            {t.lanEmptyTitle}
          </h2>
          <p className="secondary-text" style={{ maxWidth: 460, margin: "0 auto" }}>
            {t.lanEmptyDesc}
          </p>
        </section>
      ) : (
        <div className="ad-tile-grid">
          {peers.map((peer) => (
            <article key={peer.identity_fp_hex} className="ad-tile">
              <div
                className="ad-tile-screen lan"
                onClick={() => onConnect(`${peer.device_id}@${peer.addr}`)}
                role="button"
                tabIndex={0}
              >
                <div className="ad-tile-mini-bar">
                  <span className="ad-tile-mini-dots" aria-hidden="true">
                    <span />
                    <span />
                    <span />
                  </span>
                  <span className="status-pill status-green" style={{ minHeight: 18, fontSize: 10, padding: "0 6px" }}>
                    <ShieldCheck size={10} />
                    <span>{t.pqcVerified}</span>
                  </span>
                </div>
                <div className="mono" style={{ fontSize: 13, fontWeight: 600 }}>
                  {peer.device_id}
                </div>
              </div>
        <div className="ad-tile-footer">
          <div style={{ fontWeight: 600 }}>{peer.display_name}</div>
          <div className="secondary-text" style={{ fontSize: 11.5, display: "inline-flex", alignItems: "center", gap: 4 }}>
            <span>{t.directTcp}:</span>
            <span className="mono">{peer.addr}</span>
          </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ width: "100%", minHeight: 30, marginTop: 4 }}
                  onClick={() => onConnect(`${peer.device_id}@${peer.addr}`)}
                >
                  <span>{t.lanConnect}</span>
                  <ConnectArrow size={14} />
                </button>
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
