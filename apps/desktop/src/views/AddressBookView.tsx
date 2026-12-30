import {
  ArrowLeft,
  ArrowRight,
  BookUser,
  Plus,
  Power,
  ShieldCheck,
  ShieldQuestion,
  Star,
  Trash2,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { featuresApi } from "../features/api";
import { useI18n } from "../lib/i18n";
import type { AddressBookEntry } from "../lib/types";

interface AddressBookViewProps {
  entries: AddressBookEntry[];
  searchQuery: string;
  onUpsert: (args: {
    device_id: string;
    label: string;
    tags: string[];
    favorite: boolean;
    mac_address: string | null;
    notes: string | null;
  }) => Promise<void>;
  onDelete: (deviceId: string) => Promise<void>;
  onConnect: (deviceId: string) => void;
}

export function AddressBookView({
  entries,
  searchQuery,
  onUpsert,
  onDelete,
  onConnect,
}: AddressBookViewProps) {
  const { t, dir, lang } = useI18n();
  const ConnectArrow = dir === "rtl" ? ArrowLeft : ArrowRight;

  const [showAdd, setShowAdd] = useState(false);
  const [deviceId, setDeviceId] = useState("");
  const [label, setLabel] = useState("");
  const [tagsRaw, setTagsRaw] = useState("");
  const [mac, setMac] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [wolStatus, setWolStatus] = useState<string | null>(null);

  const q = searchQuery.trim().toLowerCase();
  const filtered = entries.filter(
    (e) =>
      !q ||
      e.label.toLowerCase().includes(q) ||
      e.device_id.toLowerCase().includes(q) ||
      e.tags.some((tag) => tag.toLowerCase().includes(q))
  );

  const handleAdd = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await onUpsert({
        device_id: deviceId.trim(),
        label: label.trim(),
        tags: tagsRaw
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
        favorite,
        mac_address: mac.trim() || null,
        notes: null,
      });
      setDeviceId("");
      setLabel("");
      setTagsRaw("");
      setMac("");
      setFavorite(false);
      setShowAdd(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <div>
          <h1 className="title-1">{t.abTitle}</h1>
          <div className="secondary-text">{t.abSubtitle}</div>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => setShowAdd((v) => !v)}>
          <Plus size={14} />
          <span>{showAdd ? t.cancel : t.addContact}</span>
        </button>
      </div>

      {showAdd && (
        <section className="matte-card" aria-label={t.addContact}>
          <form onSubmit={handleAdd} className="grid-2">
            <div>
              <label htmlFor="ab-id" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.deviceId9}
              </label>
              <input
                id="ab-id"
                className="matte-input mono"
                required
                placeholder="123 456 789"
                value={deviceId}
                onChange={(e) => setDeviceId(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="ab-label" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.displayName}
              </label>
              <input
                id="ab-label"
                className="matte-input"
                placeholder={lang === "fa" ? "سیستم کار" : "Studio Workstation"}
                value={label}
                onChange={(e) => setLabel(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="ab-tags" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.tagsLabel}
              </label>
              <input
                id="ab-tags"
                className="matte-input"
                placeholder={t.tagsPlaceholder}
                value={tagsRaw}
                onChange={(e) => setTagsRaw(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="ab-mac" className="secondary-text" style={{ display: "block", marginBottom: 4 }}>
                {t.wolMacLabel}
              </label>
              <input
                id="ab-mac"
                className="matte-input mono"
                placeholder="AA:BB:CC:DD:EE:FF"
                value={mac}
                onChange={(e) => setMac(e.target.value)}
              />
            </div>
            <div style={{ gridColumn: "1 / -1", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={favorite}
                  onChange={(e) => setFavorite(e.target.checked)}
                />
                <span>{t.pinToFavorites}</span>
              </label>
              <button type="submit" className="btn btn-primary">
                {t.saveContact}
              </button>
            </div>
            {error && (
              <div style={{ gridColumn: "1 / -1", color: "var(--status-red-fg)" }}>{error}</div>
            )}
          </form>
        </section>
      )}

      {wolStatus && (
        <div className="matte-cell" style={{ padding: "8px 12px" }} role="status">
          <span className="secondary-text">{wolStatus}</span>
        </div>
      )}

      {filtered.length === 0 ? (
        <section className="matte-card" style={{ textAlign: "center", padding: "32px 24px" }}>
          <BookUser size={30} style={{ color: "var(--label-3)", marginBottom: 10 }} aria-hidden="true" />
          <h2 className="title-2" style={{ marginBottom: 6 }}>
            {entries.length === 0 ? t.abEmptyTitle : t.abNoMatchTitle}
          </h2>
          <p className="secondary-text" style={{ maxWidth: 460, margin: "0 auto" }}>
            {t.abEmptyDesc}
          </p>
        </section>
      ) : (
        <div className="matte-card" style={{ padding: 0, overflow: "hidden" }}>
          {filtered.map((entry, idx) => (
            <div
              key={entry.device_id}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
                padding: "12px 16px",
                borderTop: idx > 0 ? "1px solid var(--separator)" : "none",
                flexWrap: "wrap",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                <button
                  type="button"
                  className="btn btn-ghost btn-icon"
                  aria-label={entry.favorite ? t.unpinFavoriteAria : t.pinFavoriteAria}
                  onClick={() =>
                    onUpsert({
                      device_id: entry.device_id,
                      label: entry.label,
                      tags: entry.tags,
                      favorite: !entry.favorite,
                      mac_address: entry.mac_address,
                      notes: entry.notes,
                    })
                  }
                >
                  <Star
                    size={16}
                    fill={entry.favorite ? "var(--orange)" : "none"}
                    style={{ color: entry.favorite ? "var(--orange)" : "var(--label-2)" }}
                  />
                </button>
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span style={{ fontWeight: 600 }}>{entry.label}</span>
                    <span className="mono secondary-text">{entry.device_id}</span>
                    {entry.identity_fp_hex ? (
                      <span className="status-pill status-green">
                        <ShieldCheck size={12} aria-hidden="true" />
                        <span>{t.tilePinned}</span>
                      </span>
                    ) : (
                      <span className="status-pill status-orange">
                        <ShieldQuestion size={12} aria-hidden="true" />
                        <span>{t.tileUnverified}</span>
                      </span>
                    )}
                    {entry.tags.map((tag) => (
                      <span key={tag} className="status-pill status-gray">
                        {tag}
                      </span>
                    ))}
                  </div>
                  {entry.mac_address && (
                    <div className="secondary-text mono" style={{ fontSize: 11, marginTop: 2 }}>
                      {lang === "fa" ? "نشانی سخت‌افزاری:" : "WoL MAC:"} {entry.mac_address}
                    </div>
                  )}
                </div>
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                {entry.mac_address && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => {
                      setWolStatus(null);
                      void featuresApi
                        .sendWol({ macAddress: entry.mac_address! })
                        .then((res) => setWolStatus(res.detail))
                        .catch((err) =>
                          setWolStatus(err instanceof Error ? err.message : String(err))
                        );
                    }}
                  >
                    <Power size={14} />
                    <span>{t.wakeAction}</span>
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => onConnect(entry.device_id)}
                >
                  <span>{t.connectAction}</span>
                  <ConnectArrow size={14} />
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-icon"
                  aria-label={`${t.deleteContactAria} ${entry.label}`}
                  onClick={() => onDelete(entry.device_id)}
                >
                  <Trash2 size={15} style={{ color: "var(--status-red-fg)" }} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
