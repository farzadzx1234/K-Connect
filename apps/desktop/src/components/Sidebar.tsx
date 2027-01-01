import {
  BookUser,
  ChevronDown,
  FolderSync,
  MessageSquare,
  Video,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import kconnectLogo from "../assets/kconnect-logo.png";
import { useI18n } from "../lib/i18n";
import type { NavTab } from "../lib/types";

export type OverviewFilter = "all" | "favorites" | "recent";

interface SidebarProps {
  activeTab: NavTab;
  viewMode: "grid" | "list";
  onSelectTab: (tab: NavTab) => void;
  onSelectOverviewFilter: (f: OverviewFilter) => void;
  onToggleViewMode: (mode: "grid" | "list") => void;
  lanPeerCount: number;
  serverCount: number;
}

export function BrandMark({ size = 28 }: { size?: number }) {
  return (
    <img
      src={kconnectLogo}
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      className="kc-brand-logo"
      style={{ width: size, height: size }}
    />
  );
}

/** Floating segmented navigation pill — primary tabs + compact overflow menu for all 8 views */
export function Sidebar({
  activeTab,
  onSelectTab,
  onSelectOverviewFilter,
  lanPeerCount,
  serverCount,
}: SidebarProps) {
  const { t, lang } = useI18n();
  const [moreOpen, setMoreOpen] = useState(false);
  const moreRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!moreOpen) return;
    const onDown = (e: MouseEvent) => {
      if (moreRef.current && !moreRef.current.contains(e.target as Node)) {
        setMoreOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMoreOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [moreOpen]);

  const primaryTabs: Array<{ id: NavTab; label: string; badge?: number }> = [
    { id: "desk", label: lang === "fa" ? "خانه" : "Home" },
    {
      id: "lan",
      label: lang === "fa" ? "شبکه محلی" : "LAN",
      badge: lanPeerCount > 0 ? lanPeerCount : undefined,
    },
    {
      id: "servers",
      label: lang === "fa" ? "سرورها" : "Servers",
      badge: serverCount > 0 ? serverCount : undefined,
    },
    { id: "settings", label: lang === "fa" ? "تنظیمات" : "Settings" },
  ];

  const secondaryTabs: Array<{ id: NavTab; label: string; icon: typeof BookUser }> = [
    { id: "address_book", label: t.navAddressBook, icon: BookUser },
    { id: "files", label: t.navFiles, icon: FolderSync },
    { id: "recordings", label: t.navRecordings, icon: Video },
    { id: "chat", label: t.navChat, icon: MessageSquare },
  ];

  const activeSecondary = secondaryTabs.find((item) => item.id === activeTab);

  return (
    <nav className="kc-nav-center" aria-label={lang === "fa" ? "منوی اصلی" : "Primary Navigation"}>
      <div className="kc-nav-pill-anchor" ref={moreRef}>
        <div className="kc-nav-pill" role="tablist">
          {primaryTabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                className={`kc-nav-seg${active ? " active" : ""}`}
                onClick={() => {
                  setMoreOpen(false);
                  if (tab.id === "desk") onSelectOverviewFilter("all");
                  onSelectTab(tab.id);
                }}
              >
                <span>{tab.label}</span>
                {tab.badge !== undefined && <span className="kc-tab-badge">{tab.badge}</span>}
              </button>
            );
          })}

          <button
            type="button"
            className={`kc-nav-seg${activeSecondary ? " active" : ""}`}
            aria-expanded={moreOpen}
            aria-haspopup="menu"
            onClick={() => setMoreOpen((v) => !v)}
          >
            <span>{activeSecondary ? activeSecondary.label : t.moreToolsBtn}</span>
            <ChevronDown size={13} aria-hidden="true" />
          </button>
        </div>

        {moreOpen && (
          <div className="glass-chrome kc-nav-popover" role="menu">
            {secondaryTabs.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="menuitem"
                  className={`kc-nav-popover-item${active ? " active" : ""}`}
                  onClick={() => {
                    setMoreOpen(false);
                    onSelectTab(item.id);
                  }}
                >
                  <Icon size={14} aria-hidden="true" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </nav>
  );
}
