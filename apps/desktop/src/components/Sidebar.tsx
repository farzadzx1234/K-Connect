import { LayoutGrid, List } from "lucide-react";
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

export function BrandMark({ size = 24 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      style={{
        width: size,
        height: size,
        borderRadius: Math.round(size * 0.24),
        display: "block",
        flexShrink: 0,
      }}
      aria-hidden="true"
    >
      <rect width="32" height="32" rx="7" fill="#85CED1" />
      <path
        d="M10.5 8.5V23.5M21.5 8.5L13.2 16L21.5 23.5"
        stroke="#0B2224"
        strokeWidth="3.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="22.8" cy="16" r="2.1" fill="#0B2224" />
    </svg>
  );
}

/** Single flat navigation strip with every section directly accessible (zero nesting) */
export function Sidebar({
  activeTab,
  viewMode,
  onSelectTab,
  onSelectOverviewFilter,
  onToggleViewMode,
  lanPeerCount,
  serverCount,
}: SidebarProps) {
  const { lang } = useI18n();

  const tabs: Array<{ id: NavTab; label: string; badge?: number }> = [
    { id: "desk", label: lang === "fa" ? "خانه" : "Home" },
    { id: "address_book", label: lang === "fa" ? "دفترچه آدرس" : "Address Book" },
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
    { id: "files", label: lang === "fa" ? "فایل‌ها" : "Files" },
    { id: "recordings", label: lang === "fa" ? "ضبط‌ها" : "Recordings" },
    { id: "chat", label: lang === "fa" ? "گفتگو" : "Chat" },
    { id: "settings", label: lang === "fa" ? "تنظیمات" : "Settings" },
  ];

  return (
    <nav className="kc-tabs-row" aria-label={lang === "fa" ? "منوی اصلی" : "Primary Navigation"}>
      <div className="kc-tabs-inner">
        <div className="kc-tabs-list" role="tablist">
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                className={`kc-tab${active ? " active" : ""}`}
                onClick={() => {
                  if (tab.id === "desk") onSelectOverviewFilter("all");
                  onSelectTab(tab.id);
                }}
              >
                <span>{tab.label}</span>
                {tab.badge !== undefined && (
                  <span className="kc-tab-badge">{tab.badge}</span>
                )}
              </button>
            );
          })}
        </div>

        {activeTab === "desk" && (
          <div className="kc-view-switch" role="group" aria-label={lang === "fa" ? "نحوه نمایش" : "View mode"}>
            <button
              type="button"
              className={`kc-view-btn${viewMode === "grid" ? " active" : ""}`}
              onClick={() => onToggleViewMode("grid")}
              aria-label={lang === "fa" ? "نمای کارتی" : "Grid view"}
              title={lang === "fa" ? "نمای کارتی" : "Grid view"}
            >
              <LayoutGrid size={13} />
            </button>
            <button
              type="button"
              className={`kc-view-btn${viewMode === "list" ? " active" : ""}`}
              onClick={() => onToggleViewMode("list")}
              aria-label={lang === "fa" ? "نمای فهرستی" : "List view"}
              title={lang === "fa" ? "نمای فهرستی" : "List view"}
            >
              <List size={13} />
            </button>
          </div>
        )}
      </div>
    </nav>
  );
}
