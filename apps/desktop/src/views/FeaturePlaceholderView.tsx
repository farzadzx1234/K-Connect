import { FolderSync, MessageSquare, Shield, Video } from "lucide-react";
import { featureSlots } from "../lib/featureSlots";
import { useI18n } from "../lib/i18n";
import type { NavTab, SessionState } from "../lib/types";

interface FeaturePlaceholderViewProps {
  tab: Extract<NavTab, "files" | "recordings" | "chat">;
  session: SessionState;
  onNavigateDesk: () => void;
}

export function FeaturePlaceholderView({
  tab,
  session,
  onNavigateDesk,
}: FeaturePlaceholderViewProps) {
  const { t } = useI18n();

  if (tab === "files" && featureSlots.FileTransfersView) {
    const Comp = featureSlots.FileTransfersView;
    return <Comp session={session} />;
  }
  if (tab === "recordings" && featureSlots.RecordingsView) {
    const Comp = featureSlots.RecordingsView;
    return <Comp session={session} />;
  }
  if (tab === "chat" && featureSlots.ChatHistoryView) {
    const Comp = featureSlots.ChatHistoryView;
    return <Comp session={session} />;
  }

  const meta = {
    files: { title: t.filesTitle, icon: FolderSync, desc: t.filesDesc },
    recordings: { title: t.recordingsTitle, icon: Video, desc: t.recordingsDesc },
    chat: { title: t.chatTitle, icon: MessageSquare, desc: t.chatDesc },
  }[tab];

  const Icon = meta.icon;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h1 className="title-1">{meta.title}</h1>
        <div className="secondary-text">{t.featureSubtitle}</div>
      </div>

      <section className="matte-card" style={{ textAlign: "center", padding: "36px 24px" }}>
        <Icon size={30} style={{ color: "var(--label-3)", marginBottom: 10 }} aria-hidden="true" />
        <h2 className="title-2" style={{ marginBottom: 6 }}>
          {session.state === "active"
            ? `${t.activeSessionWith} ${session.peer_device_id}`
            : t.startSessionFirst}
        </h2>
        <p className="secondary-text" style={{ maxWidth: 460, margin: "0 auto 16px" }}>
          {meta.desc}
        </p>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
          <span className="status-pill status-green">
            <Shield size={13} aria-hidden="true" />
            <span>{t.statusPqc}</span>
          </span>
          {session.state !== "active" && (
            <button type="button" className="btn btn-secondary" onClick={onNavigateDesk}>
              {t.goToDesk}
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
