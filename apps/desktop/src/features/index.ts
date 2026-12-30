import { featureSlots } from "../lib/featureSlots";
import { ChatHistoryView } from "./ChatHistoryView";
import { FileTransfersView } from "./FileTransfersView";
import { RecordingsView } from "./RecordingsView";
import { SessionChatOverlay } from "./SessionChatOverlay";
import { SessionFilesOverlay } from "./SessionFilesOverlay";
import { SessionTunnelOverlay } from "./SessionTunnelOverlay";
import { SessionWhiteboardOverlay } from "./SessionWhiteboardOverlay";

export function registerFeatures(): void {
  featureSlots.FileTransfersView = FileTransfersView;
  featureSlots.RecordingsView = RecordingsView;
  featureSlots.ChatHistoryView = ChatHistoryView;
  featureSlots.SessionFilesOverlay = SessionFilesOverlay;
  featureSlots.SessionChatOverlay = SessionChatOverlay;
  featureSlots.SessionWhiteboardOverlay = SessionWhiteboardOverlay;
  featureSlots.SessionTunnelOverlay = SessionTunnelOverlay;
}
