import type { ComponentType } from "react";
import type { SessionState } from "./types";

export interface FeatureTabProps {
  session: SessionState;
}

export interface FeatureOverlayProps {
  session: SessionState;
  onClose: () => void;
}

export interface FeatureSlotRegistry {
  FileTransfersView?: ComponentType<FeatureTabProps>;
  RecordingsView?: ComponentType<FeatureTabProps>;
  ChatHistoryView?: ComponentType<FeatureTabProps>;
  SessionFilesOverlay?: ComponentType<FeatureOverlayProps>;
  SessionChatOverlay?: ComponentType<FeatureOverlayProps>;
  SessionWhiteboardOverlay?: ComponentType<FeatureOverlayProps>;
  SessionTunnelOverlay?: ComponentType<FeatureOverlayProps>;
}

/**
 * Clean extension registry populated by Milestone M5 (`src/features/`)
 * without modifying Milestone M4 shell components.
 */
export const featureSlots: FeatureSlotRegistry = {};
