use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use kconnect_proto::SessionMessage;
use serde::{Deserialize, Serialize};

/// Maximum retained chat messages per session history buffer.
pub const MAX_CHAT_HISTORY: usize = 2000;

/// Recorded chat entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatRecord {
    pub id: u64,
    pub timestamp_ms: u64,
    pub sender_name: String,
    pub text: String,
    pub outgoing: bool,
}

/// Encrypted Channel 6 chat state & bounded history manager.
#[derive(Debug, Default)]
pub struct ChatManager {
    next_id: u64,
    history: VecDeque<ChatRecord>,
}

impl ChatManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_outbound(&mut self, sender_name: &str, text: &str) -> SessionMessage {
        self.next_id = self.next_id.wrapping_add(1);
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let msg = SessionMessage::ChatMessage {
            id: self.next_id,
            timestamp_ms,
            sender_name: sender_name.chars().take(64).collect(),
            text: text.chars().take(16_384).collect(),
        };
        if let SessionMessage::ChatMessage {
            id,
            timestamp_ms,
            sender_name,
            text,
        } = &msg
        {
            self.push_record(ChatRecord {
                id: *id,
                timestamp_ms: *timestamp_ms,
                sender_name: sender_name.clone(),
                text: text.clone(),
                outgoing: true,
            });
        }
        msg
    }

    pub fn record_inbound(&mut self, id: u64, timestamp_ms: u64, sender_name: String, text: String) {
        self.push_record(ChatRecord {
            id,
            timestamp_ms,
            sender_name,
            text,
            outgoing: false,
        });
    }

    fn push_record(&mut self, rec: ChatRecord) {
        if self.history.len() >= MAX_CHAT_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(rec);
    }

    #[must_use]
    pub fn history(&self) -> Vec<ChatRecord> {
        self.history.iter().cloned().collect()
    }
}
