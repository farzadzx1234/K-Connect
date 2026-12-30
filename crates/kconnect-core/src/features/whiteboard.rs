use kconnect_proto::SessionMessage;
use serde::{Deserialize, Serialize};

/// Normalized whiteboard stroke point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoardPoint {
    pub x_norm: f32,
    pub y_norm: f32,
}

/// Complete or active whiteboard stroke.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhiteboardStroke {
    pub stroke_id: u64,
    pub color_rgba: u32,
    pub width_norm: f32,
    pub points: Vec<BoardPoint>,
    pub finished: bool,
}

/// Channel 7 annotation whiteboard state manager.
#[derive(Debug, Default)]
pub struct WhiteboardManager {
    strokes: Vec<WhiteboardStroke>,
}

impl WhiteboardManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply_message(&mut self, msg: &SessionMessage) {
        match msg {
            SessionMessage::StrokeStart {
                stroke_id,
                color_rgba,
                width_norm,
                x_norm,
                y_norm,
            } => {
                if self.strokes.len() >= 4096 {
                    self.strokes.remove(0);
                }
                self.strokes.push(WhiteboardStroke {
                    stroke_id: *stroke_id,
                    color_rgba: *color_rgba,
                    width_norm: width_norm.clamp(0.0005, 0.1),
                    points: vec![BoardPoint {
                        x_norm: x_norm.clamp(0.0, 1.0),
                        y_norm: y_norm.clamp(0.0, 1.0),
                    }],
                    finished: false,
                });
            }
            SessionMessage::StrokePoint {
                stroke_id,
                x_norm,
                y_norm,
            } => {
                if let Some(stroke) = self
                    .strokes
                    .iter_mut()
                    .rev()
                    .find(|s| s.stroke_id == *stroke_id)
                    && stroke.points.len() < 16_384
                {
                    stroke.points.push(BoardPoint {
                        x_norm: x_norm.clamp(0.0, 1.0),
                        y_norm: y_norm.clamp(0.0, 1.0),
                    });
                }
            }
            SessionMessage::StrokeEnd { stroke_id } => {
                if let Some(stroke) = self
                    .strokes
                    .iter_mut()
                    .rev()
                    .find(|s| s.stroke_id == *stroke_id)
                {
                    stroke.finished = true;
                }
            }
            SessionMessage::ClearBoard => {
                self.strokes.clear();
            }
            SessionMessage::UndoStroke { stroke_id } => {
                if let Some(pos) = self.strokes.iter().rposition(|s| s.stroke_id == *stroke_id) {
                    self.strokes.remove(pos);
                }
            }
            _ => {}
        }
    }

    #[must_use]
    pub fn strokes(&self) -> &[WhiteboardStroke] {
        &self.strokes
    }
}
