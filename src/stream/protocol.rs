//! Wire protocol frames and materialized terminal screen state shared by live streaming,
//! session recordings, and playback (`RFC-0002 CS-36, CS-37`).

use serde::{Deserialize, Serialize};

use crate::LiveError;

/// Local IPC protocol version between an interactive session and `oms stream`.
pub const STREAM_LOCAL_PROTO: u32 = 1;

/// Host-to-server live streaming protocol version.
pub const STREAM_WIRE_PROTO: u32 = 1;

/// Hard per-frame line limit (`4 MiB`) checked prior to JSON parsing or allocation (`CS-37`).
pub const MAX_STREAM_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum UTF-8 byte length of a single terminal display row (`64 KiB`, `CS-37`).
pub const MAX_STREAM_ROW_BYTES: usize = 64 * 1024;

/// Maximum bounded scrollback history rows retained in a [`StreamScreen`].
pub const STREAM_HISTORY_LIMIT: usize = 2_000;

/// Maximum permitted terminal width in columns (`CS-37`).
pub const MAX_STREAM_COLS: u16 = 1_000;

/// Maximum permitted terminal height in rows (`CS-37`).
pub const MAX_STREAM_ROWS: u16 = 500;

/// Maximum Unicode scalar count for stream and pane titles.
pub const STREAM_TITLE_MAX_CHARS: usize = 120;

/// Maximum Unicode scalar count for clip descriptions.
pub const CLIP_DESCRIPTION_MAX_CHARS: usize = 500;

/// Maximum Unicode scalar count for a stream chat message.
pub const STREAM_CHAT_TEXT_MAX_CHARS: usize = 500;

/// One normalized, redacted terminal display row.
pub type StreamRow = String;

/// One chat message delivered from viewers or the stream host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChatMessage {
    /// Timestamp in Unix milliseconds.
    pub ts: u64,
    /// Display name of the chat sender.
    pub name: String,
    /// Chat text payload.
    pub text: String,
}

/// Raw terminal paint snapshot emitted by a terminal renderer before stream encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedFrame {
    /// Terminal width in columns.
    pub columns: u16,
    /// Terminal height in rows.
    pub rows: u16,
    /// Current viewport rows (top to bottom).
    pub viewport: Vec<String>,
    /// Newly committed scrollback rows that scrolled off the top since the previous paint.
    pub history: Vec<String>,
    /// Whether the session cleared scrollback and screen state.
    pub reset: bool,
    /// Whether the alternate screen buffer is active.
    pub alt: bool,
}

/// Screen-content frame emitted by [`crate::stream::PaintEncoder`] and persisted inside
/// `.ompcast` recordings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum StreamFrame {
    /// Terminal geometry changed.
    Resize {
        /// New column width.
        cols: u16,
        /// New row height.
        rows: u16,
    },
    /// Scrollback rows committed above the live viewport.
    History {
        /// Ordered normalized, redacted scrollback rows.
        rows: Vec<StreamRow>,
    },
    /// Full viewport snapshot replacing the current live viewport.
    Viewport {
        /// Ordered normalized, redacted viewport rows.
        rows: Vec<StreamRow>,
    },
    /// Incremental row patch updating selected rows of the live viewport.
    Patch {
        /// `(row_index, row_text)` updates.
        ops: Vec<(u16, StreamRow)>,
        /// Target viewport row count.
        rows: u16,
    },
    /// Scrollback and viewport reset.
    Reset,
}

impl StreamFrame {
    /// Validate terminal geometry and row counts fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), LiveError> {
        match self {
            Self::Resize { cols, rows } => validate_dimensions(*cols, *rows),
            Self::History { rows } => {
                if rows.len() > STREAM_HISTORY_LIMIT {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream history frame rows",
                        actual: rows.len(),
                        max: STREAM_HISTORY_LIMIT,
                    });
                }
                validate_row_byte_lengths(rows)
            }
            Self::Viewport { rows } => {
                if rows.len() > usize::from(MAX_STREAM_ROWS) {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream viewport rows",
                        actual: rows.len(),
                        max: usize::from(MAX_STREAM_ROWS),
                    });
                }
                validate_row_byte_lengths(rows)
            }
            Self::Patch { ops, rows } => {
                if *rows > MAX_STREAM_ROWS {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream patch rows",
                        actual: usize::from(*rows),
                        max: usize::from(MAX_STREAM_ROWS),
                    });
                }
                if ops.len() > usize::from(MAX_STREAM_ROWS) {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream patch ops",
                        actual: ops.len(),
                        max: usize::from(MAX_STREAM_ROWS),
                    });
                }
                for (index, row) in ops {
                    if *index >= *rows {
                        return Err(LiveError::MalformedProtocol(format!(
                            "patch row index {index} out of bounds for viewport height {rows}"
                        )));
                    }
                    if row.len() > MAX_STREAM_ROW_BYTES {
                        return Err(LiveError::LimitExceeded {
                            resource: "stream row bytes",
                            actual: row.len(),
                            max: MAX_STREAM_ROW_BYTES,
                        });
                    }
                }
                Ok(())
            }
            Self::Reset => Ok(()),
        }
    }
}

/// Session-to-streamer local IPC frame (`hello` opens a pane; remaining frames carry updates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum StreamSessionFrame {
    /// Handshake frame opening a local pane on the multiplexer.
    Hello {
        /// Local protocol version (must match [`STREAM_LOCAL_PROTO`]).
        proto: u32,
        /// Originating session identifier label.
        #[serde(rename = "sessionId")]
        session_id: String,
        /// Initial pane title.
        title: String,
        /// Initial column width.
        cols: u16,
        /// Initial row height.
        rows: u16,
    },
    /// Terminal geometry changed.
    Resize {
        /// New column width.
        cols: u16,
        /// New row height.
        rows: u16,
    },
    /// Scrollback rows committed above the viewport.
    History {
        /// Ordered scrollback rows.
        rows: Vec<StreamRow>,
    },
    /// Full viewport snapshot.
    Viewport {
        /// Ordered viewport rows.
        rows: Vec<StreamRow>,
    },
    /// Incremental row patch.
    Patch {
        /// `(row_index, row_text)` updates.
        ops: Vec<(u16, StreamRow)>,
        /// Target viewport height.
        rows: u16,
    },
    /// Clear scrollback and viewport.
    Reset,
    /// Toggle pause state for this pane.
    Paused {
        /// Whether this pane is paused.
        paused: bool,
    },
}

impl StreamSessionFrame {
    /// Convert a screen-content session frame into a [`StreamFrame`], returning `None` for
    /// control-only frames (`Hello`, `Paused`).
    pub fn into_screen_frame(self) -> Option<StreamFrame> {
        match self {
            Self::Hello { .. } | Self::Paused { .. } => None,
            Self::Resize { cols, rows } => Some(StreamFrame::Resize { cols, rows }),
            Self::History { rows } => Some(StreamFrame::History { rows }),
            Self::Viewport { rows } => Some(StreamFrame::Viewport { rows }),
            Self::Patch { ops, rows } => Some(StreamFrame::Patch { ops, rows }),
            Self::Reset => Some(StreamFrame::Reset),
        }
    }

    /// Validate bounds on dimensions and row counts fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), LiveError> {
        match self {
            Self::Hello {
                session_id,
                cols,
                rows,
                ..
            } => {
                if session_id.trim().is_empty() {
                    return Err(LiveError::MalformedProtocol(
                        "hello frame sessionId must not be empty".to_owned(),
                    ));
                }
                validate_dimensions(*cols, *rows)
            }
            Self::Resize { cols, rows } => StreamFrame::Resize {
                cols: *cols,
                rows: *rows,
            }
            .validate(),
            Self::History { rows } => {
                if rows.len() > STREAM_HISTORY_LIMIT {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream history frame rows",
                        actual: rows.len(),
                        max: STREAM_HISTORY_LIMIT,
                    });
                }
                validate_row_byte_lengths(rows)
            }
            Self::Viewport { rows } => {
                if rows.len() > usize::from(MAX_STREAM_ROWS) {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream viewport rows",
                        actual: rows.len(),
                        max: usize::from(MAX_STREAM_ROWS),
                    });
                }
                validate_row_byte_lengths(rows)
            }
            Self::Patch { ops, rows } => {
                if *rows > MAX_STREAM_ROWS {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream patch rows",
                        actual: usize::from(*rows),
                        max: usize::from(MAX_STREAM_ROWS),
                    });
                }
                if ops.len() > usize::from(MAX_STREAM_ROWS) {
                    return Err(LiveError::LimitExceeded {
                        resource: "stream patch ops",
                        actual: ops.len(),
                        max: usize::from(MAX_STREAM_ROWS),
                    });
                }
                for (index, row) in ops {
                    if *index >= *rows {
                        return Err(LiveError::MalformedProtocol(format!(
                            "patch row index {index} out of bounds for viewport height {rows}"
                        )));
                    }
                    if row.len() > MAX_STREAM_ROW_BYTES {
                        return Err(LiveError::LimitExceeded {
                            resource: "stream row bytes",
                            actual: row.len(),
                            max: MAX_STREAM_ROW_BYTES,
                        });
                    }
                }
                Ok(())
            }
            Self::Reset | Self::Paused { .. } => Ok(()),
        }
    }
}

/// Streamer-to-session local IPC response frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum StreamStreamerFrame {
    /// Handshake acknowledgment containing channel metadata.
    Welcome {
        /// Local protocol version.
        proto: u32,
        /// Channel identifier.
        channel: String,
        /// Public viewer URL.
        url: String,
    },
    /// Updated concurrent viewer count.
    Viewers {
        /// Current viewer count.
        n: u64,
    },
    /// Relayed chat message.
    Chat {
        /// Chat payload.
        msg: StreamChatMessage,
    },
    /// Orderly close notice.
    Bye {
        /// Human-readable reason.
        reason: String,
    },
}

/// Pane-tagged wire frame sent from [`crate::stream::StreamMuxHost`] to the upstream server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum StreamPaneFrame {
    /// Open a new multiplexed pane.
    PaneOpen {
        /// Multiplexed pane identifier.
        pane: u32,
        /// Redacted pane title.
        title: String,
        /// Initial columns.
        cols: u16,
        /// Initial rows.
        rows: u16,
    },
    /// Close an attached pane.
    PaneClose {
        /// Multiplexed pane identifier.
        pane: u32,
    },
    /// Resize an attached pane.
    Resize {
        /// Multiplexed pane identifier.
        pane: u32,
        /// New column width.
        cols: u16,
        /// New row height.
        rows: u16,
    },
    /// Append scrollback rows for a pane.
    History {
        /// Multiplexed pane identifier.
        pane: u32,
        /// Redacted scrollback rows.
        rows: Vec<StreamRow>,
    },
    /// Replace a pane's viewport.
    Viewport {
        /// Multiplexed pane identifier.
        pane: u32,
        /// Redacted viewport rows.
        rows: Vec<StreamRow>,
    },
    /// Patch selected viewport rows for a pane.
    Patch {
        /// Multiplexed pane identifier.
        pane: u32,
        /// `(row_index, row_text)` updates.
        ops: Vec<(u16, StreamRow)>,
        /// Target viewport height.
        rows: u16,
    },
    /// Reset a pane's scrollback and viewport.
    Reset {
        /// Multiplexed pane identifier.
        pane: u32,
    },
    /// Toggle a pane's paused flag.
    Paused {
        /// Multiplexed pane identifier.
        pane: u32,
        /// Whether the pane is paused.
        paused: bool,
    },
}

/// Materialized terminal screen of one session: bounded scrollback plus live viewport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamScreen {
    /// Terminal column width.
    pub cols: u16,
    /// Terminal row height.
    pub rows: u16,
    /// Bounded scrollback rows (oldest first, capped at [`STREAM_HISTORY_LIMIT`]).
    pub history: Vec<StreamRow>,
    /// Live viewport rows (top to bottom).
    pub viewport: Vec<StreamRow>,
}

impl StreamScreen {
    /// Create a fresh materialized screen with bounded dimensions and empty rows.
    pub fn new(cols: u16, rows: u16) -> Result<Self, LiveError> {
        validate_dimensions(cols, rows)?;
        Ok(Self {
            cols,
            rows,
            history: Vec::new(),
            viewport: vec![String::new(); usize::from(rows)],
        })
    }

    /// Apply one [`StreamFrame`] to this screen identically for live mux replay and playback.
    pub fn apply(&mut self, frame: &StreamFrame) -> Result<(), LiveError> {
        frame.validate()?;
        match frame {
            StreamFrame::Resize { cols, rows } => {
                self.cols = *cols;
                self.rows = *rows;
                fit_viewport(&mut self.viewport, usize::from(*rows));
            }
            StreamFrame::History { rows } => {
                let total = self.history.len().saturating_add(rows.len());
                if total > STREAM_HISTORY_LIMIT {
                    let overflow = total.saturating_sub(STREAM_HISTORY_LIMIT);
                    if overflow >= self.history.len() {
                        let start = rows.len().saturating_sub(STREAM_HISTORY_LIMIT);
                        self.history = rows.get(start..).unwrap_or_default().to_vec();
                    } else {
                        self.history.drain(..overflow);
                        self.history.extend(rows.iter().cloned());
                    }
                } else {
                    self.history.extend(rows.iter().cloned());
                }
            }
            StreamFrame::Viewport { rows } => {
                self.viewport.clone_from(rows);
            }
            StreamFrame::Patch { ops, rows } => {
                self.rows = *rows;
                fit_viewport(&mut self.viewport, usize::from(*rows));
                for (index, row) in ops {
                    if let Some(slot) = self.viewport.get_mut(usize::from(*index)) {
                        slot.clone_from(row);
                    }
                }
            }
            StreamFrame::Reset => {
                self.history.clear();
                self.viewport.clear();
            }
        }
        Ok(())
    }
}

fn validate_row_byte_lengths(rows: &[StreamRow]) -> Result<(), LiveError> {
    for row in rows {
        if row.len() > MAX_STREAM_ROW_BYTES {
            return Err(LiveError::LimitExceeded {
                resource: "stream row bytes",
                actual: row.len(),
                max: MAX_STREAM_ROW_BYTES,
            });
        }
    }
    Ok(())
}

/// Validate terminal geometry bounds (`CS-37`).
pub(crate) fn validate_dimensions(cols: u16, rows: u16) -> Result<(), LiveError> {
    if cols > MAX_STREAM_COLS {
        return Err(LiveError::LimitExceeded {
            resource: "stream columns",
            actual: usize::from(cols),
            max: usize::from(MAX_STREAM_COLS),
        });
    }
    if rows > MAX_STREAM_ROWS {
        return Err(LiveError::LimitExceeded {
            resource: "stream rows",
            actual: usize::from(rows),
            max: usize::from(MAX_STREAM_ROWS),
        });
    }
    Ok(())
}

fn fit_viewport(viewport: &mut Vec<StreamRow>, rows: usize) {
    if viewport.len() > rows {
        viewport.truncate(rows);
    } else if viewport.len() < rows {
        viewport.resize(rows, String::new());
    }
}

/// Enforce the 4 MiB [`MAX_STREAM_FRAME_BYTES`] ceiling BEFORE parsing an untrusted local session
/// JSON line (`CS-34`, `CS-37`).
pub fn parse_bounded_session_frame(raw_line: &[u8]) -> Result<StreamSessionFrame, LiveError> {
    if raw_line.len() > MAX_STREAM_FRAME_BYTES {
        return Err(LiveError::FrameTooLarge {
            actual: raw_line.len(),
            max: MAX_STREAM_FRAME_BYTES,
        });
    }
    let frame: StreamSessionFrame = serde_json::from_slice(raw_line)
        .map_err(|err| LiveError::MalformedProtocol(err.to_string()))?;
    frame.validate()?;
    Ok(frame)
}
