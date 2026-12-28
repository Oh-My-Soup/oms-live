//! Local multi-pane stream multiplexer and reconnect-replay host (`RFC-0002 CS-34, CS-36, CS-37,
//! CS-55`).
//!
//! [`StreamMuxHost`] owns materialized [`StreamScreen`] state for bounded attached local panes,
//! enforces the 4 MiB per-line frame ceiling prior to JSON parsing, applies mandatory
//! [`StreamRedactor`] passes to all inbound and outbound titles, rows, and chat text, and produces
//! deterministic reconnect replay frames.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    LiveError,
    scrub::{sanitize_single_line_terminal, truncate_utf8_chars, validate_broker_http_url},
    stream::{
        paint_encoder::normalize_stream_frame,
        protocol::{
            STREAM_CHAT_TEXT_MAX_CHARS, STREAM_LOCAL_PROTO, STREAM_TITLE_MAX_CHARS,
            STREAM_WIRE_PROTO, StreamChatMessage, StreamFrame, StreamPaneFrame, StreamScreen,
            StreamSessionFrame, StreamStreamerFrame, parse_bounded_session_frame,
        },
        redactor::{PemStreamState, StreamRedactor},
    },
};

/// Maximum number of concurrent local panes attached to one [`StreamMuxHost`] (`CS-37`).
pub const MAX_MUX_PANES: usize = 32;

/// Maximum UTF-8 scalar characters retained for a chat sender display name (`CS-37`).
const STREAM_CHAT_NAME_MAX_CHARS: usize = 64;

/// Host WebSocket route suffix appended to the stream server base URL.
const STREAM_HOST_WS_ROUTE: &str = "/ws/host";

/// Typed non-zero multiplexed pane identifier allocated with checked arithmetic (`CS-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MuxPaneId(u32);

impl MuxPaneId {
    /// Return the underlying raw pane number.
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

/// Connection lifecycle state reported on [`StreamConsoleEvent::Link`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamLinkState {
    /// Connecting to the stream server.
    Connecting,
    /// Authenticated and live.
    Live,
    /// Lost upstream link and awaiting retry.
    Reconnecting,
    /// Orderly or fatal stop completed.
    Stopped,
}

/// Console UI events emitted by [`StreamMuxHost`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum StreamConsoleEvent {
    /// Upstream link state transition.
    Link {
        /// New link state.
        state: StreamLinkState,
        /// Optional status or viewer URL detail.
        detail: Option<String>,
        /// Assigned channel name once live.
        channel: Option<String>,
        /// Authenticated channel owner username once live.
        user: Option<String>,
    },
    /// A local session pane attached to the multiplexer.
    PaneAttached {
        /// Assigned pane identifier.
        pane: MuxPaneId,
        /// Redacted pane title.
        title: String,
        /// Initial column count.
        cols: u16,
        /// Initial row count.
        rows: u16,
    },
    /// A local session pane detached from the multiplexer.
    PaneClosed {
        /// Closed pane identifier.
        pane: MuxPaneId,
        /// Pane title.
        title: String,
    },
    /// Updated concurrent viewer count.
    Viewers {
        /// Current viewer count.
        n: u64,
    },
    /// Inbound viewer or host chat message.
    Chat {
        /// Chat payload.
        msg: StreamChatMessage,
    },
    /// Channel title changed.
    Title {
        /// New redacted channel title.
        title: String,
    },
    /// Informational console notice.
    Notice {
        /// Notice message.
        message: String,
    },
    /// Recoverable or fatal error notice.
    Error {
        /// Error message.
        message: String,
    },
}

/// Upstream server-to-host control frame delivered to [`StreamMuxHost::handle_server_frame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum StreamServerToHost {
    /// Handshake acknowledgment from the stream server.
    Welcome {
        /// Server protocol version (must match [`STREAM_WIRE_PROTO`]).
        proto: u32,
        /// Channel identifier.
        channel: String,
        /// Viewer URL.
        url: String,
        /// Authenticated host username.
        user: String,
    },
    /// Updated concurrent viewer count.
    Viewers {
        /// Current viewer count.
        n: u64,
    },
    /// Viewer chat message.
    Chat {
        /// Chat payload.
        msg: StreamChatMessage,
    },
    /// Server-side error notice.
    Error {
        /// Error message text.
        message: String,
    },
}

/// Outbound messages emitted by [`StreamMuxHost`] toward the upstream stream server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamHostOutbound {
    /// Pane screen or lifecycle frame.
    Pane(StreamPaneFrame),
    /// Host-originated chat message.
    Chat {
        /// Redacted chat text.
        text: String,
    },
    /// Channel title update.
    SetTitle {
        /// New redacted channel title.
        title: String,
    },
}

/// Effects returned synchronously from each [`StreamMuxHost`] transition so callers can deliver
/// them over any local IPC and upstream WebSocket transport.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamMuxStep {
    /// Targeted local IPC frames (`(connection_id, frame)`).
    pub local_outbound: Vec<(u64, StreamStreamerFrame)>,
    /// Ordered upstream messages for the stream server.
    pub server_outbound: Vec<StreamHostOutbound>,
    /// Console UI events generated by this step.
    pub console_events: Vec<StreamConsoleEvent>,
    /// Whether this step closed the host due to a fatal condition or explicit stop.
    pub closed: bool,
}

#[derive(Debug, Clone)]
struct PaneState {
    id: MuxPaneId,
    title: String,
    screen: StreamScreen,
    paused: bool,
    pem_state: PemStreamState,
}

/// Convert a public stream base URL (`https://...` or explicit loopback `http://...`) into its
/// host WebSocket endpoint (`wss://.../ws/host`).
pub fn resolve_stream_host_ws_url(base_url: &str, allow_loopback: bool) -> Result<Url, LiveError> {
    let trimmed = base_url.trim();
    let normalized_http = if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        trimmed.to_owned()
    };

    let mut url = validate_broker_http_url(&normalized_http, allow_loopback)?;
    url.set_query(None);
    url.set_fragment(None);
    let trimmed_path = url.path().trim_end_matches('/');
    let host_path = format!("{trimmed_path}{STREAM_HOST_WS_ROUTE}");
    url.set_path(&host_path);

    let ws_scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    if url.set_scheme(ws_scheme).is_err() {
        return Err(LiveError::InvalidUrl {
            url: url.to_string(),
            reason: "unable to convert scheme to WebSocket".to_owned(),
        });
    }
    Ok(url)
}

/// Pure-Rust local session multiplexer and materialized-state owner for one live stream channel.
pub struct StreamMuxHost {
    title: String,
    redactor: StreamRedactor,
    channel: String,
    viewer_url: String,
    viewer_count: Option<u64>,
    next_pane_id: u32,
    panes_by_conn: BTreeMap<u64, PaneState>,
    closed: bool,
}

impl StreamMuxHost {
    /// Construct a new [`StreamMuxHost`] with a redacted channel title and mandatory
    /// [`StreamRedactor`].
    pub fn new(title: impl Into<String>, redactor: StreamRedactor) -> Result<Self, LiveError> {
        let raw_title = sanitize_single_line_terminal(&title.into());
        let trimmed = raw_title.trim();
        if trimmed.is_empty() {
            return Err(LiveError::InvalidInput(
                "stream channel title must not be empty".to_owned(),
            ));
        }
        if trimmed.chars().count() > STREAM_TITLE_MAX_CHARS {
            return Err(LiveError::LimitExceeded {
                resource: "stream channel title characters",
                actual: trimmed.chars().count(),
                max: STREAM_TITLE_MAX_CHARS,
            });
        }
        let safe_title = redactor.redact_row(trimmed);
        Ok(Self {
            title: safe_title,
            redactor,
            channel: String::new(),
            viewer_url: String::new(),
            viewer_count: None,
            next_pane_id: 1,
            panes_by_conn: BTreeMap::new(),
            closed: false,
        })
    }

    /// Active channel title.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Number of currently attached local panes.
    pub fn pane_count(&self) -> usize {
        self.panes_by_conn.len()
    }

    /// Whether this host has closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Inspect a materialized pane screen by local connection identifier.
    pub fn pane_screen(&self, conn_id: u64) -> Option<&StreamScreen> {
        self.panes_by_conn.get(&conn_id).map(|pane| &pane.screen)
    }

    /// Parse and process one raw local IPC JSON line for `conn_id`.
    ///
    /// Enforces [`crate::stream::MAX_STREAM_FRAME_BYTES`] (4 MiB) before JSON parsing and runs
    /// mandatory [`StreamRedactor`] redaction on titles and screen rows.
    pub fn ingest_local_line(
        &mut self,
        conn_id: u64,
        raw_line: &[u8],
    ) -> Result<StreamMuxStep, LiveError> {
        if self.closed {
            return Err(LiveError::InvalidState {
                expected: "open stream mux host",
                actual: "closed",
            });
        }
        let frame = parse_bounded_session_frame(raw_line)?;
        let mut step = StreamMuxStep::default();

        if !self.panes_by_conn.contains_key(&conn_id) {
            return self.attach_pane(conn_id, frame, step);
        }

        if matches!(frame, StreamSessionFrame::Hello { .. }) {
            return Err(LiveError::MalformedProtocol(
                "duplicate hello frame on already-attached connection".to_owned(),
            ));
        }

        let Some(pane) = self.panes_by_conn.get_mut(&conn_id) else {
            return Err(LiveError::InvalidState {
                expected: "attached pane",
                actual: "missing pane",
            });
        };

        let wire = match frame {
            StreamSessionFrame::Hello { .. } => {
                return Err(LiveError::MalformedProtocol(
                    "duplicate hello frame".to_owned(),
                ));
            }
            StreamSessionFrame::Paused { paused } => {
                pane.paused = paused;
                StreamPaneFrame::Paused {
                    pane: pane.id.as_u32(),
                    paused,
                }
            }
            other => {
                let Some(screen_frame) = other.into_screen_frame() else {
                    return Err(LiveError::MalformedProtocol(
                        "unexpected control frame".to_owned(),
                    ));
                };
                let normalized = normalize_stream_frame(screen_frame, &self.redactor);
                let redacted = self
                    .redactor
                    .redact_frame_with_pem_state(normalized, &mut pane.pem_state);
                pane.screen.apply(&redacted)?;
                screen_frame_to_pane_wire(pane.id, redacted)
            }
        };

        step.server_outbound.push(StreamHostOutbound::Pane(wire));
        Ok(step)
    }

    fn attach_pane(
        &mut self,
        conn_id: u64,
        frame: StreamSessionFrame,
        mut step: StreamMuxStep,
    ) -> Result<StreamMuxStep, LiveError> {
        let StreamSessionFrame::Hello {
            proto,
            title,
            cols,
            rows,
            ..
        } = frame
        else {
            return Err(LiveError::MalformedProtocol(
                "first local frame must be hello".to_owned(),
            ));
        };
        if proto != STREAM_LOCAL_PROTO {
            return Err(LiveError::UnsupportedVersion {
                kind: "stream local protocol",
                version: u64::from(proto),
            });
        }
        if self.panes_by_conn.len() >= MAX_MUX_PANES {
            return Err(LiveError::LimitExceeded {
                resource: "attached stream panes",
                actual: self.panes_by_conn.len().saturating_add(1),
                max: MAX_MUX_PANES,
            });
        }

        let pane_id = MuxPaneId(self.next_pane_id);
        self.next_pane_id = self
            .next_pane_id
            .checked_add(1)
            .ok_or(LiveError::ArithmeticOverflow("stream mux pane id"))?;

        let sanitized_title = sanitize_single_line_terminal(&title);
        let safe_title = self.redactor.redact_row(&truncate_utf8_chars(
            sanitized_title.trim(),
            STREAM_TITLE_MAX_CHARS,
        ));
        let screen = StreamScreen::new(cols, rows)?;

        let pane = PaneState {
            id: pane_id,
            title: safe_title.clone(),
            screen,
            paused: false,
            pem_state: PemStreamState::default(),
        };
        self.panes_by_conn.insert(conn_id, pane);

        step.local_outbound.push((conn_id, self.session_welcome()));
        if let Some(count) = self.viewer_count {
            step.local_outbound
                .push((conn_id, StreamStreamerFrame::Viewers { n: count }));
        }
        step.server_outbound
            .push(StreamHostOutbound::Pane(StreamPaneFrame::PaneOpen {
                pane: pane_id.as_u32(),
                title: safe_title.clone(),
                cols,
                rows,
            }));
        step.console_events.push(StreamConsoleEvent::PaneAttached {
            pane: pane_id,
            title: safe_title,
            cols,
            rows,
        });
        Ok(step)
    }

    /// Detach a local connection and emit pane-close events if a pane was attached.
    pub fn detach_connection(&mut self, conn_id: u64) -> StreamMuxStep {
        let mut step = StreamMuxStep::default();
        let Some(pane) = self.panes_by_conn.remove(&conn_id) else {
            return step;
        };
        if !self.closed {
            step.server_outbound
                .push(StreamHostOutbound::Pane(StreamPaneFrame::PaneClose {
                    pane: pane.id.as_u32(),
                }));
            step.console_events.push(StreamConsoleEvent::PaneClosed {
                pane: pane.id,
                title: pane.title,
            });
        }
        step
    }

    /// Generate complete ordered reconnect-replay frames for every currently attached pane.
    pub fn replay_frames(&self) -> Vec<StreamPaneFrame> {
        let mut frames = Vec::with_capacity(self.panes_by_conn.len().saturating_mul(4));
        for pane in self.panes_by_conn.values() {
            frames.push(StreamPaneFrame::PaneOpen {
                pane: pane.id.as_u32(),
                title: pane.title.clone(),
                cols: pane.screen.cols,
                rows: pane.screen.rows,
            });
            frames.push(StreamPaneFrame::History {
                pane: pane.id.as_u32(),
                rows: pane.screen.history.clone(),
            });
            frames.push(StreamPaneFrame::Viewport {
                pane: pane.id.as_u32(),
                rows: pane.screen.viewport.clone(),
            });
            frames.push(StreamPaneFrame::Paused {
                pane: pane.id.as_u32(),
                paused: pane.paused,
            });
        }
        frames
    }

    /// Handle a host-entered chat line (supporting `/title <new title>`).
    pub fn send_chat(&mut self, text: &str) -> Result<StreamMuxStep, LiveError> {
        if self.closed {
            return Err(LiveError::InvalidState {
                expected: "open stream mux host",
                actual: "closed",
            });
        }
        let sanitized = sanitize_single_line_terminal(text);
        let trimmed = sanitized.trim();
        if trimmed.is_empty() {
            return Ok(StreamMuxStep::default());
        }
        if let Some(new_title) = trimmed.strip_prefix("/title ") {
            return self.set_title(new_title);
        }
        let redacted = self
            .redactor
            .redact_row(&truncate_utf8_chars(trimmed, STREAM_CHAT_TEXT_MAX_CHARS));
        Ok(StreamMuxStep {
            server_outbound: vec![StreamHostOutbound::Chat { text: redacted }],
            ..StreamMuxStep::default()
        })
    }

    /// Update the live channel title after validating length and redacting sensitive spans.
    pub fn set_title(&mut self, title: &str) -> Result<StreamMuxStep, LiveError> {
        if self.closed {
            return Err(LiveError::InvalidState {
                expected: "open stream mux host",
                actual: "closed",
            });
        }
        let sanitized = sanitize_single_line_terminal(title);
        let trimmed = sanitized.trim();
        if trimmed.is_empty() {
            return Ok(StreamMuxStep::default());
        }
        if trimmed.chars().count() > STREAM_TITLE_MAX_CHARS {
            return Err(LiveError::LimitExceeded {
                resource: "stream channel title characters",
                actual: trimmed.chars().count(),
                max: STREAM_TITLE_MAX_CHARS,
            });
        }
        let redacted = self.redactor.redact_row(trimmed);
        self.title.clone_from(&redacted);
        Ok(StreamMuxStep {
            server_outbound: vec![StreamHostOutbound::SetTitle {
                title: redacted.clone(),
            }],
            console_events: vec![StreamConsoleEvent::Title { title: redacted }],
            ..StreamMuxStep::default()
        })
    }

    /// Handle an upstream frame from the stream server.
    pub fn handle_server_frame(&mut self, frame: StreamServerToHost) -> StreamMuxStep {
        if self.closed {
            return StreamMuxStep::default();
        }
        let mut step = StreamMuxStep::default();
        match frame {
            StreamServerToHost::Welcome {
                proto,
                channel,
                url,
                user,
            } => {
                if proto != STREAM_WIRE_PROTO {
                    let message = format!(
                        "stream protocol mismatch (server {proto}, client {STREAM_WIRE_PROTO})"
                    );
                    step.console_events.push(StreamConsoleEvent::Error {
                        message: message.clone(),
                    });
                    let close_step = self.close(&message);
                    step.local_outbound.extend(close_step.local_outbound);
                    step.console_events.extend(close_step.console_events);
                    step.closed = true;
                    return step;
                }
                let safe_channel = self
                    .redactor
                    .redact_row(&sanitize_single_line_terminal(&channel));
                let safe_url = self
                    .redactor
                    .redact_row(&sanitize_single_line_terminal(&url));
                let safe_user = self
                    .redactor
                    .redact_row(&sanitize_single_line_terminal(&user));
                self.channel.clone_from(&safe_channel);
                self.viewer_url.clone_from(&safe_url);
                let welcome = self.session_welcome();
                self.broadcast_local(&mut step, &welcome);
                step.console_events.push(StreamConsoleEvent::Link {
                    state: StreamLinkState::Live,
                    detail: Some(safe_url),
                    channel: Some(safe_channel),
                    user: Some(safe_user),
                });
            }
            StreamServerToHost::Viewers { n } => {
                self.broadcast_local(&mut step, &StreamStreamerFrame::Viewers { n });
                if self.viewer_count != Some(n) {
                    self.viewer_count = Some(n);
                    step.console_events.push(StreamConsoleEvent::Viewers { n });
                }
            }
            StreamServerToHost::Chat { mut msg } => {
                let clean_name = sanitize_single_line_terminal(&msg.name);
                msg.name = self.redactor.redact_row(&truncate_utf8_chars(
                    &clean_name,
                    STREAM_CHAT_NAME_MAX_CHARS,
                ));
                let clean_text = sanitize_single_line_terminal(&msg.text);
                msg.text = self.redactor.redact_row(&truncate_utf8_chars(
                    &clean_text,
                    STREAM_CHAT_TEXT_MAX_CHARS,
                ));
                self.broadcast_local(&mut step, &StreamStreamerFrame::Chat { msg: msg.clone() });
                step.console_events.push(StreamConsoleEvent::Chat { msg });
            }
            StreamServerToHost::Error { message } => {
                let clean_message = self
                    .redactor
                    .redact_row(&sanitize_single_line_terminal(&message));
                step.console_events.push(StreamConsoleEvent::Error {
                    message: format!("stream server: {clean_message}"),
                });
            }
        }
        step
    }

    /// Gracefully close the host, broadcasting `bye` to every attached local connection.
    pub fn close(&mut self, reason: &str) -> StreamMuxStep {
        let mut step = StreamMuxStep::default();
        if self.closed {
            step.closed = true;
            return step;
        }
        self.closed = true;
        let safe_reason = self
            .redactor
            .redact_row(&sanitize_single_line_terminal(reason));
        let bye = StreamStreamerFrame::Bye {
            reason: safe_reason.clone(),
        };
        for &conn_id in self.panes_by_conn.keys() {
            step.local_outbound.push((conn_id, bye.clone()));
        }
        self.panes_by_conn.clear();
        step.console_events.push(StreamConsoleEvent::Link {
            state: StreamLinkState::Stopped,
            detail: Some(safe_reason),
            channel: None,
            user: None,
        });
        step.closed = true;
        step
    }

    fn session_welcome(&self) -> StreamStreamerFrame {
        StreamStreamerFrame::Welcome {
            proto: STREAM_LOCAL_PROTO,
            channel: self.channel.clone(),
            url: self.viewer_url.clone(),
        }
    }

    fn broadcast_local(&self, step: &mut StreamMuxStep, frame: &StreamStreamerFrame) {
        for &conn_id in self.panes_by_conn.keys() {
            step.local_outbound.push((conn_id, frame.clone()));
        }
    }
}

fn screen_frame_to_pane_wire(pane_id: MuxPaneId, frame: StreamFrame) -> StreamPaneFrame {
    let pane = pane_id.as_u32();
    match frame {
        StreamFrame::Resize { cols, rows } => StreamPaneFrame::Resize { pane, cols, rows },
        StreamFrame::History { rows } => StreamPaneFrame::History { pane, rows },
        StreamFrame::Viewport { rows } => StreamPaneFrame::Viewport { pane, rows },
        StreamFrame::Patch { ops, rows } => StreamPaneFrame::Patch { pane, ops, rows },
        StreamFrame::Reset => StreamPaneFrame::Reset { pane },
    }
}
