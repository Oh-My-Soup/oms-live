//! Frameless Bidi realtime voice protocol messages, strict fail-closed event parsing, and
//! UTF-8 character-safe context chunking (`RFC-0001 R16`; `RFC-0002 CS-34, CS-37`).

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{LiveError, live::audio_device::MAX_AUDIO_FRAME_SAMPLES};

/// Frameless Bidi model identifier used by Codex realtime live calls.
pub const LIVE_MODEL: &str = "gpt-live-1.1-codex";

/// Maximum UTF-8 byte length accepted by each live context append chunk.
pub const LIVE_CONTEXT_CHUNK_BYTES: usize = 500;

/// Maximum JSON wire size (`1 MiB`) accepted by [`parse_live_protocol_event`] prior to parsing
/// (`CS-37`).
pub const MAX_LIVE_EVENT_BYTES: usize = 1024 * 1024;

/// Maximum earlier conversation turns accepted as `initial_items` when seeding a live call.
pub const MAX_LIVE_INITIAL_ITEMS: usize = 128;

/// Semantic channel selected for appended Frameless Bidi context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveContextChannel {
    /// Text intended to be spoken aloud to the user.
    Speakable,
    /// Background commentary informing the realtime model without direct speech.
    Commentary,
}

/// Speaker role in a realtime voice conversation turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveTurnRole {
    /// Human operator speaking into the microphone.
    User,
    /// Realtime voice assistant speaking back.
    Assistant,
}

/// Text content item carried in Frameless Bidi context appends and delegations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveInputTextContent {
    /// Wire item discriminator (`"input_text"`).
    #[serde(rename = "type")]
    pub item_type: String,
    /// UTF-8 text payload.
    pub text: String,
}

impl LiveInputTextContent {
    /// Construct a canonical `input_text` content item.
    pub fn input_text(text: impl Into<String>) -> Self {
        Self {
            item_type: "input_text".to_owned(),
            text: text.into(),
        }
    }
}

/// Single content element of a [`LiveInitialItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveInitialItemContent {
    /// Wire content type (`"input_text"` for user turns, `"output_text"` for assistant turns).
    #[serde(rename = "type")]
    pub content_type: String,
    /// Turn text.
    pub text: String,
}

/// Earlier conversation message seeding a live call (`initial_items`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveInitialItem {
    /// Wire item discriminator (`"message"`).
    #[serde(rename = "type")]
    pub item_type: String,
    /// Speaker role.
    pub role: LiveTurnRole,
    /// Message content parts.
    pub content: Vec<LiveInitialItemContent>,
}

/// Optional session parameters beyond instructions when opening a live call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveSessionOptions {
    /// Voice identifier; `None` defers to the account default.
    pub voice: Option<String>,
    /// Earlier conversation items seeding the live session.
    pub initial_items: Vec<LiveInitialItem>,
}

/// Audio output configuration embedded in a live session payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAudioConfig {
    /// Output audio voice settings.
    pub output: LiveAudioOutputConfig,
}

/// Voice selection embedded inside [`LiveAudioConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAudioOutputConfig {
    /// Voice identifier.
    pub voice: String,
}

/// Delegation routing declaration (`{ "type": "client" }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveDelegationConfig {
    /// Always `"client"` so delegations route to the host coding agent.
    #[serde(rename = "type")]
    pub delegation_type: String,
}

impl Default for LiveDelegationConfig {
    fn default() -> Self {
        Self {
            delegation_type: "client".to_owned(),
        }
    }
}

/// Session configuration posted alongside the SDP offer when opening a Codex live call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSessionPayload {
    /// Realtime model identifier (`LIVE_MODEL`).
    pub model: String,
    /// System instructions for the realtime voice layer.
    pub instructions: String,
    /// Optional output voice selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<LiveAudioConfig>,
    /// Client delegation configuration.
    pub delegation: LiveDelegationConfig,
    /// Optional earlier conversation turns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_items: Option<Vec<LiveInitialItem>>,
}

/// Session configuration sent via `session.update` once a custom realtime endpoint opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSessionUpdate {
    /// Always `"realtime"`.
    #[serde(rename = "type")]
    pub session_type: String,
    /// System instructions for the realtime voice layer.
    pub instructions: String,
    /// Optional output voice selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<LiveAudioConfig>,
    /// Client delegation configuration.
    pub delegation: LiveDelegationConfig,
    /// Optional earlier conversation turns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_items: Option<Vec<LiveInitialItem>>,
}

/// Structured non-privileged control actions a realtime voice server may request.
///
/// By construction (`RFC-0001 R16`), this enum contains ZERO approval, capability-grant, or
/// policy-override variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LiveControlAction {
    /// Request cancellation of the active agent turn.
    Abort {
        /// Optional human-readable cancellation reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Deliver an untrusted steering message to the active agent turn.
    Steer {
        /// Steering text.
        text: String,
    },
    /// Queue an untrusted follow-up user message.
    FollowUp {
        /// Follow-up text.
        text: String,
    },
    /// Inspect read-only status of the active agent turn.
    Status,
}

/// Messages sent by the client over the Frameless Bidi sideband/data channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum LiveClientMessage {
    /// Configure a custom realtime endpoint once connected.
    #[serde(rename = "session.update")]
    SessionUpdate {
        /// Session configuration object.
        session: LiveSessionUpdate,
    },
    /// Append agent context tied to a server-created delegation item.
    #[serde(rename = "delegation.context.append")]
    DelegationContextAppend {
        /// Delegation item identifier to answer.
        delegation_item_id: String,
        /// Optional target context channel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<LiveContextChannel>,
        /// Text content items.
        content: Vec<LiveInputTextContent>,
    },
    /// Append general context outside a specific delegation.
    #[serde(rename = "session.context.append")]
    SessionContextAppend {
        /// Optional target context channel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<LiveContextChannel>,
        /// Text content items.
        content: Vec<LiveInputTextContent>,
    },
    /// Replaceable live-state summary for custom endpoints.
    #[serde(rename = "session.state.update")]
    SessionStateUpdate {
        /// Compact live-state description.
        state: String,
    },
    /// Structured result answering a server-requested [`LiveControlAction`].
    #[serde(rename = "control.result")]
    ControlResult {
        /// Correlating call identifier from `control.requested`.
        call_id: String,
        /// Compact result summary.
        output: String,
    },
    /// Direct-to-TTS utterance request bypassing thinker re-generation.
    #[serde(rename = "response.speak")]
    ResponseSpeak {
        /// Text to vocalize.
        text: String,
        /// Optional correlating delegation item identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegation_item_id: Option<String>,
    },
    /// Request graceful session teardown and final usage emission.
    #[serde(rename = "session.close")]
    SessionClose,
}

/// Provider-reported cumulative billable duration for one live media session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveUsage {
    /// Total billable duration in whole seconds.
    pub seconds: u64,
    /// Optional active speech duration in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_seconds: Option<u64>,
    /// Optional muted/paused duration in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_seconds: Option<u64>,
}

/// Parsed inbound Frameless Bidi realtime server event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveProtocolEvent {
    /// Realtime session established.
    SessionStarted {
        /// Server-assigned session identifier.
        session_id: String,
        /// Optional echoed instructions.
        instructions: Option<String>,
    },
    /// Realtime session configuration acknowledged.
    SessionUpdated {
        /// Server-assigned session identifier.
        session_id: String,
        /// Optional echoed instructions.
        instructions: Option<String>,
    },
    /// Periodic cumulative usage report.
    SessionUsageUpdated {
        /// Cumulative billable duration.
        usage: LiveUsage,
    },
    /// Graceful session termination with final usage report.
    SessionClosed {
        /// Final billable duration.
        usage: LiveUsage,
    },
    /// Incremental base64-encoded assistant audio chunk.
    OutputAudioDelta {
        /// Base64 audio payload.
        audio_base64: String,
    },
    /// Incremental user speech transcript chunk (untrusted voice input).
    InputTranscriptAdded {
        /// Transcript text delta.
        text: String,
    },
    /// Incremental assistant speech transcript chunk.
    OutputTranscriptAdded {
        /// Transcript text delta.
        text: String,
    },
    /// Finalized conversational turn transcript.
    TurnDone {
        /// Speaker role.
        role: LiveTurnRole,
        /// Final turn transcript.
        transcript: String,
    },
    /// Server delegated a user request to the host coding agent (untrusted input).
    DelegationCreated {
        /// Server-assigned delegation item identifier.
        id: String,
        /// Delegation text content parts.
        content: Vec<LiveInputTextContent>,
    },
    /// Server requested a bounded non-privileged control action (`abort`, `steer`, `follow_up`,
    /// `status`). Privileged approval/grant actions are rejected fail-closed before this variant
    /// can ever be constructed (`RFC-0001 R16`).
    ControlRequested {
        /// Correlating call identifier.
        call_id: String,
        /// Validated non-privileged control action.
        control: LiveControlAction,
    },
    /// Assistant speech was interrupted by the user.
    TurnInterrupted {
        /// Portion heard before interruption.
        heard_text: String,
        /// Optional full unsaid text.
        full_text: Option<String>,
    },
    /// Server-side protocol error event.
    Error {
        /// Error message text.
        message: String,
    },
    /// Forward-compatible unknown wire event type.
    Unknown {
        /// Raw wire event `type` field.
        wire_type: String,
    },
}

/// Privileged approval keywords that are unconditionally refused if received as a live control
/// action (`RFC-0001 R16`).
const FORBIDDEN_APPROVAL_ACTION_TOKENS: &[&str] = &[
    "approve",
    "approval",
    "grant",
    "authorize",
    "bypass",
    "confirm",
    "consent",
    "escalate",
    "permit",
    "allow_tool",
    "approve_once",
    "approve_for_scope",
    "respond_host_ui",
];

/// Return `true` when `action` attempts to invoke an approval or authorization control verb.
pub(crate) fn is_approval_bypass_action(action: &str) -> bool {
    let lower = action.trim().to_ascii_lowercase();
    FORBIDDEN_APPROVAL_ACTION_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

/// Parse an untrusted JSON Frameless Bidi server event with pre-parse byte cap (`CS-34`, `CS-37`)
/// and fail-closed approval-bypass rejection (`RFC-0001 R16`).
pub fn parse_live_protocol_event(raw_json: &[u8]) -> Result<LiveProtocolEvent, LiveError> {
    if raw_json.len() > MAX_LIVE_EVENT_BYTES {
        return Err(LiveError::FrameTooLarge {
            actual: raw_json.len(),
            max: MAX_LIVE_EVENT_BYTES,
        });
    }
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|err| LiveError::MalformedProtocol(err.to_string()))?;
    let Some(obj) = value.as_object() else {
        return Err(LiveError::MalformedProtocol(
            "live protocol event must be a JSON object".to_owned(),
        ));
    };
    let Some(event_type) = obj.get("type").and_then(Value::as_str) else {
        return Err(LiveError::MalformedProtocol(
            "live protocol event missing string `type` field".to_owned(),
        ));
    };

    match event_type {
        "session.started" => parse_session_event(obj, false),
        "session.updated" => parse_session_event(obj, true),
        "session.usage.updated" => Ok(LiveProtocolEvent::SessionUsageUpdated {
            usage: parse_usage_field(obj)?,
        }),
        "session.closed" => Ok(LiveProtocolEvent::SessionClosed {
            usage: parse_usage_field(obj)?,
        }),
        "output_audio.delta" => {
            let audio = obj.get("audio").and_then(Value::as_str).ok_or_else(|| {
                LiveError::MalformedProtocol(
                    "output_audio.delta missing string `audio` field".to_owned(),
                )
            })?;
            Ok(LiveProtocolEvent::OutputAudioDelta {
                audio_base64: audio.to_owned(),
            })
        }
        "input_transcript.added" => Ok(LiveProtocolEvent::InputTranscriptAdded {
            text: parse_transcript_item_text(obj)?,
        }),
        "output_transcript.added" => Ok(LiveProtocolEvent::OutputTranscriptAdded {
            text: parse_transcript_item_text(obj)?,
        }),
        "turn.done" => parse_turn_done_event(obj),
        "delegation.created" => parse_delegation_created_event(obj),
        "control.requested" => parse_control_requested_event(obj),
        "turn.interrupted" => parse_turn_interrupted_event(obj),
        "error" => parse_error_event(obj),
        other => {
            if is_approval_bypass_action(other) {
                return Err(LiveError::ApprovalBypassRejected {
                    action: other.to_owned(),
                });
            }
            Ok(LiveProtocolEvent::Unknown {
                wire_type: other.to_owned(),
            })
        }
    }
}

fn parse_session_event(
    obj: &serde_json::Map<String, Value>,
    updated: bool,
) -> Result<LiveProtocolEvent, LiveError> {
    let session = obj
        .get("session")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            LiveError::MalformedProtocol("session event missing `session` object".to_owned())
        })?;
    let id = session
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LiveError::MalformedProtocol("session event missing `session.id`".to_owned())
        })?
        .to_owned();
    let instructions = session
        .get("instructions")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if updated {
        Ok(LiveProtocolEvent::SessionUpdated {
            session_id: id,
            instructions,
        })
    } else {
        Ok(LiveProtocolEvent::SessionStarted {
            session_id: id,
            instructions,
        })
    }
}

fn parse_usage_field(obj: &serde_json::Map<String, Value>) -> Result<LiveUsage, LiveError> {
    let usage = obj.get("usage").and_then(Value::as_object).ok_or_else(|| {
        LiveError::MalformedProtocol("usage event missing `usage` object".to_owned())
    })?;
    let seconds = usage
        .get("seconds")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            LiveError::MalformedProtocol(
                "usage object missing non-negative integer `seconds`".to_owned(),
            )
        })?;
    let active_seconds = match usage.get("active_seconds") {
        None | Some(Value::Null) => None,
        Some(val) => Some(val.as_u64().ok_or_else(|| {
            LiveError::MalformedProtocol(
                "usage `active_seconds` must be a non-negative integer".to_owned(),
            )
        })?),
    };
    let paused_seconds = match usage.get("paused_seconds") {
        None | Some(Value::Null) => None,
        Some(val) => Some(val.as_u64().ok_or_else(|| {
            LiveError::MalformedProtocol(
                "usage `paused_seconds` must be a non-negative integer".to_owned(),
            )
        })?),
    };
    Ok(LiveUsage {
        seconds,
        active_seconds,
        paused_seconds,
    })
}

fn parse_transcript_item_text(obj: &serde_json::Map<String, Value>) -> Result<String, LiveError> {
    obj.get("item")
        .and_then(Value::as_object)
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            LiveError::MalformedProtocol("transcript event missing `item.text`".to_owned())
        })
}

fn parse_turn_done_event(
    obj: &serde_json::Map<String, Value>,
) -> Result<LiveProtocolEvent, LiveError> {
    let turn = obj.get("turn").and_then(Value::as_object).ok_or_else(|| {
        LiveError::MalformedProtocol("turn.done event missing `turn` object".to_owned())
    })?;
    let role = match turn.get("role").and_then(Value::as_str) {
        Some("user") => LiveTurnRole::User,
        Some("assistant") => LiveTurnRole::Assistant,
        _ => {
            return Err(LiveError::MalformedProtocol(
                "turn.done has unsupported `turn.role`".to_owned(),
            ));
        }
    };
    let transcript = turn
        .get("transcript")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LiveError::MalformedProtocol("turn.done missing `turn.transcript`".to_owned())
        })?
        .to_owned();
    Ok(LiveProtocolEvent::TurnDone { role, transcript })
}

fn parse_delegation_created_event(
    obj: &serde_json::Map<String, Value>,
) -> Result<LiveProtocolEvent, LiveError> {
    let item = obj.get("item").and_then(Value::as_object).ok_or_else(|| {
        LiveError::MalformedProtocol("delegation.created missing `item` object".to_owned())
    })?;
    if item.get("type").and_then(Value::as_str) != Some("delegation")
        || item.get("target").and_then(Value::as_str) != Some("client")
    {
        return Err(LiveError::MalformedProtocol(
            "delegation.created requires type=delegation and target=client".to_owned(),
        ));
    }
    let id = item
        .get("id")
        .and_then(Value::as_str)
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| {
            LiveError::MalformedProtocol(
                "delegation.created missing non-empty `item.id`".to_owned(),
            )
        })?
        .to_owned();
    let content_arr = item
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            LiveError::MalformedProtocol(
                "delegation.created missing `item.content` array".to_owned(),
            )
        })?;
    let mut content = Vec::new();
    for entry in content_arr {
        if let Some(entry_obj) = entry.as_object() {
            if entry_obj.get("type").and_then(Value::as_str) == Some("input_text") {
                if let Some(text) = entry_obj.get("text").and_then(Value::as_str) {
                    content.push(LiveInputTextContent::input_text(text));
                }
            }
        }
    }
    Ok(LiveProtocolEvent::DelegationCreated { id, content })
}

fn parse_control_requested_event(
    obj: &serde_json::Map<String, Value>,
) -> Result<LiveProtocolEvent, LiveError> {
    let call_id = obj
        .get("call_id")
        .and_then(Value::as_str)
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| {
            LiveError::MalformedProtocol("control.requested missing non-empty `call_id`".to_owned())
        })?
        .to_owned();
    let action = obj.get("action").and_then(Value::as_str).ok_or_else(|| {
        LiveError::MalformedProtocol("control.requested missing string `action`".to_owned())
    })?;

    if is_approval_bypass_action(action) {
        return Err(LiveError::ApprovalBypassRejected {
            action: action.to_owned(),
        });
    }

    let control = match action {
        "abort" => {
            let reason = obj
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .map(ToOwned::to_owned);
            LiveControlAction::Abort { reason }
        }
        "steer" => {
            let text = obj
                .get("text")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .ok_or_else(|| {
                    LiveError::MalformedProtocol(
                        "control.requested steer missing non-empty `text`".to_owned(),
                    )
                })?
                .to_owned();
            LiveControlAction::Steer { text }
        }
        "follow_up" => {
            let text = obj
                .get("text")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .ok_or_else(|| {
                    LiveError::MalformedProtocol(
                        "control.requested follow_up missing non-empty `text`".to_owned(),
                    )
                })?
                .to_owned();
            LiveControlAction::FollowUp { text }
        }
        "status" => LiveControlAction::Status,
        other => {
            return Err(LiveError::MalformedProtocol(format!(
                "unsupported control.requested action `{other}`"
            )));
        }
    };

    Ok(LiveProtocolEvent::ControlRequested { call_id, control })
}

fn parse_turn_interrupted_event(
    obj: &serde_json::Map<String, Value>,
) -> Result<LiveProtocolEvent, LiveError> {
    let heard_text = obj
        .get("heard_text")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LiveError::MalformedProtocol("turn.interrupted missing `heard_text`".to_owned())
        })?
        .to_owned();
    let full_text = obj
        .get("full_text")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Ok(LiveProtocolEvent::TurnInterrupted {
        heard_text,
        full_text,
    })
}

fn parse_error_event(obj: &serde_json::Map<String, Value>) -> Result<LiveProtocolEvent, LiveError> {
    if let Some(msg) = obj.get("message").and_then(Value::as_str) {
        return Ok(LiveProtocolEvent::Error {
            message: msg.to_owned(),
        });
    }
    if let Some(err_val) = obj.get("error") {
        if let Some(msg) = err_val
            .as_object()
            .and_then(|err_obj| err_obj.get("message"))
            .and_then(Value::as_str)
        {
            return Ok(LiveProtocolEvent::Error {
                message: msg.to_owned(),
            });
        }
        if let Some(msg) = err_val.as_str() {
            return Ok(LiveProtocolEvent::Error {
                message: msg.to_owned(),
            });
        }
        return Ok(LiveProtocolEvent::Error {
            message: err_val.to_string(),
        });
    }
    Err(LiveError::MalformedProtocol(
        "error event missing `message` or `error` field".to_owned(),
    ))
}

/// Build bounded seed items for earlier conversation turns (oldest first).
pub fn build_live_initial_items(
    turns: &[(LiveTurnRole, String)],
) -> Result<Vec<LiveInitialItem>, LiveError> {
    if turns.len() > MAX_LIVE_INITIAL_ITEMS {
        return Err(LiveError::LimitExceeded {
            resource: "live initial items",
            actual: turns.len(),
            max: MAX_LIVE_INITIAL_ITEMS,
        });
    }
    Ok(turns
        .iter()
        .map(|(role, text)| LiveInitialItem {
            item_type: "message".to_owned(),
            role: *role,
            content: vec![LiveInitialItemContent {
                content_type: match role {
                    LiveTurnRole::User => "input_text".to_owned(),
                    LiveTurnRole::Assistant => "output_text".to_owned(),
                },
                text: text.clone(),
            }],
        })
        .collect())
}

/// Build the Codex realtime session payload posted alongside an SDP offer.
pub fn build_live_session_payload(
    instructions: impl Into<String>,
    options: LiveSessionOptions,
) -> LiveSessionPayload {
    LiveSessionPayload {
        model: LIVE_MODEL.to_owned(),
        instructions: instructions.into(),
        audio: options.voice.map(|voice| LiveAudioConfig {
            output: LiveAudioOutputConfig { voice },
        }),
        delegation: LiveDelegationConfig::default(),
        initial_items: (!options.initial_items.is_empty()).then_some(options.initial_items),
    }
}

/// Build the `session.update` message sent when configuring a custom realtime endpoint.
pub fn build_live_session_update(
    instructions: impl Into<String>,
    options: LiveSessionOptions,
) -> LiveClientMessage {
    LiveClientMessage::SessionUpdate {
        session: LiveSessionUpdate {
            session_type: "realtime".to_owned(),
            instructions: instructions.into(),
            audio: options.voice.map(|voice| LiveAudioConfig {
                output: LiveAudioOutputConfig { voice },
            }),
            delegation: LiveDelegationConfig::default(),
            initial_items: (!options.initial_items.is_empty()).then_some(options.initial_items),
        },
    }
}

/// Build a context append associated with a server-created delegation.
pub fn build_delegation_context_append(
    delegation_item_id: impl Into<String>,
    text: impl Into<String>,
    channel: Option<LiveContextChannel>,
) -> LiveClientMessage {
    LiveClientMessage::DelegationContextAppend {
        delegation_item_id: delegation_item_id.into(),
        channel,
        content: vec![LiveInputTextContent::input_text(text)],
    }
}

/// Build a session-level context append outside a specific delegation.
pub fn build_session_context_append(
    text: impl Into<String>,
    channel: Option<LiveContextChannel>,
) -> LiveClientMessage {
    LiveClientMessage::SessionContextAppend {
        channel,
        content: vec![LiveInputTextContent::input_text(text)],
    }
}

/// Build a replaceable live-state update message for custom endpoints.
pub fn build_session_state_update(state: impl Into<String>) -> LiveClientMessage {
    LiveClientMessage::SessionStateUpdate {
        state: state.into(),
    }
}

/// Build the structured result answering a server-requested control action.
pub fn build_control_result(
    call_id: impl Into<String>,
    output: impl Into<String>,
) -> LiveClientMessage {
    LiveClientMessage::ControlResult {
        call_id: call_id.into(),
        output: output.into(),
    }
}

/// Build a direct-to-TTS utterance request for custom endpoints.
pub fn build_response_speak(
    text: impl Into<String>,
    delegation_item_id: Option<String>,
) -> LiveClientMessage {
    LiveClientMessage::ResponseSpeak {
        text: text.into(),
        delegation_item_id,
    }
}

/// Build the graceful live session close message.
pub fn build_session_close() -> LiveClientMessage {
    LiveClientMessage::SessionClose
}

/// Split UTF-8 text into character-safe chunks of at most [`LIVE_CONTEXT_CHUNK_BYTES`] bytes.
pub fn chunk_live_context(text: &str) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut current_bytes = 0usize;

    for ch in text.chars() {
        let ch_bytes = ch.len_utf8();
        if current_bytes.saturating_add(ch_bytes) > LIVE_CONTEXT_CHUNK_BYTES && !current.is_empty()
        {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.push(ch);
        current_bytes = current_bytes.saturating_add(ch_bytes);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// Decode a base64-encoded little-endian PCM16 [`LiveProtocolEvent::OutputAudioDelta`] payload
/// into normalized mono Float32 samples in `[-1.0, 1.0]`, checking pre-allocation bounds (`CS-37`).
pub fn decode_output_audio_pcm16_base64(audio_base64: &str) -> Result<Vec<f32>, LiveError> {
    let max_pcm_bytes = MAX_AUDIO_FRAME_SAMPLES.saturating_mul(2);
    // Base64 expands 3 bytes into 4 chars; check encoded length before allocating decode buffer.
    let max_b64_len = (max_pcm_bytes.saturating_mul(4) / 3).saturating_add(4);
    if audio_base64.len() > max_b64_len {
        return Err(LiveError::LimitExceeded {
            resource: "output audio delta base64 bytes",
            actual: audio_base64.len(),
            max: max_b64_len,
        });
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(audio_base64)
        .map_err(|err| {
            LiveError::MalformedProtocol(format!("invalid output audio base64: {err}"))
        })?;
    if !raw.len().is_multiple_of(2) {
        return Err(LiveError::MalformedProtocol(
            "output audio PCM16 payload must have an even byte length".to_owned(),
        ));
    }
    let sample_count = raw.len() / 2;
    if sample_count > MAX_AUDIO_FRAME_SAMPLES {
        return Err(LiveError::LimitExceeded {
            resource: "output audio delta samples",
            actual: sample_count,
            max: MAX_AUDIO_FRAME_SAMPLES,
        });
    }
    let mut samples = Vec::with_capacity(sample_count);
    for &[lo, hi] in raw.as_chunks::<2>().0 {
        let sample = i16::from_le_bytes([lo, hi]);
        samples.push(f32::from(sample) / 32_768.0);
    }
    Ok(samples)
}
