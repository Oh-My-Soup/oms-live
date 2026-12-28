//! Realtime voice session controller coordinating [`LiveTransportPort`], [`AudioDevicePort`],
//! transcripts, delegations, and agent turns under strict approval isolation (`RFC-0001 R16`).
//!
//! # Security Invariant (`RFC-0001 R16`)
//! [`LiveVoiceController`] holds NO reference to [`oms_sdk::TrustedApprovalChannel`] and cannot
//! construct or resolve [`oms_contracts::ApprovalDecision`] or [`oms_contracts::HostUiResponse`].
//! Every voice transcript, delegation, and non-privileged control request maps strictly to
//! untrusted [`EngineCommand`] actions (`SubmitUserMessage`, `SteerTurn`, `CancelTurn`) or
//! read-only status inspection. Any attempt to submit an approval/grant action through voice
//! channels is refused fail-closed with [`LiveError::ApprovalBypassRejected`].

use std::{collections::VecDeque, sync::Arc};

use oms_contracts::{EngineCommand, RunId, SessionId};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{
    LiveError,
    live::{
        audio_device::{AudioDevicePort, AudioLevels, DEFAULT_AUDIO_SAMPLE_RATE_HZ, LiveRoute},
        protocol::{
            LiveContextChannel, LiveControlAction, LiveProtocolEvent, LiveTurnRole, LiveUsage,
            build_control_result, build_delegation_context_append, build_live_initial_items,
            build_response_speak, build_session_context_append, build_session_state_update,
            chunk_live_context, is_approval_bypass_action,
        },
        transport::{LiveEndpointConfig, LiveTransportConnectRequest, LiveTransportPort},
        usage::{LiveUsageEstimate, LiveUsageEstimator},
    },
    scrub::scrub_http_error_body,
};

/// Maximum finished voice turns retained in memory for route-switch reconnect seeding (`CS-37`).
pub const MAX_LIVE_CALL_TURNS: usize = 64;

/// Maximum in-flight delegations awaiting final answers before new delegations fail closed (`CS-37`).
pub const MAX_LIVE_PENDING_DELEGATIONS: usize = 32;

/// Maximum UTF-8 bytes accumulated in a single live voice transcript or delegation (`64 KiB`, `CS-37`).
pub const MAX_LIVE_TRANSCRIPT_BYTES: usize = 64 * 1024;

/// Maximum characters preserved per prior turn when reseeding after a route switch.
const RECONNECT_TURN_MAX_CHARS: usize = 600;

/// Connection and activity state of a [`LiveVoiceController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveVoiceState {
    /// Controller created but not yet started.
    Idle,
    /// Establishing audio route and realtime transport signaling.
    Connecting,
    /// Connected and listening for microphone input.
    Listening,
    /// Assistant audio output is actively playing.
    Speaking,
    /// Coding agent is processing one or more delegated voice requests.
    Thinking,
    /// Microphone capture is muted while output remains connected.
    Muted,
    /// Reconnecting media onto a new [`LiveRoute`].
    SwitchingRoute,
    /// Session stopped cleanly.
    Stopped,
    /// Session terminated due to an unrecoverable error.
    Error,
}

/// Explicit untrusted provenance tag attached to every voice-originated transcript or command
/// (`RFC-0001 R16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceInputOrigin {
    /// Streaming or final ASR transcript of spoken audio (never trusted for approvals).
    UntrustedVoiceTranscript,
    /// Realtime model delegation targeting the coding agent (never trusted for approvals).
    UntrustedVoiceDelegation,
    /// Realtime model control directive (`abort`, `steer`, `follow_up`, `status`).
    UntrustedVoiceControl,
}

/// Incremental or finalized conversational voice transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceTranscript {
    /// Speaker role.
    pub role: LiveTurnRole,
    /// Spoken text captured so far.
    pub text: String,
    /// Monotonic role-local turn number for coalescing streaming updates.
    pub turn: u64,
    /// Whether this transcript is finalized (`turn.done`).
    pub is_final: bool,
    /// Provenance marker asserting this input is untrusted for approval decisions (`R16`).
    pub origin: VoiceInputOrigin,
}

/// Host command produced by [`LiveVoiceController`] in response to voice delegations or control
/// requests.
///
/// By type construction (`RFC-0001 R16`), this enum can NEVER represent an approval decision or
/// host UI approval reply — every variant requires normal host coordinator authorization and
/// local operator approval over `TrustedApprovalChannel` for privileged tool calls.
#[derive(Debug, Clone, PartialEq)]
pub enum VoiceSessionCommand {
    /// Submit an untrusted user message to the session coordinator (`SubmitUserMessage`).
    SubmitUntrustedMessage {
        /// Optional server delegation item identifier to correlate the answer.
        delegation_id: Option<String>,
        /// Optional control call identifier when triggered by `follow_up`.
        control_call_id: Option<String>,
        /// Provenance confirming untrusted voice origin.
        origin: VoiceInputOrigin,
        /// Strictly non-approval [`EngineCommand::SubmitUserMessage`].
        command: EngineCommand,
    },
    /// Deliver an untrusted steering directive to an active run (`SteerTurn`).
    SteerUntrustedTurn {
        /// Correlating control call identifier.
        control_call_id: String,
        /// Provenance confirming untrusted voice origin.
        origin: VoiceInputOrigin,
        /// Strictly non-approval [`EngineCommand::SteerTurn`].
        command: EngineCommand,
    },
    /// Request cancellation of the active agent run (`CancelTurn`).
    CancelUntrustedTurn {
        /// Correlating control call identifier.
        control_call_id: String,
        /// Provenance confirming untrusted voice origin.
        origin: VoiceInputOrigin,
        /// Strictly non-approval [`EngineCommand::CancelTurn`].
        command: EngineCommand,
    },
    /// Read-only status query requested by the realtime voice layer.
    QueryStatus {
        /// Correlating control call identifier.
        control_call_id: String,
        /// Provenance confirming untrusted voice origin.
        origin: VoiceInputOrigin,
    },
}

/// Configuration for initializing a [`LiveVoiceController`].
#[derive(Debug, Clone)]
pub struct LiveVoiceControllerConfig {
    /// Typed OMS session identifier (`CS-27`).
    pub session_id: SessionId,
    /// Currently active run identifier, updated as turns start and finish.
    pub active_run_id: Option<RunId>,
    /// Validated realtime endpoint with opaque [`oms_contracts::SecretHandleId`].
    pub endpoint: LiveEndpointConfig,
    /// Rendered realtime voice system instructions.
    pub instructions: String,
    /// Optional requested voice identifier or display label.
    pub voice: Option<String>,
    /// Initial media route (host devices or remote viewer).
    pub route: LiveRoute,
    /// PCM sample rate in Hz (defaults to [`DEFAULT_AUDIO_SAMPLE_RATE_HZ`]).
    pub sample_rate_hz: u32,
    /// Earlier session conversation turns used to seed `initial_items`.
    pub prior_history: Vec<(LiveTurnRole, String)>,
    /// Optional caller-owned SDP offer (when set, host audio devices are not opened).
    pub sdp_offer: Option<String>,
    /// Duration budget estimator.
    pub usage_estimator: LiveUsageEstimator,
}

impl LiveVoiceControllerConfig {
    /// Construct a default configuration targeting the default host audio route at 48 kHz.
    pub fn new(
        session_id: SessionId,
        endpoint: LiveEndpointConfig,
        instructions: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            active_run_id: None,
            endpoint,
            instructions: instructions.into(),
            voice: None,
            route: LiveRoute::Host {
                input_device: None,
                output_device: None,
            },
            sample_rate_hz: DEFAULT_AUDIO_SAMPLE_RATE_HZ,
            prior_history: Vec::new(),
            sdp_offer: None,
            usage_estimator: LiveUsageEstimator::codex_default(),
        }
    }
}

/// Coordinates realtime voice transport, audio device routing, transcript buffering, and
/// R16-isolated agent delegation.
pub struct LiveVoiceController {
    config: LiveVoiceControllerConfig,
    transport: Arc<dyn LiveTransportPort>,
    audio: Arc<dyn AudioDevicePort>,
    state: LiveVoiceState,
    muted: bool,
    audio_open: bool,
    call_id: Option<String>,
    sdp_answer: Option<String>,
    selected_voice: Option<String>,
    event_rx: Option<mpsc::Receiver<LiveProtocolEvent>>,
    pending_delegations: VecDeque<String>,
    call_turns: VecDeque<(LiveTurnRole, String)>,
    user_transcript_buf: String,
    assistant_transcript_buf: String,
    user_turn_seq: u64,
    assistant_turn_seq: u64,
    latest_transcript: Option<VoiceTranscript>,
    latest_usage: Option<LiveUsage>,
    last_live_state_sent: String,
}

impl LiveVoiceController {
    /// Construct a new [`LiveVoiceController`] in [`LiveVoiceState::Idle`].
    pub fn new(
        config: LiveVoiceControllerConfig,
        transport: Arc<dyn LiveTransportPort>,
        audio: Arc<dyn AudioDevicePort>,
    ) -> Self {
        Self {
            config,
            transport,
            audio,
            state: LiveVoiceState::Idle,
            muted: false,
            audio_open: false,
            call_id: None,
            sdp_answer: None,
            selected_voice: None,
            event_rx: None,
            pending_delegations: VecDeque::new(),
            call_turns: VecDeque::new(),
            user_transcript_buf: String::new(),
            assistant_transcript_buf: String::new(),
            user_turn_seq: 0,
            assistant_turn_seq: 0,
            latest_transcript: None,
            latest_usage: None,
            last_live_state_sent: String::new(),
        }
    }

    /// Current session lifecycle and activity state.
    pub fn state(&self) -> LiveVoiceState {
        self.state
    }

    /// Whether microphone input is currently muted.
    pub fn is_muted(&self) -> bool {
        self.muted
    }

    /// Active media route.
    pub fn route(&self) -> &LiveRoute {
        &self.config.route
    }

    /// Active call identifier once connected.
    pub fn call_id(&self) -> Option<&str> {
        self.call_id.as_deref()
    }

    /// SDP answer returned by signaling when a caller-owned `sdp_offer` was provided.
    pub fn sdp_answer(&self) -> Option<&str> {
        self.sdp_answer.as_deref()
    }

    /// Resolved voice identifier in use once connected.
    pub fn selected_voice(&self) -> Option<&str> {
        self.selected_voice.as_deref()
    }

    /// Most recent incremental or final transcript.
    pub fn latest_transcript(&self) -> Option<&VoiceTranscript> {
        self.latest_transcript.as_ref()
    }

    /// Number of in-flight delegations awaiting final answers.
    pub fn pending_delegation_count(&self) -> usize {
        self.pending_delegations.len()
    }

    /// Update the active [`RunId`] so `steer` and `abort` control requests target the right run.
    pub fn set_active_run(&mut self, run_id: Option<RunId>) {
        self.config.active_run_id = run_id;
    }

    /// Establish audio routing (unless caller-owned `sdp_offer` is set) and realtime transport.
    pub async fn start(&mut self) -> Result<Option<String>, LiveError> {
        if self.state != LiveVoiceState::Idle {
            return Err(LiveError::InvalidState {
                expected: "idle",
                actual: state_label(self.state),
            });
        }
        let initial_items = build_live_initial_items(&self.config.prior_history)?;
        self.state = LiveVoiceState::Connecting;

        if self.config.sdp_offer.is_none() {
            if let Err(err) = self.open_audio().await {
                self.state = LiveVoiceState::Error;
                return Err(err);
            }
        }

        let request = LiveTransportConnectRequest {
            session_id: self.config.session_id,
            endpoint: self.config.endpoint.clone(),
            instructions: self.config.instructions.clone(),
            voice: self.config.voice.clone(),
            initial_items,
            sdp_offer: self.config.sdp_offer.clone(),
        };

        let conn = match self.transport.connect(request).await {
            Ok(conn) => conn,
            Err(err) => {
                self.state = LiveVoiceState::Error;
                return Err(with_cleanup(err, self.close_audio().await));
            }
        };

        self.call_id = Some(conn.call_id);
        self.sdp_answer.clone_from(&conn.sdp_answer);
        self.selected_voice = Some(conn.selected_voice);
        self.event_rx = Some(conn.event_rx);
        self.refresh_audio_state(false);
        Ok(self.sdp_answer.clone())
    }

    /// Toggle microphone mute across both the audio device port and the realtime transport.
    pub async fn toggle_mute(&mut self) -> Result<bool, LiveError> {
        if matches!(
            self.state,
            LiveVoiceState::Idle | LiveVoiceState::Stopped | LiveVoiceState::Error
        ) {
            return Err(LiveError::InvalidState {
                expected: "active live session",
                actual: state_label(self.state),
            });
        }
        let next_muted = !self.muted;
        if self.config.sdp_offer.is_none() {
            self.audio.set_muted(next_muted).await?;
        }
        if let Some(call_id) = &self.call_id {
            self.transport.set_muted(call_id, next_muted).await?;
        }
        self.muted = next_muted;
        self.refresh_audio_state(false);
        Ok(self.muted)
    }

    /// Read clamped microphone and speaker RMS levels from the audio device port (zeroing input
    /// level while muted).
    pub async fn sample_levels(&mut self) -> Result<AudioLevels, LiveError> {
        let raw = self.audio.levels().await?;
        let levels =
            AudioLevels::clamped(if self.muted { 0.0 } else { raw.input_rms }, raw.output_rms);
        self.refresh_audio_state(levels.output_rms > 0.02);
        Ok(levels)
    }

    /// Switch media to `new_route`, closing the previous media peer and reseeding a new realtime
    /// call with bounded prior and in-call voice turns. A muted microphone stays muted throughout.
    ///
    /// On failure the new call and the audio streams are closed and the session ends in
    /// [`LiveVoiceState::Error`].
    pub async fn switch_route(&mut self, new_route: LiveRoute) -> Result<(), LiveError> {
        if self.config.sdp_offer.is_some() {
            return Err(LiveError::InvalidInput(
                "cannot switch audio route when using a caller-owned SDP offer".to_owned(),
            ));
        }
        if matches!(
            self.state,
            LiveVoiceState::Idle | LiveVoiceState::Stopped | LiveVoiceState::Error
        ) {
            return Err(LiveError::InvalidState {
                expected: "active live session",
                actual: state_label(self.state),
            });
        }

        self.state = LiveVoiceState::SwitchingRoute;
        self.pending_delegations.clear();

        if let Err(err) = self.reconnect(new_route).await {
            let cleanup = self.release_media(false).await;
            self.state = LiveVoiceState::Error;
            return Err(with_cleanup(err, cleanup));
        }
        self.refresh_audio_state(false);
        Ok(())
    }

    async fn reconnect(&mut self, new_route: LiveRoute) -> Result<(), LiveError> {
        self.release_media(true).await?;

        self.config.route = new_route;
        self.open_audio().await?;
        if self.muted {
            // Before the call exists, so that no microphone audio can reach it.
            self.audio.set_muted(true).await?;
        }

        let mut combined: Vec<(LiveTurnRole, String)> = Vec::new();
        for (role, text) in &self.config.prior_history {
            combined.push((*role, clip_turn_text(text, RECONNECT_TURN_MAX_CHARS)));
        }
        for (role, text) in &self.call_turns {
            combined.push((*role, clip_turn_text(text, RECONNECT_TURN_MAX_CHARS)));
        }
        if combined.len() > MAX_LIVE_CALL_TURNS {
            let drop_count = combined.len().saturating_sub(MAX_LIVE_CALL_TURNS);
            combined.drain(..drop_count);
        }
        let initial_items = build_live_initial_items(&combined)?;

        let conn = self
            .transport
            .connect(LiveTransportConnectRequest {
                session_id: self.config.session_id,
                endpoint: self.config.endpoint.clone(),
                instructions: self.config.instructions.clone(),
                voice: self.config.voice.clone(),
                initial_items,
                sdp_offer: None,
            })
            .await?;

        // Stored before anything else can fail, so that cleanup always knows about the call.
        self.call_id = Some(conn.call_id.clone());
        self.selected_voice = Some(conn.selected_voice);
        self.event_rx = Some(conn.event_rx);
        if self.muted {
            self.transport.set_muted(&conn.call_id, true).await?;
        }
        Ok(())
    }

    async fn open_audio(&mut self) -> Result<(), LiveError> {
        self.audio
            .open_stream(&self.config.route, self.config.sample_rate_hz)
            .await?;
        self.audio_open = true;
        Ok(())
    }

    async fn close_audio(&mut self) -> Result<(), LiveError> {
        if self.audio_open {
            self.audio.close_stream().await?;
            self.audio_open = false;
        }
        Ok(())
    }

    /// Close the call and the audio streams, attempting both and returning the first error.
    async fn release_media(&mut self, graceful: bool) -> Result<(), LiveError> {
        self.event_rx = None;
        let mut closed = Ok(());
        if let Some(call_id) = self.call_id.take() {
            match self.transport.close(&call_id, graceful).await {
                Ok(Some(usage)) => self.latest_usage = Some(usage),
                Ok(None) => {}
                Err(err) => closed = Err(err),
            }
        }
        closed.and(self.close_audio().await)
    }

    /// Receive the next inbound [`LiveProtocolEvent`] from the transport and process it, closing
    /// the microphone as soon as the server ends the session or reports an error, or the transport
    /// goes away. Returns `None` once there is no transport to receive from.
    pub async fn next_event(&mut self) -> Result<Option<Vec<VoiceSessionCommand>>, LiveError> {
        let event = match self.event_rx.as_mut() {
            Some(rx) => rx.recv().await,
            None => return Ok(None),
        };
        let Some(event) = event else {
            // Gone without a final `SessionClosed`.
            self.event_rx = None;
            if !matches!(self.state, LiveVoiceState::Stopped | LiveVoiceState::Error) {
                self.state = LiveVoiceState::Error;
            }
            self.close_audio().await?;
            return Ok(None);
        };
        let handled = self.handle_protocol_event(event);
        if matches!(self.state, LiveVoiceState::Stopped | LiveVoiceState::Error) {
            if let Err(close_err) = self.close_audio().await {
                self.state = LiveVoiceState::Error;
                return Err(match handled {
                    Ok(_) => close_err,
                    Err(err) => with_cleanup(err, Err(close_err)),
                });
            }
        }
        handled.map(Some)
    }

    /// Process a single [`LiveProtocolEvent`] deterministically and emit strictly non-approval
    /// [`VoiceSessionCommand`]s (`RFC-0001 R16`).
    ///
    /// After [`LiveProtocolEvent::SessionClosed`] or an error, callers that do not use
    /// [`Self::next_event`] MUST call [`Self::stop`] to release the microphone.
    pub fn handle_protocol_event(
        &mut self,
        event: LiveProtocolEvent,
    ) -> Result<Vec<VoiceSessionCommand>, LiveError> {
        if matches!(self.state, LiveVoiceState::Stopped | LiveVoiceState::Error) {
            return Ok(Vec::new());
        }
        let mut commands = Vec::new();
        match event {
            LiveProtocolEvent::SessionStarted { .. } => {
                self.refresh_audio_state(false);
            }
            LiveProtocolEvent::SessionUpdated { .. }
            | LiveProtocolEvent::OutputAudioDelta { .. }
            | LiveProtocolEvent::Unknown { .. } => {}
            LiveProtocolEvent::SessionUsageUpdated { usage } => {
                self.latest_usage = Some(usage);
            }
            LiveProtocolEvent::SessionClosed { usage } => {
                self.latest_usage = Some(usage);
                self.state = LiveVoiceState::Stopped;
            }
            LiveProtocolEvent::InputTranscriptAdded { text } => {
                self.append_transcript(LiveTurnRole::User, &text)?;
            }
            LiveProtocolEvent::OutputTranscriptAdded { text } => {
                self.append_transcript(LiveTurnRole::Assistant, &text)?;
            }
            LiveProtocolEvent::TurnDone { role, transcript } => {
                self.finalize_transcript(role, transcript)?;
            }
            LiveProtocolEvent::DelegationCreated { id, content } => {
                if self.pending_delegations.len() >= MAX_LIVE_PENDING_DELEGATIONS {
                    return Err(LiveError::LimitExceeded {
                        resource: "pending live voice delegations",
                        actual: self.pending_delegations.len().saturating_add(1),
                        max: MAX_LIVE_PENDING_DELEGATIONS,
                    });
                }
                let joined = content
                    .iter()
                    .map(|part| part.text.trim())
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                if joined.len() > MAX_LIVE_TRANSCRIPT_BYTES {
                    return Err(LiveError::LimitExceeded {
                        resource: "live delegation text bytes",
                        actual: joined.len(),
                        max: MAX_LIVE_TRANSCRIPT_BYTES,
                    });
                }
                if !joined.is_empty() {
                    self.pending_delegations.push_back(id.clone());
                    self.state = LiveVoiceState::Thinking;
                    // R16: Voice delegations ONLY emit untrusted `SubmitUserMessage` commands.
                    // Any privileged tool execution triggered downstream still requires local
                    // operator authorization via `TrustedApprovalChannel`.
                    commands.push(VoiceSessionCommand::SubmitUntrustedMessage {
                        delegation_id: Some(id),
                        control_call_id: None,
                        origin: VoiceInputOrigin::UntrustedVoiceDelegation,
                        command: EngineCommand::SubmitUserMessage {
                            session_id: self.config.session_id,
                            text: joined,
                            attachments: Vec::new(),
                        },
                    });
                }
            }
            LiveProtocolEvent::ControlRequested { call_id, control } => {
                if call_id.len() > 256 {
                    return Err(LiveError::LimitExceeded {
                        resource: "live control call_id bytes",
                        actual: call_id.len(),
                        max: 256,
                    });
                }
                match control {
                    LiveControlAction::Abort { reason } => {
                        if let Some(ref reason_text) = reason {
                            if reason_text.len() > MAX_LIVE_TRANSCRIPT_BYTES {
                                return Err(LiveError::LimitExceeded {
                                    resource: "live control abort reason bytes",
                                    actual: reason_text.len(),
                                    max: MAX_LIVE_TRANSCRIPT_BYTES,
                                });
                            }
                        }
                        let run_id = self.active_run()?;
                        self.pending_delegations.clear();
                        self.refresh_audio_state(false);
                        commands.push(VoiceSessionCommand::CancelUntrustedTurn {
                            control_call_id: call_id,
                            origin: VoiceInputOrigin::UntrustedVoiceControl,
                            command: EngineCommand::CancelTurn {
                                session_id: self.config.session_id,
                                run_id,
                                reason: reason
                                    .unwrap_or_else(|| "voice abort requested".to_owned()),
                            },
                        });
                    }
                    LiveControlAction::Steer { text } => {
                        if text.len() > MAX_LIVE_TRANSCRIPT_BYTES {
                            return Err(LiveError::LimitExceeded {
                                resource: "live control steer text bytes",
                                actual: text.len(),
                                max: MAX_LIVE_TRANSCRIPT_BYTES,
                            });
                        }
                        let run_id = self.active_run()?;
                        commands.push(VoiceSessionCommand::SteerUntrustedTurn {
                            control_call_id: call_id,
                            origin: VoiceInputOrigin::UntrustedVoiceControl,
                            command: EngineCommand::SteerTurn {
                                session_id: self.config.session_id,
                                run_id,
                                text,
                            },
                        });
                    }
                    LiveControlAction::FollowUp { text } => {
                        if text.len() > MAX_LIVE_TRANSCRIPT_BYTES {
                            return Err(LiveError::LimitExceeded {
                                resource: "live control follow_up text bytes",
                                actual: text.len(),
                                max: MAX_LIVE_TRANSCRIPT_BYTES,
                            });
                        }
                        commands.push(VoiceSessionCommand::SubmitUntrustedMessage {
                            delegation_id: None,
                            control_call_id: Some(call_id),
                            origin: VoiceInputOrigin::UntrustedVoiceControl,
                            command: EngineCommand::SubmitUserMessage {
                                session_id: self.config.session_id,
                                text,
                                attachments: Vec::new(),
                            },
                        });
                    }
                    LiveControlAction::Status => {
                        commands.push(VoiceSessionCommand::QueryStatus {
                            control_call_id: call_id,
                            origin: VoiceInputOrigin::UntrustedVoiceControl,
                        });
                    }
                }
            }
            LiveProtocolEvent::TurnInterrupted {
                heard_text,
                full_text,
            } => {
                if heard_text.len() > MAX_LIVE_TRANSCRIPT_BYTES {
                    return Err(LiveError::LimitExceeded {
                        resource: "live turn interrupted heard_text bytes",
                        actual: heard_text.len(),
                        max: MAX_LIVE_TRANSCRIPT_BYTES,
                    });
                }
                if let Some(ref full) = full_text {
                    if full.len() > MAX_LIVE_TRANSCRIPT_BYTES {
                        return Err(LiveError::LimitExceeded {
                            resource: "live turn interrupted full_text bytes",
                            actual: full.len(),
                            max: MAX_LIVE_TRANSCRIPT_BYTES,
                        });
                    }
                }
                if !heard_text.trim().is_empty() {
                    self.push_call_turn(LiveTurnRole::Assistant, heard_text);
                }
                self.assistant_transcript_buf.clear();
                self.refresh_audio_state(false);
            }
            LiveProtocolEvent::Error { message } => {
                self.state = LiveVoiceState::Error;
                return Err(LiveError::Transport(scrub_http_error_body(
                    message.as_bytes(),
                )));
            }
        }
        Ok(commands)
    }

    /// Explicitly reject any raw control verb attempting to resolve or bypass host approvals
    /// (`RFC-0001 R16`).
    pub fn reject_approval_verb(action: &str) -> Result<(), LiveError> {
        if is_approval_bypass_action(action) {
            return Err(LiveError::ApprovalBypassRejected {
                action: action.to_owned(),
            });
        }
        Ok(())
    }

    /// Send an agent's final answer for `delegation_id` in UTF-8 safe 500-byte chunks.
    pub async fn send_delegation_answer(
        &mut self,
        delegation_id: &str,
        answer: &str,
        channel: Option<LiveContextChannel>,
    ) -> Result<usize, LiveError> {
        let Some(call_id) = self.call_id.clone() else {
            return Err(LiveError::InvalidState {
                expected: "connected live session",
                actual: state_label(self.state),
            });
        };
        let chunks = chunk_live_context(answer);
        let count = chunks.len();
        for chunk in chunks {
            let msg = build_delegation_context_append(delegation_id, chunk, channel);
            self.transport.send_message(&call_id, msg).await?;
        }
        self.pending_delegations.retain(|id| id != delegation_id);
        self.refresh_audio_state(false);
        Ok(count)
    }

    /// Append general session context in UTF-8 safe 500-byte chunks.
    pub async fn send_session_context(
        &self,
        text: &str,
        channel: Option<LiveContextChannel>,
    ) -> Result<usize, LiveError> {
        let Some(call_id) = self.call_id.as_deref() else {
            return Err(LiveError::InvalidState {
                expected: "connected live session",
                actual: state_label(self.state),
            });
        };
        let chunks = chunk_live_context(text);
        let count = chunks.len();
        for chunk in chunks {
            let msg = build_session_context_append(chunk, channel);
            self.transport.send_message(call_id, msg).await?;
        }
        Ok(count)
    }

    /// Push a deduplicated replaceable live-state snapshot to a custom realtime endpoint.
    pub async fn send_live_state_if_changed(&mut self, summary: &str) -> Result<bool, LiveError> {
        if summary == self.last_live_state_sent {
            return Ok(false);
        }
        let Some(call_id) = self.call_id.as_deref() else {
            return Err(LiveError::InvalidState {
                expected: "connected live session",
                actual: state_label(self.state),
            });
        };
        self.transport
            .send_message(call_id, build_session_state_update(summary))
            .await?;
        summary.clone_into(&mut self.last_live_state_sent);
        Ok(true)
    }

    /// Send a structured control result back to the realtime server.
    pub async fn send_control_result(&self, call_id: &str, output: &str) -> Result<(), LiveError> {
        let Some(active_call_id) = self.call_id.as_deref() else {
            return Err(LiveError::InvalidState {
                expected: "connected live session",
                actual: state_label(self.state),
            });
        };
        self.transport
            .send_message(active_call_id, build_control_result(call_id, output))
            .await
    }

    /// Request direct-to-TTS vocalization on a custom realtime endpoint.
    pub async fn request_speak(
        &self,
        text: &str,
        delegation_item_id: Option<String>,
    ) -> Result<(), LiveError> {
        let Some(active_call_id) = self.call_id.as_deref() else {
            return Err(LiveError::InvalidState {
                expected: "connected live session",
                actual: state_label(self.state),
            });
        };
        self.transport
            .send_message(
                active_call_id,
                build_response_speak(text, delegation_item_id),
            )
            .await
    }

    /// Stop the live session cleanly, releasing transport and audio resources and returning any
    /// computed budget estimate.
    pub async fn stop(&mut self, graceful: bool) -> Result<Option<LiveUsageEstimate>, LiveError> {
        let already_stopped = self.state == LiveVoiceState::Stopped;
        if already_stopped && self.call_id.is_none() && !self.audio_open {
            return self.current_usage_estimate();
        }

        // A session that the server closed has nothing left to end gracefully.
        let released = self.release_media(graceful && !already_stopped).await;
        self.pending_delegations.clear();
        self.state = if released.is_ok() {
            LiveVoiceState::Stopped
        } else {
            LiveVoiceState::Error
        };
        released?;
        self.current_usage_estimate()
    }

    /// Compute the usage estimate for the latest provider-reported [`LiveUsage`], if available.
    pub fn current_usage_estimate(&self) -> Result<Option<LiveUsageEstimate>, LiveError> {
        self.latest_usage
            .as_ref()
            .map(|usage| self.config.usage_estimator.estimate_usage(usage))
            .transpose()
    }

    fn active_run(&self) -> Result<RunId, LiveError> {
        self.config.active_run_id.ok_or(LiveError::InvalidState {
            expected: "active agent run",
            actual: "no active agent run",
        })
    }

    fn append_transcript(&mut self, role: LiveTurnRole, delta: &str) -> Result<(), LiveError> {
        let (buf, seq) =
            match role {
                LiveTurnRole::User => {
                    if self.user_transcript_buf.is_empty() {
                        self.user_turn_seq = self.user_turn_seq.checked_add(1).ok_or(
                            LiveError::ArithmeticOverflow("user transcript turn sequence"),
                        )?;
                    }
                    (&mut self.user_transcript_buf, self.user_turn_seq)
                }
                LiveTurnRole::Assistant => {
                    if self.assistant_transcript_buf.is_empty() {
                        self.assistant_turn_seq = self.assistant_turn_seq.checked_add(1).ok_or(
                            LiveError::ArithmeticOverflow("assistant transcript turn sequence"),
                        )?;
                    }
                    (&mut self.assistant_transcript_buf, self.assistant_turn_seq)
                }
            };
        let next_len = buf
            .len()
            .checked_add(delta.len())
            .ok_or(LiveError::ArithmeticOverflow("live transcript byte length"))?;
        if next_len > MAX_LIVE_TRANSCRIPT_BYTES {
            return Err(LiveError::LimitExceeded {
                resource: "live transcript bytes",
                actual: next_len,
                max: MAX_LIVE_TRANSCRIPT_BYTES,
            });
        }
        buf.push_str(delta);
        self.latest_transcript = Some(VoiceTranscript {
            role,
            text: buf.clone(),
            turn: seq,
            is_final: false,
            origin: VoiceInputOrigin::UntrustedVoiceTranscript,
        });
        Ok(())
    }

    fn finalize_transcript(
        &mut self,
        role: LiveTurnRole,
        transcript: String,
    ) -> Result<(), LiveError> {
        if transcript.len() > MAX_LIVE_TRANSCRIPT_BYTES {
            return Err(LiveError::LimitExceeded {
                resource: "live transcript bytes",
                actual: transcript.len(),
                max: MAX_LIVE_TRANSCRIPT_BYTES,
            });
        }
        let seq =
            match role {
                LiveTurnRole::User => {
                    if self.user_transcript_buf.is_empty() {
                        self.user_turn_seq = self.user_turn_seq.checked_add(1).ok_or(
                            LiveError::ArithmeticOverflow("user transcript turn sequence"),
                        )?;
                    }
                    self.user_transcript_buf.clear();
                    self.user_turn_seq
                }
                LiveTurnRole::Assistant => {
                    if self.assistant_transcript_buf.is_empty() {
                        self.assistant_turn_seq = self.assistant_turn_seq.checked_add(1).ok_or(
                            LiveError::ArithmeticOverflow("assistant transcript turn sequence"),
                        )?;
                    }
                    self.assistant_transcript_buf.clear();
                    self.assistant_turn_seq
                }
            };
        if !transcript.trim().is_empty() {
            self.push_call_turn(role, transcript.clone());
        }
        self.latest_transcript = Some(VoiceTranscript {
            role,
            text: transcript,
            turn: seq,
            is_final: true,
            origin: VoiceInputOrigin::UntrustedVoiceTranscript,
        });
        Ok(())
    }

    fn push_call_turn(&mut self, role: LiveTurnRole, text: String) {
        while self.call_turns.len() >= MAX_LIVE_CALL_TURNS {
            self.call_turns.pop_front();
        }
        self.call_turns.push_back((role, text));
    }

    fn refresh_audio_state(&mut self, speaking_output: bool) {
        if matches!(self.state, LiveVoiceState::Stopped | LiveVoiceState::Error) {
            return;
        }
        if self.muted {
            self.state = LiveVoiceState::Muted;
        } else if !self.pending_delegations.is_empty() {
            self.state = LiveVoiceState::Thinking;
        } else if speaking_output {
            self.state = LiveVoiceState::Speaking;
        } else {
            self.state = LiveVoiceState::Listening;
        }
    }
}

/// Combine the error that ended a session with a failure while cleaning up after it.
fn with_cleanup(err: LiveError, cleanup: Result<(), LiveError>) -> LiveError {
    match cleanup {
        Ok(()) => err,
        Err(cleanup_err) => {
            LiveError::Transport(format!("{err} (cleanup also failed: {cleanup_err})"))
        }
    }
}

fn clip_turn_text(text: &str, max_chars: usize) -> String {
    let char_count = text.chars().count();
    if char_count <= max_chars {
        return text.to_owned();
    }
    let half = max_chars.saturating_sub(3) / 2;
    let head: String = text.chars().take(half).collect();
    let tail: String = text.chars().skip(char_count.saturating_sub(half)).collect();
    format!("{head} … {tail}")
}

const fn state_label(state: LiveVoiceState) -> &'static str {
    match state {
        LiveVoiceState::Idle => "idle",
        LiveVoiceState::Connecting => "connecting",
        LiveVoiceState::Listening => "listening",
        LiveVoiceState::Speaking => "speaking",
        LiveVoiceState::Thinking => "thinking",
        LiveVoiceState::Muted => "muted",
        LiveVoiceState::SwitchingRoute => "switching_route",
        LiveVoiceState::Stopped => "stopped",
        LiveVoiceState::Error => "error",
    }
}
