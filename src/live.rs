//! Realtime voice coordination, Frameless Bidi wire protocol, pure-Rust transport and audio
//! device ports, Space-hold push-to-talk state machine, and usage estimation
//! (`RFC-0001 R16, R19`; `RFC-0002 CS-15, CS-22, CS-36, CS-37`).

pub mod audio_device;
pub mod controller;
pub mod protocol;
pub mod ptt;
pub mod transport;
pub mod usage;

pub use audio_device::{
    AudioDeviceInfo, AudioDeviceKind, AudioDevicePort, AudioLevels, AudioPcmFrame,
    BoundedAudioQueue, ConfinedAudioHelperSpec, DEFAULT_AUDIO_SAMPLE_RATE_HZ, HostAudioDevices,
    LiveRoute, MAX_AUDIO_FRAME_SAMPLES, MAX_AUDIO_QUEUE_BYTES, MAX_AUDIO_QUEUE_FRAMES,
    RemoteAudioEndpoint, RemoteAudioState, default_live_route, describe_live_route,
};
pub use controller::{
    LiveVoiceController, LiveVoiceControllerConfig, LiveVoiceState, MAX_LIVE_CALL_TURNS,
    MAX_LIVE_PENDING_DELEGATIONS, MAX_LIVE_TRANSCRIPT_BYTES, VoiceInputOrigin, VoiceSessionCommand,
    VoiceTranscript,
};
pub use protocol::{
    LIVE_CONTEXT_CHUNK_BYTES, LIVE_MODEL, LiveClientMessage, LiveContextChannel, LiveControlAction,
    LiveInitialItem, LiveInputTextContent, LiveProtocolEvent, LiveSessionOptions,
    LiveSessionPayload, LiveSessionUpdate, LiveTurnRole, LiveUsage, MAX_LIVE_EVENT_BYTES,
    MAX_LIVE_INITIAL_ITEMS, build_control_result, build_delegation_context_append,
    build_live_initial_items, build_live_session_payload, build_live_session_update,
    build_response_speak, build_session_close, build_session_context_append,
    build_session_state_update, chunk_live_context, decode_output_audio_pcm16_base64,
    parse_live_protocol_event,
};
pub use ptt::{
    SPACE_HOLD_MECHANICAL_RUN, SPACE_HOLD_RELEASE_MS, SPACE_HOLD_STALL_SLACK_MS,
    SPACE_REPEAT_JITTER_MS, SPACE_REPEAT_JITTER_RATIO_PCT, SPACE_REPEAT_MAX_GAP_MS,
    SpaceHoldPttState, SpaceHoldStep, tsp_hold_key,
};
pub use transport::{
    LiveEndpointConfig, LiveTransportConnectRequest, LiveTransportConnection, LiveTransportPort,
    build_codex_sideband_url, parse_codex_call_id, parse_custom_endpoint_call_id,
};
pub use usage::{
    CODEX_LIVE_VOICES, LiveUsageEstimate, LiveUsageEstimator, LiveVoiceDescriptor, LiveVoiceRate,
    match_live_voice,
};
