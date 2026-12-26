//! Terminal live streaming, mandatory verified redaction, private `.ompcast` recording,
//! playback/seeking, brokered clip upload, and local pane multiplexing.

pub mod clip_uploader;
pub mod mux_host;
pub mod paint_encoder;
pub mod player;
pub mod protocol;
pub mod recorder;
pub mod redactor;

pub use clip_uploader::{
    CLIP_UPLOAD_ROUTE, ClipUploadConfig, ClipUploadRequest, ClipUploadResponse, ClipUploader,
    DEFAULT_CLIP_UPLOAD_TIMEOUT_MS,
};
pub use mux_host::{
    MAX_MUX_PANES, MuxPaneId, StreamConsoleEvent, StreamHostOutbound, StreamLinkState,
    StreamMuxHost, StreamMuxStep, StreamServerToHost, resolve_stream_host_ws_url,
};
pub use paint_encoder::{PaintEncoder, STREAM_FLUSH_INTERVAL_MS, normalize_stream_row};
pub use player::{PlaybackOptions, PlaybackState, RenderFrame, StreamPlayer};
pub use protocol::{
    CLIP_DESCRIPTION_MAX_CHARS, MAX_STREAM_COLS, MAX_STREAM_FRAME_BYTES, MAX_STREAM_ROW_BYTES,
    MAX_STREAM_ROWS, PresentedFrame, STREAM_CHAT_TEXT_MAX_CHARS, STREAM_HISTORY_LIMIT,
    STREAM_LOCAL_PROTO, STREAM_TITLE_MAX_CHARS, STREAM_WIRE_PROTO, StreamChatMessage, StreamFrame,
    StreamPaneFrame, StreamRow, StreamScreen, StreamSessionFrame, StreamStreamerFrame,
    parse_bounded_session_frame,
};
pub use recorder::{
    MAX_RECORDING_BYTES, MAX_RECORDING_EVENTS, RECORDING_EXTENSION, RECORDING_VERSION, Recording,
    RecordingEvent, RecordingHeader, RecordingStartOptions, StreamRecorder, parse_recording,
    parse_recording_with_tail,
};
pub use redactor::{
    MAX_REDACTION_PATTERN_BYTES, MAX_REDACTION_RULES, MIN_PLAIN_SECRET_BYTES,
    MIN_TYPED_PREFIX_BYTES, PemStreamState, REDACTION_PLACEHOLDER, StreamRedactor,
    StreamRedactorConfig,
};
