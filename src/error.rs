//! Typed error hierarchy for `oms-live` (RFC-0002 `CS-32`, `CS-34`).

use oms_contracts::ContractError;
use oms_platform_fs_safe::{FsSafeError, WorkspacePathError};
use oms_redaction_kernel::RedactionKernelError;
use oms_sdk::SdkError;
use thiserror::Error;

/// Typed errors returned across the `stream`, `live`, and `voice` subsystems.
#[derive(Debug, Error)]
pub enum LiveError {
    /// Caller supplied invalid configuration or domain input.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Endpoint URL failed scheme, host, or credential-hygiene validation.
    #[error("invalid endpoint URL `{url}`: {reason}")]
    InvalidUrl {
        /// Redacted or scheme-checked URL text (never containing raw userinfo secrets).
        url: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// Endpoint host or resolved IP address was blocked by fail-closed SSRF / DNS-pinning policy
    /// (`RFC-0001 B5`, `CS-34`).
    #[error("SSRF target `{target}` blocked: {reason}")]
    SsrfBlocked {
        /// Offending hostname or IP address.
        target: String,
        /// Policy reason explaining the refusal.
        reason: String,
    },

    /// Caller attempted to inject a raw credential or forbidden header directly instead of using
    /// `HttpCredentialBroker` (`R19`, `CS-54`).
    #[error("caller-supplied forbidden credential header `{header}` rejected; use SecretHandleId")]
    ForbiddenHeader {
        /// Lowercased offending header name.
        header: String,
    },

    /// Upstream server attempted an HTTP redirect while `RedirectPolicy::DenyAll` is enforced (`B5`).
    #[error(
        "HTTP redirect refused fail-closed under RedirectPolicy::DenyAll (status {status}, redirects {redirect_count})"
    )]
    RedirectRejected {
        /// HTTP status code observed from the broker.
        status: u16,
        /// Redirect hops reported by the broker.
        redirect_count: u8,
    },

    /// A wire or recording frame exceeded the configured pre-allocation byte cap (`CS-37`).
    #[error("frame size {actual} bytes exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Observed frame size in bytes.
        actual: usize,
        /// Maximum permitted size in bytes.
        max: usize,
    },

    /// A bounded collection, duration, or payload ceiling was exceeded (`CS-37`).
    #[error("{resource} limit exceeded: {actual} > {max}")]
    LimitExceeded {
        /// Bounded resource name.
        resource: &'static str,
        /// Observed count or size.
        actual: usize,
        /// Configured ceiling.
        max: usize,
    },

    /// A bounded audio frame queue could not accept another frame without exceeding its limit (`CS-37`).
    #[error(
        "bounded audio queue is full (capacity {capacity_frames} frames, {capacity_bytes} bytes)"
    )]
    QueueFull {
        /// Maximum number of queued frames.
        capacity_frames: usize,
        /// Maximum total PCM byte budget.
        capacity_bytes: usize,
    },

    /// Untrusted protocol frame was structurally invalid or violated framing rules.
    #[error("malformed protocol message: {0}")]
    MalformedProtocol(String),

    /// Session recording `.ompcast` payload failed header or event validation.
    #[error("malformed recording at line {line}: {reason}")]
    MalformedRecording {
        /// 1-indexed line number where parsing failed.
        line: usize,
        /// Failure explanation.
        reason: String,
    },

    /// Wire or recording format version is unsupported (`CS-34`).
    #[error("unsupported {kind} version {version}")]
    UnsupportedVersion {
        /// Protocol or format name.
        kind: &'static str,
        /// Observed unsupported version number.
        version: u64,
    },

    /// Voice transcript or realtime server control message attempted to forge or bypass a host
    /// approval (`RFC-0001 R16`).
    #[error(
        "voice control action `{action}` refused: voice inputs cannot forge or bypass host approvals (R16)"
    )]
    ApprovalBypassRejected {
        /// Rejected control action identifier.
        action: String,
    },

    /// Lifecycle state transition is invalid for the current session or player state.
    #[error("invalid state: expected {expected}, found {actual}")]
    InvalidState {
        /// Expected state description.
        expected: &'static str,
        /// Actual state description.
        actual: &'static str,
    },

    /// Checked arithmetic overflow on a counter, timestamp, or budget (`CS-36`).
    #[error("checked arithmetic overflow in {0}")]
    ArithmeticOverflow(&'static str),

    /// Underlying `oms-redaction-kernel` rule compilation or validation failed.
    #[error("redaction kernel rejected rule configuration: {0:?}")]
    RedactionKernel(RedactionKernelError),

    /// Contract identifier or DTO validation failed.
    #[error("contract validation error: {0}")]
    Contract(#[from] ContractError),

    /// Host SDK broker or transport call failed.
    #[error("SDK broker error: {0}")]
    Sdk(#[from] SdkError),

    /// Confined filesystem access failed.
    #[error("confined filesystem error: {0}")]
    FsSafe(#[from] FsSafeError),

    /// Workspace boundary path validation failed.
    #[error("workspace path error: {0}")]
    WorkspacePath(#[from] WorkspacePathError),

    /// Underlying OS I/O error (atomic private file creation, compression, etc.).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Upstream HTTP endpoint returned a non-success status code.
    #[error("upstream HTTP error {status}: {body}")]
    HttpStatus {
        /// Non-2xx HTTP status code.
        status: u16,
        /// Bounded, terminal-sanitized error message body.
        body: String,
    },

    /// Realtime transport connection or signaling failure.
    #[error("live transport error: {0}")]
    Transport(String),

    /// Audio device port failure.
    #[error("audio device error: {0}")]
    AudioDevice(String),

    /// Speech synthesis failed across all configured candidates.
    #[error("speech synthesis failed: {0}")]
    SynthesisFailed(String),

    /// WAV header or PCM sample stream failed validation.
    #[error("invalid WAV payload: {0}")]
    InvalidWav(String),

    /// Requested voice name or identifier was not found in the available catalog.
    #[error("voice `{requested}` is not available (available: {})", available.join(", "))]
    VoiceNotFound {
        /// User-requested voice identifier or display name.
        requested: String,
        /// Available voice descriptors.
        available: Vec<String>,
    },
}

impl From<RedactionKernelError> for LiveError {
    fn from(error: RedactionKernelError) -> Self {
        Self::RedactionKernel(error)
    }
}
