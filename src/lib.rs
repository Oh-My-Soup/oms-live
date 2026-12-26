//! `oms-live` — Opt-in terminal live streaming, private session recording and playback,
//! realtime voice coordination, push-to-talk dictation, and brokered cloud speech synthesis
//! for OMS (RFC-0001 R16, R19, B5; RFC-0002).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`: zero `unsafe` blocks anywhere in the crate (`CS-15`, `CS-64`).
//!   Hardware audio capture and playback are abstracted via pure-Rust traits (`AudioDevicePort`)
//!   or out-of-process confined helpers (`ConfinedAudioHelperSpec`, `CS-22`).
//! - **Approval Isolation (`R16`)**: voice transcripts, delegations, and server control requests
//!   can never forge, synthesize, or resolve `TrustedApprovalChannel` approvals.
//! - **Brokered Credentials (`R19`, `B5`)**: all HTTP uploads, cloud TTS, and remote STT/live
//!   endpoints use opaque `SecretHandleId` handles and `RedirectPolicy::DenyAll`.
//! - **Mandatory Verified Redaction (`CS-55`)**: `StreamRedactor` always applies
//!   `oms-redaction-kernel::VerifiedMultiLiteralRedactor` prior to emission, recording,
//!   multiplexing, or clip upload.
//! - **Bounded Resources & Checked Arithmetic (`CS-36`, `CS-37`)**: explicit 4 MiB stream frame
//!   limit, bounded scrollback/pane/recording caps, and bounded PCM audio queues.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod error;
#[cfg(feature = "live-voice")]
pub mod live;
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub mod net_policy;
mod scrub;
#[cfg(feature = "stream")]
pub mod stream;
#[cfg(feature = "live-voice")]
pub mod voice;

pub use error::LiveError;
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub use net_policy::{DnsResolver, StaticDnsResolver, TokioDnsResolver};
