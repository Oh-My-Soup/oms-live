//! Pure-Rust realtime transport port abstracting WebRTC and Codex/custom sideband sessions
//! with opaque [`oms_contracts::SecretHandleId`] credentials (`RFC-0001 R19`; `RFC-0002 CS-27`).

use async_trait::async_trait;
use oms_contracts::{
    CapabilityEpoch, LeaseEpoch, PolicyEpoch, ProviderAccountAffinity, SecretHandleId, SessionId,
};
use tokio::sync::mpsc;
use url::Url;

use crate::{
    LiveError,
    live::protocol::{LiveClientMessage, LiveInitialItem, LiveProtocolEvent, LiveUsage},
    scrub::{validate_broker_http_url, validate_ws_url},
};

/// Default Codex realtime signaling base origin.
const CODEX_SIDEBAND_BASE: &str = "https://api.openai.com/v1/live";

/// Endpoint configuration for a realtime voice call using opaque [`SecretHandleId`] handles
/// (zero raw API keys or bearer tokens, `R19`, `CS-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveEndpointConfig {
    /// Default Codex realtime WebRTC signaling and sideband endpoint.
    CodexDefault {
        /// Opaque host-brokered credential handle for ChatGPT/Codex OAuth access.
        secret_handle: SecretHandleId,
        /// Optional provider account affinity tag.
        account_affinity: Option<ProviderAccountAffinity>,
        /// Active session lease fencing epoch.
        lease_epoch: LeaseEpoch,
        /// Active policy epoch.
        policy_epoch: PolicyEpoch,
        /// Active capability grant epoch.
        capability_epoch: CapabilityEpoch,
    },
    /// Custom `OpenAI` Realtime-compatible endpoint (`live.endpoint`).
    CustomRealtime {
        /// Validated base URL (`https://...` or loopback `http://...`).
        base_url: Url,
        /// Whether loopback hosts were explicitly permitted for this endpoint.
        allow_loopback: bool,
        /// Optional opaque host-brokered bearer credential handle.
        secret_handle: Option<SecretHandleId>,
        /// Active session lease fencing epoch.
        lease_epoch: LeaseEpoch,
        /// Active policy epoch.
        policy_epoch: PolicyEpoch,
        /// Active capability grant epoch.
        capability_epoch: CapabilityEpoch,
    },
}

impl LiveEndpointConfig {
    /// Construct a validated custom realtime endpoint configuration.
    ///
    /// Rejects embedded URL credentials and non-loopback plaintext `http://` fail-closed.
    pub fn custom(
        base_url: &str,
        secret_handle: Option<SecretHandleId>,
        lease_epoch: LeaseEpoch,
        policy_epoch: PolicyEpoch,
        capability_epoch: CapabilityEpoch,
        allow_loopback_http: bool,
    ) -> Result<Self, LiveError> {
        let parsed = validate_broker_http_url(base_url, allow_loopback_http)?;
        Ok(Self::CustomRealtime {
            base_url: parsed,
            allow_loopback: allow_loopback_http,
            secret_handle,
            lease_epoch,
            policy_epoch,
            capability_epoch,
        })
    }

    /// Compute the signaling calls URL (`{base}/realtime/calls`) for a custom endpoint.
    pub fn custom_calls_url(&self) -> Option<Url> {
        let Self::CustomRealtime { base_url, .. } = self else {
            return None;
        };
        let mut url = base_url.clone();
        let trimmed = url.path().trim_end_matches('/');
        url.set_path(&format!("{trimmed}/realtime/calls"));
        Some(url)
    }

    /// Compute the sideband WebSocket URL (`{base as ws(s)}/realtime?call_id=<id>`) for a custom
    /// endpoint.
    pub fn custom_sideband_url(&self, call_id: &str) -> Result<Option<Url>, LiveError> {
        let Self::CustomRealtime {
            base_url,
            allow_loopback,
            ..
        } = self
        else {
            return Ok(None);
        };
        if call_id.trim().is_empty() {
            return Err(LiveError::InvalidInput(
                "live call_id must not be empty".to_owned(),
            ));
        }
        let mut url = base_url.clone();
        let trimmed = url.path().trim_end_matches('/');
        url.set_path(&format!("{trimmed}/realtime"));
        url.query_pairs_mut().append_pair("call_id", call_id);
        let ws_scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        if url.set_scheme(ws_scheme).is_err() {
            return Err(LiveError::InvalidUrl {
                url: url.to_string(),
                reason: "unable to convert custom realtime endpoint scheme to WebSocket".to_owned(),
            });
        }
        let validated = validate_ws_url(url.as_str(), *allow_loopback)?;
        Ok(Some(validated))
    }

    /// Return the configured opaque [`SecretHandleId`], if any.
    pub fn secret_handle(&self) -> Option<&SecretHandleId> {
        match self {
            Self::CodexDefault { secret_handle, .. } => Some(secret_handle),
            Self::CustomRealtime { secret_handle, .. } => secret_handle.as_ref(),
        }
    }
}

/// Extract a Codex `rtc_*` call identifier from a signaling `Location` header.
pub fn parse_codex_call_id(location: &str) -> Option<String> {
    let path_part = location.split(['?', '#']).next()?;
    path_part
        .split('/')
        .find(|segment| {
            segment.starts_with("rtc_")
                && segment.len() > 4
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        })
        .map(ToOwned::to_owned)
}

/// Build the Codex Frameless Bidi sideband WebSocket URL (`wss://api.openai.com/v1/live/<id>`).
pub fn build_codex_sideband_url(call_id: &str) -> Result<Url, LiveError> {
    if !call_id.starts_with("rtc_")
        || call_id.len() <= 4
        || !call_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(LiveError::InvalidInput(format!(
            "invalid Codex live call_id `{call_id}`"
        )));
    }
    let raw = format!("{CODEX_SIDEBAND_BASE}/{call_id}");
    let mut url = validate_broker_http_url(&raw, false)?;
    if url.set_scheme("wss").is_err() {
        return Err(LiveError::InvalidUrl {
            url: raw,
            reason: "failed to construct wss Codex sideband URL".to_owned(),
        });
    }
    Ok(url)
}

/// Extract the call identifier named by the last non-empty path segment of a custom endpoint's
/// `Location` header.
pub fn parse_custom_endpoint_call_id(location: &str) -> Option<String> {
    let path_part = location.split(['?', '#']).next()?;
    let segment = path_part.split('/').rfind(|part| !part.is_empty())?;
    if segment.is_empty() || segment == "." || segment == ".." {
        return None;
    }
    Some(segment.to_owned())
}

/// Parameters passed to [`LiveTransportPort::connect`] when establishing a realtime call.
#[derive(Debug, Clone)]
pub struct LiveTransportConnectRequest {
    /// Typed OMS session identifier (`CS-27`).
    pub session_id: SessionId,
    /// Validated endpoint and opaque credential handle configuration.
    pub endpoint: LiveEndpointConfig,
    /// Rendered realtime voice system instructions.
    pub instructions: String,
    /// Optional voice identifier or display name.
    pub voice: Option<String>,
    /// Bounded earlier conversation items seeding the live session.
    pub initial_items: Vec<LiveInitialItem>,
    /// Optional caller-owned SDP offer when audio is carried externally.
    pub sdp_offer: Option<String>,
}

/// Active transport handle returned by [`LiveTransportPort::connect`].
pub struct LiveTransportConnection {
    /// Server-assigned call identifier.
    pub call_id: String,
    /// SDP answer returned by signaling (present when an `sdp_offer` was supplied).
    pub sdp_answer: Option<String>,
    /// Resolved voice identifier in use for this call.
    pub selected_voice: String,
    /// Bounded inbound event stream from the realtime transport (`CS-37`).
    pub event_rx: mpsc::Receiver<LiveProtocolEvent>,
}

/// Pure-Rust async trait abstracting WebRTC and Codex/custom realtime signaling and sideband
/// messaging (`RFC-0001 R19`; `RFC-0002 CS-15, CS-22`).
#[async_trait]
pub trait LiveTransportPort: Send + Sync {
    /// Establish signaling and sideband connectivity for a realtime voice call.
    async fn connect(
        &self,
        request: LiveTransportConnectRequest,
    ) -> Result<LiveTransportConnection, LiveError>;

    /// Send a client protocol message over the active call's sideband or data channel.
    async fn send_message(
        &self,
        call_id: &str,
        message: LiveClientMessage,
    ) -> Result<(), LiveError>;

    /// Mute or unmute the transport's outbound audio track.
    async fn set_muted(&self, call_id: &str, muted: bool) -> Result<(), LiveError>;

    /// Close the realtime call and optionally collect the provider's final [`LiveUsage`].
    async fn close(&self, call_id: &str, graceful: bool) -> Result<Option<LiveUsage>, LiveError>;
}
