//! Brokered cloud TTS transport executing strictly via [`oms_sdk::HttpCredentialBroker`],
//! opaque [`oms_contracts::SecretHandleId`] handles, and [`oms_contracts::RedirectPolicy::DenyAll`]
//! (`RFC-0001 R19, B5`; `RFC-0002 CS-34, CS-37, CS-54`).

use std::{collections::BTreeMap, sync::Arc};

use oms_contracts::{
    CapabilityEpoch, CredentialScope, HttpBrokerRequest, LeaseEpoch, PolicyEpoch, RedirectPolicy,
    SecretHandleId,
};
use oms_sdk::HttpCredentialBroker;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;

use crate::{
    LiveError,
    net_policy::{DnsResolver, TokioDnsResolver, resolve_and_pin_url},
    scrub::{
        reject_forbidden_caller_headers, scrub_http_error_body, validate_broker_http_url,
        verify_deny_all_redirect_response,
    },
    voice::{
        say::validate_speed,
        wav::{DecodedWav, decode_wav},
    },
};

/// Default cloud TTS synthesis request timeout in milliseconds (`CS-37`).
pub const DEFAULT_TTS_TIMEOUT_MS: u64 = 20_000;

/// Maximum WAV response size accepted from a cloud TTS server prior to decoding (`16 MiB`, `CS-37`).
pub const MAX_TTS_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum prioritized cloud TTS candidates in a single transport failover chain (`CS-37`).
pub const MAX_TTS_CANDIDATES: usize = 8;

/// Supported cloud speech API dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloudTtsProviderKind {
    /// `OpenAI` `/v1/audio/speech` JSON payload (`model`, `input`, `voice`, `response_format`, `speed`).
    OpenAiSpeech,
    /// xAI speech synthesis endpoint.
    XaiTts,
    /// `OpenAI`-compatible custom speech endpoint.
    CustomCompat,
}

/// Classification of a failed cloud TTS attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudTtsFailureKind {
    /// Permanent misconfiguration (non-transient 4xx or undecodable audio); drop candidate for
    /// the remainder of the transport session.
    Permanent,
    /// Transient failure (408, 425, 429, 5xx, timeout, transport error); fall over for this segment.
    Transient,
}

/// Construction specification for validating and building a [`CloudTtsCandidate`].
#[derive(Debug, Clone)]
pub struct CloudTtsCandidateSpec {
    /// Logical provider label (e.g., `"openai"`).
    pub provider_label: String,
    /// Speech model identifier (e.g., `"gpt-4o-mini-tts"`).
    pub model_id: String,
    /// Provider API dialect.
    pub provider_kind: CloudTtsProviderKind,
    /// Endpoint URL (`https://`, or loopback `http://` when `allow_loopback_http` is `true`).
    pub endpoint_url: String,
    /// Default voice for this candidate when the request omits an override.
    pub default_voice: String,
    /// Opaque host-brokered secret handle (`R19`, `CS-54`).
    pub secret_handle: SecretHandleId,
    /// Fencing lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Fencing policy epoch.
    pub policy_epoch: PolicyEpoch,
    /// Fencing capability epoch.
    pub capability_epoch: CapabilityEpoch,
    /// Whether plaintext `http://` is explicitly permitted strictly on loopback endpoints.
    pub allow_loopback_http: bool,
}

/// Validated cloud TTS endpoint candidate carrying an opaque [`SecretHandleId`] (zero raw keys).
#[derive(Debug, Clone)]
pub struct CloudTtsCandidate {
    /// Logical provider label (e.g., `"openai"`).
    pub provider_label: String,
    /// Speech model identifier (e.g., `"gpt-4o-mini-tts"`).
    pub model_id: String,
    /// Provider API dialect.
    pub provider_kind: CloudTtsProviderKind,
    endpoint_url: Url,
    allow_loopback_http: bool,
    /// Default voice for this candidate when the request omits an override.
    pub default_voice: String,
    /// Opaque host-brokered secret handle (`R19`, `CS-54`).
    pub secret_handle: SecretHandleId,
    /// Optional provider credential scope.
    pub credential_scope: Option<CredentialScope>,
    extra_headers: BTreeMap<String, String>,
    /// Per-request timeout in milliseconds.
    pub timeout_ms: u64,
    /// Fencing lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Fencing policy epoch.
    pub policy_epoch: PolicyEpoch,
    /// Fencing capability epoch.
    pub capability_epoch: CapabilityEpoch,
}

impl CloudTtsCandidate {
    /// Construct a validated HTTPS cloud TTS candidate (rejects non-HTTPS and embedded URL
    /// credentials fail-closed).
    pub fn new(spec: CloudTtsCandidateSpec) -> Result<Self, LiveError> {
        let CloudTtsCandidateSpec {
            provider_label,
            model_id,
            provider_kind,
            endpoint_url,
            default_voice,
            secret_handle,
            lease_epoch,
            policy_epoch,
            capability_epoch,
            allow_loopback_http,
        } = spec;
        let parsed = validate_broker_http_url(&endpoint_url, allow_loopback_http)?;
        if provider_label.trim().is_empty()
            || model_id.trim().is_empty()
            || default_voice.trim().is_empty()
        {
            return Err(LiveError::InvalidInput(
                "cloud TTS candidate provider_label, model_id, and default_voice must be non-empty"
                    .to_owned(),
            ));
        }
        Ok(Self {
            provider_label,
            model_id,
            provider_kind,
            endpoint_url: parsed,
            allow_loopback_http,
            default_voice,
            secret_handle,
            credential_scope: None,
            extra_headers: BTreeMap::new(),
            timeout_ms: DEFAULT_TTS_TIMEOUT_MS,
            lease_epoch,
            policy_epoch,
            capability_epoch,
        })
    }

    /// Attach optional non-credential HTTP headers (rejects `Authorization`, `Cookie`,
    /// `X-Api-Key`, etc. fail-closed per `R19`).
    pub fn with_extra_headers(
        mut self,
        headers: BTreeMap<String, String>,
    ) -> Result<Self, LiveError> {
        reject_forbidden_caller_headers(&headers)?;
        self.extra_headers = headers;
        Ok(self)
    }

    /// Attach a [`CredentialScope`] for brokered credential scoping.
    pub fn with_credential_scope(mut self, scope: CredentialScope) -> Self {
        self.credential_scope = Some(scope);
        self
    }

    /// Override the per-request timeout in milliseconds (must be non-zero).
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, LiveError> {
        if timeout_ms == 0 {
            return Err(LiveError::InvalidInput(
                "cloud TTS timeout_ms must be > 0".to_owned(),
            ));
        }
        self.timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Validated endpoint URL string.
    pub fn endpoint_url(&self) -> &str {
        self.endpoint_url.as_str()
    }

    /// Canonical display label (`provider/model`).
    pub fn label(&self) -> String {
        format!("{}/{}", self.provider_label, self.model_id)
    }
}

#[derive(Debug, Serialize)]
struct CloudSpeechBody<'a> {
    model: &'a str,
    input: &'a str,
    voice: &'a str,
    response_format: &'static str,
    speed: f32,
}

#[derive(Debug, Default)]
struct FailoverState {
    active_index: usize,
    permanent_failures: Vec<String>,
}

/// Brokered cloud TTS client enforcing single-shot DNS pinning (`execute_http_pinned`),
/// [`RedirectPolicy::DenyAll`], opaque [`SecretHandleId`] injection, bounded WAV responses, and
/// ordered candidate failover (`R19`, `B5`, `CS-37`).
pub struct CloudTtsTransport {
    broker: Arc<dyn HttpCredentialBroker>,
    dns_resolver: Arc<dyn DnsResolver>,
    candidates: Vec<CloudTtsCandidate>,
    state: Mutex<FailoverState>,
}

impl CloudTtsTransport {
    /// Construct a new [`CloudTtsTransport`] over a non-empty bounded candidate chain using the
    /// default [`TokioDnsResolver`].
    pub fn new(
        broker: Arc<dyn HttpCredentialBroker>,
        candidates: Vec<CloudTtsCandidate>,
    ) -> Result<Self, LiveError> {
        if candidates.is_empty() {
            return Err(LiveError::InvalidInput(
                "cloud TTS candidate chain must contain at least one candidate".to_owned(),
            ));
        }
        if candidates.len() > MAX_TTS_CANDIDATES {
            return Err(LiveError::LimitExceeded {
                resource: "cloud TTS candidates",
                actual: candidates.len(),
                max: MAX_TTS_CANDIDATES,
            });
        }
        Ok(Self {
            broker,
            dns_resolver: Arc::new(TokioDnsResolver::default()),
            candidates,
            state: Mutex::new(FailoverState::default()),
        })
    }

    /// Supply a custom [`DnsResolver`] (for deterministic offline tests or custom pinning).
    pub fn with_dns_resolver(mut self, dns_resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = dns_resolver;
        self
    }

    /// Return labels of candidates that failed permanently so far.
    pub async fn permanent_failures(&self) -> Vec<String> {
        self.state.lock().await.permanent_failures.clone()
    }

    /// Synthesize one prose segment into decoded mono PCM WAV using the active candidate chain.
    ///
    /// Redirect responses (`3xx` or `redirect_count > 0`) fail closed immediately with
    /// [`LiveError::RedirectRejected`] so credentials and prompts are never replayed after a
    /// redirect attempt (`RFC-0001 B5`).
    pub async fn synthesize_wav(
        &self,
        text: &str,
        voice_override: Option<&str>,
        speed: f32,
    ) -> Result<DecodedWav, LiveError> {
        if text.trim().is_empty() {
            return Err(LiveError::InvalidInput(
                "cloud TTS segment text must not be empty".to_owned(),
            ));
        }
        validate_speed(speed)?;

        let start_index = self.state.lock().await.active_index;
        let mut last_error: Option<LiveError> = None;

        for idx in start_index..self.candidates.len() {
            let Some(candidate) = self.candidates.get(idx) else {
                break;
            };
            match self
                .attempt_candidate(candidate, text, voice_override, speed)
                .await
            {
                Ok(decoded) => {
                    let mut guard = self.state.lock().await;
                    if idx > guard.active_index {
                        guard.active_index = idx;
                    }
                    return Ok(decoded);
                }
                Err((
                    LiveError::RedirectRejected {
                        status,
                        redirect_count,
                    },
                    _,
                )) => {
                    return Err(LiveError::RedirectRejected {
                        status,
                        redirect_count,
                    });
                }
                Err((LiveError::SsrfBlocked { target, reason }, _)) => {
                    return Err(LiveError::SsrfBlocked { target, reason });
                }
                Err((LiveError::Sdk(oms_sdk::SdkError::CapabilityDenied(reason)), _)) => {
                    return Err(LiveError::Sdk(oms_sdk::SdkError::CapabilityDenied(reason)));
                }
                Err((err, kind)) => {
                    let mut guard = self.state.lock().await;
                    if kind == CloudTtsFailureKind::Permanent {
                        let label = candidate.label();
                        if !guard.permanent_failures.contains(&label) {
                            guard.permanent_failures.push(label);
                        }
                        if guard.active_index <= idx {
                            guard.active_index = idx.saturating_add(1);
                        }
                    }
                    last_error = Some(err);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            LiveError::SynthesisFailed("all cloud TTS candidates exhausted".to_owned())
        }))
    }

    async fn attempt_candidate(
        &self,
        candidate: &CloudTtsCandidate,
        text: &str,
        voice_override: Option<&str>,
        speed: f32,
    ) -> Result<DecodedWav, (LiveError, CloudTtsFailureKind)> {
        if let Err(err) = reject_forbidden_caller_headers(&candidate.extra_headers) {
            return Err((err, CloudTtsFailureKind::Permanent));
        }

        let voice = voice_override.unwrap_or(&candidate.default_voice);
        let payload = CloudSpeechBody {
            model: &candidate.model_id,
            input: text,
            voice,
            response_format: "wav",
            speed,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            (
                LiveError::InvalidInput(format!("failed to encode cloud TTS JSON body: {err}")),
                CloudTtsFailureKind::Permanent,
            )
        })?;

        let mut headers = candidate.extra_headers.clone();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("accept".to_owned(), "audio/wav".to_owned());

        let broker_req = HttpBrokerRequest {
            method: "POST".to_owned(),
            url: candidate.endpoint_url.to_string(),
            headers,
            body,
            secret_handle: Some(candidate.secret_handle.clone()),
            credential_header: Some("authorization".to_owned()),
            credential_prefix: Some("Bearer ".to_owned()),
            credential_scope: candidate.credential_scope.clone(),
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: candidate.timeout_ms,
            lease_epoch: candidate.lease_epoch,
            policy_epoch: candidate.policy_epoch,
            capability_epoch: candidate.capability_epoch,
        };

        let pinned_addrs = resolve_and_pin_url(
            &candidate.endpoint_url,
            candidate.allow_loopback_http,
            self.dns_resolver.as_ref(),
        )
        .await
        .map_err(|err| (err, CloudTtsFailureKind::Permanent))?;

        let response = self
            .broker
            .execute_http_pinned(broker_req, &pinned_addrs)
            .await
            .map_err(|err| (LiveError::Sdk(err), CloudTtsFailureKind::Transient))?;

        verify_deny_all_redirect_response(response.status, response.redirect_count)
            .map_err(|err| (err, CloudTtsFailureKind::Permanent))?;

        if !(200..=299).contains(&response.status) {
            let kind = classify_http_status(response.status);
            return Err((
                LiveError::HttpStatus {
                    status: response.status,
                    body: scrub_http_error_body(&response.body),
                },
                kind,
            ));
        }

        if response.body.len() > MAX_TTS_RESPONSE_BYTES {
            return Err((
                LiveError::LimitExceeded {
                    resource: "cloud TTS WAV response bytes",
                    actual: response.body.len(),
                    max: MAX_TTS_RESPONSE_BYTES,
                },
                CloudTtsFailureKind::Permanent,
            ));
        }

        decode_wav(&response.body).map_err(|err| (err, CloudTtsFailureKind::Permanent))
    }
}

fn classify_http_status(status: u16) -> CloudTtsFailureKind {
    if (400..500).contains(&status) && !matches!(status, 408 | 425 | 429) {
        CloudTtsFailureKind::Permanent
    } else {
        CloudTtsFailureKind::Transient
    }
}
