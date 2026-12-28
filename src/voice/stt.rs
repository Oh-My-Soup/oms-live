//! Speech-to-text (STT) model catalog, submit-trigger evaluation, and validated brokered
//! endpoint configuration (`RFC-0001 R16, R19, B5`; `RFC-0002 CS-34, CS-37, CS-54`).

use std::{collections::BTreeMap, net::SocketAddr};

use oms_contracts::{
    CapabilityEpoch, CredentialScope, HttpBrokerRequest, HttpBrokerResponse, LeaseEpoch,
    PolicyEpoch, RedirectPolicy, SecretHandleId,
};
use oms_sdk::HttpCredentialBroker;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    LiveError,
    net_policy::{DnsResolver, resolve_and_pin_url},
    scrub::{
        reject_forbidden_caller_headers, scrub_http_error_body, validate_broker_http_url,
        verify_deny_all_redirect_response,
    },
    voice::wav::MAX_WAV_BYTES,
};

/// Default on-device STT model key.
pub const DEFAULT_STT_MODEL_KEY: &str = "parakeet-tdt-0.6b-v3";

/// Default timeout in milliseconds for remote brokered STT transcription requests (`CS-37`).
pub const DEFAULT_STT_TIMEOUT_MS: u64 = 30_000;

/// Execution engine family for an STT model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SttEngineKind {
    /// On-device Whisper encoder-decoder model.
    Whisper,
    /// On-device offline transducer model (utterance-level recognition).
    TransducerOffline,
    /// On-device online streaming transducer model.
    TransducerOnline,
    /// Remote HTTP transcription endpoint mediated by `HttpCredentialBroker`.
    RemoteHttp,
}

/// Static catalog entry describing a supported on-device STT model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SttModelSpec {
    /// Canonical model key.
    pub key: &'static str,
    /// Execution engine kind.
    pub engine: SttEngineKind,
    /// Upstream model repository slug.
    pub repo: &'static str,
    /// Whether the checkpoint supports English only (rejects non-English language tags).
    pub english_only: bool,
    /// User-facing label.
    pub label: &'static str,
}

/// Built-in on-device STT model catalog.
pub const STT_MODELS: &[SttModelSpec] = &[
    SttModelSpec {
        key: "whisper-base",
        engine: SttEngineKind::Whisper,
        repo: "openai/whisper-base",
        english_only: false,
        label: "Fast (Whisper base)",
    },
    SttModelSpec {
        key: "whisper-small",
        engine: SttEngineKind::Whisper,
        repo: "openai/whisper-small",
        english_only: false,
        label: "Balanced (Whisper small)",
    },
    SttModelSpec {
        key: "whisper-large-v3-turbo",
        engine: SttEngineKind::Whisper,
        repo: "openai/whisper-large-v3-turbo",
        english_only: false,
        label: "Turbo (Whisper large-v3)",
    },
    SttModelSpec {
        key: "parakeet-tdt-0.6b-v3",
        engine: SttEngineKind::TransducerOffline,
        repo: "csukuangfj/sherpa-onnx-nemo-parakeet-tdt-0.6b-v3-int8",
        english_only: false,
        label: "Parakeet TDT v3",
    },
    SttModelSpec {
        key: "nemotron-streaming-en-0.6b",
        engine: SttEngineKind::TransducerOnline,
        repo: "csukuangfj2/sherpa-onnx-nemotron-speech-streaming-en-0.6b-160ms-int8-2026-04-25",
        english_only: true,
        label: "Nemotron 0.6B (live streaming, English)",
    },
];

/// Look up a built-in STT model specification by canonical key.
pub fn find_stt_model(key: &str) -> Option<&'static SttModelSpec> {
    STT_MODELS.iter().find(|spec| spec.key == key)
}

/// Policy controlling when push-to-talk dictation submits an untrusted user message into the
/// composer (`RFC-0001 R16`: dictation NEVER resolves host approvals).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SttSubmitTrigger {
    /// Never auto-submit; insert dictated text into the composer editor only.
    #[default]
    Never,
    /// Auto-submit on key release when the utterance contains at least two whitespace-separated words.
    Release,
    /// Auto-submit on key release when the utterance ends with terminal sentence punctuation.
    ReleaseComplete,
    /// Auto-submit when the utterance ends with a word containing `"submit"`, stripping that word.
    SaySubmit,
}

/// Result of evaluating a [`SttSubmitTrigger`] against a transcribed utterance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitTriggerDecision {
    /// Whether the composer should submit the untrusted user prompt.
    pub submit: bool,
    /// Utterance text after stripping any trailing `"submit"` trigger phrase.
    pub trimmed_text: String,
    /// Number of trailing characters removed from the original utterance.
    pub trimmed_chars: usize,
}

/// Evaluate whether a dictated utterance triggers composer submission (`never` triggers host
/// approvals, `RFC-0001 R16`).
pub fn evaluate_submit_trigger(
    utterance: &str,
    trigger: SttSubmitTrigger,
) -> SubmitTriggerDecision {
    let trimmed = utterance.trim();
    if trimmed.is_empty() {
        return SubmitTriggerDecision {
            submit: false,
            trimmed_text: String::new(),
            trimmed_chars: 0,
        };
    }

    match trigger {
        SttSubmitTrigger::Never => SubmitTriggerDecision {
            submit: false,
            trimmed_text: utterance.to_owned(),
            trimmed_chars: 0,
        },
        SttSubmitTrigger::Release => {
            let word_count = trimmed.split_whitespace().count();
            SubmitTriggerDecision {
                submit: word_count >= 2,
                trimmed_text: utterance.to_owned(),
                trimmed_chars: 0,
            }
        }
        SttSubmitTrigger::ReleaseComplete => {
            let has_terminal = trimmed.ends_with(['.', '?', '!', '…', '。', '？', '！']);
            SubmitTriggerDecision {
                submit: has_terminal,
                trimmed_text: utterance.to_owned(),
                trimmed_chars: 0,
            }
        }
        SttSubmitTrigger::SaySubmit => {
            let without_trailing_ws = utterance.trim_end();
            let core = without_trailing_ws.trim_end_matches(['.', '?', '!', '…', '。', '？', '！']);
            let last_word_start = core
                .rfind(char::is_whitespace)
                .map_or(0, |ws_idx| ws_idx.saturating_add(1));
            let last_word = core.get(last_word_start..).unwrap_or("");
            if last_word.to_ascii_lowercase().contains("submit") {
                let kept_raw = core.get(..last_word_start).unwrap_or("").trim_end();
                let trimmed_chars = utterance
                    .chars()
                    .count()
                    .saturating_sub(kept_raw.chars().count());
                return SubmitTriggerDecision {
                    submit: true,
                    trimmed_text: kept_raw.to_owned(),
                    trimmed_chars,
                };
            }
            SubmitTriggerDecision {
                submit: false,
                trimmed_text: utterance.to_owned(),
                trimmed_chars: 0,
            }
        }
    }
}

/// Validated remote HTTP transcription endpoint using opaque [`SecretHandleId`] and
/// [`RedirectPolicy::DenyAll`] (`R19`, `B5`, `CS-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SttRemoteEndpoint {
    endpoint_url: Url,
    allow_loopback_http: bool,
    secret_handle: SecretHandleId,
    credential_scope: Option<CredentialScope>,
    timeout_ms: u64,
    lease_epoch: LeaseEpoch,
    policy_epoch: PolicyEpoch,
    capability_epoch: CapabilityEpoch,
}

impl SttRemoteEndpoint {
    /// Construct a validated remote STT endpoint (HTTPS required unless explicit loopback opt-in).
    pub fn new(
        endpoint_url: &str,
        secret_handle: SecretHandleId,
        lease_epoch: LeaseEpoch,
        policy_epoch: PolicyEpoch,
        capability_epoch: CapabilityEpoch,
        allow_loopback_http: bool,
    ) -> Result<Self, LiveError> {
        let parsed = validate_broker_http_url(endpoint_url, allow_loopback_http)?;
        Ok(Self {
            endpoint_url: parsed,
            allow_loopback_http,
            secret_handle,
            credential_scope: None,
            timeout_ms: DEFAULT_STT_TIMEOUT_MS,
            lease_epoch,
            policy_epoch,
            capability_epoch,
        })
    }

    /// Resolve and SSRF-validate pinned socket addresses for this endpoint prior to
    /// [`HttpCredentialBroker::execute_http_pinned`] (`CS-34`).
    pub async fn resolve_pinned_addrs(
        &self,
        dns_resolver: &dyn DnsResolver,
    ) -> Result<Vec<SocketAddr>, LiveError> {
        resolve_and_pin_url(&self.endpoint_url, self.allow_loopback_http, dns_resolver).await
    }

    /// Attach an optional [`CredentialScope`].
    pub fn with_credential_scope(mut self, scope: CredentialScope) -> Self {
        self.credential_scope = Some(scope);
        self
    }

    /// Override the transcription timeout in milliseconds (must be non-zero).
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, LiveError> {
        if timeout_ms == 0 {
            return Err(LiveError::InvalidInput(
                "STT timeout_ms must be > 0".to_owned(),
            ));
        }
        self.timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Validated endpoint URL string.
    pub fn endpoint_url(&self) -> &str {
        self.endpoint_url.as_str()
    }

    /// Opaque host-brokered secret handle.
    pub fn secret_handle(&self) -> &SecretHandleId {
        &self.secret_handle
    }

    /// Redirect policy enforced on every transcription request (always [`RedirectPolicy::DenyAll`]).
    pub fn redirect_policy(&self) -> RedirectPolicy {
        RedirectPolicy::DenyAll
    }
}

/// Validated STT configuration covering on-device catalogs and optional brokered remote endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SttEndpointConfig {
    enabled: bool,
    model_key: String,
    language: Option<String>,
    submit_trigger: SttSubmitTrigger,
    remote: Option<SttRemoteEndpoint>,
}

impl Default for SttEndpointConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            model_key: DEFAULT_STT_MODEL_KEY.to_owned(),
            language: Some("en".to_owned()),
            submit_trigger: SttSubmitTrigger::Never,
            remote: None,
        }
    }
}

impl SttEndpointConfig {
    /// Construct a validated local on-device STT configuration from the built-in model catalog.
    pub fn local(
        model_key: &str,
        language: Option<&str>,
        submit_trigger: SttSubmitTrigger,
    ) -> Result<Self, LiveError> {
        let Some(spec) = find_stt_model(model_key) else {
            return Err(LiveError::InvalidInput(format!(
                "unknown local STT model `{model_key}`"
            )));
        };
        let normalized_lang = normalize_language(language)?;
        if spec.english_only {
            if let Some(lang) = &normalized_lang {
                if !lang.eq_ignore_ascii_case("en") && !lang.to_ascii_lowercase().starts_with("en-")
                {
                    return Err(LiveError::InvalidInput(format!(
                        "STT model `{model_key}` is English-only and does not accept language `{lang}`"
                    )));
                }
            }
        }
        Ok(Self {
            enabled: true,
            model_key: spec.key.to_owned(),
            language: normalized_lang,
            submit_trigger,
            remote: None,
        })
    }

    /// Construct a validated remote brokered STT endpoint configuration using an opaque
    /// [`SecretHandleId`] (`R19`, `CS-54`).
    pub fn remote(
        model_key: impl Into<String>,
        language: Option<&str>,
        submit_trigger: SttSubmitTrigger,
        endpoint: SttRemoteEndpoint,
    ) -> Result<Self, LiveError> {
        let model_key = model_key.into();
        if model_key.trim().is_empty()
            || model_key.len() > 128
            || model_key.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(LiveError::InvalidInput(
                "remote STT model_key must be non-empty printable ASCII/UTF-8 (<= 128 bytes)"
                    .to_owned(),
            ));
        }
        let normalized_lang = normalize_language(language)?;
        Ok(Self {
            enabled: true,
            model_key,
            language: normalized_lang,
            submit_trigger,
            remote: Some(endpoint),
        })
    }

    /// Whether speech-to-text input is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Configured model key.
    pub fn model_key(&self) -> &str {
        &self.model_key
    }

    /// Optional validated ISO-639-1 / BCP-47 language tag (`None` means auto-detect).
    pub fn language(&self) -> Option<&str> {
        self.language.as_deref()
    }

    /// Configured dictation submit trigger policy.
    pub fn submit_trigger(&self) -> SttSubmitTrigger {
        self.submit_trigger
    }

    /// Optional brokered remote endpoint configuration.
    pub fn remote_endpoint(&self) -> Option<&SttRemoteEndpoint> {
        self.remote.as_ref()
    }

    /// Build a brokered [`HttpBrokerRequest`] for transcribing a WAV buffer via the configured
    /// remote endpoint, enforcing [`MAX_WAV_BYTES`], forbidden header checks, opaque
    /// [`SecretHandleId`], and [`RedirectPolicy::DenyAll`] (`R19`, `B5`, `CS-37`).
    pub fn build_brokered_transcription_request(
        &self,
        wav_bytes: Vec<u8>,
        extra_headers: BTreeMap<String, String>,
    ) -> Result<HttpBrokerRequest, LiveError> {
        let Some(remote) = &self.remote else {
            return Err(LiveError::InvalidState {
                expected: "remote STT endpoint configuration",
                actual: "local-only STT configuration",
            });
        };
        if wav_bytes.is_empty() {
            return Err(LiveError::InvalidInput(
                "STT transcription WAV payload must not be empty".to_owned(),
            ));
        }
        if wav_bytes.len() > MAX_WAV_BYTES {
            return Err(LiveError::LimitExceeded {
                resource: "STT WAV upload bytes",
                actual: wav_bytes.len(),
                max: MAX_WAV_BYTES,
            });
        }
        reject_forbidden_caller_headers(&extra_headers)?;

        let mut headers = extra_headers;
        headers.insert("content-type".to_owned(), "audio/wav".to_owned());
        headers.insert("x-oms-stt-model".to_owned(), self.model_key.clone());
        if let Some(lang) = &self.language {
            headers.insert("x-oms-stt-language".to_owned(), lang.clone());
        }

        Ok(HttpBrokerRequest {
            method: "POST".to_owned(),
            url: remote.endpoint_url.to_string(),
            headers,
            body: wav_bytes,
            secret_handle: Some(remote.secret_handle.clone()),
            credential_header: Some("authorization".to_owned()),
            credential_prefix: Some("Bearer ".to_owned()),
            credential_scope: remote.credential_scope.clone(),
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: remote.timeout_ms,
            lease_epoch: remote.lease_epoch,
            policy_epoch: remote.policy_epoch,
            capability_epoch: remote.capability_epoch,
        })
    }

    /// Resolve pinned socket addresses via `dns_resolver` and execute the transcription upload
    /// strictly via [`HttpCredentialBroker::execute_http_pinned`] with [`RedirectPolicy::DenyAll`]
    /// (`R19`, `B5`, `CS-34`).
    pub async fn execute_brokered_transcription(
        &self,
        broker: &dyn HttpCredentialBroker,
        dns_resolver: &dyn DnsResolver,
        wav_bytes: Vec<u8>,
        extra_headers: BTreeMap<String, String>,
    ) -> Result<HttpBrokerResponse, LiveError> {
        let Some(remote) = &self.remote else {
            return Err(LiveError::InvalidState {
                expected: "remote STT endpoint configuration",
                actual: "local-only STT configuration",
            });
        };
        let req = self.build_brokered_transcription_request(wav_bytes, extra_headers)?;
        let pinned_addrs = remote.resolve_pinned_addrs(dns_resolver).await?;
        let resp = broker.execute_http_pinned(req, &pinned_addrs).await?;
        verify_deny_all_redirect_response(resp.status, resp.redirect_count)?;
        if !(200..=299).contains(&resp.status) {
            return Err(LiveError::HttpStatus {
                status: resp.status,
                body: scrub_http_error_body(&resp.body),
            });
        }
        Ok(resp)
    }
}

fn normalize_language(language: Option<&str>) -> Result<Option<String>, LiveError> {
    let Some(raw) = language else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 16
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(LiveError::InvalidInput(format!(
            "invalid STT language tag `{trimmed}`; expected ISO-639-1/BCP-47 ASCII characters"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}
