//! Brokered clip uploader for `.ompcast` recordings (`RFC-0001 R19, B5`; `RFC-0002 CS-54, CS-55`).
//!
//! All uploads validate and re-redact the recording through [`crate::stream::StreamRedactor`],
//! gzip-compress the NDJSON body in pure Rust, and dispatch strictly through
//! [`oms_sdk::HttpCredentialBroker`] using an opaque [`oms_contracts::SecretHandleId`] and
//! [`oms_contracts::RedirectPolicy::DenyAll`].

use std::{collections::BTreeMap, io::Write, sync::Arc};

use flate2::{Compression, write::GzEncoder};
use oms_contracts::{
    CapabilityEpoch, CredentialScope, HttpBrokerRequest, LeaseEpoch, PolicyEpoch, RedirectPolicy,
    SecretHandleId,
};
use oms_sdk::HttpCredentialBroker;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    LiveError,
    net_policy::{DnsResolver, TokioDnsResolver, resolve_and_pin_url},
    scrub::{
        reject_forbidden_caller_headers, scrub_http_error_body, truncate_utf8_chars,
        validate_broker_http_url, verify_deny_all_redirect_response,
    },
    stream::{
        protocol::{CLIP_DESCRIPTION_MAX_CHARS, STREAM_TITLE_MAX_CHARS},
        recorder::{MAX_RECORDING_BYTES, parse_recording},
        redactor::StreamRedactor,
    },
};

/// Canonical clip upload route appended to the configured stream server base URL.
pub const CLIP_UPLOAD_ROUTE: &str = "/api/clips";

/// Default timeout in milliseconds for clip upload requests (`CS-37`).
pub const DEFAULT_CLIP_UPLOAD_TIMEOUT_MS: u64 = 30_000;

/// Maximum accepted response body size from the clip server (`64 KiB`, `CS-37`).
const MAX_CLIP_RESPONSE_BYTES: usize = 64 * 1024;

/// Validated clip server configuration carrying an opaque [`SecretHandleId`] (zero raw tokens).
#[derive(Debug, Clone)]
pub struct ClipUploadConfig {
    upload_url: Url,
    allow_loopback_http: bool,
    secret_handle: SecretHandleId,
    credential_scope: Option<CredentialScope>,
    extra_headers: BTreeMap<String, String>,
    timeout_ms: u64,
    lease_epoch: LeaseEpoch,
    policy_epoch: PolicyEpoch,
    capability_epoch: CapabilityEpoch,
}

impl ClipUploadConfig {
    /// Build a validated HTTPS clip upload configuration (refuses non-HTTPS and embedded URL
    /// credentials fail-closed).
    pub fn new(
        server_base_url: &str,
        secret_handle: SecretHandleId,
        lease_epoch: LeaseEpoch,
        policy_epoch: PolicyEpoch,
        capability_epoch: CapabilityEpoch,
    ) -> Result<Self, LiveError> {
        Self::new_with_loopback_policy(
            server_base_url,
            secret_handle,
            lease_epoch,
            policy_epoch,
            capability_epoch,
            false,
        )
    }

    /// Build a clip upload configuration that optionally permits plaintext `http://` strictly to
    /// loopback hosts (`127.0.0.1`, `::1`, `localhost`) for local integration testing.
    pub fn new_with_loopback_policy(
        server_base_url: &str,
        secret_handle: SecretHandleId,
        lease_epoch: LeaseEpoch,
        policy_epoch: PolicyEpoch,
        capability_epoch: CapabilityEpoch,
        allow_loopback_http: bool,
    ) -> Result<Self, LiveError> {
        let mut base = validate_broker_http_url(server_base_url, allow_loopback_http)?;
        let trimmed_path = base.path().trim_end_matches('/');
        let upload_path = format!("{trimmed_path}{CLIP_UPLOAD_ROUTE}");
        base.set_path(&upload_path);
        Ok(Self {
            upload_url: base,
            allow_loopback_http,
            secret_handle,
            credential_scope: None,
            extra_headers: BTreeMap::new(),
            timeout_ms: DEFAULT_CLIP_UPLOAD_TIMEOUT_MS,
            lease_epoch,
            policy_epoch,
            capability_epoch,
        })
    }

    /// Attach optional non-credential HTTP headers (refuses `Authorization`, `Cookie`,
    /// `X-Api-Key`, etc. fail-closed per `R19`).
    pub fn with_extra_headers(
        mut self,
        headers: BTreeMap<String, String>,
    ) -> Result<Self, LiveError> {
        reject_forbidden_caller_headers(&headers)?;
        self.extra_headers = headers;
        Ok(self)
    }

    /// Attach an optional [`CredentialScope`] for scoped broker verification.
    pub fn with_credential_scope(mut self, scope: CredentialScope) -> Self {
        self.credential_scope = Some(scope);
        self
    }

    /// Override the upload timeout in milliseconds (must be non-zero).
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, LiveError> {
        if timeout_ms == 0 {
            return Err(LiveError::InvalidInput(
                "clip upload timeout_ms must be > 0".to_owned(),
            ));
        }
        self.timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Resolved clip upload endpoint URL.
    pub fn upload_url(&self) -> &str {
        self.upload_url.as_str()
    }

    /// Opaque broker secret handle used for bearer authorization.
    pub fn secret_handle(&self) -> &SecretHandleId {
        &self.secret_handle
    }
}

/// Request payload passed to [`ClipUploader::upload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipUploadRequest {
    /// Raw `.ompcast` NDJSON recording text (validated and re-redacted prior to upload).
    pub recording_ndjson: String,
    /// Optional replacement clip title (capped at [`STREAM_TITLE_MAX_CHARS`]).
    pub title: Option<String>,
    /// Optional clip description (capped at [`CLIP_DESCRIPTION_MAX_CHARS`]).
    pub description: Option<String>,
}

/// Response returned by a clip server after publishing an `.ompcast` capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipUploadResponse {
    /// Server-assigned clip identifier.
    pub id: String,
    /// Public clip URL.
    pub url: String,
}

#[derive(Debug, Deserialize)]
struct ClipServerErrorBody {
    error: Option<String>,
}

/// Brokered `.ompcast` clip uploader enforcing mandatory redaction, single-shot DNS pinning
/// (`execute_http_pinned`), and `RedirectPolicy::DenyAll`.
pub struct ClipUploader {
    broker: Arc<dyn HttpCredentialBroker>,
    redactor: StreamRedactor,
    dns_resolver: Arc<dyn DnsResolver>,
}

impl ClipUploader {
    /// Construct a new [`ClipUploader`] backed by `broker`, mandatory `redactor`, and the default
    /// [`TokioDnsResolver`].
    pub fn new(broker: Arc<dyn HttpCredentialBroker>, redactor: StreamRedactor) -> Self {
        Self {
            broker,
            redactor,
            dns_resolver: Arc::new(TokioDnsResolver::default()),
        }
    }

    /// Supply a custom [`DnsResolver`] (for deterministic offline tests or custom pinning).
    pub fn with_dns_resolver(mut self, dns_resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = dns_resolver;
        self
    }

    /// Validate, re-redact, gzip-compress, and upload an `.ompcast` clip through
    /// [`HttpCredentialBroker`] with [`RedirectPolicy::DenyAll`].
    pub async fn upload(
        &self,
        config: &ClipUploadConfig,
        request: &ClipUploadRequest,
    ) -> Result<ClipUploadResponse, LiveError> {
        if request.recording_ndjson.len() > MAX_RECORDING_BYTES {
            return Err(LiveError::LimitExceeded {
                resource: "clip recording bytes",
                actual: request.recording_ndjson.len(),
                max: MAX_RECORDING_BYTES,
            });
        }

        let mut recording = parse_recording(&request.recording_ndjson)?;
        if let Some(title) = &request.title {
            let trimmed = title.trim();
            if trimmed.is_empty() {
                return Err(LiveError::InvalidInput(
                    "clip title must not be empty when specified".to_owned(),
                ));
            }
            if trimmed.chars().count() > STREAM_TITLE_MAX_CHARS {
                return Err(LiveError::LimitExceeded {
                    resource: "clip title characters",
                    actual: trimmed.chars().count(),
                    max: STREAM_TITLE_MAX_CHARS,
                });
            }
            recording.header.title = trimmed.to_owned();
        }
        if let Some(description) = &request.description {
            let trimmed = description.trim();
            if trimmed.chars().count() > CLIP_DESCRIPTION_MAX_CHARS {
                return Err(LiveError::LimitExceeded {
                    resource: "clip description characters",
                    actual: trimmed.chars().count(),
                    max: CLIP_DESCRIPTION_MAX_CHARS,
                });
            }
            recording.header.description = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            };
        }

        // Mandatory verified redaction pass prior to compression and network egress (CS-55).
        let redacted = recording.redact_with(&self.redactor);
        let ndjson = redacted.to_ndjson()?;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(ndjson.as_bytes())?;
        let compressed = encoder.finish()?;

        reject_forbidden_caller_headers(&config.extra_headers)?;
        let mut headers = config.extra_headers.clone();
        headers.insert("content-type".to_owned(), "application/x-ndjson".to_owned());
        headers.insert("content-encoding".to_owned(), "gzip".to_owned());

        let broker_req = HttpBrokerRequest {
            method: "POST".to_owned(),
            url: config.upload_url.to_string(),
            headers,
            body: compressed,
            secret_handle: Some(config.secret_handle.clone()),
            credential_header: Some("authorization".to_owned()),
            credential_prefix: Some("Bearer ".to_owned()),
            credential_scope: config.credential_scope.clone(),
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: config.timeout_ms,
            lease_epoch: config.lease_epoch,
            policy_epoch: config.policy_epoch,
            capability_epoch: config.capability_epoch,
        };

        let pinned_addrs = resolve_and_pin_url(
            &config.upload_url,
            config.allow_loopback_http,
            self.dns_resolver.as_ref(),
        )
        .await?;

        let response = self
            .broker
            .execute_http_pinned(broker_req, &pinned_addrs)
            .await?;
        verify_deny_all_redirect_response(response.status, response.redirect_count)?;

        if response.body.len() > MAX_CLIP_RESPONSE_BYTES {
            return Err(LiveError::LimitExceeded {
                resource: "clip upload response bytes",
                actual: response.body.len(),
                max: MAX_CLIP_RESPONSE_BYTES,
            });
        }

        if !(200..=299).contains(&response.status) {
            let scrubbed = serde_json::from_slice::<ClipServerErrorBody>(&response.body)
                .ok()
                .and_then(|parsed| parsed.error)
                .map_or_else(
                    || {
                        self.redactor
                            .redact_row(&scrub_http_error_body(&response.body))
                    },
                    |msg| {
                        self.redactor
                            .redact_row(&scrub_http_error_body(msg.as_bytes()))
                    },
                );
            return Err(LiveError::HttpStatus {
                status: response.status,
                body: scrubbed,
            });
        }

        let parsed: ClipUploadResponse = serde_json::from_slice(&response.body).map_err(|err| {
            LiveError::MalformedProtocol(format!("unexpected clip server response: {err}"))
        })?;
        if parsed.id.trim().is_empty() || parsed.url.trim().is_empty() {
            return Err(LiveError::MalformedProtocol(
                "clip server response missing id or url".to_owned(),
            ));
        }
        let validated_url = validate_broker_http_url(&parsed.url, config.allow_loopback_http)?;

        Ok(ClipUploadResponse {
            id: truncate_utf8_chars(parsed.id.trim(), 128),
            url: validated_url.to_string(),
        })
    }
}
