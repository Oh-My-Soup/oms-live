//! Shared endpoint URL validation, header hygiene, redirect checks, built-in secret pattern
//! scrubbing, and terminal-safe error sanitization used across `stream`, `live`, and `voice`
//! (`RFC-0001 R19, B5`; `RFC-0002 CS-55, CS-85`).

#[cfg(any(feature = "stream", feature = "live-voice"))]
use std::{collections::BTreeMap, sync::OnceLock};

#[cfg(any(feature = "stream", feature = "live-voice"))]
use oms_sdk::sanitize_terminal_text;
#[cfg(any(feature = "stream", feature = "live-voice"))]
use regex::Regex;
#[cfg(any(feature = "stream", feature = "live-voice"))]
use url::Url;

#[cfg(any(feature = "stream", feature = "live-voice"))]
use crate::{
    LiveError,
    net_policy::{is_loopback_url, validate_url_host_ssrf},
};

/// Maximum UTF-8 byte length kept when surfacing an upstream HTTP error body (`CS-37`).
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) const MAX_ERROR_BODY_BYTES: usize = 2_048;

/// Built-in credential token introducers matched with a non-identifier left boundary so ordinary
/// words such as `desk-lamp` do not false-positive on `sk-`.
#[cfg(any(feature = "stream", feature = "live-voice"))]
const BUILTIN_TOKEN_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-proj-",
    "sk-live-",
    "sk-test-",
    "sk-or-v1-",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xapp-",
    "AIza",
    "AKIA",
    "ASIA",
    "hf_",
    "npm_",
    "pypi-",
    "sntryu_",
    "r8_",
    "gsk_",
    "pplx-",
    "eyJhbGciOi",
];

/// Header names callers may never supply directly because credentials belong exclusively to
/// `oms_sdk::HttpCredentialBroker` (`R19`, `CS-54`).
#[cfg(any(feature = "stream", feature = "live-voice"))]
const FORBIDDEN_CALLER_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
];

/// Compiled built-in credential regex matchers initialized once per process (`CS-21`).
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) struct BuiltinSecretMatchers {
    pem_block: Regex,
    pem_unterminated: Regex,
    #[cfg(feature = "stream")]
    pem_begin_line: Regex,
    #[cfg(feature = "stream")]
    pem_end_line: Regex,
    token_prefix: Regex,
    jwt: Regex,
    bearer: Regex,
    assignment: Regex,
    connection_url: Regex,
}

/// Stands for the place where a terminal wrapped a line. The patterns below accept it both as a
/// word boundary and as nothing at all, because the rows alone do not tell which one it was.
/// Normalized rows never contain it.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) const WRAP_MARK: char = '\u{1f}';

#[cfg(any(feature = "stream", feature = "live-voice"))]
static BUILTIN_MATCHERS: OnceLock<Option<BuiltinSecretMatchers>> = OnceLock::new();

#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn builtin_secret_matchers() -> Option<&'static BuiltinSecretMatchers> {
    BUILTIN_MATCHERS
        .get_or_init(|| {
            let escaped_prefixes: Vec<String> = BUILTIN_TOKEN_PREFIXES
                .iter()
                .map(|prefix| regex::escape(prefix))
                .collect();
            let token_source = format!(
                r#"(?:^|[^A-Za-z0-9_-])((?:{})[^\s'"`<>\\,;}}\]\)]+)"#,
                escaped_prefixes.join("|")
            );
            Some(BuiltinSecretMatchers {
                // The spaces of a marker are optional: a wrap swallows the one it replaces.
                pem_block: Regex::new(
                    r"(?s)-----BEGIN[A-Z0-9 \x1f]*PRIVATE[ \x1f]*KEY(?:[ \x1f]*BLOCK)?-----.*?-----END[A-Z0-9 \x1f]*PRIVATE[ \x1f]*KEY(?:[ \x1f]*BLOCK)?-----",
                )
                .ok()?,
                pem_unterminated: Regex::new(
                    r"(?s)-----BEGIN[A-Z0-9 \x1f]*PRIVATE[ \x1f]*KEY(?:[ \x1f]*BLOCK)?-----.*$",
                )
                .ok()?,
                #[cfg(feature = "stream")]
                pem_begin_line: Regex::new(
                    r"-----BEGIN[A-Z0-9 \x1f]*PRIVATE[ \x1f]*KEY(?:[ \x1f]*BLOCK)?-----",
                )
                .ok()?,
                #[cfg(feature = "stream")]
                pem_end_line: Regex::new(
                    r"-----END[A-Z0-9 \x1f]*PRIVATE[ \x1f]*KEY(?:[ \x1f]*BLOCK)?-----",
                )
                .ok()?,
                token_prefix: Regex::new(&token_source).ok()?,
                jwt: Regex::new(
                    r"(?:^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_\x1f-]{4,}\.\x1f?e\x1f?y\x1f?J[A-Za-z0-9_\x1f-]{4,}\.[A-Za-z0-9_\x1f-]{4,})",
                )
                .ok()?,
                bearer: Regex::new(
                    r#"(?i)(authorization(?:\\*["'])?[\s\x1f]*[:=][\s\x1f]*(?:\\*["'])?)?\b(bearer|basic|token)[ \t\x1f]+([A-Za-z0-9._~+/=\x1f-]{6,})"#,
                )
                .ok()?,
                // A quoted value counts without its closing quote, which a wrapped row or a
                // half-typed command does not have yet.
                assignment: Regex::new(
                    r#"(?:^|[^A-Za-z0-9_])["']?((?:[A-Za-z_][A-Za-z0-9_-]*)?(?i:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|AUTH|CREDENTIAL|PRIVATE|OAUTH|AUTHORIZATION)(?:(?:_|-)[A-Za-z0-9_-]*)?)(?:\\*["'])?[\s\x1f]*(?:=|:)[\s\x1f]*(?:\\*"([^"\r\n]{4,})|\\*'([^'\r\n]{4,})|([^\s"'`,;{}\[\]]{4,}))"#,
                )
                .ok()?,
                connection_url: Regex::new(
                    r#"(?i)[a-z][a-z0-9+.-]*://[^/:@?#\s"'<>]*:([^/?#@\s"'<>]+)@"#,
                )
                .ok()?,
            })
        })
        .as_ref()
}

/// Return the byte offset immediately after the last PEM private key begin marker on `plain`.
///
/// Fails closed (marks any non-empty row as entering PEM redaction) if matcher initialization
/// ever failed.
#[cfg(feature = "stream")]
pub(crate) fn last_pem_private_key_begin_end(plain: &str) -> Option<usize> {
    match builtin_secret_matchers() {
        Some(matchers) => matchers
            .pem_begin_line
            .find_iter(plain)
            .last()
            .map(|matched| matched.end()),
        None => (!plain.is_empty()).then_some(plain.len()),
    }
}

/// Return the byte offset immediately after the last PEM private key end marker on `plain`.
///
/// Fails closed (never closes an open PEM block) if matcher initialization ever failed.
#[cfg(feature = "stream")]
pub(crate) fn last_pem_private_key_end_end(plain: &str) -> Option<usize> {
    builtin_secret_matchers()?
        .pem_end_line
        .find_iter(plain)
        .last()
        .map(|matched| matched.end())
}

/// Return the byte offset of the first PEM private key end marker on `plain`.
#[cfg(feature = "stream")]
pub(crate) fn first_pem_private_key_end_start(plain: &str) -> Option<usize> {
    builtin_secret_matchers()?
        .pem_end_line
        .find(plain)
        .map(|matched| matched.start())
}

/// Whether the word after `basic` or `token` looks like a credential and not like the rest of an
/// English phrase such as "token counting" or "basic example".
#[cfg(any(feature = "stream", feature = "live-voice"))]
fn is_credential_like(word: &str) -> bool {
    word.split(WRAP_MARK).any(|part| {
        let part = part.trim_end_matches('.');
        part.len() >= 20
            || part.bytes().any(|byte| !byte.is_ascii_alphabetic())
            || part.bytes().filter(u8::is_ascii_uppercase).count() >= 3
    })
}

/// Collect byte spans of all built-in secrets (PEM private key blocks, API tokens, JWTs,
/// `Bearer`/`Basic`/`Token` auth headers, secret KV/JSON assignments, and connection URL
/// passwords) within plain text `plain` (`CS-55`, `CS-85`).
///
/// Fails closed by redacting the entire non-empty input if built-in matchers failed to initialize.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn collect_builtin_secret_spans(plain: &str) -> Vec<(usize, usize)> {
    let Some(matchers) = builtin_secret_matchers() else {
        return if plain.is_empty() {
            Vec::new()
        } else {
            vec![(0, plain.len())]
        };
    };
    let mut spans = Vec::new();

    // Multi-line PEM blocks first; fall back to unterminated PEM blocks fail-closed.
    let mut covered_pem_end = 0usize;
    for matched in matchers.pem_block.find_iter(plain) {
        spans.push((matched.start(), matched.end()));
        covered_pem_end = covered_pem_end.max(matched.end());
    }
    if let Some(tail) = plain.get(covered_pem_end..) {
        if let Some(unterminated) = matchers.pem_unterminated.find(tail) {
            let start = covered_pem_end.saturating_add(unterminated.start());
            let end = covered_pem_end.saturating_add(unterminated.end());
            spans.push((start, end));
        }
    }

    for captures in matchers.token_prefix.captures_iter(plain) {
        if let Some(matched) = captures.get(1) {
            spans.push((matched.start(), matched.end()));
        }
    }
    for captures in matchers.jwt.captures_iter(plain) {
        if let Some(matched) = captures.get(1) {
            spans.push((matched.start(), matched.end()));
        }
    }
    for captures in matchers.bearer.captures_iter(plain) {
        if let (Some(scheme), Some(matched)) = (captures.get(2), captures.get(3)) {
            if captures.get(1).is_some()
                || scheme.as_str().eq_ignore_ascii_case("bearer")
                || is_credential_like(matched.as_str())
            {
                spans.push((matched.start(), matched.end()));
            }
        }
    }
    for captures in matchers.assignment.captures_iter(plain) {
        if let Some(val) = captures
            .get(2)
            .or_else(|| captures.get(3))
            .or_else(|| captures.get(4))
        {
            spans.push((val.start(), val.end()));
        }
    }
    for captures in matchers.connection_url.captures_iter(plain) {
        if let Some(password) = captures.get(1) {
            spans.push((password.start(), password.end()));
        }
    }

    spans
}

/// Sort byte spans and merge the ones that overlap or touch.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn merge_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_unstable();
    spans.dedup_by(|(start, end), (_, last_end)| {
        let overlaps = *start <= *last_end;
        if overlaps {
            *last_end = (*last_end).max(*end);
        }
        overlaps
    });
    spans
}

/// Merge overlapping byte spans and replace each span in `text` with `placeholder`.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn replace_merged_spans(
    text: &str,
    mut spans: Vec<(usize, usize)>,
    placeholder: &str,
) -> String {
    spans.retain(|&(start, end)| {
        start < end && text.is_char_boundary(start) && text.is_char_boundary(end)
    });
    let merged = merge_spans(spans);

    let mut output = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        if let Some(prefix) = text.get(cursor..start) {
            output.push_str(prefix);
        }
        output.push_str(placeholder);
        cursor = end;
    }
    if let Some(tail) = text.get(cursor..) {
        output.push_str(tail);
    }
    output
}

/// Redact all built-in secrets in `plain` using `placeholder`.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn redact_builtin_secrets(plain: &str, placeholder: &str) -> String {
    let spans = collect_builtin_secret_spans(plain);
    replace_merged_spans(plain, spans, placeholder)
}

/// Reject caller-supplied credential headers so raw secrets cannot bypass `HttpCredentialBroker`.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn reject_forbidden_caller_headers(
    headers: &BTreeMap<String, String>,
) -> Result<(), LiveError> {
    for name in headers.keys() {
        let lower = name.trim().to_ascii_lowercase();
        if FORBIDDEN_CALLER_HEADERS.contains(&lower.as_str()) {
            return Err(LiveError::ForbiddenHeader { header: lower });
        }
    }
    Ok(())
}

/// Defense-in-depth post-response verification that no HTTP redirect occurred under
/// `RedirectPolicy::DenyAll` (`RFC-0001 B5`).
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn verify_deny_all_redirect_response(
    status: u16,
    redirect_count: u8,
) -> Result<(), LiveError> {
    if redirect_count > 0 || (300..=399).contains(&status) {
        return Err(LiveError::RedirectRejected {
            status,
            redirect_count,
        });
    }
    Ok(())
}

/// Format a URL for error messages without leaking embedded credentials or query strings.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn redact_url_for_error(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut parsed) => {
            if (!parsed.username().is_empty() || parsed.password().is_some())
                && (parsed.set_username("redacted").is_err() || parsed.set_password(None).is_err())
            {
                return "<redacted-url>".to_owned();
            }
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => truncate_utf8_chars(&sanitize_terminal_text(raw), 120),
    }
}

/// Validate an HTTP(S) broker endpoint URL against scheme, credential-hygiene, and SSRF rules:
/// - Rejects embedded username/password userinfo (`R19`, `CS-54`).
/// - Rejects fragments.
/// - Requires `https`, or `http` strictly on loopback when `allow_loopback_http` is `true`.
/// - Blocks private, loopback (unless explicitly allowed), link-local/metadata, CGNAT, ULA,
///   IPv4-mapped/compatible/translated, NAT64, 6to4, Teredo, and internal/metadata hostnames.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn validate_broker_http_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<Url, LiveError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| LiveError::InvalidUrl {
        url: redact_url_for_error(trimmed),
        reason: err.to_string(),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LiveError::InvalidUrl {
            url: redact_url_for_error(trimmed),
            reason: "embedded URL credentials are forbidden; use SecretHandleId".to_owned(),
        });
    }
    if parsed.fragment().is_some() {
        return Err(LiveError::InvalidUrl {
            url: redact_url_for_error(trimmed),
            reason: "URL fragments are not permitted on endpoint URLs".to_owned(),
        });
    }
    if parsed.host_str().is_none() {
        return Err(LiveError::InvalidUrl {
            url: redact_url_for_error(trimmed),
            reason: "endpoint URL must include a host".to_owned(),
        });
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback_http && is_loopback_url(&parsed) => {}
        "http" => {
            return Err(LiveError::InvalidUrl {
                url: redact_url_for_error(trimmed),
                reason: "plaintext http is forbidden for non-loopback endpoints".to_owned(),
            });
        }
        other => {
            return Err(LiveError::InvalidUrl {
                url: redact_url_for_error(trimmed),
                reason: format!("unsupported scheme `{other}`; expected https"),
            });
        }
    }
    validate_url_host_ssrf(&parsed, allow_loopback_http)?;
    Ok(parsed)
}

/// Validate a WebSocket endpoint URL (`wss`, or `ws` strictly on loopback when permitted) against
/// scheme, credential-hygiene, and SSRF rules.
#[cfg(feature = "live-voice")]
pub(crate) fn validate_ws_url(raw: &str, allow_loopback_ws: bool) -> Result<Url, LiveError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| LiveError::InvalidUrl {
        url: redact_url_for_error(trimmed),
        reason: err.to_string(),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LiveError::InvalidUrl {
            url: redact_url_for_error(trimmed),
            reason: "embedded URL credentials are forbidden; use SecretHandleId".to_owned(),
        });
    }
    if parsed.fragment().is_some() {
        return Err(LiveError::InvalidUrl {
            url: redact_url_for_error(trimmed),
            reason: "URL fragments are not permitted on WebSocket URLs".to_owned(),
        });
    }
    if parsed.host_str().is_none() {
        return Err(LiveError::InvalidUrl {
            url: redact_url_for_error(trimmed),
            reason: "WebSocket URL must include a host".to_owned(),
        });
    }
    match parsed.scheme() {
        "wss" => {}
        "ws" if allow_loopback_ws && is_loopback_url(&parsed) => {}
        "ws" => {
            return Err(LiveError::InvalidUrl {
                url: redact_url_for_error(trimmed),
                reason: "plaintext ws is forbidden for non-loopback endpoints".to_owned(),
            });
        }
        other => {
            return Err(LiveError::InvalidUrl {
                url: redact_url_for_error(trimmed),
                reason: format!("unsupported scheme `{other}`; expected wss"),
            });
        }
    }
    validate_url_host_ssrf(&parsed, allow_loopback_ws)?;
    Ok(parsed)
}

/// Truncate UTF-8 text to at most `max_chars` Unicode scalar values without byte-index slicing.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn truncate_utf8_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Truncate UTF-8 text to at most `max_bytes` UTF-8 bytes on a character boundary.
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for ch in text.chars() {
        let len = ch.len_utf8();
        match used.checked_add(len) {
            Some(next) if next <= max_bytes => {
                out.push(ch);
                used = next;
            }
            _ => break,
        }
    }
    out
}

/// Sanitize untrusted text for single-line terminal display by removing all ANSI/OSC/CSI/C0/C1
/// and Unicode bidi control sequences and collapsing line breaks (`CS-55`).
#[cfg(feature = "stream")]
pub(crate) fn sanitize_single_line_terminal(text: &str) -> String {
    let cleaned = sanitize_terminal_text(text);
    cleaned
        .chars()
        .map(|ch| if ch == '\n' || ch == '\t' { ' ' } else { ch })
        .collect()
}

/// Scrub an upstream HTTP or protocol error body: decode lossily, strip terminal escape
/// sequences, redact all built-in secrets (JSON/KV keys, Bearer/Basic/Token headers, JWTs,
/// provider prefixes, connection URL passwords, full/unterminated PEM private key blocks),
/// collapse whitespace, and cap byte length (`CS-37`, `CS-55`).
#[cfg(any(feature = "stream", feature = "live-voice"))]
pub(crate) fn scrub_http_error_body(bytes: &[u8]) -> String {
    let limited = bytes.get(..MAX_ERROR_BODY_BYTES).unwrap_or(bytes);
    let text = String::from_utf8_lossy(limited);
    let sanitized = sanitize_terminal_text(&text);
    let redacted = redact_builtin_secrets(&sanitized, "[REDACTED]");
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "empty error body".to_owned()
    } else {
        truncate_utf8_bytes(&collapsed, MAX_ERROR_BODY_BYTES)
    }
}

/// Strip ANSI CSI, OSC, DCS, APC, and single-ESC sequences so secret scanners inspect plain text
/// even when credentials span style boundaries (`CS-55`).
#[cfg(feature = "stream")]
pub(crate) fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\x1b' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                for seq_ch in chars.by_ref() {
                    if ('@'..='~').contains(&seq_ch) {
                        break;
                    }
                }
            }
            Some(']' | '_' | 'P' | '^') => {
                chars.next();
                while let Some(seq_ch) = chars.next() {
                    if seq_ch == '\x07' {
                        break;
                    }
                    if seq_ch == '\x1b' && chars.peek().copied() == Some('\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) => {
                while let Some(seq_ch) = chars.peek().copied() {
                    if (' '..='/').contains(&seq_ch) {
                        chars.next();
                    } else {
                        if ('0'..='~').contains(&seq_ch) {
                            chars.next();
                        }
                        break;
                    }
                }
            }
            None => {}
        }
    }
    out
}

/// Inspect an OSC 8 hyperlink payload (`8;<params>;<uri>`) across raw and percent-decoded
/// parameters, URI, host, path, query key/value pairs, and fragment segments using `is_secret`
/// so credentials embedded in hyperlinks can never bypass redaction (`CS-55`).
#[cfg(feature = "stream")]
pub(crate) fn osc8_payload_has_secret(
    payload: &str,
    mut is_secret: impl FnMut(&str) -> bool,
) -> bool {
    let Some(after_prefix) = payload.strip_prefix("8;") else {
        return false;
    };
    let Some((params, uri)) = after_prefix.split_once(';') else {
        return false;
    };

    if !params.is_empty() {
        if osc8_text_has_secret(params, &mut is_secret) {
            return true;
        }
        for part in params.split(':') {
            if part.is_empty() {
                continue;
            }
            if osc8_text_has_secret(part, &mut is_secret) {
                return true;
            }
            if let Some((raw_key, raw_val)) = part.split_once('=') {
                let key = percent_decode_lossy(raw_key);
                let val = percent_decode_lossy(raw_val);
                if kv_pair_has_secret(&key, &val, &mut is_secret) {
                    return true;
                }
            }
        }
    }

    if uri.is_empty() {
        return false;
    }
    if osc8_text_has_secret(uri, &mut is_secret) {
        return true;
    }

    if let Ok(parsed) = Url::parse(uri) {
        if let Some(host) = parsed.host_str() {
            if osc8_text_has_secret(host, &mut is_secret) {
                return true;
            }
        }
        if osc8_text_has_secret(parsed.path(), &mut is_secret) {
            return true;
        }
        for (key, value) in parsed.query_pairs() {
            if kv_pair_has_secret(&key, &value, &mut is_secret) {
                return true;
            }
        }
        if let Some(fragment) = parsed.fragment() {
            if osc8_fragment_has_secret(fragment, &mut is_secret) {
                return true;
            }
        }
    }

    false
}

#[cfg(feature = "stream")]
fn osc8_text_has_secret(text: &str, is_secret: &mut dyn FnMut(&str) -> bool) -> bool {
    if is_secret(text) {
        return true;
    }
    if text.contains('%') {
        let decoded = percent_decode_lossy(text);
        if decoded != text && is_secret(&decoded) {
            return true;
        }
    }
    false
}

#[cfg(feature = "stream")]
fn osc8_fragment_has_secret(fragment: &str, is_secret: &mut dyn FnMut(&str) -> bool) -> bool {
    if osc8_text_has_secret(fragment, is_secret) {
        return true;
    }
    for segment in fragment.split('&') {
        if segment.is_empty() {
            continue;
        }
        if osc8_text_has_secret(segment, is_secret) {
            return true;
        }
        if segment.contains('+') || segment.contains('%') {
            let form_decoded = decode_form_component_lossy(segment);
            if form_decoded != segment && is_secret(&form_decoded) {
                return true;
            }
        }
        if let Some((raw_key, raw_val)) = segment.split_once('=') {
            let key = decode_form_component_lossy(raw_key);
            let val = decode_form_component_lossy(raw_val);
            if kv_pair_has_secret(&key, &val, is_secret) {
                return true;
            }
        }
    }
    false
}

#[cfg(feature = "stream")]
fn kv_pair_has_secret(key: &str, value: &str, is_secret: &mut dyn FnMut(&str) -> bool) -> bool {
    if is_secret(key) || is_secret(value) {
        return true;
    }
    let combined = format!("{key}={value}");
    if is_secret(&combined) {
        return true;
    }
    if !value.trim().is_empty() && value.chars().any(char::is_whitespace) {
        let single_line = value.replace(['"', '\r', '\n'], " ");
        let quoted = format!("{key}=\"{single_line}\"");
        if is_secret(&quoted) {
            return true;
        }
    }
    false
}

#[cfg(feature = "stream")]
fn decode_form_component_lossy(input: &str) -> String {
    let with_spaces = input.replace('+', " ");
    percent_decode_lossy(&with_spaces)
}

#[cfg(feature = "stream")]
fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            if let (Some(&hi), Some(&lo)) = (
                bytes.get(index.saturating_add(1)),
                bytes.get(index.saturating_add(2)),
            ) {
                if let (Some(high), Some(low)) = (hex_nibble(hi), hex_nibble(lo)) {
                    decoded.push(high.saturating_mul(16).saturating_add(low));
                    index = index.saturating_add(3);
                    continue;
                }
            }
        }
        decoded.push(byte);
        index = index.saturating_add(1);
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

#[cfg(feature = "stream")]
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
