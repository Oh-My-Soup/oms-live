//! Mandatory verified terminal-row and frame redaction backed by `oms-redaction-kernel`
//! (`RFC-0001 R7, B5`; `RFC-0002 CS-54, CS-55`).
//!
//! Every row emitted by [`crate::stream::PaintEncoder`], persisted by
//! [`crate::stream::StreamRecorder`], multiplexed by [`crate::stream::StreamMuxHost`], or
//! uploaded by [`crate::stream::ClipUploader`] passes through [`StreamRedactor`]. The
//! redactor unconditionally invokes [`oms_redaction_kernel::VerifiedMultiLiteralRedactor`]
//! alongside built-in credential prefix, secret assignment, connection-URL password, and PEM
//! private-key scanners on ANSI-stripped text so styling codes can never smuggle credentials.
//! `row_redaction` applies it across rows, for secrets that the terminal wraps.

use std::fmt;

use oms_redaction_kernel::{LiteralRule, VerifiedMultiLiteralRedactor};
use regex::Regex;

use crate::{
    LiveError,
    scrub::{
        WRAP_MARK, collect_builtin_secret_spans, osc8_payload_has_secret, replace_merged_spans,
        strip_ansi_sequences,
    },
    stream::{protocol::StreamRow, row_redaction::WrappedLine},
};

/// Irreversible placeholder emitted in place of redacted secret spans.
pub const REDACTION_PLACEHOLDER: &str = "••••••";

/// Minimum byte length for registered literal secrets (`CS-55`).
pub const MIN_PLAIN_SECRET_BYTES: usize = 8;

/// Prefix length tracked so partially typed registered secrets are redacted immediately.
pub const MIN_TYPED_PREFIX_BYTES: usize = 6;

/// Maximum length in bytes of a single literal secret rule compiled into `oms-redaction-kernel`.
pub const MAX_REDACTION_PATTERN_BYTES: usize = 4_096;

/// Maximum number of literal or regex rules accepted by a [`StreamRedactor`] (`CS-37`).
pub const MAX_REDACTION_RULES: usize = 2_048;

/// Configuration for building a [`StreamRedactor`].
#[derive(Clone, Default)]
pub struct StreamRedactorConfig {
    /// Registered plain-text secrets (entries shorter than [`MIN_PLAIN_SECRET_BYTES`] are ignored
    /// so short placeholders do not garble normal terminal text, per `CS-55`).
    pub literal_secrets: Vec<String>,
    /// Optional extra regular expression patterns supplied by the caller.
    pub extra_patterns: Vec<String>,
}

impl fmt::Debug for StreamRedactorConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamRedactorConfig")
            .field("literal_secret_count", &self.literal_secrets.len())
            .field("extra_pattern_count", &self.extra_patterns.len())
            .finish()
    }
}

#[derive(Clone)]
struct TrackedLiteral {
    value: String,
    prefix: String,
}

/// Registered secrets that are found from their first characters on, even while incomplete.
#[derive(Clone, Default)]
struct TrackedLiterals {
    literals: Vec<TrackedLiteral>,
    /// Matches any [`TrackedLiteral::prefix`], so that text without one skips the search for each.
    prefixes: Option<Regex>,
}

impl TrackedLiterals {
    fn new(secrets: impl IntoIterator<Item = String>) -> Result<Self, LiveError> {
        let literals: Vec<TrackedLiteral> = secrets
            .into_iter()
            .map(|value| TrackedLiteral {
                prefix: value.chars().take(MIN_TYPED_PREFIX_BYTES).collect(),
                value,
            })
            .filter(|tracked| tracked.prefix.len() >= MIN_TYPED_PREFIX_BYTES)
            .collect();
        let prefixes = if literals.is_empty() {
            None
        } else {
            let escaped: Vec<String> = literals
                .iter()
                .map(|tracked| regex::escape(&tracked.prefix))
                .collect();
            Some(compile_regex(&escaped.join("|"))?)
        };
        Ok(Self { literals, prefixes })
    }

    fn collect_spans(&self, plain: &str, spans: &mut Vec<(usize, usize)>) {
        if !self
            .prefixes
            .as_ref()
            .is_some_and(|prefixes| prefixes.is_match(plain))
        {
            return;
        }
        let plain_bytes = plain.as_bytes();
        for tracked in &self.literals {
            let secret_bytes = tracked.value.as_bytes();
            let prefix_len = tracked.prefix.len();
            let mut search_from = 0usize;
            while let Some(tail) = plain.get(search_from..) {
                let Some(rel) = tail.find(&tracked.prefix) else {
                    break;
                };
                let Some(start) = search_from.checked_add(rel) else {
                    break;
                };
                let mut matched_len = prefix_len;
                while matched_len < secret_bytes.len() {
                    let Some(plain_idx) = start.checked_add(matched_len) else {
                        break;
                    };
                    if plain_bytes.get(plain_idx) != secret_bytes.get(matched_len) {
                        break;
                    }
                    matched_len = matched_len.saturating_add(1);
                }
                let mut end = start.saturating_add(matched_len).min(plain.len());
                while end < plain.len() && !plain.is_char_boundary(end) {
                    end = end.saturating_add(1);
                }
                if start < end {
                    spans.push((start, end));
                }
                let step = tail
                    .get(rel..)
                    .and_then(|rest| rest.chars().next())
                    .map_or(1, char::len_utf8);
                let Some(next) = start.checked_add(step) else {
                    break;
                };
                search_from = next;
            }
        }
    }
}

/// Irreversible, conservative redactor combining `oms-redaction-kernel` verified literal
/// redaction with built-in credential and multi-line PEM private-key scanners (`CS-55`).
#[derive(Clone)]
pub struct StreamRedactor {
    kernel: VerifiedMultiLiteralRedactor,
    tracked_literals: TrackedLiterals,
    /// The registered secrets that contain whitespace, without it: a wrap may swallow a space.
    squeezed_literals: TrackedLiterals,
    extra_regexes: Vec<Regex>,
}

impl fmt::Debug for StreamRedactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamRedactor")
            .field("kernel_rule_count", &self.kernel.rule_count())
            .field("extra_regex_count", &self.extra_regexes.len())
            .finish_non_exhaustive()
    }
}

impl StreamRedactor {
    /// Construct a [`StreamRedactor`] with the mandatory built-in credential detectors and
    /// `oms-redaction-kernel` engine (with zero caller-registered literal secrets).
    pub fn with_builtin_rules() -> Result<Self, LiveError> {
        Self::new(StreamRedactorConfig::default())
    }

    /// Construct a [`StreamRedactor`] from configured literal secrets and optional extra regexes.
    ///
    /// Every eligible literal secret is compiled into [`oms_redaction_kernel::LiteralRule`] and
    /// enforced by [`oms_redaction_kernel::VerifiedMultiLiteralRedactor`].
    pub fn new(config: StreamRedactorConfig) -> Result<Self, LiveError> {
        if config.literal_secrets.len() > MAX_REDACTION_RULES {
            return Err(LiveError::LimitExceeded {
                resource: "literal redaction rules",
                actual: config.literal_secrets.len(),
                max: MAX_REDACTION_RULES,
            });
        }
        if config.extra_patterns.len() > MAX_REDACTION_RULES {
            return Err(LiveError::LimitExceeded {
                resource: "regex redaction rules",
                actual: config.extra_patterns.len(),
                max: MAX_REDACTION_RULES,
            });
        }

        let mut rules = Vec::new();
        let mut seen = std::collections::BTreeSet::new();

        for secret in config.literal_secrets {
            if secret.len() < MIN_PLAIN_SECRET_BYTES {
                continue;
            }
            if secret.len() > MAX_REDACTION_PATTERN_BYTES {
                return Err(LiveError::LimitExceeded {
                    resource: "redaction literal byte length",
                    actual: secret.len(),
                    max: MAX_REDACTION_PATTERN_BYTES,
                });
            }
            if !seen.insert(secret.clone()) {
                continue;
            }
            rules.push(LiteralRule::new(
                secret.as_bytes().to_vec(),
                REDACTION_PLACEHOLDER.as_bytes().to_vec(),
            ));
        }

        let kernel = VerifiedMultiLiteralRedactor::new(rules, MAX_REDACTION_PATTERN_BYTES)?;
        let squeezed_literals = TrackedLiterals::new(
            seen.iter()
                .filter(|secret| secret.contains(char::is_whitespace))
                .map(|secret| secret.split_whitespace().collect::<String>())
                .filter(|squeezed| squeezed.len() >= MIN_PLAIN_SECRET_BYTES),
        )?;
        let tracked_literals = TrackedLiterals::new(seen)?;

        let mut extra_regexes = Vec::with_capacity(config.extra_patterns.len());
        for pattern in config.extra_patterns {
            if pattern.is_empty() {
                return Err(LiveError::InvalidInput(
                    "custom redaction regex pattern must not be empty".to_owned(),
                ));
            }
            if pattern.len() > MAX_REDACTION_PATTERN_BYTES {
                return Err(LiveError::LimitExceeded {
                    resource: "custom redaction regex bytes",
                    actual: pattern.len(),
                    max: MAX_REDACTION_PATTERN_BYTES,
                });
            }
            extra_regexes.push(compile_regex(&pattern)?);
        }

        Ok(Self {
            kernel,
            tracked_literals,
            squeezed_literals,
            extra_regexes,
        })
    }

    /// Number of literal secret rules compiled into the underlying `oms-redaction-kernel`.
    pub fn kernel_rule_count(&self) -> usize {
        self.kernel.rule_count()
    }

    /// Run the mandatory `oms-redaction-kernel` pass over raw bytes.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        self.kernel.redact_bytes(input)
    }

    /// Stream arbitrary byte chunks through a fresh `oms-redaction-kernel`
    /// [`VerifiedMultiLiteralRedactor`] instance, preserving prefix safety across chunk splits.
    pub fn redact_stream_chunks(&self, chunks: &[&[u8]]) -> Vec<u8> {
        let mut streaming = self.kernel.clone();
        let mut output = Vec::new();
        for chunk in chunks {
            output.extend_from_slice(&streaming.push_chunk(chunk));
        }
        output.extend_from_slice(&streaming.finish());
        output
    }

    /// Redact one terminal row or multi-line string.
    ///
    /// Runs `oms-redaction-kernel` verified literal redaction AND built-in pattern, full/unterminated
    /// PEM private-key, assignment, URL, and prefix scanning over ANSI-stripped text. Whenever any
    /// sensitive span is matched, ANSI styling is stripped on that row so escape boundaries can
    /// never leak split secret fragments.
    pub fn redact_row(&self, row: &str) -> StreamRow {
        self.redact_plain_row(row, &strip_ansi_sequences(row), Vec::new())
    }

    /// Redact `row`, whose ANSI-stripped text is `plain`, including the byte `spans` of `plain`
    /// that were found by scanning it together with its neighboring rows.
    pub(crate) fn redact_plain_row(
        &self,
        row: &str,
        plain: &str,
        mut spans: Vec<(usize, usize)>,
    ) -> StreamRow {
        spans.extend(self.collect_sensitive_spans(plain));
        let has_spans = !spans.is_empty();
        let replaced = replace_merged_spans(plain, spans, REDACTION_PLACEHOLDER);

        // Mandatory `oms-redaction-kernel` pass over whatever the pattern scanners left.
        let kernel_bytes = self.kernel.redact_bytes(replaced.as_bytes());
        if has_spans || kernel_bytes.as_slice() != plain.as_bytes() {
            String::from_utf8_lossy(&kernel_bytes).into_owned()
        } else if row.contains("\x1b]8;") {
            self.strip_secret_osc8_sequences(row)
        } else {
            row.to_owned()
        }
    }

    /// Return `true` when `plain` matches any registered literal secret (via
    /// `oms-redaction-kernel`), typed secret prefix, extra regex, or built-in secret rule.
    pub(crate) fn contains_secret(&self, plain: &str) -> bool {
        if plain.is_empty() {
            return false;
        }
        let kernel_bytes = self.kernel.redact_bytes(plain.as_bytes());
        if kernel_bytes.as_slice() != plain.as_bytes() {
            return true;
        }
        !self.collect_sensitive_spans(plain).is_empty()
    }

    /// Return `true` when an OSC 8 hyperlink payload (`8;<params>;<uri>`) carries any secret
    /// matched by this redactor (`CS-55`).
    pub(crate) fn osc8_payload_contains_secret(&self, payload: &str) -> bool {
        osc8_payload_has_secret(payload, |text| self.contains_secret(text))
    }

    pub(crate) fn collect_sensitive_spans(&self, plain: &str) -> Vec<(usize, usize)> {
        let mut spans = collect_builtin_secret_spans(plain);

        self.collect_extra_spans(plain, &mut spans);
        self.tracked_literals.collect_spans(plain, &mut spans);
        spans
    }

    /// Collect the spans of `line.marked` that hold secrets, whichever wraps of it stand for a
    /// space and whichever for nothing.
    pub(crate) fn collect_wrapped_spans(&self, line: &WrappedLine) -> Vec<(usize, usize)> {
        let mut spans = collect_builtin_secret_spans(&line.marked);
        spans.extend(
            self.collect_sensitive_spans(&line.tight)
                .into_iter()
                .map(|span| line.span_in_marked(span)),
        );
        if !self.extra_regexes.is_empty() {
            // As long as `marked`, so that the spans need no mapping.
            self.collect_extra_spans(&line.marked.replace(WRAP_MARK, " "), &mut spans);
        }
        if self.squeezed_literals.prefixes.is_some() {
            let mut squeezed = String::with_capacity(line.marked.len());
            let mut positions = Vec::with_capacity(line.marked.len());
            for (index, ch) in line.marked.char_indices() {
                if ch != WRAP_MARK && !ch.is_whitespace() {
                    squeezed.push(ch);
                    positions.extend((index..).take(ch.len_utf8()));
                }
            }
            let mut found = Vec::new();
            self.squeezed_literals.collect_spans(&squeezed, &mut found);
            spans.extend(found.into_iter().filter_map(|(start, end)| {
                let last = *positions.get(end.checked_sub(1)?)?;
                Some((*positions.get(start)?, last.saturating_add(1)))
            }));
        }
        spans
    }

    fn collect_extra_spans(&self, plain: &str, spans: &mut Vec<(usize, usize)>) {
        for regex in &self.extra_regexes {
            for matched in regex.find_iter(plain) {
                if matched.start() < matched.end() {
                    spans.push((matched.start(), matched.end()));
                }
            }
        }
    }

    fn strip_secret_osc8_sequences(&self, row: &str) -> String {
        let bytes = row.as_bytes();
        let mut output = String::with_capacity(row.len());
        let mut cursor = 0usize;
        let mut index = 0usize;

        while index < bytes.len() {
            let is_osc8 = bytes.get(index) == Some(&0x1b)
                && bytes.get(index.saturating_add(1)) == Some(&b']')
                && row
                    .get(index.saturating_add(2)..)
                    .is_some_and(|rest| rest.starts_with("8;"));
            if !is_osc8 {
                let step = row
                    .get(index..)
                    .and_then(|rest| rest.chars().next())
                    .map_or(1, char::len_utf8);
                index = index.saturating_add(step);
                continue;
            }

            let payload_start = index.saturating_add(2);
            let mut end = payload_start;
            let mut terminated = false;
            let mut terminated_by_st = false;
            while end < bytes.len() {
                if bytes.get(end) == Some(&0x07) {
                    terminated = true;
                    break;
                }
                if bytes.get(end) == Some(&0x1b) && bytes.get(end.saturating_add(1)) == Some(&b'\\')
                {
                    terminated = true;
                    terminated_by_st = true;
                    break;
                }
                end = end.saturating_add(1);
            }

            if !terminated {
                if let Some(prefix) = row.get(cursor..index) {
                    output.push_str(prefix);
                }
                return output;
            }

            let terminator_len = if terminated_by_st { 2usize } else { 1usize };
            let sequence_end = end.saturating_add(terminator_len).min(bytes.len());
            let payload = row.get(payload_start..end).unwrap_or("");
            if self.osc8_payload_contains_secret(payload) {
                if let Some(prefix) = row.get(cursor..index) {
                    output.push_str(prefix);
                }
                cursor = sequence_end;
            }
            index = sequence_end;
        }

        if let Some(tail) = row.get(cursor..) {
            output.push_str(tail);
        }
        output
    }
}

fn compile_regex(pattern: &str) -> Result<Regex, LiveError> {
    Regex::new(pattern)
        .map_err(|err| LiveError::InvalidInput(format!("invalid redaction regex pattern: {err}")))
}
