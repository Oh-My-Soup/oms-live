//! Mandatory verified terminal-row and frame redaction backed by `oms-redaction-kernel`
//! (`RFC-0001 R7, B5`; `RFC-0002 CS-54, CS-55`).
//!
//! Every row emitted by [`crate::stream::PaintEncoder`], persisted by
//! [`crate::stream::StreamRecorder`], multiplexed by [`crate::stream::StreamMuxHost`], or
//! uploaded by [`crate::stream::ClipUploader`] passes through [`StreamRedactor`]. The
//! redactor unconditionally invokes [`oms_redaction_kernel::VerifiedMultiLiteralRedactor`]
//! alongside built-in credential prefix, secret assignment, connection-URL password, and
//! multi-line PEM private-key scanners on ANSI-stripped text so styling codes or multi-row
//! terminal splits can never smuggle credentials.

use std::fmt;

use oms_redaction_kernel::{LiteralRule, VerifiedMultiLiteralRedactor};
use regex::Regex;

use crate::{
    LiveError,
    scrub::{
        collect_builtin_secret_spans, last_pem_private_key_begin_end, last_pem_private_key_end_end,
        osc8_payload_has_secret, replace_merged_spans, strip_ansi_sequences,
    },
    stream::protocol::{MAX_STREAM_ROWS, StreamFrame, StreamRow},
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

/// Effect of one terminal row on cross-row PEM private-key redaction state (`CS-55`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum PemRowEffect {
    /// Row neither opens nor closes a PEM private-key block; incoming PEM state passes through.
    #[default]
    PassThrough,
    /// Row opens a PEM private-key block (last marker is `BEGIN ... PRIVATE KEY`).
    Open,
    /// Row closes a PEM private-key block (last marker is `END ... PRIVATE KEY`).
    Close,
}

impl PemRowEffect {
    const fn apply(self, in_pem_block: bool) -> bool {
        match self {
            Self::PassThrough => in_pem_block,
            Self::Open => true,
            Self::Close => false,
        }
    }
}

/// Cross-frame PEM private-key redaction state tracking scrollback (`History`) and visible
/// screen rows (`Viewport` / `Patch`) separately so terminal repaints never corrupt clean top
/// rows while scrolled or incrementally patched PEM bodies remain redacted (`CS-55`).
#[derive(Debug, Clone, Default)]
pub struct PemStreamState {
    history_in_pem: bool,
    viewport_row_effects: Vec<PemRowEffect>,
}

impl PemStreamState {
    /// Reset all tracked PEM block state (called on [`StreamFrame::Reset`]).
    pub fn reset(&mut self) {
        self.history_in_pem = false;
        self.viewport_row_effects.clear();
    }

    /// Borrow whether the scrollback history stream currently ends inside an open PEM block.
    pub const fn history_in_pem(&self) -> bool {
        self.history_in_pem
    }

    /// Mutable reference to the scrollback history PEM state.
    pub fn history_in_pem_mut(&mut self) -> &mut bool {
        &mut self.history_in_pem
    }

    fn viewport_pem_before(&self, row_index: usize) -> bool {
        let limit = row_index.min(self.viewport_row_effects.len());
        let mut pem = self.history_in_pem;
        if let Some(prefix) = self.viewport_row_effects.get(..limit) {
            for &effect in prefix {
                pem = effect.apply(pem);
            }
        }
        pem
    }
}

/// Irreversible, conservative redactor combining `oms-redaction-kernel` verified literal
/// redaction with built-in credential and multi-line PEM private-key scanners (`CS-55`).
#[derive(Clone)]
pub struct StreamRedactor {
    kernel: VerifiedMultiLiteralRedactor,
    tracked_literals: Vec<TrackedLiteral>,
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
        let mut tracked_literals = Vec::new();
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
            let prefix: String = secret.chars().take(MIN_TYPED_PREFIX_BYTES).collect();
            if prefix.len() >= MIN_TYPED_PREFIX_BYTES {
                tracked_literals.push(TrackedLiteral {
                    value: secret,
                    prefix,
                });
            }
        }

        let kernel = VerifiedMultiLiteralRedactor::new(rules, MAX_REDACTION_PATTERN_BYTES)?;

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
        let plain = strip_ansi_sequences(row);

        // Mandatory `oms-redaction-kernel` whole-input pass over the plain row bytes.
        let kernel_bytes = self.kernel.redact_bytes(plain.as_bytes());
        let kernel_changed = kernel_bytes.as_slice() != plain.as_bytes();
        let kernel_text = String::from_utf8_lossy(&kernel_bytes).into_owned();

        let spans = self.collect_sensitive_spans(&kernel_text);
        if spans.is_empty() {
            return if kernel_changed {
                kernel_text
            } else if row.contains("\x1b]8;") {
                self.strip_secret_osc8_sequences(row)
            } else {
                row.to_owned()
            };
        }

        replace_merged_spans(&kernel_text, spans, REDACTION_PLACEHOLDER)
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

    fn redact_row_with_pem_state_effect(
        &self,
        row: &str,
        in_pem_block: &mut bool,
    ) -> (StreamRow, PemRowEffect) {
        let was_in_pem = *in_pem_block;
        let effect = pem_row_effect(row);
        *in_pem_block = effect.apply(was_in_pem);
        let out = if was_in_pem {
            REDACTION_PLACEHOLDER.to_owned()
        } else {
            self.redact_row(row)
        };
        (out, effect)
    }

    /// Redact a single row while updating cross-row PEM private-key block state so base64 key
    /// body rows following a `-----BEGIN ... PRIVATE KEY-----` row are always masked (`CS-55`).
    pub fn redact_row_with_pem_state(&self, row: &str, in_pem_block: &mut bool) -> StreamRow {
        self.redact_row_with_pem_state_effect(row, in_pem_block).0
    }

    /// Redact a single pre-normalized row whose non-lossy visible stream text (`visible_row`) has
    /// not yet been collapsed to `image_placeholder`, deriving cross-row PEM private-key state
    /// from `visible_row` before applying image substitution (`CS-55`).
    pub(crate) fn redact_visible_row_with_pem_state(
        &self,
        visible_row: &str,
        has_image: bool,
        image_placeholder: &str,
        in_pem_block: &mut bool,
    ) -> (StreamRow, PemRowEffect) {
        let was_in_pem = *in_pem_block;
        let effect = pem_row_effect(visible_row);
        *in_pem_block = effect.apply(was_in_pem);
        if was_in_pem {
            return (REDACTION_PLACEHOLDER.to_owned(), effect);
        }
        let redacted = self.redact_row(visible_row);
        let out = if has_image {
            if *in_pem_block || redacted != visible_row {
                REDACTION_PLACEHOLDER.to_owned()
            } else {
                image_placeholder.to_owned()
            }
        } else {
            redacted
        };
        (out, effect)
    }

    /// Redact every row carried inside a [`StreamFrame`], tracking PEM private-key blocks across
    /// consecutive `History` / `Viewport` / `Patch` rows (`CS-55`).
    pub fn redact_frame(&self, frame: StreamFrame) -> StreamFrame {
        let mut state = PemStreamState::default();
        self.redact_frame_with_pem_state(frame, &mut state)
    }

    /// Redact a [`StreamFrame`] while threading cross-frame [`PemStreamState`] across an
    /// ordered sequence of frames (e.g., recording or mux stream).
    pub fn redact_frame_with_pem_state(
        &self,
        frame: StreamFrame,
        state: &mut PemStreamState,
    ) -> StreamFrame {
        redact_frame_with_pem_state_using(frame, state, |row, pem| {
            self.redact_row_with_pem_state_effect(row, pem)
        })
    }

    fn collect_sensitive_spans(&self, plain: &str) -> Vec<(usize, usize)> {
        let mut spans = collect_builtin_secret_spans(plain);

        for regex in &self.extra_regexes {
            for matched in regex.find_iter(plain) {
                if matched.start() < matched.end() {
                    spans.push((matched.start(), matched.end()));
                }
            }
        }

        // Catch partially typed registered literal secrets once MIN_TYPED_PREFIX_BYTES match.
        let plain_bytes = plain.as_bytes();
        for tracked in &self.tracked_literals {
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

        spans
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

/// Redact every row carried by `frame` using `redact_row` while maintaining exact per-row PEM
/// effects across `Resize`, `History`, `Viewport`, sparse or out-of-order `Patch`, and `Reset`
/// frames (`CS-55`).
pub(crate) fn redact_frame_with_pem_state_using(
    frame: StreamFrame,
    state: &mut PemStreamState,
    mut redact_row: impl FnMut(&str, &mut bool) -> (StreamRow, PemRowEffect),
) -> StreamFrame {
    match frame {
        StreamFrame::Resize { cols, rows } => {
            let target_len = usize::from(rows.min(MAX_STREAM_ROWS));
            state
                .viewport_row_effects
                .resize(target_len, PemRowEffect::PassThrough);
            StreamFrame::Resize { cols, rows }
        }
        StreamFrame::History { rows } => StreamFrame::History {
            rows: rows
                .iter()
                .map(|row| redact_row(row, &mut state.history_in_pem).0)
                .collect(),
        },
        StreamFrame::Viewport { rows } => {
            let mut pem = state.history_in_pem;
            let mut effects = Vec::with_capacity(rows.len().min(usize::from(MAX_STREAM_ROWS)));
            let redacted_rows = rows
                .iter()
                .map(|row| {
                    let (out, effect) = redact_row(row, &mut pem);
                    if effects.len() < usize::from(MAX_STREAM_ROWS) {
                        effects.push(effect);
                    }
                    out
                })
                .collect();
            state.viewport_row_effects = effects;
            StreamFrame::Viewport {
                rows: redacted_rows,
            }
        }
        StreamFrame::Patch { ops, rows } => {
            let target_len = usize::from(rows.min(MAX_STREAM_ROWS));
            state
                .viewport_row_effects
                .resize(target_len, PemRowEffect::PassThrough);

            let mut indexed_ops: Vec<(usize, u16, StreamRow)> = ops
                .into_iter()
                .enumerate()
                .map(|(op_pos, (row_index, row))| (op_pos, row_index, row))
                .collect();
            indexed_ops.sort_by_key(|&(op_pos, row_index, _)| (row_index, op_pos));

            let mut processed: Vec<(usize, u16, StreamRow)> = Vec::with_capacity(indexed_ops.len());
            for (op_pos, row_index, row) in indexed_ops {
                let idx = usize::from(row_index);
                let mut pem = state.viewport_pem_before(idx);
                let (out, effect) = redact_row(&row, &mut pem);
                if let Some(slot) = state.viewport_row_effects.get_mut(idx) {
                    *slot = effect;
                }
                processed.push((op_pos, row_index, out));
            }
            processed.sort_by_key(|&(op_pos, _, _)| op_pos);

            let redacted_ops = processed
                .into_iter()
                .map(|(_, row_index, out)| (row_index, out))
                .collect();
            StreamFrame::Patch {
                ops: redacted_ops,
                rows,
            }
        }
        StreamFrame::Reset => {
            state.reset();
            StreamFrame::Reset
        }
    }
}

/// Determine the PEM private-key block transition effect of one visible/normalized row (`CS-55`).
pub(crate) fn pem_row_effect(row: &str) -> PemRowEffect {
    let plain = strip_ansi_sequences(row);
    let last_begin = last_pem_private_key_begin_end(&plain);
    let last_end = last_pem_private_key_end_end(&plain);

    match (last_begin, last_end) {
        (Some(begin_pos), Some(end_pos)) => {
            if begin_pos > end_pos {
                PemRowEffect::Open
            } else {
                PemRowEffect::Close
            }
        }
        (Some(_), None) => PemRowEffect::Open,
        (None, Some(_)) => PemRowEffect::Close,
        (None, None) => PemRowEffect::PassThrough,
    }
}

/// Advance cross-row PEM private-key block state for one normalized row and return whether the
/// stream was already inside an open PEM block prior to `row` (`CS-55`).
pub(crate) fn advance_pem_block_state(row: &str, in_pem_block: &mut bool) -> bool {
    let was_in_pem = *in_pem_block;
    *in_pem_block = pem_row_effect(row).apply(was_in_pem);
    was_in_pem
}

fn compile_regex(pattern: &str) -> Result<Regex, LiveError> {
    Regex::new(pattern)
        .map_err(|err| LiveError::InvalidInput(format!("invalid redaction regex pattern: {err}")))
}
