//! Presented terminal frame encoder producing stream-safe, redacted [`StreamFrame`]s
//! (`RFC-0002 CS-35, CS-36, CS-37, CS-55`).

use oms_sdk::is_bidi_control;
use url::Url;

use crate::{
    LiveError,
    scrub::{collect_builtin_secret_spans, osc8_payload_has_secret, sanitize_single_line_terminal},
    stream::{
        protocol::{
            PresentedFrame, STREAM_HISTORY_LIMIT, StreamFrame, StreamRow, validate_dimensions,
        },
        redactor::StreamRedactor,
        row_redaction::{
            IMAGE_ROW_PLACEHOLDER, NormalizedStreamRow, RowCache, RowCarry, redact_rows, skip_rows,
        },
    },
};

/// Paint coalescing window between encoder drains, bounding live and recorded frame rates.
pub const STREAM_FLUSH_INTERVAL_MS: u64 = 50;

/// Unicode Kitty graphics placeholder codepoint (`U+10EEEE`).
const IMAGE_PLACEHOLDER: char = '\u{10eeee}';

/// Maximum recursive unwrapping depth for nested `tmux;` DCS passthrough sequences (`CS-37`).
const MAX_TMUX_NESTING_DEPTH: usize = 4;

/// Convert one terminal row into the stream-safe ANSI subset.
///
/// Only SGR (`ESC [ ... m`) and secret-free safe-scheme OSC 8 hyperlinks survive. OSC 66
/// contributes its visible text payload without terminal-specific scaling, while
/// Kitty/iTerm2/Sixel graphics placements collapse to `[image]`.
pub fn normalize_stream_row(row: &str) -> StreamRow {
    let normalized = normalize_stream_row_parts(row, 0, None);
    if normalized.has_image {
        IMAGE_ROW_PLACEHOLDER.to_owned()
    } else {
        normalized.visible
    }
}

/// Normalize `rows` into the stream-safe ANSI subset, dropping hyperlinks that `redactor` finds a
/// secret in, and keeping the visible text of image-bearing rows for secret scanning.
pub(crate) fn normalize_rows(
    rows: &[String],
    redactor: &StreamRedactor,
) -> Vec<NormalizedStreamRow> {
    rows.iter()
        .map(|row| normalize_stream_row_parts(row, 0, Some(redactor)))
        .collect()
}

fn normalize_stream_row_parts(
    row: &str,
    depth: usize,
    redactor: Option<&StreamRedactor>,
) -> NormalizedStreamRow {
    let bytes = row.as_bytes();
    let mut output = String::with_capacity(row.len());
    let mut index = 0usize;
    let mut image = false;

    while index < bytes.len() {
        let Some(&byte) = bytes.get(index) else {
            break;
        };
        if byte != 0x1b {
            let Some(rest) = row.get(index..) else {
                break;
            };
            let Some(ch) = rest.chars().next() else {
                break;
            };
            if ch == IMAGE_PLACEHOLDER {
                image = true;
            } else {
                let code = u32::from(ch);
                if ((code >= 0x20 && !(0x7f..=0x9f).contains(&code)) || code == 0x09)
                    && !is_bidi_control(ch)
                {
                    output.push(ch);
                }
            }
            index = index.saturating_add(ch.len_utf8());
            continue;
        }

        let Some(&kind) = bytes.get(index.saturating_add(1)) else {
            break;
        };

        if kind == b'[' {
            let mut end = index.saturating_add(2);
            while let Some(&seq_byte) = bytes.get(end) {
                if (0x40..=0x7e).contains(&seq_byte) {
                    break;
                }
                end = end.saturating_add(1);
            }
            if end >= bytes.len() {
                break;
            }
            if bytes.get(end) == Some(&b'm') {
                let param_slice = bytes.get(index.saturating_add(2)..end).unwrap_or_default();
                let valid_sgr_params = param_slice
                    .iter()
                    .all(|&param_byte| (0x30..=0x3f).contains(&param_byte));
                if valid_sgr_params {
                    if let Some(sgr) = row.get(index..=end) {
                        output.push_str(sgr);
                    }
                }
            }
            index = end.saturating_add(1);
            continue;
        }

        if matches!(kind, b']' | b'_' | b'P') {
            let payload_start = index.saturating_add(2);
            let is_tmux_dcs = kind == b'P'
                && row
                    .get(payload_start..)
                    .is_some_and(|rest| rest.starts_with("tmux;"));
            let mut end = payload_start;
            let mut terminated = false;
            let mut terminated_by_st = false;
            while end < bytes.len() {
                if is_tmux_dcs
                    && bytes.get(end) == Some(&0x1b)
                    && bytes.get(end.saturating_add(1)) == Some(&0x1b)
                {
                    end = end.saturating_add(2);
                    continue;
                }
                let bell = !is_tmux_dcs && bytes.get(end) == Some(&0x07);
                let st = bytes.get(end) == Some(&0x1b)
                    && bytes.get(end.saturating_add(1)) == Some(&b'\\');
                if bell {
                    terminated = true;
                    break;
                }
                if st {
                    terminated = true;
                    terminated_by_st = true;
                    break;
                }
                end = end.saturating_add(1);
            }
            if !terminated {
                break;
            }
            let terminator_len = if terminated_by_st { 2usize } else { 1usize };
            let sequence_end = end.saturating_add(terminator_len).min(bytes.len());
            let payload = row.get(payload_start..end).unwrap_or("");

            if kind == b']' && payload.starts_with("8;") {
                if is_safe_osc8_payload(payload, redactor) {
                    if let Some(osc8) = row.get(index..sequence_end) {
                        output.push_str(osc8);
                    }
                }
            } else if kind == b']' && payload.starts_with("66;") {
                if let Some(after_prefix) = payload.get(3..) {
                    if let Some(sep) = after_prefix.find(';') {
                        if let Some(visible) = after_prefix.get(sep.saturating_add(1)..) {
                            let cleaned = sanitize_single_line_terminal(visible);
                            for ch in cleaned.chars() {
                                if ch == IMAGE_PLACEHOLDER {
                                    image = true;
                                } else {
                                    output.push(ch);
                                }
                            }
                        }
                    }
                }
            } else if (kind == b']' && is_iterm_file_payload(payload))
                || (kind == b'_' && is_kitty_graphics_placement(payload))
                || (kind == b'P' && is_sixel_payload(payload))
            {
                image = true;
            } else if kind == b'P' && depth < MAX_TMUX_NESTING_DEPTH {
                if let Some(tmux_inner) = payload.strip_prefix("tmux;") {
                    let unescaped = tmux_inner.replace("\x1b\x1b", "\x1b");
                    let nested =
                        normalize_stream_row_parts(&unescaped, depth.saturating_add(1), redactor);
                    if nested.has_image {
                        image = true;
                    }
                    output.push_str(&nested.visible);
                }
            }

            index = sequence_end;
            continue;
        }

        // Single-ESC control sequences: consume intermediate bytes (0x20..=0x2f) plus an ECMA-48
        // ASCII final byte (0x30..=0x7e). Never step mid-codepoint into UTF-8 or swallow a
        // subsequent ESC (`0x1b`).
        let mut end = index.saturating_add(1);
        while let Some(&seq_byte) = bytes.get(end) {
            if !(0x20..=0x2f).contains(&seq_byte) {
                break;
            }
            end = end.saturating_add(1);
        }
        index = if bytes
            .get(end)
            .is_some_and(|&seq_byte| (0x30..=0x7e).contains(&seq_byte))
        {
            end.saturating_add(1)
        } else {
            end
        };
    }

    NormalizedStreamRow {
        visible: output,
        has_image: image,
    }
}

fn is_safe_osc8_payload(payload: &str, redactor: Option<&StreamRedactor>) -> bool {
    let Some(after_prefix) = payload.strip_prefix("8;") else {
        return false;
    };
    let Some((params, uri)) = after_prefix.split_once(';') else {
        return false;
    };
    if params
        .chars()
        .any(|ch| ch.is_control() || is_bidi_control(ch))
        || uri.chars().any(|ch| ch.is_control() || is_bidi_control(ch))
    {
        return false;
    }
    if !uri.is_empty() {
        let Ok(parsed) = Url::parse(uri) else {
            return false;
        };
        if !matches!(parsed.scheme(), "http" | "https" | "mailto")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return false;
        }
    }
    let has_secret = match redactor {
        Some(active_redactor) => active_redactor.osc8_payload_contains_secret(payload),
        None => osc8_payload_has_secret(payload, |text| {
            !collect_builtin_secret_spans(text).is_empty()
        }),
    };
    !has_secret
}

fn is_iterm_file_payload(payload: &str) -> bool {
    payload.starts_with("File=") || payload.contains(";File=")
}

fn is_kitty_graphics_placement(payload: &str) -> bool {
    let Some(graphics) = payload.strip_prefix('G') else {
        return false;
    };
    let control = graphics.split(';').next().unwrap_or("");
    control
        .split(',')
        .any(|part| matches!(part, "a=p" | "a=T" | "U=1"))
}

fn is_sixel_payload(payload: &str) -> bool {
    let mut saw_q = false;
    for byte in payload.bytes() {
        if byte == b'q' {
            saw_q = true;
            break;
        }
        if !byte.is_ascii_digit() && byte != b';' {
            return false;
        }
    }
    saw_q
}

/// Accumulates presented terminal frames between drains and encodes them into ordered,
/// normalized, and redacted [`StreamFrame`]s (`reset`, `history`, `resize`, then `viewport` or
/// `patch`).
pub struct PaintEncoder {
    redactor: StreamRedactor,
    pending_raw_viewport: Option<Vec<String>>,
    last_raw_viewport: Option<Vec<String>>,
    pending_history: Vec<String>,
    pending_history_skipped: usize,
    pending_reset: bool,
    pending_force_full: bool,
    pending_columns: u16,
    pending_rows: u16,
    last_columns: u16,
    last_rows: u16,
    last_viewport: Option<Vec<StreamRow>>,
    last_alt: Option<bool>,
    pending_alt: bool,
    history_carry: RowCarry,
    row_cache: RowCache,
}

impl PaintEncoder {
    /// Construct a new [`PaintEncoder`] with initial geometry and mandatory [`StreamRedactor`].
    pub fn new(columns: u16, rows: u16, redactor: StreamRedactor) -> Result<Self, LiveError> {
        validate_dimensions(columns, rows)?;
        Ok(Self {
            redactor,
            pending_raw_viewport: None,
            last_raw_viewport: None,
            pending_history: Vec::new(),
            pending_history_skipped: 0,
            pending_reset: false,
            pending_force_full: false,
            pending_columns: columns,
            pending_rows: rows,
            last_columns: columns,
            last_rows: rows,
            last_viewport: None,
            last_alt: None,
            pending_alt: false,
            history_carry: RowCarry::default(),
            row_cache: RowCache::default(),
        })
    }

    /// Borrow the active [`StreamRedactor`].
    pub fn redactor(&self) -> &StreamRedactor {
        &self.redactor
    }

    /// Return `true` when [`Self::drain`] would emit at least one frame.
    pub fn pending(&self) -> bool {
        self.pending_reset
            || !self.pending_history.is_empty()
            || self.pending_history_skipped > 0
            || self.pending_raw_viewport.is_some()
    }

    /// Queue a newly presented terminal paint snapshot.
    pub fn push(&mut self, paint: PresentedFrame) -> Result<(), LiveError> {
        validate_dimensions(paint.columns, paint.rows)?;
        if paint.reset {
            self.pending_reset = true;
            self.pending_force_full = true;
            self.pending_history.clear();
            self.pending_history_skipped = 0;
            self.history_carry = RowCarry::default();
        }
        if !paint.history.is_empty() {
            self.pending_history.extend(paint.history);
            let capacity = if self.pending_history_skipped > 0 {
                STREAM_HISTORY_LIMIT.saturating_sub(1)
            } else {
                STREAM_HISTORY_LIMIT
            };
            if self.pending_history.len() > capacity {
                let target = STREAM_HISTORY_LIMIT.saturating_sub(1);
                let excess = self.pending_history.len().saturating_sub(target);
                self.pending_history_skipped = self.pending_history_skipped.saturating_add(excess);
                let dropped: Vec<String> = self.pending_history.drain(..excess).collect();
                skip_rows(
                    &normalize_rows(&dropped, &self.redactor),
                    paint.columns,
                    &self.redactor,
                    &mut self.history_carry,
                );
            }
        }
        if paint.columns != self.pending_columns || paint.rows != self.pending_rows {
            self.pending_force_full = true;
        }
        if self.last_alt.is_some_and(|prev| prev != paint.alt) || paint.alt {
            self.pending_force_full = true;
        }
        self.last_alt = Some(paint.alt);
        self.pending_alt = paint.alt;
        self.pending_columns = paint.columns;
        self.pending_rows = paint.rows;
        self.pending_raw_viewport = Some(paint.viewport);
        Ok(())
    }

    /// Swap in a new [`StreamRedactor`] and queue the current screen again, so the next drain
    /// replaces what viewers see with rows redacted under the new rules.
    pub fn set_redactor(&mut self, redactor: StreamRedactor) {
        self.redactor = redactor;
        self.row_cache = RowCache::default();
        self.resync();
    }

    /// Force the next drain to emit a full viewport snapshot (re-sending the last one if idle).
    pub fn resync(&mut self) {
        self.force_full();
        if self.pending_raw_viewport.is_none() {
            self.pending_raw_viewport = self.last_raw_viewport.take();
        }
    }

    /// Make the next emitted screen a full viewport, because a consumer lost an earlier frame.
    pub(crate) fn force_full(&mut self) {
        self.pending_force_full = true;
    }

    /// Drain pending paints into ordered, stream-safe, redacted [`StreamFrame`]s.
    ///
    /// Pass `emit_screen = false` under downstream backpressure to emit only control frames
    /// (`reset`, `history`, `resize`) while deferring the viewport until the next drain.
    pub fn drain(&mut self, emit_screen: bool) -> Vec<StreamFrame> {
        let mut frames = Vec::new();
        if self.pending_reset {
            frames.push(StreamFrame::Reset);
        }
        if !self.pending_history.is_empty() || self.pending_history_skipped > 0 {
            let history = redact_rows(
                &normalize_rows(&self.pending_history, &self.redactor),
                self.pending_columns,
                &self.redactor,
                &mut self.history_carry,
                None,
            );
            let mut rows = Vec::with_capacity(
                history
                    .len()
                    .saturating_add(usize::from(self.pending_history_skipped > 0)),
            );
            if self.pending_history_skipped > 0 {
                rows.push(format!("… ({} rows skipped)", self.pending_history_skipped));
            }
            rows.extend(history);
            frames.push(StreamFrame::History { rows });
        }

        let resized =
            self.pending_columns != self.last_columns || self.pending_rows != self.last_rows;
        if resized {
            frames.push(StreamFrame::Resize {
                cols: self.pending_columns,
                rows: self.pending_rows,
            });
            self.last_columns = self.pending_columns;
            self.last_rows = self.pending_rows;
        }

        let force_full =
            self.pending_force_full || self.pending_reset || resized || self.pending_alt;
        self.pending_reset = false;
        self.pending_history.clear();
        self.pending_history_skipped = 0;
        self.pending_force_full = false;

        if self.pending_raw_viewport.is_none() {
            return frames;
        }
        if !emit_screen {
            self.pending_force_full = true;
            return frames;
        }

        let Some(raw) = self.pending_raw_viewport.take() else {
            return frames;
        };
        let viewport = redact_rows(
            &normalize_rows(&raw, &self.redactor),
            self.pending_columns,
            &self.redactor,
            &mut self.history_carry.clone(),
            Some(&mut self.row_cache),
        );
        self.last_raw_viewport = Some(raw);

        let previous = self.last_viewport.replace(viewport.clone());
        let Some(last) = previous else {
            frames.push(StreamFrame::Viewport { rows: viewport });
            return frames;
        };
        if force_full {
            frames.push(StreamFrame::Viewport { rows: viewport });
            return frames;
        }

        let mut ops = Vec::new();
        for (idx, row) in viewport.iter().enumerate() {
            let differs = last.get(idx).is_none_or(|prev| prev != row);
            if differs {
                if let Ok(row_idx) = u16::try_from(idx) {
                    ops.push((row_idx, row.clone()));
                }
            }
        }
        let shrunk = last.len().saturating_sub(viewport.len());
        let changed = ops.len().saturating_add(shrunk);
        if changed == 0 {
            return frames;
        }
        let half_viewport = viewport.len() / 2;
        if changed > half_viewport {
            frames.push(StreamFrame::Viewport { rows: viewport });
        } else if let Ok(row_count) = u16::try_from(viewport.len()) {
            frames.push(StreamFrame::Patch {
                ops,
                rows: row_count,
            });
        } else {
            frames.push(StreamFrame::Viewport { rows: viewport });
        }
        frames
    }
}
