//! Cross-row redaction of terminal rows and [`StreamFrame`]s (`RFC-0002 CS-37, CS-55`).
//!
//! A terminal breaks one line of text over several rows, so a secret can begin on one row and end
//! on another. [`redact_rows`] joins rows that fill the terminal width back into logical lines,
//! scans those, and maps every match onto the rows it covers. It also tracks PEM private-key
//! blocks over rows and recognizes key bodies whose `BEGIN` marker is not on the screen.

use std::{collections::BTreeMap, fmt};

use crate::{
    scrub::{
        first_pem_private_key_end_start, last_pem_private_key_begin_end,
        last_pem_private_key_end_end, strip_ansi_sequences,
    },
    stream::{
        paint_encoder::normalize_rows,
        protocol::{MAX_STREAM_ROWS, StreamFrame, StreamRow},
        redactor::{MAX_REDACTION_PATTERN_BYTES, REDACTION_PLACEHOLDER, StreamRedactor},
    },
};

/// Stream placeholder emitted for non-secret rows carrying Kitty, iTerm2, or Sixel graphics.
pub(crate) const IMAGE_ROW_PLACEHOLDER: &str = "[image]";

/// A row whose text ends this close to the right edge may continue on the next row. The slack
/// covers the padding and borders that a terminal UI draws around wrapped text.
const WRAP_MARGIN_COLS: usize = 4;

/// Maximum bytes of an unfinished logical line kept for the rows that follow it (`CS-37`).
const MAX_WRAPPED_TAIL_BYTES: usize = 2 * MAX_REDACTION_PATTERN_BYTES;

/// Consecutive prose lines after which an open PEM block counts as a mere mention of the marker.
/// A real key has at most two header lines before its body.
const PEM_PROSE_LINES_TO_CLOSE: u8 = 3;

/// Minimum length of a line that is recognized as a private-key body without any marker.
const MIN_KEY_BODY_CHARS: usize = 40;

/// Minimum length of a base64 word that marks a line inside a PEM block as key material.
const MIN_KEY_WORD_CHARS: usize = 24;

/// Minimum length of the last, shorter line that follows a recognized key body.
const MIN_KEY_TAIL_CHARS: usize = 16;

/// Normalized row carrying its visible text before image-bearing rows collapse to `[image]`, so
/// secret scanning always sees the text (`CS-55`).
#[derive(Clone, Default)]
pub(crate) struct NormalizedStreamRow {
    pub(crate) visible: StreamRow,
    pub(crate) has_image: bool,
}

/// Redaction context handed from one block of rows to the block that follows it.
///
/// Holds unredacted text, so it does not implement `Debug` (`CS-54`).
#[derive(Clone, Default)]
pub(crate) struct RowCarry {
    in_pem: bool,
    pem_prose_lines: u8,
    in_key_body: bool,
    wrapped_tail: String,
}

/// Results for rows that no neighboring row influences, kept from one paint of a screen to the
/// next, because most rows do not change. Belongs to a single [`StreamRedactor`].
///
/// Holds unredacted text, so it does not implement `Debug` (`CS-54`).
#[derive(Clone, Default)]
pub(crate) struct RowCache(BTreeMap<StreamRow, StreamRow>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum PemEffect {
    PassThrough,
    Open,
    Close,
}

impl PemEffect {
    fn of(plain: &str) -> Self {
        match (
            last_pem_private_key_begin_end(plain),
            last_pem_private_key_end_end(plain),
        ) {
            (Some(begin), Some(end)) if begin > end => Self::Open,
            (Some(_), None) => Self::Open,
            (_, Some(_)) => Self::Close,
            (None, None) => Self::PassThrough,
        }
    }
}

/// ANSI-free text of one row, and the part of it inside padding and borders.
struct PlainRow {
    text: String,
    start: usize,
    end: usize,
    wraps: bool,
}

impl PlainRow {
    fn new(visible: &str, cols: u16) -> Self {
        let text = strip_ansi_sequences(visible);
        let end = text.trim_end_matches(is_padding).len();
        let start = text
            .len()
            .saturating_sub(text.trim_start_matches(is_padding).len())
            .min(end);
        let width = display_width(text.get(..end).unwrap_or_default());
        let wraps = start < end && width.saturating_add(WRAP_MARGIN_COLS) >= usize::from(cols);
        Self {
            text,
            start,
            end,
            wraps,
        }
    }

    fn content(&self) -> &str {
        self.text.get(self.start..self.end).unwrap_or_default()
    }
}

#[derive(Clone, Default)]
struct RowVerdict {
    whole: bool,
    opens_pem: bool,
    spans: Vec<(usize, usize)>,
}

struct LineScan {
    is_base64: bool,
    orphan_end: bool,
}

/// Redact consecutive rows of a terminal that is `cols` wide, continuing from `carry`.
///
/// Pass the `cache` of the screen when the rows are its viewport.
pub(crate) fn redact_rows(
    rows: &[NormalizedStreamRow],
    cols: u16,
    redactor: &StreamRedactor,
    carry: &mut RowCarry,
    mut cache: Option<&mut RowCache>,
) -> Vec<StreamRow> {
    let previous = cache
        .as_deref_mut()
        .map(|cache| std::mem::take(&mut cache.0));
    let mut next = BTreeMap::new();
    let redacted_rows = rows
        .iter()
        .zip(scan_rows(rows, cols, redactor, carry))
        .map(|(row, (plain, verdict))| {
            if verdict.whole {
                return REDACTION_PLACEHOLDER.to_owned();
            }
            let redacted = match &previous {
                Some(previous) if verdict.spans.is_empty() => {
                    let hit = next
                        .get(&row.visible)
                        .or_else(|| previous.get(&row.visible));
                    let redacted = hit.cloned().unwrap_or_else(|| {
                        redactor.redact_plain_row(&row.visible, &plain.text, Vec::new())
                    });
                    next.insert(row.visible.clone(), redacted.clone());
                    redacted
                }
                _ => redactor.redact_plain_row(&row.visible, &plain.text, verdict.spans),
            };
            if !row.has_image {
                redacted
            } else if verdict.opens_pem || redacted != row.visible {
                REDACTION_PLACEHOLDER.to_owned()
            } else {
                IMAGE_ROW_PLACEHOLDER.to_owned()
            }
        })
        .collect();
    if let Some(cache) = cache {
        cache.0 = next;
    }
    redacted_rows
}

/// Advance `carry` over rows that are never emitted.
pub(crate) fn skip_rows(
    rows: &[NormalizedStreamRow],
    cols: u16,
    redactor: &StreamRedactor,
    carry: &mut RowCarry,
) {
    scan_rows(rows, cols, redactor, carry);
}

/// Find what each row has to hide because of the rows around it.
fn scan_rows(
    rows: &[NormalizedStreamRow],
    cols: u16,
    redactor: &StreamRedactor,
    carry: &mut RowCarry,
) -> Vec<(PlainRow, RowVerdict)> {
    let plain: Vec<PlainRow> = rows
        .iter()
        .map(|row| PlainRow::new(&row.visible, cols))
        .collect();
    let mut verdicts = vec![RowVerdict::default(); rows.len()];
    let mut base64_lines: Vec<(usize, usize)> = Vec::new();

    let mut start = 0usize;
    while let Some(rest) = plain.get(start..).filter(|rest| !rest.is_empty()) {
        let wrapped = rest.iter().take_while(|row| row.wraps).count();
        let end = start
            .saturating_add(wrapped)
            .saturating_add(1)
            .min(plain.len());
        let (Some(line), Some(line_verdicts)) =
            (plain.get(start..end), verdicts.get_mut(start..end))
        else {
            break;
        };
        let scan = scan_logical_line(line, line_verdicts, redactor, carry);
        if scan.orphan_end {
            // The key began above the visible rows: everything back to its first line is body.
            for (from, to) in base64_lines.drain(..) {
                for verdict in verdicts.get_mut(from..to).unwrap_or_default() {
                    verdict.whole = true;
                }
            }
        }
        if scan.is_base64 {
            base64_lines.push((start, end));
        } else {
            base64_lines.clear();
        }
        start = end;
    }

    plain.into_iter().zip(verdicts).collect()
}

fn scan_logical_line(
    rows: &[PlainRow],
    verdicts: &mut [RowVerdict],
    redactor: &StreamRedactor,
    carry: &mut RowCarry,
) -> LineScan {
    let mut joined = std::mem::take(&mut carry.wrapped_tail);
    let tail_len = joined.len();
    let mut offsets = Vec::with_capacity(rows.len());
    for row in rows {
        offsets.push(joined.len());
        joined.push_str(row.content());
    }
    let line = strip_gutter(joined.get(tail_len..).unwrap_or_default());

    let was_in_pem = carry.in_pem;
    let effect = PemEffect::of(&joined);
    let key_body = is_key_body(line)
        || rows
            .iter()
            .any(|row| is_key_body(strip_gutter(row.content())))
        || (carry.in_key_body && is_key_tail(line));
    let whole = was_in_pem || key_body;

    match effect {
        PemEffect::Open => {
            carry.in_pem = true;
            carry.pem_prose_lines = 0;
        }
        PemEffect::Close => {
            carry.in_pem = false;
            carry.pem_prose_lines = 0;
        }
        PemEffect::PassThrough if was_in_pem => {
            if is_base64(line) || has_key_word(line) {
                carry.pem_prose_lines = 0;
            } else if line.split_whitespace().nth(1).is_some() {
                carry.pem_prose_lines = carry.pem_prose_lines.saturating_add(1);
                if carry.pem_prose_lines >= PEM_PROSE_LINES_TO_CLOSE {
                    carry.in_pem = false;
                    carry.pem_prose_lines = 0;
                }
            }
        }
        PemEffect::PassThrough => {}
    }
    carry.in_key_body = key_body && effect == PemEffect::PassThrough;

    let mut spans = Vec::new();
    if !whole {
        // `redact_plain_row` scans each row by itself; only a joined line needs a scan here.
        if rows.len() > 1 || tail_len > 0 {
            spans = redactor.collect_sensitive_spans(&joined);
        }
        spans.extend(orphan_key_tail(&joined));
    }
    for ((row, verdict), &offset) in rows.iter().zip(verdicts).zip(&offsets) {
        verdict.whole = whole;
        verdict.opens_pem = effect == PemEffect::Open;
        let row_end = offset.saturating_add(row.content().len());
        for &(span_start, span_end) in &spans {
            let from = span_start.max(offset);
            let to = span_end.min(row_end);
            if from < to {
                let shift =
                    |position: usize| position.saturating_sub(offset).saturating_add(row.start);
                verdict.spans.push((shift(from), shift(to)));
            }
        }
    }

    let scan = LineScan {
        is_base64: is_base64(line),
        orphan_end: !was_in_pem
            && effect == PemEffect::Close
            && last_pem_private_key_begin_end(&joined).is_none(),
    };
    if rows.last().is_some_and(|row| row.wraps) {
        let mut cut = joined.len().saturating_sub(MAX_WRAPPED_TAIL_BYTES);
        while !joined.is_char_boundary(cut) {
            cut = cut.saturating_add(1);
        }
        joined.drain(..cut);
        carry.wrapped_tail = joined;
    }
    scan
}

/// Span of the key material directly in front of the first `END ... PRIVATE KEY` marker of `line`.
fn orphan_key_tail(line: &str) -> Option<(usize, usize)> {
    let marker = first_pem_private_key_end_start(line)?;
    let before = line.get(..marker)?.trim_end();
    let word_start = before
        .char_indices()
        .rfind(|(_, ch)| ch.is_whitespace())
        .map_or(0, |(index, ch)| index.saturating_add(ch.len_utf8()));
    is_base64(before.get(word_start..)?).then_some((word_start, before.len()))
}

fn is_padding(ch: char) -> bool {
    ch.is_whitespace() || ch == '|' || ('\u{2500}'..='\u{259f}').contains(&ch)
}

/// Drop line numbers, diff markers, and quote markers in front of a line.
fn strip_gutter(line: &str) -> &str {
    line.trim_start_matches(|ch: char| {
        is_padding(ch) || ch.is_ascii_digit() || matches!(ch, ':' | '>' | '-' | '+')
    })
}

fn display_width(text: &str) -> usize {
    text.chars().fold(0usize, |width, ch| {
        width.saturating_add(match u32::from(ch) {
            0x09 => 8,
            0x1100..=0x115f
            | 0x2e80..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe30..=0xfe6f
            | 0xff00..=0xff60
            | 0x1f300..=0x1faff
            | 0x20000..=0x3fffd => 2,
            _ => 1,
        })
    })
}

fn is_base64_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/')
}

fn is_base64(line: &str) -> bool {
    let body = line.trim_end_matches('=');
    !body.is_empty() && body.chars().all(is_base64_char)
}

/// Whether a whole line looks like a full line of a private-key body. Hex digests lack mixed case,
/// and paths have far more slashes than base64.
fn is_key_body(line: &str) -> bool {
    line.len() >= MIN_KEY_BODY_CHARS
        && is_base64(line)
        && line.bytes().any(|byte| byte.is_ascii_uppercase())
        && line.bytes().any(|byte| byte.is_ascii_lowercase())
        && line.bytes().any(|byte| byte.is_ascii_digit())
        && line.bytes().filter(|&byte| byte == b'/').count() < line.len() / 8
}

fn is_key_tail(line: &str) -> bool {
    is_base64(line) && (line.len() >= MIN_KEY_TAIL_CHARS || line.ends_with('='))
}

fn has_key_word(line: &str) -> bool {
    line.split(|ch: char| !is_base64_char(ch))
        .any(|word| word.len() >= MIN_KEY_WORD_CHARS)
}

/// Redaction state of one ordered [`StreamFrame`] sequence (a mux pane or a recording).
///
/// Keeps the normalized viewport, because a patch can complete or reveal a secret together with
/// rows that it does not touch.
#[derive(Clone)]
pub(crate) struct FrameRedactionState {
    cols: u16,
    history: RowCarry,
    viewport: Vec<NormalizedStreamRow>,
    emitted: Vec<StreamRow>,
    row_cache: RowCache,
}

impl fmt::Debug for FrameRedactionState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FrameRedactionState")
            .field("cols", &self.cols)
            .field("viewport_rows", &self.viewport.len())
            .finish_non_exhaustive()
    }
}

impl FrameRedactionState {
    pub(crate) fn new(cols: u16) -> Self {
        Self {
            cols,
            history: RowCarry::default(),
            viewport: Vec::new(),
            emitted: Vec::new(),
            row_cache: RowCache::default(),
        }
    }

    /// Normalize and redact every row of `frame`.
    ///
    /// A patch gains an operation for each untouched row whose redaction it changes.
    pub(crate) fn redact_frame(
        &mut self,
        frame: StreamFrame,
        redactor: &StreamRedactor,
    ) -> StreamFrame {
        match frame {
            StreamFrame::Resize { cols, rows } => {
                self.cols = cols;
                self.fit_viewport(rows);
                StreamFrame::Resize { cols, rows }
            }
            StreamFrame::History { rows } => StreamFrame::History {
                rows: redact_rows(
                    &normalize_rows(&rows, redactor),
                    self.cols,
                    redactor,
                    &mut self.history,
                    None,
                ),
            },
            StreamFrame::Viewport { rows } => {
                self.viewport = normalize_rows(&rows, redactor);
                self.emitted = self.redact_viewport(redactor);
                StreamFrame::Viewport {
                    rows: self.emitted.clone(),
                }
            }
            StreamFrame::Patch { ops, rows } => {
                self.fit_viewport(rows);
                let mut patched = Vec::with_capacity(ops.len());
                for (index, row) in ops {
                    let Some(slot) = self.viewport.get_mut(usize::from(index)) else {
                        continue;
                    };
                    if let Some(normalized) = normalize_rows(&[row], redactor).pop() {
                        *slot = normalized;
                    }
                    if !patched.contains(&index) {
                        patched.push(index);
                    }
                }
                let redacted = self.redact_viewport(redactor);
                for (index, (row, emitted)) in (0u16..).zip(redacted.iter().zip(&self.emitted)) {
                    if row != emitted && !patched.contains(&index) {
                        patched.push(index);
                    }
                }
                self.emitted = redacted;
                StreamFrame::Patch {
                    ops: patched
                        .into_iter()
                        .filter_map(|index| {
                            let row = self.emitted.get(usize::from(index))?;
                            Some((index, row.clone()))
                        })
                        .collect(),
                    rows,
                }
            }
            StreamFrame::Reset => {
                self.history = RowCarry::default();
                self.viewport.clear();
                self.emitted.clear();
                StreamFrame::Reset
            }
        }
    }

    fn redact_viewport(&mut self, redactor: &StreamRedactor) -> Vec<StreamRow> {
        redact_rows(
            &self.viewport,
            self.cols,
            redactor,
            &mut self.history.clone(),
            Some(&mut self.row_cache),
        )
    }

    fn fit_viewport(&mut self, rows: u16) {
        let len = usize::from(rows.min(MAX_STREAM_ROWS));
        self.viewport.resize(len, NormalizedStreamRow::default());
        self.emitted.resize(len, StreamRow::new());
    }
}
