//! Deterministic `.ompcast` playback engine with speed scaling, idle-pause capping, arbitrary
//! millisecond seeking, and synchronized terminal repaint diffing (`RFC-0002 CS-35, CS-36, CS-37`).

use crate::{
    LiveError,
    stream::{
        paint_encoder::normalize_stream_row,
        protocol::{StreamFrame, StreamRow, StreamScreen, validate_dimensions},
        recorder::Recording,
    },
};

/// Synchronized terminal output start sequence (DEC mode 2026).
const SYNC_BEGIN: &str = "\x1b[?2026h";
/// Synchronized terminal output end sequence.
const SYNC_END: &str = "\x1b[?2026l";
/// Explicit OSC 8 hyperlink close sequence so truncated links never bleed across rows.
const OSC8_CLOSE: &str = "\x1b]8;;\x1b\\";

/// Minimum playback speed multiplier.
pub const MIN_PLAYBACK_SPEED: f64 = 0.1;
/// Maximum playback speed multiplier.
pub const MAX_PLAYBACK_SPEED: f64 = 32.0;

/// Playback rate and idle-gap capping configuration for [`StreamPlayer`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PlaybackOptions {
    /// Playback speed multiplier (`1.0` = realtime, `2.0` = twice as fast).
    pub speed: f64,
    /// Optional cap on any pause between consecutive frames, in recording milliseconds.
    pub idle_limit_ms: Option<u64>,
}

impl Default for PlaybackOptions {
    fn default() -> Self {
        Self {
            speed: 1.0,
            idle_limit_ms: None,
        }
    }
}

impl PlaybackOptions {
    /// Validate playback options fail-closed (`CS-34`).
    pub fn validate(&self) -> Result<(), LiveError> {
        if !self.speed.is_finite()
            || self.speed < MIN_PLAYBACK_SPEED
            || self.speed > MAX_PLAYBACK_SPEED
        {
            return Err(LiveError::InvalidInput(format!(
                "playback speed {} must be finite and within [{MIN_PLAYBACK_SPEED}, {MAX_PLAYBACK_SPEED}]",
                self.speed
            )));
        }
        Ok(())
    }
}

/// Current lifecycle state of a [`StreamPlayer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaybackState {
    /// Actively advancing through recording frames.
    Playing,
    /// Temporarily paused at the current recording timestamp.
    Paused,
    /// Reached the end of the recording.
    Ended,
}

/// Result of stepping or seeking a [`StreamPlayer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderFrame {
    /// Recording timestamp in milliseconds corresponding to this frame.
    pub at_ms: u64,
    /// Synchronized ANSI repaint diff ready to write to a terminal.
    pub ansi_output: String,
    /// Materialized screen snapshot after applying all frames at `at_ms`.
    pub screen: StreamScreen,
}

/// Pure-Rust `.ompcast` playback, seeking, speed control, and synchronized screen-diff engine.
pub struct StreamPlayer {
    recording: Recording,
    options: PlaybackOptions,
    screen: StreamScreen,
    next_event_index: usize,
    position_ms: u64,
    state: PlaybackState,
    painted_rows: Vec<Option<StreamRow>>,
}

impl StreamPlayer {
    /// Create a new [`StreamPlayer`] positioned at the start (`0 ms`) of `recording`.
    pub fn new(recording: Recording, options: PlaybackOptions) -> Result<Self, LiveError> {
        recording.header.validate()?;
        options.validate()?;
        let screen = StreamScreen::new(recording.header.cols, recording.header.rows)?;
        let state = if recording.events.is_empty() {
            PlaybackState::Ended
        } else {
            PlaybackState::Playing
        };
        Ok(Self {
            recording,
            options,
            screen,
            next_event_index: 0,
            position_ms: 0,
            state,
            painted_rows: Vec::new(),
        })
    }

    /// Borrow the underlying [`Recording`].
    pub fn recording(&self) -> &Recording {
        &self.recording
    }

    /// Borrow the current materialized [`StreamScreen`].
    pub fn screen(&self) -> &StreamScreen {
        &self.screen
    }

    /// Total duration of the loaded recording in milliseconds.
    pub fn duration_ms(&self) -> u64 {
        self.recording.duration_ms()
    }

    /// Current playback cursor position in recording milliseconds.
    pub fn position_ms(&self) -> u64 {
        self.position_ms
    }

    /// Current playback state.
    pub fn state(&self) -> PlaybackState {
        self.state
    }

    /// Current speed multiplier.
    pub fn speed(&self) -> f64 {
        self.options.speed
    }

    /// Update playback speed multiplier while validating bounds.
    pub fn set_speed(&mut self, speed: f64) -> Result<(), LiveError> {
        let candidate = PlaybackOptions {
            speed,
            idle_limit_ms: self.options.idle_limit_ms,
        };
        candidate.validate()?;
        self.options = candidate;
        Ok(())
    }

    /// Pause playback (no-op if already ended).
    pub fn pause(&mut self) {
        if self.state == PlaybackState::Playing {
            self.state = PlaybackState::Paused;
        }
    }

    /// Resume playback if paused.
    pub fn resume(&mut self) {
        if self.state == PlaybackState::Paused {
            self.state = PlaybackState::Playing;
        }
    }

    /// Toggle between `Playing` and `Paused`.
    pub fn toggle_pause(&mut self) {
        match self.state {
            PlaybackState::Playing => self.state = PlaybackState::Paused,
            PlaybackState::Paused => self.state = PlaybackState::Playing,
            PlaybackState::Ended => {}
        }
    }

    /// Compute the wall-clock delay in milliseconds before the next event batch, accounting for
    /// [`PlaybackOptions::idle_limit_ms`] and [`PlaybackOptions::speed`].
    ///
    /// Returns `None` when paused or at the end of the recording.
    pub fn next_delay_ms(&self) -> Option<u64> {
        if self.state != PlaybackState::Playing {
            return None;
        }
        let next = self.recording.events.get(self.next_event_index)?;
        let raw_gap = next.at_ms.saturating_sub(self.position_ms);
        let capped_gap = match self.options.idle_limit_ms {
            Some(limit) => raw_gap.min(limit),
            None => raw_gap,
        };
        Some(scale_delay_ms(capped_gap, self.options.speed))
    }

    /// Apply the next timestamp batch of frames and produce a synchronized ANSI repaint diff.
    ///
    /// Returns `Ok(None)` when playback has reached the end or is paused.
    pub fn step_next(
        &mut self,
        terminal_cols: u16,
        terminal_rows: u16,
    ) -> Result<Option<RenderFrame>, LiveError> {
        validate_dimensions(terminal_cols, terminal_rows)?;
        if self.state != PlaybackState::Playing {
            return Ok(None);
        }
        let Some(first) = self.recording.events.get(self.next_event_index) else {
            self.state = PlaybackState::Ended;
            return Ok(None);
        };
        let batch_at = first.at_ms;
        let mut prefix = String::new();
        while let Some(event) = self.recording.events.get(self.next_event_index) {
            if event.at_ms != batch_at {
                break;
            }
            if matches!(event.frame, StreamFrame::Reset) {
                prefix.push_str("\x1b[0m\x1b[H\x1b[2J\x1b[3J");
                self.painted_rows.clear();
            } else if let StreamFrame::History { rows } = &event.frame {
                append_history_commit(
                    &mut prefix,
                    &mut self.painted_rows,
                    rows,
                    terminal_cols,
                    terminal_rows,
                );
            }
            self.screen.apply(&event.frame)?;
            self.next_event_index = self.next_event_index.saturating_add(1);
        }

        self.position_ms = batch_at;
        if self.next_event_index >= self.recording.events.len() {
            self.state = PlaybackState::Ended;
        }

        let ansi_output = self.render_live_region(prefix, terminal_cols, terminal_rows);
        Ok(Some(RenderFrame {
            at_ms: batch_at,
            ansi_output,
            screen: self.screen.clone(),
        }))
    }

    /// Deterministically seek forward or backward to `target_ms`, reconstructing exact
    /// [`StreamScreen`] state from frame 0 through the last event at or before `target_ms`.
    pub fn seek_to_ms(
        &mut self,
        target_ms: u64,
        terminal_cols: u16,
        terminal_rows: u16,
    ) -> Result<RenderFrame, LiveError> {
        validate_dimensions(terminal_cols, terminal_rows)?;
        let clamped_target = target_ms.min(self.duration_ms());
        let mut screen = StreamScreen::new(self.recording.header.cols, self.recording.header.rows)?;
        let mut idx = 0usize;
        while let Some(event) = self.recording.events.get(idx) {
            if event.at_ms > clamped_target {
                break;
            }
            screen.apply(&event.frame)?;
            idx = idx.saturating_add(1);
        }

        self.screen = screen;
        self.next_event_index = idx;
        self.position_ms = clamped_target;
        self.painted_rows.clear();
        self.state = if idx >= self.recording.events.len() {
            PlaybackState::Ended
        } else if self.state == PlaybackState::Paused {
            PlaybackState::Paused
        } else {
            PlaybackState::Playing
        };

        let prefix = "\x1b[0m\x1b[2J".to_owned();
        let ansi_output = self.render_live_region(prefix, terminal_cols, terminal_rows);
        Ok(RenderFrame {
            at_ms: clamped_target,
            ansi_output,
            screen: self.screen.clone(),
        })
    }

    fn render_live_region(
        &mut self,
        mut out: String,
        terminal_cols: u16,
        terminal_rows: u16,
    ) -> String {
        let width = usize::from(terminal_cols);
        let height = usize::from(terminal_rows);
        let viewport = &self.screen.viewport;
        let count = height.min(viewport.len());
        let start = viewport.len().saturating_sub(count);
        let view = viewport.get(start..).unwrap_or_default();
        let top = height.saturating_sub(count).saturating_add(1);

        let prev_len = self.painted_rows.len();
        let prev_top = height.saturating_sub(prev_len).saturating_add(1);
        for row_num in prev_top..top {
            out.push_str("\x1b[");
            out.push_str(&row_num.to_string());
            out.push_str(";1H\x1b[0m\x1b[2K");
        }

        let force_full = prev_len != count;
        for (offset, line) in view.iter().enumerate() {
            let same = !force_full
                && self
                    .painted_rows
                    .get(offset)
                    .and_then(Option::as_ref)
                    .is_some_and(|prev| prev == line);
            if same {
                continue;
            }
            let row_num = top.saturating_add(offset);
            out.push_str(&format_terminal_line(row_num, line, width));
        }

        self.painted_rows = view.iter().cloned().map(Some).collect();
        if out.is_empty() {
            out
        } else {
            format!("{SYNC_BEGIN}{out}{SYNC_END}")
        }
    }
}

fn append_history_commit(
    out: &mut String,
    painted_rows: &mut [Option<StreamRow>],
    rows: &[StreamRow],
    terminal_cols: u16,
    terminal_rows: u16,
) {
    let width = usize::from(terminal_cols);
    let height = usize::from(terminal_rows);
    if height == 0 || rows.is_empty() {
        return;
    }
    let region = painted_rows.len();
    let capacity = if region > 0 { region } else { height };
    let top = height.saturating_sub(region).saturating_add(1);

    for chunk in rows.chunks(capacity) {
        let newlines = "\n".repeat(chunk.len());
        let scroll = format!("\x1b[{height};1H{newlines}");
        if region > 0 {
            for (idx, row) in chunk.iter().enumerate() {
                out.push_str(&format_terminal_line(top.saturating_add(idx), row, width));
            }
            out.push_str(&scroll);
        } else {
            out.push_str(&scroll);
            let first = height.saturating_sub(chunk.len()).saturating_add(1);
            for (idx, row) in chunk.iter().enumerate() {
                out.push_str(&format_terminal_line(first.saturating_add(idx), row, width));
            }
        }
    }
    for slot in painted_rows.iter_mut() {
        *slot = None;
    }
}

fn format_terminal_line(row_num: usize, content: &str, max_cols: usize) -> String {
    let safe_row = normalize_stream_row(content);
    let expanded = safe_row.replace('\t', "    ");
    let fitted = truncate_visible_ansi(&expanded, max_cols);
    let close_osc8 = if fitted.contains("\x1b]8;") {
        OSC8_CLOSE
    } else {
        ""
    };
    format!("\x1b[{row_num};1H\x1b[0m\x1b[2K{fitted}\x1b[0m{close_osc8}")
}

/// Truncate an already-normalized stream-safe ANSI line (containing only SGR and validated OSC 8)
/// to at most `max_cols` visible scalar characters without breaking escape sequences or UTF-8
/// boundaries.
fn truncate_visible_ansi(input: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(input.len());
    let mut visible = 0usize;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    let mut seq = String::from("\x1b[");
                    let mut is_sgr = false;
                    for seq_ch in chars.by_ref() {
                        seq.push(seq_ch);
                        if ('@'..='~').contains(&seq_ch) {
                            is_sgr = seq_ch == 'm';
                            break;
                        }
                    }
                    if is_sgr {
                        out.push_str(&seq);
                    }
                }
                Some(']') => {
                    chars.next();
                    let mut seq = String::from("\x1b]");
                    let mut terminated = false;
                    while let Some(seq_ch) = chars.next() {
                        seq.push(seq_ch);
                        if seq_ch == '\x07' {
                            terminated = true;
                            break;
                        }
                        if seq_ch == '\x1b' && chars.peek().copied() == Some('\\') {
                            if let Some(bs) = chars.next() {
                                seq.push(bs);
                            }
                            terminated = true;
                            break;
                        }
                    }
                    if terminated && seq.starts_with("\x1b]8;") {
                        out.push_str(&seq);
                    }
                }
                _ => {}
            }
            continue;
        }
        if visible >= max_cols {
            break;
        }
        out.push(ch);
        visible = visible.saturating_add(1);
    }
    out
}

fn scale_delay_ms(gap_ms: u64, speed: f64) -> u64 {
    if gap_ms == 0 || !speed.is_finite() || speed <= 0.0 {
        return 0;
    }
    let bits = speed.to_bits();
    let biased_exp = u32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    if biased_exp == 0 {
        return u64::MAX;
    }
    let significand = u128::from((bits & 0x000f_ffff_ffff_ffff) | 0x0010_0000_0000_0000);
    let Some(shift) = 1075_u32.checked_sub(biased_exp) else {
        let extra = biased_exp.saturating_sub(1075);
        let Some(denom) = significand.checked_shl(extra) else {
            return 0;
        };
        let half = denom >> 1;
        let rounded = u128::from(gap_ms)
            .saturating_add(half)
            .checked_div(denom)
            .unwrap_or(0);
        return u64::try_from(rounded).unwrap_or(u64::MAX);
    };
    let Some(numerator) = 1_u128
        .checked_shl(shift)
        .and_then(|scale| u128::from(gap_ms).checked_mul(scale))
    else {
        return u64::MAX;
    };
    let half = significand >> 1;
    let rounded = numerator
        .checked_add(half)
        .and_then(|sum| sum.checked_div(significand))
        .unwrap_or(u128::MAX);
    u64::try_from(rounded).unwrap_or(u64::MAX)
}
