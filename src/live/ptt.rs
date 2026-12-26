//! Deterministic Space-hold push-to-talk (PTT) cadence recognizer and terminal-hosted hold
//! state machine (`RFC-0002 CS-35, CS-36, CS-52`).
//!
//! Recognizes a held key when OS auto-repeat emits at least [`SPACE_HOLD_MECHANICAL_RUN`]
//! consecutive fast, steady key-repeat intervals, deletes any candidate characters typed during
//! the detection window, and terminates the hold after [`SPACE_HOLD_RELEASE_MS`] of idle silence
//! (with [`SPACE_HOLD_STALL_SLACK_MS`] tolerance for event-loop stalls) or any other key press.

/// Consecutive mechanical (fast and steady) inter-key gaps required to confirm a held key.
pub const SPACE_HOLD_MECHANICAL_RUN: u32 = 2;

/// Maximum gap in milliseconds between two presses to count as OS auto-repeat.
pub const SPACE_REPEAT_MAX_GAP_MS: u64 = 120;

/// Absolute jitter tolerance in milliseconds between two consecutive repeat gaps.
pub const SPACE_REPEAT_JITTER_MS: u64 = 18;

/// Proportional jitter tolerance (35% of the smaller gap) for slower OS auto-repeat rates.
pub const SPACE_REPEAT_JITTER_RATIO_PCT: u64 = 35;

/// Idle gap in milliseconds after the last repeat that indicates key release.
pub const SPACE_HOLD_RELEASE_MS: u64 = 250;

/// Extra deadline slack in milliseconds indicating an event-loop stall rather than key release.
pub const SPACE_HOLD_STALL_SLACK_MS: u64 = 100;

/// Outcome of feeding a key press, release timer tick, or hosted hold event into
/// [`SpaceHoldPttState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceHoldStep {
    /// Key is not part of an active hold; forward normally to the composer.
    Pass,
    /// Candidate printable key should be typed provisionally (caller reports typed length via
    /// [`SpaceHoldPttState::record_typed`]).
    Type,
    /// Suppress key event without typing or forwarding (active hold repeat or reserved chord).
    Swallow,
    /// Sustained hold recognized: delete `delete_typed_chars` previously typed candidate units
    /// and begin recording speech.
    StartHold {
        /// Number of provisional characters typed during the detection run to roll back.
        delete_typed_chars: usize,
    },
    /// Active push-to-talk hold ended; stop recording and finalize dictation.
    EndHold,
}

/// Map a keybinding identifier to Tern's `hold` key name (`super+` -> `cmd+`,
/// `pageUp` -> `page_up`, `pageDown` -> `page_down`, preserving `ctrl++`).
pub fn tsp_hold_key(key_id: &str) -> String {
    let mut name = String::new();
    let mut rest = key_id;
    for modifier in ["ctrl", "alt", "shift", "super"] {
        let prefix = format!("{modifier}+");
        if let Some(after) = rest.strip_prefix(&prefix) {
            if !after.is_empty() {
                if modifier == "super" {
                    name.push_str("cmd+");
                } else {
                    name.push_str(&prefix);
                }
                rest = after;
            }
        }
    }
    match rest {
        "pageUp" => name.push_str("page_up"),
        "pageDown" => name.push_str("page_down"),
        other => name.push_str(other),
    }
    name
}

/// Pure-Rust deterministic state machine for Space-hold (or configurable key-hold) push-to-talk.
#[derive(Debug, Clone)]
pub struct SpaceHoldPttState {
    keys: Vec<String>,
    enabled: bool,
    allowed: bool,
    hosted: bool,
    typed: usize,
    last_typed: usize,
    run_key: Option<String>,
    steady_count: u32,
    prev_gap_ms: Option<u64>,
    last_press_at_ms: Option<u64>,
    active_key: Option<String>,
    hosted_key: Option<String>,
    release_armed_at_ms: Option<u64>,
}

impl Default for SpaceHoldPttState {
    fn default() -> Self {
        Self::new(vec!["space".to_owned()])
    }
}

impl SpaceHoldPttState {
    /// Construct a new push-to-talk state machine listening on `keys` (defaults to `["space"]`
    /// if empty).
    pub fn new(keys: Vec<String>) -> Self {
        let configured = if keys.is_empty() {
            vec!["space".to_owned()]
        } else {
            keys
        };
        Self {
            keys: configured,
            enabled: true,
            allowed: true,
            hosted: false,
            typed: 0,
            last_typed: 0,
            run_key: None,
            steady_count: 0,
            prev_gap_ms: None,
            last_press_at_ms: None,
            active_key: None,
            hosted_key: None,
            release_armed_at_ms: None,
        }
    }

    /// Enable or disable push-to-talk gesture recognition.
    pub fn set_enabled(&mut self, enabled: bool) -> Option<SpaceHoldStep> {
        self.enabled = enabled;
        if enabled { None } else { self.end_all() }
    }

    /// Gate whether the current UI context permits push-to-talk (e.g., composer focused).
    pub fn set_allowed(&mut self, allowed: bool) -> Option<SpaceHoldStep> {
        self.allowed = allowed;
        if allowed { None } else { self.end_all() }
    }

    /// Toggle terminal-hosted hold mode where the terminal reports key down/up holds natively.
    pub fn set_hosted(&mut self, hosted: bool) -> Option<SpaceHoldStep> {
        self.hosted = hosted;
        if hosted {
            self.end_cadence_hold()
        } else {
            self.end_hosted_hold()
        }
    }

    /// Whether a push-to-talk hold (cadence or hosted) is currently active.
    pub fn is_holding(&self) -> bool {
        self.active_key.is_some() || self.hosted_key.is_some()
    }

    /// Key identifier of the currently active hold, if any.
    pub fn active_key(&self) -> Option<&str> {
        self.active_key.as_deref().or(self.hosted_key.as_deref())
    }

    /// Timestamp in milliseconds when the release timeout was last armed (for external schedulers).
    pub fn release_deadline_ms(&self) -> Option<u64> {
        self.release_armed_at_ms
            .map(|armed| armed.saturating_add(SPACE_HOLD_RELEASE_MS))
    }

    /// Tern `hold` prop key names when terminal-hosted hold mode is active and permitted.
    pub fn hosted_hold_keys(&self) -> Option<Vec<String>> {
        if !self.hosted || !self.enabled || !self.allowed || self.keys.is_empty() {
            return None;
        }
        Some(self.keys.iter().map(|id| tsp_hold_key(id)).collect())
    }

    /// Process one key press at monotonic timestamp `now_ms`.
    ///
    /// `typed_len` is the number of character units the key would type (`0` for non-printable
    /// chords).
    pub fn on_key_press(&mut self, key: &str, typed_len: usize, now_ms: u64) -> SpaceHoldStep {
        if !self.enabled || !self.allowed {
            if self.active_key.is_some() {
                self.end_cadence_hold();
                return SpaceHoldStep::EndHold;
            }
            self.reset_run();
            return SpaceHoldStep::Pass;
        }

        let is_candidate = self.keys.iter().any(|configured| configured == key);

        if self.hosted {
            if self.active_key.is_some() {
                self.end_cadence_hold();
                return SpaceHoldStep::EndHold;
            }
            self.reset_run();
            if !is_candidate {
                return SpaceHoldStep::Pass;
            }
            return if typed_len > 0 {
                SpaceHoldStep::Type
            } else {
                SpaceHoldStep::Swallow
            };
        }

        if let Some(active) = &self.active_key {
            if is_candidate && active == key {
                self.release_armed_at_ms = Some(now_ms);
                return SpaceHoldStep::Swallow;
            }
            self.end_cadence_hold();
            return SpaceHoldStep::EndHold;
        }

        if !is_candidate {
            self.reset_run();
            return SpaceHoldStep::Pass;
        }

        if self.run_key.as_deref().is_some_and(|run| run != key) {
            self.reset_run();
        }

        let prev_at = self.last_press_at_ms;
        self.last_press_at_ms = Some(now_ms);
        self.run_key = Some(key.to_owned());

        let default_step = if typed_len > 0 {
            SpaceHoldStep::Type
        } else {
            SpaceHoldStep::Swallow
        };

        let Some(previous_at) = prev_at else {
            self.steady_count = 0;
            self.typed = 0;
            self.last_typed = 0;
            return default_step;
        };

        let gap = now_ms.saturating_sub(previous_at);
        let Some(prev_gap) = self.prev_gap_ms else {
            self.prev_gap_ms = Some(gap);
            self.steady_count = 0;
            if gap > SPACE_REPEAT_MAX_GAP_MS {
                self.typed = 0;
                self.last_typed = 0;
            }
            return default_step;
        };
        self.prev_gap_ms = Some(gap);

        let fast = gap <= SPACE_REPEAT_MAX_GAP_MS && prev_gap <= SPACE_REPEAT_MAX_GAP_MS;
        let min_gap = gap.min(prev_gap);
        let ratio_tolerance = min_gap.saturating_mul(SPACE_REPEAT_JITTER_RATIO_PCT) / 100;
        let tolerance = SPACE_REPEAT_JITTER_MS.max(ratio_tolerance);
        let diff = gap.abs_diff(prev_gap);

        if !fast || diff > tolerance {
            self.steady_count = 0;
            if gap <= SPACE_REPEAT_MAX_GAP_MS && prev_gap > SPACE_REPEAT_MAX_GAP_MS {
                self.typed = self.last_typed;
            } else {
                self.typed = 0;
                self.last_typed = 0;
            }
            return default_step;
        }

        self.steady_count = self.steady_count.saturating_add(1);
        if self.steady_count >= SPACE_HOLD_MECHANICAL_RUN {
            let delete_typed_chars = self.typed;
            self.reset_run();
            self.active_key = Some(key.to_owned());
            self.release_armed_at_ms = Some(now_ms);
            return SpaceHoldStep::StartHold { delete_typed_chars };
        }

        SpaceHoldStep::Swallow
    }

    /// Record the character count actually typed by the composer after [`SpaceHoldStep::Type`].
    pub fn record_typed(&mut self, length: usize) {
        self.typed = self.typed.saturating_add(length);
        self.last_typed = length;
    }

    /// Re-arm the release timer after synchronous microphone startup completes so startup latency
    /// is never mistaken for key release.
    pub fn rearm_release_after_start(&mut self, now_ms: u64) {
        if self.active_key.is_some() {
            self.release_armed_at_ms = Some(now_ms);
        }
    }

    /// Check the release timer at monotonic timestamp `now_ms`.
    ///
    /// If the timer fired late by more than [`SPACE_HOLD_STALL_SLACK_MS`] (indicating an
    /// event-loop stall), re-arms the deadline for one more window instead of dropping the hold.
    pub fn on_release_timer(&mut self, now_ms: u64) -> Option<SpaceHoldStep> {
        let armed_at = self.release_armed_at_ms?;
        if self.active_key.is_none() {
            self.release_armed_at_ms = None;
            return None;
        }
        let elapsed = now_ms.saturating_sub(armed_at);
        if elapsed < SPACE_HOLD_RELEASE_MS {
            return None;
        }
        if elapsed > SPACE_HOLD_RELEASE_MS.saturating_add(SPACE_HOLD_STALL_SLACK_MS) {
            self.release_armed_at_ms = Some(now_ms);
            return None;
        }
        self.end_cadence_hold()
    }

    /// Process a terminal-hosted `hold` event for `tsp_key_name`.
    pub fn on_hosted_hold(
        &mut self,
        tsp_key_name: &str,
        active: bool,
        untyped_chars: usize,
    ) -> Option<SpaceHoldStep> {
        if !active {
            return self.end_hosted_hold();
        }
        if self.hosted_key.is_some() || !self.hosted || !self.enabled || !self.allowed {
            return None;
        }
        let matched = self
            .keys
            .iter()
            .find(|id| tsp_hold_key(id) == tsp_key_name)?
            .clone();
        self.hosted_key = Some(matched);
        Some(SpaceHoldStep::StartHold {
            delete_typed_chars: untyped_chars,
        })
    }

    /// Cancel any active hold or partial cadence run cleanly.
    pub fn reset(&mut self) -> Option<SpaceHoldStep> {
        self.end_all()
    }

    fn reset_run(&mut self) {
        self.typed = 0;
        self.last_typed = 0;
        self.run_key = None;
        self.steady_count = 0;
        self.prev_gap_ms = None;
        self.last_press_at_ms = None;
    }

    fn end_cadence_hold(&mut self) -> Option<SpaceHoldStep> {
        let was_active = self.active_key.take().is_some();
        self.release_armed_at_ms = None;
        self.reset_run();
        was_active.then_some(SpaceHoldStep::EndHold)
    }

    fn end_hosted_hold(&mut self) -> Option<SpaceHoldStep> {
        let was_active = self.hosted_key.take().is_some();
        was_active.then_some(SpaceHoldStep::EndHold)
    }

    fn end_all(&mut self) -> Option<SpaceHoldStep> {
        let cadence = self.end_cadence_hold();
        let hosted = self.end_hosted_hold();
        cadence.or(hosted)
    }
}
