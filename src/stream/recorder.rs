//! Private `.ompcast` session recording writer and bounded confined parser
//! (`RFC-0002 CS-36, CS-37, CS-49, CS-55`).
//!
//! Recordings are persisted as newline-delimited JSON using atomic owner-private (`0600`) files
//! via `oms-platform-user::private`, with all path components validated via `oms-platform-fs-safe`
//! and all screen rows redacted through [`crate::stream::StreamRedactor`] prior to persistence.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use oms_platform_fs_safe::{ConfinedRoot, WorkspaceBoundary, validate_relative_path};
use oms_platform_user::{canonicalize, private};
use oms_sdk::{Clock, SystemClock};
use serde::{Deserialize, Serialize};

use crate::{
    LiveError,
    scrub::{sanitize_single_line_terminal, truncate_utf8_chars},
    stream::{
        paint_encoder::PaintEncoder,
        protocol::{
            MAX_STREAM_FRAME_BYTES, PresentedFrame, STREAM_TITLE_MAX_CHARS, StreamFrame,
            validate_dimensions,
        },
        redactor::StreamRedactor,
        row_redaction::FrameRedactionState,
    },
};

/// Current `.ompcast` file format version.
pub const RECORDING_VERSION: u32 = 1;

/// Canonical filename suffix for OMS session recordings.
pub const RECORDING_EXTENSION: &str = ".ompcast";

/// Hard upper bound (`32 MiB`) on the serialized size of a single recording (`CS-37`).
pub const MAX_RECORDING_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of timestamped screen frames allowed in one recording (`CS-37`).
pub const MAX_RECORDING_EVENTS: usize = 200_000;

/// Line 1 header of an `.ompcast` NDJSON recording file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingHeader {
    /// Format version (`1`).
    pub ompcast: u32,
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
    /// Redacted session or clip title.
    pub title: String,
    /// Recording start timestamp (RFC-3339 or ISO-8601 UTC string).
    #[serde(rename = "createdAt")]
    pub created_at: String,
    /// Optional clip description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional uploader username stamped by a clip server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

impl RecordingHeader {
    /// Validate header version, geometry, and text fields fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), LiveError> {
        if self.ompcast != RECORDING_VERSION {
            return Err(LiveError::UnsupportedVersion {
                kind: "ompcast recording",
                version: u64::from(self.ompcast),
            });
        }
        validate_dimensions(self.cols, self.rows)?;
        if self.created_at.trim().is_empty() {
            return Err(LiveError::MalformedRecording {
                line: 1,
                reason: "createdAt timestamp must not be empty".to_owned(),
            });
        }
        Ok(())
    }
}

/// One timestamped [`StreamFrame`] event inside a [`Recording`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingEvent {
    /// Milliseconds elapsed since recording start.
    pub at_ms: u64,
    /// Normalized, redacted screen frame.
    pub frame: StreamFrame,
}

/// Parsed in-memory `.ompcast` session recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording {
    /// Line 1 metadata header.
    pub header: RecordingHeader,
    /// Ordered screen events.
    pub events: Vec<RecordingEvent>,
}

impl Recording {
    /// Total duration of this recording in milliseconds (`0` when empty).
    pub fn duration_ms(&self) -> u64 {
        self.events.last().map_or(0, |event| event.at_ms)
    }

    /// Serialize this recording to canonical `.ompcast` NDJSON while checking per-line and total
    /// byte limits (`CS-37`).
    pub fn to_ndjson(&self) -> Result<String, LiveError> {
        self.header.validate()?;
        if self.events.len() > MAX_RECORDING_EVENTS {
            return Err(LiveError::LimitExceeded {
                resource: "recording events",
                actual: self.events.len(),
                max: MAX_RECORDING_EVENTS,
            });
        }

        let mut output = String::new();
        let header_line = serde_json::to_string(&self.header)
            .map_err(|err| LiveError::InvalidInput(format!("failed to serialize header: {err}")))?;
        check_ndjson_line_and_append(&mut output, &header_line)?;

        for event in &self.events {
            event.frame.validate()?;
            let line = serde_json::to_string(&(event.at_ms, &event.frame)).map_err(|err| {
                LiveError::InvalidInput(format!("failed to serialize recording event: {err}"))
            })?;
            check_ndjson_line_and_append(&mut output, &line)?;
        }

        Ok(output)
    }

    /// Re-redact header metadata and every recorded screen frame using `redactor`, normalizing
    /// untrusted terminal escapes and tracking wrapped secrets and PEM private-key blocks across
    /// rows and frames (`CS-55`).
    pub fn redact_with(&self, redactor: &StreamRedactor) -> Self {
        let mut header = self.header.clone();
        header.title = redactor.redact_row(&sanitize_single_line_terminal(&header.title));
        header.created_at = sanitize_single_line_terminal(&header.created_at);
        if let Some(desc) = &header.description {
            header.description = Some(redactor.redact_row(&sanitize_single_line_terminal(desc)));
        }
        if let Some(owner) = &header.owner {
            header.owner = Some(redactor.redact_row(&sanitize_single_line_terminal(owner)));
        }
        let mut redaction = FrameRedactionState::new(header.cols);
        let events = self
            .events
            .iter()
            .map(|event| RecordingEvent {
                at_ms: event.at_ms,
                frame: redaction.redact_frame(event.frame.clone(), redactor),
            })
            .collect();
        Self { header, events }
    }
}

fn check_ndjson_line_and_append(buffer: &mut String, line: &str) -> Result<(), LiveError> {
    if line.len() > MAX_STREAM_FRAME_BYTES {
        return Err(LiveError::FrameTooLarge {
            actual: line.len(),
            max: MAX_STREAM_FRAME_BYTES,
        });
    }
    let next_len = buffer
        .len()
        .checked_add(line.len())
        .and_then(|sum| sum.checked_add(1))
        .ok_or(LiveError::ArithmeticOverflow(
            "recording ndjson byte length",
        ))?;
    if next_len > MAX_RECORDING_BYTES {
        return Err(LiveError::LimitExceeded {
            resource: "recording bytes",
            actual: next_len,
            max: MAX_RECORDING_BYTES,
        });
    }
    buffer.push_str(line);
    buffer.push('\n');
    Ok(())
}

/// Parse an `.ompcast` NDJSON recording strictly, failing closed on any malformed line.
pub fn parse_recording(text: &str) -> Result<Recording, LiveError> {
    parse_recording_with_tail(text, false)
}

/// Parse an `.ompcast` NDJSON recording, optionally ignoring an incomplete final line produced
/// when a recorder was interrupted mid-write.
pub fn parse_recording_with_tail(
    text: &str,
    allow_truncated_tail: bool,
) -> Result<Recording, LiveError> {
    if text.len() > MAX_RECORDING_BYTES {
        return Err(LiveError::LimitExceeded {
            resource: "recording bytes",
            actual: text.len(),
            max: MAX_RECORDING_BYTES,
        });
    }

    let mut lines = text.split('\n').peekable();
    let Some(first_raw) = lines.next() else {
        return Err(LiveError::MalformedRecording {
            line: 1,
            reason: "empty recording".to_owned(),
        });
    };
    let first = first_raw.strip_suffix('\r').unwrap_or(first_raw);
    if first.is_empty() {
        return Err(LiveError::MalformedRecording {
            line: 1,
            reason: "missing ompcast header".to_owned(),
        });
    }
    if first.len() > MAX_STREAM_FRAME_BYTES {
        return Err(LiveError::FrameTooLarge {
            actual: first.len(),
            max: MAX_STREAM_FRAME_BYTES,
        });
    }

    let header: RecordingHeader =
        serde_json::from_str(first).map_err(|err| LiveError::MalformedRecording {
            line: 1,
            reason: format!("invalid ompcast header: {err}"),
        })?;
    header.validate()?;

    let mut events = Vec::new();
    let mut line_no = 1usize;
    let mut last_at_ms = 0u64;

    while let Some(raw_line) = lines.next() {
        line_no = line_no
            .checked_add(1)
            .ok_or(LiveError::ArithmeticOverflow("recording line counter"))?;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let is_last = lines.peek().is_none();
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_STREAM_FRAME_BYTES {
            return Err(LiveError::FrameTooLarge {
                actual: line.len(),
                max: MAX_STREAM_FRAME_BYTES,
            });
        }
        if events.len() >= MAX_RECORDING_EVENTS {
            return Err(LiveError::LimitExceeded {
                resource: "recording events",
                actual: events.len().saturating_add(1),
                max: MAX_RECORDING_EVENTS,
            });
        }

        match serde_json::from_str::<(u64, StreamFrame)>(line) {
            Ok((at_ms, frame)) => {
                if at_ms < last_at_ms {
                    return Err(LiveError::MalformedRecording {
                        line: line_no,
                        reason: format!(
                            "non-monotonic event timestamp {at_ms} precedes previous {last_at_ms}"
                        ),
                    });
                }
                frame.validate()?;
                last_at_ms = at_ms;
                events.push(RecordingEvent { at_ms, frame });
            }
            Err(_) if allow_truncated_tail && is_last => {
                break;
            }
            Err(err) => {
                return Err(LiveError::MalformedRecording {
                    line: line_no,
                    reason: format!("invalid recording event: {err}"),
                });
            }
        }
    }

    Ok(Recording { header, events })
}

/// Configuration parameters for starting a private [`StreamRecorder`] session.
#[derive(Debug, Clone)]
pub struct RecordingStartOptions {
    /// Directory where the private `.ompcast` recording file will be persisted.
    pub recordings_dir: PathBuf,
    /// Validated relative `.ompcast` filename beneath `recordings_dir`.
    pub relative_filename: String,
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
    /// Session or clip title (sanitized and redacted before persistence).
    pub title: String,
    /// Recording start timestamp (RFC-3339 or ISO-8601 UTC string).
    pub created_at: String,
    /// Mandatory verified stream redactor applied to metadata and every recorded frame.
    pub redactor: StreamRedactor,
}

/// Session recorder persisting normalized, redacted terminal frames to atomic owner-private
/// `.ompcast` files (`RFC-0002 CS-49, CS-55`).
pub struct StreamRecorder {
    encoder: PaintEncoder,
    clock: Arc<dyn Clock>,
    started_at_ms: u64,
    header: RecordingHeader,
    events: Vec<RecordingEvent>,
    serialized_bytes: usize,
    target_path: PathBuf,
    finished: bool,
}

impl StreamRecorder {
    /// Start a new private recording inside `recordings_dir` under validated `relative_filename`.
    ///
    /// Creates `recordings_dir` as a trusted private directory (`0700` on Unix) via
    /// `oms-platform-user::private`, validates `relative_filename` against traversal and symlink
    /// escapes via `oms-platform-fs-safe`, and immediately writes the initial header atomically.
    pub fn start(
        recordings_dir: &Path,
        relative_filename: &str,
        cols: u16,
        rows: u16,
        title: &str,
        created_at: impl Into<String>,
        redactor: StreamRedactor,
    ) -> Result<Self, LiveError> {
        Self::start_with_clock(
            RecordingStartOptions {
                recordings_dir: recordings_dir.to_path_buf(),
                relative_filename: relative_filename.to_owned(),
                cols,
                rows,
                title: title.to_owned(),
                created_at: created_at.into(),
                redactor,
            },
            Arc::new(SystemClock),
        )
    }

    /// Start a new private recording with an injected [`Clock`] for deterministic tests (`CS-52`).
    pub fn start_with_clock(
        options: RecordingStartOptions,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, LiveError> {
        let RecordingStartOptions {
            recordings_dir,
            relative_filename,
            cols,
            rows,
            title,
            created_at,
            redactor,
        } = options;
        if !relative_filename.ends_with(RECORDING_EXTENSION) {
            return Err(LiveError::InvalidInput(format!(
                "recording filename `{relative_filename}` must end with `{RECORDING_EXTENSION}`"
            )));
        }
        validate_relative_path(&relative_filename)?;
        validate_dimensions(cols, rows)?;

        private::create_trusted_dir(&recordings_dir)?;
        let canonical_dir = canonicalize(&recordings_dir)?;
        let boundary = WorkspaceBoundary::new(&canonical_dir)?;
        let contained = boundary.resolve(Path::new(&relative_filename))?;
        let target_path = contained.absolute;
        if let Some(parent) = target_path.parent() {
            if parent != canonical_dir {
                private::create_trusted_dir(parent)?;
            }
        }

        let safe_title = sanitize_single_line_terminal(&title);
        let clean_title = redactor.redact_row(&truncate_utf8_chars(
            safe_title.trim(),
            STREAM_TITLE_MAX_CHARS,
        ));
        let clean_created_at = sanitize_single_line_terminal(&created_at);
        let header = RecordingHeader {
            ompcast: RECORDING_VERSION,
            cols,
            rows,
            title: clean_title,
            created_at: clean_created_at,
            description: None,
            owner: None,
        };
        header.validate()?;

        let encoder = PaintEncoder::new(cols, rows, redactor)?;
        let started_at_ms = clock.now_unix_ms();

        let mut recorder = Self {
            encoder,
            clock,
            started_at_ms,
            header,
            events: Vec::new(),
            serialized_bytes: 0,
            target_path,
            finished: false,
        };
        recorder.flush_atomic_private()?;
        Ok(recorder)
    }

    /// Destination path of the private `.ompcast` file.
    pub fn path(&self) -> &Path {
        &self.target_path
    }

    /// Elapsed milliseconds recorded so far according to the configured [`Clock`].
    pub fn elapsed_ms(&self) -> u64 {
        self.clock.now_unix_ms().saturating_sub(self.started_at_ms)
    }

    /// Push a terminal paint frame, drain redacted [`StreamFrame`]s immediately, and record them.
    ///
    /// Returns the number of screen frames appended.
    pub fn record_paint(&mut self, paint: PresentedFrame) -> Result<usize, LiveError> {
        if self.finished {
            return Err(LiveError::InvalidState {
                expected: "recording",
                actual: "finished",
            });
        }
        self.encoder.push(paint)?;
        self.drain_pending_frames()
    }

    /// Drain pending frames from the encoder and append them with the current elapsed timestamp.
    ///
    /// A frame that a recording cannot hold is left out and reported as an error. The recording
    /// stays valid, and the next paint is recorded as a full screen.
    pub fn drain_pending_frames(&mut self) -> Result<usize, LiveError> {
        if self.finished {
            return Err(LiveError::InvalidState {
                expected: "recording",
                actual: "finished",
            });
        }
        let at_ms = self.elapsed_ms();
        let frames = self.encoder.drain(true);
        let mut added = 0usize;
        let mut first_error = None;
        for frame in frames {
            match self.append_frame(at_ms, frame) {
                Ok(()) => added = added.saturating_add(1),
                Err(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }
        if let Some(err) = first_error {
            self.encoder.force_full();
            return Err(err);
        }
        Ok(added)
    }

    fn append_frame(&mut self, at_ms: u64, frame: StreamFrame) -> Result<(), LiveError> {
        frame.validate()?;
        if self.events.len() >= MAX_RECORDING_EVENTS {
            return Err(LiveError::LimitExceeded {
                resource: "recording events",
                actual: self.events.len().saturating_add(1),
                max: MAX_RECORDING_EVENTS,
            });
        }
        let encoded_line = serde_json::to_string(&(at_ms, &frame)).map_err(|err| {
            LiveError::InvalidInput(format!("failed to serialize recording frame: {err}"))
        })?;
        if encoded_line.len() > MAX_STREAM_FRAME_BYTES {
            return Err(LiveError::FrameTooLarge {
                actual: encoded_line.len(),
                max: MAX_STREAM_FRAME_BYTES,
            });
        }
        let next_bytes = self
            .serialized_bytes
            .checked_add(encoded_line.len())
            .and_then(|sum| sum.checked_add(1))
            .ok_or(LiveError::ArithmeticOverflow("recording serialized bytes"))?;
        if next_bytes > MAX_RECORDING_BYTES {
            return Err(LiveError::LimitExceeded {
                resource: "recording bytes",
                actual: next_bytes,
                max: MAX_RECORDING_BYTES,
            });
        }
        self.serialized_bytes = next_bytes;
        self.events.push(RecordingEvent { at_ms, frame });
        Ok(())
    }

    /// Atomically persist the full redacted recording to its owner-private (`0600`) file using
    /// `oms-platform-user::private::replace_file` (`CS-49`).
    pub fn flush_atomic_private(&mut self) -> Result<PathBuf, LiveError> {
        let recording = Recording {
            header: self.header.clone(),
            events: self.events.clone(),
        };
        let ndjson = recording.to_ndjson()?;
        self.serialized_bytes = ndjson.len();
        private::replace_file(&self.target_path, ndjson.as_bytes())?;
        Ok(self.target_path.clone())
    }

    /// Drain remaining frames, flush atomically to the private file, and return the finalized
    /// [`Recording`]. Everything recorded so far is persisted even when the last frames are refused.
    pub fn finish(mut self) -> Result<Recording, LiveError> {
        if !self.finished {
            let drained = self.drain_pending_frames();
            self.flush_atomic_private()?;
            drained?;
            self.finished = true;
        }
        Ok(Recording {
            header: self.header,
            events: self.events,
        })
    }

    /// Load a recording strictly beneath `recordings_dir` via [`ConfinedRoot`] without following
    /// symlinks and respecting [`MAX_RECORDING_BYTES`] (`CS-19`, `CS-37`, `CS-48`).
    pub fn load_confined(
        recordings_dir: &Path,
        relative_filename: &str,
        allow_truncated_tail: bool,
    ) -> Result<Recording, LiveError> {
        validate_relative_path(relative_filename)?;
        let root = ConfinedRoot::open(recordings_dir)?;
        let read = root.read_file_bounded(relative_filename, MAX_RECORDING_BYTES)?;
        if read.truncated {
            return Err(LiveError::LimitExceeded {
                resource: "recording bytes",
                actual: usize::try_from(read.total_size_bytes).unwrap_or(usize::MAX),
                max: MAX_RECORDING_BYTES,
            });
        }
        let text = String::from_utf8(read.bytes).map_err(|err| LiveError::MalformedRecording {
            line: 1,
            reason: format!("recording is not valid UTF-8: {err}"),
        })?;
        parse_recording_with_tail(&text, allow_truncated_tail)
    }
}
