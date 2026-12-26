//! Pure-Rust audio device port trait, bounded PCM frame queues, media routing, and confined
//! out-of-process audio helper specification (`RFC-0002 CS-15, CS-22, CS-36, CS-37`).
//!
//! Hardware audio capture and playback are strictly abstracted behind [`AudioDevicePort`] with
//! zero `unsafe` FFI inside `oms-live`. Hosts that bridge to OS audio backends may either supply
//! a platform-crate implementation or spawn an isolated helper configured via
//! [`ConfinedAudioHelperSpec`] using `oms-confinement`.

use std::{collections::VecDeque, path::PathBuf};

use async_trait::async_trait;
use oms_confinement::{ConfinementPolicy, ResourceLimits};
use serde::{Deserialize, Serialize};

use crate::LiveError;

/// Default PCM sample rate for realtime voice capture and playback (48 kHz Opus nominal rate).
pub const DEFAULT_AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;

/// Minimum permitted PCM sample rate in Hz.
const MIN_AUDIO_SAMPLE_RATE_HZ: u32 = 8_000;

/// Maximum permitted PCM sample rate in Hz.
const MAX_AUDIO_SAMPLE_RATE_HZ: u32 = 192_000;

/// Hard cap on queued audio frames in a [`BoundedAudioQueue`] (`CS-37`).
pub const MAX_AUDIO_QUEUE_FRAMES: usize = 256;

/// Hard cap on PCM samples carried in a single [`AudioPcmFrame`] (1 second at 48 kHz, `CS-37`).
pub const MAX_AUDIO_FRAME_SAMPLES: usize = 48_000;

/// Hard cap (`8 MiB`) on aggregate PCM bytes buffered in a [`BoundedAudioQueue`] (`CS-37`).
pub const MAX_AUDIO_QUEUE_BYTES: usize = 8 * 1024 * 1024;

/// Audio endpoint direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioDeviceKind {
    /// Microphone or capture input device.
    Input,
    /// Speaker or playback output device.
    Output,
}

/// Descriptive metadata for one host audio device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioDeviceInfo {
    /// Stable backend device identifier.
    pub id: String,
    /// Human-readable device display name.
    pub name: String,
    /// Input or output direction.
    pub kind: AudioDeviceKind,
    /// Whether this device is currently the OS default for its direction.
    pub is_default: bool,
}

/// Snapshot of available host microphones and speakers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAudioDevices {
    /// Available microphones / capture inputs.
    pub inputs: Vec<AudioDeviceInfo>,
    /// Available speakers / playback outputs.
    pub outputs: Vec<AudioDeviceInfo>,
}

/// Clamped RMS microphone and speaker levels in `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct AudioLevels {
    /// Microphone RMS level in `[0.0, 1.0]`.
    pub input_rms: f32,
    /// Speaker RMS level in `[0.0, 1.0]`.
    pub output_rms: f32,
}

impl AudioLevels {
    /// Construct sanitized levels clamped to `[0.0, 1.0]`, replacing non-finite values with `0.0`.
    pub fn clamped(input: f32, output: f32) -> Self {
        Self {
            input_rms: clamp_unit_level(input),
            output_rms: clamp_unit_level(output),
        }
    }
}

fn clamp_unit_level(level: f32) -> f32 {
    if !level.is_finite() || level <= 0.0 {
        0.0
    } else if level >= 1.0 {
        1.0
    } else {
        level
    }
}

/// Validated mono or stereo Float32 PCM audio frame exchanged with [`AudioDevicePort`].
#[derive(Debug, Clone, PartialEq)]
pub struct AudioPcmFrame {
    /// Sample rate in Hz (`8_000..=192_000`).
    pub sample_rate_hz: u32,
    /// Channel count (`1` = mono, `2` = stereo).
    pub channels: u16,
    /// Normalized PCM samples in `[-1.0, 1.0]`.
    pub samples: Vec<f32>,
    /// Capture or presentation timestamp in milliseconds.
    pub timestamp_ms: u64,
}

impl AudioPcmFrame {
    /// Construct and validate a bounded [`AudioPcmFrame`] (`CS-34`, `CS-37`).
    pub fn new(
        sample_rate_hz: u32,
        channels: u16,
        samples: Vec<f32>,
        timestamp_ms: u64,
    ) -> Result<Self, LiveError> {
        if !(MIN_AUDIO_SAMPLE_RATE_HZ..=MAX_AUDIO_SAMPLE_RATE_HZ).contains(&sample_rate_hz) {
            return Err(LiveError::InvalidInput(format!(
                "audio sample_rate_hz {sample_rate_hz} out of bounds [{MIN_AUDIO_SAMPLE_RATE_HZ}, {MAX_AUDIO_SAMPLE_RATE_HZ}]"
            )));
        }
        if channels != 1 && channels != 2 {
            return Err(LiveError::InvalidInput(format!(
                "audio channel count {channels} unsupported; expected 1 or 2"
            )));
        }
        if samples.len() > MAX_AUDIO_FRAME_SAMPLES {
            return Err(LiveError::LimitExceeded {
                resource: "audio frame samples",
                actual: samples.len(),
                max: MAX_AUDIO_FRAME_SAMPLES,
            });
        }
        if samples.iter().any(|sample| !sample.is_finite()) {
            return Err(LiveError::InvalidInput(
                "audio PCM frame contains non-finite sample".to_owned(),
            ));
        }
        Ok(Self {
            sample_rate_hz,
            channels,
            samples,
            timestamp_ms,
        })
    }

    /// Raw PCM payload byte size (`samples.len() * 4`).
    pub fn byte_len(&self) -> usize {
        self.samples.len().saturating_mul(size_of::<f32>())
    }

    /// Compute clamped RMS amplitude in `[0.0, 1.0]` for metering.
    pub fn rms_level(&self) -> f32 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let sum_sq: f64 = self
            .samples
            .iter()
            .map(|&sample| {
                let val = f64::from(sample.clamp(-1.0, 1.0));
                val * val
            })
            .sum();
        let sample_count = usize_to_f64(self.samples.len());
        let mean = sum_sq / sample_count;
        unit_f64_to_f32(mean.sqrt())
    }
}

fn usize_to_f64(count: usize) -> f64 {
    if let Ok(exact) = u32::try_from(count) {
        return f64::from(exact);
    }
    let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
    let high = u32::try_from(count_u64 >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(count_u64 & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(high) * 4_294_967_296.0 + f64::from(low)
}

fn unit_f64_to_f32(value: f64) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        return 0.0;
    }
    if value >= 1.0 {
        return 1.0;
    }
    let bits = value.to_bits();
    let exp64 = (bits >> 52) & 0x7ff;
    if exp64 < 897 {
        return 0.0;
    }
    let exp32 = exp64.saturating_sub(896);
    let frac64 = bits & 0x000f_ffff_ffff_ffff;
    let mut mantissa = frac64 >> 29;
    let remainder = frac64 & 0x1fff_ffff;
    let midpoint = 0x1000_0000_u64;
    if remainder > midpoint || (remainder == midpoint && (mantissa & 1) == 1) {
        mantissa = mantissa.saturating_add(1);
    }
    let packed = (exp32 << 23).saturating_add(mantissa);
    u32::try_from(packed).map_or(1.0, f32::from_bits)
}

/// Bounded FIFO audio frame queue enforcing both frame count and total byte limits (`CS-37`).
#[derive(Debug, Clone)]
pub struct BoundedAudioQueue {
    frames: VecDeque<AudioPcmFrame>,
    max_frames: usize,
    max_bytes: usize,
    buffered_bytes: usize,
}

impl BoundedAudioQueue {
    /// Construct a bounded queue with explicit ceilings clamped to global safety limits.
    pub fn new(max_frames: usize, max_bytes: usize) -> Result<Self, LiveError> {
        if max_frames == 0 || max_frames > MAX_AUDIO_QUEUE_FRAMES {
            return Err(LiveError::InvalidInput(format!(
                "audio queue max_frames {max_frames} must be within 1..={MAX_AUDIO_QUEUE_FRAMES}"
            )));
        }
        if max_bytes == 0 || max_bytes > MAX_AUDIO_QUEUE_BYTES {
            return Err(LiveError::InvalidInput(format!(
                "audio queue max_bytes {max_bytes} must be within 1..={MAX_AUDIO_QUEUE_BYTES}"
            )));
        }
        Ok(Self {
            frames: VecDeque::new(),
            max_frames,
            max_bytes,
            buffered_bytes: 0,
        })
    }

    /// Push a validated frame, returning [`LiveError::QueueFull`] if either frame or byte cap
    /// would be exceeded (`CS-34`, `CS-37`).
    pub fn try_push(&mut self, frame: AudioPcmFrame) -> Result<(), LiveError> {
        let frame_bytes = frame.byte_len();
        let next_bytes = self
            .buffered_bytes
            .checked_add(frame_bytes)
            .ok_or(LiveError::ArithmeticOverflow("audio queue buffered bytes"))?;
        if self.frames.len() >= self.max_frames || next_bytes > self.max_bytes {
            return Err(LiveError::QueueFull {
                capacity_frames: self.max_frames,
                capacity_bytes: self.max_bytes,
            });
        }
        self.frames.push_back(frame);
        self.buffered_bytes = next_bytes;
        Ok(())
    }

    /// Push a frame in realtime capture mode, dropping oldest frames as needed to stay within
    /// configured bounds. Rejects a single frame that by itself exceeds `max_bytes`.
    pub fn push_drop_oldest(&mut self, frame: AudioPcmFrame) -> Result<usize, LiveError> {
        let frame_bytes = frame.byte_len();
        if frame_bytes > self.max_bytes {
            return Err(LiveError::LimitExceeded {
                resource: "single audio frame bytes",
                actual: frame_bytes,
                max: self.max_bytes,
            });
        }
        let mut dropped = 0usize;
        while self.frames.len() >= self.max_frames
            || self.buffered_bytes.saturating_add(frame_bytes) > self.max_bytes
        {
            if let Some(old) = self.frames.pop_front() {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(old.byte_len());
                dropped = dropped.saturating_add(1);
            } else {
                break;
            }
        }
        self.buffered_bytes = self.buffered_bytes.saturating_add(frame_bytes);
        self.frames.push_back(frame);
        Ok(dropped)
    }

    /// Pop the oldest queued audio frame.
    pub fn pop(&mut self) -> Option<AudioPcmFrame> {
        let frame = self.frames.pop_front()?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(frame.byte_len());
        Some(frame)
    }

    /// Drop all queued frames and reset buffered byte tracking to zero.
    pub fn clear(&mut self) {
        self.frames.clear();
        self.buffered_bytes = 0;
    }

    /// Number of frames currently buffered.
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Aggregate PCM bytes currently buffered.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Configured frame capacity.
    pub fn max_frames(&self) -> usize {
        self.max_frames
    }

    /// Configured byte capacity.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// Remote viewer audio endpoint advertised to live voice routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAudioEndpoint {
    /// Stable endpoint identifier.
    pub id: String,
    /// Display label shown to the operator.
    pub label: String,
}

/// Snapshot of connected remote audio viewers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAudioState {
    /// Endpoint identifier of the viewer whose user last interacted, if any.
    pub active: Option<String>,
    /// All connected remote audio endpoints.
    pub endpoints: Vec<RemoteAudioEndpoint>,
}

/// Media route carrying a live call's microphone and speaker streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiveRoute {
    /// Local host audio devices (`None` selects the OS default).
    Host {
        /// Selected input microphone id.
        input_device: Option<String>,
        /// Selected output speaker id.
        output_device: Option<String>,
    },
    /// Remote viewer endpoint carrying both microphone and speaker.
    Remote {
        /// Remote endpoint identifier.
        endpoint: String,
        /// Human-readable remote label.
        label: String,
    },
}

/// Select the initial [`LiveRoute`]: active remote viewer, else local host, else sole remote
/// viewer when the host has no microphone.
pub fn default_live_route(
    remote: &RemoteAudioState,
    host: &HostAudioDevices,
    input_device: Option<String>,
    output_device: Option<String>,
) -> LiveRoute {
    if let Some(active_id) = &remote.active {
        if let Some(endpoint) = remote.endpoints.iter().find(|entry| &entry.id == active_id) {
            return LiveRoute::Remote {
                endpoint: endpoint.id.clone(),
                label: endpoint.label.clone(),
            };
        }
    }
    if host.inputs.is_empty() && remote.endpoints.len() == 1 {
        if let Some(only) = remote.endpoints.first() {
            return LiveRoute::Remote {
                endpoint: only.id.clone(),
                label: only.label.clone(),
            };
        }
    }
    LiveRoute::Host {
        input_device,
        output_device,
    }
}

/// Compact one-line description of a [`LiveRoute`] for logs and status displays.
pub fn describe_live_route(route: &LiveRoute) -> String {
    match route {
        LiveRoute::Host { .. } => "host".to_owned(),
        LiveRoute::Remote { label, .. } => format!("remote {label}"),
    }
}

/// Pure-Rust async trait abstracting audio device enumeration, bounded capture/playback, mute
/// control, and RMS level metering (`RFC-0002 CS-15, CS-22`).
///
/// Zero unsafe OS audio FFI lives inside `oms-live`.
#[async_trait]
pub trait AudioDevicePort: Send + Sync {
    /// Enumerate currently attached microphones and speakers.
    async fn list_devices(&self) -> Result<HostAudioDevices, LiveError>;

    /// Open capture and playback streams on `route` at `sample_rate_hz`.
    async fn open_stream(&self, route: &LiveRoute, sample_rate_hz: u32) -> Result<(), LiveError>;

    /// Close active capture and playback streams cleanly.
    async fn close_stream(&self) -> Result<(), LiveError>;

    /// Update microphone mute state without tearing down speaker output.
    async fn set_muted(&self, muted: bool) -> Result<(), LiveError>;

    /// Query whether microphone capture is currently muted.
    async fn is_muted(&self) -> Result<bool, LiveError>;

    /// Read the next captured microphone PCM frame, if available.
    async fn read_capture_frame(&self) -> Result<Option<AudioPcmFrame>, LiveError>;

    /// Submit a bounded PCM audio frame for speaker playback.
    async fn write_playback_frame(&self, frame: AudioPcmFrame) -> Result<(), LiveError>;

    /// Read the latest clamped microphone and speaker RMS levels.
    async fn levels(&self) -> Result<AudioLevels, LiveError>;
}

/// Fail-closed specification for spawning an out-of-process confined audio helper under
/// `oms-confinement` (`CS-22`, `CS-23`).
#[derive(Debug, Clone)]
pub struct ConfinedAudioHelperSpec {
    /// Canonical path to the helper executable.
    pub program: PathBuf,
    /// Additional read-only device/runtime paths explicitly authorized for the helper.
    pub read_only_paths: Vec<PathBuf>,
    /// Maximum virtual address space limit in bytes (`RLIMIT_AS`).
    pub max_address_space_bytes: u64,
    /// Maximum open file descriptors (`RLIMIT_NOFILE`).
    pub max_open_files: u64,
}

impl ConfinedAudioHelperSpec {
    /// Construct a default fail-closed specification with conservative memory and FD ceilings.
    pub fn new(program: PathBuf) -> Self {
        Self {
            program,
            read_only_paths: Vec::new(),
            max_address_space_bytes: 512 * 1024 * 1024,
            max_open_files: 64,
        }
    }

    /// Build a fail-closed [`ConfinementPolicy`] forbidding network access, forbidding child
    /// subprocesses, clearing the ambient environment, and capping memory/file/FD limits.
    pub fn build_confinement_policy(&self) -> Result<ConfinementPolicy, LiveError> {
        if self.program.as_os_str().is_empty() {
            return Err(LiveError::InvalidInput(
                "confined audio helper program path must not be empty".to_owned(),
            ));
        }
        let mut policy = ConfinementPolicy::new(&self.program, "oms/live-audio-helper");
        policy.allow_network = false;
        policy.allow_subprocess = false;
        policy.allow_process_groups = false;
        policy.read_only_paths.clone_from(&self.read_only_paths);
        policy.rlimits = ResourceLimits {
            max_address_space_bytes: Some(self.max_address_space_bytes),
            max_file_size_bytes: Some(0),
            max_open_files: Some(self.max_open_files),
            disable_core_dumps: true,
            max_cpu_seconds: None,
            max_processes: None,
        };
        Ok(policy)
    }
}
