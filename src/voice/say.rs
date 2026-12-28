//! Validated `oms say` request DTO, voice catalogs, and output target bounds
//! (`RFC-0002 CS-27, CS-34, CS-37`).

use oms_contracts::RelativeResourcePath;
use serde::{Deserialize, Serialize};

use crate::LiveError;

/// Default local TTS model key (`kokoro`).
pub const DEFAULT_TTS_MODEL_KEY: &str = "kokoro";

/// Default local TTS voice identifier (`af_heart`).
pub const DEFAULT_TTS_VOICE: &str = "af_heart";

/// Default normal speaking speed multiplier.
pub const DEFAULT_TTS_SPEED: f32 = 1.0;

/// Minimum supported TTS speaking speed multiplier.
pub const MIN_TTS_SPEED: f32 = 0.5;

/// Maximum supported TTS speaking speed multiplier.
pub const MAX_TTS_SPEED: f32 = 2.5;

/// Hard maximum UTF-8 byte length for a single [`SayRequest`] (`32 KiB`, `CS-37`).
pub const MAX_SAY_TEXT_BYTES: usize = 32 * 1024;

/// Maximum byte length for a voice or model identifier.
const MAX_IDENTIFIER_LEN: usize = 128;

/// Static voice catalog descriptor for local neural TTS models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtsVoiceSpec {
    /// Stable voice identifier accepted by [`SayRequest`].
    pub id: &'static str,
    /// Human-readable voice description.
    pub label: &'static str,
}

/// Curated Kokoro-82M voice catalog.
pub const KOKORO_VOICES: &[TtsVoiceSpec] = &[
    TtsVoiceSpec {
        id: "af_heart",
        label: "Heart (American female)",
    },
    TtsVoiceSpec {
        id: "af_bella",
        label: "Bella (American female)",
    },
    TtsVoiceSpec {
        id: "af_nicole",
        label: "Nicole (American female)",
    },
    TtsVoiceSpec {
        id: "af_aoede",
        label: "Aoede (American female)",
    },
    TtsVoiceSpec {
        id: "af_kore",
        label: "Kore (American female)",
    },
    TtsVoiceSpec {
        id: "af_sarah",
        label: "Sarah (American female)",
    },
    TtsVoiceSpec {
        id: "am_michael",
        label: "Michael (American male)",
    },
    TtsVoiceSpec {
        id: "am_fenrir",
        label: "Fenrir (American male)",
    },
    TtsVoiceSpec {
        id: "am_puck",
        label: "Puck (American male)",
    },
    TtsVoiceSpec {
        id: "bf_emma",
        label: "Emma (British female)",
    },
    TtsVoiceSpec {
        id: "bm_george",
        label: "George (British male)",
    },
    TtsVoiceSpec {
        id: "bm_fable",
        label: "Fable (British male)",
    },
];

/// Curated Phonon 31M voice catalog.
pub const PHONON_VOICES: &[TtsVoiceSpec] = &[
    TtsVoiceSpec {
        id: "harper",
        label: "Harper (American female)",
    },
    TtsVoiceSpec {
        id: "hadley",
        label: "Hadley (American female)",
    },
    TtsVoiceSpec {
        id: "delia",
        label: "Delia (American female)",
    },
    TtsVoiceSpec {
        id: "everly",
        label: "Everly (American female)",
    },
    TtsVoiceSpec {
        id: "easton",
        label: "Easton (American male)",
    },
    TtsVoiceSpec {
        id: "preston",
        label: "Preston (American male)",
    },
    TtsVoiceSpec {
        id: "miles",
        label: "Miles (American male)",
    },
    TtsVoiceSpec {
        id: "trevor",
        label: "Trevor (American male)",
    },
    TtsVoiceSpec {
        id: "maeve",
        label: "Maeve (British female)",
    },
    TtsVoiceSpec {
        id: "bryony",
        label: "Bryony (British female)",
    },
    TtsVoiceSpec {
        id: "edwin",
        label: "Edwin (British male)",
    },
    TtsVoiceSpec {
        id: "hugh",
        label: "Hugh (British male)",
    },
];

/// Destination for audio produced by [`SayRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SayOutputTarget {
    /// Stream audio directly to the configured speaker output port.
    Speaker,
    /// Encode a canonical mono PCM16 WAV file targeting a strictly relative, lexically confined
    /// output path (`CS-27`, `CS-48`).
    WavFile {
        /// Validated relative output path (rejects `..`, absolute roots, backslashes, NUL bytes).
        relative_path: RelativeResourcePath,
    },
}

/// Validated speech synthesis request for `oms say` and vocalization pipelines (`CS-34`, `CS-37`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SayRequest {
    text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    voice: Option<String>,
    speed: f32,
    model_key: String,
    output_target: SayOutputTarget,
}

impl SayRequest {
    /// Construct a validated [`SayRequest`] using the default model (`kokoro`), the default voice
    /// of whichever backend speaks, normal speaking speed (`1.0`), and speaker playback output.
    pub fn new(text: impl Into<String>) -> Result<Self, LiveError> {
        let text = text.into();
        validate_say_text(&text)?;
        Ok(Self {
            text,
            voice: None,
            speed: DEFAULT_TTS_SPEED,
            model_key: DEFAULT_TTS_MODEL_KEY.to_owned(),
            output_target: SayOutputTarget::Speaker,
        })
    }

    /// Select a validated voice identifier.
    pub fn with_voice(mut self, voice: impl Into<String>) -> Result<Self, LiveError> {
        let voice = voice.into();
        validate_identifier("voice", &voice)?;
        self.voice = Some(voice);
        Ok(self)
    }

    /// Select a validated speaking speed within `[0.5, 2.5]`.
    pub fn with_speed(mut self, speed: f32) -> Result<Self, LiveError> {
        validate_speed(speed)?;
        self.speed = speed;
        Ok(self)
    }

    /// Select a validated local or cloud TTS model key.
    pub fn with_model_key(mut self, model_key: impl Into<String>) -> Result<Self, LiveError> {
        let model_key = model_key.into();
        validate_identifier("model_key", &model_key)?;
        self.model_key = model_key;
        Ok(self)
    }

    /// Direct output to a canonical WAV file at a lexically confined relative path (`CS-27`).
    pub fn with_output_wav_path(mut self, relative_path: &str) -> Result<Self, LiveError> {
        let parsed = RelativeResourcePath::parse(relative_path)?;
        if parsed.is_root() {
            return Err(LiveError::InvalidInput(
                "WAV output path must name a file, not the root directory".to_owned(),
            ));
        }
        self.output_target = SayOutputTarget::WavFile {
            relative_path: parsed,
        };
        Ok(self)
    }

    /// Revalidate all fields (for example after deserialization).
    pub fn validate(&self) -> Result<(), LiveError> {
        validate_say_text(&self.text)?;
        if let Some(voice) = &self.voice {
            validate_identifier("voice", voice)?;
        }
        validate_identifier("model_key", &self.model_key)?;
        validate_speed(self.speed)?;
        if let SayOutputTarget::WavFile { relative_path } = &self.output_target {
            if relative_path.is_root() {
                return Err(LiveError::InvalidInput(
                    "WAV output path must not be root".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Raw text to vocalize.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Explicitly selected voice identifier, or `None` for the default of the backend: a cloud
    /// candidate's own default voice, or [`DEFAULT_TTS_VOICE`] for a local model.
    pub fn voice(&self) -> Option<&str> {
        self.voice.as_deref()
    }

    /// Validated speaking rate multiplier.
    pub fn speed(&self) -> f32 {
        self.speed
    }

    /// Selected TTS model key.
    pub fn model_key(&self) -> &str {
        &self.model_key
    }

    /// Output destination (`Speaker` or `WavFile`).
    pub fn output_target(&self) -> &SayOutputTarget {
        &self.output_target
    }
}

/// Summary returned after [`crate::voice::SpeechSynthesizer::synthesize_request`] completes.
#[derive(Debug, Clone, PartialEq)]
pub struct SayResult {
    /// Explicitly requested voice, or `None` when the backend used its default.
    pub voice: Option<String>,
    /// Model key used for synthesis.
    pub model_key: String,
    /// Uniform output sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Number of speakable segments synthesized.
    pub segment_count: usize,
    /// Total synthesized audio duration in seconds.
    pub duration_secs: f64,
    /// Mono PCM samples (uniform `sample_rate_hz`).
    pub pcm: Vec<f32>,
    /// Canonical RIFF/WAVE PCM16 bytes when [`SayOutputTarget::WavFile`] was requested.
    pub wav_bytes: Option<Vec<u8>>,
}

fn validate_say_text(text: &str) -> Result<(), LiveError> {
    if text.trim().is_empty() {
        return Err(LiveError::InvalidInput(
            "say request text must not be empty".to_owned(),
        ));
    }
    if text.len() > MAX_SAY_TEXT_BYTES {
        return Err(LiveError::LimitExceeded {
            resource: "say request text bytes",
            actual: text.len(),
            max: MAX_SAY_TEXT_BYTES,
        });
    }
    Ok(())
}

pub(crate) fn validate_speed(speed: f32) -> Result<(), LiveError> {
    if !speed.is_finite() || !(MIN_TTS_SPEED..=MAX_TTS_SPEED).contains(&speed) {
        return Err(LiveError::InvalidInput(format!(
            "TTS speaking speed {speed} must be finite and within [{MIN_TTS_SPEED}, {MAX_TTS_SPEED}]"
        )));
    }
    Ok(())
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), LiveError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return Err(LiveError::InvalidInput(format!(
            "{field} must be non-empty without leading or trailing whitespace"
        )));
    }
    if value.len() > MAX_IDENTIFIER_LEN {
        return Err(LiveError::LimitExceeded {
            resource: field,
            actual: value.len(),
            max: MAX_IDENTIFIER_LEN,
        });
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(LiveError::InvalidInput(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}
