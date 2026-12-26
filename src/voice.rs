//! Speech synthesis (`oms say`), streaming speakable-text segmentation, brokered cloud TTS
//! transport, pure-Rust WAV codec, and STT endpoint configuration
//! (`RFC-0001 R16, R19, B5`; `RFC-0002 CS-15, CS-36, CS-37`).

pub mod cloud_tts;
pub mod say;
pub mod speakable;
pub mod stt;
pub mod synthesizer;
pub mod wav;

pub use cloud_tts::{
    CloudTtsCandidate, CloudTtsCandidateSpec, CloudTtsFailureKind, CloudTtsProviderKind,
    CloudTtsTransport, DEFAULT_TTS_TIMEOUT_MS, MAX_TTS_CANDIDATES, MAX_TTS_RESPONSE_BYTES,
};
pub use say::{
    DEFAULT_TTS_MODEL_KEY, DEFAULT_TTS_SPEED, DEFAULT_TTS_VOICE, KOKORO_VOICES, MAX_SAY_TEXT_BYTES,
    MAX_TTS_SPEED, MIN_TTS_SPEED, PHONON_VOICES, SayOutputTarget, SayRequest, SayResult,
    TtsVoiceSpec,
};
pub use speakable::SpeakableSplitter;
pub use stt::{
    DEFAULT_STT_MODEL_KEY, DEFAULT_STT_TIMEOUT_MS, STT_MODELS, SttEndpointConfig, SttEngineKind,
    SttModelSpec, SttRemoteEndpoint, SttSubmitTrigger, SubmitTriggerDecision,
    evaluate_submit_trigger, find_stt_model,
};
pub use synthesizer::{LocalTtsPort, SpeechSynthesizer, SynthesisChunk};
pub use wav::{DecodedWav, MAX_WAV_BYTES, MAX_WAV_SAMPLES, decode_wav, encode_wav, resample_pcm};
