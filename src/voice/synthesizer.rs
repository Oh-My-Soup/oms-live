//! Unified speech synthesizer orchestrating [`SpeakableSplitter`], [`CloudTtsTransport`],
//! optional local TTS port failover, PCM resampling, and canonical WAV assembly
//! (`RFC-0001 R19, B5`; `RFC-0002 CS-15, CS-36, CS-37`).

use std::sync::Arc;

use async_trait::async_trait;

use crate::{
    LiveError,
    voice::{
        cloud_tts::CloudTtsTransport,
        say::{DEFAULT_TTS_VOICE, SayOutputTarget, SayRequest, SayResult},
        speakable::SpeakableSplitter,
        wav::{DecodedWav, MAX_WAV_SAMPLES, encode_wav, resample_pcm},
    },
};

/// Pure-Rust async trait abstracting local on-device TTS synthesis workers (zero unsafe FFI).
#[async_trait]
pub trait LocalTtsPort: Send + Sync {
    /// Synthesize one prose segment into mono PCM samples at the model's native sample rate.
    async fn synthesize_segment(
        &self,
        model_key: &str,
        text: &str,
        voice: &str,
        speed: f32,
    ) -> Result<DecodedWav, LiveError>;
}

/// One synthesized speakable segment resampled to the utterance's uniform sample rate.
#[derive(Debug, Clone, PartialEq)]
pub struct SynthesisChunk {
    /// 0-based segment index within the utterance.
    pub index: usize,
    /// Normalized speakable prose text that was vocalized.
    pub text: String,
    /// Normalized mono Float32 PCM samples at `sample_rate_hz`.
    pub pcm: Vec<f32>,
    /// Uniform utterance sample rate in Hz.
    pub sample_rate_hz: u32,
}

/// Orchestrates Markdown speakable splitting, cloud/local synthesis failover, resampling, and
/// optional RIFF/WAVE encoding for `oms say` and streaming vocalization.
pub struct SpeechSynthesizer {
    cloud: Option<Arc<CloudTtsTransport>>,
    local: Option<Arc<dyn LocalTtsPort>>,
}

impl SpeechSynthesizer {
    /// Construct a synthesizer backed exclusively by a brokered [`CloudTtsTransport`].
    pub fn cloud_only(cloud: Arc<CloudTtsTransport>) -> Self {
        Self {
            cloud: Some(cloud),
            local: None,
        }
    }

    /// Construct a synthesizer backed exclusively by a local [`LocalTtsPort`].
    pub fn local_only(local: Arc<dyn LocalTtsPort>) -> Self {
        Self {
            cloud: None,
            local: Some(local),
        }
    }

    /// Construct a synthesizer that tries [`CloudTtsTransport`] first and falls back to
    /// [`LocalTtsPort`] if cloud synthesis fails (still failing closed on HTTP redirects).
    pub fn cloud_with_local_fallback(
        cloud: Arc<CloudTtsTransport>,
        local: Arc<dyn LocalTtsPort>,
    ) -> Self {
        Self {
            cloud: Some(cloud),
            local: Some(local),
        }
    }

    /// Split `request` into speakable segments and synthesize ordered chunks at a uniform sample
    /// rate.
    pub async fn synthesize_segments(
        &self,
        request: &SayRequest,
    ) -> Result<Vec<SynthesisChunk>, LiveError> {
        request.validate()?;

        let mut splitter = SpeakableSplitter::new();
        let mut segments = splitter.push(request.text());
        segments.extend(splitter.flush());

        if segments.is_empty() {
            return Err(LiveError::InvalidInput(
                "nothing speakable in the input text".to_owned(),
            ));
        }

        let mut chunks = Vec::with_capacity(segments.len());
        let mut target_rate: Option<u32> = None;
        let mut total_samples = 0usize;

        for (index, segment) in segments.into_iter().enumerate() {
            let decoded = self
                .synthesize_one(
                    request.model_key(),
                    &segment,
                    request.voice(),
                    request.speed(),
                )
                .await?;
            let rate = *target_rate.get_or_insert(decoded.sample_rate_hz);
            let pcm = resample_pcm(&decoded.pcm, decoded.sample_rate_hz, rate)?;
            let next_total =
                total_samples
                    .checked_add(pcm.len())
                    .ok_or(LiveError::ArithmeticOverflow(
                        "synthesized PCM sample count",
                    ))?;
            if next_total > MAX_WAV_SAMPLES {
                return Err(LiveError::LimitExceeded {
                    resource: "synthesized audio samples",
                    actual: next_total,
                    max: MAX_WAV_SAMPLES,
                });
            }
            total_samples = next_total;
            chunks.push(SynthesisChunk {
                index,
                text: segment,
                pcm,
                sample_rate_hz: rate,
            });
        }

        Ok(chunks)
    }

    /// Synthesize a complete [`SayRequest`], assembling uniform mono PCM and optional canonical
    /// RIFF/WAVE bytes when [`SayOutputTarget::WavFile`] is selected.
    pub async fn synthesize_request(&self, request: &SayRequest) -> Result<SayResult, LiveError> {
        let chunks = self.synthesize_segments(request).await?;
        let sample_rate_hz = chunks.first().map_or(24_000, |chunk| chunk.sample_rate_hz);
        let segment_count = chunks.len();
        let total_samples: usize = chunks.iter().map(|chunk| chunk.pcm.len()).sum();

        let mut pcm = Vec::with_capacity(total_samples);
        for chunk in chunks {
            pcm.extend_from_slice(&chunk.pcm);
        }
        if pcm.is_empty() {
            return Err(LiveError::SynthesisFailed(
                "synthesizer produced zero audio samples".to_owned(),
            ));
        }

        let wav_bytes = match request.output_target() {
            SayOutputTarget::Speaker => None,
            SayOutputTarget::WavFile { .. } => Some(encode_wav(&pcm, sample_rate_hz)?),
        };
        let sample_count = u32::try_from(pcm.len()).map_err(|_| {
            LiveError::ArithmeticOverflow("synthesized PCM sample count exceeds u32")
        })?;
        let duration_secs = f64::from(sample_count) / f64::from(sample_rate_hz);

        Ok(SayResult {
            voice: request.voice().map(ToOwned::to_owned),
            model_key: request.model_key().to_owned(),
            sample_rate_hz,
            segment_count,
            duration_secs,
            pcm,
            wav_bytes,
        })
    }

    async fn synthesize_one(
        &self,
        model_key: &str,
        text: &str,
        voice: Option<&str>,
        speed: f32,
    ) -> Result<DecodedWav, LiveError> {
        let mut cloud_error: Option<LiveError> = None;

        if let Some(cloud) = &self.cloud {
            match cloud.synthesize_wav(text, voice, speed).await {
                Ok(wav) => return Ok(wav),
                Err(LiveError::RedirectRejected {
                    status,
                    redirect_count,
                }) => {
                    return Err(LiveError::RedirectRejected {
                        status,
                        redirect_count,
                    });
                }
                Err(err) => cloud_error = Some(err),
            }
        }

        if let Some(local) = &self.local {
            return local
                .synthesize_segment(model_key, text, voice.unwrap_or(DEFAULT_TTS_VOICE), speed)
                .await;
        }

        Err(cloud_error.unwrap_or_else(|| {
            LiveError::SynthesisFailed("no cloud or local TTS backend configured".to_owned())
        }))
    }
}
