//! Pure-Rust bounded RIFF/WAVE PCM16 encoder, multi-format WAV decoder, and linear PCM
//! resampler (`RFC-0002 CS-15, CS-35, CS-36, CS-37`).

use crate::LiveError;

/// Canonical RIFF/WAVE PCM header length in bytes.
const WAV_HEADER_BYTES: usize = 44;
/// IEEE PCM integer format tag.
const FORMAT_PCM: u16 = 1;
/// IEEE 32-bit float format tag.
const FORMAT_FLOAT: u16 = 3;
/// WAVEFORMATEXTENSIBLE tag.
const FORMAT_EXTENSIBLE: u16 = 0xfffe;
/// Minimum permitted sample rate in Hz.
const MIN_WAV_SAMPLE_RATE_HZ: u32 = 8_000;
/// Maximum permitted sample rate in Hz.
const MAX_WAV_SAMPLE_RATE_HZ: u32 = 192_000;

/// Hard cap (`32 MiB`) on input WAV buffer size accepted by [`decode_wav`] (`CS-37`).
pub const MAX_WAV_BYTES: usize = 32 * 1024 * 1024;

/// Hard cap on decoded or encoded mono PCM samples (120 seconds at 48 kHz, `CS-37`).
pub const MAX_WAV_SAMPLES: usize = 48_000 * 120;

/// Mono Float32 PCM samples normalized to `[-1.0, 1.0]` paired with sample rate in Hz.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedWav {
    /// Normalized mono samples in `[-1.0, 1.0]`.
    pub pcm: Vec<f32>,
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
}

/// Encode mono Float32 PCM samples (`[-1.0, 1.0]`) at `sample_rate_hz` into a canonical 44-byte
/// header RIFF/WAVE PCM16 buffer.
pub fn encode_wav(samples: &[f32], sample_rate_hz: u32) -> Result<Vec<u8>, LiveError> {
    if !(MIN_WAV_SAMPLE_RATE_HZ..=MAX_WAV_SAMPLE_RATE_HZ).contains(&sample_rate_hz) {
        return Err(LiveError::InvalidWav(format!(
            "sample rate {sample_rate_hz} Hz out of bounds [{MIN_WAV_SAMPLE_RATE_HZ}, {MAX_WAV_SAMPLE_RATE_HZ}]"
        )));
    }
    if samples.len() > MAX_WAV_SAMPLES {
        return Err(LiveError::LimitExceeded {
            resource: "WAV encode samples",
            actual: samples.len(),
            max: MAX_WAV_SAMPLES,
        });
    }

    let data_bytes = samples
        .len()
        .checked_mul(2)
        .ok_or(LiveError::ArithmeticOverflow("WAV data byte length"))?;
    let total_bytes = WAV_HEADER_BYTES
        .checked_add(data_bytes)
        .ok_or(LiveError::ArithmeticOverflow("WAV total byte length"))?;
    let riff_size = u32::try_from(total_bytes.saturating_sub(8))
        .map_err(|_| LiveError::ArithmeticOverflow("WAV RIFF chunk size"))?;
    let data_size_u32 = u32::try_from(data_bytes)
        .map_err(|_| LiveError::ArithmeticOverflow("WAV data chunk size"))?;
    let byte_rate = sample_rate_hz
        .checked_mul(2)
        .ok_or(LiveError::ArithmeticOverflow("WAV byte rate"))?;

    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");

    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&FORMAT_PCM.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&sample_rate_hz.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes()); // block align
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample

    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_size_u32.to_le_bytes());

    for &sample in samples {
        let clamped = if sample.is_finite() {
            sample.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let quantized = quantize_f32_to_i16(clamped);
        out.extend_from_slice(&quantized.to_le_bytes());
    }

    Ok(out)
}

fn quantize_f32_to_i16(clamped: f32) -> i16 {
    let bits = clamped.to_bits();
    let negative = (bits >> 31) != 0;
    let exponent = (bits >> 23) & 0xff;

    // Magnitude < 2^-16 rounds to 0; magnitude >= 1.0 saturates to i16 endpoints.
    if exponent < 111 {
        return 0;
    }
    if exponent >= 127 {
        return if negative { i16::MIN } else { i16::MAX };
    }

    let significand = u64::from((bits & 0x007f_ffff) | 0x0080_0000);
    let scale: u64 = if negative { 32_768 } else { 32_767 };
    let shift = 150_u32.saturating_sub(exponent);
    let half = 1_u64.checked_shl(shift.saturating_sub(1)).unwrap_or(0);
    let magnitude = significand
        .saturating_mul(scale)
        .saturating_add(half)
        .checked_shr(shift)
        .unwrap_or(0)
        .min(scale);

    let signed = if negative {
        i32::try_from(magnitude)
            .ok()
            .and_then(i32::checked_neg)
            .unwrap_or(i32::from(i16::MIN))
    } else {
        i32::try_from(magnitude).unwrap_or(i32::from(i16::MAX))
    };
    i16::try_from(signed).unwrap_or(if negative { i16::MIN } else { i16::MAX })
}

#[derive(Debug, Clone, Copy)]
struct WavFormat {
    tag: u16,
    channels: u16,
    sample_rate_hz: u32,
    bits_per_sample: u16,
}

/// Decode a RIFF/WAVE buffer (8/16/24/32-bit PCM, 32-bit IEEE float, or extensible header) into
/// normalized mono Float32 PCM samples, enforcing pre-allocation caps (`CS-37`).
pub fn decode_wav(bytes: &[u8]) -> Result<DecodedWav, LiveError> {
    if bytes.len() > MAX_WAV_BYTES {
        return Err(LiveError::LimitExceeded {
            resource: "WAV decode bytes",
            actual: bytes.len(),
            max: MAX_WAV_BYTES,
        });
    }
    if bytes.len() < 12 || bytes.get(0..4) != Some(b"RIFF") || bytes.get(8..12) != Some(b"WAVE") {
        return Err(LiveError::InvalidWav("not a RIFF/WAVE file".to_owned()));
    }

    let mut format: Option<WavFormat> = None;
    let mut offset = 12usize;

    while let Some(header) = bytes.get(offset..offset.saturating_add(8)) {
        if header.len() < 8 {
            break;
        }
        let chunk_id = header.get(0..4).unwrap_or_default();
        let chunk_size = read_u32_le(header, 4)?;
        let body_start = offset
            .checked_add(8)
            .ok_or(LiveError::ArithmeticOverflow("WAV chunk body start"))?;
        let chunk_size_usize = usize::try_from(chunk_size)
            .map_err(|_| LiveError::ArithmeticOverflow("WAV chunk size"))?;
        // A streamed WAV may declare a larger data size than bytes actually received.
        let body_end = body_start.saturating_add(chunk_size_usize).min(bytes.len());
        let body = bytes.get(body_start..body_end).unwrap_or_default();

        if chunk_id == b"fmt " {
            if body.len() < 16 {
                return Err(LiveError::InvalidWav(
                    "WAVE fmt chunk shorter than 16 bytes".to_owned(),
                ));
            }
            let mut tag = read_u16_le(body, 0)?;
            if tag == FORMAT_EXTENSIBLE && body.len() >= 26 {
                tag = read_u16_le(body, 24)?;
            }
            let channels = read_u16_le(body, 2)?;
            let sample_rate_hz = read_u32_le(body, 4)?;
            let bits_per_sample = read_u16_le(body, 14)?;
            if !(MIN_WAV_SAMPLE_RATE_HZ..=MAX_WAV_SAMPLE_RATE_HZ).contains(&sample_rate_hz) {
                return Err(LiveError::InvalidWav(format!(
                    "unsupported WAVE sample rate {sample_rate_hz} Hz"
                )));
            }
            if channels == 0 || channels > 8 {
                return Err(LiveError::InvalidWav(format!(
                    "unsupported WAVE channel count {channels}"
                )));
            }
            format = Some(WavFormat {
                tag,
                channels,
                sample_rate_hz,
                bits_per_sample,
            });
        } else if chunk_id == b"data" {
            let Some(fmt) = format else {
                return Err(LiveError::InvalidWav(
                    "WAVE data chunk precedes fmt chunk".to_owned(),
                ));
            };
            let width = validate_sample_width(fmt)?;
            let frame_bytes = width
                .checked_mul(usize::from(fmt.channels))
                .ok_or(LiveError::ArithmeticOverflow("WAV frame stride"))?;
            let frames = body.len().checked_div(frame_bytes).unwrap_or(0);
            if frames > MAX_WAV_SAMPLES {
                return Err(LiveError::LimitExceeded {
                    resource: "WAV decoded samples",
                    actual: frames,
                    max: MAX_WAV_SAMPLES,
                });
            }

            let mut pcm = Vec::with_capacity(frames);
            let channel_divisor = f32::from(fmt.channels);
            for frame_idx in 0..frames {
                let frame_offset = frame_idx.saturating_mul(frame_bytes);
                let mut sum = 0.0_f32;
                for ch_idx in 0..usize::from(fmt.channels) {
                    let sample_offset = frame_offset.saturating_add(ch_idx.saturating_mul(width));
                    sum += read_normalized_sample(body, sample_offset, fmt)?;
                }
                pcm.push((sum / channel_divisor).clamp(-1.0, 1.0));
            }
            return Ok(DecodedWav {
                pcm,
                sample_rate_hz: fmt.sample_rate_hz,
            });
        }

        let pad = usize::from(!chunk_size.is_multiple_of(2));
        let Some(next) = body_end.checked_add(pad) else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }

    Err(LiveError::InvalidWav(
        "WAVE file has no data chunk".to_owned(),
    ))
}

fn validate_sample_width(fmt: WavFormat) -> Result<usize, LiveError> {
    match (fmt.tag, fmt.bits_per_sample) {
        (FORMAT_FLOAT | FORMAT_PCM, 32) => Ok(4),
        (FORMAT_PCM, 8) => Ok(1),
        (FORMAT_PCM, 16) => Ok(2),
        (FORMAT_PCM, 24) => Ok(3),
        _ => Err(LiveError::InvalidWav(format!(
            "unsupported WAVE sample format (tag {}, {}-bit)",
            fmt.tag, fmt.bits_per_sample
        ))),
    }
}

fn read_normalized_sample(body: &[u8], offset: usize, fmt: WavFormat) -> Result<f32, LiveError> {
    match (fmt.tag, fmt.bits_per_sample) {
        (FORMAT_PCM, 8) => {
            let byte = *body
                .get(offset)
                .ok_or_else(|| LiveError::InvalidWav("truncated 8-bit PCM sample".to_owned()))?;
            Ok((f32::from(byte) - 128.0) / 128.0)
        }
        (FORMAT_PCM, 16) => {
            let slice = body
                .get(offset..offset.saturating_add(2))
                .ok_or_else(|| LiveError::InvalidWav("truncated 16-bit PCM sample".to_owned()))?;
            let arr: [u8; 2] = slice
                .try_into()
                .map_err(|_| LiveError::InvalidWav("invalid 16-bit PCM sample".to_owned()))?;
            Ok(f32::from(i16::from_le_bytes(arr)) / 32_768.0)
        }
        (FORMAT_PCM, 24) => {
            let slice = body
                .get(offset..offset.saturating_add(3))
                .ok_or_else(|| LiveError::InvalidWav("truncated 24-bit PCM sample".to_owned()))?;
            let [low, mid, high_byte]: [u8; 3] = slice
                .try_into()
                .map_err(|_| LiveError::InvalidWav("invalid 24-bit PCM sample".to_owned()))?;
            let high = i16::from_le_bytes([mid, high_byte]);
            Ok(f32::from(high) / 32_768.0 + f32::from(low) / 8_388_608.0)
        }
        (FORMAT_PCM, 32) => {
            let slice = body
                .get(offset..offset.saturating_add(4))
                .ok_or_else(|| LiveError::InvalidWav("truncated 32-bit PCM sample".to_owned()))?;
            let [low0, low1, high0, high1]: [u8; 4] = slice
                .try_into()
                .map_err(|_| LiveError::InvalidWav("invalid 32-bit PCM sample".to_owned()))?;
            let high = i16::from_le_bytes([high0, high1]);
            let low = u16::from_le_bytes([low0, low1]);
            Ok(f32::from(high) / 32_768.0 + f32::from(low) / 2_147_483_648.0)
        }
        (FORMAT_FLOAT, 32) => {
            let slice = body
                .get(offset..offset.saturating_add(4))
                .ok_or_else(|| LiveError::InvalidWav("truncated 32-bit float sample".to_owned()))?;
            let arr: [u8; 4] = slice
                .try_into()
                .map_err(|_| LiveError::InvalidWav("invalid 32-bit float sample".to_owned()))?;
            let val = f32::from_le_bytes(arr);
            Ok(if val.is_finite() {
                val.clamp(-1.0, 1.0)
            } else {
                0.0
            })
        }
        _ => Err(LiveError::InvalidWav(
            "unsupported WAVE sample format".to_owned(),
        )),
    }
}

fn read_u16_le(slice: &[u8], offset: usize) -> Result<u16, LiveError> {
    let bytes = slice
        .get(offset..offset.saturating_add(2))
        .ok_or_else(|| LiveError::InvalidWav("truncated WAVE header u16".to_owned()))?;
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| LiveError::InvalidWav("invalid WAVE header u16".to_owned()))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(slice: &[u8], offset: usize) -> Result<u32, LiveError> {
    let bytes = slice
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| LiveError::InvalidWav("truncated WAVE header u32".to_owned()))?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| LiveError::InvalidWav("invalid WAVE header u32".to_owned()))?;
    Ok(u32::from_le_bytes(arr))
}

/// Linearly resample mono Float32 PCM from `from_rate_hz` to `to_rate_hz`, enforcing
/// [`MAX_WAV_SAMPLES`] before allocating (`CS-36`, `CS-37`).
pub fn resample_pcm(
    pcm: &[f32],
    from_rate_hz: u32,
    to_rate_hz: u32,
) -> Result<Vec<f32>, LiveError> {
    if !(MIN_WAV_SAMPLE_RATE_HZ..=MAX_WAV_SAMPLE_RATE_HZ).contains(&from_rate_hz)
        || !(MIN_WAV_SAMPLE_RATE_HZ..=MAX_WAV_SAMPLE_RATE_HZ).contains(&to_rate_hz)
    {
        return Err(LiveError::InvalidWav(format!(
            "invalid resample rates {from_rate_hz} Hz -> {to_rate_hz} Hz"
        )));
    }
    if pcm.is_empty() || from_rate_hz == to_rate_hz {
        return Ok(pcm.to_vec());
    }

    let input_len_u128 = u128::try_from(pcm.len())
        .map_err(|_| LiveError::ArithmeticOverflow("resample input sample count"))?;
    let scaled = input_len_u128
        .checked_mul(u128::from(to_rate_hz))
        .ok_or(LiveError::ArithmeticOverflow(
            "resample output sample count",
        ))?
        .checked_add(u128::from(from_rate_hz) / 2)
        .ok_or(LiveError::ArithmeticOverflow("resample rounding"))?
        .checked_div(u128::from(from_rate_hz))
        .ok_or(LiveError::ArithmeticOverflow("resample division"))?;
    let out_len = usize::try_from(scaled)
        .map_err(|_| LiveError::ArithmeticOverflow("resample output len"))?
        .max(1);
    if out_len > MAX_WAV_SAMPLES {
        return Err(LiveError::LimitExceeded {
            resource: "resampled WAV samples",
            actual: out_len,
            max: MAX_WAV_SAMPLES,
        });
    }

    let mut out = Vec::with_capacity(out_len);
    let src_rate = u64::from(from_rate_hz);
    let dst_rate = u64::from(to_rate_hz);
    let dst_rate_divisor = bounded_u32_to_f32(to_rate_hz);
    let last_idx = pcm.len().saturating_sub(1);
    let last_sample = *pcm.last().unwrap_or(&0.0);

    for idx in 0..out_len {
        let idx_u64 =
            u64::try_from(idx).map_err(|_| LiveError::ArithmeticOverflow("resample index"))?;
        let scaled_pos = idx_u64
            .checked_mul(src_rate)
            .ok_or(LiveError::ArithmeticOverflow("resample position"))?;
        let floor_idx = scaled_pos
            .checked_div(dst_rate)
            .ok_or(LiveError::ArithmeticOverflow("resample lower index"))?;
        let lower = usize::try_from(floor_idx)
            .map_err(|_| LiveError::ArithmeticOverflow("resample lower index usize"))?;
        if lower >= last_idx {
            out.push(last_sample);
            continue;
        }
        let rem_ticks = scaled_pos
            .checked_rem(dst_rate)
            .ok_or(LiveError::ArithmeticOverflow("resample remainder"))?;
        let rem_num = u32::try_from(rem_ticks)
            .map_err(|_| LiveError::ArithmeticOverflow("resample remainder u32"))?;
        let frac = bounded_u32_to_f32(rem_num) / dst_rate_divisor;
        let sample_lo = *pcm.get(lower).unwrap_or(&last_sample);
        let sample_hi = *pcm.get(lower.saturating_add(1)).unwrap_or(&last_sample);
        out.push(sample_lo + (sample_hi - sample_lo) * frac);
    }

    Ok(out)
}

fn bounded_u32_to_f32(value: u32) -> f32 {
    let high = u16::try_from(value >> 16).unwrap_or(u16::MAX);
    let low = u16::try_from(value & 0xffff).unwrap_or(u16::MAX);
    f32::from(high) * 65_536.0 + f32::from(low)
}
