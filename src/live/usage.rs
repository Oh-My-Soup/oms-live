//! Live voice duration budget estimator and Codex voice catalog matching
//! (`RFC-0002 CS-34, CS-36`).

use serde::{Deserialize, Serialize};

use crate::{LiveError, live::protocol::LiveUsage};

/// One Codex live voice entry pairing the session voice identifier with its display label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveVoiceDescriptor {
    /// Wire voice identifier accepted by the realtime session payload.
    pub id: &'static str,
    /// User-facing voice display name.
    pub display_name: &'static str,
}

/// Curated Codex live voice suggestions (authoritative per-account lists may override this set).
pub const CODEX_LIVE_VOICES: &[LiveVoiceDescriptor] = &[
    LiveVoiceDescriptor {
        id: "fathom",
        display_name: "Arbor",
    },
    LiveVoiceDescriptor {
        id: "vale",
        display_name: "Vale",
    },
    LiveVoiceDescriptor {
        id: "juniper",
        display_name: "Juniper",
    },
    LiveVoiceDescriptor {
        id: "bubbie",
        display_name: "Bubbie",
    },
    LiveVoiceDescriptor {
        id: "breeze",
        display_name: "Breeze",
    },
    LiveVoiceDescriptor {
        id: "orbit",
        display_name: "Spruce",
    },
    LiveVoiceDescriptor {
        id: "maple",
        display_name: "Maple",
    },
    LiveVoiceDescriptor {
        id: "ember",
        display_name: "Ember",
    },
    LiveVoiceDescriptor {
        id: "cove",
        display_name: "Cove",
    },
    LiveVoiceDescriptor {
        id: "glimmer",
        display_name: "Sol",
    },
    LiveVoiceDescriptor {
        id: "aube",
        display_name: "Aube",
    },
    LiveVoiceDescriptor {
        id: "rivage",
        display_name: "Rivage",
    },
    LiveVoiceDescriptor {
        id: "miko",
        display_name: "Miko",
    },
    LiveVoiceDescriptor {
        id: "sonna",
        display_name: "Sonna",
    },
    LiveVoiceDescriptor {
        id: "leher",
        display_name: "Leher",
    },
    LiveVoiceDescriptor {
        id: "neer",
        display_name: "Neer",
    },
    LiveVoiceDescriptor {
        id: "himari",
        display_name: "Himari",
    },
    LiveVoiceDescriptor {
        id: "rindo",
        display_name: "Rindō",
    },
    LiveVoiceDescriptor {
        id: "hanul",
        display_name: "Hanul",
    },
    LiveVoiceDescriptor {
        id: "haetsal",
        display_name: "Haetsal",
    },
    LiveVoiceDescriptor {
        id: "viola",
        display_name: "Viola",
    },
    LiveVoiceDescriptor {
        id: "rio",
        display_name: "Rio",
    },
    LiveVoiceDescriptor {
        id: "tonada",
        display_name: "Tonada",
    },
    LiveVoiceDescriptor {
        id: "faro",
        display_name: "Faro",
    },
    LiveVoiceDescriptor {
        id: "tinta",
        display_name: "Tinta",
    },
    LiveVoiceDescriptor {
        id: "arrullo",
        display_name: "Arrullo",
    },
];

/// Per-minute live voice pricing rate expressed in exact integer units (`CS-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveVoiceRate {
    /// Published USD budget equivalent per minute in micro-dollars (`1_000_000 = $1.00/min`).
    pub usd_micros_per_minute: u64,
    /// Published paid credit equivalent per minute in millipoints (`1_000 = 1.0 credit/min`).
    pub credit_millipoints_per_minute: u64,
}

/// Estimated live voice budget equivalent for a billable call duration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LiveUsageEstimate {
    /// Total billable duration in whole seconds.
    pub seconds: u64,
    /// Exact integer micro-dollars (`1_000_000 = $1.00`).
    pub usd_micros: u64,
    /// Exact integer credit millipoints (`1_000 = 1.0 credit`).
    pub credit_millipoints: u64,
    /// Convenience USD display figure (`usd_micros / 1_000_000.0`).
    pub usd_budget_equivalent: f64,
    /// Convenience credit display figure (`credit_millipoints / 1_000.0`).
    pub paid_credits_equivalent: f64,
}

/// Checked duration cost estimator for realtime live voice calls (`CS-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveUsageEstimator {
    rate: LiveVoiceRate,
}

impl LiveUsageEstimator {
    /// Published default Codex live voice duration rate (`$0.06/min`, `6.0 credits/min`).
    pub const DEFAULT_CODEX_RATE: LiveVoiceRate = LiveVoiceRate {
        usd_micros_per_minute: 60_000,
        credit_millipoints_per_minute: 6_000,
    };

    /// Construct an estimator using the published default Codex live voice duration rate.
    pub const fn codex_default() -> Self {
        Self {
            rate: Self::DEFAULT_CODEX_RATE,
        }
    }

    /// Construct an estimator with an explicit per-minute rate.
    pub const fn with_rate(rate: LiveVoiceRate) -> Self {
        Self { rate }
    }

    /// Active per-minute rate configuration.
    pub const fn rate(&self) -> LiveVoiceRate {
        self.rate
    }

    /// Estimate budget and credit equivalents for `seconds` of billable call duration using
    /// checked 128-bit integer arithmetic (`CS-36`).
    pub fn estimate_seconds(&self, seconds: u64) -> Result<LiveUsageEstimate, LiveError> {
        let usd_num = u128::from(seconds)
            .checked_mul(u128::from(self.rate.usd_micros_per_minute))
            .ok_or(LiveError::ArithmeticOverflow("live voice USD estimate"))?;
        let credit_num = u128::from(seconds)
            .checked_mul(u128::from(self.rate.credit_millipoints_per_minute))
            .ok_or(LiveError::ArithmeticOverflow("live voice credit estimate"))?;

        // Round half-up over 60 seconds per minute.
        let usd_micros_u128 = usd_num
            .checked_add(30)
            .ok_or(LiveError::ArithmeticOverflow("live voice USD rounding"))?
            / 60;
        let credit_mp_u128 = credit_num
            .checked_add(30)
            .ok_or(LiveError::ArithmeticOverflow("live voice credit rounding"))?
            / 60;

        let usd_micros = u64::try_from(usd_micros_u128)
            .map_err(|_| LiveError::ArithmeticOverflow("live voice USD micros u64"))?;
        let credit_millipoints = u64::try_from(credit_mp_u128)
            .map_err(|_| LiveError::ArithmeticOverflow("live voice credit millipoints u64"))?;

        Ok(LiveUsageEstimate {
            seconds,
            usd_micros,
            credit_millipoints,
            usd_budget_equivalent: scaled_u64_to_f64(usd_micros, 1_000_000),
            paid_credits_equivalent: scaled_u64_to_f64(credit_millipoints, 1_000),
        })
    }

    /// Estimate budget equivalents from a provider-reported [`LiveUsage`] summary.
    pub fn estimate_usage(&self, usage: &LiveUsage) -> Result<LiveUsageEstimate, LiveError> {
        self.estimate_seconds(usage.seconds)
    }
}

fn u64_to_f64(value: u64) -> f64 {
    let high = u32::try_from(value >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(value & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(high) * 4_294_967_296.0 + f64::from(low)
}

fn scaled_u64_to_f64(value: u64, scale: u32) -> f64 {
    let scale_u64 = u64::from(scale);
    let whole = value.checked_div(scale_u64).unwrap_or(0);
    let remainder = value.checked_rem(scale_u64).unwrap_or(0);
    let rem_u32 = u32::try_from(remainder).unwrap_or(0);
    u64_to_f64(whole) + f64::from(rem_u32) / f64::from(scale)
}

/// Resolve `requested` (a voice identifier or display label, compared case-insensitively with
/// accent folding such as `"rindo"` matching `"Rindō"` and `"sol"` matching `"glimmer"`) against
/// `available` `(id, display_name)` pairs.
pub fn match_live_voice(
    requested: &str,
    available: &[(String, String)],
) -> Result<String, LiveError> {
    let wanted = normalize_voice_label(requested);
    if wanted.is_empty() {
        return Err(LiveError::InvalidInput(
            "requested live voice must not be empty".to_owned(),
        ));
    }

    if let Some((id, _)) = available
        .iter()
        .find(|(id, _)| normalize_voice_label(id) == wanted)
    {
        return Ok(id.clone());
    }
    if let Some((id, _)) = available
        .iter()
        .find(|(_, name)| normalize_voice_label(name) == wanted)
    {
        return Ok(id.clone());
    }

    let formatted = available
        .iter()
        .map(|(id, name)| {
            if normalize_voice_label(name) == normalize_voice_label(id) {
                name.clone()
            } else {
                format!("{name} ({id})")
            }
        })
        .collect();
    Err(LiveError::VoiceNotFound {
        requested: requested.trim().to_owned(),
        available: formatted,
    })
}

fn normalize_voice_label(raw: &str) -> String {
    raw.trim()
        .chars()
        .flat_map(char::to_lowercase)
        .map(|ch| match ch {
            'ō' | 'ó' | 'ò' | 'ô' | 'ö' | 'õ' => 'o',
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'ā' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'ē' => 'e',
            'í' | 'ì' | 'î' | 'ï' | 'ī' => 'i',
            'ú' | 'ù' | 'û' | 'ü' | 'ū' => 'u',
            other => other,
        })
        .collect()
}
