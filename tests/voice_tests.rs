//! Integration tests for the `voice` subsystem covering `SpeechSynthesizer`, `CloudTtsTransport`,
//! `SttEndpointConfig`, `SayRequest`, `SpeakableSplitter`, and WAV encoding/decoding.

#![cfg(feature = "live-voice")]

use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    CapabilityEpoch, HttpBrokerRequest, HttpBrokerResponse, LeaseEpoch, PolicyEpoch,
    RedirectPolicy, SecretHandleId,
};
use oms_live::{
    LiveError, StaticDnsResolver,
    voice::{
        CloudTtsCandidate, CloudTtsCandidateSpec, CloudTtsProviderKind, CloudTtsTransport,
        DecodedWav, LocalTtsPort, MAX_SAY_TEXT_BYTES, SayRequest, SpeakableSplitter,
        SpeechSynthesizer, SttEndpointConfig, SttRemoteEndpoint, SttSubmitTrigger, decode_wav,
        encode_wav, evaluate_submit_trigger, resample_pcm,
    },
};
use oms_sdk::{HttpCredentialBroker, SdkError};

struct ScriptedBroker {
    responses: Mutex<VecDeque<HttpBrokerResponse>>,
    requests: Mutex<Vec<HttpBrokerRequest>>,
    pinned: Mutex<Vec<Vec<SocketAddr>>>,
    unpinned_calls: AtomicUsize,
}

impl ScriptedBroker {
    fn new(responses: Vec<HttpBrokerResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
            pinned: Mutex::new(Vec::new()),
            unpinned_calls: AtomicUsize::new(0),
        }
    }

    fn captured_requests(&self) -> Vec<HttpBrokerRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn captured_pinned(&self) -> Vec<Vec<SocketAddr>> {
        self.pinned.lock().unwrap().clone()
    }

    fn unpinned_call_count(&self) -> usize {
        self.unpinned_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpCredentialBroker for ScriptedBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Err(SdkError::Internal(
            "unexpected unpinned execute_http call".to_owned(),
        ))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        self.requests.lock().unwrap().push(req);
        self.pinned.lock().unwrap().push(pinned_addrs.to_vec());
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| SdkError::Internal("no scripted response left".to_owned()))
    }
}

struct UnpinnedOnlyBroker {
    unpinned_calls: AtomicUsize,
}

impl UnpinnedOnlyBroker {
    fn new() -> Self {
        Self {
            unpinned_calls: AtomicUsize::new(0),
        }
    }

    fn unpinned_call_count(&self) -> usize {
        self.unpinned_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpCredentialBroker for UnpinnedOnlyBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Vec::new(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

fn public_voice_dns() -> Arc<StaticDnsResolver> {
    let public_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
    Arc::new(
        StaticDnsResolver::default()
            .with_entry("api.openai.com", 443, vec![public_addr])
            .with_entry("api.x.ai", 443, vec![public_addr])
            .with_entry("stt.example.com", 443, vec![public_addr]),
    )
}

struct StubLocalTts {
    sample_rate_hz: u32,
}

#[async_trait]
impl LocalTtsPort for StubLocalTts {
    async fn synthesize_segment(
        &self,
        _model_key: &str,
        _text: &str,
        _voice: &str,
        _speed: f32,
    ) -> Result<DecodedWav, LiveError> {
        Ok(DecodedWav {
            pcm: vec![0.25_f32; 800],
            sample_rate_hz: self.sample_rate_hz,
        })
    }
}

fn sample_wav(sample_rate_hz: u32, len: usize) -> Vec<u8> {
    let samples = vec![0.5_f32; len];
    encode_wav(&samples, sample_rate_hz).unwrap()
}

#[tokio::test]
async fn cloud_tts_transport_enforces_secret_handle_deny_all_redirects_and_permanent_failover() {
    let primary_handle = SecretHandleId::new("secret:tts-primary").unwrap();
    let fallback_handle = SecretHandleId::new("secret:tts-fallback").unwrap();

    // Forbidden caller-supplied credential headers are rejected fail-closed (R19).
    let mut bad_headers = BTreeMap::new();
    bad_headers.insert("Authorization".to_owned(), "Bearer raw-key".to_owned());
    let candidate_err = CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: "openai".to_owned(),
        model_id: "gpt-4o-mini-tts".to_owned(),
        provider_kind: CloudTtsProviderKind::OpenAiSpeech,
        endpoint_url: "https://api.openai.com/v1/audio/speech".to_owned(),
        default_voice: "coral".to_owned(),
        secret_handle: primary_handle.clone(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: false,
    })
    .unwrap()
    .with_extra_headers(bad_headers);
    assert!(matches!(
        candidate_err,
        Err(LiveError::ForbiddenHeader { header }) if header == "authorization"
    ));

    let primary = CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: "openai".to_owned(),
        model_id: "gpt-4o-mini-tts".to_owned(),
        provider_kind: CloudTtsProviderKind::OpenAiSpeech,
        endpoint_url: "https://api.openai.com/v1/audio/speech".to_owned(),
        default_voice: "coral".to_owned(),
        secret_handle: primary_handle.clone(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: false,
    })
    .unwrap();
    let fallback = CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: "xai".to_owned(),
        model_id: "grok-tts".to_owned(),
        provider_kind: CloudTtsProviderKind::XaiTts,
        endpoint_url: "https://api.x.ai/v1/audio/speech".to_owned(),
        default_voice: "ara".to_owned(),
        secret_handle: fallback_handle.clone(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: false,
    })
    .unwrap();

    // Primary returns 401 (permanent failure), fallback succeeds with valid WAV.
    let broker = Arc::new(ScriptedBroker::new(vec![
        HttpBrokerResponse {
            status: 401,
            headers: BTreeMap::new(),
            body: b"invalid key".to_vec(),
            final_url: "https://api.openai.com/v1/audio/speech".to_owned(),
            redirect_count: 0,
        },
        HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: sample_wav(24_000, 480),
            final_url: "https://api.x.ai/v1/audio/speech".to_owned(),
            redirect_count: 0,
        },
    ]));

    let transport = CloudTtsTransport::new(broker.clone(), vec![primary.clone(), fallback.clone()])
        .unwrap()
        .with_dns_resolver(public_voice_dns());
    let decoded = transport
        .synthesize_wav("Hello from OMS.", None, 1.0)
        .await
        .unwrap();
    assert_eq!(decoded.sample_rate_hz, 24_000);
    assert_eq!(decoded.pcm.len(), 480);
    assert_eq!(
        transport.permanent_failures().await,
        vec!["openai/gpt-4o-mini-tts".to_owned()]
    );

    let reqs = broker.captured_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(broker.unpinned_call_count(), 0);
    assert_eq!(broker.captured_pinned().len(), 2);
    assert_eq!(reqs[0].secret_handle.as_ref(), Some(&primary_handle));
    assert_eq!(reqs[1].secret_handle.as_ref(), Some(&fallback_handle));
    assert!(
        reqs.iter()
            .all(|req| req.redirect_policy == RedirectPolicy::DenyAll)
    );

    // HTTP redirect fails closed immediately WITHOUT falling back to the second candidate (B5).
    let redirect_broker = Arc::new(ScriptedBroker::new(vec![HttpBrokerResponse {
        status: 307,
        headers: BTreeMap::new(),
        body: Vec::new(),
        final_url: "https://attacker.example.net/steal".to_owned(),
        redirect_count: 1,
    }]));
    let redirect_transport =
        CloudTtsTransport::new(redirect_broker.clone(), vec![primary, fallback])
            .unwrap()
            .with_dns_resolver(public_voice_dns());
    let redirect_err = redirect_transport
        .synthesize_wav("Do not redirect", None, 1.0)
        .await
        .unwrap_err();
    assert!(matches!(
        redirect_err,
        LiveError::RedirectRejected {
            status: 307,
            redirect_count: 1
        }
    ));
    assert_eq!(redirect_broker.captured_requests().len(), 1);
}

#[tokio::test]
async fn speech_synthesizer_splits_markdown_resamples_across_rates_and_encodes_wav() {
    let mut splitter = SpeakableSplitter::new();
    let markdown = "# Heading\nCheck [the guide](https://docs.example.com/intro) now.\n```rust\nfn ignored() {}\n```\n| col1 | col2 |\n1. Second spoken sentence here.\n";
    let mut segments = splitter.push(markdown);
    segments.extend(splitter.flush());
    assert!(segments.iter().any(|seg| seg.contains("Heading")));
    assert!(segments.iter().any(|seg| seg.contains("the guide")));
    assert!(
        segments
            .iter()
            .any(|seg| seg.contains("1, Second spoken sentence here."))
    );
    assert!(segments.iter().all(|seg| !seg.contains("fn ignored")));
    assert!(segments.iter().all(|seg| !seg.contains("col1")));

    // First segment succeeds via cloud at 24 kHz; second segment fails cloud 503 and falls back
    // to local TTS at 16 kHz, automatically resampled to uniform 24 kHz.
    let candidate = CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: "openai".to_owned(),
        model_id: "gpt-4o-mini-tts".to_owned(),
        provider_kind: CloudTtsProviderKind::OpenAiSpeech,
        endpoint_url: "https://api.openai.com/v1/audio/speech".to_owned(),
        default_voice: "coral".to_owned(),
        secret_handle: SecretHandleId::new("secret:tts").unwrap(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: false,
    })
    .unwrap();
    let broker = Arc::new(ScriptedBroker::new(vec![
        HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: sample_wav(24_000, 240),
            final_url: "https://api.openai.com/v1/audio/speech".to_owned(),
            redirect_count: 0,
        },
        HttpBrokerResponse {
            status: 503,
            headers: BTreeMap::new(),
            body: b"temporarily unavailable".to_vec(),
            final_url: "https://api.openai.com/v1/audio/speech".to_owned(),
            redirect_count: 0,
        },
    ]));
    let cloud = Arc::new(
        CloudTtsTransport::new(broker, vec![candidate])
            .unwrap()
            .with_dns_resolver(public_voice_dns()),
    );
    let local = Arc::new(StubLocalTts {
        sample_rate_hz: 16_000,
    });
    let synth = SpeechSynthesizer::cloud_with_local_fallback(cloud, local);

    let req = SayRequest::new("First sentence ready.\nSecond sentence falls back.")
        .unwrap()
        .with_voice("af_heart")
        .unwrap()
        .with_speed(1.1)
        .unwrap()
        .with_output_wav_path("out/speech.wav")
        .unwrap();

    let result = synth.synthesize_request(&req).await.unwrap();
    assert_eq!(result.segment_count, 2);
    assert_eq!(result.sample_rate_hz, 24_000);
    // 240 samples at 24 kHz + 800 samples @ 16 kHz resampled to 24 kHz (1200 samples) = 1440.
    assert_eq!(result.pcm.len(), 1_440);
    let wav = result.wav_bytes.expect("WAV bytes should be encoded");
    let decoded = decode_wav(&wav).unwrap();
    assert_eq!(decoded.sample_rate_hz, 24_000);
    assert_eq!(decoded.pcm.len(), 1_440);
}

fn tts_candidate(host: &str, default_voice: &str) -> CloudTtsCandidate {
    CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: host.to_owned(),
        model_id: "tts".to_owned(),
        provider_kind: CloudTtsProviderKind::OpenAiSpeech,
        endpoint_url: format!("https://{host}/v1/audio/speech"),
        default_voice: default_voice.to_owned(),
        secret_handle: SecretHandleId::new("secret:tts").unwrap(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: false,
    })
    .unwrap()
}

fn tts_response(status: u16) -> HttpBrokerResponse {
    HttpBrokerResponse {
        status,
        headers: BTreeMap::new(),
        body: if status == 200 {
            sample_wav(24_000, 240)
        } else {
            b"failed".to_vec()
        },
        final_url: String::new(),
        redirect_count: 0,
    }
}

#[tokio::test]
async fn a_request_without_a_voice_uses_the_default_voice_of_the_cloud_candidate() {
    let broker = Arc::new(ScriptedBroker::new(vec![
        tts_response(200),
        tts_response(200),
    ]));
    let cloud = CloudTtsTransport::new(
        broker.clone(),
        vec![tts_candidate("api.openai.com", "coral")],
    )
    .unwrap()
    .with_dns_resolver(public_voice_dns());
    let synth = SpeechSynthesizer::cloud_only(Arc::new(cloud));

    let request = SayRequest::new("Hello there.").unwrap();
    synth.synthesize_request(&request).await.unwrap();
    synth
        .synthesize_request(&request.with_voice("alloy").unwrap())
        .await
        .unwrap();

    let voices: Vec<serde_json::Value> = broker
        .captured_requests()
        .iter()
        .map(|req| serde_json::from_slice::<serde_json::Value>(&req.body).unwrap()["voice"].clone())
        .collect();
    assert_eq!(voices, ["coral", "alloy"]);
}

#[tokio::test]
async fn a_transient_failure_falls_back_for_one_segment_only() {
    let broker = Arc::new(ScriptedBroker::new(
        [503, 200, 200, 503, 401, 200].map(tts_response).to_vec(),
    ));
    let transport = CloudTtsTransport::new(
        broker.clone(),
        vec![
            tts_candidate("api.openai.com", "coral"),
            tts_candidate("api.x.ai", "ara"),
        ],
    )
    .unwrap()
    .with_dns_resolver(public_voice_dns());

    transport.synthesize_wav("one", None, 1.0).await.unwrap();
    transport.synthesize_wav("two", None, 1.0).await.unwrap();
    // The permanent failure of the fallback does not take the primary down with it.
    transport
        .synthesize_wav("three", None, 1.0)
        .await
        .unwrap_err();
    transport.synthesize_wav("four", None, 1.0).await.unwrap();

    let hosts: Vec<bool> = broker
        .captured_requests()
        .iter()
        .map(|req| req.url.contains("api.openai.com"))
        .collect();
    assert_eq!(hosts, [true, false, true, true, false, true]);
    assert_eq!(transport.permanent_failures().await, ["api.x.ai/tts"]);
}

#[tokio::test]
async fn a_failed_dns_lookup_is_transient() {
    let transport = CloudTtsTransport::new(
        Arc::new(ScriptedBroker::new(Vec::new())),
        vec![tts_candidate("unresolvable.example.com", "coral")],
    )
    .unwrap()
    .with_dns_resolver(public_voice_dns());
    for _ in 0..2 {
        assert!(matches!(
            transport.synthesize_wav("hi", None, 1.0).await,
            Err(LiveError::Transport(_))
        ));
    }
    assert_eq!(transport.permanent_failures().await, Vec::<String>::new());
}

#[test]
fn say_submit_needs_the_exact_word() {
    let dictated = "fix the bug where the form isn't submitted";
    let decision = evaluate_submit_trigger(dictated, SttSubmitTrigger::SaySubmit);
    assert!(!decision.submit);
    assert_eq!(decision.trimmed_text, dictated);
    assert!(evaluate_submit_trigger("run it, Submit!", SttSubmitTrigger::SaySubmit).submit);
}

#[test]
fn speakable_splitter_skips_indented_code_blocks() {
    let mut splitter = SpeakableSplitter::new();
    let mut spoken = splitter.push(
        "1. Do this:\n   ```rust\n   fn ignored() {}\n   ```\n                ```\n   ignored\n                ```\nDone now.\n",
    );
    spoken.extend(splitter.flush());
    assert_eq!(spoken, ["1, Do this:", "Done now."]);
}

#[test]
fn stt_endpoint_config_validates_models_triggers_and_brokered_requests() {
    // English-only local model rejects non-English language tags.
    assert!(
        SttEndpointConfig::local(
            "nemotron-streaming-en-0.6b",
            Some("de"),
            SttSubmitTrigger::Never,
        )
        .is_err()
    );
    let local_cfg = SttEndpointConfig::local(
        "parakeet-tdt-0.6b-v3",
        Some("en"),
        SttSubmitTrigger::SaySubmit,
    )
    .unwrap();
    assert!(local_cfg.is_enabled());
    assert_eq!(local_cfg.language(), Some("en"));

    // Submit trigger policies.
    assert!(!evaluate_submit_trigger("run cargo test", SttSubmitTrigger::Never).submit);
    assert!(!evaluate_submit_trigger("hello", SttSubmitTrigger::Release).submit);
    assert!(evaluate_submit_trigger("run tests", SttSubmitTrigger::Release).submit);
    assert!(!evaluate_submit_trigger("run tests", SttSubmitTrigger::ReleaseComplete).submit);
    assert!(evaluate_submit_trigger("run tests.", SttSubmitTrigger::ReleaseComplete).submit);

    let say_decision =
        evaluate_submit_trigger("refactor parser submit.", SttSubmitTrigger::SaySubmit);
    assert!(say_decision.submit);
    assert_eq!(say_decision.trimmed_text, "refactor parser");
    assert!(say_decision.trimmed_chars > 0);

    // Remote STT endpoint enforces HTTPS, rejects embedded credentials, and builds DenyAll broker request.
    let secret = SecretHandleId::new("secret:stt-api").unwrap();
    assert!(
        SttRemoteEndpoint::new(
            "https://user:pass@stt.example.com/v1/transcribe",
            secret.clone(),
            LeaseEpoch::initial(),
            PolicyEpoch::initial(),
            CapabilityEpoch::initial(),
            false,
        )
        .is_err()
    );
    let remote = SttRemoteEndpoint::new(
        "https://stt.example.com/v1/transcribe",
        secret.clone(),
        LeaseEpoch::initial(),
        PolicyEpoch::initial(),
        CapabilityEpoch::initial(),
        false,
    )
    .unwrap();
    let cfg = SttEndpointConfig::remote("whisper-1", Some("en"), SttSubmitTrigger::Release, remote)
        .unwrap();

    let mut bad_headers = BTreeMap::new();
    bad_headers.insert("x-api-key".to_owned(), "raw".to_owned());
    assert!(matches!(
        cfg.build_brokered_transcription_request(sample_wav(16_000, 160), bad_headers),
        Err(LiveError::ForbiddenHeader { header }) if header == "x-api-key"
    ));

    let broker_req = cfg
        .build_brokered_transcription_request(sample_wav(16_000, 160), BTreeMap::new())
        .unwrap();
    assert_eq!(broker_req.secret_handle.as_ref(), Some(&secret));
    assert_eq!(broker_req.redirect_policy, RedirectPolicy::DenyAll);
    assert_eq!(
        broker_req.headers.get("content-type").map(String::as_str),
        Some("audio/wav")
    );
}

#[test]
fn say_request_validates_speed_bounds_text_limit_and_confined_wav_path() {
    assert!(SayRequest::new("   ").is_err());
    assert!(matches!(
        SayRequest::new("a".repeat(MAX_SAY_TEXT_BYTES + 1)),
        Err(LiveError::LimitExceeded { .. })
    ));

    let base = SayRequest::new("Hello world").unwrap();
    assert!(base.clone().with_speed(0.4).is_err());
    assert!(base.clone().with_speed(2.6).is_err());
    assert!(base.clone().with_speed(f32::NAN).is_err());
    assert!(base.clone().with_voice("bad\nvoice").is_err());
    assert!(base.clone().with_output_wav_path("../escape.wav").is_err());
    assert!(base.clone().with_output_wav_path("/etc/passwd").is_err());
    assert!(base.with_output_wav_path("clips/hello.wav").is_ok());
}

#[test]
fn wav_codec_roundtrips_pcm16_decodes_multichannel_and_rejects_malformed_headers() {
    let original = vec![-1.0_f32, -0.5, 0.0, 0.5, 1.0];
    let encoded = encode_wav(&original, 24_000).unwrap();
    let decoded = decode_wav(&encoded).unwrap();
    assert_eq!(decoded.sample_rate_hz, 24_000);
    assert_eq!(decoded.pcm.len(), original.len());
    for (orig, got) in original.iter().zip(decoded.pcm.iter()) {
        assert!((orig - got).abs() < 0.001, "expected ~{orig}, got {got}");
    }

    let upsampled = resample_pcm(&decoded.pcm, 24_000, 48_000).unwrap();
    assert_eq!(upsampled.len(), 10);

    // Malformed WAV buffers fail closed.
    assert!(matches!(
        decode_wav(b"NOT_A_WAV"),
        Err(LiveError::InvalidWav(_))
    ));
    assert!(matches!(
        encode_wav(&[0.0], 100),
        Err(LiveError::InvalidWav(_))
    ));

    // Stereo 32-bit IEEE float WAV averages both channels into mono cleanly.
    let mut stereo_float = Vec::new();
    let sample_data: Vec<u8> = [1.0_f32, 0.0_f32, -1.0_f32, 0.0_f32]
        .into_iter()
        .flat_map(f32::to_le_bytes)
        .collect();
    let riff_size = u32::try_from(36 + sample_data.len()).unwrap();
    stereo_float.extend_from_slice(b"RIFF");
    stereo_float.extend_from_slice(&riff_size.to_le_bytes());
    stereo_float.extend_from_slice(b"WAVE");
    stereo_float.extend_from_slice(b"fmt ");
    stereo_float.extend_from_slice(&16u32.to_le_bytes());
    stereo_float.extend_from_slice(&3u16.to_le_bytes());
    stereo_float.extend_from_slice(&2u16.to_le_bytes());
    stereo_float.extend_from_slice(&16_000u32.to_le_bytes());
    stereo_float.extend_from_slice(&(16_000u32 * 8).to_le_bytes());
    stereo_float.extend_from_slice(&8u16.to_le_bytes());
    stereo_float.extend_from_slice(&32u16.to_le_bytes());
    stereo_float.extend_from_slice(b"data");
    stereo_float.extend_from_slice(&u32::try_from(sample_data.len()).unwrap().to_le_bytes());
    stereo_float.extend_from_slice(&sample_data);

    let stereo_decoded = decode_wav(&stereo_float).unwrap();
    assert_eq!(stereo_decoded.sample_rate_hz, 16_000);
    assert_eq!(stereo_decoded.pcm.len(), 2);
    assert!((stereo_decoded.pcm[0] - 0.5).abs() < 1e-5);
    assert!((stereo_decoded.pcm[1] + 0.5).abs() < 1e-5);

    // 24-bit and 32-bit integer PCM decode accurately across min/mid/max signed values.
    let pcm24_data: Vec<u8> = [
        [0x00u8, 0x00, 0x80], // -8_388_608 -> -1.0
        [0x00u8, 0x00, 0x00], // 0 -> 0.0
        [0x00u8, 0x00, 0x40], // +4_194_304 -> +0.5
        [0xffu8, 0xff, 0x7f], // +8_388_607 -> ~+1.0
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut wav24 = Vec::new();
    wav24.extend_from_slice(b"RIFF");
    wav24.extend_from_slice(&u32::try_from(36 + pcm24_data.len()).unwrap().to_le_bytes());
    wav24.extend_from_slice(b"WAVE");
    wav24.extend_from_slice(b"fmt ");
    wav24.extend_from_slice(&16u32.to_le_bytes());
    wav24.extend_from_slice(&1u16.to_le_bytes());
    wav24.extend_from_slice(&1u16.to_le_bytes());
    wav24.extend_from_slice(&24_000u32.to_le_bytes());
    wav24.extend_from_slice(&(24_000u32 * 3).to_le_bytes());
    wav24.extend_from_slice(&3u16.to_le_bytes());
    wav24.extend_from_slice(&24u16.to_le_bytes());
    wav24.extend_from_slice(b"data");
    wav24.extend_from_slice(&u32::try_from(pcm24_data.len()).unwrap().to_le_bytes());
    wav24.extend_from_slice(&pcm24_data);

    let decoded24 = decode_wav(&wav24).unwrap();
    assert_eq!(decoded24.pcm.len(), 4);
    assert!((decoded24.pcm[0] + 1.0).abs() < 1e-6);
    assert!((decoded24.pcm[1] - 0.0).abs() < 1e-6);
    assert!((decoded24.pcm[2] - 0.5).abs() < 1e-6);
    assert!((decoded24.pcm[3] - 1.0).abs() < 1e-5);

    let pcm32_data: Vec<u8> = [
        i32::MIN,
        -1_073_741_824_i32,
        0_i32,
        1_073_741_824_i32,
        i32::MAX,
    ]
    .into_iter()
    .flat_map(i32::to_le_bytes)
    .collect();
    let mut wav32 = Vec::new();
    wav32.extend_from_slice(b"RIFF");
    wav32.extend_from_slice(&u32::try_from(36 + pcm32_data.len()).unwrap().to_le_bytes());
    wav32.extend_from_slice(b"WAVE");
    wav32.extend_from_slice(b"fmt ");
    wav32.extend_from_slice(&16u32.to_le_bytes());
    wav32.extend_from_slice(&1u16.to_le_bytes());
    wav32.extend_from_slice(&1u16.to_le_bytes());
    wav32.extend_from_slice(&48_000u32.to_le_bytes());
    wav32.extend_from_slice(&(48_000u32 * 4).to_le_bytes());
    wav32.extend_from_slice(&4u16.to_le_bytes());
    wav32.extend_from_slice(&32u16.to_le_bytes());
    wav32.extend_from_slice(b"data");
    wav32.extend_from_slice(&u32::try_from(pcm32_data.len()).unwrap().to_le_bytes());
    wav32.extend_from_slice(&pcm32_data);

    let decoded32 = decode_wav(&wav32).unwrap();
    assert_eq!(decoded32.pcm.len(), 5);
    assert!((decoded32.pcm[0] + 1.0).abs() < 1e-6);
    assert!((decoded32.pcm[1] + 0.5).abs() < 1e-6);
    assert!((decoded32.pcm[2] - 0.0).abs() < 1e-6);
    assert!((decoded32.pcm[3] - 0.5).abs() < 1e-6);
    assert!((decoded32.pcm[4] - 1.0).abs() < 1e-6);

    // Linear resampling interpolates exact midpoints without phase drift.
    let ramp = vec![0.0_f32, 0.5, 1.0];
    let resampled = resample_pcm(&ramp, 16_000, 32_000).unwrap();
    assert_eq!(resampled.len(), 6);
    assert!((resampled[0] - 0.0).abs() < 1e-6);
    assert!((resampled[1] - 0.25).abs() < 1e-6);
    assert!((resampled[2] - 0.5).abs() < 1e-6);
    assert!((resampled[3] - 0.75).abs() < 1e-6);
    assert!((resampled[4] - 1.0).abs() < 1e-6);
    assert!((resampled[5] - 1.0).abs() < 1e-6);
}

#[tokio::test]
async fn cloud_tts_and_stt_block_ssrf_dns_rebinding_and_unpinned_brokers() {
    let secret = SecretHandleId::new("secret:voice-ssrf").unwrap();

    for blocked in [
        "https://127.0.0.1/v1/audio/speech",
        "https://[::1]/v1/audio/speech",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/v1/audio/speech",
        "https://100.64.0.1/v1/audio/speech",
        "https://[fd00:ec2::254]/v1/audio/speech",
        "https://[::ffff:127.0.0.1]/v1/audio/speech",
        "https://[64:ff9b::127.0.0.1]/v1/audio/speech",
        "https://[2002:7f00:0001::1]/v1/audio/speech",
        "https://[2001:0:4136:e378:8000:63bf:5601:5601]/v1/audio/speech",
        "https://localhost/v1/audio/speech",
        "https://metadata.google.internal/v1/audio/speech",
    ] {
        let tts_err = CloudTtsCandidate::new(CloudTtsCandidateSpec {
            provider_label: "openai".to_owned(),
            model_id: "gpt-4o-mini-tts".to_owned(),
            provider_kind: CloudTtsProviderKind::OpenAiSpeech,
            endpoint_url: blocked.to_owned(),
            default_voice: "coral".to_owned(),
            secret_handle: secret.clone(),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
            allow_loopback_http: false,
        })
        .unwrap_err();
        assert!(
            matches!(tts_err, LiveError::SsrfBlocked { .. }),
            "expected CloudTts SsrfBlocked for `{blocked}`, got {tts_err:?}"
        );

        let stt_err = SttRemoteEndpoint::new(
            blocked,
            secret.clone(),
            LeaseEpoch::initial(),
            PolicyEpoch::initial(),
            CapabilityEpoch::initial(),
            false,
        )
        .unwrap_err();
        assert!(
            matches!(stt_err, LiveError::SsrfBlocked { .. }),
            "expected STT SsrfBlocked for `{blocked}`, got {stt_err:?}"
        );
    }

    // DNS rebinding on primary TTS candidate fails closed immediately without failing over.
    let primary = CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: "openai".to_owned(),
        model_id: "gpt-4o-mini-tts".to_owned(),
        provider_kind: CloudTtsProviderKind::OpenAiSpeech,
        endpoint_url: "https://api.openai.com/v1/audio/speech".to_owned(),
        default_voice: "coral".to_owned(),
        secret_handle: secret.clone(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: true,
    })
    .unwrap();
    let fallback = CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: "xai".to_owned(),
        model_id: "grok-tts".to_owned(),
        provider_kind: CloudTtsProviderKind::XaiTts,
        endpoint_url: "https://api.x.ai/v1/audio/speech".to_owned(),
        default_voice: "ara".to_owned(),
        secret_handle: secret.clone(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: false,
    })
    .unwrap();

    let rebind_dns = Arc::new(
        StaticDnsResolver::default()
            .with_entry(
                "api.openai.com",
                443,
                vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()],
            )
            .with_entry(
                "api.x.ai",
                443,
                vec!["93.184.216.34:443".parse::<SocketAddr>().unwrap()],
            ),
    );
    let broker = Arc::new(ScriptedBroker::new(vec![HttpBrokerResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: sample_wav(24_000, 120),
        final_url: "https://api.x.ai/v1/audio/speech".to_owned(),
        redirect_count: 0,
    }]));
    let tts = CloudTtsTransport::new(broker.clone(), vec![primary.clone(), fallback.clone()])
        .unwrap()
        .with_dns_resolver(rebind_dns);
    let err = tts.synthesize_wav("Hello", None, 1.0).await.unwrap_err();
    assert!(matches!(err, LiveError::SsrfBlocked { .. }));
    assert_eq!(broker.captured_requests().len(), 0);
    assert_eq!(broker.unpinned_call_count(), 0);

    // Unpinned-only broker fails closed immediately on CloudTtsTransport without failover.
    let unpinned = Arc::new(UnpinnedOnlyBroker::new());
    let unpinned_tts = CloudTtsTransport::new(unpinned.clone(), vec![primary, fallback])
        .unwrap()
        .with_dns_resolver(public_voice_dns());
    let cap_err = unpinned_tts
        .synthesize_wav("Hello", None, 1.0)
        .await
        .unwrap_err();
    assert!(matches!(
        cap_err,
        LiveError::Sdk(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(unpinned.unpinned_call_count(), 0);

    // SttEndpointConfig::execute_brokered_transcription enforces DNS pinning, DenyAll redirects,
    // error scrubbing, and unpinned-broker fail-closed behavior.
    let remote = SttRemoteEndpoint::new(
        "https://stt.example.com/v1/transcribe",
        secret,
        LeaseEpoch::initial(),
        PolicyEpoch::initial(),
        CapabilityEpoch::initial(),
        false,
    )
    .unwrap();
    let stt_cfg =
        SttEndpointConfig::remote("whisper-1", Some("en"), SttSubmitTrigger::Release, remote)
            .unwrap();

    let stt_rebind_dns = StaticDnsResolver::single(
        "stt.example.com",
        443,
        vec!["169.254.169.254:443".parse::<SocketAddr>().unwrap()],
    );
    let stt_broker = ScriptedBroker::new(vec![HttpBrokerResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"text":"ok"}"#.to_vec(),
        final_url: "https://stt.example.com/v1/transcribe".to_owned(),
        redirect_count: 0,
    }]);
    let stt_ssrf = stt_cfg
        .execute_brokered_transcription(
            &stt_broker,
            &stt_rebind_dns,
            sample_wav(16_000, 160),
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(stt_ssrf, LiveError::SsrfBlocked { .. }));
    assert_eq!(stt_broker.captured_requests().len(), 0);

    let stt_ok = stt_cfg
        .execute_brokered_transcription(
            &stt_broker,
            public_voice_dns().as_ref(),
            sample_wav(16_000, 160),
            BTreeMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(stt_ok.status, 200);
    assert_eq!(stt_broker.unpinned_call_count(), 0);
    assert_eq!(
        stt_broker.captured_pinned(),
        vec![vec!["93.184.216.34:443".parse::<SocketAddr>().unwrap()]]
    );

    let stt_unpinned = UnpinnedOnlyBroker::new();
    let stt_cap_err = stt_cfg
        .execute_brokered_transcription(
            &stt_unpinned,
            public_voice_dns().as_ref(),
            sample_wav(16_000, 160),
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        stt_cap_err,
        LiveError::Sdk(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(stt_unpinned.unpinned_call_count(), 0);
}

#[tokio::test]
async fn cloud_tts_http_error_body_redacts_json_kv_jwt_provider_tokens_and_pem_keys() {
    let candidate = CloudTtsCandidate::new(CloudTtsCandidateSpec {
        provider_label: "openai".to_owned(),
        model_id: "gpt-4o-mini-tts".to_owned(),
        provider_kind: CloudTtsProviderKind::OpenAiSpeech,
        endpoint_url: "https://api.openai.com/v1/audio/speech".to_owned(),
        default_voice: "coral".to_owned(),
        secret_handle: SecretHandleId::new("secret:tts-err").unwrap(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
        allow_loopback_http: false,
    })
    .unwrap();

    let leaked_body = concat!(
        "\x1b]52;c;YWJj\x07\x1b[31m",
        r#"{"api_key":"sk-proj-secret123456","Authorization":"Bearer raw_secret_999"}"#,
        " key=sk-live-secret123456 ",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_secret_9999 ",
        "ASIA1234567890ABCDEF glpat-secret123456 gsk_secret123456 hf_secret123456 ",
        "xoxp-1234567890 https://alice:dbpass99@db.example.com/app\n",
        "-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIEpAIBAAKCAQEAsecretpembody111\n",
        "-----END RSA PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\n",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASunterminated222"
    );

    let broker = Arc::new(ScriptedBroker::new(vec![HttpBrokerResponse {
        status: 400,
        headers: BTreeMap::new(),
        body: leaked_body.as_bytes().to_vec(),
        final_url: "https://api.openai.com/v1/audio/speech".to_owned(),
        redirect_count: 0,
    }]));
    let transport = CloudTtsTransport::new(broker, vec![candidate])
        .unwrap()
        .with_dns_resolver(public_voice_dns());

    let err = transport
        .synthesize_wav("Test error scrubbing", None, 1.0)
        .await
        .unwrap_err();
    match err {
        LiveError::HttpStatus { status, body } => {
            assert_eq!(status, 400);
            assert!(!body.contains('\x1b'));
            for secret in [
                "sk-proj-secret123456",
                "raw_secret_999",
                "sk-live-secret123456",
                "sig_secret_9999",
                "ASIA1234567890ABCDEF",
                "glpat-secret123456",
                "gsk_secret123456",
                "hf_secret123456",
                "xoxp-1234567890",
                "dbpass99",
                "MIIEpAIBAAKCAQEAsecretpembody111",
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASunterminated222",
            ] {
                assert!(
                    !body.contains(secret),
                    "expected `{secret}` to be redacted from HTTP error body, got: {body}"
                );
            }
            assert!(body.contains("[REDACTED]"));
        }
        other => panic!("expected scrubbed LiveError::HttpStatus, got {other:?}"),
    }
}
