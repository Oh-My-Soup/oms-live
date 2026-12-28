//! Integration tests for the `stream` subsystem covering `PaintEncoder`, `StreamRedactor`,
//! `StreamRecorder`, `StreamPlayer`, `ClipUploader`, and `StreamMuxHost`.

#![cfg(feature = "stream")]

use std::{
    io::Read,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use flate2::read::GzDecoder;
use oms_contracts::{
    CapabilityEpoch, HttpBrokerRequest, HttpBrokerResponse, LeaseEpoch, PolicyEpoch,
    RedirectPolicy, SecretHandleId,
};
use oms_live::{
    LiveError, StaticDnsResolver,
    stream::{
        ClipUploadConfig, ClipUploadRequest, ClipUploader, MAX_MUX_PANES, MAX_STREAM_FRAME_BYTES,
        PaintEncoder, PlaybackOptions, PlaybackState, PresentedFrame, REDACTION_PLACEHOLDER,
        RecordingStartOptions, STREAM_HISTORY_LIMIT, STREAM_LOCAL_PROTO, STREAM_WIRE_PROTO,
        StreamChatMessage, StreamConsoleEvent, StreamFrame, StreamLinkState, StreamMuxHost,
        StreamPlayer, StreamRecorder, StreamRedactor, StreamRedactorConfig, StreamScreen,
        StreamServerToHost, StreamSessionFrame, StreamStreamerFrame, normalize_stream_row,
        parse_recording, parse_recording_with_tail, resolve_stream_host_ws_url,
    },
};
use oms_platform_user::private;
use oms_sdk::{FixedClock, HttpCredentialBroker, SdkError};

struct RecordingBroker {
    captured: Mutex<Vec<HttpBrokerRequest>>,
    pinned: Mutex<Vec<Vec<SocketAddr>>>,
    unpinned_calls: AtomicUsize,
    response: HttpBrokerResponse,
}

impl RecordingBroker {
    fn new(response: HttpBrokerResponse) -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
            pinned: Mutex::new(Vec::new()),
            unpinned_calls: AtomicUsize::new(0),
            response,
        }
    }

    fn take_requests(&self) -> Vec<HttpBrokerRequest> {
        self.captured.lock().unwrap().clone()
    }

    fn take_pinned_addrs(&self) -> Vec<Vec<SocketAddr>> {
        self.pinned.lock().unwrap().clone()
    }

    fn unpinned_call_count(&self) -> usize {
        self.unpinned_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.response.clone())
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        self.captured.lock().unwrap().push(req);
        self.pinned.lock().unwrap().push(pinned_addrs.to_vec());
        Ok(self.response.clone())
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
            headers: std::collections::BTreeMap::new(),
            body: Vec::new(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

fn public_dns_resolver(host: &str, port: u16) -> Arc<StaticDnsResolver> {
    let addr: SocketAddr = format!("93.184.216.34:{port}").parse().unwrap();
    Arc::new(StaticDnsResolver::single(host, port, vec![addr]))
}

#[test]
fn paint_encoder_normalizes_ansi_and_redacts_secrets_split_across_sgr_escapes() {
    let fake_secret = "super-fake-test-literal-0123456789";
    let redactor = StreamRedactor::new(StreamRedactorConfig {
        literal_secrets: vec![fake_secret.to_owned()],
        extra_patterns: Vec::new(),
    })
    .unwrap();
    assert_eq!(redactor.kernel_rule_count(), 1);

    // SGR and OSC 8 survive; OSC 66 extracts visible text; graphics collapse to [image].
    assert_eq!(
        normalize_stream_row(
            "\x1b[32mok\x1b[0m \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\"
        ),
        "\x1b[32mok\x1b[0m \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\"
    );
    assert_eq!(normalize_stream_row("\x1b]66;s=2;Scaled\x07"), "Scaled");
    assert_eq!(normalize_stream_row("before \u{10eeee} after"), "[image]");
    assert_eq!(
        normalize_stream_row("\x1b_Ga=T,f=100;AAAA\x1b\\"),
        "[image]"
    );
    assert_eq!(
        normalize_stream_row("\x1b]1337;File=inline=1:AAAA\x07"),
        "[image]"
    );
    assert_eq!(normalize_stream_row("\x1bP0;1q#0\x1b\\"), "[image]");

    let mut encoder = PaintEncoder::new(80, 4, redactor).unwrap();
    // Secret deliberately split across ANSI SGR codes must still be redacted cleanly.
    let split_secret_row = "token=\x1b[31msuper-fake-test-\x1b[32mliteral-0123456789\x1b[0m";
    encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 4,
            viewport: vec![
                "header line".to_owned(),
                split_secret_row.to_owned(),
                "desk-lamp stays visible".to_owned(),
                "footer line".to_owned(),
            ],
            history: vec!["Authorization: Bearer fake-bearer-token-999999".to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();

    let first_batch = encoder.drain(true);
    assert_eq!(first_batch.len(), 2);
    match &first_batch[0] {
        StreamFrame::History { rows } => {
            assert_eq!(rows.len(), 1);
            assert!(!rows[0].contains("fake-bearer-token-999999"));
            assert!(rows[0].contains(REDACTION_PLACEHOLDER));
        }
        other => panic!("expected history frame, got {other:?}"),
    }
    match &first_batch[1] {
        StreamFrame::Viewport { rows } => {
            assert!(!rows[1].contains("0123456789"));
            assert!(!rows[1].contains("super-fake"));
            assert!(rows[1].contains(REDACTION_PLACEHOLDER));
            assert_eq!(rows[2], "desk-lamp stays visible");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // Mutate only 1 of 4 rows -> encoder emits compact Patch instead of full Viewport.
    encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 4,
            viewport: vec![
                "header line".to_owned(),
                split_secret_row.to_owned(),
                "desk-lamp stays visible".to_owned(),
                "footer updated".to_owned(),
            ],
            history: Vec::new(),
            reset: false,
            alt: false,
        })
        .unwrap();

    let patch_batch = encoder.drain(true);
    assert_eq!(
        patch_batch,
        vec![StreamFrame::Patch {
            ops: vec![(3, "footer updated".to_owned())],
            rows: 4,
        }]
    );
}

#[test]
fn stream_redactor_verified_kernel_redacts_chunk_split_literals_and_patterns() {
    let secret = "oms-test-secret-value-abcdefghij";
    let redactor = StreamRedactor::new(StreamRedactorConfig {
        literal_secrets: vec![secret.to_owned()],
        extra_patterns: vec![r"CUSTOM-[0-9]{6}".to_owned()],
    })
    .unwrap();

    // Debug output must never leak registered literal secrets (CS-54).
    let debug_text = format!("{redactor:?}");
    assert!(!debug_text.contains(secret));

    // Streaming chunk-boundary safety via oms-redaction-kernel VerifiedMultiLiteralRedactor.
    let redacted_stream = redactor.redact_stream_chunks(&[
        b"prefix oms-test-sec",
        b"ret-value-abcde",
        b"fghij suffix",
    ]);
    let redacted_text = String::from_utf8(redacted_stream).unwrap();
    assert!(!redacted_text.contains("oms-test-secret"));
    assert_eq!(
        redacted_text,
        format!("prefix {REDACTION_PLACEHOLDER} suffix")
    );

    // Built-in patterns: token prefix, assignment, connection URL password, custom regex.
    let url_row = redactor.redact_row("postgres://admin:fake_db_pw_1234@db.internal:5432/app");
    assert!(!url_row.contains("fake_db_pw_1234"));
    assert!(url_row.contains(REDACTION_PLACEHOLDER));

    let assign_row = redactor
        .redact_row("MY_API_KEY=\"fake_assigned_value_777\" x-api-key: raw_header_secret_42");
    assert!(!assign_row.contains("fake_assigned_value_777"));
    assert!(!assign_row.contains("raw_header_secret_42"));

    let token_row = redactor.redact_row("key sk-test-run-rules-0123456789 and CUSTOM-123456");
    assert!(!token_row.contains("0123456789"));
    assert!(!token_row.contains("CUSTOM-123456"));

    // Partially typed secret prefix (>= 6 bytes) is redacted immediately.
    let partial_row = redactor.redact_row("typing oms-te");
    assert!(!partial_row.contains("oms-te"));
}

#[test]
fn stream_recorder_persists_atomic_private_ompcast_and_rejects_traversal() {
    let temp = tempfile::tempdir().unwrap();
    let rec_dir = temp.path().join("recordings");
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let redactor = StreamRedactor::new(StreamRedactorConfig {
        literal_secrets: vec!["sk-test-private-recording-9999".to_owned()],
        extra_patterns: Vec::new(),
    })
    .unwrap();

    // Path traversal and wrong extension fail closed.
    let traversal = StreamRecorder::start_with_clock(
        RecordingStartOptions {
            recordings_dir: rec_dir.clone(),
            relative_filename: "../escape.ompcast".to_owned(),
            cols: 80,
            rows: 24,
            title: "demo".to_owned(),
            created_at: "2026-12-26T00:00:00Z".to_owned(),
            redactor: redactor.clone(),
        },
        clock.clone(),
    );
    assert!(traversal.is_err());

    let bad_ext = StreamRecorder::start_with_clock(
        RecordingStartOptions {
            recordings_dir: rec_dir.clone(),
            relative_filename: "session.txt".to_owned(),
            cols: 80,
            rows: 24,
            title: "demo".to_owned(),
            created_at: "2026-12-26T00:00:00Z".to_owned(),
            redactor: redactor.clone(),
        },
        clock.clone(),
    );
    assert!(matches!(bad_ext, Err(LiveError::InvalidInput(_))));

    let mut recorder = StreamRecorder::start_with_clock(
        RecordingStartOptions {
            recordings_dir: rec_dir.clone(),
            relative_filename: "2026-12-26-demo.ompcast".to_owned(),
            cols: 80,
            rows: 3,
            title: "title with sk-test-private-recording-9999".to_owned(),
            created_at: "2026-12-26T00:00:00Z".to_owned(),
            redactor,
        },
        clock.clone(),
    )
    .unwrap();

    recorder
        .record_paint(PresentedFrame {
            columns: 80,
            rows: 3,
            viewport: vec![
                "line 0".to_owned(),
                "secret sk-test-private-recording-9999".to_owned(),
                "line 2".to_owned(),
            ],
            history: Vec::new(),
            reset: false,
            alt: false,
        })
        .unwrap();

    clock.advance_ms(250);
    recorder
        .record_paint(PresentedFrame {
            columns: 80,
            rows: 3,
            viewport: vec![
                "line 0".to_owned(),
                "secret sk-test-private-recording-9999".to_owned(),
                "line 2 updated".to_owned(),
            ],
            history: vec!["scrolled row".to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();

    let path = recorder.path().to_path_buf();
    let recording = recorder.finish().unwrap();
    assert_eq!(recording.duration_ms(), 250);
    assert!(!recording.header.title.contains("9999"));

    // Verify owner-private 0600 file permissions (CS-49).
    private::check_private(&path).unwrap();

    // Load back via ConfinedRoot and verify zero secret bytes on disk.
    let raw_on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(!raw_on_disk.contains("sk-test-private-recording-9999"));

    let reloaded =
        StreamRecorder::load_confined(&rec_dir, "2026-12-26-demo.ompcast", false).unwrap();
    assert_eq!(reloaded, recording);

    // Truncated trailing line is ignored when allow_truncated_tail = true, rejected otherwise.
    let truncated = format!("{raw_on_disk}[300,{{\"t\":\"patch\"");
    assert!(parse_recording_with_tail(&truncated, false).is_err());
    let recovered = parse_recording_with_tail(&truncated, true).unwrap();
    assert_eq!(recovered.events.len(), recording.events.len());

    // Non-monotonic timestamps fail closed so seeking stays sound.
    let non_monotonic = concat!(
        r#"{"ompcast":1,"cols":80,"rows":2,"title":"bad","createdAt":"2026-12-26T00:00:00Z"}"#,
        "\n",
        r#"[500,{"t":"viewport","rows":["a","b"]}]"#,
        "\n",
        r#"[100,{"t":"viewport","rows":["c","d"]}]"#,
        "\n"
    );
    assert!(matches!(
        parse_recording_with_tail(non_monotonic, false),
        Err(LiveError::MalformedRecording { line: 3, .. })
    ));
}

#[test]
fn stream_player_steps_scales_speed_caps_idle_and_seeks_deterministically() {
    let temp = tempfile::tempdir().unwrap();
    let rec_dir = temp.path().join("play");
    let clock = Arc::new(FixedClock::new(10_000));
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    let mut recorder = StreamRecorder::start_with_clock(
        RecordingStartOptions {
            recordings_dir: rec_dir,
            relative_filename: "playback.ompcast".to_owned(),
            cols: 40,
            rows: 2,
            title: "playback".to_owned(),
            created_at: "2026-12-26T00:00:00Z".to_owned(),
            redactor,
        },
        clock.clone(),
    )
    .unwrap();

    recorder
        .record_paint(PresentedFrame {
            columns: 40,
            rows: 2,
            viewport: vec!["frame zero".to_owned(), "status ready".to_owned()],
            history: Vec::new(),
            reset: false,
            alt: false,
        })
        .unwrap();

    clock.advance_ms(4_000);
    recorder
        .record_paint(PresentedFrame {
            columns: 40,
            rows: 2,
            viewport: vec!["frame zero".to_owned(), "status done".to_owned()],
            history: vec!["history line".to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();

    let recording = recorder.finish().unwrap();

    // Reject invalid speeds fail-closed.
    assert!(
        StreamPlayer::new(
            recording.clone(),
            PlaybackOptions {
                speed: f64::NAN,
                idle_limit_ms: None,
            },
        )
        .is_err()
    );

    let mut player = StreamPlayer::new(
        recording,
        PlaybackOptions {
            speed: 2.0,
            idle_limit_ms: Some(1_000),
        },
    )
    .unwrap();

    let first = player.step_next(40, 2).unwrap().unwrap();
    assert_eq!(first.at_ms, 0);
    assert!(first.ansi_output.starts_with("\x1b[?2026h"));
    assert!(first.ansi_output.ends_with("\x1b[?2026l"));
    assert_eq!(first.screen.viewport[1], "status ready");

    // 4000ms gap capped to 1000ms idle limit, then divided by 2.0x speed = 500ms.
    assert_eq!(player.next_delay_ms(), Some(500));

    // Verify exact fixed-point delay scaling across fractional, minimum, and maximum speeds.
    player.set_speed(0.1).unwrap();
    assert_eq!(player.next_delay_ms(), Some(10_000));
    player.set_speed(3.0).unwrap();
    assert_eq!(player.next_delay_ms(), Some(333));
    player.set_speed(32.0).unwrap();
    assert_eq!(player.next_delay_ms(), Some(31));
    player.set_speed(2.0).unwrap();
    assert_eq!(player.next_delay_ms(), Some(500));

    player.pause();
    assert_eq!(player.state(), PlaybackState::Paused);
    assert_eq!(player.next_delay_ms(), None);
    assert!(player.step_next(40, 2).unwrap().is_none());

    player.resume();
    let second = player.step_next(40, 2).unwrap().unwrap();
    assert_eq!(second.at_ms, 4_000);
    assert_eq!(second.screen.viewport[1], "status done");
    assert_eq!(second.screen.history, vec!["history line".to_owned()]);
    assert_eq!(player.state(), PlaybackState::Ended);

    // Seek backward to 100ms reconstructs exact frame-0 state without frame-4000 changes.
    let rewound = player.seek_to_ms(100, 40, 2).unwrap();
    assert_eq!(rewound.at_ms, 100);
    assert_eq!(rewound.screen.viewport[1], "status ready");
    assert_eq!(rewound.screen.history.len(), 0);
    assert_eq!(player.state(), PlaybackState::Playing);
}

#[tokio::test]
async fn clip_uploader_uses_brokered_secret_handle_gzip_redacts_and_denies_redirects() {
    let secret_handle = SecretHandleId::new("secret:clip-token").unwrap();

    // Non-HTTPS non-loopback and embedded URL credentials fail closed.
    assert!(
        ClipUploadConfig::new(
            "http://clips.example.com",
            secret_handle.clone(),
            LeaseEpoch::initial(),
            PolicyEpoch::initial(),
            CapabilityEpoch::initial(),
        )
        .is_err()
    );
    assert!(
        ClipUploadConfig::new(
            "https://user:rawpass@clips.example.com",
            secret_handle.clone(),
            LeaseEpoch::initial(),
            PolicyEpoch::initial(),
            CapabilityEpoch::initial(),
        )
        .is_err()
    );

    let config = ClipUploadConfig::new(
        "https://live.example.com/v1/",
        secret_handle.clone(),
        LeaseEpoch::initial(),
        PolicyEpoch::initial(),
        CapabilityEpoch::initial(),
    )
    .unwrap();
    assert_eq!(config.upload_url(), "https://live.example.com/v1/api/clips");

    let raw_recording = concat!(
        r#"{"ompcast":1,"cols":80,"rows":2,"title":"raw","createdAt":"2026-12-26T00:00:00Z"}"#,
        "\n",
        r#"[0,{"t":"viewport","rows":["ok","leaked sk-test-upload-0123456789"]}]"#,
        "\n"
    );

    let broker = Arc::new(RecordingBroker::new(HttpBrokerResponse {
        status: 201,
        headers: std::collections::BTreeMap::new(),
        body: br#"{"id":"clip_42","url":"https://live.example.com/c/clip_42"}"#.to_vec(),
        final_url: "https://live.example.com/v1/api/clips".to_owned(),
        redirect_count: 0,
    }));
    let redactor = StreamRedactor::with_builtin_rules().unwrap();
    let dns = public_dns_resolver("live.example.com", 443);
    let uploader =
        ClipUploader::new(broker.clone(), redactor.clone()).with_dns_resolver(dns.clone());

    let resp = uploader
        .upload(
            &config,
            &ClipUploadRequest {
                recording_ndjson: raw_recording.to_owned(),
                title: Some("Demo sk-test-title-secret-9999".to_owned()),
                description: Some("Clip description".to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.id, "clip_42");
    assert_eq!(resp.url, "https://live.example.com/c/clip_42");

    let sent = broker.take_requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(broker.unpinned_call_count(), 0);
    assert_eq!(
        broker.take_pinned_addrs(),
        vec![vec!["93.184.216.34:443".parse::<SocketAddr>().unwrap()]]
    );
    assert_eq!(sent[0].secret_handle.as_ref(), Some(&secret_handle));
    assert_eq!(sent[0].redirect_policy, RedirectPolicy::DenyAll);
    assert_eq!(
        sent[0].headers.get("content-encoding").map(String::as_str),
        Some("gzip")
    );

    // Decompress gzip payload and verify mandatory pre-upload redaction stripped every secret.
    let mut decoder = GzDecoder::new(sent[0].body.as_slice());
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).unwrap();
    assert!(!decompressed.contains("sk-test-upload-0123456789"));
    assert!(!decompressed.contains("sk-test-title-secret-9999"));
    assert!(decompressed.contains(REDACTION_PLACEHOLDER));

    // Defense-in-depth: 302 redirect or redirect_count > 0 fails closed.
    let redirect_broker = Arc::new(RecordingBroker::new(HttpBrokerResponse {
        status: 302,
        headers: std::collections::BTreeMap::new(),
        body: Vec::new(),
        final_url: "https://evil.example.net/steal".to_owned(),
        redirect_count: 1,
    }));
    let redirect_uploader = ClipUploader::new(redirect_broker, redactor).with_dns_resolver(dns);
    let err = redirect_uploader
        .upload(
            &config,
            &ClipUploadRequest {
                recording_ndjson: raw_recording.to_owned(),
                title: None,
                description: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        LiveError::RedirectRejected {
            status: 302,
            redirect_count: 1
        }
    ));
}

#[test]
fn stream_mux_host_enforces_four_mib_frame_cap_pane_limit_and_replay() {
    let ws = resolve_stream_host_ws_url("https://live.example.com/stream/", false).unwrap();
    assert_eq!(ws.as_str(), "wss://live.example.com/stream/ws/host");
    assert!(resolve_stream_host_ws_url("http://remote.example.com", false).is_err());

    let redactor = StreamRedactor::with_builtin_rules().unwrap();
    let mut host = StreamMuxHost::new("Coding session", redactor).unwrap();

    // Oversized frame (> 4 MiB) is refused BEFORE JSON parsing (CS-37).
    let oversized = vec![b' '; MAX_STREAM_FRAME_BYTES + 1];
    let err = host.ingest_local_line(1, &oversized).unwrap_err();
    assert!(matches!(
        err,
        LiveError::FrameTooLarge { actual, max }
            if actual == MAX_STREAM_FRAME_BYTES + 1 && max == MAX_STREAM_FRAME_BYTES
    ));

    // Valid hello attaches pane 1 and redacts title secrets.
    let hello = serde_json::to_vec(&StreamSessionFrame::Hello {
        proto: STREAM_LOCAL_PROTO,
        session_id: "sess-1".to_owned(),
        title: "pane sk-test-pane-title-12345678".to_owned(),
        cols: 80,
        rows: 2,
    })
    .unwrap();
    let attached = host.ingest_local_line(1, &hello).unwrap();
    assert_eq!(host.pane_count(), 1);
    assert!(matches!(
        attached.console_events.first(),
        Some(StreamConsoleEvent::PaneAttached { title, .. })
            if !title.contains("12345678") && title.contains(REDACTION_PLACEHOLDER)
    ));

    // Apply viewport frame and verify replay reproduces materialized screen state.
    let vp = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec!["hello".to_owned(), "Bearer tok-secret-999999".to_owned()],
    })
    .unwrap();
    host.ingest_local_line(1, &vp).unwrap();

    let expected_screen = StreamScreen {
        cols: 80,
        rows: 2,
        history: Vec::new(),
        viewport: vec![
            "hello".to_owned(),
            format!("Bearer {REDACTION_PLACEHOLDER}"),
        ],
    };
    assert_eq!(host.pane_screen(1), Some(&expected_screen));
    assert_eq!(host.replay_frames().len(), 4);

    // Attach up to MAX_MUX_PANES; the next pane fails closed.
    for conn in 2..=(MAX_MUX_PANES as u64) {
        let pane_hello = serde_json::to_vec(&StreamSessionFrame::Hello {
            proto: STREAM_LOCAL_PROTO,
            session_id: format!("sess-{conn}"),
            title: format!("pane {conn}"),
            cols: 80,
            rows: 2,
        })
        .unwrap();
        host.ingest_local_line(conn, &pane_hello).unwrap();
    }
    let extra_hello = serde_json::to_vec(&StreamSessionFrame::Hello {
        proto: STREAM_LOCAL_PROTO,
        session_id: "sess-overflow".to_owned(),
        title: "overflow".to_owned(),
        cols: 80,
        rows: 2,
    })
    .unwrap();
    assert!(matches!(
        host.ingest_local_line(999, &extra_hello),
        Err(LiveError::LimitExceeded {
            resource: "attached stream panes",
            ..
        })
    ));

    // Server protocol version mismatch triggers fail-closed close with Bye to local peers.
    let mismatch = host.handle_server_frame(StreamServerToHost::Welcome {
        proto: STREAM_WIRE_PROTO + 1,
        channel: "ch".to_owned(),
        url: "https://live.example.com/ch".to_owned(),
        user: "dev".to_owned(),
    });
    assert!(mismatch.closed);
    assert!(host.is_closed());
    assert!(
        mismatch
            .local_outbound
            .iter()
            .all(|(_, frame)| matches!(frame, StreamStreamerFrame::Bye { .. }))
    );
    assert!(mismatch.console_events.iter().any(|ev| matches!(
        ev,
        StreamConsoleEvent::Link {
            state: StreamLinkState::Stopped,
            ..
        }
    )));
}

#[test]
fn clip_upload_config_rejects_caller_supplied_credential_headers() {
    let secret_handle = SecretHandleId::new("secret:clip-token").unwrap();
    let mut headers = std::collections::BTreeMap::new();
    headers.insert("Authorization".to_owned(), "Bearer leaked-token".to_owned());

    let result = ClipUploadConfig::new(
        "https://live.example.com",
        secret_handle,
        LeaseEpoch::initial(),
        PolicyEpoch::initial(),
        CapabilityEpoch::initial(),
    )
    .unwrap()
    .with_extra_headers(headers);

    assert!(matches!(
        result,
        Err(LiveError::ForbiddenHeader { header }) if header == "authorization"
    ));
}

#[cfg(unix)]
#[test]
fn stream_recorder_load_confined_refuses_symlink_escape() {
    let temp = tempfile::tempdir().unwrap();
    let rec_dir = temp.path().join("recordings");
    std::fs::create_dir_all(&rec_dir).unwrap();
    let outside = temp.path().join("outside.ompcast");
    std::fs::write(
        &outside,
        "{\"ompcast\":1,\"cols\":80,\"rows\":24,\"title\":\"outside\",\"createdAt\":\"2026-12-26T00:00:00Z\"}\n",
    )
    .unwrap();
    let link = rec_dir.join("escape.ompcast");
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let err = StreamRecorder::load_confined(&rec_dir, "escape.ompcast", false).unwrap_err();
    assert!(matches!(err, LiveError::FsSafe(_)));
}

#[tokio::test]
async fn clip_uploader_blocks_ssrf_hosts_dns_rebinding_and_unpinned_brokers() {
    let secret = SecretHandleId::new("secret:clip-ssrf").unwrap();

    for blocked_url in [
        "https://127.0.0.1",
        "https://[::1]",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://100.64.0.1",
        "https://[fd00:ec2::254]",
        "https://[::ffff:127.0.0.1]",
        "https://[64:ff9b::127.0.0.1]",
        "https://[2002:7f00:0001::1]",
        "https://[2001:0:4136:e378:8000:63bf:5601:5601]",
        "https://localhost",
        "https://metadata.google.internal",
        "https://intranet",
    ] {
        let cfg_err = ClipUploadConfig::new(
            blocked_url,
            secret.clone(),
            LeaseEpoch::initial(),
            PolicyEpoch::initial(),
            CapabilityEpoch::initial(),
        )
        .unwrap_err();
        assert!(
            matches!(cfg_err, LiveError::SsrfBlocked { .. }),
            "expected SsrfBlocked for `{blocked_url}`, got {cfg_err:?}"
        );
        let ws_err = resolve_stream_host_ws_url(blocked_url, false).unwrap_err();
        assert!(
            matches!(ws_err, LiveError::SsrfBlocked { .. }),
            "expected WS SsrfBlocked for `{blocked_url}`, got {ws_err:?}"
        );
    }

    let raw_recording = concat!(
        r#"{"ompcast":1,"cols":80,"rows":2,"title":"demo","createdAt":"2026-12-26T00:00:00Z"}"#,
        "\n",
        r#"[0,{"t":"viewport","rows":["ok","ready"]}]"#,
        "\n"
    );

    // DNS rebinding to private/loopback/metadata/mismatched port fails closed even with
    // allow_loopback_http == true and never invokes the HTTP broker.
    let rebind_config = ClipUploadConfig::new_with_loopback_policy(
        "https://evil.example.com",
        secret.clone(),
        LeaseEpoch::initial(),
        PolicyEpoch::initial(),
        CapabilityEpoch::initial(),
        true,
    )
    .unwrap();
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    for bad_addr in [
        "127.0.0.1:443",
        "169.254.169.254:443",
        "10.0.0.1:443",
        "[::1]:443",
        "[fd00:ec2::254]:443",
        "93.184.216.34:8080",
    ] {
        let broker = Arc::new(RecordingBroker::new(HttpBrokerResponse {
            status: 201,
            headers: std::collections::BTreeMap::new(),
            body: br#"{"id":"x","url":"https://evil.example.com/c/x"}"#.to_vec(),
            final_url: "https://evil.example.com/api/clips".to_owned(),
            redirect_count: 0,
        }));
        let dns = Arc::new(StaticDnsResolver::single(
            "evil.example.com",
            443,
            vec![bad_addr.parse::<SocketAddr>().unwrap()],
        ));
        let uploader = ClipUploader::new(broker.clone(), redactor.clone()).with_dns_resolver(dns);
        let err = uploader
            .upload(
                &rebind_config,
                &ClipUploadRequest {
                    recording_ndjson: raw_recording.to_owned(),
                    title: None,
                    description: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, LiveError::SsrfBlocked { .. }),
            "expected SsrfBlocked for DNS answer `{bad_addr}`, got {err:?}"
        );
        assert_eq!(broker.take_requests().len(), 0);
        assert_eq!(broker.unpinned_call_count(), 0);
    }

    // Unpinned-only broker fails closed with SdkError::CapabilityDenied and zero unpinned calls.
    let unpinned_broker = Arc::new(UnpinnedOnlyBroker::new());
    let public_cfg = ClipUploadConfig::new(
        "https://live.example.com",
        secret,
        LeaseEpoch::initial(),
        PolicyEpoch::initial(),
        CapabilityEpoch::initial(),
    )
    .unwrap();
    let uploader = ClipUploader::new(unpinned_broker.clone(), redactor)
        .with_dns_resolver(public_dns_resolver("live.example.com", 443));
    let err = uploader
        .upload(
            &public_cfg,
            &ClipUploadRequest {
                recording_ndjson: raw_recording.to_owned(),
                title: None,
                description: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, LiveError::Sdk(SdkError::CapabilityDenied(_))));
    assert_eq!(unpinned_broker.unpinned_call_count(), 0);
}

#[test]
fn terminal_sanitization_strips_osc66_osc8_osc52_and_bidi_across_encoder_mux_and_player() {
    // OSC 66 visible payload strips nested escapes, controls, and bidi overrides.
    assert_eq!(
        normalize_stream_row("\x1b]66;s=2;\x1b[2J\x1b[31mFAKE\r\x08\u{202e}\x07"),
        "FAKE"
    );
    // OSC 8 must be properly terminated, control-free, credential-free, and safe-scheme only.
    assert_eq!(normalize_stream_row("\x1b]8;;https://example.com"), "");
    assert_eq!(
        normalize_stream_row("\x1b]8;;javascript:alert(1)\x1b\\click\x1b]8;;\x1b\\"),
        "click\x1b]8;;\x1b\\"
    );
    assert_eq!(
        normalize_stream_row("\x1b]8;;file:///etc/passwd\x07click\x1b]8;;\x07"),
        "click\x1b]8;;\x07"
    );
    assert_eq!(
        normalize_stream_row("\x1b]8;;https://user:pass@example.com\x1b\\link"),
        "link"
    );
    assert_eq!(
        normalize_stream_row("\x1b]8;;https://example.com\r\x1b\\link"),
        "link"
    );
    assert_eq!(
        normalize_stream_row("\x1b]8;;mailto:ops@example.com\x1b\\mail\x1b]8;;\x1b\\"),
        "\x1b]8;;mailto:ops@example.com\x1b\\mail\x1b]8;;\x1b\\"
    );

    // StreamMuxHost normalizes untrusted local peer frames and server metadata/chat frames.
    let redactor = StreamRedactor::with_builtin_rules().unwrap();
    let mut host = StreamMuxHost::new("Demo\x1b]52;c;YWJj\x07", redactor).unwrap();
    assert_eq!(host.title(), "Demo");

    let hello = serde_json::to_vec(&StreamSessionFrame::Hello {
        proto: STREAM_LOCAL_PROTO,
        session_id: "sess-1".to_owned(),
        title: "pane\x1b[2J\u{202e}".to_owned(),
        cols: 40,
        rows: 2,
    })
    .unwrap();
    let attach = host.ingest_local_line(1, &hello).unwrap();
    assert!(matches!(
        attach.console_events.first(),
        Some(StreamConsoleEvent::PaneAttached { title, .. }) if title == "pane"
    ));

    let hostile_vp = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec![
            "\x1b]52;c;ZGF0YQ==\x07\x1b[2Jhello".to_owned(),
            "\x1b[32mgreen\x1b[0m\u{202e}".to_owned(),
        ],
    })
    .unwrap();
    host.ingest_local_line(1, &hostile_vp).unwrap();
    let screen = host.pane_screen(1).unwrap();
    assert_eq!(screen.viewport[0], "hello");
    assert_eq!(screen.viewport[1], "\x1b[32mgreen\x1b[0m");

    let welcome = host.handle_server_frame(StreamServerToHost::Welcome {
        proto: STREAM_WIRE_PROTO,
        channel: "ch\x1b[31m\x1b]52;c;QQ==\x07".to_owned(),
        url: "https://live.example.com/ch\x1b[2J".to_owned(),
        user: "dev\u{202e}\nroot".to_owned(),
    });
    assert!(matches!(
        welcome.console_events.first(),
        Some(StreamConsoleEvent::Link {
            channel: Some(ch),
            detail: Some(url),
            user: Some(user),
            ..
        }) if !ch.contains('\x1b') && !url.contains('\x1b') && !user.contains('\u{202e}') && !user.contains('\n')
    ));

    let chat = host.handle_server_frame(StreamServerToHost::Chat {
        msg: StreamChatMessage {
            ts: 1,
            name: format!("\x1b[31m{}\x1b]52;c;QQ==\x07", "A".repeat(100)),
            text: "hi\x1b[2J sk-proj-secret123456".to_owned(),
        },
    });
    match chat.console_events.first() {
        Some(StreamConsoleEvent::Chat { msg }) => {
            assert!(!msg.name.contains('\x1b'));
            assert!(msg.name.chars().count() <= 64);
            assert!(!msg.text.contains('\x1b'));
            assert!(!msg.text.contains("sk-proj-secret123456"));
        }
        other => panic!("expected sanitized chat event, got {other:?}"),
    }

    let server_err = host.handle_server_frame(StreamServerToHost::Error {
        message: "\x1b]52;c;QQ==\x07Bearer raw_secret_999".to_owned(),
    });
    match server_err.console_events.first() {
        Some(StreamConsoleEvent::Error { message }) => {
            assert!(!message.contains('\x1b'));
            assert!(!message.contains("raw_secret_999"));
        }
        other => panic!("expected sanitized error event, got {other:?}"),
    }

    // StreamPlayer strips hostile OSC 52 and non-SGR CSI when rendering untrusted .ompcast files.
    let hostile_recording = parse_recording(concat!(
        r#"{"ompcast":1,"cols":40,"rows":2,"title":"t","createdAt":"2026-12-26T00:00:00Z"}"#,
        "\n",
        r#"[0,{"t":"viewport","rows":["\u001b]52;c;SGVsbG8=\u0007\u001b[99;1Hsafe","\u001b[31mred\u001b[0m"]}]"#,
        "\n"
    ))
    .unwrap();
    let mut player = StreamPlayer::new(hostile_recording, PlaybackOptions::default()).unwrap();
    let rendered = player.step_next(40, 2).unwrap().unwrap();
    assert!(!rendered.ansi_output.contains("\x1b]52;"));
    assert!(!rendered.ansi_output.contains("\x1b[99;1H"));
    assert!(rendered.ansi_output.contains("safe"));
    assert!(rendered.ansi_output.contains("\x1b[31mred\x1b[0m"));
}

#[test]
fn stream_redactor_encoder_mux_and_recorder_redact_multiline_and_cross_row_pem_keys() {
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    // Multi-line complete and unterminated PEM blocks in redact_row.
    let complete_pem = "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretbody1234\n-----END RSA PRIVATE KEY-----\nsuffix";
    let redacted_complete = redactor.redact_row(complete_pem);
    assert!(!redacted_complete.contains("MIIEpAIBAAKCAQEAsecretbody1234"));
    assert!(redacted_complete.contains("prefix"));
    assert!(redacted_complete.contains("suffix"));

    let unterminated_pem =
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASsecretbody999";
    let redacted_unterminated = redactor.redact_row(unterminated_pem);
    assert!(!redacted_unterminated.contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAASsecretbody999"));
    assert!(redacted_unterminated.contains(REDACTION_PLACEHOLDER));

    // PaintEncoder tracks PEM state from History into Viewport across consecutive rows.
    let mut encoder = PaintEncoder::new(80, 3, redactor.clone()).unwrap();
    encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 3,
            history: vec!["-----BEGIN PRIVATE KEY-----".to_owned()],
            viewport: vec![
                "MIIEpAIBAAKCAQEAviewportsecret111".to_owned(),
                "-----END PRIVATE KEY-----".to_owned(),
                "prompt$ ready".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let frames = encoder.drain(true);
    match &frames[1] {
        StreamFrame::Viewport { rows } => {
            assert!(!rows[0].contains("MIIEpAIBAAKCAQEAviewportsecret111"));
            assert_eq!(rows[0], REDACTION_PLACEHOLDER);
            assert_eq!(rows[1], REDACTION_PLACEHOLDER);
            assert_eq!(rows[2], "prompt$ ready");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // StreamMuxHost redacts multi-row PEM bodies without corrupting clean top rows on repaint.
    let mut host = StreamMuxHost::new("PEM test", redactor.clone()).unwrap();
    let hello = serde_json::to_vec(&StreamSessionFrame::Hello {
        proto: STREAM_LOCAL_PROTO,
        session_id: "sess-pem".to_owned(),
        title: "pem".to_owned(),
        cols: 80,
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &hello).unwrap();

    let vp1 = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec![
            "safe top".to_owned(),
            "-----BEGIN EC PRIVATE KEY-----".to_owned(),
            "MHcCAQEEIsecretPemBodyLine1".to_owned(),
            "MHcCAQEEIsecretPemBodyLine2".to_owned(),
        ],
    })
    .unwrap();
    host.ingest_local_line(1, &vp1).unwrap();
    let screen1 = host.pane_screen(1).unwrap();
    assert_eq!(screen1.viewport[0], "safe top");
    assert!(!screen1.viewport[2].contains("MHcCAQEEIsecretPemBodyLine1"));
    assert!(!screen1.viewport[3].contains("MHcCAQEEIsecretPemBodyLine2"));

    let vp2 = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec![
            "safe top".to_owned(),
            "-----BEGIN EC PRIVATE KEY-----".to_owned(),
            "MHcCAQEEIsecretPemBodyLine1".to_owned(),
            "-----END EC PRIVATE KEY-----".to_owned(),
        ],
    })
    .unwrap();
    host.ingest_local_line(1, &vp2).unwrap();
    let screen2 = host.pane_screen(1).unwrap();
    assert_eq!(screen2.viewport[0], "safe top");
    assert!(!screen2.viewport[2].contains("MHcCAQEEIsecretPemBodyLine1"));

    // Recording::redact_with strips cross-frame PEM bodies and hostile escapes in headers/rows.
    let raw_rec = parse_recording(concat!(
        r#"{"ompcast":1,"cols":80,"rows":2,"title":"key\u001b]52;c;QQ==\u0007","createdAt":"2026-12-26T00:00:00Z"}"#,
        "\n",
        r#"[0,{"t":"history","rows":["-----BEGIN PRIVATE KEY-----"]}]"#,
        "\n",
        r#"[10,{"t":"viewport","rows":["MIIEcrossFrameBodySecret","-----END PRIVATE KEY-----"]}]"#,
        "\n"
    ))
    .unwrap();
    let scrubbed = raw_rec.redact_with(&redactor);
    assert_eq!(scrubbed.header.title, "key");
    let ndjson = scrubbed.to_ndjson().unwrap();
    assert!(!ndjson.contains("MIIEcrossFrameBodySecret"));
    assert!(!ndjson.contains("BEGIN PRIVATE KEY"));
}

#[test]
fn paint_encoder_and_recorder_preserve_open_pem_state_across_evicted_scrollback_rows() {
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    // Case 1: Single >STREAM_HISTORY_LIMIT push evicts BEGIN PRIVATE KEY; surviving history
    // body rows and viewport rows until END PRIVATE KEY must remain redacted.
    let mut encoder = PaintEncoder::new(80, 3, redactor.clone()).unwrap();
    let total_history = STREAM_HISTORY_LIMIT + 12;
    let mut overflow_history = Vec::with_capacity(total_history);
    overflow_history.push("safe header before key".to_owned());
    overflow_history.push("-----BEGIN RSA PRIVATE KEY-----".to_owned());
    for idx in 2..total_history {
        overflow_history.push(format!("MIIEpAIBAAKCAQEAevictedSplitKeyBodyRow{idx}"));
    }

    encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 3,
            history: overflow_history,
            viewport: vec![
                "MIIEpAIBAAKCAQEAviewportTailBodyRow".to_owned(),
                "-----END RSA PRIVATE KEY-----".to_owned(),
                "prompt$ clean after key".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();

    let frames = encoder.drain(true);
    assert_eq!(frames.len(), 2);
    match &frames[0] {
        StreamFrame::History { rows } => {
            assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
            assert_eq!(rows[0], "… (13 rows skipped)");
            for row in &rows[1..] {
                assert!(!row.contains("evictedSplitKeyBodyRow"));
                assert_eq!(row, REDACTION_PLACEHOLDER);
            }
        }
        other => panic!("expected history frame, got {other:?}"),
    }
    match &frames[1] {
        StreamFrame::Viewport { rows } => {
            assert_eq!(rows[0], REDACTION_PLACEHOLDER);
            assert_eq!(rows[1], REDACTION_PLACEHOLDER);
            assert_eq!(rows[2], "prompt$ clean after key");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // Case 2: Multi-push accumulation before drain evicts an OSC66-wrapped BEGIN line pushed in
    // an earlier paint; surviving rows across both pushes and viewport stay redacted.
    let mut multi_encoder = PaintEncoder::new(80, 3, redactor.clone()).unwrap();
    let mut first_history = Vec::with_capacity(1_500);
    first_history.push("\x1b]66;s=2;-----BEGIN EC PRIVATE KEY-----\x07".to_owned());
    for idx in 1..1_500 {
        first_history.push(format!("MHcCAQEEImultiPushBodySecret{idx}"));
    }
    multi_encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 3,
            history: first_history,
            viewport: vec!["MHcCAQEEIintermediateViewport".to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();

    let mut second_history = Vec::with_capacity(1_000);
    for idx in 0..1_000 {
        second_history.push(format!("MHcCAQEEImultiPushTailSecret{idx}"));
    }
    multi_encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 3,
            history: second_history,
            viewport: vec![
                "MHcCAQEEImultiPushViewportSecret".to_owned(),
                "-----END EC PRIVATE KEY-----".to_owned(),
                "after-multi-push".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();

    let multi_frames = multi_encoder.drain(true);
    assert_eq!(multi_frames.len(), 2);
    match &multi_frames[0] {
        StreamFrame::History { rows } => {
            assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
            assert_eq!(rows[0], "… (501 rows skipped)");
            for row in &rows[1..] {
                assert!(!row.contains("multiPushBodySecret"));
                assert!(!row.contains("multiPushTailSecret"));
                assert_eq!(row, REDACTION_PLACEHOLDER);
            }
        }
        other => panic!("expected history frame, got {other:?}"),
    }
    match &multi_frames[1] {
        StreamFrame::Viewport { rows } => {
            assert_eq!(rows[0], REDACTION_PLACEHOLDER);
            assert_eq!(rows[1], REDACTION_PLACEHOLDER);
            assert_eq!(rows[2], "after-multi-push");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // Case 3: reset=true followed by >STREAM_HISTORY_LIMIT post-reset history whose evicted
    // prefix opens a PEM block must not lose post-reset PEM state when drain emits Reset.
    let mut reset_encoder = PaintEncoder::new(80, 3, redactor.clone()).unwrap();
    let mut reset_history = Vec::with_capacity(STREAM_HISTORY_LIMIT + 5);
    reset_history.push("-----BEGIN PRIVATE KEY-----".to_owned());
    for idx in 1..(STREAM_HISTORY_LIMIT + 5) {
        reset_history.push(format!("MIIEpostResetHistorySecret{idx}"));
    }
    reset_encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 3,
            history: reset_history,
            viewport: vec![
                "MIIEpostResetViewportSecret".to_owned(),
                "-----END PRIVATE KEY-----".to_owned(),
                "post-reset-clean".to_owned(),
            ],
            reset: true,
            alt: false,
        })
        .unwrap();
    let reset_frames = reset_encoder.drain(true);
    assert_eq!(reset_frames.len(), 3);
    assert_eq!(reset_frames[0], StreamFrame::Reset);
    match &reset_frames[1] {
        StreamFrame::History { rows } => {
            assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
            for row in &rows[1..] {
                assert!(!row.contains("postResetHistorySecret"));
                assert_eq!(row, REDACTION_PLACEHOLDER);
            }
        }
        other => panic!("expected history frame, got {other:?}"),
    }
    match &reset_frames[2] {
        StreamFrame::Viewport { rows } => {
            assert_eq!(rows[0], REDACTION_PLACEHOLDER);
            assert_eq!(rows[1], REDACTION_PLACEHOLDER);
            assert_eq!(rows[2], "post-reset-clean");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // Case 4: Evicted END PRIVATE KEY closes an already-open PEM block so subsequent normal
    // rows are not falsely redacted.
    let mut close_encoder = PaintEncoder::new(80, 2, redactor.clone()).unwrap();
    close_encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 2,
            history: vec!["-----BEGIN PRIVATE KEY-----".to_owned()],
            viewport: vec!["MIIEopenBodyRow".to_owned(), "MIIEopenBodyRow2".to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();
    let open_frames = close_encoder.drain(true);
    assert!(matches!(
        &open_frames[1],
        StreamFrame::Viewport { rows } if rows[0] == REDACTION_PLACEHOLDER && rows[1] == REDACTION_PLACEHOLDER
    ));

    let mut closing_history = Vec::with_capacity(STREAM_HISTORY_LIMIT + 5);
    closing_history.push("-----END PRIVATE KEY-----".to_owned());
    for idx in 1..(STREAM_HISTORY_LIMIT + 5) {
        closing_history.push(format!("clean-after-evicted-end-{idx}"));
    }
    close_encoder
        .push(PresentedFrame {
            columns: 80,
            rows: 2,
            history: closing_history,
            viewport: vec![
                "clean-viewport-after-evicted-end".to_owned(),
                "ready".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let closed_frames = close_encoder.drain(true);
    match &closed_frames[0] {
        StreamFrame::History { rows } => {
            assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
            assert_eq!(rows[1], "clean-after-evicted-end-6");
            assert_eq!(
                rows[STREAM_HISTORY_LIMIT - 1],
                "clean-after-evicted-end-2004"
            );
        }
        other => panic!("expected history frame, got {other:?}"),
    }
    match &closed_frames[1] {
        StreamFrame::Viewport { rows } => {
            assert_eq!(rows[0], "clean-viewport-after-evicted-end");
            assert_eq!(rows[1], "ready");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // Case 5: StreamRecorder persists zero leaked base64 body lines to .ompcast on disk when
    // scrollback eviction drops BEGIN OPENSSH PRIVATE KEY.
    let temp = tempfile::tempdir().unwrap();
    let rec_dir = temp.path().join("pem-evict");
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let mut recorder = StreamRecorder::start_with_clock(
        RecordingStartOptions {
            recordings_dir: rec_dir,
            relative_filename: "evicted-pem.ompcast".to_owned(),
            cols: 80,
            rows: 3,
            title: "pem eviction".to_owned(),
            created_at: "2026-12-28T00:00:00Z".to_owned(),
            redactor,
        },
        clock,
    )
    .unwrap();

    let mut disk_history = Vec::with_capacity(STREAM_HISTORY_LIMIT + 10);
    disk_history.push("-----BEGIN OPENSSH PRIVATE KEY-----".to_owned());
    for idx in 1..(STREAM_HISTORY_LIMIT + 10) {
        disk_history.push(format!("b3BlbnNzaC1rZXktdjEsecretDiskBody{idx}"));
    }
    recorder
        .record_paint(PresentedFrame {
            columns: 80,
            rows: 3,
            history: disk_history,
            viewport: vec![
                "b3BlbnNzaC1rZXktdjEsecretDiskViewport".to_owned(),
                "-----END OPENSSH PRIVATE KEY-----".to_owned(),
                "disk-clean-row".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let path = recorder.path().to_path_buf();
    recorder.finish().unwrap();

    let raw_on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(!raw_on_disk.contains("secretDiskBody"));
    assert!(!raw_on_disk.contains("secretDiskViewport"));
    assert!(!raw_on_disk.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(raw_on_disk.contains(REDACTION_PLACEHOLDER));
    assert!(raw_on_disk.contains("disk-clean-row"));
}

#[test]
fn paint_encoder_and_redactor_scrub_osc8_hyperlink_secrets_in_query_fragment_mailto_and_params() {
    let registered_literal = "oms-osc8-registered-literal-secret-99";
    let redactor = StreamRedactor::new(StreamRedactorConfig {
        literal_secrets: vec![registered_literal.to_owned()],
        extra_patterns: vec![r"OSC8CUST-[0-9]{6}".to_owned()],
    })
    .unwrap();

    let secret_cases: &[(&str, &str, &str, bool)] = &[
        // (row, forbidden_secret_needle, expected_visible_label, caught_by_builtin_normalize)
        (
            "\x1b]8;;https://app.example.com/auth?token=query_secret_token_999\x1b\\open-query\x1b]8;;\x1b\\",
            "query_secret_token_999",
            "open-query",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/cb?page=2&api_key=sk-proj-query-key-123456\x1b\\open-second-param\x1b]8;;\x1b\\",
            "sk-proj-query-key-123456",
            "open-second-param",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/s?jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.query_jwt_sig_123\x1b\\open-qjwt\x1b]8;;\x1b\\",
            "query_jwt_sig_123",
            "open-qjwt",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/s?note=Bearer%20query_bearer_secret_888\x1b\\open-qbearer\x1b]8;;\x1b\\",
            "query_bearer_secret_888",
            "open-qbearer",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/s?ref=oms-osc8-registered-literal-secret-99\x1b\\open-qlit\x1b]8;;\x1b\\",
            registered_literal,
            "open-qlit",
            false,
        ),
        (
            "\x1b]8;;https://app.example.com/s?id=OSC8CUST-654321\x1b\\open-qregex\x1b]8;;\x1b\\",
            "OSC8CUST-654321",
            "open-qregex",
            false,
        ),
        (
            "\x1b]8;;https://app.example.com/cb#access_token=fragment_oauth_secret_777&token_type=bearer\x1b\\open-foauth\x1b]8;;\x1b\\",
            "fragment_oauth_secret_777",
            "open-foauth",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/cb#eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MiJ9.frag_jwt_sig_456\x1b\\open-fjwt\x1b]8;;\x1b\\",
            "frag_jwt_sig_456",
            "open-fjwt",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/cb#sk-live-fragment-key-654321\x1b\\open-fkey\x1b]8;;\x1b\\",
            "sk-live-fragment-key-654321",
            "open-fkey",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/cb#oms-osc8-registered-literal-secret-99\x1b\\open-flit\x1b]8;;\x1b\\",
            registered_literal,
            "open-flit",
            false,
        ),
        (
            "\x1b]8;;mailto:ops@example.com?subject=Auth&body=Bearer%20mailto_bearer_secret_555\x1b\\mail-bearer\x1b]8;;\x1b\\",
            "mailto_bearer_secret_555",
            "mail-bearer",
            true,
        ),
        (
            "\x1b]8;;mailto:ops@example.com?subject=Key&body=api_key%3Dmailto_assigned_secret_444\x1b\\mail-assign\x1b]8;;\x1b\\",
            "mailto_assigned_secret_444",
            "mail-assign",
            true,
        ),
        (
            "\x1b]8;;mailto:ops@example.com?body=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MyJ9.mailto_jwt_sig_789\x1b\\mail-jwt\x1b]8;;\x1b\\",
            "mailto_jwt_sig_789",
            "mail-jwt",
            true,
        ),
        (
            "\x1b]8;;mailto:sk-ant-mailto-secret-321@example.com\x1b\\mail-addr\x1b]8;;\x1b\\",
            "sk-ant-mailto-secret-321",
            "mail-addr",
            true,
        ),
        (
            "\x1b]8;;mailto:ops@example.com?body=oms-osc8-registered-literal-secret-99\x1b\\mail-lit\x1b]8;;\x1b\\",
            registered_literal,
            "mail-lit",
            false,
        ),
        (
            "\x1b]8;id=sk-live-param-secret-111;https://example.com\x1b\\param-link\x1b]8;;\x1b\\",
            "sk-live-param-secret-111",
            "param-link",
            true,
        ),
        (
            "\x1bPtmux;\x1b\x1b]8;;https://app.example.com/?token=tmux_osc8_secret_222\x1b\x1b\\tmux-link\x1b\x1b]8;;\x1b\x1b\\\x1b\\",
            "tmux_osc8_secret_222",
            "tmux-link",
            true,
        ),
        (
            "\x1b]8;;https://app.example.com/?token=bel_osc8_secret_333\x07bel-link\x1b]8;;\x07",
            "bel_osc8_secret_333",
            "bel-link",
            true,
        ),
    ];

    let benign_https =
        "\x1b]8;;https://example.com/docs?page=2&lang=en#install\x1b\\docs\x1b]8;;\x1b\\";
    let benign_mailto =
        "\x1b]8;id=doc-1;mailto:ops@example.com?subject=Hello%20Team\x1b\\email\x1b]8;;\x1b\\";
    let mixed_row = format!(
        "{benign_https} and \x1b]8;;https://app.example.com/?token=mixed_row_secret_101\x1b\\secret-label\x1b]8;;\x1b\\"
    );

    // 1. PaintEncoder scrubs every secret OSC 8 URI across both History and Viewport while
    // preserving benign OSC 8 links.
    let mut viewport_rows: Vec<String> = secret_cases
        .iter()
        .map(|(row, _, _, _)| (*row).to_owned())
        .collect();
    viewport_rows.push(benign_https.to_owned());
    viewport_rows.push(benign_mailto.to_owned());
    viewport_rows.push(mixed_row.clone());

    let row_count = u16::try_from(viewport_rows.len()).unwrap();
    let mut encoder = PaintEncoder::new(120, row_count, redactor.clone()).unwrap();
    encoder
        .push(PresentedFrame {
            columns: 120,
            rows: row_count,
            history: secret_cases
                .iter()
                .map(|(row, _, _, _)| (*row).to_owned())
                .collect(),
            viewport: viewport_rows.clone(),
            reset: false,
            alt: false,
        })
        .unwrap();

    let frames = encoder.drain(true);
    assert_eq!(frames.len(), 2);
    for frame in &frames {
        let rows = match frame {
            StreamFrame::History { rows } | StreamFrame::Viewport { rows } => rows,
            other => panic!("unexpected frame {other:?}"),
        };
        for (idx, (_, secret_needle, label, _)) in secret_cases.iter().enumerate() {
            let output_row = &rows[idx];
            assert!(
                !output_row.contains(secret_needle),
                "leaked `{secret_needle}` in encoded row `{output_row}`"
            );
            assert!(
                output_row.contains(label),
                "visible label `{label}` missing from encoded row `{output_row}`"
            );
        }
    }
    match &frames[1] {
        StreamFrame::Viewport { rows } => {
            let benign_start = secret_cases.len();
            assert_eq!(rows[benign_start], benign_https);
            assert_eq!(rows[benign_start + 1], benign_mailto);
            let encoded_mixed = &rows[benign_start + 2];
            assert!(encoded_mixed.contains(benign_https));
            assert!(encoded_mixed.contains("secret-label"));
            assert!(!encoded_mixed.contains("mixed_row_secret_101"));
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // 2. Direct StreamRedactor::redact_row and standalone normalize_stream_row checks.
    for &(row, secret_needle, label, builtin_caught) in secret_cases {
        let redacted = redactor.redact_row(row);
        assert!(
            !redacted.contains(secret_needle),
            "StreamRedactor::redact_row leaked `{secret_needle}` in `{redacted}`"
        );
        assert!(redacted.contains(label));
        if builtin_caught {
            let normalized = normalize_stream_row(row);
            assert!(
                !normalized.contains(secret_needle),
                "normalize_stream_row leaked `{secret_needle}` in `{normalized}`"
            );
            assert!(normalized.contains(label));
        }
    }
    assert_eq!(redactor.redact_row(benign_https), benign_https);
    assert_eq!(redactor.redact_row(benign_mailto), benign_mailto);
    assert_eq!(normalize_stream_row(benign_https), benign_https);
    assert_eq!(normalize_stream_row(benign_mailto), benign_mailto);

    // 3. StreamMuxHost and Recording::redact_with scrub OSC 8 secrets (including registered
    // literal secrets) from untrusted local frames and .ompcast files.
    let mut host = StreamMuxHost::new("OSC8 mux", redactor.clone()).unwrap();
    let hello = serde_json::to_vec(&StreamSessionFrame::Hello {
        proto: STREAM_LOCAL_PROTO,
        session_id: "sess-osc8".to_owned(),
        title: "osc8".to_owned(),
        cols: 120,
        rows: 3,
    })
    .unwrap();
    host.ingest_local_line(1, &hello).unwrap();
    let mux_vp = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec![
            "\x1b]8;;https://app.example.com/?token=mux_osc8_secret_900\x1b\\mux-query\x1b]8;;\x1b\\"
                .to_owned(),
            "\x1b]8;;mailto:ops@example.com?body=oms-osc8-registered-literal-secret-99\x1b\\mux-mail\x1b]8;;\x1b\\"
                .to_owned(),
            benign_https.to_owned(),
        ],
    })
    .unwrap();
    host.ingest_local_line(1, &mux_vp).unwrap();
    let mux_screen = host.pane_screen(1).unwrap();
    assert!(!mux_screen.viewport[0].contains("mux_osc8_secret_900"));
    assert!(mux_screen.viewport[0].contains("mux-query"));
    assert!(!mux_screen.viewport[1].contains(registered_literal));
    assert!(mux_screen.viewport[1].contains("mux-mail"));
    assert_eq!(mux_screen.viewport[2], benign_https);

    let raw_rec = parse_recording(concat!(
        r#"{"ompcast":1,"cols":120,"rows":2,"title":"osc8","createdAt":"2026-12-28T00:00:00Z"}"#,
        "\n",
        r#"[0,{"t":"viewport","rows":["\u001b]8;;https://app.example.com/#access_token=rec_frag_secret_700\u001b\\rec-frag\u001b]8;;\u001b\\","\u001b]8;;mailto:ops@example.com?body=oms-osc8-registered-literal-secret-99\u001b\\rec-mail\u001b]8;;\u001b\\"]}]"#,
        "\n"
    ))
    .unwrap();
    let scrubbed_rec = raw_rec.redact_with(&redactor);
    let scrubbed_ndjson = scrubbed_rec.to_ndjson().unwrap();
    assert!(!scrubbed_ndjson.contains("rec_frag_secret_700"));
    assert!(!scrubbed_ndjson.contains(registered_literal));
    assert!(scrubbed_ndjson.contains("rec-frag"));
    assert!(scrubbed_ndjson.contains("rec-mail"));
}

#[test]
fn paint_encoder_preserves_pem_state_across_kitty_iterm_and_sixel_image_rows() {
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    let image_pem_pairs: &[(&str, &str, &str)] = &[
        (
            "kitty-a-T",
            "\x1b_Ga=T,f=100;AAAA\x1b\\-----BEGIN RSA PRIVATE KEY-----",
            "\x1bP0;1q#0\x1b\\-----END RSA PRIVATE KEY-----",
        ),
        (
            "kitty-a-p-suffix",
            "-----BEGIN EC PRIVATE KEY-----\x1b_Ga=p,i=7\x1b\\",
            "\u{10eeee}-----END EC PRIVATE KEY-----",
        ),
        (
            "kitty-U-1",
            "\x1b_GU=1,i=1\x1b\\-----BEGIN PRIVATE KEY-----",
            "\x1b]1337;File=inline=1:AAAA\x07-----END PRIVATE KEY-----",
        ),
        (
            "kitty-placeholder-prefix",
            "\u{10eeee}-----BEGIN PRIVATE KEY-----",
            "\x1b]1337;File=inline=1:AAAA\x1b\\-----END PRIVATE KEY-----",
        ),
        (
            "kitty-placeholder-split",
            "-----BEGIN \u{10eeee}PRIVATE KEY-----",
            "-----END \x1bPq#0\x1b\\PRIVATE KEY-----",
        ),
        (
            "iterm-bel",
            "\x1b]1337;File=inline=1:AAAA\x07-----BEGIN OPENSSH PRIVATE KEY-----",
            "\x1b_Ga=p,i=2\x1b\\-----END OPENSSH PRIVATE KEY-----",
        ),
        (
            "iterm-st",
            "\x1b]1337;File=inline=1:AAAA\x1b\\-----BEGIN PRIVATE KEY-----",
            "\x1b_GU=1,i=2\x1b\\-----END PRIVATE KEY-----",
        ),
        (
            "sixel-prefix",
            "\x1bP0;1q#0\x1b\\-----BEGIN RSA PRIVATE KEY-----",
            "\x1bPtmux;\x1b\x1b_Ga=T,f=100;AAAA\x1b\x1b\\-----END RSA PRIVATE KEY-----\x1b\\",
        ),
        (
            "tmux-kitty-inner",
            "\x1bPtmux;\x1b\x1b_Ga=T,f=100;AAAA\x1b\x1b\\-----BEGIN PRIVATE KEY-----\x1b\\",
            "\x1bPtmux;\x1b\x1b]1337;File=inline=1:AAAA\x07\x1b\\-----END PRIVATE KEY-----",
        ),
        (
            "tmux-sixel-outer",
            "\x1bPtmux;\x1b\x1bP0;1q#0\x1b\x1b\\\x1b\\-----BEGIN PRIVATE KEY-----",
            "\x1bPtmux;\x1b\x1bP0;1q#0\x1b\x1b\\\x1b\\-----END PRIVATE KEY-----",
        ),
        (
            "osc66-with-kitty",
            "\x1b_Ga=T,f=100;AAAA\x1b\\\x1b]66;s=2;-----BEGIN PRIVATE KEY-----\x07",
            "\x1b_Ga=T,f=100;BBBB\x1b\\\x1b]66;s=2;-----END PRIVATE KEY-----\x07",
        ),
        (
            "osc66-with-placeholder",
            "\x1b]66;s=2;\u{10eeee}-----BEGIN PRIVATE KEY-----\x07",
            "\x1b]66;s=2;\u{10eeee}-----END PRIVATE KEY-----\x07",
        ),
        (
            "sgr-split-with-kitty",
            "\x1b_Ga=T,f=100;AAAA\x1b\\-----BEGIN \x1b[31mPRIVATE\x1b[0m KEY-----",
            "\x1b]1337;File=inline=1:AAAA\x07-----END \x1b[31mPRIVATE\x1b[0m KEY-----",
        ),
    ];

    for &(label, begin_row, end_row) in image_pem_pairs {
        // Non-vacuous check: standalone normalization collapses every tested row to `[image]`.
        assert_eq!(
            normalize_stream_row(begin_row),
            "[image]",
            "case `{label}` begin_row must carry an image placement"
        );
        assert_eq!(
            normalize_stream_row(end_row),
            "[image]",
            "case `{label}` end_row must carry an image placement"
        );

        // 1. Multi-row Viewport: image+BEGIN opens PEM, body & embedded image rows are redacted,
        // image+END closes PEM, trailing clean text survives, and benign image collapses to [image].
        let body_one = format!("MIIEpAIBAAKCAQEAviewportBodyOne_{label}");
        let body_two = format!("MIIEpAIBAAKCAQEAviewportBodyTwo_{label}");
        let clean_after = format!("prompt$ clean-after-{label}");
        let mut vp_encoder = PaintEncoder::new(100, 7, redactor.clone()).unwrap();
        vp_encoder
            .push(PresentedFrame {
                columns: 100,
                rows: 7,
                history: Vec::new(),
                viewport: vec![
                    begin_row.to_owned(),
                    body_one.clone(),
                    "\x1b]1337;File=inline=1:INLINE_INSIDE_PEM\x07".to_owned(),
                    body_two.clone(),
                    end_row.to_owned(),
                    clean_after.clone(),
                    "\x1b_Ga=T,f=100;BENIGN\x1b\\".to_owned(),
                ],
                reset: false,
                alt: false,
            })
            .unwrap();
        let vp_frames = vp_encoder.drain(true);
        assert_eq!(
            vp_frames.len(),
            1,
            "case `{label}` expected single viewport"
        );
        match &vp_frames[0] {
            StreamFrame::Viewport { rows } => {
                for (idx, row) in rows.iter().enumerate().take(5) {
                    assert_eq!(
                        row, REDACTION_PLACEHOLDER,
                        "case `{label}` row {idx} should be redacted, got `{row}`"
                    );
                }
                assert_eq!(rows[5], clean_after, "case `{label}` clean row after END");
                assert_eq!(rows[6], "[image]", "case `{label}` benign image after END");
            }
            other => panic!("case `{label}` expected viewport, got {other:?}"),
        }

        // 2. History -> Viewport transition: image+BEGIN in history seeds viewport PEM state.
        let hist_vp_body = format!("MIIEpAIBAAKCAQEAhistorySeededBody_{label}");
        let mut hist_encoder = PaintEncoder::new(100, 4, redactor.clone()).unwrap();
        hist_encoder
            .push(PresentedFrame {
                columns: 100,
                rows: 4,
                history: vec![begin_row.to_owned()],
                viewport: vec![
                    hist_vp_body.clone(),
                    end_row.to_owned(),
                    clean_after.clone(),
                    "\x1bP0;1q#0\x1b\\".to_owned(),
                ],
                reset: false,
                alt: false,
            })
            .unwrap();
        let hist_frames = hist_encoder.drain(true);
        assert_eq!(hist_frames.len(), 2, "case `{label}` expected history+vp");
        assert_eq!(
            hist_frames[0],
            StreamFrame::History {
                rows: vec![REDACTION_PLACEHOLDER.to_owned()],
            }
        );
        match &hist_frames[1] {
            StreamFrame::Viewport { rows } => {
                assert_eq!(rows[0], REDACTION_PLACEHOLDER);
                assert_eq!(rows[1], REDACTION_PLACEHOLDER);
                assert_eq!(rows[2], clean_after);
                assert_eq!(rows[3], "[image]");
            }
            other => panic!("case `{label}` expected viewport, got {other:?}"),
        }
    }

    // 3. Viewport repaint/row_cache check: image+BEGIN row must never be cached as clean `[image]`,
    // so subsequent repaints updating body rows stay redacted.
    let mut cache_encoder = PaintEncoder::new(100, 4, redactor.clone()).unwrap();
    let kitty_begin = "\x1b_Ga=T,f=100;AAAA\x1b\\-----BEGIN RSA PRIVATE KEY-----";
    cache_encoder
        .push(PresentedFrame {
            columns: 100,
            rows: 4,
            history: Vec::new(),
            viewport: vec![
                "safe header".to_owned(),
                kitty_begin.to_owned(),
                "MIIEpAIBAAKCAQEArepaintBodyFirst".to_owned(),
                "MIIEpAIBAAKCAQEArepaintBodySecond".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let first = cache_encoder.drain(true);
    assert_eq!(
        first,
        vec![StreamFrame::Viewport {
            rows: vec![
                "safe header".to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
            ],
        }]
    );

    cache_encoder
        .push(PresentedFrame {
            columns: 100,
            rows: 4,
            history: Vec::new(),
            viewport: vec![
                "safe header".to_owned(),
                kitty_begin.to_owned(),
                "MIIEpAIBAAKCAQEArepaintBodyFirst".to_owned(),
                "MIIEpAIBAAKCAQEArepaintBodyThird".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    // All redacted rows remain identical -> zero diff frames emitted and zero leak of BodyThird.
    assert_eq!(cache_encoder.drain(true), Vec::new());

    // 4. Image + END immediately followed by BEGIN on the same row keeps PEM state open.
    let mut reopen_encoder = PaintEncoder::new(100, 4, redactor).unwrap();
    reopen_encoder
        .push(PresentedFrame {
            columns: 100,
            rows: 4,
            history: vec![kitty_begin.to_owned()],
            viewport: vec![
                "MIIEpAIBAAKCAQEAkeyOneBody".to_owned(),
                "\x1b]1337;File=inline=1:REOPEN\x07-----END RSA PRIVATE KEY----- -----BEGIN EC PRIVATE KEY-----"
                    .to_owned(),
                "MHcCAQEEIkeyTwoBodyMustStayRedacted".to_owned(),
                "\x1bP0;1q#0\x1b\\-----END EC PRIVATE KEY-----".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let reopen_frames = reopen_encoder.drain(true);
    match &reopen_frames[1] {
        StreamFrame::Viewport { rows } => {
            assert_eq!(rows, &vec![REDACTION_PLACEHOLDER.to_owned(); 4]);
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }
}

#[test]
fn paint_encoder_and_recorder_preserve_image_pem_state_across_eviction_and_disk() {
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    // 1. Single over-cap (>STREAM_HISTORY_LIMIT) push evicting image+BEGIN across Kitty,
    // Kitty U+10EEEE, iTerm2, and Sixel preserves PEM state across surviving history & viewport.
    let eviction_cases: &[(&str, &str, &str)] = &[
        (
            "kitty-evict",
            "\x1b_Ga=T,f=100;AAAA\x1b\\-----BEGIN RSA PRIVATE KEY-----",
            "\x1bP0;1q#0\x1b\\-----END RSA PRIVATE KEY-----",
        ),
        (
            "placeholder-evict",
            "\u{10eeee}-----BEGIN PRIVATE KEY-----",
            "\x1b]1337;File=inline=1:END\x07-----END PRIVATE KEY-----",
        ),
        (
            "iterm-evict",
            "\x1b]1337;File=inline=1:AAAA\x07-----BEGIN EC PRIVATE KEY-----",
            "\x1b_Ga=p,i=9\x1b\\-----END EC PRIVATE KEY-----",
        ),
        (
            "sixel-evict",
            "\x1bP0;1q#0\x1b\\-----BEGIN OPENSSH PRIVATE KEY-----",
            "\u{10eeee}-----END OPENSSH PRIVATE KEY-----",
        ),
    ];

    for &(label, image_begin, image_end) in eviction_cases {
        let mut encoder = PaintEncoder::new(80, 4, redactor.clone()).unwrap();
        let total = STREAM_HISTORY_LIMIT + 12;
        let mut history = Vec::with_capacity(total);
        history.push("safe-prefix".to_owned());
        history.push(image_begin.to_owned());
        for idx in 2..total {
            history.push(format!("MIIEpAIBAAKCAQEAevictImgBody_{label}_{idx}"));
        }

        encoder
            .push(PresentedFrame {
                columns: 80,
                rows: 4,
                history,
                viewport: vec![
                    format!("MIIEpAIBAAKCAQEAevictImgViewport_{label}"),
                    image_end.to_owned(),
                    format!("clean-post-evict-{label}"),
                    "\x1b_Ga=T,f=100;OK\x1b\\".to_owned(),
                ],
                reset: false,
                alt: false,
            })
            .unwrap();

        let frames = encoder.drain(true);
        assert_eq!(frames.len(), 2, "case `{label}`");
        match &frames[0] {
            StreamFrame::History { rows } => {
                assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
                assert_eq!(rows[0], "… (13 rows skipped)");
                for row in &rows[1..] {
                    assert!(!row.contains("evictImgBody"));
                    assert_eq!(row, REDACTION_PLACEHOLDER);
                }
            }
            other => panic!("case `{label}` expected history, got {other:?}"),
        }
        match &frames[1] {
            StreamFrame::Viewport { rows } => {
                assert_eq!(rows[0], REDACTION_PLACEHOLDER);
                assert_eq!(rows[1], REDACTION_PLACEHOLDER);
                assert_eq!(rows[2], format!("clean-post-evict-{label}"));
                assert_eq!(rows[3], "[image]");
            }
            other => panic!("case `{label}` expected viewport, got {other:?}"),
        }
    }

    // 2. Multi-push accumulation before drain evicting an earlier iTerm2+BEGIN row.
    let mut multi = PaintEncoder::new(80, 3, redactor.clone()).unwrap();
    let mut push1 = Vec::with_capacity(1_500);
    push1.push("\x1b]1337;File=inline=1:MULTI\x07-----BEGIN EC PRIVATE KEY-----".to_owned());
    for idx in 1..1_500 {
        push1.push(format!("MHcCAQEEIimgMultiPushOne_{idx}"));
    }
    multi
        .push(PresentedFrame {
            columns: 80,
            rows: 3,
            history: push1,
            viewport: vec!["MHcCAQEEIimgMultiMid".to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();

    let mut push2 = Vec::with_capacity(1_000);
    for idx in 0..1_000 {
        push2.push(format!("MHcCAQEEIimgMultiPushTwo_{idx}"));
    }
    multi
        .push(PresentedFrame {
            columns: 80,
            rows: 3,
            history: push2,
            viewport: vec![
                "MHcCAQEEIimgMultiViewport".to_owned(),
                "\x1bP0;1q#0\x1b\\-----END EC PRIVATE KEY-----".to_owned(),
                "multi-clean".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let multi_frames = multi.drain(true);
    match &multi_frames[0] {
        StreamFrame::History { rows } => {
            assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
            assert_eq!(rows[0], "… (501 rows skipped)");
            for row in &rows[1..] {
                assert!(!row.contains("imgMultiPush"));
                assert_eq!(row, REDACTION_PLACEHOLDER);
            }
        }
        other => panic!("expected history frame, got {other:?}"),
    }
    match &multi_frames[1] {
        StreamFrame::Viewport { rows } => {
            assert_eq!(rows[0], REDACTION_PLACEHOLDER);
            assert_eq!(rows[1], REDACTION_PLACEHOLDER);
            assert_eq!(rows[2], "multi-clean");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // 3. Evicted image+END closes an already-open PEM block so surviving clean rows stay visible.
    let mut close_enc = PaintEncoder::new(80, 2, redactor.clone()).unwrap();
    close_enc
        .push(PresentedFrame {
            columns: 80,
            rows: 2,
            history: vec!["\x1b_Ga=T,f=100;OPEN\x1b\\-----BEGIN PRIVATE KEY-----".to_owned()],
            viewport: vec![
                "MIIEopenBeforeClose1".to_owned(),
                "MIIEopenBeforeClose2".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let open_batch = close_enc.drain(true);
    assert_eq!(
        open_batch[1],
        StreamFrame::Viewport {
            rows: vec![
                REDACTION_PLACEHOLDER.to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
            ],
        }
    );

    let mut close_hist = Vec::with_capacity(STREAM_HISTORY_LIMIT + 5);
    close_hist.push("\x1b]1337;File=inline=1:CLOSE\x07-----END PRIVATE KEY-----".to_owned());
    for idx in 1..(STREAM_HISTORY_LIMIT + 5) {
        close_hist.push(format!("clean-after-evicted-img-end-{idx}"));
    }
    close_enc
        .push(PresentedFrame {
            columns: 80,
            rows: 2,
            history: close_hist,
            viewport: vec!["viewport-after-evicted-img-end".to_owned(), "ok".to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();
    let closed_batch = close_enc.drain(true);
    match &closed_batch[0] {
        StreamFrame::History { rows } => {
            assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
            assert_eq!(rows[1], "clean-after-evicted-img-end-6");
        }
        other => panic!("expected history frame, got {other:?}"),
    }
    match &closed_batch[1] {
        StreamFrame::Viewport { rows } => {
            assert_eq!(rows[0], "viewport-after-evicted-img-end");
            assert_eq!(rows[1], "ok");
        }
        other => panic!("expected viewport frame, got {other:?}"),
    }

    // 4. On-disk .ompcast StreamRecorder regression covering multi-row Kitty, over-cap iTerm2
    // eviction, and Sixel history->viewport PEM blocks with zero leaked bytes on disk.
    let temp = tempfile::tempdir().unwrap();
    let rec_dir = temp.path().join("image-pem-disk");
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let mut recorder = StreamRecorder::start_with_clock(
        RecordingStartOptions {
            recordings_dir: rec_dir.clone(),
            relative_filename: "image-pem.ompcast".to_owned(),
            cols: 80,
            rows: 4,
            title: "image pem on disk".to_owned(),
            created_at: "2026-12-28T00:00:00Z".to_owned(),
            redactor,
        },
        clock.clone(),
    )
    .unwrap();

    // Paint 1: multi-row Kitty + BEGIN RSA PRIVATE KEY in viewport.
    recorder
        .record_paint(PresentedFrame {
            columns: 80,
            rows: 4,
            history: Vec::new(),
            viewport: vec![
                "\x1b_Ga=T,f=100;DISK1\x1b\\-----BEGIN RSA PRIVATE KEY-----".to_owned(),
                "MIIEpAIBAAKCAQEAdiskKittyBodySecret".to_owned(),
                "\x1bP0;1q#0\x1b\\-----END RSA PRIVATE KEY-----".to_owned(),
                "disk-clean-after-kitty".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();

    // Paint 2: over-cap (>STREAM_HISTORY_LIMIT) iTerm2 + BEGIN EC PRIVATE KEY evicted from history.
    clock.advance_ms(100);
    let mut disk_overcap = Vec::with_capacity(STREAM_HISTORY_LIMIT + 10);
    disk_overcap.push("\x1b]1337;File=inline=1:DISK2\x07-----BEGIN EC PRIVATE KEY-----".to_owned());
    for idx in 1..(STREAM_HISTORY_LIMIT + 10) {
        disk_overcap.push(format!("MHcCAQEEIdiskItermEvictedBody_{idx}"));
    }
    recorder
        .record_paint(PresentedFrame {
            columns: 80,
            rows: 4,
            history: disk_overcap,
            viewport: vec![
                "MHcCAQEEIdiskItermViewportBody".to_owned(),
                "\u{10eeee}-----END EC PRIVATE KEY-----".to_owned(),
                "disk-clean-after-iterm".to_owned(),
                "\x1b_Ga=T,f=100;SAFE\x1b\\".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();

    // Paint 3: Sixel + BEGIN OPENSSH PRIVATE KEY in history into viewport.
    clock.advance_ms(100);
    recorder
        .record_paint(PresentedFrame {
            columns: 80,
            rows: 4,
            history: vec!["\x1bP0;1q#0\x1b\\-----BEGIN OPENSSH PRIVATE KEY-----".to_owned()],
            viewport: vec![
                "b3BlbnNzaC1rZXktdjEdiskSixelBodySecret".to_owned(),
                "\x1b]1337;File=inline=1:END3\x1b\\-----END OPENSSH PRIVATE KEY-----".to_owned(),
                "disk-clean-after-sixel".to_owned(),
                "ready".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();

    let path = recorder.path().to_path_buf();
    let recording = recorder.finish().unwrap();
    private::check_private(&path).unwrap();

    let raw_on_disk = std::fs::read_to_string(&path).unwrap();
    for forbidden in [
        "diskKittyBodySecret",
        "diskItermEvictedBody",
        "diskItermViewportBody",
        "diskSixelBodySecret",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY",
        "END RSA PRIVATE KEY",
        "END EC PRIVATE KEY",
        "END OPENSSH PRIVATE KEY",
    ] {
        assert!(
            !raw_on_disk.contains(forbidden),
            "on-disk .ompcast leaked `{forbidden}`"
        );
    }
    assert!(raw_on_disk.contains(REDACTION_PLACEHOLDER));
    assert!(raw_on_disk.contains("disk-clean-after-kitty"));
    assert!(raw_on_disk.contains("disk-clean-after-iterm"));
    assert!(raw_on_disk.contains("disk-clean-after-sixel"));
    assert!(raw_on_disk.contains("[image]"));

    let reloaded = StreamRecorder::load_confined(&rec_dir, "image-pem.ompcast", false).unwrap();
    assert_eq!(reloaded, recording);
}

#[test]
fn stream_mux_host_and_recording_redact_with_preserve_pem_state_on_image_rows() {
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    // 1. StreamMuxHost: Kitty/iTerm2/Sixel/U+10EEEE + BEGIN/END across History, Viewport & Patch.
    let mut host = StreamMuxHost::new("Image PEM mux", redactor.clone()).unwrap();
    let hello = serde_json::to_vec(&StreamSessionFrame::Hello {
        proto: STREAM_LOCAL_PROTO,
        session_id: "sess-img-pem".to_owned(),
        title: "img-pem".to_owned(),
        cols: 80,
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &hello).unwrap();

    let history_frame = serde_json::to_vec(&StreamSessionFrame::History {
        rows: vec!["\x1b_Ga=T,f=100;MUX\x1b\\-----BEGIN RSA PRIVATE KEY-----".to_owned()],
    })
    .unwrap();
    host.ingest_local_line(1, &history_frame).unwrap();

    let vp = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec![
            "MIIEpAIBAAKCAQEAmuxKittySeededBody".to_owned(),
            "\x1b]1337;File=inline=1:MUXEND\x07-----END RSA PRIVATE KEY-----".to_owned(),
            "mux-clean-after-iterm-end".to_owned(),
            "\x1bP0;1q#0\x1b\\".to_owned(),
        ],
    })
    .unwrap();
    host.ingest_local_line(1, &vp).unwrap();
    let screen = host.pane_screen(1).unwrap();
    assert_eq!(screen.history, vec![REDACTION_PLACEHOLDER.to_owned()]);
    assert_eq!(screen.viewport[0], REDACTION_PLACEHOLDER);
    assert_eq!(screen.viewport[1], REDACTION_PLACEHOLDER);
    assert_eq!(screen.viewport[2], "mux-clean-after-iterm-end");
    assert_eq!(screen.viewport[3], "[image]");

    // Incremental Patch: row 0 opens PEM with Sixel+BEGIN, row 1 holds secret body, row 2 closes
    // with Kitty U+10EEEE+END, row 3 stays clean.
    let hist_close = serde_json::to_vec(&StreamSessionFrame::History {
        rows: vec!["\u{10eeee}-----END RSA PRIVATE KEY-----".to_owned()],
    })
    .unwrap();
    host.ingest_local_line(1, &hist_close).unwrap();

    let patch = serde_json::to_vec(&StreamSessionFrame::Patch {
        ops: vec![
            (
                0,
                "\x1bP0;1q#0\x1b\\-----BEGIN EC PRIVATE KEY-----".to_owned(),
            ),
            (1, "MHcCAQEEImuxPatchBodySecret".to_owned()),
            (2, "\u{10eeee}-----END EC PRIVATE KEY-----".to_owned()),
            (3, "mux-clean-after-patch-end".to_owned()),
        ],
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &patch).unwrap();
    let patched_screen = host.pane_screen(1).unwrap();
    assert_eq!(patched_screen.viewport[0], REDACTION_PLACEHOLDER);
    assert_eq!(patched_screen.viewport[1], REDACTION_PLACEHOLDER);
    assert_eq!(patched_screen.viewport[2], REDACTION_PLACEHOLDER);
    assert_eq!(patched_screen.viewport[3], "mux-clean-after-patch-end");

    let replay_json = serde_json::to_string(&host.replay_frames()).unwrap();
    assert!(!replay_json.contains("muxKittySeededBody"));
    assert!(!replay_json.contains("muxPatchBodySecret"));
    assert!(!replay_json.contains("BEGIN RSA PRIVATE KEY"));
    assert!(!replay_json.contains("BEGIN EC PRIVATE KEY"));

    // 2. Recording::redact_with (also enforces pre-upload ClipUploader redaction).
    let raw_rec = parse_recording(concat!(
        r#"{"ompcast":1,"cols":80,"rows":4,"title":"img-pem","createdAt":"2026-12-28T00:00:00Z"}"#,
        "\n",
        r#"[0,{"t":"history","rows":["\u001b_Ga=T,f=100;REC\u001b\\-----BEGIN PRIVATE KEY-----"]}]"#,
        "\n",
        r#"[10,{"t":"viewport","rows":["MIIErecKittyBodySecret","\u001b]1337;File=inline=1:REC\u0007-----END PRIVATE KEY-----","rec-clean-1","\u001bP0;1q#0\u001b\\"]}]"#,
        "\n",
        r#"[20,{"t":"history","rows":["\u001bP0;1q#0\u001b\\-----END PRIVATE KEY-----"]}]"#,
        "\n",
        r#"[30,{"t":"patch","ops":[[0,"\u001bP0;1q#0\u001b\\-----BEGIN OPENSSH PRIVATE KEY-----"],[1,"b3BlbnNzaC1rZXktdjErecPatchBodySecret"],[2,"\udbfb\udeee-----END OPENSSH PRIVATE KEY-----"],[3,"rec-clean-2"]],"rows":4}]"#,
        "\n"
    ))
    .unwrap();
    assert!(matches!(
        &raw_rec.events[3].frame,
        StreamFrame::Patch { ops, .. } if ops[2].1.contains('\u{10eeee}')
    ));
    let scrubbed = raw_rec.redact_with(&redactor);
    let ndjson = scrubbed.to_ndjson().unwrap();
    assert!(!ndjson.contains("MIIErecKittyBodySecret"));
    assert!(!ndjson.contains("recPatchBodySecret"));
    assert!(!ndjson.contains("BEGIN PRIVATE KEY"));
    assert!(!ndjson.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(ndjson.contains(REDACTION_PLACEHOLDER));
    assert!(ndjson.contains("rec-clean-1"));
    assert!(ndjson.contains("rec-clean-2"));
    assert!(ndjson.contains("[image]"));
}

#[test]
fn paint_encoder_handles_single_esc_utf8_doubled_esc_image_secrets_and_cache_transitions() {
    let registered_literal = "oms-img-registered-secret-42";
    let redactor = StreamRedactor::new(StreamRedactorConfig {
        literal_secrets: vec![registered_literal.to_owned()],
        extra_patterns: Vec::new(),
    })
    .unwrap();

    // 1. Single-ESC followed by multi-byte UTF-8 (U+10EEEE or box-drawing `│`) or doubled ESC
    // must never truncate mid-codepoint or swallow the second ESC.
    let tricky_cases: &[(&str, &str, &str, bool)] = &[
        (
            "esc-before-placeholder",
            "\x1b\u{10eeee}-----BEGIN PRIVATE KEY-----",
            "\x1b\u{10eeee}-----END PRIVATE KEY-----",
            true,
        ),
        (
            "esc-before-multibyte-box",
            "\x1b│-----BEGIN RSA PRIVATE KEY-----",
            "\x1b│-----END RSA PRIVATE KEY-----",
            false,
        ),
        (
            "doubled-esc-kitty",
            "\x1b\x1b_Ga=T,f=100;AAAA\x1b\\-----BEGIN EC PRIVATE KEY-----",
            "\x1b\x1b_Ga=T,f=100;END\x1b\\-----END EC PRIVATE KEY-----",
            true,
        ),
    ];

    for &(label, begin_row, end_row, expect_image) in tricky_cases {
        if expect_image {
            assert_eq!(
                normalize_stream_row(begin_row),
                "[image]",
                "case `{label}` must still recognize image placement"
            );
            assert_eq!(
                normalize_stream_row(end_row),
                "[image]",
                "case `{label}` end must still recognize image placement"
            );
        } else {
            assert!(
                normalize_stream_row(begin_row).contains("│-----BEGIN RSA PRIVATE KEY-----"),
                "case `{label}` must preserve multi-byte char and PEM marker"
            );
        }

        // Viewport + History eviction check for each tricky ESC sequence.
        let mut enc = PaintEncoder::new(100, 4, redactor.clone()).unwrap();
        enc.push(PresentedFrame {
            columns: 100,
            rows: 4,
            history: Vec::new(),
            viewport: vec![
                begin_row.to_owned(),
                format!("MIIEpAIBAAKCAQEAtrickyBody_{label}"),
                end_row.to_owned(),
                format!("clean-after-{label}"),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
        let expected_begin = if expect_image {
            REDACTION_PLACEHOLDER.to_owned()
        } else {
            format!("│{REDACTION_PLACEHOLDER}")
        };
        let frames = enc.drain(true);
        assert_eq!(
            frames,
            vec![StreamFrame::Viewport {
                rows: vec![
                    expected_begin,
                    REDACTION_PLACEHOLDER.to_owned(),
                    REDACTION_PLACEHOLDER.to_owned(),
                    format!("clean-after-{label}"),
                ],
            }],
            "case `{label}` viewport"
        );

        let mut evict_enc = PaintEncoder::new(100, 3, redactor.clone()).unwrap();
        let mut overcap = Vec::with_capacity(STREAM_HISTORY_LIMIT + 8);
        overcap.push(begin_row.to_owned());
        for idx in 1..(STREAM_HISTORY_LIMIT + 8) {
            overcap.push(format!("MIIEpAIBAAKCAQEAtrickyEvict_{label}_{idx}"));
        }
        evict_enc
            .push(PresentedFrame {
                columns: 100,
                rows: 3,
                history: overcap,
                viewport: vec![
                    format!("MIIEpAIBAAKCAQEAtrickyEvictVp_{label}"),
                    end_row.to_owned(),
                    format!("evict-clean-{label}"),
                ],
                reset: false,
                alt: false,
            })
            .unwrap();
        let evict_frames = evict_enc.drain(true);
        match &evict_frames[0] {
            StreamFrame::History { rows } => {
                assert_eq!(rows.len(), STREAM_HISTORY_LIMIT);
                for row in &rows[1..] {
                    assert_eq!(row, REDACTION_PLACEHOLDER, "case `{label}` evicted history");
                }
            }
            other => panic!("case `{label}` expected history, got {other:?}"),
        }
        assert_eq!(
            evict_frames[1],
            StreamFrame::Viewport {
                rows: vec![
                    REDACTION_PLACEHOLDER.to_owned(),
                    REDACTION_PLACEHOLDER.to_owned(),
                    format!("evict-clean-{label}"),
                ],
            },
            "case `{label}` evicted viewport"
        );
    }

    // Doubled ESC before a secret OSC 8 link must not leak the secret URI into visible output.
    let doubled_osc8 =
        "\x1b\x1b]8;;https://app.example.com/?token=doubled_esc_secret_999\x1b\\link\x1b]8;;\x1b\\";
    let normalized_osc8 = normalize_stream_row(doubled_osc8);
    assert!(!normalized_osc8.contains("doubled_esc_secret_999"));
    assert!(normalized_osc8.contains("link"));

    // 2. Image + non-PEM secrets on the same row emit REDACTION_PLACEHOLDER and do not leak or
    // leave PEM state open for subsequent clean rows.
    let mut secret_enc = PaintEncoder::new(100, 6, redactor.clone()).unwrap();
    secret_enc
        .push(PresentedFrame {
            columns: 100,
            rows: 6,
            history: Vec::new(),
            viewport: vec![
                "\x1b_Ga=T,f=100;IMG1\x1b\\key sk-live-img-secret-999999".to_owned(),
                "\x1b]1337;File=inline=1:IMG2\x07token ghp_imgSecretToken1234567890".to_owned(),
                "\x1bP0;1q#0\x1b\\Authorization: Bearer img_bearer_secret_888".to_owned(),
                format!("\u{10eeee}literal {registered_literal}"),
                "clean-after-image-secrets".to_owned(),
                "\x1b_Ga=T,f=100;BENIGN\x1b\\".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let secret_frames = secret_enc.drain(true);
    assert_eq!(
        secret_frames,
        vec![StreamFrame::Viewport {
            rows: vec![
                REDACTION_PLACEHOLDER.to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
                "clean-after-image-secrets".to_owned(),
                "[image]".to_owned(),
            ],
        }]
    );

    // 3. Single-row BEGIN + image + END emits REDACTION_PLACEHOLDER without leaving PEM open.
    let mut inline_pem_enc = PaintEncoder::new(120, 4, redactor.clone()).unwrap();
    inline_pem_enc
        .push(PresentedFrame {
            columns: 120,
            rows: 4,
            history: Vec::new(),
            viewport: vec![
                "-----BEGIN RSA PRIVATE KEY-----\x1b_Ga=T,f=100;MID\x1b\\MIIEinlineBody-----END RSA PRIVATE KEY-----"
                    .to_owned(),
                "\x1b]1337;File=inline=1:ONE\x07-----BEGIN EC PRIVATE KEY-----MHcBody-----END EC PRIVATE KEY-----"
                    .to_owned(),
                "clean-after-single-row-image-pem".to_owned(),
                "\x1bP0;1q#0\x1b\\".to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let inline_frames = inline_pem_enc.drain(true);
    assert_eq!(
        inline_frames,
        vec![StreamFrame::Viewport {
            rows: vec![
                REDACTION_PLACEHOLDER.to_owned(),
                REDACTION_PLACEHOLDER.to_owned(),
                "clean-after-single-row-image-pem".to_owned(),
                "[image]".to_owned(),
            ],
        }]
    );

    // 4. Repaint cache transition: clean image row cached as `[image]` on frame 1 must NEVER be
    // served from `row_cache` when a subsequent frame enters PEM (via history or viewport).
    let cached_img = "\x1b_Ga=T,f=100;CACHED_IMG\x1b\\";
    let mut cache_enc = PaintEncoder::new(100, 2, redactor).unwrap();
    cache_enc
        .push(PresentedFrame {
            columns: 100,
            rows: 2,
            history: Vec::new(),
            viewport: vec!["clean-header".to_owned(), cached_img.to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();
    assert_eq!(
        cache_enc.drain(true),
        vec![StreamFrame::Viewport {
            rows: vec!["clean-header".to_owned(), "[image]".to_owned()],
        }]
    );

    // Enter PEM via history -> cached_img must emit REDACTION_PLACEHOLDER, not stale `[image]`.
    cache_enc
        .push(PresentedFrame {
            columns: 100,
            rows: 2,
            history: vec!["\x1bP0;1q#0\x1b\\-----BEGIN PRIVATE KEY-----".to_owned()],
            viewport: vec!["clean-header".to_owned(), cached_img.to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();
    let hist_pem_frames = cache_enc.drain(true);
    assert_eq!(
        hist_pem_frames,
        vec![
            StreamFrame::History {
                rows: vec![REDACTION_PLACEHOLDER.to_owned()],
            },
            StreamFrame::Viewport {
                rows: vec![
                    REDACTION_PLACEHOLDER.to_owned(),
                    REDACTION_PLACEHOLDER.to_owned(),
                ],
            },
        ]
    );

    // Close history PEM, then enter PEM via viewport row 0 -> row 1 (cached_img) must still emit
    // REDACTION_PLACEHOLDER, not stale `[image]`.
    cache_enc
        .push(PresentedFrame {
            columns: 100,
            rows: 2,
            history: vec!["\u{10eeee}-----END PRIVATE KEY-----".to_owned()],
            viewport: vec![
                "\x1b]1337;File=inline=1:OPEN\x07-----BEGIN EC PRIVATE KEY-----".to_owned(),
                cached_img.to_owned(),
            ],
            reset: false,
            alt: false,
        })
        .unwrap();
    let vp_pem_frames = cache_enc.drain(true);
    assert_eq!(
        vp_pem_frames,
        vec![StreamFrame::History {
            rows: vec![REDACTION_PLACEHOLDER.to_owned()],
        }]
    );

    // Return to clean state -> cached_img renders as `[image]` again.
    cache_enc
        .push(PresentedFrame {
            columns: 100,
            rows: 2,
            history: Vec::new(),
            viewport: vec!["clean-header".to_owned(), cached_img.to_owned()],
            reset: false,
            alt: false,
        })
        .unwrap();
    assert_eq!(
        cache_enc.drain(true),
        vec![StreamFrame::Viewport {
            rows: vec!["clean-header".to_owned(), "[image]".to_owned()],
        }]
    );
}

#[test]
fn stream_mux_host_and_recording_redact_with_track_patch_pem_effects_across_history_sparse_ooo_and_resize()
 {
    let redactor = StreamRedactor::with_builtin_rules().unwrap();

    // 1. StreamMuxHost: History->Patch(row>=1), sparse Patch, out-of-order Patch, and Resize.
    let mut host = StreamMuxHost::new("Patch PEM effects", redactor.clone()).unwrap();
    let hello = serde_json::to_vec(&StreamSessionFrame::Hello {
        proto: STREAM_LOCAL_PROTO,
        session_id: "sess-patch-pem".to_owned(),
        title: "patch-pem".to_owned(),
        cols: 80,
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &hello).unwrap();

    // Seed clean 4-row viewport.
    let clean_vp = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec![
            "row0".to_owned(),
            "row1".to_owned(),
            "row2".to_owned(),
            "row3".to_owned(),
        ],
    })
    .unwrap();
    host.ingest_local_line(1, &clean_vp).unwrap();

    // Case A: History opens PEM with Kitty+BEGIN, then Patch touches row 1 (not row 0).
    let hist_open = serde_json::to_vec(&StreamSessionFrame::History {
        rows: vec!["\x1b_Ga=T,f=100;HIST\x1b\\-----BEGIN RSA PRIVATE KEY-----".to_owned()],
    })
    .unwrap();
    host.ingest_local_line(1, &hist_open).unwrap();

    let patch_after_hist = serde_json::to_vec(&StreamSessionFrame::Patch {
        ops: vec![(1, "MIIEpAIBAAKCAQEAhistPatchRow1Secret".to_owned())],
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &patch_after_hist).unwrap();
    assert_eq!(
        host.pane_screen(1).unwrap().viewport[1],
        REDACTION_PLACEHOLDER
    );

    // Close history PEM with iTerm2+END -> row 1 patch is clean again.
    let hist_close = serde_json::to_vec(&StreamSessionFrame::History {
        rows: vec!["\x1b]1337;File=inline=1:HEND\x07-----END RSA PRIVATE KEY-----".to_owned()],
    })
    .unwrap();
    host.ingest_local_line(1, &hist_close).unwrap();

    let patch_clean_again = serde_json::to_vec(&StreamSessionFrame::Patch {
        ops: vec![(1, "row1-clean-after-hist-end".to_owned())],
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &patch_clean_again).unwrap();
    assert_eq!(
        host.pane_screen(1).unwrap().viewport[1],
        "row1-clean-after-hist-end"
    );

    // Case B: Sparse Patch sets row 0 = Sixel+BEGIN and row 2 = body while leaving row 1 untouched.
    let sparse_patch = serde_json::to_vec(&StreamSessionFrame::Patch {
        ops: vec![
            (
                0,
                "\x1bP0;1q#0\x1b\\-----BEGIN EC PRIVATE KEY-----".to_owned(),
            ),
            (2, "MHcCAQEEIsparsePatchRow2Secret".to_owned()),
        ],
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &sparse_patch).unwrap();
    assert_eq!(
        host.pane_screen(1).unwrap().viewport[0],
        REDACTION_PLACEHOLDER
    );
    assert_eq!(
        host.pane_screen(1).unwrap().viewport[2],
        REDACTION_PLACEHOLDER
    );

    // Clear row 0 and check Case C: Out-of-order Patch ops [(3, clean), (1, body), (2, END), (0, BEGIN)].
    let ooo_patch = serde_json::to_vec(&StreamSessionFrame::Patch {
        ops: vec![
            (3, "ooo-clean-row3".to_owned()),
            (1, "b3BlbnNzaC1rZXktdjEoooPatchRow1Secret".to_owned()),
            (2, "\u{10eeee}-----END OPENSSH PRIVATE KEY-----".to_owned()),
            (
                0,
                "\x1b\u{10eeee}-----BEGIN OPENSSH PRIVATE KEY-----".to_owned(),
            ),
        ],
        rows: 4,
    })
    .unwrap();
    host.ingest_local_line(1, &ooo_patch).unwrap();
    let ooo_screen = host.pane_screen(1).unwrap();
    assert_eq!(ooo_screen.viewport[0], REDACTION_PLACEHOLDER);
    assert_eq!(ooo_screen.viewport[1], REDACTION_PLACEHOLDER);
    assert_eq!(ooo_screen.viewport[2], REDACTION_PLACEHOLDER);
    assert_eq!(ooo_screen.viewport[3], "ooo-clean-row3");

    // Case D: Resize shrinks away a PEM-opening row 3, then grows to 5 rows; patching row 4 must
    // not inherit stale Open effect from the truncated row 3.
    let vp_row3_open = serde_json::to_vec(&StreamSessionFrame::Viewport {
        rows: vec![
            "safe0".to_owned(),
            "safe1".to_owned(),
            "safe2".to_owned(),
            "\x1b_Ga=T,f=100;R3\x1b\\-----BEGIN PRIVATE KEY-----".to_owned(),
        ],
    })
    .unwrap();
    host.ingest_local_line(1, &vp_row3_open).unwrap();
    let shrink = serde_json::to_vec(&StreamSessionFrame::Resize { cols: 80, rows: 2 }).unwrap();
    host.ingest_local_line(1, &shrink).unwrap();
    let grow = serde_json::to_vec(&StreamSessionFrame::Resize { cols: 80, rows: 5 }).unwrap();
    host.ingest_local_line(1, &grow).unwrap();
    let patch_row4 = serde_json::to_vec(&StreamSessionFrame::Patch {
        ops: vec![(4, "clean-row4-after-resize".to_owned())],
        rows: 5,
    })
    .unwrap();
    host.ingest_local_line(1, &patch_row4).unwrap();
    assert_eq!(
        host.pane_screen(1).unwrap().viewport[4],
        "clean-row4-after-resize"
    );

    let replay_json = serde_json::to_string(&host.replay_frames()).unwrap();
    assert!(!replay_json.contains("histPatchRow1Secret"));
    assert!(!replay_json.contains("sparsePatchRow2Secret"));
    assert!(!replay_json.contains("oooPatchRow1Secret"));

    // 2. Recording::redact_with across History->Patch, sparse Patch, out-of-order Patch (preserving
    // original op order), Resize, and single-ESC UTF-8 / doubled-ESC inputs.
    let raw_rec = parse_recording(concat!(
        r#"{"ompcast":1,"cols":80,"rows":4,"title":"patch-pem","createdAt":"2026-12-28T00:00:00Z"}"#,
        "\n",
        r#"[0,{"t":"viewport","rows":["r0","r1","r2","r3"]}]"#,
        "\n",
        r#"[10,{"t":"history","rows":["\u001b\u001b_Ga=T,f=100;H\u001b\\-----BEGIN PRIVATE KEY-----"]}]"#,
        "\n",
        r#"[20,{"t":"patch","ops":[[2,"MIIErecHistPatchRow2Secret"]],"rows":4}]"#,
        "\n",
        r#"[30,{"t":"history","rows":["\u001b\udbfb\udeee-----END PRIVATE KEY-----"]}]"#,
        "\n",
        r#"[40,{"t":"patch","ops":[[0,"\u001bP0;1q#0\u001b\\-----BEGIN EC PRIVATE KEY-----"],[2,"MHcRecSparseRow2Secret"]],"rows":4}]"#,
        "\n",
        r#"[50,{"t":"patch","ops":[[3,"rec-ooo-clean"],[1,"MIIErecOooRow1Secret"],[2,"\u001b]1337;File=inline=1:E\u0007-----END RSA PRIVATE KEY-----"],[0,"\u001b│-----BEGIN RSA PRIVATE KEY-----"]],"rows":4}]"#,
        "\n"
    ))
    .unwrap();
    let scrubbed = raw_rec.redact_with(&redactor);
    // Out-of-order Patch preserves the caller's original op order while redacting row 1.
    assert_eq!(
        scrubbed.events[5].frame,
        StreamFrame::Patch {
            ops: vec![
                (3, "rec-ooo-clean".to_owned()),
                (1, REDACTION_PLACEHOLDER.to_owned()),
                (2, REDACTION_PLACEHOLDER.to_owned()),
                (0, format!("│{REDACTION_PLACEHOLDER}")),
            ],
            rows: 4,
        }
    );
    let ndjson = scrubbed.to_ndjson().unwrap();
    for forbidden in [
        "recHistPatchRow2Secret",
        "recSparseRow2Secret",
        "recOooRow1Secret",
        "BEGIN PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
    ] {
        assert!(!ndjson.contains(forbidden), "leaked `{forbidden}`");
    }
    assert!(ndjson.contains("rec-ooo-clean"));
}
