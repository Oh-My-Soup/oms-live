//! Integration tests for secrets that no single terminal row shows completely, and for recordings
//! that are handed a frame they cannot hold.

#![cfg(feature = "stream")]

use oms_live::{
    LiveError,
    stream::{
        MAX_STREAM_ROW_BYTES, PaintEncoder, PresentedFrame, REDACTION_PLACEHOLDER, StreamFrame,
        StreamMuxHost, StreamRecorder, StreamRedactor, StreamRedactorConfig, StreamSessionFrame,
        parse_recording,
    },
};

const KEY_LINES: [&str; 3] = [
    "MIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
    "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK",
    "LxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo",
];

fn paint(columns: u16, viewport: &[&str]) -> PresentedFrame {
    PresentedFrame {
        columns,
        rows: u16::try_from(viewport.len()).unwrap(),
        viewport: viewport.iter().map(|&row| row.to_owned()).collect(),
        history: Vec::new(),
        reset: false,
        alt: false,
    }
}

fn builtin() -> StreamRedactor {
    StreamRedactor::with_builtin_rules().unwrap()
}

fn with_literal(secret: &str) -> StreamRedactor {
    StreamRedactor::new(StreamRedactorConfig {
        literal_secrets: vec![secret.to_owned()],
        extra_patterns: Vec::new(),
    })
    .unwrap()
}

fn encode(redactor: StreamRedactor, frame: PresentedFrame) -> Vec<String> {
    let mut encoder = PaintEncoder::new(frame.columns, frame.rows, redactor).unwrap();
    encoder.push(frame).unwrap();
    match encoder.drain(true).pop() {
        Some(StreamFrame::Viewport { rows }) => rows,
        other => panic!("expected a viewport, got {other:?}"),
    }
}

#[test]
fn secrets_wrapped_over_rows_are_redacted_on_every_row() {
    let token = encode(
        builtin(),
        paint(
            40,
            &[
                "export GITHUB=ghp_AAAAAAAAAAAAAAAAAAAAAA",
                "BBBBBBBBBBBBBBBBTAIL",
                "next line",
            ],
        ),
    );
    assert_eq!(
        token,
        [
            format!("export GITHUB={REDACTION_PLACEHOLDER}"),
            REDACTION_PLACEHOLDER.to_owned(),
            "next line".to_owned(),
        ]
    );

    // Padding and borders of a terminal UI do not hide the wrap.
    let boxed = encode(
        builtin(),
        paint(
            30,
            &[
                "│ key sk-live-AAAAAAAAAAAAAA │",
                "│ BBBBBBBBTAIL done           │",
            ],
        ),
    );
    assert!(!boxed.concat().contains("TAIL"), "{boxed:?}");
    assert!(boxed[1].contains("done"), "{boxed:?}");

    // Neither row carries enough of a registered secret to be recognized by itself.
    let literal = encode(
        with_literal("hunter2-registered-literal"),
        paint(
            20,
            &[
                "the password is hunt",
                "er2-registered-liter",
                "al and more",
            ],
        ),
    );
    assert_eq!(
        literal,
        [
            format!("the password is {REDACTION_PLACEHOLDER}"),
            REDACTION_PLACEHOLDER.to_owned(),
            format!("{REDACTION_PLACEHOLDER} and more"),
        ]
    );
}

#[test]
fn a_wrap_counts_as_a_space_and_as_nothing() {
    let prose = "Please copy the following output now";
    for (columns, rows, leaks) in [
        // Prose fills the row above, so the token has no space in front of it.
        (
            40,
            vec![
                prose,
                "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "BBBBBBBBBBBBBBBBTAIL",
            ],
            "TAIL",
        ),
        (
            40,
            vec![
                prose,
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY",
                "ifQ.sig_secret_99999",
            ],
            "sig_secret",
        ),
        // The second part of the token is split as well.
        (
            40,
            vec![
                prose,
                "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJ",
                "zdWIiOiIxMjM0NTYifQ.sig_secret_99999",
            ],
            "sig_secret",
        ),
        // The wrap replaces the space that belongs to the match.
        (
            40,
            vec![
                "Send header to upstream using Bearer ",
                "s3cr3t_token_1234567890",
            ],
            "1234567890",
        ),
        (
            40,
            vec![
                "Send the header to upstream using Bearer",
                "s3cr3t_token_1234567890_AAAAAAAAAAAAAAAA",
                "BBBBBBBBTAIL",
            ],
            "TAIL",
        ),
        (
            30,
            vec!["cat: -----BEGIN RSA PRIVATE", "KEY-----", "c2hvcnQ"],
            "c2hvcnQ",
        ),
    ] {
        let redacted = encode(builtin(), paint(columns, &rows));
        assert!(
            !redacted.concat().contains(leaks),
            "{rows:?} leaked as {redacted:?}"
        );
    }

    assert_eq!(
        encode(
            with_literal("correct horse battery staple"),
            paint(
                40,
                &["my passphrase is correct horse battery ", "staple ok"]
            ),
        ),
        [
            format!("my passphrase is {REDACTION_PLACEHOLDER}"),
            format!("{REDACTION_PLACEHOLDER} ok"),
        ]
    );
}

#[test]
fn many_spans_over_many_rows_map_to_their_own_rows() {
    let rows = vec!["sk-a sk-b plain sk-c"; 300];
    let expected =
        format!("{REDACTION_PLACEHOLDER} {REDACTION_PLACEHOLDER} plain {REDACTION_PLACEHOLDER}");
    assert_eq!(encode(builtin(), paint(20, &rows)), vec![expected; 300]);
}

#[test]
fn a_secret_wrapped_from_scrollback_into_the_viewport_is_redacted() {
    let mut frame = paint(40, &["BBBBBBBBBBBBBBBBTAIL", "prompt$"]);
    frame.history = vec!["export GITHUB=ghp_AAAAAAAAAAAAAAAAAAAAAA".to_owned()];
    assert_eq!(encode(builtin(), frame), [REDACTION_PLACEHOLDER, "prompt$"]);
}

#[test]
fn half_typed_quotes_and_escaped_json_values_are_redacted() {
    for row in [
        r#"API_KEY="s3cr3tvalue_still_typing"#,
        "export DB_PASSWORD='s3cr3tvalue",
        r#"{"body":"{\"api_key\":\"s3cr3tvalue\"}"}"#,
        "Authorization: Bearer s3cr3tvalue",
        "Authorization: Bearer onlyletters",
        "Bearer onlyletters",
        "Bearer s3cr3tvalue",
        "token only_letters_s3cr3tvalue",
        "Basic onlyletters_pass",
        "token onlyletters-key",
        "deploy --api-key=onlyletters",
    ] {
        let redacted = builtin().redact_row(row);
        assert!(
            !redacted.contains("s3cr3tvalue") && !redacted.contains("onlyletters"),
            "`{row}` leaked as `{redacted}`"
        );
    }
}

#[test]
fn key_bodies_without_a_begin_marker_are_redacted() {
    // A pager scrolled past the marker.
    let middle = encode(builtin(), paint(80, &KEY_LINES));
    assert_eq!(middle, [REDACTION_PLACEHOLDER; 3]);

    // The short last line of the key goes too, and the text after the key stays.
    let tail = encode(
        builtin(),
        paint(
            80,
            &[
                KEY_LINES[2],
                "c2hvcnQ",
                "-----END RSA PRIVATE KEY-----",
                "prompt$ ls",
            ],
        ),
    );
    assert_eq!(tail[..2], [REDACTION_PLACEHOLDER; 2]);
    assert_eq!(tail[3], "prompt$ ls");

    // Line numbers, and a terminal narrower than the key.
    let numbered = format!("  12 {}", KEY_LINES[0]);
    assert_eq!(
        encode(builtin(), paint(80, &[&numbered])),
        [REDACTION_PLACEHOLDER]
    );
    let (left, right) = KEY_LINES[1].split_at(40);
    assert_eq!(
        encode(builtin(), paint(40, &[left, right])),
        [REDACTION_PLACEHOLDER; 2]
    );
}

#[test]
fn a_key_line_on_a_narrow_terminal_is_redacted() {
    let (left, right) = KEY_LINES[0].split_at(36);
    let mut frame = paint(36, &[right, "prompt$"]);
    frame.history = vec![left.to_owned()];
    assert_eq!(encode(builtin(), frame), [REDACTION_PLACEHOLDER, "prompt$"]);

    // A full row of prose above the key hides neither part of it, and stays readable.
    let prose = "now copy the key that follows below:";
    assert_eq!(
        encode(builtin(), paint(36, &[prose, left, right, "prompt$"])),
        [
            prose,
            REDACTION_PLACEHOLDER,
            REDACTION_PLACEHOLDER,
            "prompt$"
        ]
    );
}

#[test]
fn armor_headers_do_not_end_a_key_block() {
    let rows = [
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "Version: GnuPG v2",
        "Comment: exported for backup",
        "Charset: UTF-8",
        "Hash: SHA512, SHA256",
        "DEK-Info: AES-128-CBC,0123456789ABCDEF",
        "",
        "lQdGBF",
        "=abCD",
        "-----END PGP PRIVATE KEY BLOCK-----",
    ];
    assert_eq!(
        encode(builtin(), paint(80, &rows)),
        [REDACTION_PLACEHOLDER; 10]
    );
}

#[test]
fn ordinary_output_stays_readable() {
    let rows = [
        "\x1b[32mtoken counting and basic example, token budget\x1b[0m",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "/home/Andre/projects1/oms/live/src/stream/redactor/tests/data",
        "a full row of prose that reaches the right edge of this eighty column terminal",
        "and simply continues here",
    ];
    assert_eq!(encode(builtin(), paint(80, &rows)), rows);
}

#[test]
fn mentioning_a_begin_marker_does_not_blank_the_rest_of_the_stream() {
    let prose = "let marker = find(line);";
    let rows = encode(
        builtin(),
        paint(
            80,
            &[
                "grep: -----BEGIN PRIVATE KEY-----",
                prose,
                prose,
                prose,
                prose,
                KEY_LINES[0],
            ],
        ),
    );
    assert_eq!(rows[4], prose);
    assert_eq!(rows[5], REDACTION_PLACEHOLDER);

    // Real key material keeps the block open, however many header lines precede it.
    let encrypted = encode(
        builtin(),
        paint(
            80,
            &[
                "-----BEGIN RSA PRIVATE KEY-----",
                "Proc-Type: 4,ENCRYPTED",
                "DEK-Info: AES-128-CBC,0123456789ABCDEF",
                "",
                KEY_LINES[0],
                "c2hvcnQ",
                "-----END RSA PRIVATE KEY-----",
                "prompt$ ls",
            ],
        ),
    );
    assert_eq!(encrypted[1..7], [REDACTION_PLACEHOLDER; 6]);
    assert_eq!(encrypted[7], "prompt$ ls");
}

#[test]
fn set_redactor_replaces_the_screen_that_viewers_already_have() {
    let mut encoder = PaintEncoder::new(80, 1, builtin()).unwrap();
    encoder
        .push(paint(80, &["value hunter2-registered-literal"]))
        .unwrap();
    encoder.drain(true);

    encoder.set_redactor(with_literal("hunter2-registered-literal"));
    assert_eq!(
        encoder.drain(true),
        [StreamFrame::Viewport {
            rows: vec![format!("value {REDACTION_PLACEHOLDER}")],
        }]
    );
}

#[test]
fn a_patch_redacts_untouched_rows_that_it_turns_into_secrets() {
    let mut host = StreamMuxHost::new("patch", builtin()).unwrap();
    for frame in [
        StreamSessionFrame::Hello {
            proto: 1,
            session_id: "session".to_owned(),
            title: "pane".to_owned(),
            cols: 40,
            rows: 3,
        },
        StreamSessionFrame::Viewport {
            rows: vec![
                "empty".to_owned(),
                "BBBBBBBBBBBBBBBBTAIL".to_owned(),
                "footer".to_owned(),
            ],
        },
        StreamSessionFrame::Patch {
            ops: vec![(0, "export GITHUB=ghp_AAAAAAAAAAAAAAAAAAAAAA".to_owned())],
            rows: 3,
        },
    ] {
        host.ingest_local_line(1, &serde_json::to_vec(&frame).unwrap())
            .unwrap();
    }
    let viewport = &host.pane_screen(1).unwrap().viewport;
    assert_eq!(viewport[1], REDACTION_PLACEHOLDER);
    assert_eq!(viewport[2], "footer");

    // The row comes back once the patch that made it a secret is gone.
    let cleared = StreamSessionFrame::Patch {
        ops: vec![(0, "empty".to_owned())],
        rows: 3,
    };
    host.ingest_local_line(1, &serde_json::to_vec(&cleared).unwrap())
        .unwrap();
    assert_eq!(
        host.pane_screen(1).unwrap().viewport,
        ["empty", "BBBBBBBBBBBBBBBBTAIL", "footer"]
    );
}

#[test]
fn a_frame_that_a_recording_cannot_hold_does_not_lose_the_recording() {
    let temp = tempfile::tempdir().unwrap();
    let mut recorder = StreamRecorder::start(
        &temp.path().join("recordings"),
        "session.ompcast",
        80,
        3,
        "session",
        "2026-12-28T00:00:00Z",
        builtin(),
    )
    .unwrap();
    recorder
        .record_paint(paint(80, &["one", "a", "b"]))
        .unwrap();

    let oversized = "x".repeat(MAX_STREAM_ROW_BYTES + 1);
    assert!(matches!(
        recorder.record_paint(paint(80, &[&oversized, "a", "b"])),
        Err(LiveError::LimitExceeded { .. })
    ));
    recorder
        .record_paint(paint(80, &["two", "a", "b"]))
        .unwrap();

    let path = recorder.path().to_path_buf();
    recorder.finish().unwrap();
    let saved = parse_recording(&std::fs::read_to_string(path).unwrap()).unwrap();
    // The paint after the refused one is a full screen, so playback never patches a lost frame.
    assert_eq!(
        saved.events.last().unwrap().frame,
        StreamFrame::Viewport {
            rows: vec!["two".to_owned(), "a".to_owned(), "b".to_owned()],
        }
    );
    assert_eq!(saved.events.len(), 2);
}
