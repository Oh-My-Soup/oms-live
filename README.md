# oms-live

Standalone opt-in terminal live streaming, session recording and playback, realtime voice
coordination, push-to-talk dictation, and brokered cloud speech synthesis crate for
[OMS](https://github.com/Oh-My-Soup/oms-next).

## Subsystems

`oms-live` is organized into three pure-Rust subsystems guarded by additive Cargo features
(`stream` and `live-voice`, both enabled by default):

1. **`stream`** — Terminal live streaming, recording, playback, clip publishing, and local pane
   multiplexing:
   - `PaintEncoder` normalizes terminal rows to the stream-safe ANSI subset (preserving SGR and
     OSC 8, extracting OSC 66 text, replacing graphics placements with `[image]`), runs mandatory
     redaction, and emits compact `StreamFrame` snapshots or row patches.
   - `StreamRedactor` enforces a mandatory `oms-redaction-kernel`
     (`VerifiedMultiLiteralRedactor`) pass combined with credential prefix, assignment, and
     connection-URL scrubbing on ANSI-stripped text before any frame is emitted, recorded, muxed,
     or uploaded. Rows that fill the terminal width are scanned together with the rows they wrap
     onto, and private-key bodies are recognized without their `BEGIN` line.
   - `StreamRecorder` persists timestamped `.ompcast` NDJSON recordings as atomic owner-private
     (`0600`) files via `oms-platform-user::private` and validates confined paths via
     `oms-platform-fs-safe`.
   - `StreamPlayer` replays `.ompcast` recordings with configurable playback speed, idle-pause
     caps, arbitrary millisecond seeking, and synchronized terminal repaint diffs.
   - `ClipUploader` validates, re-redacts, gzip-compresses, and uploads clips strictly through
     `oms_sdk::HttpCredentialBroker` using opaque `SecretHandleId` credentials and
     `RedirectPolicy::DenyAll`.
   - `StreamMuxHost` multiplexes bounded local session panes, enforces a 4 MiB per-line frame
     ceiling prior to JSON parsing, maintains materialized `StreamScreen` reconnect-replay state,
     and relays channel chat, title updates, and viewer counts.
2. **`live`** — Realtime voice session coordination and push-to-talk control:
   - `LiveVoiceController` coordinates realtime voice sessions, incremental and final transcripts,
     route switching, and agent delegations while enforcing strict approval isolation (`RFC-0001
     R16`): voice transcripts and server control requests can never forge, resolve, or bypass
     `TrustedApprovalChannel` grants.
   - `LiveProtocolEvent` parses and constructs Frameless Bidi signaling/sideband protocol messages
     and UTF-8 character-safe 500-byte context chunks.
   - `LiveTransportPort` abstracts WebRTC/Codex realtime signaling and sideband messaging behind an
     async pure-Rust trait configured with opaque `SecretHandleId` handles.
   - `AudioDevicePort` abstracts microphone capture, speaker playback, device enumeration, mute
     control, and bounded PCM frame queues (`BoundedAudioQueue`) with zero unsafe audio FFI, plus
     `ConfinedAudioHelperSpec` for spawning out-of-process audio helpers under `oms-confinement`.
   - `SpaceHoldPttState` implements deterministic push-to-talk cadence detection (steady
     auto-repeat recognition, jitter tolerance, rollback of typed characters, release timeout with
     stall slack, and terminal-hosted hold mode).
   - `LiveUsageEstimator` computes published Codex and custom live-voice budget equivalents with
     checked arithmetic and matches voice IDs/display names case-insensitively.
3. **`voice`** — Speech synthesis (`oms say`), cloud TTS transport, and STT endpoint configuration:
   - `SpeechSynthesizer` splits streaming Markdown into speakable prose segments, validates voice
     and speaking-rate bounds, resamples PCM when failing over across rates, and encodes/decodes
     canonical mono PCM16 RIFF/WAVE buffers in pure Rust.
   - `CloudTtsTransport` synthesizes audio over a prioritized candidate chain strictly through
     `oms_sdk::HttpCredentialBroker`, opaque `SecretHandleId` handles, and
     `RedirectPolicy::DenyAll`. Permanent failures drop a candidate; transient ones (5xx, 429,
     DNS) fall back for one segment only.
   - `SttEndpointConfig` validates local/remote STT model catalogs, ISO language codes, submit
     triggers (`never`, `release`, `release-complete`, `say-submit`), and brokered HTTPS endpoints.
   - `SayRequest` validates text length, speaking rate (`[0.5, 2.5]`), voice selection, and
     confined output paths for `oms say`.

## RFC-0001 / RFC-0002 Security Model

- **`#![forbid(unsafe_code)]`**: Zero `unsafe` across the entire crate (`CS-15`, `CS-64`). Audio
  hardware access is strictly abstracted via `AudioDevicePort` or confined helpers (`CS-22`).
- **Approval Isolation (`R16`)**: `LiveVoiceController` holds no `TrustedApprovalChannel` access,
  maps delegations strictly to untrusted `EngineCommand`s, rejects privileged approval/grant
  control actions fail-closed, and tags every voice transcript with untrusted provenance.
- **Brokered Credentials (`R19`, `B5`, `CS-54`)**: All clip upload, live signaling, cloud TTS,
  and remote STT configurations hold opaque `SecretHandleId`s (never raw bearer tokens or API
  keys), refuse caller-supplied auth headers, and enforce `RedirectPolicy::DenyAll` with
  defense-in-depth post-response redirect rejection.
- **Mandatory Verified Redaction (`CS-55`)**: `StreamRedactor` always runs
  `oms-redaction-kernel::VerifiedMultiLiteralRedactor` alongside secret-pattern detectors before
  stream emission, recording persistence, multiplexing, or clip upload.
- **Explicit Bounds & Checked Arithmetic (`CS-36`, `CS-37`)**: `#![warn(clippy::arithmetic_side_effects)]`,
  4 MiB stream frame limit checked prior to parsing/allocation, bounded scrollback/pane/recording
  limits, and bounded PCM audio frame queues.

## Development

Requires Rust `1.100.1` with `oms-contracts`, `oms-engine`, and `oms-platform` checked out
alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
