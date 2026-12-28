//! Integration tests for when `LiveVoiceController` opens, mutes, and releases the microphone and
//! the realtime call.

#![cfg(feature = "live-voice")]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use oms_contracts::{CapabilityEpoch, LeaseEpoch, PolicyEpoch, SecretHandleId, SessionId};
use oms_live::{
    LiveError,
    live::{
        AudioDevicePort, AudioLevels, AudioPcmFrame, HostAudioDevices, LiveClientMessage,
        LiveControlAction, LiveEndpointConfig, LiveProtocolEvent, LiveRoute,
        LiveTransportConnectRequest, LiveTransportConnection, LiveTransportPort, LiveUsage,
        LiveVoiceController, LiveVoiceControllerConfig, LiveVoiceState,
    },
};
use tokio::sync::mpsc;

/// Audio and transport port in one, recording the order of all calls.
#[derive(Default)]
struct Ports {
    calls: Mutex<Vec<String>>,
    events: Mutex<Option<mpsc::Sender<LiveProtocolEvent>>>,
    fail_mute_of: Option<&'static str>,
}

impl Ports {
    fn log(&self, call: impl Into<String>) {
        self.calls.lock().unwrap().push(call.into());
    }

    fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }
}

#[async_trait]
impl LiveTransportPort for Ports {
    async fn connect(
        &self,
        _request: LiveTransportConnectRequest,
    ) -> Result<LiveTransportConnection, LiveError> {
        let (sender, event_rx) = mpsc::channel(4);
        let first = self.events.lock().unwrap().replace(sender).is_none();
        let call_id = if first { "call-1" } else { "call-2" };
        self.log(format!("connect {call_id}"));
        Ok(LiveTransportConnection {
            call_id: call_id.to_owned(),
            sdp_answer: None,
            selected_voice: "vale".to_owned(),
            event_rx,
        })
    }

    async fn send_message(
        &self,
        _call_id: &str,
        _message: LiveClientMessage,
    ) -> Result<(), LiveError> {
        Ok(())
    }

    async fn set_muted(&self, call_id: &str, muted: bool) -> Result<(), LiveError> {
        self.log(format!("call mute {call_id} {muted}"));
        if self.fail_mute_of == Some(call_id) {
            return Err(LiveError::Transport("mute failed".to_owned()));
        }
        Ok(())
    }

    async fn close(&self, call_id: &str, _graceful: bool) -> Result<Option<LiveUsage>, LiveError> {
        self.log(format!("close {call_id}"));
        Ok(None)
    }
}

#[async_trait]
impl AudioDevicePort for Ports {
    async fn list_devices(&self) -> Result<HostAudioDevices, LiveError> {
        Ok(HostAudioDevices::default())
    }

    async fn open_stream(&self, _route: &LiveRoute, _rate: u32) -> Result<(), LiveError> {
        self.log("mic open");
        Ok(())
    }

    async fn close_stream(&self) -> Result<(), LiveError> {
        self.log("mic close");
        Ok(())
    }

    async fn set_muted(&self, muted: bool) -> Result<(), LiveError> {
        self.log(format!("mic mute {muted}"));
        Ok(())
    }

    async fn is_muted(&self) -> Result<bool, LiveError> {
        Ok(false)
    }

    async fn read_capture_frame(&self) -> Result<Option<AudioPcmFrame>, LiveError> {
        Ok(None)
    }

    async fn write_playback_frame(&self, _frame: AudioPcmFrame) -> Result<(), LiveError> {
        Ok(())
    }

    async fn levels(&self) -> Result<AudioLevels, LiveError> {
        Ok(AudioLevels::default())
    }
}

async fn started(ports: Ports) -> (LiveVoiceController, Arc<Ports>) {
    let endpoint = LiveEndpointConfig::CodexDefault {
        secret_handle: SecretHandleId::new("secret:codex-live").unwrap(),
        account_affinity: None,
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
    };
    let ports = Arc::new(ports);
    let config = LiveVoiceControllerConfig::new(SessionId::new(1), endpoint, "Assist");
    let mut controller = LiveVoiceController::new(config, ports.clone(), ports.clone());
    controller.start().await.unwrap();
    (controller, ports)
}

fn remote_route() -> LiveRoute {
    LiveRoute::Remote {
        endpoint: "viewer-1".to_owned(),
        label: "MacBook".to_owned(),
    }
}

fn session_closed() -> LiveProtocolEvent {
    LiveProtocolEvent::SessionClosed {
        usage: LiveUsage {
            seconds: 60,
            active_seconds: None,
            paused_seconds: None,
        },
    }
}

#[tokio::test]
async fn the_microphone_closes_when_the_server_ends_the_session() {
    let (mut controller, ports) = started(Ports::default()).await;
    ports.take_calls();

    let sender = ports.events.lock().unwrap().clone().unwrap();
    sender.send(session_closed()).await.unwrap();
    controller.next_event().await.unwrap();
    assert_eq!(controller.state(), LiveVoiceState::Stopped);
    assert_eq!(ports.take_calls(), ["mic close"]);

    // `stop` releases the call, once, and still reports the usage that the server sent.
    let estimate = controller.stop(true).await.unwrap().unwrap();
    assert_eq!(estimate.seconds, 60);
    controller.stop(true).await.unwrap();
    assert_eq!(ports.take_calls(), ["close call-1"]);
}

#[tokio::test]
async fn the_microphone_closes_when_the_transport_goes_away() {
    let (mut controller, ports) = started(Ports::default()).await;
    ports.take_calls();

    drop(ports.events.lock().unwrap().take());
    assert_eq!(controller.next_event().await.unwrap(), None);
    assert_eq!(controller.state(), LiveVoiceState::Error);
    assert_eq!(ports.take_calls(), ["mic close"]);

    controller.stop(true).await.unwrap();
    assert_eq!(controller.state(), LiveVoiceState::Stopped);
    assert_eq!(ports.take_calls(), ["close call-1"]);
}

#[tokio::test]
async fn stop_releases_the_microphone_after_a_directly_handled_session_end() {
    let (mut controller, ports) = started(Ports::default()).await;
    ports.take_calls();
    controller.handle_protocol_event(session_closed()).unwrap();
    controller.stop(true).await.unwrap();
    assert_eq!(ports.take_calls(), ["close call-1", "mic close"]);
}

#[tokio::test]
async fn a_muted_microphone_stays_muted_while_the_route_changes() {
    let (mut controller, ports) = started(Ports::default()).await;
    controller.toggle_mute().await.unwrap();
    ports.take_calls();

    controller.switch_route(remote_route()).await.unwrap();
    assert_eq!(
        ports.take_calls(),
        [
            "close call-1",
            "mic close",
            "mic open",
            "mic mute true",
            "connect call-2",
            "call mute call-2 true",
        ]
    );
    assert_eq!(controller.state(), LiveVoiceState::Muted);

    controller.toggle_mute().await.unwrap();
    assert_eq!(controller.state(), LiveVoiceState::Listening);
}

#[tokio::test]
async fn a_failed_route_change_leaves_neither_a_call_nor_an_open_microphone() {
    let (mut controller, ports) = started(Ports {
        fail_mute_of: Some("call-2"),
        ..Ports::default()
    })
    .await;
    controller.toggle_mute().await.unwrap();
    ports.take_calls();

    assert!(controller.switch_route(remote_route()).await.is_err());
    assert_eq!(controller.state(), LiveVoiceState::Error);
    assert_eq!(controller.call_id(), None);
    assert_eq!(
        ports.take_calls()[5..],
        ["call mute call-2 true", "close call-2", "mic close"]
    );
}

#[tokio::test]
async fn a_route_change_returns_to_listening() {
    let (mut controller, _ports) = started(Ports::default()).await;
    controller.switch_route(remote_route()).await.unwrap();
    assert_eq!(controller.state(), LiveVoiceState::Listening);
}

#[tokio::test]
async fn abort_and_steer_need_an_active_run() {
    let (mut controller, _ports) = started(Ports::default()).await;
    for control in [
        LiveControlAction::Abort { reason: None },
        LiveControlAction::Steer {
            text: "focus on parser".to_owned(),
        },
    ] {
        assert!(matches!(
            controller.handle_protocol_event(LiveProtocolEvent::ControlRequested {
                call_id: "control-1".to_owned(),
                control,
            }),
            Err(LiveError::InvalidState { .. })
        ));
    }
}
