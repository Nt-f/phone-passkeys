//! Serves a request with a USB security key while the QR code is on screen.
//!
//! Every FIDO key that is (or gets) plugged in is asked at once, so a tap, or
//! a fingerprint on keys with a reader, is all it takes. Whichever of phone and
//! key answers first wins. Keys that need a PIN ask for it through the dialog.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libwebauthn::ops::webauthn::{Assertion, WebAuthnIDLResponse};
use libwebauthn::proto::CtapError;
use libwebauthn::transport::hid::device::HidBackendDevice;
use libwebauthn::transport::hid::{HidDevice, HidError};
use libwebauthn::transport::{Channel, ChannelSettings, Device};
use libwebauthn::webauthn::error::{PlatformError, WebAuthnError};
use libwebauthn::webauthn::WebAuthn;
use libwebauthn::UvUpdate;
use serde_json::{json, Value};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::ceremony::{Failure, Prepared};

const POLL_INTERVAL: Duration = Duration::from_millis(400);
const RETRY_DELAY: Duration = Duration::from_millis(400);
/// udev grants access shortly after the device node appears, so the first
/// attempts to open a freshly inserted key may fail.
const OPEN_ATTEMPTS: u32 = 6;
/// How long a cancelled key gets to stop blinking.
const CANCEL_GRACE: Duration = Duration::from_secs(1);

type Emit = Box<dyn Fn(Value) + Send + Sync>;

/// The dialog's security key section: status messages out, answers (PIN,
/// account choice) in.
pub struct KeyUi {
    id: String,
    emit: Emit,
    counter: AtomicU64,
    /// Held while a question is on screen, so two keys do not ask at once.
    asking: tokio::sync::Mutex<()>,
    pending: Mutex<Option<(u64, oneshot::Sender<Value>)>>,
}

impl KeyUi {
    pub fn new(id: String, emit: Emit) -> Self {
        Self {
            id,
            emit,
            counter: AtomicU64::new(0),
            asking: tokio::sync::Mutex::new(()),
            pending: Mutex::new(None),
        }
    }

    pub fn state(&self, state: &str, mut extra: Value) {
        extra["type"] = json!("key");
        extra["id"] = json!(self.id);
        extra["state"] = json!(state);
        (self.emit)(extra);
    }

    /// Delivers the dialog's answer; answers to old questions are dropped.
    pub fn answer(&self, prompt: u64, value: Value) {
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        if pending.as_ref().is_some_and(|(n, _)| *n == prompt) {
            if let Some((_, tx)) = pending.take() {
                let _ = tx.send(value);
            }
        }
    }

    /// Asks the user; `None` when cancelled (request over, or key removed).
    async fn ask(&self, state: &str, mut extra: Value, cancel: &CancellationToken) -> Option<Value> {
        let _turn = tokio::select! {
            turn = self.asking.lock() => turn,
            _ = cancel.cancelled() => return None,
        };
        let prompt = self.counter.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = oneshot::channel();
        *self.pending.lock().unwrap_or_else(|p| p.into_inner()) = Some((prompt, tx));
        extra["prompt"] = json!(prompt);
        self.state(state, extra);
        tokio::select! {
            answer = rx => answer.ok(),
            _ = cancel.cancelled() => None,
        }
    }
}

/// The FIDO keys plugged in right now, by device path.
pub async fn connected_keys() -> Vec<(String, HidDevice)> {
    match libwebauthn::transport::hid::list_devices().await {
        Ok(devices) => devices
            .into_iter()
            .filter_map(|device| {
                #[allow(unreachable_patterns)]
                let path = match &device.backend {
                    HidBackendDevice::HidApiDevice(info) => info.path().to_string_lossy().into_owned(),
                    _ => return None,
                };
                Some((path, device))
            })
            .collect(),
        Err(err) => {
            warn!(%err, "could not list security keys");
            Vec::new()
        }
    }
}

/// Runs until a key settles the request or `cancel` fires.
pub async fn run<F, Fut>(
    prepared: Arc<Prepared>,
    ui: Arc<KeyUi>,
    discover: F,
    cancel: CancellationToken,
) -> Result<Value, Failure>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Vec<(String, HidDevice)>>,
{
    let mut keys: HashMap<String, CancellationToken> = HashMap::new();
    let mut tasks: JoinSet<Option<Result<Value, Failure>>> = JoinSet::new();
    let mut poll = tokio::time::interval(POLL_INTERVAL);
    ui.state("absent", json!({}));

    let outcome = loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                break Err(Failure::new("AbortError", "The operation was cancelled."));
            }
            Some(ended) = tasks.join_next() => match ended {
                Ok(Some(outcome)) => break outcome,
                Ok(None) => {}
                Err(err) => warn!(%err, "security key task failed"),
            },
            _ = poll.tick() => {
                let found = discover().await;
                let before = keys.len();
                keys.retain(|path, token| {
                    let present = found.iter().any(|(p, _)| p == path);
                    if !present {
                        info!(%path, "security key removed");
                        token.cancel();
                    }
                    present
                });
                if keys.is_empty() && before > 0 {
                    ui.state("absent", json!({}));
                }
                for (path, device) in found {
                    if keys.contains_key(&path) {
                        continue;
                    }
                    info!(%path, %device, "security key found");
                    let token = cancel.child_token();
                    keys.insert(path, token.clone());
                    tasks.spawn(drive(device, prepared.clone(), ui.clone(), token));
                }
            }
        }
    };

    // Let every other key stop blinking before the browser hears the result.
    for token in keys.values() {
        token.cancel();
    }
    let _ = tokio::time::timeout(CANCEL_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    outcome
}

enum Answer {
    Created(Result<Value, String>),
    Assertions(Vec<Assertion>),
}

/// What to do after the key reported an error.
#[derive(Debug, PartialEq)]
enum Next {
    /// Same channel: a wrong PIN or finger, or nobody touched the key in time.
    Again,
    /// Start over with a new channel.
    Reopen,
    /// This key cannot help; the phone or another key still can.
    GiveUp(String),
    Fail(&'static str, String),
}

/// Asks one key. `None` when it cannot settle the request.
async fn drive(
    mut device: HidDevice,
    prepared: Arc<Prepared>,
    ui: Arc<KeyUi>,
    cancel: CancellationToken,
) -> Option<Result<Value, Failure>> {
    let name = display_name(&device.to_string());
    let mut failures = 0;
    'open: loop {
        if cancel.is_cancelled() {
            return None;
        }
        let mut channel = match device.channel(ChannelSettings::default()).await {
            Ok(channel) => channel,
            Err(err) => {
                failures += 1;
                debug!(%err, failures, "could not open the security key");
                if failures >= OPEN_ATTEMPTS {
                    warn!(%err, "giving up on the security key");
                    let detail = "This security key could not be opened. Unplug it and plug it in again.";
                    ui.state("problem", json!({ "name": name, "detail": detail }));
                    return None;
                }
                pause(&cancel).await;
                continue;
            }
        };
        let handle = channel.get_handle();
        let mut updates = channel.get_ux_update_receiver();
        loop {
            let mut no_pin_set = false;
            let step = {
                let operation = ask_key(&mut channel, &prepared);
                tokio::pin!(operation);
                loop {
                    tokio::select! {
                        step = &mut operation => break step,
                        Ok(update) = updates.recv() => match update {
                            UvUpdate::PresenceRequired => ui.state("touch", json!({ "name": name })),
                            UvUpdate::UvRetry { attempts_left } => ui.state(
                                "touch",
                                json!({ "name": name, "retry": true, "attempts": attempts_left }),
                            ),
                            UvUpdate::PinRequired(request) => {
                                let extra = json!({ "name": name, "attempts": request.attempts_left });
                                match ui.ask("pin", extra, &cancel).await {
                                    Some(Value::String(pin)) => {
                                        ui.state("busy", json!({ "name": name }));
                                        let _ = request.send_pin(&pin);
                                    }
                                    _ => request.cancel(),
                                }
                            }
                            UvUpdate::PinNotSet(request) => {
                                no_pin_set = true;
                                request.cancel();
                            }
                        },
                        _ = cancel.cancelled() => {
                            handle.cancel_ongoing_operation().await;
                            let _ = tokio::time::timeout(CANCEL_GRACE, &mut operation).await;
                            return None;
                        }
                    }
                }
            };
            if cancel.is_cancelled() && step.is_err() {
                return None;
            }
            let next = match step {
                Ok(Answer::Created(result)) => return Some(result.map_err(unserialisable)),
                Ok(Answer::Assertions(assertions)) => {
                    let index = choose_account(&assertions, &name, &ui, &cancel).await?;
                    let Prepared::Get(request) = &*prepared else { return None };
                    let assertion = assertions.get(index)?;
                    return Some(assertion.to_json_value(request).map_err(|e| unserialisable(e.to_string())));
                }
                Err(_) if no_pin_set => Next::GiveUp(
                    "This site needs a security key with a PIN or fingerprint, and this one has none set up.".into(),
                ),
                Err(err) => after_error(err),
            };
            debug!(?next, "security key did not complete the request");
            match next {
                Next::Again => pause(&cancel).await,
                Next::Reopen => {
                    // Repeated trouble ends in the "could not be opened" branch
                    // or when the request times out.
                    pause(&cancel).await;
                    continue 'open;
                }
                Next::GiveUp(detail) => {
                    ui.state("problem", json!({ "name": name, "detail": detail }));
                    return None;
                }
                Next::Fail(name, message) => return Some(Err(Failure::new(name, message))),
            }
        }
    }
}

async fn ask_key<C: Channel>(
    channel: &mut C,
    prepared: &Prepared,
) -> Result<Answer, WebAuthnError<C::TransportError>> {
    Ok(match prepared {
        Prepared::Create(request) => {
            let response = channel.webauthn_make_credential(request).await?;
            Answer::Created(response.to_json_value(request).map_err(|e| e.to_string()))
        }
        Prepared::Get(request) => {
            Answer::Assertions(channel.webauthn_get_assertion(request).await?.assertions)
        }
    })
}

/// A key can hold several accounts for a site; the user picks one.
async fn choose_account(
    assertions: &[Assertion],
    name: &str,
    ui: &KeyUi,
    cancel: &CancellationToken,
) -> Option<usize> {
    if assertions.len() < 2 {
        return Some(0);
    }
    let accounts: Vec<String> = assertions
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let user = a.user.as_ref();
            user.and_then(|u| u.name.clone().or_else(|| u.display_name.clone()))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| format!("Account {}", i + 1))
        })
        .collect();
    let answer = ui.ask("choose", json!({ "name": name, "accounts": accounts }), cancel).await?;
    answer.as_u64().map(|i| i as usize).filter(|i| *i < assertions.len())
}

fn after_error(err: WebAuthnError<HidError>) -> Next {
    match err {
        WebAuthnError::Transport(_) => Next::Reopen,
        WebAuthnError::Ctap(ctap) => match ctap {
            CtapError::PINInvalid
            | CtapError::UVInvalid
            | CtapError::UserActionTimeout
            | CtapError::ActionTimeout
            | CtapError::Timeout
            // Some keys report an unanswered touch request as a denial.
            | CtapError::OperationDenied => Next::Again,
            CtapError::PINTokenExpired
            | CtapError::PINAuthInvalid
            | CtapError::ChannelBusy
            | CtapError::KeepAliveCancel => Next::Reopen,
            CtapError::NoCredentials => {
                Next::GiveUp("This security key has no passkey for this site.".into())
            }
            CtapError::CredentialExcluded => Next::Fail(
                "InvalidStateError",
                "This security key is already registered for this account.".into(),
            ),
            CtapError::PINAuthBlocked => Next::GiveUp(
                "Too many wrong PINs. Unplug the security key and plug it in again.".into(),
            ),
            CtapError::PINBlocked | CtapError::UvBlocked => {
                Next::GiveUp("This security key is locked and has to be reset.".into())
            }
            CtapError::KeyStoreFull => {
                Next::GiveUp("This security key has no room for another passkey.".into())
            }
            CtapError::UnsupportedAlgorithm
            | CtapError::UnsupportedOption
            | CtapError::UnsupportedExtension
            | CtapError::InvalidOption => {
                Next::GiveUp("This security key does not support what the site asks for.".into())
            }
            other => Next::GiveUp(format!("The security key reported an error: {other}")),
        },
        WebAuthnError::Platform(PlatformError::NoUvAvailable | PlatformError::NotSupported) => {
            Next::GiveUp("This security key does not support what the site asks for.".into())
        }
        other => Next::GiveUp(format!("The security key could not be used: {other}")),
    }
}

fn unserialisable(err: String) -> Failure {
    Failure::new("UnknownError", format!("could not serialise the credential: {err}"))
}

async fn pause(cancel: &CancellationToken) {
    tokio::select! {
        _ = tokio::time::sleep(RETRY_DELAY) => {}
        _ = cancel.cancelled() => {}
    }
}

/// `Yubico YubiKey FIDO (r1287)` without the release number.
fn display_name(device: &str) -> String {
    let name = device.rsplit_once(" (r").map_or(device, |(name, _)| name).trim();
    if name.is_empty() { "security key".into() } else { name.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_lose_the_release_number() {
        assert_eq!(display_name("Yubico YubiKey FIDO (r1287)"), "Yubico YubiKey FIDO");
        assert_eq!(display_name(" (r1)"), "security key");
    }

    #[test]
    fn errors_that_leave_the_phone_usable_do_not_end_the_request() {
        let next = |e| after_error(WebAuthnError::Ctap(e));
        assert_eq!(next(CtapError::UserActionTimeout), Next::Again);
        assert_eq!(next(CtapError::PINInvalid), Next::Again);
        assert!(matches!(next(CtapError::NoCredentials), Next::GiveUp(_)));
        assert!(matches!(next(CtapError::PINAuthBlocked), Next::GiveUp(_)));
        assert!(matches!(next(CtapError::CredentialExcluded), Next::Fail("InvalidStateError", _)));
    }

    #[tokio::test]
    async fn only_the_current_question_can_be_answered() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ui = Arc::new(KeyUi::new("r".into(), Box::new(move |v| { let _ = tx.send(v); })));
        let cancel = CancellationToken::new();
        let asking = tokio::spawn({
            let (ui, cancel) = (ui.clone(), cancel.clone());
            async move { ui.ask("pin", json!({}), &cancel).await }
        });
        let prompt = rx.recv().await.unwrap()["prompt"].as_u64().unwrap();
        ui.answer(prompt + 1, json!("wrong"));
        ui.answer(prompt, json!("1234"));
        assert_eq!(asking.await.unwrap(), Some(json!("1234")));

        cancel.cancel();
        assert_eq!(ui.ask("pin", json!({}), &cancel).await, None);
    }
}
