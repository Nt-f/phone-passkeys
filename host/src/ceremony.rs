//! Runs one WebAuthn ceremony. The phone path is the hybrid transport: QR code
//! -> BLE proximity check -> tunnel to the phone -> CTAP2 makeCredential /
//! getAssertion. USB security keys are asked at the same time (see
//! `security_key`); the first to answer wins.

use std::sync::Arc;
use std::time::Duration;

use libwebauthn::ops::webauthn::psl::PublicSuffixList;
use libwebauthn::ops::webauthn::related_origins::{
    MaxRegistrableLabels, RelatedOrigins, ReqwestRelatedOriginsSource,
};
use libwebauthn::ops::webauthn::{
    AuthenticatorAttachment, GetAssertionPrepareError, GetAssertionRequest, MakeCredentialPrepareError,
    MakeCredentialRequest, Origin, OriginValidation, RequestOrigin, RequestSettings,
    WebAuthnIDLResponse,
};
use libwebauthn::proto::ctap2::Ctap2Transport;
use libwebauthn::proto::CtapError;
use libwebauthn::transport::hybrid::channel::{HybridUxUpdate, PxpUpdate};
use libwebauthn::transport::hybrid::error::PxpError;
use libwebauthn::transport::hybrid::qr_code_device::{
    PxpQrCodeDevice, PxpTransports, QrCodeOperationHint,
};
use libwebauthn::transport::{Channel, ChannelSettings, Device};
use libwebauthn::webauthn::error::{PlatformError, WebAuthnError};
use libwebauthn::webauthn::WebAuthn;
use libwebauthn::UvUpdate;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::messaging::{SendError, Writer};
use crate::security_key::{self, KeyUi};

#[derive(Debug, Deserialize)]
pub struct StartRequest {
    pub id: String,
    pub cmd: String,
    pub origin: String,
    #[serde(default, rename = "topOrigin")]
    pub top_origin: Option<String>,
    /// Set by the extension when the requesting frame is not same-origin with
    /// all of its ancestors, even if its origin equals the top-level origin
    /// (A inside B inside A).
    #[serde(default, rename = "crossOrigin")]
    pub cross_origin: bool,
    pub options: Value,
}

/// Relying parties often ask for 60 s, but a person needs longer than that to
/// unlock a phone, open the camera and scan. Browsers clamp too.
const MIN_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How many fresh QR codes to issue after transport-level failures.
const MAX_ATTEMPTS: u32 = 5;
/// How long the losing side (phone or key) gets to shut down cleanly.
const LOSER_GRACE: Duration = Duration::from_secs(2);

/// A failure reported to the page as a DOMException.
#[derive(Debug)]
pub struct Failure {
    pub name: &'static str,
    pub message: String,
}

impl Failure {
    pub fn new(name: &'static str, message: impl Into<String>) -> Self {
        Self { name, message: message.into() }
    }
}

enum Outcome {
    /// Report to the page and stop.
    Fatal(Failure),
    /// Transport-level trouble: issue a new QR code and try again.
    Retry(String),
}

pub enum Prepared {
    Create(MakeCredentialRequest),
    Get(GetAssertionRequest),
}

impl Prepared {
    fn timeout(&self) -> Duration {
        match self {
            Prepared::Create(r) => r.timeout,
            Prepared::Get(r) => r.timeout,
        }
    }

    fn set_timeout(&mut self, timeout: Duration) {
        match self {
            Prepared::Create(r) => r.timeout = timeout,
            Prepared::Get(r) => r.timeout = timeout,
        }
    }

    /// Whether a USB key can satisfy the request. If not, keys are left alone
    /// rather than made to blink (or ask for a PIN) for nothing.
    fn accepts_security_key(&self) -> bool {
        match self {
            Prepared::Create(r) => {
                r.authenticator_attachment != Some(AuthenticatorAttachment::Platform)
            }
            Prepared::Get(r) => {
                r.allow.is_empty()
                    || r.allow.iter().any(|c| match c.transports.as_deref() {
                        None | Some([]) => true,
                        Some(t) => t.iter().any(|t| {
                            !matches!(t, Ctap2Transport::Internal | Ctap2Transport::Hybrid)
                        }),
                    })
            }
        }
    }

    fn hint(&self) -> QrCodeOperationHint {
        match self {
            Prepared::Create(_) => QrCodeOperationHint::MakeCredential,
            Prepared::Get(_) => QrCodeOperationHint::GetAssertionRequest,
        }
    }

    fn rp_id(&self) -> &str {
        match self {
            Prepared::Create(r) => r.relying_party.id.as_str(),
            Prepared::Get(r) => r.relying_party_id.as_str(),
        }
    }
}

pub async fn run(
    req: StartRequest,
    psl: Arc<dyn PublicSuffixList>,
    writer: Arc<Writer>,
    keys: Arc<KeyUi>,
    cancel: CancellationToken,
) {
    let id = req.id.clone();
    match run_inner(req, psl, &writer, keys, &cancel).await {
        Ok(credential) => {
            info!("ceremony completed");
            let result = json!({ "type": "result", "id": id, "credential": credential });
            if let Err(err) = writer.try_send(&result) {
                // Without a reply the page would wait until the user gave up.
                let message = match err {
                    SendError::TooLarge(len) => format!(
                        "The credential is too large to hand to the browser ({len} bytes)."
                    ),
                    SendError::Failed => "The credential could not be sent to the browser.".to_string(),
                };
                writer.send(&json!({
                    "type": "error", "id": id, "name": "UnknownError", "message": message,
                }));
            }
        }
        Err(failure) => {
            warn!(name = failure.name, message = %failure.message, "ceremony failed");
            writer.send(&json!({
                "type": "error", "id": id, "name": failure.name, "message": failure.message,
            }));
        }
    }
}

async fn run_inner(
    req: StartRequest,
    psl: Arc<dyn PublicSuffixList>,
    writer: &Arc<Writer>,
    keys: Arc<KeyUi>,
    cancel: &CancellationToken,
) -> Result<Value, Failure> {
    let request_origin = parse_origin(&req.origin, req.top_origin.as_deref(), req.cross_origin)?;

    // Related Origin Requests (WebAuthn L3 §5.11): lets e.g. example.co.uk use
    // a passkey registered for example.com when the RP publishes
    // /.well-known/webauthn, like Chrome does.
    let related_origins_source = match ReqwestRelatedOriginsSource::new() {
        Ok(source) => Some(source),
        Err(err) => {
            warn!(%err, "related origins disabled");
            None
        }
    };
    let settings = RequestSettings {
        origin: OriginValidation::Validate {
            public_suffix_list: psl.as_ref(),
            related_origins: match related_origins_source.as_ref() {
                Some(source) => RelatedOrigins::Enabled {
                    source,
                    max_labels: MaxRegistrableLabels::default(),
                },
                None => RelatedOrigins::Disabled,
            },
        },
    };

    let options_json = serde_json::to_string(&req.options)
        .map_err(|e| Failure::new("EncodingError", format!("invalid options: {e}")))?;
    let mut prepared = match req.cmd.as_str() {
        "create" => Prepared::Create(
            MakeCredentialRequest::prepare(&request_origin, &options_json, &settings)
                .await
                .map_err(map_create_prepare_error)?,
        ),
        "get" => Prepared::Get(
            GetAssertionRequest::prepare(&request_origin, &options_json, &settings)
                .await
                .map_err(map_get_prepare_error)?,
        ),
        other => {
            return Err(Failure::new("NotSupportedError", format!("unknown command: {other}")));
        }
    };
    info!(cmd = %req.cmd, origin = %req.origin, rp_id = prepared.rp_id(), "request prepared");
    debug!(top_origin = ?req.top_origin, options = %options_json, "request options as received");
    match &prepared {
        Prepared::Create(r) => debug!(request = ?r, client_data = %r.client_data_json(), "prepared create request"),
        Prepared::Get(r) => debug!(request = ?r, client_data = %r.client_data_json(), "prepared get request"),
    }

    let timeout = prepared.timeout().clamp(MIN_TIMEOUT, MAX_TIMEOUT);
    let deadline = Instant::now() + timeout;
    prepared.set_timeout(timeout);
    let is_create = matches!(prepared, Prepared::Create(_));
    let use_keys = prepared.accepts_security_key();
    let use_phone = libwebauthn::transport::hybrid::is_available().await;
    if !use_phone {
        if !use_keys {
            return Err(Failure::new(
                "NotSupportedError",
                "No Bluetooth adapter is available. The phone passkey flow needs Bluetooth to confirm the phone is nearby.",
            ));
        }
        send_state(writer, &req.id, "nophone", None);
    }
    let prepared = Arc::new(prepared);

    // Phone and security key run side by side until one of them settles the
    // request; the other is then told to stop.
    let phone_cancel = cancel.child_token();
    let phone = async {
        if use_phone {
            run_phone(&prepared, &req.id, writer, &phone_cancel, deadline).await
        } else {
            tokio::select! {
                _ = phone_cancel.cancelled() => Err(Failure::new("AbortError", "The operation was cancelled.")),
                _ = tokio::time::sleep_until(deadline) => Err(Failure::new("NotAllowedError", "The operation timed out.")),
            }
        }
    };
    let key_cancel = cancel.child_token();
    let key = async {
        if use_keys {
            security_key::run(prepared.clone(), keys, security_key::connected_keys, key_cancel.clone()).await
        } else {
            std::future::pending().await
        }
    };
    tokio::pin!(phone, key);
    let (credential, transport) = tokio::select! {
        result = &mut phone => {
            if use_keys {
                key_cancel.cancel();
                let _ = tokio::time::timeout(LOSER_GRACE, &mut key).await;
            }
            (result?, "hybrid")
        }
        result = &mut key => {
            phone_cancel.cancel();
            let _ = tokio::time::timeout(LOSER_GRACE, &mut phone).await;
            (result?, "usb")
        }
    };
    let credential = finalize(is_create, credential, transport);
    debug!(credential = %credential, "credential returned to the browser");
    Ok(credential)
}

/// The phone side: shows QR codes until one leads to a result.
async fn run_phone(
    prepared: &Prepared,
    id: &str,
    writer: &Arc<Writer>,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<Value, Failure> {
    let hint = prepared.hint();
    let mut attempts = 0;
    loop {
        attempts += 1;
        // Each attempt gets a fresh key pair and QR secret.
        let mut device = PxpQrCodeDevice::new_transient(hint, PxpTransports::CloudAssistedOnly)
            .map_err(|e| Failure::new("UnknownError", format!("could not create the QR code: {e:?}")))?;
        let fido = device.qr_code.to_string();
        let svg = crate::qr::render_svg(&fido)
            .map_err(|e| Failure::new("UnknownError", format!("could not render the QR code: {e}")))?;
        writer.send(&json!({ "type": "qr", "id": id, "fido": fido, "svg": svg }));
        send_state(writer, id, "waiting", None);

        match attempt(&mut device, prepared, id, writer, cancel, deadline).await {
            Ok(credential) => return Ok(credential),
            Err(Outcome::Fatal(failure)) => return Err(failure),
            Err(Outcome::Retry(reason)) => {
                if attempts >= MAX_ATTEMPTS || Instant::now() >= deadline {
                    return Err(Failure::new(
                        "NotAllowedError",
                        format!("Could not connect to the phone: {reason}"),
                    ));
                }
                warn!(%reason, attempt = attempts, "hybrid attempt failed; issuing a new QR code");
                send_state(writer, id, "restarting", Some(&reason));
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
                    _ = cancel.cancelled() => {
                        return Err(Failure::new("AbortError", "The operation was cancelled."));
                    }
                }
            }
        }
    }
}

/// One QR code's worth of ceremony: open the channel (BLE advert wait, tunnel,
/// Noise handshake happen lazily inside), run the CTAP operation, close.
async fn attempt(
    device: &mut PxpQrCodeDevice,
    prepared: &Prepared,
    id: &str,
    writer: &Arc<Writer>,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<Value, Outcome> {
    // Opening the channel only sets it up; the BLE wait, tunnel and handshake
    // happen lazily during the operation, and their failures are retried there.
    let mut channel = device.channel(ChannelSettings::default()).await.map_err(|e| {
        Outcome::Fatal(Failure::new("UnknownError", format!("could not open the hybrid channel: {e}")))
    })?;
    let forwarder = tokio::spawn(forward_updates(
        channel.get_ux_update_receiver(),
        id.to_string(),
        writer.clone(),
    ));

    let outcome = {
        let operation = async {
            loop {
                let step: Result<Result<Value, Outcome>, WebAuthnError<PxpError>> = match prepared {
                    Prepared::Create(request) => {
                        channel.webauthn_make_credential(request).await.map(|response| {
                            response.to_json_value(request).map_err(|e| {
                                Outcome::Fatal(Failure::new(
                                    "UnknownError",
                                    format!("could not serialise the credential: {e}"),
                                ))
                            })
                        })
                    }
                    Prepared::Get(request) => {
                        channel.webauthn_get_assertion(request).await.map(|response| {
                            let assertion = response.assertions.first().ok_or_else(|| {
                                Outcome::Fatal(Failure::new(
                                    "NotAllowedError",
                                    "The phone returned no assertion.",
                                ))
                            })?;
                            assertion.to_json_value(request).map_err(|e| {
                                Outcome::Fatal(Failure::new(
                                    "UnknownError",
                                    format!("could not serialise the assertion: {e}"),
                                ))
                            })
                        })
                    }
                };
                match step {
                    Ok(result) => break result,
                    Err(WebAuthnError::Ctap(err)) if err.is_retryable_user_error() => {
                        debug!(%err, "retryable user error; asking the phone again");
                        continue;
                    }
                    Err(err) => break Err(map_webauthn_error(err)),
                }
            }
        };

        tokio::select! {
            result = operation => Some(result),
            _ = cancel.cancelled() => None,
            _ = tokio::time::sleep_until(deadline) => Some(Err(Outcome::Fatal(
                Failure::new("NotAllowedError", "The operation timed out."),
            ))),
        }
    };

    // Always shut the tunnel down cleanly so the phone does not show an error.
    channel.close().await;
    forwarder.abort();

    match outcome {
        Some(result) => result,
        None => Err(Outcome::Fatal(Failure::new("AbortError", "The operation was cancelled."))),
    }
}

async fn forward_updates(
    mut rx: broadcast::Receiver<HybridUxUpdate>,
    id: String,
    writer: Arc<Writer>,
) {
    loop {
        match rx.recv().await {
            Ok(HybridUxUpdate::PxpUpdate(update)) => {
                info!(?update, "hybrid transport update");
                #[allow(unreachable_patterns)]
                match update {
                    PxpUpdate::ProximityCheck => send_state(&writer, &id, "waiting", None),
                    PxpUpdate::Connecting | PxpUpdate::Authenticating => {
                        send_state(&writer, &id, "connecting", None)
                    }
                    PxpUpdate::Connected => send_state(&writer, &id, "connected", None),
                    PxpUpdate::Error(err) => debug!(?err, "hybrid transport reported an error"),
                    _ => {}
                }
            }
            Ok(HybridUxUpdate::UvUpdate(update)) => {
                #[allow(unreachable_patterns)]
                match update {
                    UvUpdate::PresenceRequired => send_state(&writer, &id, "connected", None),
                    UvUpdate::PinRequired(req) => {
                        warn!("the phone asked for a client PIN, which hybrid does not use; cancelling");
                        req.cancel();
                    }
                    UvUpdate::PinNotSet(req) => {
                        warn!("the phone asked to set a client PIN, which hybrid does not use; cancelling");
                        req.cancel();
                    }
                    UvUpdate::UvRetry { attempts_left } => {
                        debug!(?attempts_left, "user verification retry")
                    }
                    _ => {}
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

fn send_state(writer: &Writer, id: &str, state: &str, detail: Option<&str>) {
    let mut msg = json!({ "type": "state", "id": id, "state": state });
    if let Some(detail) = detail {
        msg["detail"] = Value::String(detail.to_string());
    }
    writer.send(&msg);
}

/// Fills in the members a PublicKeyCredential must expose even if the library
/// left them out.
fn finalize(is_create: bool, mut credential: Value, transport: &str) -> Value {
    if credential.get("authenticatorAttachment").is_none() {
        credential["authenticatorAttachment"] = json!("cross-platform");
    }
    if is_create {
        if let Some(response) = credential.get_mut("response") {
            let missing = response
                .get("transports")
                .and_then(Value::as_array)
                .map(|a| a.is_empty())
                .unwrap_or(true);
            if missing {
                response["transports"] = json!([transport]);
            }
        }
    }
    credential
}

fn parse_origin(
    origin: &str,
    top_origin: Option<&str>,
    cross_origin: bool,
) -> Result<RequestOrigin, Failure> {
    let parsed = Origin::try_from(origin)
        .map_err(|e| Failure::new("SecurityError", format!("invalid origin {origin}: {e:?}")))?;
    match top_origin {
        Some(top) if cross_origin || top != origin => {
            let top_parsed = Origin::try_from(top).map_err(|e| {
                Failure::new("SecurityError", format!("invalid top-level origin {top}: {e:?}"))
            })?;
            Ok(RequestOrigin::new_cross_origin(parsed, top_parsed))
        }
        _ => Ok(RequestOrigin::new(parsed)),
    }
}

#[allow(unreachable_patterns)]
fn map_create_prepare_error(err: MakeCredentialPrepareError) -> Failure {
    match err {
        MakeCredentialPrepareError::EncodingError(e) => {
            Failure::new("EncodingError", format!("invalid request: {e}"))
        }
        MakeCredentialPrepareError::InvalidRelyingPartyId(_)
        | MakeCredentialPrepareError::MismatchingRelyingPartyId(..)
        | MakeCredentialPrepareError::InvalidAppId(_) => Failure::new("SecurityError", err.to_string()),
        _ => Failure::new("NotSupportedError", err.to_string()),
    }
}

#[allow(unreachable_patterns)]
fn map_get_prepare_error(err: GetAssertionPrepareError) -> Failure {
    match err {
        GetAssertionPrepareError::EncodingError(e) => {
            Failure::new("EncodingError", format!("invalid request: {e}"))
        }
        GetAssertionPrepareError::InvalidRelyingPartyId(_)
        | GetAssertionPrepareError::MismatchingRelyingPartyId(..)
        | GetAssertionPrepareError::InvalidAppId(_) => Failure::new("SecurityError", err.to_string()),
        GetAssertionPrepareError::UnexpectedLengthError(..)
        | GetAssertionPrepareError::NotSupported(_) => {
            Failure::new("NotSupportedError", err.to_string())
        }
        _ => Failure::new("NotSupportedError", err.to_string()),
    }
}

#[allow(unreachable_patterns)]
fn map_webauthn_error(err: WebAuthnError<PxpError>) -> Outcome {
    match err {
        WebAuthnError::Ctap(ctap) => map_ctap_error(ctap),
        WebAuthnError::Transport(transport) => Outcome::Retry(transport.to_string()),
        WebAuthnError::Platform(PlatformError::Cancelled) => {
            Outcome::Fatal(Failure::new("AbortError", "The operation was cancelled."))
        }
        WebAuthnError::Platform(platform) => {
            Outcome::Fatal(Failure::new("NotAllowedError", platform.to_string()))
        }
        other => Outcome::Fatal(Failure::new("NotAllowedError", other.to_string())),
    }
}

fn map_ctap_error(err: CtapError) -> Outcome {
    let fatal = |name: &'static str, message: String| Outcome::Fatal(Failure::new(name, message));
    match err {
        CtapError::NoCredentials => {
            fatal("NotAllowedError", "Your phone has no passkey for this site.".into())
        }
        CtapError::CredentialExcluded => fatal(
            "InvalidStateError",
            "A passkey for this account already exists on your phone.".into(),
        ),
        CtapError::OperationDenied | CtapError::NotAllowed | CtapError::KeepAliveCancel => {
            fatal("NotAllowedError", "The request was declined on your phone.".into())
        }
        CtapError::UserActionTimeout | CtapError::ActionTimeout | CtapError::Timeout => {
            fatal("NotAllowedError", "Your phone did not respond in time.".into())
        }
        CtapError::UnsupportedAlgorithm
        | CtapError::UnsupportedOption
        | CtapError::UnsupportedExtension
        | CtapError::InvalidOption => fatal(
            "NotSupportedError",
            format!("Your phone does not support this request ({err})."),
        ),
        CtapError::PINAuthBlocked | CtapError::PINBlocked | CtapError::UvBlocked => fatal(
            "NotAllowedError",
            format!("User verification is blocked on your phone ({err})."),
        ),
        other => fatal("NotAllowedError", format!("Your phone reported an error: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(outcome: Outcome) -> Failure {
        match outcome {
            Outcome::Fatal(f) => f,
            Outcome::Retry(r) => panic!("expected a fatal outcome, got retry: {r}"),
        }
    }

    #[test]
    fn finalize_fills_attachment_and_transports() {
        let create = finalize(true, json!({ "response": { "transports": [] } }), "hybrid");
        assert_eq!(create["authenticatorAttachment"], "cross-platform");
        assert_eq!(create["response"]["transports"], json!(["hybrid"]));

        let kept = finalize(
            true,
            json!({ "authenticatorAttachment": "platform", "response": { "transports": ["internal"] } }),
            "usb",
        );
        assert_eq!(kept["authenticatorAttachment"], "platform");
        assert_eq!(kept["response"]["transports"], json!(["internal"]));

        let get = finalize(false, json!({ "response": {} }), "hybrid");
        assert_eq!(get["authenticatorAttachment"], "cross-platform");
        assert!(get["response"].get("transports").is_none());
    }

    async fn prepare(cmd: &str, extra: Value) -> Prepared {
        let origin = parse_origin("https://example.org", None, false).unwrap();
        let psl = crate::suffix_list::load();
        let settings = RequestSettings {
            origin: OriginValidation::Validate {
                public_suffix_list: psl.as_ref(),
                related_origins: RelatedOrigins::Disabled,
            },
        };
        let mut options = match cmd {
            "create" => json!({
                "challenge": "AAAA", "rp": { "id": "example.org", "name": "x" },
                "user": { "id": "AQ", "name": "u", "displayName": "U" },
                "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            }),
            _ => json!({ "challenge": "AAAA", "rpId": "example.org" }),
        };
        for (k, v) in extra.as_object().unwrap() {
            options[k] = v.clone();
        }
        let options = options.to_string();
        if cmd == "create" {
            Prepared::Create(MakeCredentialRequest::prepare(&origin, &options, &settings).await.unwrap())
        } else {
            Prepared::Get(GetAssertionRequest::prepare(&origin, &options, &settings).await.unwrap())
        }
    }

    #[tokio::test]
    async fn keys_are_only_asked_when_they_could_answer() {
        let allow = |t: Value| json!({ "allowCredentials": [{ "type": "public-key", "id": "AQ", "transports": t }] });
        assert!(prepare("get", json!({})).await.accepts_security_key());
        assert!(prepare("get", allow(json!([]))).await.accepts_security_key());
        assert!(prepare("get", allow(json!(["usb", "nfc"]))).await.accepts_security_key());
        assert!(!prepare("get", allow(json!(["hybrid", "internal"]))).await.accepts_security_key());
        assert!(prepare("create", json!({})).await.accepts_security_key());
        let platform = json!({ "authenticatorSelection": { "authenticatorAttachment": "platform" } });
        assert!(!prepare("create", platform).await.accepts_security_key());
    }

    #[test]
    fn same_origin_requests_have_no_top_origin() {
        let o = parse_origin("https://example.com", None, false).unwrap();
        assert!(!o.is_cross_origin());
        let o = parse_origin("https://example.com", Some("https://example.com"), false).unwrap();
        assert!(!o.is_cross_origin());
    }

    #[test]
    fn cross_origin_frames_carry_the_top_origin() {
        let o = parse_origin("https://idp.example", Some("https://shop.example"), false).unwrap();
        assert!(o.is_cross_origin());
        // A inside B inside A: same origin as the top, still cross-origin.
        let o = parse_origin("https://a.example", Some("https://a.example"), true).unwrap();
        assert!(o.is_cross_origin());
    }

    #[test]
    fn invalid_origins_are_security_errors() {
        assert_eq!(parse_origin("http://example.com", None, false).unwrap_err().name, "SecurityError");
        assert_eq!(
            parse_origin("https://example.com", Some("ftp://x"), true).unwrap_err().name,
            "SecurityError"
        );
    }

    #[test]
    fn ctap_errors_map_to_dom_exceptions() {
        assert_eq!(failure(map_ctap_error(CtapError::NoCredentials)).name, "NotAllowedError");
        assert_eq!(failure(map_ctap_error(CtapError::CredentialExcluded)).name, "InvalidStateError");
        assert_eq!(failure(map_ctap_error(CtapError::OperationDenied)).name, "NotAllowedError");
        assert_eq!(failure(map_ctap_error(CtapError::UnsupportedAlgorithm)).name, "NotSupportedError");
        assert_eq!(failure(map_ctap_error(CtapError::UvBlocked)).name, "NotAllowedError");
    }

    #[test]
    fn cancellation_is_an_abort_and_ctap_errors_pass_through() {
        let err: WebAuthnError<PxpError> = WebAuthnError::Platform(PlatformError::Cancelled);
        assert_eq!(failure(map_webauthn_error(err)).name, "AbortError");
        let err: WebAuthnError<PxpError> = WebAuthnError::Ctap(CtapError::NoCredentials);
        assert_eq!(failure(map_webauthn_error(err)).message, "Your phone has no passkey for this site.");
    }
}
