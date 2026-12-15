//! WebExtensions native messaging framing: 4-byte native-endian length + JSON.

use std::io::{Read, Write};
use std::sync::Mutex;

use serde_json::Value;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Firefox allows up to 4 GB browser -> host; we cap far lower.
const MAX_INCOMING: usize = 64 * 1024 * 1024;
/// Firefox rejects host -> browser messages above 1 MB.
const MAX_OUTGOING: usize = 1024 * 1024;

/// Reads framed JSON messages from stdin on a blocking thread.
pub fn spawn_stdin_reader() -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel(32);
    std::thread::Builder::new()
        .name("stdin-reader".into())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut stdin = stdin.lock();
            loop {
                let mut len = [0u8; 4];
                if stdin.read_exact(&mut len).is_err() {
                    break;
                }
                let len = u32::from_ne_bytes(len) as usize;
                if len > MAX_INCOMING {
                    warn!(len, "incoming message too large; closing");
                    break;
                }
                let mut buf = vec![0u8; len];
                if stdin.read_exact(&mut buf).is_err() {
                    break;
                }
                match serde_json::from_slice::<Value>(&buf) {
                    Ok(v) => {
                        if tx.blocking_send(v).is_err() {
                            break;
                        }
                    }
                    Err(e) => warn!(%e, "ignoring malformed message"),
                }
            }
            debug!("stdin reader finished");
        })
        .expect("failed to spawn stdin reader thread");
    rx
}

/// Why a message could not be delivered to the browser.
#[derive(Debug, PartialEq, Eq)]
pub enum SendError {
    /// The message is larger than the browser accepts (1 MB).
    TooLarge(usize),
    /// Serialisation or the stdout write failed.
    Failed,
}

/// Serialises framed JSON messages to stdout; safe to share between tasks.
pub struct Writer {
    stdout: Mutex<std::io::Stdout>,
}

impl Writer {
    pub fn new() -> Self {
        Self { stdout: Mutex::new(std::io::stdout()) }
    }

    /// Sends a message, logging (and otherwise ignoring) failures. Use
    /// [`Writer::try_send`] where a lost message must be reported instead.
    pub fn send(&self, msg: &Value) {
        let _ = self.try_send(msg);
    }

    pub fn try_send(&self, msg: &Value) -> Result<(), SendError> {
        let bytes = encode(msg)?;
        let mut out = self.stdout.lock().unwrap_or_else(|p| p.into_inner());
        let len = (bytes.len() as u32).to_ne_bytes();
        out.write_all(&len)
            .and_then(|_| out.write_all(&bytes))
            .and_then(|_| out.flush())
            .map_err(|e| {
                warn!(%e, "could not write to stdout");
                SendError::Failed
            })
    }
}

/// Serialises a message and checks it against the browser's size limit.
fn encode(msg: &Value) -> Result<Vec<u8>, SendError> {
    let bytes = serde_json::to_vec(msg).map_err(|e| {
        warn!(%e, "could not serialise outgoing message");
        SendError::Failed
    })?;
    if bytes.len() > MAX_OUTGOING {
        warn!(len = bytes.len(), "outgoing message exceeds the 1 MB limit; dropped");
        return Err(SendError::TooLarge(bytes.len()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn small_messages_encode() {
        assert!(encode(&json!({"type": "pong"})).is_ok());
    }

    #[test]
    fn oversized_messages_are_rejected() {
        let big = "x".repeat(MAX_OUTGOING);
        assert!(matches!(encode(&json!({ "blob": big })), Err(SendError::TooLarge(n)) if n > MAX_OUTGOING));
    }
}
