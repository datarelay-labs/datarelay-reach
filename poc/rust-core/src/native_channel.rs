//! Bounded, inherited-stream native proof adapter candidate. The trusted
//! parent owns the native browser and all identity/session information.
//! Fixed commands and outcome bytes only. No arbitrary API or secret transport.
use crate::{
    adapter::{AdapterFuture, NativeAdapter},
    gateway::{NativeOutcome, NativeRead},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Mutex,
};

const MAX_LINE: usize = 64;
const MAX_CONTROL: usize = 65536;
struct Channel<R, W> {
    reader: R,
    writer: W,
    usable: bool,
    disposed: bool,
}
pub struct ProofChannel<R, W> {
    channel: Mutex<Channel<R, W>>,
}
impl<R: AsyncRead + Unpin + Send + 'static, W: AsyncWrite + Unpin + Send + 'static>
    ProofChannel<R, W>
{
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            channel: Mutex::new(Channel {
                reader,
                writer,
                usable: true,
                disposed: false,
            }),
        }
    }
    /// Private trusted parent control frames. This is never an MCP ingress.
    /// The controller must serialize calls and cancel this read permanently
    /// on terminal state; a partial cancelled frame is not reusable.
    pub async fn read_control(&self) -> Option<serde_json::Value> {
        let mut ch = self.channel.lock().await;
        if !ch.usable || ch.disposed {
            return None;
        }
        if ch.reader.read_u8().await.ok()? != b'@' {
            ch.usable = false;
            return None;
        }
        // Once a frame has started, cancellation must not permit its tail
        // to be interpreted as a native proof response.
        ch.usable = false;
        let mut value = Vec::new();
        loop {
            let b = ch.reader.read_u8().await.ok()?;
            if b == b'\n' {
                break;
            }
            if value.len() == MAX_CONTROL {
                ch.usable = false;
                return None;
            }
            value.push(b);
        }
        match serde_json::from_slice(&value) {
            Ok(v) => {
                ch.usable = true;
                Some(v)
            }
            Err(_) => {
                ch.usable = false;
                None
            }
        }
    }
    /// Bounded repository-owned control result; no raw native data.
    pub async fn write_control(&self, value: &serde_json::Value) -> bool {
        let Ok(bytes) = serde_json::to_vec(value) else {
            return false;
        };
        if bytes.len() > MAX_CONTROL {
            return false;
        }
        let mut ch = self.channel.lock().await;
        ch.writer.write_all(b"@").await.is_ok()
            && ch.writer.write_all(&bytes).await.is_ok()
            && ch.writer.write_all(b"\n").await.is_ok()
            && ch.writer.flush().await.is_ok()
    }
    async fn exchange(&self, cmd: &'static [u8], allowed: &[&[u8]]) -> Option<Vec<u8>> {
        let mut ch = self.channel.lock().await;
        if !ch.usable || ch.disposed {
            return None;
        }
        // Cancellation, EOF, malformed or mismatched reply permanently poisons
        // this channel. Never consume a late response as the next operation.
        ch.usable = false;
        ch.writer.write_all(cmd).await.ok()?;
        ch.writer.flush().await.ok()?;
        let mut value = Vec::with_capacity(MAX_LINE);
        loop {
            let b = ch.reader.read_u8().await.ok()?;
            if b == b'\n' {
                break;
            }
            if value.len() == MAX_LINE || !b.is_ascii_lowercase() && b != b'_' {
                return None;
            }
            value.push(b);
        }
        if !allowed.contains(&value.as_slice()) {
            return None;
        }
        ch.usable = true;
        if cmd == b"dispose\n" {
            ch.disposed = true;
        }
        Some(value)
    }
}
impl<R: AsyncRead + Unpin + Send + 'static, W: AsyncWrite + Unpin + Send + 'static> NativeAdapter
    for ProofChannel<R, W>
{
    fn read(&self, op: NativeRead) -> AdapterFuture<'_, NativeOutcome> {
        Box::pin(async move {
            let (cmd, success): (&[u8], &[u8]) = match op {
                NativeRead::Status => (b"status\n", b"authenticated"),
                NativeRead::CurrentUser => (b"current_user\n", b"current_user_verified"),
            };
            match self
                .exchange(cmd, &[success, b"anonymous", b"identity_lost", b"invalid"])
                .await
                .as_deref()
            {
                Some(b"authenticated") => NativeOutcome::Authenticated,
                Some(b"current_user_verified") => NativeOutcome::CurrentUserVerified,
                Some(b"anonymous") => NativeOutcome::Anonymous,
                Some(b"identity_lost") => NativeOutcome::IdentityLost,
                Some(b"invalid") => NativeOutcome::Invalid,
                _ => NativeOutcome::IdentityLost,
            }
        })
    }
    fn logout(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async move {
            self.exchange(b"logout\n", &[b"logout_verified", b"outcome_unknown"])
                .await
                .as_deref()
                == Some(b"logout_verified")
        })
    }
    fn dispose(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async move {
            self.exchange(b"dispose\n", &[b"disposed", b"disposal_failed"])
                .await
                .as_deref()
                == Some(b"disposed")
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[tokio::test]
    async fn fixed_protocol_and_close() {
        let (a, b) = tokio::io::duplex(256);
        let (r, w) = tokio::io::split(a);
        let (mut r2, mut w2) = tokio::io::split(b);
        let adapter = ProofChannel::new(r, w);
        let parent = tokio::spawn(async move {
            for (cmd, reply) in [
                (b"status\n".as_slice(), b"anonymous\n".as_slice()),
                (b"current_user\n", b"anonymous\n"),
                (b"logout\n", b"outcome_unknown\n"),
                (b"dispose\n", b"disposed\n"),
            ] {
                let mut line = vec![0; cmd.len()];
                r2.read_exact(&mut line).await.unwrap();
                assert_eq!(line, cmd);
                w2.write_all(reply).await.unwrap();
            }
        });
        assert_eq!(
            adapter.read(NativeRead::Status).await,
            NativeOutcome::Anonymous
        );
        assert_eq!(
            adapter.read(NativeRead::CurrentUser).await,
            NativeOutcome::Anonymous
        );
        assert!(!adapter.logout().await);
        assert!(adapter.dispose().await);
        assert!(!adapter.dispose().await);
        parent.await.unwrap();
    }
    #[tokio::test]
    async fn cancelled_channel_cannot_reuse_late_response() {
        let (a, b) = tokio::io::duplex(256);
        let (r, w) = tokio::io::split(a);
        let (mut r2, mut w2) = tokio::io::split(b);
        let adapter = ProofChannel::new(r, w);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), adapter.read(NativeRead::Status))
                .await
                .is_err()
        );
        let mut command = [0; 7];
        r2.read_exact(&mut command).await.unwrap();
        assert_eq!(&command, b"status\n");
        w2.write_all(b"authenticated\n").await.unwrap();
        assert_eq!(
            adapter.read(NativeRead::Status).await,
            NativeOutcome::IdentityLost
        );
        assert!(!adapter.dispose().await);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), r2.read_u8())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn rejects_wrong_operation_response_and_oversize() {
        for reply in [
            b"current_user_verified\n".to_vec(),
            [vec![b'a'; 65], vec![b'\n']].concat(),
            b"{\"secret\":true}\n".to_vec(),
        ] {
            let (a, b) = tokio::io::duplex(256);
            let (r, w) = tokio::io::split(a);
            let (_r2, mut w2) = tokio::io::split(b);
            let adapter = ProofChannel::new(r, w);
            w2.write_all(&reply).await.unwrap();
            assert_eq!(
                adapter.read(NativeRead::Status).await,
                NativeOutcome::IdentityLost
            );
            assert!(!adapter.dispose().await);
        }
    }
}
