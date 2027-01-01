//! `StatsD` over UDP, with `DogStatsD` tags (`|#key:value`), which Datadog, Telegraf and
//! `prometheus/statsd_exporter` accept.

use std::fmt::Write as _;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context as _;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{Sink, Tag, join};

/// Keeps a packet within a typical Ethernet MTU.
pub(super) const MAX_PACKET: usize = 1432;
/// Bounds how long a measurement waits in the buffer.
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);

/// Buffers lines and sends them when the buffer is full, every [`FLUSH_INTERVAL`], and
/// on close. Send errors (no listener yet, for example) are dropped: metrics must never
/// fail or block the program.
pub(super) struct StatsD {
    prefix: String,
    socket: UdpSocket,
    buf: Mutex<Vec<u8>>,
    cancel: CancellationToken,
    flusher: Mutex<Option<JoinHandle<()>>>,
    /// A too-long line was dropped and reported.
    warned_long: AtomicBool,
}

impl StatsD {
    pub(super) fn start(addr: &str, prefix: &str) -> anyhow::Result<std::sync::Arc<Self>> {
        // Prefer IPv4 when a name has both (localhost): StatsD daemons commonly bind
        // 127.0.0.1 or 0.0.0.0, and UDP can't tell us nobody is listening.
        let resolved: Vec<SocketAddr> = addr
            .to_socket_addrs()
            .with_context(|| format!("statsd: {addr:?} is not a reachable host:port"))?
            .collect();
        let target = resolved
            .iter()
            .find(|a| a.is_ipv4())
            .or(resolved.first())
            .copied()
            .with_context(|| format!("statsd: {addr:?} resolves to no address"))?;
        let local: SocketAddr = if target.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let socket = UdpSocket::bind(local).context("statsd")?;
        socket.connect(target).context("statsd")?;
        socket.set_nonblocking(true).context("statsd")?;

        let s = std::sync::Arc::new(Self {
            prefix: prefix.to_string(),
            socket,
            buf: Mutex::new(Vec::with_capacity(MAX_PACKET)),
            cancel: CancellationToken::new(),
            flusher: Mutex::new(None),
            warned_long: AtomicBool::new(false),
        });
        let weak = std::sync::Arc::downgrade(&s);
        let cancel = s.cancel.clone();
        let flusher = tokio::spawn(async move {
            let mut tick = tokio::time::interval(FLUSH_INTERVAL);
            loop {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    _ = tick.tick() => match weak.upgrade() {
                        Some(s) => s.flush(),
                        None => return,
                    },
                }
            }
        });
        *s.flusher.lock().unwrap_or_else(PoisonError::into_inner) = Some(flusher);
        Ok(s)
    }

    fn write(&self, name: &str, value: &str, kind: &str, tags: &[Tag]) {
        let mut line = escape(&join(&self.prefix, ".", name));
        let _ = write!(line, ":{value}|{kind}");
        for (i, (k, v)) in tags.iter().enumerate() {
            line.push_str(if i == 0 { "|#" } else { "," });
            line.push_str(&escape(k));
            line.push(':');
            line.push_str(&escape(v));
        }

        // A packet can only be split between lines, so a line that can't fit in one is
        // dropped rather than sent as a datagram the network may refuse.
        if line.len() > MAX_PACKET {
            if !self.warned_long.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    metric = %name.chars().take(64).collect::<String>(),
                    bytes = line.len(),
                    "Dropping StatsD measurement too long for one packet"
                );
            }
            return;
        }
        let mut buf = self.buf.lock().unwrap_or_else(PoisonError::into_inner);
        if !buf.is_empty() && buf.len() + 1 + line.len() > MAX_PACKET {
            self.send(&mut buf);
        }
        if !buf.is_empty() {
            buf.push(b'\n');
        }
        buf.extend_from_slice(line.as_bytes());
    }

    fn flush(&self) {
        let mut buf = self.buf.lock().unwrap_or_else(PoisonError::into_inner);
        self.send(&mut buf);
    }

    fn send(&self, buf: &mut Vec<u8>) {
        if !buf.is_empty() {
            let _ = self.socket.send(buf);
            buf.clear();
        }
    }

    pub(super) async fn close(&self) {
        self.cancel.cancel();
        let flusher = self
            .flusher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(flusher) = flusher {
            let _ = flusher.await;
        }
        self.flush();
    }
}

impl Sink for StatsD {
    fn count(&self, name: &str, n: u64, tags: &[Tag]) {
        self.write(name, &n.to_string(), "c", tags);
    }

    fn gauge(&self, name: &str, value: f64, tags: &[Tag]) {
        // A gauge value with a sign is a relative change in StatsD; reset to 0 first
        // so a negative value is set, not subtracted.
        if value < 0.0 {
            self.write(name, "0", "g", tags);
        }
        self.write(name, &value.to_string(), "g", tags);
    }

    fn observe(&self, name: &str, value: f64, tags: &[Tag]) {
        self.write(name, &value.to_string(), "h", tags);
    }
}

/// Replaces the characters that delimit `StatsD` fields and tags.
pub(super) fn escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            ':' | '|' | '@' | '#' | ',' | '\n' | ' ' => '_',
            c => c,
        })
        .collect()
}
