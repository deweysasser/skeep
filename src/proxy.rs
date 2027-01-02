//! The data plane: the forward proxy that agents connect to.
//!
//! An agent sends `CONNECT host:port` with its token in `Proxy-Authorization`. The
//! proxy resolves the host once, asks the policy what to do with that address, and
//! then either refuses, relays bytes untouched (passthrough), or terminates TLS,
//! injects the agent's secrets into each request and forwards it over its own
//! verified TLS connection (intercept).
//!
//! Every error path refuses the request. Nothing is ever forwarded "without the
//! secret instead".

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow};
use base64::Engine;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::ca::{Alpn, Authority};
use crate::net::{Host, canonical, parse_host_port};
use crate::policy::{Agent, Decision, Injection, Policy, Reason};
use crate::secret::{REDACTED, Secret};
use crate::stats;

/// Time allowed for a client to send its request head.
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
/// The same, on the proxy's own listener, where the client may not have said who it is.
const FIRST_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a relay of raw bytes (a passthrough tunnel, or a WebSocket) may carry
/// nothing in either direction before it is closed.
const RELAY_IDLE: Duration = Duration::from_secs(300);
/// How often an intercepted HTTP/2 client is asked whether it is still there, and how
/// long it has to answer.
const H2_PING: Duration = Duration::from_secs(30);
const H2_PING_TIMEOUT: Duration = Duration::from_secs(20);
/// Time allowed for a name to resolve.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Time allowed for a TCP connection to one upstream address.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for a TLS handshake, on either side.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest request head accepted.
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Most headers accepted in one request.
const MAX_HEADERS: usize = 128;
/// Most addresses tried for one host.
const MAX_ADDRESSES: usize = 8;
/// Name lookups in progress at once.
const MAX_LOOKUPS: usize = 64;

type Body = BoxBody<Bytes, hyper::Error>;

/// Headers that belong to one hop and are never forwarded.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-authenticate",
    "proxy-authorization",
    "transfer-encoding",
    "upgrade",
    "te",
    "keep-alive",
    "proxy-connection",
];

/// One of the proxy's connection slots. Whatever serves a client connection holds a
/// clone, including the tunnel that outlives the `CONNECT` request, so the limit counts
/// open tunnels and not only connections still exchanging headers.
type Slot = Arc<Held>;

/// How the connection slots are shared out, so that no one client has them all.
#[derive(Debug)]
struct Limits {
    /// Connections that have not authenticated, oldest first, by the address they
    /// come from. Each can be told to end.
    unproven: std::sync::Mutex<HashMap<IpAddr, Vec<(u64, CancellationToken)>>>,
    /// Connections by the agent they authenticated as.
    agents: std::sync::Mutex<HashMap<String, usize>>,
    next: AtomicU64,
    per_peer: usize,
    per_agent: usize,
}

impl Limits {
    fn new(max_connections: usize) -> Self {
        Self {
            unproven: std::sync::Mutex::default(),
            agents: std::sync::Mutex::default(),
            next: AtomicU64::new(0),
            // Four addresses that say nothing, or two agents, are needed to fill the
            // proxy; one cannot.
            per_peer: (max_connections / 4).max(1),
            per_agent: (max_connections / 2).max(1),
        }
    }

    fn forget(&self, peer: IpAddr, id: u64) {
        let mut unproven = self
            .unproven
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(list) = unproven.get_mut(&peer) {
            list.retain(|(other, _)| *other != id);
            if list.is_empty() {
                unproven.remove(&peer);
            }
        }
    }
}

/// One connection slot, counted against its peer's address until the client
/// authenticates and against that agent from then on.
pub struct Held {
    _permit: OwnedSemaphorePermit,
    limits: Arc<Limits>,
    peer: IpAddr,
    id: u64,
    /// Cancelled when the connection must make way: it has not authenticated and
    /// its address has opened too many more since.
    evicted: CancellationToken,
    agent: std::sync::Mutex<Option<String>>,
}

impl Held {
    /// Counts a new connection against its address. When the address has its share
    /// of connections that have not authenticated, the oldest of them is ended: an
    /// agent says who it is at once, so the one that has waited longest is the one
    /// least likely to be an agent. Refusing the new one instead would let whoever
    /// holds the share keep every agent at that address out.
    fn new(permit: OwnedSemaphorePermit, limits: Arc<Limits>, peer: IpAddr) -> Self {
        let id = limits.next.fetch_add(1, Ordering::Relaxed);
        let evicted = CancellationToken::new();
        {
            let mut unproven = limits
                .unproven
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let list = unproven.entry(peer).or_default();
            list.push((id, evicted.clone()));
            if list.len() > limits.per_peer {
                list.remove(0).1.cancel();
            }
        }
        Self {
            _permit: permit,
            limits,
            peer,
            id,
            evicted,
            agent: std::sync::Mutex::new(None),
        }
    }

    /// Counts the connection as this agent's. False when the agent has its share.
    fn prove(&self, agent: &str) -> bool {
        let mut mine = self
            .agent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if mine.is_some() {
            return true;
        }
        {
            let mut agents = self
                .limits
                .agents
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = agents.entry(agent.to_string()).or_insert(0);
            if *n >= self.limits.per_agent {
                return false;
            }
            *n += 1;
        }
        self.limits.forget(self.peer, self.id);
        *mine = Some(agent.to_string());
        true
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let agent = self
            .agent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match agent.as_ref() {
            Some(agent) => {
                let mut agents = self
                    .limits
                    .agents
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(n) = agents.get_mut(agent) {
                    *n -= 1;
                    if *n == 0 {
                        agents.remove(agent);
                    }
                }
            }
            None => self.limits.forget(self.peer, self.id),
        }
    }
}

/// A stream that notes when bytes last moved through it.
struct Watched<S> {
    inner: S,
    seen: Arc<AtomicU64>,
    since: Instant,
}

impl<S> Watched<S> {
    fn touch(&self) {
        self.seen
            .store(self.since.elapsed().as_secs(), Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.touch();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Relays bytes both ways until either side ends, or nothing has moved for
/// [`RELAY_IDLE`]. Gives the bytes sent each way, when it ended of itself.
async fn relay<A, B>(a: A, b: B) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let since = Instant::now();
    let seen = Arc::new(AtomicU64::new(0));
    let watch = |inner| Watched {
        inner,
        seen: seen.clone(),
        since,
    };
    let (mut a, mut b) = (
        watch(a),
        Watched {
            inner: b,
            seen: seen.clone(),
            since,
        },
    );
    let copy = tokio::io::copy_bidirectional(&mut a, &mut b);
    tokio::pin!(copy);
    loop {
        tokio::select! {
            copied = &mut copy => return copied.unwrap_or((0, 0)),
            () = tokio::time::sleep(RELAY_IDLE / 4) => {
                let quiet = since.elapsed().as_secs() - seen.load(Ordering::Relaxed);
                if quiet >= RELAY_IDLE.as_secs() {
                    return (0, 0);
                }
            }
        }
    }
}

/// How many recent events are kept for the management API to show.
const ACTIVITY_LIMIT: usize = 500;

/// The part of the proxy that changes while it runs, shared with the management API:
/// the current policy, and a short memory of what the proxy has just done.
#[derive(Debug, Default)]
pub struct Shared {
    policy: std::sync::RwLock<Arc<Policy>>,
    activity: std::sync::Mutex<std::collections::VecDeque<Event>>,
    /// Counts policy changes. Open relays watch it so that they can be judged again.
    changed: tokio::sync::watch::Sender<u64>,
}

/// One thing the proxy did, for display. It never holds a secret or a query string.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Event {
    pub time: String,
    pub agent: String,
    pub host: String,
    pub port: u16,
    /// `deny`, `passthrough`, `intercept` (a tunnel opened), `request` or `plain`.
    pub decision: &'static str,
    pub detail: String,
}

impl Shared {
    /// The policy in force now.
    #[must_use]
    pub fn policy(&self) -> Arc<Policy> {
        self.policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the policy. Every decision made after this returns uses the new one,
    /// including the next request on a tunnel that is already open.
    pub fn set_policy(&self, policy: Policy) {
        self.replace(policy, |_| false);
    }

    /// Replaces the policy and drops the recorded activity of the agents `gone`
    /// says yes to, and of agents the new policy does not have.
    ///
    /// What an agent did is not shown to whoever takes its name, or the agent,
    /// next. The list is locked across the change, and `record` keeps nothing from
    /// an agent that is not in the policy in force with the token it used, so a
    /// tunnel that is still closing cannot add to it afterwards.
    pub fn replace(&self, policy: Policy, gone: impl Fn(&str) -> bool) {
        let mut events = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        events.retain(|event| policy.agent(&event.agent).is_some() && !gone(&event.agent));
        *self
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(policy);
        drop(events);
        // After the policy is in place, so that whoever wakes sees the new one.
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The most recent events, newest first.
    #[must_use]
    pub fn activity(&self, limit: usize) -> Vec<Event> {
        let events = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        events.iter().rev().take(limit).cloned().collect()
    }

    fn record(
        &self,
        agent: &Agent,
        host: &Host,
        port: u16,
        decision: &'static str,
        detail: String,
    ) {
        let event = Event {
            time: jiff::Timestamp::now().to_string(),
            agent: agent.name.clone(),
            host: host.to_string(),
            port,
            decision,
            detail,
        };
        let mut events = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Asked with the list locked: see `replace`.
        let current = self.policy().agent(&agent.name);
        if current.is_none_or(|now| now.token.to_hex() != agent.token.to_hex()) {
            return;
        }
        if events.len() == ACTIVITY_LIMIT {
            events.pop_front();
        }
        events.push_back(event);
    }
}

/// The proxy: a policy, a certificate authority, and the trust used for upstream TLS.
#[derive(Debug)]
pub struct Proxy {
    shared: Arc<Shared>,
    /// The management listener, which the proxy never connects to.
    manage: Option<SocketAddr>,
    ca: Arc<Authority>,
    roots: Arc<rustls::RootCertStore>,
    slots: Arc<Semaphore>,
    limits: Arc<Limits>,
    /// Name lookups run on a shared pool of threads and cannot be cancelled; this
    /// keeps slow ones from taking all of it.
    lookups: Arc<Semaphore>,
}

impl Proxy {
    /// Builds a proxy that serves at most `max_connections` at once and trusts the
    /// system's certificate authorities plus `extra_ca` for upstream servers.
    ///
    /// # Errors
    ///
    /// Fails when an extra CA file cannot be read.
    pub fn new(
        policy: Policy,
        ca: Authority,
        extra_ca: &[std::path::PathBuf],
        max_connections: usize,
    ) -> anyhow::Result<Self> {
        use rustls_pki_types::pem::PemObject;

        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(native.certs);
        for path in extra_ca {
            let certs = CertificateDer::pem_file_iter(path)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|e| anyhow!("cannot read CA certificates from {}: {e}", path.display()))?;
            if certs.is_empty() {
                anyhow::bail!("{} holds no certificate", path.display());
            }
            for cert in certs {
                roots
                    .add(cert)
                    .with_context(|| format!("invalid CA certificate in {}", path.display()))?;
            }
        }
        if roots.is_empty() {
            tracing::warn!(
                "No certificate authorities are trusted; every upstream TLS connection will fail"
            );
        }
        tracing::debug!(
            system = added,
            total = roots.len(),
            "Loaded upstream trust roots"
        );
        Ok(Self {
            shared: Arc::new(Shared {
                policy: std::sync::RwLock::new(Arc::new(policy)),
                activity: std::sync::Mutex::default(),
                changed: tokio::sync::watch::Sender::default(),
            }),
            manage: None,
            ca: Arc::new(ca),
            roots: Arc::new(roots),
            slots: Arc::new(Semaphore::new(max_connections)),
            limits: Arc::new(Limits::new(max_connections)),
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        })
    }

    /// The state the management API reads and changes.
    #[must_use]
    pub fn shared(&self) -> Arc<Shared> {
        self.shared.clone()
    }

    /// The certificate agents must trust, as PEM.
    #[must_use]
    pub fn ca_pem(&self) -> String {
        self.ca.cert_pem().to_string()
    }

    /// Names the management listener, so that no agent can be proxied to it.
    pub fn refuse_management(&mut self, listener: SocketAddr) {
        self.manage = Some(listener);
    }

    /// Whether `ip:port` is the management listener. One bound to every interface is
    /// at every address this machine has, public ones included, and those are not
    /// known here; so its port is refused at every address.
    fn is_management(manage: Option<SocketAddr>, ip: IpAddr, port: u16) -> bool {
        manage.is_some_and(|m| {
            m.port() == port && (m.ip().is_unspecified() || canonical(m.ip()) == canonical(ip))
        })
    }

    /// Serves connections from `listener` until `cancel` is cancelled.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, cancel: CancellationToken) {
        loop {
            // Take a slot before accepting, so a flood waits in the kernel's queue
            // instead of in this process's memory.
            let slot = tokio::select! {
                () = cancel.cancelled() => return,
                slot = self.slots.clone().acquire_owned() => match slot {
                    Ok(slot) => slot,
                    Err(_) => return,
                },
            };
            let (stream, peer) = tokio::select! {
                () = cancel.cancelled() => return,
                accepted = listener.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Accepting a connection failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let slot = Held::new(slot, self.limits.clone(), peer.ip());
            let proxy = self.clone();
            tokio::spawn(async move {
                proxy.client(stream, peer, Arc::new(slot)).await;
            });
        }
    }

    /// One client connection: plain HTTP/1.1 carrying `CONNECT` or absolute-form requests.
    async fn client(self: Arc<Self>, stream: TcpStream, peer: SocketAddr, slot: Slot) {
        let _ = stream.set_nodelay(true);
        let evicted = slot.evicted.clone();
        let service = service_fn(move |req| {
            let proxy = self.clone();
            let slot = slot.clone();
            async move { Ok::<_, std::convert::Infallible>(proxy.request(req, peer, slot).await) }
        });
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(FIRST_HEAD_TIMEOUT)
            .max_buf_size(MAX_HEAD_BYTES)
            .max_headers(MAX_HEADERS)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades();
        tokio::select! {
            result = conn => {
                if let Err(e) = result {
                    tracing::debug!(peer = %peer, error = %e, "Client connection ended with an error");
                }
            }
            // Only ever cancelled before the client has authenticated.
            () = evicted.cancelled() => {
                stats::count("requests", 1, &[("decision", "crowded")]);
            }
        }
    }

    async fn request(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: SocketAddr,
        slot: Slot,
    ) -> Response<Body> {
        // Authenticate before anything else: no lookup, no parsing of the target.
        let Some(agent) = self.authenticate(req.headers()) else {
            stats::count("requests", 1, &[("decision", "unauthenticated")]);
            tracing::warn!(peer = %peer, "Rejected a request without a valid agent token");
            let mut res = text(
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "skeep: an agent name and token are required\n",
            );
            res.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"skeep\""),
            );
            // A caller that has not proved who it is does not get to keep the
            // connection, and with it one of the proxy's connection slots.
            res.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            return res;
        };

        if !slot.prove(&agent.name) {
            tracing::warn!(agent = %agent.name, "Refused a connection: the agent has its share open");
            stats::count("requests", 1, &[("decision", "crowded")]);
            let mut res = text(
                StatusCode::SERVICE_UNAVAILABLE,
                "skeep: this agent has too many connections open\n",
            );
            res.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            return res;
        }

        if req.method() == Method::CONNECT {
            self.connect(req, agent, slot).await
        } else if req.uri().scheme_str() == Some("http") {
            self.plain_http(req, agent).await
        } else {
            text(
                StatusCode::BAD_REQUEST,
                "skeep: this is a proxy; send CONNECT, or a request for an http:// URL\n",
            )
        }
    }

    /// The agent named by `Proxy-Authorization: Basic name:token`, if the token is right.
    fn authenticate(&self, headers: &HeaderMap) -> Option<Arc<Agent>> {
        let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let encoded = value
            .as_bytes()
            .strip_prefix(b"Basic ")
            .or_else(|| value.as_bytes().strip_prefix(b"basic "))?;
        let decoded = Secret::new(
            base64::engine::general_purpose::STANDARD
                .decode(encoded.trim_ascii())
                .ok()?,
        );
        let split = decoded.expose().iter().position(|b| *b == b':')?;
        let name = std::str::from_utf8(&decoded.expose()[..split]).ok()?;
        let token = Secret::new(decoded.expose()[split + 1..].to_vec());
        self.shared.policy().authenticate(name, &token)
    }

    /// Resolves the target, judges each address, and connects to the first allowed one.
    async fn open(
        &self,
        agent: &Agent,
        host: &Host,
        port: u16,
    ) -> Result<(TcpStream, IpAddr, Decision), Response<Body>> {
        let policy = self.shared.policy();
        // Before any lookup: looking a name up tells the world's name servers about
        // it, which is a way out for an agent that is allowed nowhere.
        if !policy.could_allow(agent, host, port) {
            let reason = "no secret or rule approves this endpoint";
            self.log_refusal(agent, host, None, port, reason);
            return Err(text(
                StatusCode::FORBIDDEN,
                format!("skeep: {host}:{port} denied: {reason}\n"),
            ));
        }
        let addresses: Vec<IpAddr> = match host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => {
                // The lookup runs on a thread that cannot be stopped, so its turn goes
                // with it: giving up on waiting does not free the turn early.
                let lookups = self.lookups.clone();
                let target = (name.as_str().to_owned(), port);
                let lookup = tokio::time::timeout(RESOLVE_TIMEOUT, async move {
                    let turn = lookups
                        .acquire_owned()
                        .await
                        .map_err(std::io::Error::other)?;
                    tokio::task::spawn_blocking(move || {
                        let _turn = turn;
                        std::net::ToSocketAddrs::to_socket_addrs(&target)
                            .map(Iterator::collect::<Vec<SocketAddr>>)
                    })
                    .await
                    .map_err(std::io::Error::other)?
                })
                .await;
                match lookup {
                    Ok(Ok(found)) => {
                        let mut addresses: Vec<IpAddr> = Vec::new();
                        for ip in found.into_iter().map(|a| a.ip()) {
                            if !addresses.contains(&ip) && addresses.len() < MAX_ADDRESSES {
                                addresses.push(ip);
                            }
                        }
                        addresses
                    }
                    Ok(Err(_)) | Err(_) => vec![],
                }
            }
        };
        if addresses.is_empty() {
            self.log_refusal(agent, host, None, port, "the name does not resolve");
            return Err(text(
                StatusCode::BAD_GATEWAY,
                format!("skeep: {host} does not resolve\n"),
            ));
        }

        // The address judged here is the address connected to: the name is never
        // resolved a second time.
        let mut denial = None;
        let mut failure = None;
        for ip in addresses {
            let decision = destination(&policy, self.manage, agent, host, ip, port);
            if let Decision::Deny(reason) = decision {
                denial.get_or_insert((ip, reason));
                continue;
            }
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, port))).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok((stream, ip, decision));
                }
                Ok(Err(e)) => failure = Some(e.to_string()),
                Err(_) => failure = Some("timed out".into()),
            }
        }
        if let Some(error) = failure {
            tracing::info!(
                agent = %agent.name, host = %host, port, error,
                "Connecting upstream failed"
            );
            return Err(text(
                StatusCode::BAD_GATEWAY,
                format!("skeep: cannot connect to {host}:{port}: {error}\n"),
            ));
        }
        let (ip, reason) = denial.unwrap_or((IpAddr::from([0, 0, 0, 0]), "denied".into()));
        self.log_refusal(agent, host, Some(ip), port, &reason);
        Err(text(
            StatusCode::FORBIDDEN,
            format!("skeep: {host}:{port} denied: {reason}\n"),
        ))
    }

    fn log_refusal(&self, agent: &Agent, host: &Host, ip: Option<IpAddr>, port: u16, reason: &str) {
        self.shared
            .record(agent, host, port, "deny", reason.to_string());
        stats::count("requests", 1, &[("decision", "deny")]);
        tracing::info!(
            agent = %agent.name,
            host = %host,
            address = ip.map(|ip| ip.to_string()),
            port,
            decision = "deny",
            reason,
            "Refused"
        );
    }

    async fn connect(
        self: Arc<Self>,
        req: Request<Incoming>,
        agent: Arc<Agent>,
        slot: Slot,
    ) -> Response<Body> {
        let target = req.uri().authority().map(http::uri::Authority::as_str);
        let Some((host, port)) = target.and_then(|t| parse_host_port(t).ok()) else {
            return text(StatusCode::BAD_REQUEST, "skeep: CONNECT needs host:port\n");
        };
        let (upstream, ip, decision) = match self.open(&agent, &host, port).await {
            Ok(opened) => opened,
            Err(response) => return response,
        };

        let intercept = decision == Decision::Intercept;
        let reason = match &decision {
            Decision::Intercept => "secret".to_string(),
            Decision::Passthrough(Reason::AllAccess) => "all access".to_string(),
            Decision::Passthrough(Reason::Rule(number)) => format!("rule {number}"),
            Decision::Deny(_) => unreachable!("open() returns only allowed connections"),
        };
        let decision = if intercept {
            "intercept"
        } else {
            "passthrough"
        };
        stats::count("requests", 1, &[("decision", decision)]);

        tokio::spawn(async move {
            let started = Instant::now();
            let client = match hyper::upgrade::on(req).await {
                Ok(upgraded) => TokioIo::new(upgraded),
                Err(e) => {
                    tracing::debug!(error = %e, "The client went away before the tunnel opened");
                    return;
                }
            };
            let tunnel = Tunnel {
                agent,
                host,
                port,
                ip,
                _slot: slot,
                shared: self.shared.clone(),
                manage: self.manage,
                intercept,
            };
            tunnel.shared.record(
                &tunnel.agent,
                &tunnel.host,
                port,
                if intercept {
                    "intercept"
                } else {
                    "passthrough"
                },
                format!("connected to {ip} ({reason})"),
            );
            tracing::info!(
                agent = %tunnel.agent.name, host = %tunnel.host, address = %ip, port,
                decision, reason, "Connected"
            );
            if intercept {
                if let Err(e) = self.intercept(client, upstream, Arc::new(tunnel)).await {
                    tracing::info!(error = format!("{e:#}"), "Intercepted connection failed");
                }
            } else {
                let (sent, received) = tokio::select! {
                    copied = relay(client, upstream) => copied,
                    reason = revoked(&tunnel, None) => {
                        close(&tunnel, reason);
                        (0, 0)
                    }
                };
                tracing::info!(
                    agent = %tunnel.agent.name, host = %tunnel.host, address = %ip, port,
                    decision, sent, received,
                    seconds = started.elapsed().as_secs_f64(),
                    "Tunnel closed"
                );
            }
        });

        let mut response = Response::new(empty());
        *response.status_mut() = StatusCode::OK;
        response
    }

    /// A request for an `http://` URL. It is judged like any other destination and
    /// forwarded as it is: secrets are only ever injected over TLS.
    async fn plain_http(
        self: Arc<Self>,
        req: Request<Incoming>,
        agent: Arc<Agent>,
    ) -> Response<Body> {
        let Some(authority) = req.uri().authority() else {
            return text(StatusCode::BAD_REQUEST, "skeep: the URL has no host\n");
        };
        let Ok(host) = Host::parse(authority.host()) else {
            return text(
                StatusCode::BAD_REQUEST,
                "skeep: the URL has an invalid host\n",
            );
        };
        if authority.as_str().contains('@') {
            return text(
                StatusCode::BAD_REQUEST,
                "skeep: credentials in a URL are not accepted\n",
            );
        }
        let port = authority.port_u16().unwrap_or(80);
        let (upstream, ip, decision) = match self.open(&agent, &host, port).await {
            Ok(opened) => opened,
            Err(response) => return response,
        };
        // A secret is only ever put into a request inside TLS. An endpoint approved
        // because a secret is bound to it is not approved for anything else.
        if matches!(decision, Decision::Intercept) {
            let reason =
                "a secret is bound to this endpoint; it is reached with CONNECT and TLS only";
            self.log_refusal(&agent, &host, Some(ip), port, reason);
            return text(
                StatusCode::FORBIDDEN,
                format!("skeep: {host}:{port} denied: {reason}\n"),
            );
        }
        stats::count("requests", 1, &[("decision", "plain")]);

        let started = Instant::now();
        let (method, path) = (req.method().clone(), req.uri().path().to_string());
        let handshake = hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await;
        let Ok((mut sender, conn)) = handshake else {
            return text(
                StatusCode::BAD_GATEWAY,
                "skeep: the upstream connection failed\n",
            );
        };
        tokio::spawn(conn);

        let (mut parts, body) = req.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        parts.uri = origin_form(&parts.uri);
        match HeaderValue::from_str(&host.authority(port, 80)) {
            Ok(host) => parts.headers.insert(header::HOST, host),
            Err(_) => return text(StatusCode::BAD_GATEWAY, "skeep: the host cannot be sent\n"),
        };
        let response = sender.send_request(Request::from_parts(parts, body)).await;
        let status = response.as_ref().map_or(502, |r| r.status().as_u16());
        self.shared.record(
            &agent,
            &host,
            port,
            "plain",
            format!("{method} {path} -> {status}"),
        );
        tracing::info!(
            agent = %agent.name, host = %host, address = %ip, port,
            decision = "plain", method = %method, path, status,
            seconds = started.elapsed().as_secs_f64(),
            "Forwarded"
        );
        match response {
            Ok(mut response) => {
                strip_hop_by_hop(response.headers_mut());
                response.map(BodyExt::boxed)
            }
            Err(_) => text(
                StatusCode::BAD_GATEWAY,
                "skeep: the upstream request failed\n",
            ),
        }
    }

    /// Stands between the agent and the upstream server on one tunnel.
    async fn intercept<C>(
        &self,
        client: C,
        upstream: TcpStream,
        tunnel: Arc<Tunnel>,
    ) -> anyhow::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Read the client's hello first: it says which protocols the client speaks,
        // and the upstream connection must be opened with the same choice.
        let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client);
        let start = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor)
            .await
            .map_err(|_| anyhow!("the client's TLS handshake timed out"))?
            .context("the client did not start a TLS handshake")?;
        let (offered, client_h2, client_h1) = {
            let hello = start.client_hello();
            if let (Some(sni), Host::Name(name)) = (hello.server_name(), &tunnel.host)
                && !sni.eq_ignore_ascii_case(name)
            {
                anyhow::bail!("the TLS server name {sni:?} is not the CONNECT host {name:?}");
            }
            let offers: Option<Vec<Vec<u8>>> =
                hello.alpn().map(|a| a.map(<[u8]>::to_vec).collect());
            let has = |p: &[u8]| offers.as_ref().is_some_and(|o| o.iter().any(|x| x == p));
            (offers.is_some(), has(b"h2"), has(b"http/1.1"))
        };
        if offered && !client_h2 && !client_h1 {
            anyhow::bail!("the client offered no HTTP protocol");
        }

        let mut protocols = Vec::new();
        if client_h2 {
            protocols.push(b"h2".to_vec());
        }
        if client_h1 || !offered {
            protocols.push(b"http/1.1".to_vec());
        }

        let (link, alpn) = match self.upstream_tls(upstream, &tunnel.host, protocols).await {
            Ok(tls) => {
                let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                let link = if h2 {
                    Link::http2(tls).await
                } else {
                    Link::http1(tls).await
                };
                match link {
                    Ok(link) if h2 => (link, Alpn::Http2),
                    Ok(link) => (link, Alpn::Http1),
                    Err(e) => (Link::failed(format!("{e:#}")), Alpn::Http1),
                }
            }
            // Finish the handshake with the client anyway, so it gets an error it can
            // read instead of a dropped connection.
            Err(e) => (Link::failed(format!("{e:#}")), Alpn::Http1),
        };
        if let Link::Failed(error) = &link {
            tracing::info!(
                agent = %tunnel.agent.name, host = %tunnel.host, port = tunnel.port, error,
                "Upstream TLS failed"
            );
        }

        let config = self
            .ca
            .server_config(&tunnel.host, if offered { alpn } else { Alpn::None })?;
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, start.into_stream(config))
            .await
            .map_err(|_| anyhow!("the client's TLS handshake timed out"))?
            .context("the client's TLS handshake failed")?;

        let closed = link.closed();
        let link = Arc::new(link);
        let h2 = alpn == Alpn::Http2;
        let watched = tunnel.clone();
        let service = service_fn(move |req| {
            let (link, tunnel) = (link.clone(), tunnel.clone());
            async move { Ok::<_, std::convert::Infallible>(forward(req, &link, &tunnel, h2).await) }
        });

        // When the upstream connection ends, end the client's too, as a plain tunnel would.
        // When the tunnel is no longer allowed, end it at once, whatever it is carrying.
        if h2 {
            let conn = h2_server().serve_connection(TokioIo::new(tls), service);
            tokio::pin!(conn);
            tokio::select! {
                result = conn.as_mut() => result?,
                () = closed.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    conn.await?;
                }
                // Dropping the connection ends the exchanges in flight on it as well.
                reason = revoked(&watched, None) => close(&watched, reason),
            }
        } else {
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(MAX_HEAD_BYTES)
                .max_headers(MAX_HEADERS)
                .serve_connection(TokioIo::new(tls), service)
                .with_upgrades();
            tokio::pin!(conn);
            tokio::select! {
                result = conn.as_mut() => result?,
                () = closed.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    conn.await?;
                }
                // Dropping the connection ends the exchanges in flight on it as well.
                reason = revoked(&watched, None) => close(&watched, reason),
            }
        }
        Ok(())
    }

    /// Opens verified TLS to the upstream server. Verification cannot be turned off.
    async fn upstream_tls(
        &self,
        stream: TcpStream,
        host: &Host,
        protocols: Vec<Vec<u8>>,
    ) -> anyhow::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| anyhow!("TLS setup failed: {e}"))?
                .with_root_certificates(self.roots.clone())
                .with_no_client_auth();
        config.alpn_protocols = protocols;
        let name = match host {
            Host::Name(name) => ServerName::try_from(name.clone())
                .map_err(|_| anyhow!("{name} is not a valid TLS server name"))?,
            Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
        };
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TlsConnector::from(Arc::new(config)).connect(name, stream),
        )
        .await
        .map_err(|_| anyhow!("the TLS handshake with {host} timed out"))?
        .map_err(|e| anyhow!("the TLS handshake with {host} failed: {e}"))
    }
}

/// One intercepted `CONNECT`.
struct Tunnel {
    agent: Arc<Agent>,
    host: Host,
    port: u16,
    ip: IpAddr,
    /// Held for as long as the tunnel, or a connection upgraded inside it, is open.
    _slot: Slot,
    shared: Arc<Shared>,
    /// The management listener, as the proxy knows it.
    manage: Option<SocketAddr>,
    /// How the tunnel was approved when it opened: with a secret, or without.
    intercept: bool,
}

/// The upstream side of an intercepted tunnel. It belongs to one agent's tunnel and
/// is never shared.
enum Link {
    Http1 {
        sender: Mutex<hyper::client::conn::http1::SendRequest<Body>>,
        closed: CancellationToken,
    },
    Http2 {
        sender: hyper::client::conn::http2::SendRequest<Body>,
        closed: CancellationToken,
    },
    /// The upstream connection could not be made; every request gets this message.
    Failed(String),
}

impl Link {
    fn failed(error: String) -> Self {
        Self::Failed(error)
    }

    async fn http1<T>(io: T) -> anyhow::Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        let closed = CancellationToken::new();
        let done = closed.clone();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
            done.cancel();
        });
        Ok(Self::Http1 {
            sender: Mutex::new(sender),
            closed,
        })
    }

    async fn http2<T>(io: T) -> anyhow::Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .handshake(TokioIo::new(io))
            .await?;
        let closed = CancellationToken::new();
        let done = closed.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            done.cancel();
        });
        Ok(Self::Http2 { sender, closed })
    }

    /// Cancelled when the upstream connection has ended.
    fn closed(&self) -> CancellationToken {
        match self {
            Self::Http1 { closed, .. } | Self::Http2 { closed, .. } => closed.clone(),
            Self::Failed(_) => CancellationToken::new(),
        }
    }

    async fn send(&self, req: Request<Body>) -> Result<Response<Incoming>, String> {
        match self {
            Self::Http1 { sender, .. } => {
                // HTTP/1.1 carries one exchange at a time.
                let mut sender = sender.lock().await;
                sender.ready().await.map_err(|e| e.to_string())?;
                sender.send_request(req).await.map_err(|e| e.to_string())
            }
            Self::Http2 { sender, .. } => {
                let mut sender = sender.clone();
                sender.ready().await.map_err(|e| e.to_string())?;
                sender.send_request(req).await.map_err(|e| e.to_string())
            }
            Self::Failed(error) => Err(error.clone()),
        }
    }
}

/// Counts, logs and remembers one forwarded request.
#[allow(clippy::too_many_arguments)]
fn report(
    tunnel: &Tunnel,
    agent: &Agent,
    method: &Method,
    path: &str,
    status: u16,
    secrets: &str,
    error: Option<&str>,
    started: Instant,
) {
    let result = if error.is_none() {
        "forwarded"
    } else {
        "failed"
    };
    stats::count("intercepted", 1, &[("result", result)]);
    tracing::info!(
        agent = %agent.name, host = %tunnel.host, address = %tunnel.ip, port = tunnel.port,
        decision = "intercept", method = %method, path, status, secrets,
        error,
        seconds = started.elapsed().as_secs_f64(),
        "Forwarded"
    );
    // The path comes from the agent: keep what is remembered of it short.
    let shown: String = path
        .chars()
        .take(200)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let with = if secrets.is_empty() {
        String::new()
    } else {
        format!(" with {secrets}")
    };
    tunnel.shared.record(
        agent,
        &tunnel.host,
        tunnel.port,
        "request",
        format!("{method} {shown} -> {status}{with}"),
    );
}

/// The tunnel's agent as the policy in force now has it.
///
/// The tunnel was approved when it opened; the policy may have changed since. Each
/// request is judged again, so a deleted agent, a replaced token or a withdrawn
/// secret takes effect on the next request.
fn still_allowed(tunnel: &Tunnel) -> Result<Arc<Agent>, Response<Body>> {
    let reason = match judge(tunnel) {
        Ok(agent) => return Ok(agent),
        Err(reason) => reason,
    };
    stats::count("intercepted", 1, &[("result", "refused")]);
    tunnel.shared.record(
        &tunnel.agent,
        &tunnel.host,
        tunnel.port,
        "deny",
        reason.clone(),
    );
    Err(text(
        StatusCode::FORBIDDEN,
        format!("skeep: {}:{} denied: {reason}\n", tunnel.host, tunnel.port),
    ))
}

/// Handles one request inside an intercepted tunnel.
async fn forward(
    mut req: Request<Incoming>,
    link: &Link,
    tunnel: &Arc<Tunnel>,
    h2: bool,
) -> Response<Body> {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let agent = match still_allowed(tunnel) {
        Ok(agent) => agent,
        Err(refusal) => return refusal,
    };
    let held = agent.clone();
    let agent = &agent;

    if let Some(refusal) = unfit(&req, tunnel, agent) {
        return refusal;
    }

    let injections = agent.injections(&tunnel.host, tunnel.port, &method, &path);
    let names: Vec<&str> = injections.iter().map(|i| i.secret.name.as_str()).collect();
    let secrets = names.join(",");

    // An HTTP/1.1 upgrade needs both ends handed over after the response. Only a
    // WebSocket is: after any other protocol the bytes would be requests nobody
    // judged, on the connection that carried the secret. Another `Upgrade` header is
    // dropped with the other hop-by-hop headers, and the request goes on without it.
    let websocket = asks_for_websocket(&req);
    let upgrade = (!h2 && websocket).then(|| {
        (
            req.headers().get(header::UPGRADE).cloned(),
            hyper::upgrade::on(&mut req),
        )
    });

    let (mut parts, body) = req.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    if let Some((Some(protocol), _)) = &upgrade {
        parts.headers.insert(header::UPGRADE, protocol.clone());
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
    if !injections.is_empty() {
        drop_overrides(&mut parts.headers);
    }
    if let Err(refusal) = inject(&mut parts.headers, &injections, &agent.name) {
        return refusal;
    }
    if h2 {
        parts.headers.remove(header::HOST);
        parts.uri = match absolute_form(&parts.uri, tunnel) {
            Some(uri) => uri,
            None => return text(StatusCode::BAD_GATEWAY, "skeep: the URL cannot be sent\n"),
        };
        parts.version = Version::HTTP_2;
    } else {
        parts.uri = origin_form(&parts.uri);
        parts.version = Version::HTTP_11;
        // Always from the tunnel, never the agent's copy: it was checked above, and
        // setting it here means nothing done to the headers since can change it.
        match HeaderValue::from_str(&tunnel.host.authority(tunnel.port, 443)) {
            Ok(host) => parts.headers.insert(header::HOST, host),
            Err(_) => return text(StatusCode::BAD_GATEWAY, "skeep: the host cannot be sent\n"),
        };
    }

    let body = without_trailers(body, !injections.is_empty());
    let result = link.send(Request::from_parts(parts, body)).await;
    let status = result.as_ref().map_or(502, |r| r.status().as_u16());
    let error = result.as_ref().err().map(String::as_str);
    report(
        tunnel, agent, &method, &path, status, &secrets, error, started,
    );

    let mut response = match result {
        Ok(response) => response,
        Err(error) => {
            return text(
                StatusCode::BAD_GATEWAY,
                format!("skeep: the request to {} failed: {error}\n", tunnel.host),
            );
        }
    };

    let switching = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    let protocol = response.headers().get(header::UPGRADE).cloned();
    strip_hop_by_hop(response.headers_mut());
    // A server that echoes request headers must not hand the secret back.
    for injection in &injections {
        redact(response.headers_mut(), &injection.secret.value);
    }
    // The words after the status code are the server's to choose, and hyper keeps
    // them when they are not the usual ones. They could be the secret.
    response
        .extensions_mut()
        .remove::<hyper::ext::ReasonPhrase>();

    if switching && let Some((_, client_side)) = upgrade {
        // What the agent held when the secret went in, from the very snapshot
        // the secret was taken from.
        let seen = (!injections.is_empty()).then(|| held.holding());
        switch_protocols(&mut response, protocol, client_side, tunnel.clone(), seen);
    }
    if injections.is_empty() {
        return response.map(BodyExt::boxed);
    }
    redacting_trailers(response, held)
}

fn h2_server() -> hyper::server::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .keep_alive_interval(H2_PING)
        .keep_alive_timeout(H2_PING_TIMEOUT)
        .max_header_list_size(u32::try_from(MAX_HEAD_BYTES).unwrap_or(u32::MAX));
    builder
}

/// Refuses a request that must not be forwarded whatever the policy says.
fn unfit(req: &Request<Incoming>, tunnel: &Tunnel, agent: &Agent) -> Option<Response<Body>> {
    let method = req.method();
    // The request must be for the host the tunnel was opened to. Otherwise a secret
    // bound to one site could be delivered to another site at the same address.
    if !names_tunnel_host(req, tunnel) {
        tracing::warn!(
            agent = %agent.name, host = %tunnel.host, port = tunnel.port,
            "Refused a request naming a different host from its CONNECT"
        );
        stats::count("intercepted", 1, &[("result", "misdirected")]);
        return Some(text(
            StatusCode::MISDIRECTED_REQUEST,
            format!("skeep: the request must be for {}\n", tunnel.host),
        ));
    }

    // TRACE asks the server to send the request back, headers and all, in the body.
    // That would hand an injected secret to the agent, so it is never forwarded.
    // Method names are case-sensitive, but not every server treats them so, and
    // TRACK is an old name for the same thing. CONNECT has no meaning in here.
    if ["TRACE", "TRACK", "CONNECT"]
        .iter()
        .any(|m| method.as_str().eq_ignore_ascii_case(m))
    {
        stats::count("intercepted", 1, &[("result", "refused")]);
        return Some(text(
            StatusCode::METHOD_NOT_ALLOWED,
            format!("skeep: {method} is not allowed on an intercepted connection\n"),
        ));
    }

    None
}

fn asks_for_websocket(req: &Request<Incoming>) -> bool {
    req.method() == Method::GET
        && req
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// Trailers are headers that arrive late. With a secret in the request the agent
/// sends none: one could name the header the secret is in, or an override.
fn without_trailers(body: Incoming, injected: bool) -> Body {
    if !injected {
        return body.boxed();
    }
    body.map_frame(|frame| match frame.into_data() {
        Ok(data) => Frame::data(data),
        Err(_) => Frame::data(Bytes::new()),
    })
    .boxed()
}

/// Trailers can echo the request as headers can.
fn redacting_trailers(response: Response<Incoming>, agent: Arc<Agent>) -> Response<Body> {
    response.map(|body| {
        body.map_frame(move |frame| match frame.into_trailers() {
            Ok(mut trailers) => {
                for grant in &agent.secrets {
                    redact(&mut trailers, &grant.secret.value);
                }
                Frame::trailers(trailers)
            }
            Err(frame) => frame,
        })
        .boxed()
    })
}

/// Writes each secret into the request, replacing whatever the agent put there: the
/// agent cannot choose the credential. If any secret cannot be written, nothing is sent.
fn inject(
    headers: &mut HeaderMap,
    injections: &[Injection<'_>],
    agent: &str,
) -> Result<(), Response<Body>> {
    for injection in injections {
        // And every spelling of it that a server might read as the same header.
        let same = |name: &HeaderName| {
            name.as_str().replace('_', "-") == injection.binding.header.as_str().replace('_', "-")
        };
        let twins: Vec<HeaderName> = headers.keys().filter(|name| same(name)).cloned().collect();
        for twin in twins {
            headers.remove(twin);
        }
        match injection.binding.header_value(&injection.secret.value) {
            Ok(value) => {
                headers.insert(injection.binding.header.clone(), value);
            }
            Err(reason) => {
                tracing::error!(
                    agent, secret = %injection.secret.name, reason,
                    "A secret could not be injected; the request was not sent"
                );
                return Err(text(
                    StatusCode::BAD_GATEWAY,
                    format!("skeep: secret {:?} cannot be used\n", injection.secret.name),
                ));
            }
        }
    }
    Ok(())
}

/// Judges an open tunnel by the policy in force now; the error is why it is refused.
fn judge(tunnel: &Tunnel) -> Result<Arc<Agent>, String> {
    let policy = tunnel.shared.policy();
    let Some(agent) = policy
        .agent(&tunnel.agent.name)
        .filter(|a| a.token == tunnel.agent.token)
    else {
        return Err("the agent is no longer valid".to_string());
    };
    let decision = destination(
        &policy,
        tunnel.manage,
        &agent,
        &tunnel.host,
        tunnel.ip,
        tunnel.port,
    );
    match decision {
        Decision::Deny(reason) => Err(reason),
        // A tunnel passed through untouched must not go on once a secret is bound
        // to its endpoint, nor an intercepted one once nothing is.
        Decision::Intercept if !tunnel.intercept => {
            Err("a secret is now bound to this endpoint".to_string())
        }
        Decision::Passthrough(_) if tunnel.intercept => {
            Err("no secret is bound to this endpoint any more".to_string())
        }
        _ => Ok(agent),
    }
}

/// Removes the headers that ask a server to act on another method or path.
///
/// A binding can be limited to some methods and paths, and the request was judged
/// by the ones it really has.
fn drop_overrides(headers: &mut HeaderMap) {
    let found: Vec<HeaderName> = headers
        .keys()
        .filter(|name| crate::config::is_override(name.as_str()))
        .cloned()
        .collect();
    for name in found {
        headers.remove(name);
    }
}

/// The one place a destination is judged, for a new connection and for an open one.
fn destination(
    policy: &Policy,
    manage: Option<SocketAddr>,
    agent: &Agent,
    host: &Host,
    ip: IpAddr,
    port: u16,
) -> Decision {
    // 0.0.0.0 and :: are not destinations; connecting to one reaches this machine
    // itself, whatever a rule says about the range it sits in.
    if canonical(ip).is_unspecified() {
        Decision::Deny("the unspecified address is not a destination".into())
    } else if Proxy::is_management(manage, ip, port) {
        Decision::Deny("that is this proxy's management listener".into())
    } else {
        policy.decide(agent, host, ip, port)
    }
}

/// Resolves, with the reason, once a relay on this tunnel must stop.
///
/// A relay carries bytes with no request to judge, so it is judged when the policy
/// changes. With `seen`, what the agent held when a secret was sent into the
/// relayed connection (`Agent::holding`), any change to that ends it: to the
/// secrets it holds, their values, where they are sent or for which methods. The
/// connection would otherwise go on using the old answer. A change that is not
/// about this agent's secrets, such as another agent being made or deleted,
/// leaves it open.
async fn revoked(tunnel: &Tunnel, seen: Option<[u8; 32]>) -> String {
    let mut changes = tunnel.shared.changed.subscribe();
    loop {
        changes.borrow_and_update();
        match judge(tunnel) {
            Err(reason) => return reason,
            Ok(agent) if seen.is_some_and(|seen| seen != agent.holding()) => {
                return "what the agent holds changed under a connection carrying a secret"
                    .to_string();
            }
            Ok(_) => {}
        }
        if changes.changed().await.is_err() {
            return "the proxy is stopping".to_string();
        }
    }
}

/// Records that a relay was cut off.
fn close(tunnel: &Tunnel, reason: String) {
    stats::count("relays", 1, &[("result", "revoked")]);
    tracing::info!(
        agent = %tunnel.agent.name, host = %tunnel.host, port = tunnel.port,
        reason, "Closed an open connection"
    );
    tunnel
        .shared
        .record(&tunnel.agent, &tunnel.host, tunnel.port, "deny", reason);
}

/// Completes an HTTP/1.1 upgrade: once both sides have switched, relay bytes between them.
fn switch_protocols(
    response: &mut Response<Incoming>,
    protocol: Option<HeaderValue>,
    client_side: hyper::upgrade::OnUpgrade,
    tunnel: Arc<Tunnel>,
    seen: Option<[u8; 32]>,
) {
    if let Some(protocol) = protocol {
        response.headers_mut().insert(header::UPGRADE, protocol);
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
    let upstream_side = hyper::upgrade::on(response);
    tokio::spawn(async move {
        // The tunnel holds the connection slot for as long as the relay runs.
        if let (Ok(client), Ok(upstream)) = (client_side.await, upstream_side.await) {
            tokio::select! {
                _ = relay(TokioIo::new(client), TokioIo::new(upstream)) => {}
                reason = revoked(&tunnel, seen) => close(&tunnel, reason),
            }
        }
    });
}

/// Whether the request names the tunnel's host and port, in every place it names one.
fn names_tunnel_host(req: &Request<Incoming>, tunnel: &Tunnel) -> bool {
    let same = |text: &str| {
        let parsed = parse_host_port(text).or_else(|_| Host::parse(text).map(|h| (h, 443)));
        parsed.is_ok_and(|(host, port)| host == tunnel.host && port == tunnel.port)
    };
    let mut named = false;
    for value in req.headers().get_all(header::HOST) {
        if !value.to_str().is_ok_and(same) {
            return false;
        }
        named = true;
    }
    if let Some(authority) = req.uri().authority() {
        if !same(authority.as_str()) {
            return false;
        }
        named = true;
    }
    if let Some(scheme) = req.uri().scheme_str()
        && scheme != "https"
    {
        return false;
    }
    // HTTP/1.1 requires Host and HTTP/2 requires :authority; a request with neither
    // leaves the upstream server to guess.
    named
}

/// Removes the headers that belong to one hop, including any the `Connection` header lists.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        // A client cannot name end-to-end headers as hop-by-hop to have them removed
        // after they were checked.
        .filter(|name| {
            ![
                header::HOST,
                header::CONTENT_LENGTH,
                header::AUTHORIZATION,
                header::COOKIE,
            ]
            .contains(name)
        })
        .collect();
    // gRPC requires "te: trailers" end to end; it is the one TE value allowed in HTTP/2.
    let trailers = headers
        .get(header::TE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    for name in listed {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
    if trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
}

/// Replaces any header value that contains `secret`, and removes any header whose
/// name does.
fn redact(headers: &mut HeaderMap, secret: &Secret) {
    let needle = secret.expose();
    if needle.is_empty() {
        return;
    }
    let lower = needle.to_ascii_lowercase();
    let named: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            name.as_str()
                .as_bytes()
                .windows(lower.len())
                .any(|w| w == lower)
        })
        .cloned()
        .collect();
    for name in named {
        headers.remove(name);
    }
    for value in headers.values_mut() {
        if value.as_bytes().windows(needle.len()).any(|w| w == needle) {
            *value = HeaderValue::from_static(REDACTED);
        }
    }
}

/// `/path?query`, as an HTTP/1.1 origin server expects.
fn origin_form(uri: &Uri) -> Uri {
    uri.path_and_query()
        .and_then(|pq| Uri::try_from(pq.as_str()).ok())
        .unwrap_or_else(|| Uri::from_static("/"))
}

/// `https://host/path?query`, as HTTP/2 expects.
fn absolute_form(uri: &Uri, tunnel: &Tunnel) -> Option<Uri> {
    let path = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    Uri::builder()
        .scheme("https")
        .authority(tunnel.host.authority(tunnel.port, 443))
        .path_and_query(path)
        .build()
        .ok()
}

fn empty() -> Body {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

fn text(status: StatusCode, message: impl Into<String>) -> Response<Body> {
    let body = Full::new(Bytes::from(message.into()))
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}
