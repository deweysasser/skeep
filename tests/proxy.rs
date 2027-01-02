//! End-to-end tests of the proxy: a real client, the whole program, a real TLS upstream.
//!
//! Each test starts its own upstream server and its own `skeep serve` (in-process, with
//! captured logs), then talks through it with reqwest or a raw socket.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use skeep::App;
use skeep::io::{Captured, Io};
use skeep::secret::{Secret, TokenHash};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// A refusal case: its name, the credentials sent, the `CONNECT` target, the status wanted.
type Case<'a> = (&'a str, Option<(&'a str, &'a str)>, &'a str, &'a str);

/// The secret the proxy injects. It must never reach the agent or a log.
const CANARY: &str = "CANARY-sk-live-4f9a1c7e";
const TOKEN: &str = "skeep_test-token-for-agents";

/// An HTTPS (or plain HTTP) server that reports what it received.
struct Upstream {
    addr: SocketAddr,
    /// PEM of the CA that signed its certificate.
    ca_pem: String,
    hits: Arc<AtomicUsize>,
}

impl Upstream {
    async fn start(tls: bool) -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test upstream CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();

        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, counter) = (acceptor.clone(), counter.clone());
                tokio::spawn(async move {
                    let service = service_fn(move |mut req: Request<Incoming>| {
                        let response = if req.headers().contains_key("upgrade") {
                            switch(&mut req, &counter)
                        } else {
                            echo(&req, &counter)
                        };
                        async move { Ok::<_, Infallible>(response) }
                    });
                    let builder =
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    if tls {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let _ = builder
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    } else {
                        let _ = builder
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    }
                });
            }
        });
        Self {
            addr,
            ca_pem: ca_cert.pem(),
            hits,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// Agrees to an upgrade, and from then on sends back whatever arrives. The answer
/// says whether the request came with the secret.
fn switch(req: &mut Request<Incoming>, hits: &AtomicUsize) -> Response<Full<Bytes>> {
    hits.fetch_add(1, Ordering::SeqCst);
    let keyed = req.headers().get("x-api-key").is_some_and(|v| v == CANARY);
    let upgraded = hyper::upgrade::on(req);
    tokio::spawn(async move {
        let Ok(upgraded) = upgraded.await else { return };
        let mut io = TokioIo::new(upgraded);
        let mut buf = [0u8; 64];
        while let Ok(n) = io.read(&mut buf).await {
            if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    Response::builder()
        .status(101)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("x-keyed", if keyed { "yes" } else { "no" })
        .body(Full::new(Bytes::new()))
        .unwrap()
}

/// Answers with a JSON description of the request, and reflects `x-api-key` in a
/// response header the way a careless debug endpoint would.
fn echo(req: &Request<Incoming>, hits: &AtomicUsize) -> Response<Full<Bytes>> {
    hits.fetch_add(1, Ordering::SeqCst);
    let mut headers = serde_json::Map::new();
    for (name, value) in req.headers() {
        headers.insert(
            name.to_string(),
            String::from_utf8_lossy(value.as_bytes())
                .into_owned()
                .into(),
        );
    }
    let body = serde_json::json!({
        "method": req.method().as_str(),
        "path": req.uri().path(),
        "query": req.uri().query(),
        "version": format!("{:?}", req.version()),
        "headers": headers,
    });
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    if let Some(key) = req.headers().get("x-api-key") {
        response.headers_mut().insert("x-reflected", key.clone());
        response
            .headers_mut()
            .insert("x-harmless", "yes".parse().unwrap());
    }
    response
}

/// A running `skeep serve`.
struct Skeep {
    addr: SocketAddr,
    dir: PathBuf,
    stderr: Captured,
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<u8>>,
}

impl Skeep {
    /// Starts the proxy with `config` appended to a listener on a free port.
    fn start(name: &str, config: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("skeep-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("skeep.toml");
        std::fs::write(
            &path,
            format!("[proxy]\nlisten = \"127.0.0.1:0\"\n{config}"),
        )
        .unwrap();

        let (io, _stdout, stderr) = Io::captured();
        let args = [
            "skeep",
            "serve",
            "--config",
            path.to_str().unwrap(),
            "--log-format=json",
        ];
        let app = App::new(args, io).unwrap_or_else(|code| panic!("exit {code}"));
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let thread = std::thread::spawn(move || {
            let dispatch = app.dispatch().clone();
            tracing::dispatcher::with_default(&dispatch, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(app.run(stop))
            })
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        let addr = loop {
            let found = stderr.contents().lines().find_map(|line| {
                let event: serde_json::Value = serde_json::from_str(line).ok()?;
                (event["message"] == "Listening")
                    .then(|| event["address"].as_str().unwrap().parse().unwrap())
            });
            if let Some(addr) = found {
                break addr;
            }
            assert!(
                Instant::now() < deadline && !thread.is_finished(),
                "skeep did not start: {}",
                stderr.contents()
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        Self {
            addr,
            dir,
            stderr,
            cancel,
            thread: Some(thread),
        }
    }

    fn ca_pem(&self) -> String {
        std::fs::read_to_string(self.dir.join("ca.pem")).unwrap()
    }

    fn logs(&self) -> String {
        self.stderr.contents()
    }

    /// A client for agent `name` that trusts only the CA in `ca_pem`.
    fn client(&self, name: &str, ca_pem: &str) -> reqwest::ClientBuilder {
        let proxy = reqwest::Proxy::all(format!("http://{}", self.addr))
            .unwrap()
            .basic_auth(name, TOKEN);
        reqwest::Client::builder()
            .proxy(proxy)
            .tls_certs_only([reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap()])
            .timeout(Duration::from_secs(10))
    }

    /// Sends a raw `CONNECT` and returns the response head.
    async fn connect(&self, target: &str, auth: Option<(&str, &str)>) -> String {
        self.tunnel(target, auth).await.1
    }

    /// Sends a raw `CONNECT` and returns the connection and the response head.
    async fn tunnel(&self, target: &str, auth: Option<(&str, &str)>) -> (TcpStream, String) {
        use base64::Engine;
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        let auth = auth.map_or(String::new(), |(name, token)| {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{name}:{token}"));
            format!("Proxy-Authorization: Basic {encoded}\r\n")
        });
        stream
            .write_all(
                format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                .await
                .expect("the proxy did not answer")
                .unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
        }
        (stream, String::from_utf8_lossy(&head).into_owned())
    }
}

impl Drop for Skeep {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn token_hash() -> String {
    TokenHash::of(&Secret::new(TOKEN.as_bytes().to_vec())).to_hex()
}

/// Configuration with one secret bound to the upstream, three agents, and the
/// upstream's CA trusted.
fn config(upstream: &Upstream, dir_name: &str) -> String {
    let ca = std::env::temp_dir().join(format!(
        "skeep-test-{dir_name}-upstream-ca-{}.pem",
        std::process::id()
    ));
    std::fs::write(&ca, &upstream.ca_pem).unwrap();
    let hash = token_hash();
    let port = upstream.port();
    format!(
        r#"
[upstream]
extra_ca = ['{ca}']

[[secret]]
name = "api-key"
value = "{CANARY}"
[[secret.binding]]
host = "localhost"
port = {port}
path = "/v1"
header = "x-api-key"
format = "Key {{secret}}"

[[agent]]
name = "granted"
token_sha256 = "{hash}"
secrets = ["api-key"]

[[agent]]
name = "allowed"
token_sha256 = "{hash}"

[[agent]]
name = "roamer"
token_sha256 = "{hash}"
all_access = true

[[agent]]
name = "nothing"
token_sha256 = "{hash}"

[[rule]]
action = "allow"
cidr = "127.0.0.0/8"
ports = [{port}]
agents = ["allowed"]
"#,
        ca = ca.display()
    )
}

async fn json(response: reqwest::Response) -> serde_json::Value {
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn injects_the_secret_and_the_agent_never_sees_it() {
    let upstream = Upstream::start(true).await;
    let skeep = Skeep::start("inject", &config(&upstream, "inject"));
    let url = format!("https://localhost:{}/v1/models?limit=2", upstream.port());

    for http1 in [true, false] {
        let mut builder = skeep.client("granted", &skeep.ca_pem());
        if http1 {
            builder = builder.http1_only();
        }
        let response = builder
            .build()
            .unwrap()
            .get(&url)
            .header("x-api-key", "what-the-agent-sent")
            .header("x-other", "kept")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["x-reflected"],
            "[redacted]",
            "a reflected secret is removed from the response"
        );
        assert_eq!(response.headers()["x-harmless"], "yes");
        let seen = json(response).await;
        assert_eq!(seen["headers"]["x-api-key"], format!("Key {CANARY}"));
        assert_eq!(seen["headers"]["x-other"], "kept");
        assert_eq!(seen["path"], "/v1/models");
        assert_eq!(seen["query"], "limit=2");
        assert_eq!(seen["version"], if http1 { "HTTP/1.1" } else { "HTTP/2.0" });
        assert!(
            seen["headers"].get("proxy-authorization").is_none(),
            "the agent's token must not reach the upstream server"
        );
    }

    let logs = skeep.logs();
    assert!(logs.contains(r#""secrets":"api-key""#), "{logs}");
    assert!(!logs.contains(CANARY), "the secret is in the logs: {logs}");
    assert!(
        !logs.contains(TOKEN),
        "the agent token is in the logs: {logs}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_outside_the_binding_gets_no_secret() {
    let upstream = Upstream::start(true).await;
    let skeep = Skeep::start("path", &config(&upstream, "path"));
    let client = skeep.client("granted", &skeep.ca_pem()).build().unwrap();
    for path in ["/other", "/v10", "/v1/../other", "/v1/%2e%2e/other"] {
        let url = format!("https://localhost:{}{path}", upstream.port());
        let seen = json(client.get(&url).send().await.unwrap()).await;
        assert!(seen["headers"].get("x-api-key").is_none(), "{path}: {seen}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn trace_is_refused_so_the_secret_cannot_be_echoed_back() {
    let upstream = Upstream::start(true).await;
    let skeep = Skeep::start("trace", &config(&upstream, "trace"));
    let url = format!("https://localhost:{}/v1/models", upstream.port());
    for http1 in [true, false] {
        let mut builder = skeep.client("granted", &skeep.ca_pem());
        if http1 {
            builder = builder.http1_only();
        }
        let response = builder
            .build()
            .unwrap()
            .request(reqwest::Method::TRACE, &url)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 405);
        assert!(!response.text().await.unwrap().contains(CANARY));
    }
    assert_eq!(upstream.hits(), 0, "nothing may reach the upstream server");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_for_another_host_inside_the_tunnel_is_refused() {
    let upstream = Upstream::start(true).await;
    let skeep = Skeep::start("host", &config(&upstream, "host"));
    let client = skeep
        .client("granted", &skeep.ca_pem())
        .http1_only()
        .build()
        .unwrap();
    let response = client
        .get(format!("https://localhost:{}/v1/models", upstream.port()))
        .header("host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 421);
    assert_eq!(upstream.hits(), 0, "nothing may reach the upstream server");
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_cannot_name_host_to_have_it_removed() {
    let upstream = Upstream::start(true).await;
    let skeep = Skeep::start("connhost", &config(&upstream, "connhost"));
    let client = skeep
        .client("granted", &skeep.ca_pem())
        .http1_only()
        .build()
        .unwrap();
    let response = client
        .get(format!("https://localhost:{}/v1/models", upstream.port()))
        .header("connection", "host, authorization, content-length")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let seen = json(response).await;
    assert_eq!(
        seen["headers"]["host"],
        format!("localhost:{}", upstream.port()),
        "{seen}"
    );
    assert_eq!(seen["headers"]["x-api-key"], format!("Key {CANARY}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_allow_rule_passes_bytes_through_untouched() {
    let upstream = Upstream::start(true).await;
    let skeep = Skeep::start("pass", &config(&upstream, "pass"));
    // The client trusts the upstream's own CA and not the proxy's, so this only
    // succeeds if the proxy stays out of the TLS session.
    let client = skeep.client("allowed", &upstream.ca_pem).build().unwrap();
    let response = client
        .get(format!("https://localhost:{}/v1/models", upstream.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let seen = json(response).await;
    assert!(seen["headers"].get("x-api-key").is_none());
    assert!(
        skeep.logs().contains(r#""decision":"passthrough""#),
        "{}",
        skeep.logs()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_are_refused_without_approval() {
    let upstream = Upstream::start(true).await;
    let skeep = Skeep::start("deny", &config(&upstream, "deny"));
    let target = format!("localhost:{}", upstream.port());
    let cases: &[Case] = &[
        ("no credentials", None, &target, "407"),
        (
            "wrong token",
            Some(("granted", "skeep_wrong")),
            &target,
            "407",
        ),
        ("unknown agent", Some(("ghost", TOKEN)), &target, "407"),
        ("no grant", Some(("nothing", TOKEN)), &target, "403"),
        (
            "all access, private name",
            Some(("roamer", TOKEN)),
            &target,
            "403",
        ),
        (
            "all access, loopback",
            Some(("roamer", TOKEN)),
            "127.0.0.1:22",
            "403",
        ),
        (
            "all access, metadata",
            Some(("roamer", TOKEN)),
            "169.254.169.254:80",
            "403",
        ),
        (
            "all access, mapped loopback",
            Some(("roamer", TOKEN)),
            "[::ffff:127.0.0.1]:22",
            "403",
        ),
        (
            "granted, other port",
            Some(("granted", TOKEN)),
            "localhost:1",
            "403",
        ),
        (
            "junk target",
            Some(("granted", TOKEN)),
            "local_host!:1",
            "400",
        ),
    ];
    for (name, auth, target, want) in cases {
        let head = skeep.connect(target, *auth).await;
        assert!(
            head.starts_with(&format!("HTTP/1.1 {want}")),
            "{name}: wanted {want}, got {head:?}"
        );
    }
    assert_eq!(upstream.hits(), 0);

    // A caller that is not an agent does not keep its connection.
    let head = skeep.connect(&target, None).await.to_ascii_lowercase();
    assert!(head.contains("connection: close"), "{head:?}");

    // An agent that may reach nothing causes no name lookup: it is refused for what
    // it is, where an agent with all access is told the name does not resolve.
    let head = skeep
        .connect("no-such-name.invalid:443", Some(("nothing", TOKEN)))
        .await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head:?}");
    let head = skeep
        .connect("no-such-name.invalid:443", Some(("roamer", TOKEN)))
        .await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head:?}");

    let head = skeep.connect(&target, Some(("granted", TOKEN))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
    assert!(!skeep.logs().contains(TOKEN));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_upstream_certificate_fails_closed() {
    let upstream = Upstream::start(true).await;
    // The same policy, without trusting the upstream's CA.
    let config = config(&upstream, "untrusted").replace("extra_ca = [", "extra_ca = [] #[");
    let skeep = Skeep::start("untrusted", &config);
    let client = skeep.client("granted", &skeep.ca_pem()).build().unwrap();
    let response = client
        .get(format!("https://localhost:{}/v1/models", upstream.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(
        upstream.hits(),
        0,
        "the secret must not be sent to an unverified server"
    );
    assert!(!response.text().await.unwrap().contains(CANARY));
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_is_forwarded_when_allowed_and_carries_no_secret() {
    let upstream = Upstream::start(false).await;
    let skeep = Skeep::start("plain", &config(&upstream, "plain"));
    let url = format!("http://localhost:{}/v1/models", upstream.port());

    let allowed = skeep.client("allowed", &skeep.ca_pem()).build().unwrap();
    let response = allowed.get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let seen = json(response).await;
    assert_eq!(seen["path"], "/v1/models");
    // The agent's token is for the proxy. Here it would go on in clear text.
    for header in ["proxy-authorization", "proxy-connection"] {
        assert!(
            seen["headers"].get(header).is_none(),
            "{header} went upstream"
        );
    }

    // This agent reaches the host only because a secret is bound to it, and a
    // secret is never sent in clear text: the request is refused, not sent bare.
    let granted = skeep.client("granted", &skeep.ca_pem()).build().unwrap();
    let hits = upstream.hits();
    let response = granted.get(&url).send().await.unwrap();
    assert_eq!(response.status(), 403);
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("CONNECT and TLS only")
    );
    assert_eq!(
        upstream.hits(),
        hits,
        "nothing may reach the upstream server"
    );

    let refused = skeep.client("nothing", &skeep.ca_pem()).build().unwrap();
    assert_eq!(refused.get(&url).send().await.unwrap().status(), 403);
}

/// Sends one request to the management API and returns the status and the JSON answer.
async fn manage(
    base: &str,
    token: Option<&str>,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut request = client.request(method, format!("{base}/api/v1/{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request.body(body.to_string());
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    (status, serde_json::from_str(&text).unwrap_or_default())
}

/// An upgraded connection to the upstream, opened through the proxy as `name`.
async fn websocket(
    skeep: &Skeep,
    port: u16,
    name: &str,
    token: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    use rustls_pki_types::pem::PemObject;
    let target = format!("localhost:{port}");
    let (stream, head) = skeep.tunnel(&target, Some((name, token))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(skeep.ca_pem().as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server, stream)
        .await
        .unwrap();
    let ask = format!(
        "GET /socket HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    tls.write_all(ask.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut byte))
            .await
            .expect("no answer to the upgrade")
            .unwrap();
        assert_eq!(n, 1, "closed before the upgrade was answered");
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_lowercase();
    assert!(head.starts_with("http/1.1 101"), "{head}");
    assert!(head.contains("x-keyed: yes"), "the secret went in: {head}");
    assert!(!head.contains(&CANARY.to_lowercase()));
    tls
}

/// Whether what is sent on an upgraded connection still comes back.
async fn echoes(socket: &mut tokio_rustls::client::TlsStream<TcpStream>) -> bool {
    if socket.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut buf)).await,
        Ok(Ok(_))
    ) && &buf == b"ping"
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn the_api_manages_agents_and_secrets_while_the_proxy_runs() {
    use reqwest::Method;
    use serde_json::json;

    let upstream = Upstream::start(true).await;
    let ca = std::env::temp_dir().join(format!(
        "skeep-test-api-upstream-ca-{}.pem",
        std::process::id()
    ));
    std::fs::write(&ca, &upstream.ca_pem).unwrap();
    let skeep = Skeep::start(
        "api",
        &format!(
            "[upstream]\nextra_ca = ['{}']\n[store]\ndir = \"data\"\n[manage]\nlisten = \"127.0.0.1:0\"\n",
            ca.display()
        ),
    );
    let manage_addr: SocketAddr = skeep
        .logs()
        .lines()
        .find_map(|line| {
            let event: serde_json::Value = serde_json::from_str(line).ok()?;
            (event["message"] == "Managing")
                .then(|| event["address"].as_str().unwrap().parse().unwrap())
        })
        .expect("the management listener is logged");
    let base = format!("http://{manage_addr}");
    let admin_token = std::fs::read_to_string(skeep.dir.join("data/admin-token")).unwrap();
    let admin = Some(admin_token.as_str());
    let port = upstream.port();

    // The documentation for programs is served to anyone, and every page it names is there.
    let http = reqwest::Client::new();
    let index = http.get(format!("{base}/llms.txt")).send().await.unwrap();
    assert_eq!(index.status(), 200);
    assert!(
        index.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    let index = index.text().await.unwrap();
    assert!(index.starts_with("# skeep"));
    assert!(
        !index.contains("CLAUDE.md"),
        "the index links files that are not served"
    );
    for page in [
        "docs/getting-started.md",
        "docs/api.md",
        "skeep.example.toml",
    ] {
        assert!(
            index.contains(&format!("]({page})")),
            "{page} is not in the index"
        );
        let got = http.get(format!("{base}/{page}")).send().await.unwrap();
        assert_eq!(got.status(), 200, "{page}");
    }
    let root = http
        .get(format!("{base}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        root.contains(r#"href="/llms.txt""#),
        "the page does not link the index"
    );
    // Each screen of the UI has an address, and each address is the one page.
    for page in ["agents", "agents/bot", "rules/3", "settings"] {
        let got = http.get(format!("{base}/{page}")).send().await.unwrap();
        assert_eq!(got.status(), 200, "{page}");
        assert!(
            got.text().await.unwrap().contains(r#"src="/app.js""#),
            "{page}"
        );
    }
    let gone = http
        .get(format!("{base}/docs/../Cargo.toml"))
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), 404);

    // Nothing without a token, and nothing with a wrong one.
    assert_eq!(
        manage(&base, None, Method::GET, "agents", None).await.0,
        401
    );
    assert_eq!(
        manage(&base, Some("skeep_wrong"), Method::GET, "agents", None)
            .await
            .0,
        401
    );

    let binding = json!({ "host": "localhost", "port": port, "header": "x-api-key" });
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        "secrets/api-key",
        Some(json!({ "value": CANARY, "bindings": [binding] })),
    )
    .await;
    assert_eq!(status, 200);
    let (status, made) = manage(
        &base,
        admin,
        Method::POST,
        "agents",
        Some(json!({ "name": "bot", "secrets": ["api-key"] })),
    )
    .await;
    assert_eq!(status, 201, "{made}");
    let token = made["token"].as_str().unwrap().to_string();

    // The value never comes back.
    for path in ["secrets", "agents", "audit", "status"] {
        let (status, answer) = manage(&base, admin, Method::GET, path, None).await;
        assert_eq!(status, 200, "{path}");
        assert!(!answer.to_string().contains(CANARY), "{path}: {answer}");
        assert!(!answer.to_string().contains(&token), "{path}: {answer}");
    }

    // An invalid change is refused whole.
    let (status, answer) = manage(
        &base,
        admin,
        Method::POST,
        "agents",
        Some(json!({ "name": "ghost", "secrets": ["no-such-secret"] })),
    )
    .await;
    assert_eq!(status, 400, "{answer}");
    let (_, agents) = manage(&base, admin, Method::GET, "agents", None).await;
    assert_eq!(agents.as_array().unwrap().len(), 1);

    let named = |name: &str, token: &str| {
        let proxy = reqwest::Proxy::all(format!("http://{}", skeep.addr))
            .unwrap()
            .basic_auth(name, token);
        reqwest::Client::builder()
            .proxy(proxy)
            .tls_certs_only([reqwest::Certificate::from_pem(skeep.ca_pem().as_bytes()).unwrap()])
            .timeout(Duration::from_secs(10))
            .http1_only()
            .build()
            .unwrap()
    };
    let agent = |token: &str| named("bot", token);
    let url = format!("https://localhost:{port}/v1/models");
    let client = agent(&token);
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(json(response).await["headers"]["x-api-key"], CANARY);

    // Withdrawing the secret takes effect on the next request, on the open tunnel too.
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        "agents/bot",
        Some(json!({ "secrets": [] })),
    )
    .await;
    assert_eq!(status, 200);
    let hits = upstream.hits();
    let refused = client.get(&url).send().await;
    assert!(
        refused.map_or(true, |r| r.status() == 403),
        "the request must not go through"
    );
    assert_eq!(
        upstream.hits(),
        hits,
        "nothing may reach the upstream server"
    );

    // A new token replaces the old one.
    manage(
        &base,
        admin,
        Method::PUT,
        "agents/bot",
        Some(json!({ "secrets": ["api-key"] })),
    )
    .await;
    let (status, rotated) = manage(&base, admin, Method::POST, "agents/bot/token", None).await;
    assert_eq!(status, 200);
    let new_token = rotated["token"].as_str().unwrap().to_string();
    assert!(
        agent(&token).get(&url).send().await.is_err(),
        "the old token is dead"
    );
    let response = agent(&new_token).get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);

    // A clone is another agent with its template's grants and a token of its own.
    let (status, clone) = manage(
        &base,
        admin,
        Method::POST,
        "agents/bot/clones",
        Some(json!({ "suffix": "2" })),
    )
    .await;
    assert_eq!(status, 201, "{clone}");
    assert_eq!(clone["name"], "bot-2");
    let clone_token = clone["token"].as_str().unwrap().to_string();
    assert_ne!(clone_token, new_token);
    let response = named("bot-2", &clone_token).get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(json(response).await["headers"]["x-api-key"], CANARY);
    // What the template loses, the clone has lost by its next request.
    let (_, agents) = manage(&base, admin, Method::GET, "agents", None).await;
    assert_eq!(agents[1]["name"], "bot-2");
    assert_eq!(agents[1]["template"], "bot");
    assert_eq!(agents[1]["secrets"], json!(["api-key"]));
    manage(
        &base,
        admin,
        Method::PUT,
        "agents/bot",
        Some(json!({ "secrets": [] })),
    )
    .await;
    let hits = upstream.hits();
    let refused = named("bot-2", &clone_token).get(&url).send().await;
    assert!(
        refused.map_or(true, |r| r.status() == 403),
        "the clone must not go through"
    );
    assert_eq!(upstream.hits(), hits);
    let (status, answer) = manage(
        &base,
        admin,
        Method::PUT,
        "agents/bot-2",
        Some(json!({ "secrets": ["api-key"] })),
    )
    .await;
    assert_eq!(status, 400, "{answer}");
    manage(
        &base,
        admin,
        Method::PUT,
        "agents/bot",
        Some(json!({ "secrets": ["api-key"] })),
    )
    .await;
    let (status, answer) = manage(
        &base,
        admin,
        Method::POST,
        "agents/bot/clones",
        Some(json!({ "suffix": "2" })),
    )
    .await;
    assert_eq!(status, 409, "{answer}");
    let (status, _) = manage(&base, admin, Method::DELETE, "agents/bot-2", None).await;
    assert_eq!(status, 200);
    assert!(
        named("bot-2", &clone_token).get(&url).send().await.is_err(),
        "a deleted clone's token is dead"
    );

    // A provisioner token makes, lists and deletes clones of its templates. It
    // is not an administrator's token, and everything else is closed to it.
    manage(
        &base,
        admin,
        Method::POST,
        "agents",
        Some(json!({ "name": "other" })),
    )
    .await;
    let (status, made) = manage(
        &base,
        admin,
        Method::POST,
        "provisioners",
        Some(json!({ "name": "controller", "templates": ["bot"] })),
    )
    .await;
    assert_eq!(status, 201, "{made}");
    let provisioner_token = made["token"].as_str().unwrap().to_string();
    let provisioner = Some(provisioner_token.as_str());
    let (status, session) = manage(
        &base,
        provisioner,
        Method::POST,
        "agents/bot/clones",
        Some(json!({ "suffix": "s1", "expires_in": 600 })),
    )
    .await;
    assert_eq!(status, 201, "{session}");
    assert_eq!(session["name"], "bot-s1");
    let session_token = session["token"].as_str().unwrap().to_string();
    let response = named("bot-s1", &session_token)
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(json(response).await["headers"]["x-api-key"], CANARY);
    // With no body at all it is given a name, and a day to live.
    let (status, unnamed) =
        manage(&base, provisioner, Method::POST, "agents/bot/clones", None).await;
    assert_eq!(status, 201, "{unnamed}");
    let (status, listed) = manage(&base, provisioner, Method::GET, "agents", None).await;
    assert_eq!(status, 200);
    let listed = listed.as_array().unwrap().clone();
    assert_eq!(listed.len(), 2, "only the clones of its template");
    assert!(
        listed
            .iter()
            .all(|a| a.get("secrets").is_none() && a.get("owner").is_none()),
        "it is shown nothing of grants or owners"
    );
    assert!(
        listed
            .iter()
            .all(|a| a["template"] == "bot" && a["expires"].is_string())
    );
    for (method, path, body, want) in [
        (Method::GET, "secrets", None, 403),
        (Method::GET, "rules", None, 403),
        (Method::GET, "audit", None, 403),
        (Method::GET, "status", None, 403),
        (Method::GET, "settings", None, 403),
        (Method::GET, "users", None, 403),
        (Method::GET, "provisioners", None, 403),
        (Method::POST, "agents", Some(json!({ "name": "mine" })), 403),
        (
            Method::PUT,
            "agents/bot",
            Some(json!({ "access": "yes" })),
            403,
        ),
        (
            Method::PUT,
            "agents/bot-s1",
            Some(json!({ "access": "yes" })),
            403,
        ),
        (
            Method::PUT,
            "secrets/api-key",
            Some(json!({ "value": "x" })),
            403,
        ),
        (
            Method::POST,
            "provisioners",
            Some(json!({ "name": "more", "templates": ["other"] })),
            403,
        ),
        (
            Method::POST,
            "agents/bot/copy",
            Some(json!({ "name": "mine" })),
            403,
        ),
        (Method::POST, "agents/bot-s1/detach", None, 403),
        (Method::POST, "agents/other/clones", None, 404),
        (Method::POST, "agents/bot-s1/clones", None, 404),
        (Method::DELETE, "agents/bot", None, 404),
        (Method::DELETE, "agents/other", None, 404),
        (Method::POST, "agents/bot/token", None, 404),
        (Method::POST, "agents/other/token", None, 404),
    ] {
        let (status, answer) = manage(&base, provisioner, method.clone(), path, body).await;
        assert_eq!(status, want, "{method} {path}: {answer}");
        assert!(!answer.to_string().contains(CANARY), "{path}: {answer}");
    }
    let (_, agents) = manage(&base, admin, Method::GET, "agents", None).await;
    assert_eq!(agents.as_array().unwrap().len(), 4, "{agents}");
    // It replaces a clone's token and deletes a clone.
    let (status, reissued) = manage(
        &base,
        provisioner,
        Method::POST,
        "agents/bot-s1/token",
        None,
    )
    .await;
    assert_eq!(status, 200, "{reissued}");
    assert!(
        named("bot-s1", &session_token)
            .get(&url)
            .send()
            .await
            .is_err(),
        "the clone's old token is dead"
    );
    let reissued = reissued["token"].as_str().unwrap().to_string();
    let response = named("bot-s1", &reissued).get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let (status, _) = manage(&base, provisioner, Method::DELETE, "agents/bot-s1", None).await;
    assert_eq!(status, 200);
    assert!(named("bot-s1", &reissued).get(&url).send().await.is_err());
    // Once deleted, the token is no one's.
    let (status, _) = manage(
        &base,
        admin,
        Method::DELETE,
        "provisioners/controller",
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        manage(&base, provisioner, Method::GET, "agents", None)
            .await
            .0,
        401
    );
    for name in [unnamed["name"].as_str().unwrap(), "other"] {
        let path = format!("agents/{name}");
        let (status, _) = manage(&base, admin, Method::DELETE, &path, None).await;
        assert_eq!(status, 200, "{name}");
    }

    // A clone made independent keeps its token and is changed on its own.
    let (status, made) = manage(
        &base,
        admin,
        Method::POST,
        "agents/bot/clones",
        Some(json!({ "suffix": "kept", "expires_in": 600 })),
    )
    .await;
    assert_eq!(status, 201, "{made}");
    let kept = made["token"].as_str().unwrap().to_string();
    let (status, answer) = manage(&base, admin, Method::POST, "agents/bot-kept/detach", None).await;
    assert_eq!(status, 200, "{answer}");
    let response = named("bot-kept", &kept).get(&url).send().await.unwrap();
    assert_eq!(json(response).await["headers"]["x-api-key"], CANARY);
    let (_, agents) = manage(&base, admin, Method::GET, "agents", None).await;
    let now = agents
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "bot-kept");
    let now = now.unwrap();
    assert!(
        now.get("template").is_none_or(serde_json::Value::is_null),
        "{now}"
    );
    assert!(
        now.get("expires").is_none_or(serde_json::Value::is_null),
        "{now}"
    );
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        "agents/bot-kept",
        Some(json!({ "secrets": [] })),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = manage(&base, admin, Method::POST, "agents/bot-kept/detach", None).await;
    assert_eq!(status, 400, "it is no clone any more");
    manage(&base, admin, Method::DELETE, "agents/bot-kept", None).await;

    // A copy starts with what the original has and is its own agent.
    let (status, copy) = manage(
        &base,
        admin,
        Method::POST,
        "agents/bot/copy",
        Some(json!({ "name": "bot-copy" })),
    )
    .await;
    assert_eq!(status, 201, "{copy}");
    let copy_token = copy["token"].as_str().unwrap().to_string();
    let response = named("bot-copy", &copy_token)
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(json(response).await["headers"]["x-api-key"], CANARY);
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        "agents/bot-copy",
        Some(json!({ "secrets": [] })),
    )
    .await;
    assert_eq!(status, 200, "a copy is changed on its own");
    manage(&base, admin, Method::DELETE, "agents/bot-copy", None).await;

    // A clone stops being an agent when its time passes, with no change made
    // and nothing yet having deleted it.
    // Long enough for a slow machine to make one request inside it: the time is
    // kept in whole seconds, so it may have nearly a second less than it asked for.
    let brief = json!({ "suffix": "brief", "expires_in": 5 });
    let (status, made) = manage(&base, admin, Method::POST, "agents/bot/clones", Some(brief)).await;
    assert_eq!(status, 201, "{made}");
    let brief_token = made["token"].as_str().unwrap().to_string();
    let response = named("bot-brief", &brief_token).get(&url).send().await;
    assert_eq!(response.unwrap().status(), 200);
    let did = |events: &serde_json::Value, name: &str| {
        let events = events.as_array().unwrap();
        events.iter().any(|e| e["agent"] == name)
    };
    let (_, events) = manage(&base, admin, Method::GET, "activity", None).await;
    assert!(did(&events, "bot-brief"), "{events}");
    tokio::time::sleep(Duration::from_secs(6)).await;
    let hits = upstream.hits();
    let late = named("bot-brief", &brief_token).get(&url).send().await;
    assert!(
        late.map_or(true, |r| r.status() != 200),
        "an expired clone's token is dead"
    );
    assert_eq!(upstream.hits(), hits);
    // Whoever takes its name next is not shown what it did.
    let (status, _) = manage(
        &base,
        admin,
        Method::POST,
        "agents",
        Some(json!({ "name": "bot-brief" })),
    )
    .await;
    assert_eq!(status, 201, "the name is free once its time has passed");
    let (_, events) = manage(&base, admin, Method::GET, "activity", None).await;
    assert!(!did(&events, "bot-brief"), "{events}");
    manage(&base, admin, Method::DELETE, "agents/bot-brief", None).await;

    // A WebSocket that was sent a secret stays open while other agents are made,
    // cloned and deleted, and is closed when what its own agent holds changes.
    let (status, made) = manage(
        &base,
        admin,
        Method::POST,
        "agents",
        Some(json!({ "name": "ws-bot", "secrets": ["api-key"] })),
    )
    .await;
    assert_eq!(status, 201, "{made}");
    let mut socket = websocket(&skeep, port, "ws-bot", made["token"].as_str().unwrap()).await;
    assert!(echoes(&mut socket).await);
    for (method, path, body) in [
        (Method::POST, "agents", Some(json!({ "name": "passer-by" }))),
        (
            Method::POST,
            "agents/bot/clones",
            Some(json!({ "suffix": "ws" })),
        ),
        (Method::DELETE, "agents/bot-ws", None),
        (Method::DELETE, "agents/passer-by", None),
    ] {
        let (status, answer) = manage(&base, admin, method, path, body).await;
        assert!(status == 200 || status == 201, "{path}: {answer}");
        assert!(echoes(&mut socket).await, "closed by {path}");
    }
    let binding = json!({ "host": "localhost", "port": port, "header": "x-api-key" });
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        "secrets/api-key",
        Some(json!({ "value": "another-value", "bindings": [binding] })),
    )
    .await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!echoes(&mut socket).await, "open after its secret changed");
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        "secrets/api-key",
        Some(json!({ "value": CANARY })),
    )
    .await;
    assert_eq!(status, 200);
    manage(&base, admin, Method::DELETE, "agents/ws-bot", None).await;

    // And it is deleted without anyone making a change: the timer does it.
    let brief = json!({ "suffix": "swept", "expires_in": 1 });
    let (status, _) = manage(&base, admin, Method::POST, "agents/bot/clones", Some(brief)).await;
    assert_eq!(status, 201);
    let mut swept = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (_, agents) = manage(&base, admin, Method::GET, "agents", None).await;
        if !agents
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "bot-swept")
        {
            swept = true;
            break;
        }
    }
    assert!(swept, "the expired clone was never deleted");
    let (_, audit) = manage(&base, admin, Method::GET, "audit", None).await;
    assert!(
        audit
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "expire agent" && a["target"] == "bot-swept"),
        "{audit}"
    );
    let response = agent(&new_token).get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);

    // No rule opens the management listener to an agent.
    let (status, _) = manage(
        &base,
        admin,
        Method::POST,
        "rules",
        Some(json!({ "action": "allow", "cidr": "127.0.0.0/8" })),
    )
    .await;
    assert_eq!(status, 201);
    manage(
        &base,
        admin,
        Method::POST,
        "rules",
        Some(json!({ "action": "allow", "cidr": "0.0.0.0/0" })),
    )
    .await;
    for target in [
        manage_addr.to_string(),
        format!("0.0.0.0:{}", manage_addr.port()),
        format!("[::]:{}", manage_addr.port()),
        format!("[::ffff:127.0.0.1]:{}", manage_addr.port()),
    ] {
        let head = skeep.connect(&target, Some(("bot", &new_token))).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{target}: {head}");
    }

    let (_, activity) = manage(&base, admin, Method::GET, "activity", None).await;
    assert!(activity.to_string().contains("with api-key"), "{activity}");

    // A rule is changed in place and keeps its id; its description comes back.
    let (_, made) = manage(
        &base,
        admin,
        Method::POST,
        "rules",
        Some(json!({ "action": "deny", "host": "old.example" })),
    )
    .await;
    let id = made["id"].as_i64().unwrap();
    let changed =
        json!({ "action": "deny", "host": "new.example", "description": "no longer ours" });
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        &format!("rules/{id}"),
        Some(changed),
    )
    .await;
    assert_eq!(status, 200);
    let (_, rules) = manage(&base, admin, Method::GET, "rules", None).await;
    let rule = rules
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap();
    assert_eq!(rule["host"], "new.example");
    assert_eq!(rule["description"], "no longer ours");
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        "rules/999999",
        Some(json!({ "action": "deny", "host": "new.example" })),
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = manage(&base, None, Method::PUT, &format!("rules/{id}"), None).await;
    assert_eq!(status, 401);

    // A changed rule is in force at once: made to deny where the agent's secret
    // goes, it stops the agent, and deleted it lets the agent through again.
    let stop = json!({ "action": "deny", "cidr": "127.0.0.1/32", "agents": ["bot"] });
    let (status, _) = manage(
        &base,
        admin,
        Method::PUT,
        &format!("rules/{id}"),
        Some(stop),
    )
    .await;
    assert_eq!(status, 200);
    assert!(agent(&new_token).get(&url).send().await.is_err());
    manage(&base, admin, Method::DELETE, &format!("rules/{id}"), None).await;
    assert_eq!(
        agent(&new_token).get(&url).send().await.unwrap().status(),
        200
    );

    // The address agents are told is the one that was set, with the proxy's own
    // port unless one is given. Setting it leaves the other setting alone.
    let (_, before) = manage(&base, admin, Method::GET, "settings", None).await;
    let set = |address: &'static str| {
        let body = json!({ "proxy_address": address });
        manage(&base, admin, Method::PUT, "settings", Some(body))
    };
    let (status, _) = set("a b").await;
    assert_eq!(status, 400);
    let (status, told) = set("  skeep.internal  ").await;
    assert_eq!(status, 200);
    let listens = told["listens"].as_str().unwrap();
    let proxy_port = listens.rsplit(':').next().unwrap();
    assert_eq!(told["proxy"], format!("http://skeep.internal:{proxy_port}"));
    assert_eq!(told["default_access"], before["default_access"]);
    let (_, status_now) = manage(&base, admin, Method::GET, "status", None).await;
    assert_eq!(status_now["proxy"], told["proxy"]);
    let new = Some(json!({ "name": "told" }));
    let (_, made) = manage(&base, admin, Method::POST, "agents", new).await;
    assert_eq!(made["proxy"], told["proxy"]);
    manage(&base, admin, Method::DELETE, "agents/told", None).await;
    let (_, told) = set("skeep.internal:9").await;
    assert_eq!(told["proxy"], "http://skeep.internal:9");
    let (_, told) = set("").await;
    assert_eq!(told["proxy"], before["proxy"]);

    // Deleting the agent closes a passthrough tunnel it already has open.
    let other = Upstream::start(false).await;
    let target = format!("127.0.0.1:{}", other.port());
    let (mut open, head) = skeep.tunnel(&target, Some(("bot", &new_token))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let (status, _) = manage(&base, admin, Method::DELETE, "agents/bot", None).await;
    assert_eq!(status, 200);
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), open.read(&mut buf))
        .await
        .expect("the tunnel stayed open after its agent was deleted");
    assert!(read.map_or(true, |n| n == 0), "the tunnel must be closed");

    let logs = skeep.logs();
    for secret in [
        CANARY,
        token.as_str(),
        new_token.as_str(),
        admin_token.as_str(),
    ] {
        assert!(!logs.contains(secret), "a secret reached the log");
    }
    let _ = std::fs::remove_file(ca);
}

/// A stand-in for an OIDC provider: it publishes a key, and its token endpoint signs
/// whatever claims the test has set.
struct Idp {
    issuer: String,
    claims: Arc<std::sync::Mutex<serde_json::Value>>,
    forms: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Idp {
    async fn start() -> Self {
        use http_body_util::BodyExt;
        use serde_json::json;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let signer = Arc::new(skeep::oidc::testing::Signer::new("test-key"));
        let claims = Arc::new(std::sync::Mutex::new(json!({})));
        let forms = Arc::new(std::sync::Mutex::new(Vec::new()));
        let state = (issuer.clone(), signer, claims.clone(), forms.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (issuer, signer, claims, forms) = state.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let answer = match path.as_str() {
                                "/.well-known/openid-configuration" => json!({
                                    "issuer": issuer,
                                    "authorization_endpoint": format!("{issuer}/authorize"),
                                    "token_endpoint": format!("{issuer}/token"),
                                    "jwks_uri": format!("{issuer}/jwks"),
                                }),
                                "/jwks" => json!({ "keys": [signer.jwk()] }),
                                "/token" => {
                                    forms
                                        .lock()
                                        .unwrap()
                                        .push(String::from_utf8_lossy(&body).into_owned());
                                    let claims = claims.lock().unwrap().clone();
                                    json!({ "token_type": "Bearer", "id_token": signer.token(&claims) })
                                }
                                _ => json!({ "error": "not_found" }),
                            };
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                answer.to_string(),
                            ))))
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            issuer,
            claims,
            forms,
        }
    }
}

/// The value of one field in a query string or form body.
fn field(text: &str, name: &str) -> Option<String> {
    let query = text.split_once('?').map_or(text, |(_, q)| q);
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .map(str::to_string)
}

/// The value of a cookie the response sets, and the whole `Set-Cookie` line.
fn set_cookie(response: &reqwest::Response, name: &str) -> Option<(String, String)> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|line| {
            let value = line.strip_prefix(name)?.strip_prefix('=')?;
            let value = value.split(';').next()?.to_string();
            (!value.is_empty()).then(|| (value, line.to_string()))
        })
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn a_person_signs_in_with_oidc_and_manages_with_a_session() {
    use base64::Engine;
    use serde_json::json;

    let idp = Idp::start().await;
    // The address people use must be in the configuration before the listener is up.
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let base = format!("http://127.0.0.1:{port}");
    let skeep = Skeep::start(
        "oidc",
        &format!(
            "[store]\ndir = \"data\"\n[manage]\nlisten = \"127.0.0.1:{port}\"\n\
             [oidc]\nissuer = \"{}\"\nclient_id = \"skeep\"\npublic_url = \"{base}\"\n\
             admins = [\"boss@example.com\"]\n",
            idp.issuer
        ),
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let now = jiff_now();
    let claims = |nonce: &str, email: &str| {
        json!({
            "iss": idp.issuer, "aud": "skeep", "sub": format!("sub|{email}"), "exp": now + 300,
            "nonce": nonce, "email": email, "email_verified": true,
            "preferred_username": email.split('@').next(),
        })
    };

    let info: serde_json::Value = http
        .get(format!("{base}/auth/info"))
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(info["oidc"], true);

    // Starting a sign-in sends the browser to the provider, with PKCE.
    let begin = || async {
        let response = http.get(format!("{base}/auth/login")).send().await.unwrap();
        assert_eq!(response.status(), 302);
        let to = response.headers()["location"].to_str().unwrap().to_string();
        assert!(
            to.starts_with(&format!("{}/authorize?", idp.issuer)),
            "{to}"
        );
        let (cookie, line) = set_cookie(&response, "skeep_login").unwrap();
        assert!(
            line.contains("HttpOnly") && line.contains("SameSite=Lax"),
            "{line}"
        );
        (to, cookie)
    };
    let callback = |state: String, cookie: Option<String>| {
        let mut request = http.get(format!("{base}/auth/callback?code=the-code&state={state}"));
        if let Some(cookie) = cookie {
            request = request.header("cookie", format!("skeep_login={cookie}"));
        }
        async move { request.send().await.unwrap() }
    };

    let (to, cookie) = begin().await;
    assert_eq!(field(&to, "code_challenge_method").as_deref(), Some("S256"));
    let state = field(&to, "state").unwrap();
    *idp.claims.lock().unwrap() = claims(&field(&to, "nonce").unwrap(), "boss@example.com");

    // Without the cookie of the browser that started it, the answer is refused; so
    // is a cookie that was not made here, and one from another sign-in.
    let response = callback(state.clone(), None).await;
    assert_eq!(response.status(), 400);
    let response = callback(state.clone(), Some("someone-else".into())).await;
    assert_eq!(response.status(), 403);
    assert!(set_cookie(&response, "skeep_session").is_none());
    let (_, another) = begin().await;
    let response = callback(state, Some(another)).await;
    assert_eq!(response.status(), 403);
    assert!(set_cookie(&response, "skeep_session").is_none());
    // Starting sign-ins without end takes nothing from one already started: the
    // server keeps none of them.
    for _ in 0..300 {
        begin().await;
    }
    drop(cookie);

    // A whole sign-in.
    let (to, cookie) = begin().await;
    let state = field(&to, "state").unwrap();
    *idp.claims.lock().unwrap() = claims(&field(&to, "nonce").unwrap(), "boss@example.com");
    let response = callback(state.clone(), Some(cookie.clone())).await;
    assert_eq!(response.status(), 302, "{}", skeep.logs());
    assert_eq!(response.headers()["location"], "/");
    let (session, line) = set_cookie(&response, "skeep_session").unwrap();
    assert!(
        line.contains("HttpOnly") && line.contains("SameSite=Strict"),
        "{line}"
    );

    // The code was exchanged with the verifier that matches the challenge sent.
    let form = idp.forms.lock().unwrap().last().unwrap().clone();
    assert_eq!(field(&form, "code").as_deref(), Some("the-code"));
    let verifier = field(&form, "code_verifier").unwrap();
    let digest = Secret::new(verifier.into_bytes()).sha256();
    assert_eq!(
        field(&to, "code_challenge").unwrap(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
    );

    // The answer cannot be replayed.
    assert_eq!(callback(state, Some(cookie)).await.status(), 403);

    // The session is the person's, and a change needs its CSRF token.
    let with = |request: reqwest::RequestBuilder| {
        request.header("cookie", format!("skeep_session={session}"))
    };
    let who: serde_json::Value = with(http.get(format!("{base}/api/v1/session")))
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    // The name the provider calls them is shown, apart from what identifies them.
    assert_eq!(
        who["actor"],
        "user:boss@example.com (sub|boss@example.com) called \"boss\""
    );
    assert_eq!(who["user"]["name"], "boss");
    assert_eq!(who["user"]["label"], "boss@example.com");
    assert_eq!(who["via"], "oidc");
    let csrf = who["csrf"].as_str().unwrap().to_string();

    let create = || with(http.post(format!("{base}/api/v1/agents"))).body(r#"{"name":"bot"}"#);
    assert_eq!(create().send().await.unwrap().status(), 403);
    assert_eq!(
        create()
            .header("x-csrf-token", "wrong")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let response = create().header("x-csrf-token", &csrf).send().await.unwrap();
    assert_eq!(response.status(), 201);
    let audit = with(http.get(format!("{base}/api/v1/audit")))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(audit.contains("user:boss@example.com"), "{audit}");

    // Someone the provider knows, but whom no administrator has admitted, waits.
    let sign_in = |email: &'static str| {
        let (begin, callback, idp) = (&begin, &callback, &idp);
        async move {
            let (to, cookie) = begin().await;
            *idp.claims.lock().unwrap() = claims(&field(&to, "nonce").unwrap(), email);
            callback(field(&to, "state").unwrap(), Some(cookie)).await
        }
    };
    let response = sign_in("guest@example.com").await;
    assert_eq!(response.status(), 403);
    assert!(set_cookie(&response, "skeep_session").is_none());
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("has not admitted you")
    );

    // The administrator admits them. Their id is the provider's, odd characters and all.
    let users: serde_json::Value = with(http.get(format!("{base}/api/v1/users")))
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    let guest = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["label"] == "guest@example.com")
        .unwrap();
    assert_eq!(guest["id"], "sub|guest@example.com");
    assert_eq!(guest["admitted"], false);
    // Every change needs the session's own token, whatever the method.
    for forged in [None, Some("wrong")] {
        let put = with(http.put(format!("{base}/api/v1/users/sub%7Cguest%40example.com")))
            .body(r#"{"admitted":true}"#);
        let delete = with(http.delete(format!("{base}/api/v1/agents/bot")));
        for request in [put, delete] {
            let request = match forged {
                Some(token) => request.header("x-csrf-token", token),
                None => request,
            };
            assert_eq!(request.send().await.unwrap().status(), 403);
        }
    }
    let admit = with(http.put(format!("{base}/api/v1/users/sub%7Cguest%40example.com")))
        .header("x-csrf-token", &csrf)
        .body(r#"{"admitted":true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(admit.status(), 200);

    // Now they get a session, in which they are a user and nothing more: they see
    // none of the administrator's agents, and make their own.
    let response = sign_in("guest@example.com").await;
    assert_eq!(response.status(), 302);
    let (guest_session, _) = set_cookie(&response, "skeep_session").unwrap();
    let as_guest = |request: reqwest::RequestBuilder| {
        request.header("cookie", format!("skeep_session={guest_session}"))
    };
    let me: serde_json::Value = as_guest(http.get(format!("{base}/api/v1/session")))
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(me["admin"], false);
    assert_eq!(me["rules"], false);
    let guest_csrf = me["csrf"].as_str().unwrap().to_string();
    let get = |path: &'static str| {
        let request = as_guest(http.get(format!("{base}/api/v1/{path}")));
        async move { request.send().await.unwrap() }
    };
    assert_eq!(get("agents").await.text().await.unwrap(), "[]");
    assert_eq!(get("users").await.status(), 403);
    assert_eq!(get("audit").await.status(), 403);
    let taken = as_guest(http.post(format!("{base}/api/v1/agents")))
        .header("x-csrf-token", &guest_csrf)
        .body(r#"{"name":"bot"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(taken.status(), 409);
    let made = as_guest(http.post(format!("{base}/api/v1/agents")))
        .header("x-csrf-token", &guest_csrf)
        .body(r#"{"name":"guest-bot"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(made.status(), 201);
    let mine = get("agents").await.text().await.unwrap();
    assert!(
        mine.contains("guest-bot") && !mine.contains(r#""bot""#),
        "{mine}"
    );
    let touch = as_guest(http.delete(format!("{base}/api/v1/agents/bot")))
        .header("x-csrf-token", &guest_csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(touch.status(), 404);

    // Shut out, their session ends with their next request.
    let shut = with(http.put(format!("{base}/api/v1/users/sub%7Cguest%40example.com")))
        .header("x-csrf-token", &csrf)
        .body(r#"{"admitted":false}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(shut.status(), 200);
    assert_eq!(get("agents").await.status(), 401);

    // A token made for an earlier sign-in does not answer a later one.
    let (to, cookie) = begin().await;
    *idp.claims.lock().unwrap() = claims("an-old-nonce", "boss@example.com");
    let response = callback(field(&to, "state").unwrap(), Some(cookie)).await;
    assert_eq!(response.status(), 403);

    // Signing out needs the CSRF token too, and ends the session.
    let logout = || with(http.post(format!("{base}/auth/logout")));
    assert_eq!(logout().send().await.unwrap().status(), 403);
    assert_eq!(
        logout()
            .header("x-csrf-token", &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        with(http.get(format!("{base}/api/v1/session")))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let logs = skeep.logs();
    for secret in [session.as_str(), csrf.as_str(), "the-code"] {
        assert!(!logs.contains(secret), "a credential reached the log");
    }
}

fn jiff_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// reqwest here is built without its JSON feature.
trait JsonValue {
    async fn json_value(self) -> serde_json::Value;
}

impl JsonValue for reqwest::Response {
    async fn json_value(self) -> serde_json::Value {
        serde_json::from_str(&self.text().await.unwrap()).unwrap()
    }
}
