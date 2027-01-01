//! End-to-end tests of the proxy: a real client, the whole program, a real TLS upstream.
//!
//! Each test starts its own upstream server and its own `simp serve` (in-process, with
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
use simp::App;
use simp::io::{Captured, Io};
use simp::secret::{Secret, TokenHash};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// A refusal case: its name, the credentials sent, the `CONNECT` target, the status wanted.
type Case<'a> = (&'a str, Option<(&'a str, &'a str)>, &'a str, &'a str);

/// The secret the proxy injects. It must never reach the agent or a log.
const CANARY: &str = "CANARY-sk-live-4f9a1c7e";
const TOKEN: &str = "simp_test-token-for-agents";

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
                    let service = service_fn(move |req| {
                        let response = echo(&req, &counter);
                        async move { Ok::<_, Infallible>(response) }
                    });
                    let builder =
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    if tls {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let _ = builder
                            .serve_connection(TokioIo::new(stream), service)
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

/// A running `simp serve`.
struct Simp {
    addr: SocketAddr,
    dir: PathBuf,
    stderr: Captured,
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<u8>>,
}

impl Simp {
    /// Starts the proxy with `config` appended to a listener on a free port.
    fn start(name: &str, config: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("simp-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("simp.toml");
        std::fs::write(
            &path,
            format!("[proxy]\nlisten = \"127.0.0.1:0\"\n{config}"),
        )
        .unwrap();

        let (io, _stdout, stderr) = Io::captured();
        let args = [
            "simp",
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
                "simp did not start: {}",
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

impl Drop for Simp {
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
        "simp-test-{dir_name}-upstream-ca-{}.pem",
        std::process::id()
    ));
    std::fs::write(&ca, &upstream.ca_pem).unwrap();
    let hash = token_hash();
    let port = upstream.port();
    format!(
        r#"
[upstream]
extra_ca = ["{ca}"]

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
host = "localhost"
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
    let simp = Simp::start("inject", &config(&upstream, "inject"));
    let url = format!("https://localhost:{}/v1/models?limit=2", upstream.port());

    for http1 in [true, false] {
        let mut builder = simp.client("granted", &simp.ca_pem());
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

    let logs = simp.logs();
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
    let simp = Simp::start("path", &config(&upstream, "path"));
    let client = simp.client("granted", &simp.ca_pem()).build().unwrap();
    for path in ["/other", "/v10", "/v1/../other", "/v1/%2e%2e/other"] {
        let url = format!("https://localhost:{}{path}", upstream.port());
        let seen = json(client.get(&url).send().await.unwrap()).await;
        assert!(seen["headers"].get("x-api-key").is_none(), "{path}: {seen}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn trace_is_refused_so_the_secret_cannot_be_echoed_back() {
    let upstream = Upstream::start(true).await;
    let simp = Simp::start("trace", &config(&upstream, "trace"));
    let url = format!("https://localhost:{}/v1/models", upstream.port());
    for http1 in [true, false] {
        let mut builder = simp.client("granted", &simp.ca_pem());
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
    let simp = Simp::start("host", &config(&upstream, "host"));
    let client = simp
        .client("granted", &simp.ca_pem())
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
    let simp = Simp::start("connhost", &config(&upstream, "connhost"));
    let client = simp
        .client("granted", &simp.ca_pem())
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
    let simp = Simp::start("pass", &config(&upstream, "pass"));
    // The client trusts the upstream's own CA and not the proxy's, so this only
    // succeeds if the proxy stays out of the TLS session.
    let client = simp.client("allowed", &upstream.ca_pem).build().unwrap();
    let response = client
        .get(format!("https://localhost:{}/v1/models", upstream.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let seen = json(response).await;
    assert!(seen["headers"].get("x-api-key").is_none());
    assert!(
        simp.logs().contains(r#""decision":"passthrough""#),
        "{}",
        simp.logs()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_are_refused_without_approval() {
    let upstream = Upstream::start(true).await;
    let simp = Simp::start("deny", &config(&upstream, "deny"));
    let target = format!("localhost:{}", upstream.port());
    let cases: &[Case] = &[
        ("no credentials", None, &target, "407"),
        (
            "wrong token",
            Some(("granted", "simp_wrong")),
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
        let head = simp.connect(target, *auth).await;
        assert!(
            head.starts_with(&format!("HTTP/1.1 {want}")),
            "{name}: wanted {want}, got {head:?}"
        );
    }
    assert_eq!(upstream.hits(), 0);

    let head = simp.connect(&target, Some(("granted", TOKEN))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
    assert!(!simp.logs().contains(TOKEN));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_upstream_certificate_fails_closed() {
    let upstream = Upstream::start(true).await;
    // The same policy, without trusting the upstream's CA.
    let config = config(&upstream, "untrusted").replace("extra_ca = [", "extra_ca = [] #[");
    let simp = Simp::start("untrusted", &config);
    let client = simp.client("granted", &simp.ca_pem()).build().unwrap();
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
    let simp = Simp::start("plain", &config(&upstream, "plain"));
    let url = format!("http://localhost:{}/v1/models", upstream.port());

    let allowed = simp.client("allowed", &simp.ca_pem()).build().unwrap();
    let response = allowed.get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(json(response).await["path"], "/v1/models");

    // This agent holds a secret for the host, but it is never sent in clear text.
    let granted = simp.client("granted", &simp.ca_pem()).build().unwrap();
    let seen = json(granted.get(&url).send().await.unwrap()).await;
    assert!(seen["headers"].get("x-api-key").is_none(), "{seen}");

    let refused = simp.client("nothing", &simp.ca_pem()).build().unwrap();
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

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn the_api_manages_agents_and_secrets_while_the_proxy_runs() {
    use reqwest::Method;
    use serde_json::json;

    let upstream = Upstream::start(true).await;
    let ca = std::env::temp_dir().join(format!(
        "simp-test-api-upstream-ca-{}.pem",
        std::process::id()
    ));
    std::fs::write(&ca, &upstream.ca_pem).unwrap();
    let simp = Simp::start(
        "api",
        &format!(
            "[upstream]\nextra_ca = [\"{}\"]\n[store]\ndir = \"data\"\n[manage]\nlisten = \"127.0.0.1:0\"\n",
            ca.display()
        ),
    );
    let manage_addr: SocketAddr = simp
        .logs()
        .lines()
        .find_map(|line| {
            let event: serde_json::Value = serde_json::from_str(line).ok()?;
            (event["message"] == "Managing")
                .then(|| event["address"].as_str().unwrap().parse().unwrap())
        })
        .expect("the management listener is logged");
    let base = format!("http://{manage_addr}");
    let admin_token = std::fs::read_to_string(simp.dir.join("data/admin-token")).unwrap();
    let admin = Some(admin_token.as_str());
    let port = upstream.port();

    // Nothing without a token, and nothing with a wrong one.
    assert_eq!(
        manage(&base, None, Method::GET, "agents", None).await.0,
        401
    );
    assert_eq!(
        manage(&base, Some("simp_wrong"), Method::GET, "agents", None)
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

    let agent = |token: &str| {
        let proxy = reqwest::Proxy::all(format!("http://{}", simp.addr))
            .unwrap()
            .basic_auth("bot", token);
        reqwest::Client::builder()
            .proxy(proxy)
            .tls_certs_only([reqwest::Certificate::from_pem(simp.ca_pem().as_bytes()).unwrap()])
            .timeout(Duration::from_secs(10))
            .http1_only()
            .build()
            .unwrap()
    };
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
        let head = simp.connect(&target, Some(("bot", &new_token))).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{target}: {head}");
    }

    let (_, activity) = manage(&base, admin, Method::GET, "activity", None).await;
    assert!(activity.to_string().contains("with api-key"), "{activity}");

    // Deleting the agent closes a passthrough tunnel it already has open.
    let other = Upstream::start(false).await;
    let target = format!("127.0.0.1:{}", other.port());
    let (mut open, head) = simp.tunnel(&target, Some(("bot", &new_token))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let (status, _) = manage(&base, admin, Method::DELETE, "agents/bot", None).await;
    assert_eq!(status, 200);
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), open.read(&mut buf))
        .await
        .expect("the tunnel stayed open after its agent was deleted");
    assert!(read.map_or(true, |n| n == 0), "the tunnel must be closed");

    let logs = simp.logs();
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
