//! Metrics, sent to any combination of `StatsD`, Prometheus and OpenTelemetry (OTLP).
//!
//! Instrument code with the module functions:
//!
//! ```
//! use rust_program::stats;
//! # let queue = "fast";
//! stats::count("jobs.done", 1, &[("queue", queue)]);
//! stats::gauge("queue.depth", 7.0, &[]);
//! let started = std::time::Instant::now();
//! stats::since("job.duration", started, &[]);
//! ```
//!
//! Nothing is sent, and no port is opened, until [`start`] enables a backend; until then
//! (and after [`Running::close`]) the functions do nothing. Every enabled backend gets
//! every measurement.
//!
//! Names are dot-separated (`jobs.done`) and get the configured prefix. Each backend
//! adapts them: Prometheus replaces characters it doesn't allow with `_` and adds
//! `_total` to counters. Durations are in seconds.

mod otlp;
mod prometheus;
mod statsd;

use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use clap::Args;

/// A dimension of a measurement: a Prometheus label, an `OTel` attribute, a `DogStatsD`
/// tag. Keep values low-cardinality: each distinct value is a new series.
pub type Tag<'a> = (&'a str, &'a str);

/// Adds `n` to a counter.
pub fn count(name: &str, n: u64, tags: &[Tag]) {
    for sink in current().iter() {
        sink.count(name, n, tags);
    }
}

/// Sets a gauge to `value`.
pub fn gauge(name: &str, value: f64, tags: &[Tag]) {
    for sink in current().iter() {
        sink.gauge(name, value, tags);
    }
}

/// Records `value` in a histogram.
pub fn observe(name: &str, value: f64, tags: &[Tag]) {
    for sink in current().iter() {
        sink.observe(name, value, tags);
    }
}

/// Observes the seconds elapsed since `start`.
pub fn since(name: &str, start: Instant, tags: &[Tag]) {
    observe(name, start.elapsed().as_secs_f64(), tags);
}

/// Metrics flags shared by every program built from this template. Each backend is
/// off unless its address is set, and any number can be on at once.
///
/// Doc comments here are `--help` text, so they are written for users, not rustdoc.
#[allow(clippy::doc_markdown)]
#[derive(Debug, Clone, Default, Args)]
#[command(next_help_heading = "Metrics")]
pub struct StatsArgs {
    /// Send metrics to StatsD over UDP (DogStatsD tags): to localhost:8125, or
    /// --statsd=HOST[:PORT]. The env var also takes true/false.
    #[arg(
        long,
        env = "STATSD_ADDR",
        global = true,
        value_name = "HOST[:PORT]",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub statsd: Option<String>,

    /// Serve Prometheus metrics at /metrics on :9464, or --prometheus=[HOST:]PORT. For
    /// long-running programs. The env var also takes true/false.
    #[arg(
        long,
        env = "PROMETHEUS_LISTEN",
        global = true,
        value_name = "[HOST:]PORT",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub prometheus: Option<String>,

    /// Export metrics over OTLP/HTTP to this URL (e.g. http://localhost:4318/v1/metrics).
    #[arg(
        long,
        env = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        global = true,
        value_name = "URL"
    )]
    pub otlp_metrics: Option<String>,

    /// Prefix for metric names (default: the program name).
    #[arg(long, env = "STATS_PREFIX", global = true, value_name = "PREFIX")]
    pub stats_prefix: Option<String>,
}

impl StatsArgs {
    /// The backends these flags select. Empty values leave a backend off.
    #[must_use]
    pub fn config(&self, program: &str, version: &str) -> Config {
        let set = |v: &Option<String>| v.clone().filter(|s| !s.is_empty());
        Config {
            prefix: set(&self.stats_prefix).unwrap_or_else(|| program.to_string()),
            version: version.to_string(),
            statsd: self
                .statsd
                .as_deref()
                .and_then(|v| switch_addr(v, DEFAULT_STATSD)),
            prometheus: self
                .prometheus
                .as_deref()
                .and_then(|v| switch_addr(v, DEFAULT_PROMETHEUS)),
            otlp: set(&self.otlp_metrics),
        }
    }
}

/// Where `StatsD` daemons and agents (`StatsD`, `DogStatsD`, Telegraf) listen by
/// default; a bare `--statsd` sends here.
pub const DEFAULT_STATSD: &str = "localhost:8125";

/// The port of OpenTelemetry's Prometheus exporter, which a bare `--prometheus` serves
/// on: Prometheus has no default for applications, and its own server uses 9090. All
/// interfaces, so a Prometheus server elsewhere (or outside a container) can scrape it.
pub const DEFAULT_PROMETHEUS: &str = ":9464";

/// Turns a backend switch's value into an address:
/// - empty, false, 0, no, off: off (`None`)
/// - true, 1, yes, on: `default`
/// - a port number: `default`'s host with that port
/// - a host without a port: that host with `default`'s port
/// - host:port: as is
///
/// # Panics
///
/// If `default` has no port.
#[must_use]
pub fn switch_addr(value: &str, default: &str) -> Option<String> {
    let v = value.trim();
    match v.to_ascii_lowercase().as_str() {
        "" | "false" | "0" | "no" | "off" => return None,
        "true" | "1" | "yes" | "on" => return Some(default.to_string()),
        _ => {}
    }
    let (default_host, default_port) = default.rsplit_once(':').expect("default has a port");
    if v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit()) {
        return Some(join_host_port(default_host, v));
    }
    let has_port = match v.strip_prefix('[') {
        Some(rest) => rest.contains("]:"),
        None => v.matches(':').count() == 1,
    };
    if has_port {
        return Some(v.to_string());
    }
    Some(join_host_port(v.trim_matches(['[', ']']), default_port))
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Which backends to enable.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Prepended to every name, with a `.` (or `_` for Prometheus).
    pub prefix: String,
    /// Reported to OTLP as `service.version`.
    pub version: String,
    /// `host:port` to send `StatsD` (`DogStatsD` tags) to over UDP.
    pub statsd: Option<String>,
    /// Address to serve `/metrics` on, such as `:9090`.
    pub prometheus: Option<String>,
    /// OTLP/HTTP metrics URL, such as `http://collector:4318/v1/metrics`.
    pub otlp: Option<String>,
}

impl Config {
    /// Whether any backend is on.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.statsd.is_some() || self.prometheus.is_some() || self.otlp.is_some()
    }
}

/// One backend.
trait Sink: Send + Sync {
    fn count(&self, name: &str, n: u64, tags: &[Tag]);
    fn gauge(&self, name: &str, value: f64, tags: &[Tag]);
    fn observe(&self, name: &str, value: f64, tags: &[Tag]);
}

type Sinks = Arc<Vec<Arc<dyn Sink>>>;

static CURRENT: RwLock<Option<Sinks>> = RwLock::new(None);

fn current() -> Sinks {
    CURRENT
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

fn set_current(sinks: Option<Sinks>) {
    *CURRENT.write().unwrap_or_else(PoisonError::into_inner) = sinks;
}

/// The backends [`start`] enabled.
pub struct Running {
    statsd: Option<Arc<statsd::StatsD>>,
    prometheus: Option<Arc<prometheus::Prometheus>>,
    otlp: Option<Arc<otlp::Otlp>>,
    /// What [`start`] made current, to clear only if still current.
    sinks: Sinks,
}

/// Enables the backends `config` names and makes them current. Fails, enabling
/// nothing, if any can't start: for example when the Prometheus address is in use.
/// Call [`Running::close`] before exiting, to flush what is buffered.
///
/// # Errors
///
/// Returns the first backend's failure to start.
pub async fn start(config: &Config) -> anyhow::Result<Running> {
    let mut running = Running {
        statsd: None,
        prometheus: None,
        otlp: None,
        sinks: Sinks::default(),
    };
    let result: anyhow::Result<()> = async {
        if let Some(addr) = &config.statsd {
            running.statsd = Some(statsd::StatsD::start(addr, &config.prefix)?);
        }
        if let Some(addr) = &config.prometheus {
            running.prometheus = Some(Arc::new(
                prometheus::Prometheus::start(addr, &config.prefix).await?,
            ));
        }
        if let Some(url) = &config.otlp {
            running.otlp = Some(Arc::new(
                otlp::Otlp::start(url, &config.prefix, &config.version).await?,
            ));
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        let _ = running.stop(Duration::from_secs(1)).await;
        return Err(e);
    }

    let mut sinks: Vec<Arc<dyn Sink>> = Vec::new();
    if let Some(s) = &running.statsd {
        sinks.push(s.clone());
    }
    if let Some(s) = &running.prometheus {
        sinks.push(s.clone());
    }
    if let Some(s) = &running.otlp {
        sinks.push(s.clone());
    }
    running.sinks = Arc::new(sinks);
    set_current(Some(running.sinks.clone()));
    Ok(running)
}

impl Running {
    /// The address `/metrics` is served on, if Prometheus is on.
    #[must_use]
    pub fn prometheus_addr(&self) -> Option<SocketAddr> {
        self.prometheus.as_ref().map(|p| p.addr())
    }

    /// Stops recording (unless a later [`start`] replaced these backends), flushes buffered measurements (`StatsD`, OTLP) and stops the
    /// Prometheus server, waiting at most `timeout` for flushing.
    ///
    /// # Errors
    ///
    /// Returns an error if OTLP could not flush in time or the collector refused it.
    pub async fn close(self, timeout: Duration) -> anyhow::Result<()> {
        {
            let mut current = CURRENT.write().unwrap_or_else(PoisonError::into_inner);
            if current
                .as_ref()
                .is_some_and(|c| Arc::ptr_eq(c, &self.sinks))
            {
                *current = None;
            }
        }
        self.stop(timeout).await
    }

    async fn stop(&self, timeout: Duration) -> anyhow::Result<()> {
        if let Some(s) = &self.statsd {
            s.close().await;
        }
        if let Some(p) = &self.prometheus {
            p.close().await;
        }
        if let Some(o) = &self.otlp {
            o.close(timeout).await?;
        }
        Ok(())
    }
}

/// Prefixes `name` with `prefix` and `sep`.
fn join(prefix: &str, sep: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}{sep}{name}")
    }
}

#[cfg(test)]
mod tests {
    //! The current backends are process-wide, so these tests take [`LOCK`].

    use std::net::UdpSocket;
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A UDP socket collecting `StatsD` lines.
    fn statsd_server() -> (UdpSocket, String) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        (socket, addr)
    }

    /// Reads packets until `n` lines have arrived.
    fn lines(socket: &UdpSocket, n: usize) -> Vec<String> {
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        while got.len() < n {
            let len = socket.recv(&mut buf).expect("statsd packet");
            got.extend(
                String::from_utf8_lossy(&buf[..len])
                    .lines()
                    .map(str::to_string),
            );
        }
        got
    }

    /// An HTTP server recording request bodies, standing in for an OTLP collector.
    async fn otlp_collector() -> (String, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/metrics", listener.local_addr().unwrap());
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = received.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let sink = sink.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 8192];
                    loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&request).to_lowercase();
                        let Some(end) = text.find("\r\n\r\n") else {
                            continue;
                        };
                        let length: usize = text[..end]
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        if request.len() >= end + 4 + length {
                            sink.lock().unwrap().extend_from_slice(&request[end + 4..]);
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: 0\r\n\r\n")
                                .await;
                            request.clear();
                        }
                    }
                });
            }
        });
        (url, received)
    }

    async fn scrape(addr: SocketAddr) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        response
    }

    fn record() {
        count("jobs.done", 2, &[("queue", "fast")]);
        gauge("queue.depth", 7.0, &[]);
        gauge("balance", -3.0, &[]);
        observe("job.duration", 0.25, &[("queue", "fast")]);
    }

    fn config() -> Config {
        Config {
            prefix: "app".into(),
            ..Config::default()
        }
    }

    #[tokio::test]
    async fn off_by_default() {
        let _lock = LOCK.lock().await;
        assert!(current().is_empty());
        record(); // no backends: must not panic or block
        assert!(!config().enabled());
    }

    #[tokio::test]
    async fn statsd() {
        let _lock = LOCK.lock().await;
        let (socket, addr) = statsd_server();
        let running = start(&Config {
            statsd: Some(addr),
            ..config()
        })
        .await
        .unwrap();
        record();
        running.close(Duration::from_secs(5)).await.unwrap();
        assert_eq!(
            lines(&socket, 5),
            [
                "app.jobs.done:2|c|#queue:fast",
                "app.queue.depth:7|g",
                "app.balance:0|g", // a signed gauge is relative in StatsD: reset, then set
                "app.balance:-3|g",
                "app.job.duration:0.25|h|#queue:fast",
            ]
        );
    }

    #[tokio::test]
    async fn statsd_drops_line_too_long_for_a_packet() {
        let _lock = LOCK.lock().await;
        let (socket, addr) = statsd_server();
        let running = start(&Config {
            statsd: Some(addr),
            ..Config::default()
        })
        .await
        .unwrap();
        count(&"x".repeat(statsd::MAX_PACKET), 1, &[]);
        count("short", 1, &[]);
        running.close(Duration::from_secs(5)).await.unwrap();
        assert_eq!(lines(&socket, 1), ["short:1|c"]);
    }

    #[tokio::test]
    async fn close_leaves_a_newer_start_current() {
        let _lock = LOCK.lock().await;
        let (socket, addr) = statsd_server();
        let old = start(&Config {
            prometheus: Some("127.0.0.1:0".into()),
            ..Config::default()
        })
        .await
        .unwrap();
        let running = start(&Config {
            statsd: Some(addr),
            ..Config::default()
        })
        .await
        .unwrap();
        old.close(Duration::from_secs(5)).await.unwrap();
        count("after", 1, &[]);
        running.close(Duration::from_secs(5)).await.unwrap();
        assert_eq!(lines(&socket, 1), ["after:1|c"]);
        assert!(current().is_empty());
    }

    #[tokio::test]
    async fn statsd_splits_packets() {
        let _lock = LOCK.lock().await;
        let (socket, addr) = statsd_server();
        let running = start(&Config {
            statsd: Some(addr),
            ..Config::default()
        })
        .await
        .unwrap();
        for _ in 0..200 {
            count("a.counter.with.a.long.name", 1, &[]);
        }
        running.close(Duration::from_secs(5)).await.unwrap();
        assert_eq!(lines(&socket, 200).len(), 200);
    }

    #[test]
    fn statsd_escapes_delimiters() {
        assert_eq!(statsd::escape("a:b|c@d#e,f g"), "a_b_c_d_e_f_g");
    }

    #[tokio::test]
    async fn prometheus() {
        let _lock = LOCK.lock().await;
        let running = start(&Config {
            prefix: "my-app".into(),
            prometheus: Some("127.0.0.1:0".into()),
            ..Config::default()
        })
        .await
        .unwrap();
        record();
        let body = scrape(running.prometheus_addr().unwrap()).await;
        running.close(Duration::from_secs(5)).await.unwrap();
        for want in [
            r#"my_app_jobs_done_total{queue="fast"} 2"#,
            "my_app_queue_depth 7",
            "my_app_balance -3",
            r#"my_app_job_duration_count{queue="fast"} 1"#,
            r#"my_app_job_duration_sum{queue="fast"} 0.25"#,
        ] {
            assert!(body.contains(want), "missing {want:?} in\n{body}");
        }
    }

    #[tokio::test]
    async fn prometheus_drops_mismatched_use() {
        let _lock = LOCK.lock().await;
        let running = start(&Config {
            prometheus: Some("127.0.0.1:0".into()),
            ..Config::default()
        })
        .await
        .unwrap();
        count("hits", 1, &[("path", "/")]);
        count("hits", 1, &[]); // other tag keys: dropped
        gauge("hits", 5.0, &[]); // "hits" is a gauge, "hits_total" a counter: both fine
        observe("hits", 1.0, &[("path", "/")]); // same name as the gauge: dropped
        let body = scrape(running.prometheus_addr().unwrap()).await;
        running.close(Duration::from_secs(5)).await.unwrap();
        assert!(body.contains(r#"hits_total{path="/"} 1"#), "{body}");
        assert!(body.contains("\nhits 5"), "{body}");
        assert!(!body.contains("hits_bucket"), "{body}");
    }

    #[test]
    fn prom_names() {
        assert_eq!(
            prometheus::prom_name("my-app.jobs.done"),
            "my_app_jobs_done"
        );
        assert_eq!(prometheus::prom_name("9lives"), "_9lives");
        assert_eq!(prometheus::prom_name("a:b c"), "a:b_c");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn otlp_flushes_on_close() {
        let _lock = LOCK.lock().await;
        let (url, received) = otlp_collector().await;
        let running = start(&Config {
            version: "v1.2.3".into(),
            otlp: Some(url),
            ..config()
        })
        .await
        .unwrap();
        record();
        running.close(Duration::from_secs(5)).await.unwrap();
        let body = String::from_utf8_lossy(&received.lock().unwrap()).to_string();
        for want in [
            "app.jobs.done",
            "app.queue.depth",
            "app.job.duration",
            "queue",
            "fast",
            "v1.2.3",
        ] {
            assert!(body.contains(want), "missing {want:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn all_backends_in_parallel() {
        let _lock = LOCK.lock().await;
        let (socket, statsd_addr) = statsd_server();
        let (url, received) = otlp_collector().await;
        let running = start(&Config {
            statsd: Some(statsd_addr),
            prometheus: Some("127.0.0.1:0".into()),
            otlp: Some(url),
            ..config()
        })
        .await
        .unwrap();
        count("jobs.done", 1, &[]);
        assert!(
            scrape(running.prometheus_addr().unwrap())
                .await
                .contains("app_jobs_done_total 1")
        );
        running.close(Duration::from_secs(5)).await.unwrap();

        assert_eq!(lines(&socket, 1), ["app.jobs.done:1|c"]);
        assert!(String::from_utf8_lossy(&received.lock().unwrap()).contains("app.jobs.done"));
        assert!(current().is_empty(), "close turns recording off");
    }

    #[tokio::test]
    async fn start_failure_enables_nothing() {
        let _lock = LOCK.lock().await;
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_socket, statsd_addr) = statsd_server();

        let err = start(&Config {
            statsd: Some(statsd_addr),
            prometheus: Some(busy.local_addr().unwrap().to_string()),
            ..Config::default()
        })
        .await
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("prometheus"), "{err:#}");
        assert!(current().is_empty());

        for (cfg, want) in [
            (
                Config {
                    otlp: Some("://bad".into()),
                    ..Config::default()
                },
                "otlp",
            ),
            (
                Config {
                    otlp: Some("localhost:4318".into()),
                    ..Config::default()
                },
                "otlp",
            ),
            (
                Config {
                    statsd: Some("no-port".into()),
                    ..Config::default()
                },
                "statsd",
            ),
        ] {
            let err = start(&cfg).await.err().unwrap();
            assert!(format!("{err:#}").contains(want), "{err:#}");
        }
    }

    #[test]
    fn args_config() {
        let args = StatsArgs {
            statsd: Some("off".into()),
            prometheus: Some("9100".into()),
            ..StatsArgs::default()
        };
        let c = args.config("prog", "v1");
        assert_eq!(c.prefix, "prog");
        assert_eq!(c.statsd, None);
        assert_eq!(c.prometheus.as_deref(), Some(":9100"));
        assert!(c.enabled());
        assert!(
            !StatsArgs::default().config("prog", "v1").enabled(),
            "off unless switched on"
        );
    }

    #[test]
    fn switch_addrs() {
        for (value, want) in [
            ("", None),
            ("false", None),
            ("OFF", None),
            ("0", None),
            ("no", None),
            ("true", Some(DEFAULT_STATSD)),
            ("1", Some(DEFAULT_STATSD)),
            ("Yes", Some(DEFAULT_STATSD)),
            ("on", Some(DEFAULT_STATSD)),
            ("8126", Some("localhost:8126")),
            ("metrics", Some("metrics:8125")),
            ("metrics:9125", Some("metrics:9125")),
            ("10.0.0.5", Some("10.0.0.5:8125")),
            ("::1", Some("[::1]:8125")),
            ("[::1]", Some("[::1]:8125")),
            ("[::1]:9125", Some("[::1]:9125")),
            (" localhost:1 ", Some("localhost:1")),
        ] {
            assert_eq!(
                switch_addr(value, DEFAULT_STATSD).as_deref(),
                want,
                "value {value:?}"
            );
        }
        assert_eq!(
            switch_addr("true", DEFAULT_PROMETHEUS).as_deref(),
            Some(":9464")
        );
        assert_eq!(
            switch_addr("9100", DEFAULT_PROMETHEUS).as_deref(),
            Some(":9100")
        );
        assert_eq!(
            switch_addr("127.0.0.1", DEFAULT_PROMETHEUS).as_deref(),
            Some("127.0.0.1:9464")
        );
        assert_eq!(
            switch_addr("0.0.0.0:8080", DEFAULT_PROMETHEUS).as_deref(),
            Some("0.0.0.0:8080")
        );
    }
}
