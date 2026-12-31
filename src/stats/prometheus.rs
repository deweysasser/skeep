//! Prometheus `/metrics`, on its own registry and HTTP server.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context as _;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use prometheus::{
    CounterVec, Encoder, GaugeVec, HistogramOpts, HistogramVec, Opts, Registry, TextEncoder,
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{Sink, Tag, join};

/// Metrics are created on first use. A metric's label names are fixed by its first use,
/// and a later use with other tag keys is dropped (and logged once), because Prometheus
/// requires one label set per metric.
pub(super) struct Prometheus {
    prefix: String,
    registry: Registry,
    metrics: Mutex<HashMap<String, Metric>>,
    addr: SocketAddr,
    cancel: CancellationToken,
    server: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Clone)]
enum Kind {
    Counter(CounterVec),
    Gauge(GaugeVec),
    Histogram(HistogramVec),
}

struct Metric {
    labels: Vec<String>,
    kind: Option<Kind>, // None: couldn't be registered
    warned: bool,
}

impl Prometheus {
    pub(super) async fn start(addr: &str, prefix: &str) -> anyhow::Result<Self> {
        // ":9090" means every interface, as in Go.
        let bind = if addr.starts_with(':') {
            format!("0.0.0.0{addr}")
        } else {
            addr.to_string()
        };
        // Listen now, so a bad or busy address fails start instead of a task.
        let listener = TcpListener::bind(&bind)
            .await
            .with_context(|| format!("prometheus: listen on {addr:?}"))?;
        let addr = listener.local_addr().context("prometheus")?;

        let registry = Registry::new();
        #[cfg(target_os = "linux")]
        registry
            .register(Box::new(
                prometheus::process_collector::ProcessCollector::for_self(),
            ))
            .context("prometheus")?;

        let cancel = CancellationToken::new();
        let server = tokio::spawn(serve(listener, registry.clone(), cancel.clone()));
        tracing::debug!(address = %addr, "Serving Prometheus metrics on /metrics");
        Ok(Self {
            prefix: prefix.to_string(),
            registry,
            metrics: Mutex::new(HashMap::new()),
            addr,
            cancel,
            server: Mutex::new(Some(server)),
        })
    }

    pub(super) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(super) async fn close(&self) {
        self.cancel.cancel();
        let server = self
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(server) = server {
            let _ = server.await;
        }
    }

    /// Returns the metric for `name`, creating it on first use, and the label values in
    /// its label order; `None` if the type or tag keys don't match its first use.
    fn metric(&self, name: &str, kind: &str, tags: &[Tag]) -> Option<(Kind, Vec<String>)> {
        let full = prom_name(&join(&self.prefix, "_", name));
        let mut pairs: Vec<(String, &str)> = tags.iter().map(|(k, v)| (prom_name(k), *v)).collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let labels: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).collect();

        let mut metrics = self.metrics.lock().unwrap_or_else(PoisonError::into_inner);
        let metric = metrics.entry(full.clone()).or_insert_with(|| {
            let names: Vec<&str> = labels.iter().map(String::as_str).collect();
            let created = match kind {
                "counter" => CounterVec::new(Opts::new(&full, format!("Counter {name}")), &names).map(Kind::Counter),
                "gauge" => GaugeVec::new(Opts::new(&full, format!("Gauge {name}")), &names).map(Kind::Gauge),
                _ => HistogramVec::new(HistogramOpts::new(&full, format!("Histogram {name}")), &names)
                    .map(Kind::Histogram),
            };
            let registered = created.and_then(|k| {
                let collector: Box<dyn prometheus::core::Collector> = match &k {
                    Kind::Counter(c) => Box::new(c.clone()),
                    Kind::Gauge(g) => Box::new(g.clone()),
                    Kind::Histogram(h) => Box::new(h.clone()),
                };
                self.registry.register(collector).map(|()| k)
            });
            match registered {
                Ok(k) => Metric { labels: labels.clone(), kind: Some(k), warned: false },
                Err(e) => {
                    tracing::warn!(metric = %full, error = %e, "Dropping metric Prometheus can't register");
                    Metric { labels: Vec::new(), kind: None, warned: true }
                }
            }
        });

        let kind_ok = matches!(
            (kind, &metric.kind),
            ("counter", Some(Kind::Counter(_)))
                | ("gauge", Some(Kind::Gauge(_)))
                | ("histogram", Some(Kind::Histogram(_)))
        );
        if !kind_ok || metric.labels != labels {
            if !metric.warned {
                metric.warned = true;
                tracing::warn!(
                    metric = %full,
                    labels = ?metric.labels,
                    got = ?labels,
                    "Dropping Prometheus measurements whose type or tag keys differ from the metric's first use"
                );
            }
            return None;
        }
        let values = pairs.into_iter().map(|(_, v)| v.to_string()).collect();
        metric.kind.clone().map(|k| (k, values))
    }
}

impl Sink for Prometheus {
    fn count(&self, name: &str, n: u64, tags: &[Tag]) {
        if let Some((Kind::Counter(c), values)) =
            self.metric(&format!("{name}_total"), "counter", tags)
        {
            #[allow(clippy::cast_precision_loss)]
            // counts beyond 2^53 lose precision, as in every Prometheus client
            c.with_label_values(&values).inc_by(n as f64);
        }
    }

    fn gauge(&self, name: &str, value: f64, tags: &[Tag]) {
        if let Some((Kind::Gauge(g), values)) = self.metric(name, "gauge", tags) {
            g.with_label_values(&values).set(value);
        }
    }

    fn observe(&self, name: &str, value: f64, tags: &[Tag]) {
        if let Some((Kind::Histogram(h), values)) = self.metric(name, "histogram", tags) {
            h.with_label_values(&values).observe(value);
        }
    }
}

/// Accepts connections until `cancel`, serving `/metrics` over HTTP/1.
async fn serve(listener: TcpListener, registry: Registry, cancel: CancellationToken) {
    loop {
        let stream = tokio::select! {
            () = cancel.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    tracing::debug!(error = %e, "Prometheus accept failed");
                    continue;
                }
            },
        };
        let registry = registry.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req| {
                let registry = registry.clone();
                async move { Ok::<_, Infallible>(respond(&req, &registry)) }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(stream), service);
            tokio::select! {
                () = cancel.cancelled() => {}
                _ = conn => {}
            }
        });
    }
}

fn respond(req: &Request<Incoming>, registry: &Registry) -> Response<Full<Bytes>> {
    if req.uri().path() != "/metrics" {
        return status(StatusCode::NOT_FOUND);
    }
    let encoder = TextEncoder::new();
    let mut body = Vec::new();
    if encoder.encode(&registry.gather(), &mut body).is_err() {
        return status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Response::builder()
        .header(hyper::header::CONTENT_TYPE, encoder.format_type())
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| status(StatusCode::INTERNAL_SERVER_ERROR))
}

fn status(code: StatusCode) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = code;
    r
}

/// Maps a name to Prometheus' `[a-zA-Z_:][a-zA-Z0-9_:]*`.
pub(super) fn prom_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 1);
    if s.starts_with(|c: char| c.is_ascii_digit()) {
        out.push('_');
    }
    out.extend(s.chars().map(|c| {
        if c.is_ascii_alphanumeric() || c == '_' || c == ':' {
            c
        } else {
            '_'
        }
    }));
    out
}
