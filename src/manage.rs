//! The management API, and the web UI that is one client of it.
//!
//! It listens apart from the proxy. Every `/api/` request must carry an API token as
//! `Authorization: Bearer`; there are no cookies, so a page in a browser cannot act
//! with someone's standing login. The UI's files and the CA certificate are public:
//! they hold nothing secret, and the UI asks for a token before it can do anything.
//!
//! No response ever contains a secret value. An agent token appears exactly once, in
//! the response that creates or rotates it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::config::{RawBinding, RawRule};
use crate::policy::Policy;
use crate::proxy::Shared;
use crate::secret::Secret;
use crate::store::{Error, Store};

const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// A request body is a small JSON document; a secret value is the largest part.
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_LIST: u32 = 1000;

const INDEX_HTML: &str = include_str!("ui/index.html");
const APP_JS: &str = include_str!("ui/app.js");
const APP_CSS: &str = include_str!("ui/app.css");

type Reply = Response<Full<Bytes>>;

/// The management service.
pub struct Manage {
    store: Mutex<Store>,
    shared: Arc<Shared>,
    /// Where agents reach the proxy, for the setup details given with a new agent.
    proxy: SocketAddr,
    ca_pem: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutSecret {
    value: Option<Secret>,
    bindings: Option<Vec<RawBinding>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAgent {
    name: String,
    #[serde(default)]
    all_access: bool,
    #[serde(default)]
    secrets: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateAgent {
    all_access: Option<bool>,
    secrets: Option<Vec<String>>,
}

impl Manage {
    #[must_use]
    pub fn new(store: Store, shared: Arc<Shared>, proxy: SocketAddr, ca_pem: String) -> Self {
        Self {
            store: Mutex::new(store),
            shared,
            proxy,
            ca_pem,
        }
    }

    /// Serves the API from `listener` until `cancel` is cancelled.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, cancel: CancellationToken) {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let slot = tokio::select! {
                () = cancel.cancelled() => return,
                slot = slots.clone().acquire_owned() => match slot {
                    Ok(slot) => slot,
                    Err(_) => return,
                },
            };
            let (stream, peer) = tokio::select! {
                () = cancel.cancelled() => return,
                accepted = listener.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Accepting a management connection failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let manage = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let service = service_fn(move |req| {
                    let manage = manage.clone();
                    async move { Ok::<_, std::convert::Infallible>(manage.request(req, peer).await) }
                });
                let conn = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .max_buf_size(MAX_HEAD_BYTES)
                    .serve_connection(TokioIo::new(stream), service);
                let _ = conn.await;
            });
        }
    }

    async fn request(self: Arc<Self>, req: Request<Incoming>, peer: SocketAddr) -> Reply {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or_default().to_string();

        if !path.starts_with("/api/") {
            return finish(self.public(&method, &path));
        }

        // Authenticate before reading the body.
        let token = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
            .map(|t| Secret::new(t.to_vec()));
        let body = Limited::new(req.into_body(), MAX_BODY_BYTES);

        let actor = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            token.and_then(|t| store.api_token(&t))
        };
        let Some(actor) = actor else {
            tracing::warn!(peer = %peer, "Rejected a management request without a valid API token");
            let mut reply = error(StatusCode::UNAUTHORIZED, "an API token is required");
            reply
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return finish(reply);
        };
        // The body is read only for an authenticated caller, and without the store held.
        let Ok(body) = body
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
        else {
            return finish(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request is too large",
            ));
        };

        let reply = tokio::task::spawn_blocking(move || {
            let mut store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let reply = self.api(&mut store, &actor, &method, &path, &query, &body);
            if method != Method::GET {
                tracing::info!(
                    actor, method = %method, path, status = reply.status().as_u16(),
                    "Management request"
                );
            }
            reply
        })
        .await
        .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "the request failed"));
        finish(reply)
    }

    /// What anyone may fetch: the UI and the CA certificate.
    fn public(&self, method: &Method, path: &str) -> Reply {
        if method != Method::GET {
            return error(StatusCode::METHOD_NOT_ALLOWED, "use GET");
        }
        let (kind, body) = match path {
            "/" => ("text/html; charset=utf-8", INDEX_HTML),
            "/app.js" => ("text/javascript; charset=utf-8", APP_JS),
            "/app.css" => ("text/css; charset=utf-8", APP_CSS),
            "/ca.pem" => ("application/x-pem-file", self.ca_pem.as_str()),
            _ => return error(StatusCode::NOT_FOUND, "there is nothing here"),
        };
        let mut reply = Response::new(Full::new(Bytes::copy_from_slice(body.as_bytes())));
        reply
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        reply
    }

    fn api(
        &self,
        store: &mut Store,
        actor: &str,
        method: &Method,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> Reply {
        let rest = path.strip_prefix("/api/v1/").unwrap_or_default();
        let parts: Vec<&str> = rest.split('/').collect();
        let limit = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("limit="))
            .and_then(|n| n.parse::<u32>().ok())
            .map_or(100, |n| n.clamp(1, MAX_LIST));

        let result: Result<Reply, Error> = match (method.as_str(), parts.as_slice()) {
            ("GET", ["status"]) => self.status(store),
            ("GET", ["secrets"]) => store.secrets().map(|v| ok(&v)).map_err(Error::from),
            ("PUT", ["secrets", name]) => parse::<PutSecret>(body).and_then(|input| {
                let policy = store.put_secret(
                    actor,
                    name,
                    input.value.as_ref(),
                    input.bindings.as_deref(),
                )?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("DELETE", ["secrets", name]) => store
                .delete_secret(actor, name)
                .map(|policy| self.apply(policy, &json!({}))),
            ("GET", ["agents"]) => store.agents().map(|v| ok(&v)).map_err(Error::from),
            ("POST", ["agents"]) => parse::<CreateAgent>(body).and_then(|input| {
                let (token, policy) =
                    store.create_agent(actor, &input.name, input.all_access, &input.secrets)?;
                let mut reply = self.apply(policy, &self.credentials(&input.name, &token));
                *reply.status_mut() = StatusCode::CREATED;
                Ok(reply)
            }),
            ("PUT", ["agents", name]) => parse::<UpdateAgent>(body).and_then(|input| {
                let policy =
                    store.update_agent(actor, name, input.all_access, input.secrets.as_deref())?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("POST", ["agents", name, "token"]) => store
                .rotate_agent_token(actor, name)
                .map(|(token, policy)| self.apply(policy, &self.credentials(name, &token))),
            ("DELETE", ["agents", name]) => store
                .delete_agent(actor, name)
                .map(|policy| self.apply(policy, &json!({}))),
            ("GET", ["rules"]) => store.rules().map(|v| ok(&v)).map_err(Error::from),
            ("POST", ["rules"]) => parse::<RawRule>(body).and_then(|rule| {
                let (id, policy) = store.add_rule(actor, &rule)?;
                let mut reply = self.apply(policy, &json!({ "id": id }));
                *reply.status_mut() = StatusCode::CREATED;
                Ok(reply)
            }),
            ("DELETE", ["rules", id]) => match id.parse::<i64>() {
                Ok(id) => store
                    .delete_rule(actor, id)
                    .map(|policy| self.apply(policy, &json!({}))),
                Err(_) => Err(Error::NotFound("that rule".into())),
            },
            ("GET", ["audit"]) => store.audit(limit).map(|v| ok(&v)).map_err(Error::from),
            ("GET", ["activity"]) => Ok(ok(&self.shared.activity(limit as usize))),
            _ => Err(Error::NotFound("that path and method".into())),
        };

        result.unwrap_or_else(|e| match e {
            Error::NotFound(what) => {
                error(StatusCode::NOT_FOUND, &format!("{what} does not exist"))
            }
            Error::Exists(what) => error(StatusCode::CONFLICT, &format!("{what} already exists")),
            Error::Invalid(why) => error(StatusCode::BAD_REQUEST, &why),
            Error::Internal(e) => {
                tracing::error!(error = format!("{e:#}"), "A management request failed");
                error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the store failed; see the log",
                )
            }
        })
    }

    /// Puts a committed change into force and answers with `body`.
    ///
    /// The store lock is still held, so policies reach the proxy in commit order.
    fn apply(&self, policy: Policy, body: &Value) -> Reply {
        self.shared.set_policy(policy);
        ok(body)
    }

    fn status(&self, store: &Store) -> Result<Reply, Error> {
        Ok(ok(&json!({
            "version": crate::VERSION,
            "proxy": format!("http://{}", self.proxy),
            "ca": "/ca.pem",
            "agents": store.agents()?.len(),
            "secrets": store.secrets()?.len(),
            "rules": store.rules()?.len(),
        })))
    }

    /// What a new agent needs. This is the one place an agent token is written out.
    fn credentials(&self, name: &str, token: &Secret) -> Value {
        json!({
            "name": name,
            "token": String::from_utf8_lossy(token.expose()),
            "proxy": format!("http://{}", self.proxy),
            "ca": "/ca.pem",
        })
    }
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Error> {
    // serde's message names the field and position, never the content.
    serde_json::from_slice(body).map_err(|e| {
        Error::Invalid(format!(
            "the request body is not valid: {:?} error at line {} column {}",
            e.classify(),
            e.line(),
            e.column()
        ))
    })
}

fn ok<T: serde::Serialize>(value: &T) -> Reply {
    match serde_json::to_vec(value) {
        Ok(bytes) => {
            let mut reply = Response::new(Full::new(Bytes::from(bytes)));
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            reply
        }
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the answer could not be written",
        ),
    }
}

fn error(status: StatusCode, message: &str) -> Reply {
    let mut reply = ok(&json!({ "error": message }));
    *reply.status_mut() = status;
    reply
}

/// Headers every response carries. The UI needs only its own files and its own API.
fn finish(mut reply: Reply) -> Reply {
    let headers = reply.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    reply
}
