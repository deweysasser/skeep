//! The management API, and the web UI that is one client of it.
//!
//! It listens apart from the proxy. Every `/api/` request comes from a program, which
//! carries an API token as `Authorization: Bearer`, or from a person who signed in
//! with OIDC, whose browser carries a session cookie. A cookie is sent by the browser
//! whoever asked, so a request that changes anything under a session must also carry
//! that session's CSRF token in a header, which only this UI's own script can read.
//! The UI's files and the CA certificate are public: they hold nothing secret.
//!
//! No response ever contains a secret value. An agent token appears exactly once, in
//! the response that creates or rotates it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

use crate::config::{Access, RawBinding, RawRule};
use crate::oidc::Oidc;
use crate::policy::Policy;
use crate::proxy::Shared;
use crate::secret::{Secret, TokenHash, generate_token};
use crate::store::{Error, Store};

const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// A request body is a small JSON document; a secret value is the largest part.
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_LIST: u32 = 1000;
/// How long a sign-in lasts. Sessions are kept in memory: a restart ends them all.
const SESSION_TTL: Duration = Duration::from_hours(12);
const MAX_SESSIONS: usize = 256;
const SESSION_COOKIE: &str = "skeep_session";
const LOGIN_COOKIE: &str = "skeep_login";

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
    oidc: Option<Oidc>,
    /// Sessions of people signed in, by the hash of the cookie's value.
    sessions: Mutex<HashMap<String, Session>>,
}

struct Session {
    actor: String,
    csrf: Secret,
    expires: Instant,
}

/// Who is calling the API.
struct Caller {
    /// The name written to the audit log.
    actor: String,
    /// Set for a signed-in person: the key of their session and its CSRF token.
    session: Option<(String, String)>,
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
    /// Left out, the agent follows the default.
    #[serde(default)]
    access: Access,
    #[serde(default)]
    secrets: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateAgent {
    access: Option<Access>,
    secrets: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    default_access: bool,
}

impl Manage {
    #[must_use]
    pub fn new(
        store: Store,
        shared: Arc<Shared>,
        proxy: SocketAddr,
        ca_pem: String,
        oidc: Option<Oidc>,
    ) -> Self {
        Self {
            store: Mutex::new(store),
            shared,
            proxy,
            ca_pem,
            oidc,
            sessions: Mutex::new(HashMap::new()),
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
                    // One request to a connection: no caller, signed in or not, can
                    // sit on one of the few connections this listener allows.
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service);
                let _ = conn.await;
            });
        }
    }

    async fn request(self: Arc<Self>, req: Request<Incoming>, peer: SocketAddr) -> Reply {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or_default().to_string();

        if path.starts_with("/auth/") {
            return finish(self.auth(&req, &method, &path, &query).await);
        }
        if !path.starts_with("/api/") {
            return finish(self.public(&method, &path));
        }

        // Authenticate before reading the body.
        let Some(caller) = self.clone().caller(&req).await else {
            tracing::warn!(peer = %peer, "Rejected a management request from no one known");
            let mut reply = error(StatusCode::UNAUTHORIZED, "sign in, or send an API token");
            reply
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return finish(reply);
        };
        // A browser sends the session cookie with any request to this address, even
        // one another site's page made. Only this UI's script can read the CSRF
        // token and put it in a header.
        if let Some((_, csrf)) = &caller.session
            && !matches!(method, Method::GET | Method::HEAD)
        {
            let sent = req.headers().get("x-csrf-token").map(HeaderValue::as_bytes);
            let right = sent.is_some_and(|sent| {
                TokenHash::of(&Secret::new(csrf.as_bytes().to_vec()))
                    .matches(&Secret::new(sent.to_vec()))
            });
            if !right {
                tracing::warn!(peer = %peer, actor = caller.actor, "Rejected a change without its CSRF token");
                return finish(error(
                    StatusCode::FORBIDDEN,
                    "the CSRF token is missing or wrong",
                ));
            }
        }
        if method == Method::GET && path == "/api/v1/session" {
            return finish(ok(&json!({
                "actor": caller.actor,
                "via": if caller.session.is_some() { "oidc" } else { "token" },
                "csrf": caller.session.as_ref().map(|(_, csrf)| csrf),
            })));
        }
        let actor = caller.actor;
        let body = Limited::new(req.into_body(), MAX_BODY_BYTES);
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

    /// Who sent this request: the owner of an API token, or a signed-in person.
    async fn caller(self: Arc<Self>, req: &Request<Incoming>) -> Option<Caller> {
        let bearer = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
            .map(|t| Secret::new(t.to_vec()));
        if let Some(token) = bearer {
            // The store is a database on disk; it is not asked from a runtime thread.
            let manage = self.clone();
            let actor = tokio::task::spawn_blocking(move || {
                manage
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .api_token(&token)
            })
            .await
            .ok()??;
            return Some(Caller {
                actor,
                session: None,
            });
        }
        let key = session_key(&cookie(req, SESSION_COOKIE)?);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, s| s.expires > Instant::now());
        let session = sessions.get(&key)?;
        Some(Caller {
            actor: session.actor.clone(),
            session: Some((
                key,
                String::from_utf8_lossy(session.csrf.expose()).into_owned(),
            )),
        })
    }

    /// Signing in and out.
    async fn auth(
        self: &Arc<Self>,
        req: &Request<Incoming>,
        method: &Method,
        path: &str,
        query: &str,
    ) -> Reply {
        match (method.as_str(), path, &self.oidc) {
            ("GET", "/auth/info", oidc) => ok(&json!({
                "oidc": oidc.is_some(),
                "issuer": oidc.as_ref().map(|o| o.settings().issuer.as_str()),
            })),
            ("POST", "/auth/logout", _) => self.logout(req).await,
            ("GET", "/auth/login", Some(oidc)) => match oidc.begin().await {
                Ok(begin) => {
                    let mut reply = redirect(&begin.redirect);
                    set_cookie(
                        &mut reply,
                        &format!(
                            "{LOGIN_COOKIE}={}; Path=/auth; Max-Age=600; HttpOnly; SameSite=Lax{}",
                            begin.cookie,
                            if oidc.secure() { "; Secure" } else { "" }
                        ),
                    );
                    reply
                }
                Err(why) => {
                    tracing::warn!(reason = why, "A sign-in could not be started");
                    page(
                        StatusCode::BAD_GATEWAY,
                        &format!("Sign-in could not start: {why}."),
                    )
                }
            },
            ("GET", "/auth/callback", Some(oidc)) => self.callback(oidc, req, query).await,
            (_, "/auth/login" | "/auth/callback", None) => error(
                StatusCode::NOT_FOUND,
                "signing in with OIDC is not configured",
            ),
            _ => error(StatusCode::NOT_FOUND, "there is nothing here"),
        }
    }

    /// The provider has sent the browser back. Check what it brought, and if it names
    /// an administrator, start a session.
    async fn callback(&self, oidc: &Oidc, req: &Request<Incoming>, query: &str) -> Reply {
        let field = |name: &str| {
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
                .and_then(percent_decode)
        };
        let refused = |status, why: &str| {
            tracing::warn!(reason = why, "A sign-in was refused");
            let mut reply = page(status, &format!("Sign-in failed: {why}."));
            clear_cookie(&mut reply, LOGIN_COOKIE, "/auth");
            reply
        };
        if field("error").is_some() {
            return refused(StatusCode::FORBIDDEN, "the provider did not sign you in");
        }
        let (Some(state), Some(code), Some(browser)) =
            (field("state"), field("code"), cookie(req, LOGIN_COOKIE))
        else {
            return refused(
                StatusCode::BAD_REQUEST,
                "the answer from the provider is incomplete; start again from the sign-in page",
            );
        };
        let who = match oidc.finish(&state, &code, &browser).await {
            Ok(who) => who,
            Err(why) => return refused(StatusCode::FORBIDDEN, &why),
        };
        if !oidc.is_admin(&who) {
            // There is no user model yet: an administrator or nothing.
            tracing::warn!(
                subject = who.subject,
                "Refused a sign-in by someone who is not an administrator"
            );
            return refused(
                StatusCode::FORBIDDEN,
                "you are signed in at the provider, but you are not an administrator of this proxy",
            );
        }
        let (Ok(id), Ok(csrf)) = (generate_token(), generate_token()) else {
            return refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                "a session could not be made",
            );
        };
        let actor = format!("user:{}", who.label());
        {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions.retain(|_, s| s.expires > Instant::now());
            if sessions.len() >= MAX_SESSIONS {
                return refused(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many people are signed in",
                );
            }
            sessions.insert(
                session_key(&String::from_utf8_lossy(id.expose())),
                Session {
                    actor: actor.clone(),
                    csrf,
                    expires: Instant::now() + SESSION_TTL,
                },
            );
        }
        tracing::info!(actor, "Signed in");
        let mut reply = redirect("/");
        set_cookie(
            &mut reply,
            &format!(
                "{SESSION_COOKIE}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{}",
                String::from_utf8_lossy(id.expose()),
                SESSION_TTL.as_secs(),
                if oidc.secure() { "; Secure" } else { "" }
            ),
        );
        clear_cookie(&mut reply, LOGIN_COOKIE, "/auth");
        reply
    }

    /// Ends the caller's session. Like any change under a session, it needs the
    /// CSRF token, so that another site cannot sign a person out.
    async fn logout(self: &Arc<Self>, req: &Request<Incoming>) -> Reply {
        let Some(Caller {
            actor,
            session: Some((key, csrf)),
        }) = self.clone().caller(req).await
        else {
            return error(StatusCode::UNAUTHORIZED, "no one is signed in");
        };
        let sent = req.headers().get("x-csrf-token").map(HeaderValue::as_bytes);
        if !sent.is_some_and(|sent| {
            TokenHash::of(&Secret::new(csrf.into_bytes())).matches(&Secret::new(sent.to_vec()))
        }) {
            return error(StatusCode::FORBIDDEN, "the CSRF token is missing or wrong");
        }
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        tracing::info!(actor, "Signed out");
        let mut reply = ok(&json!({}));
        clear_cookie(&mut reply, SESSION_COOKIE, "/");
        reply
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
        // A list that is cut short says so by being full; the caller asks for the
        // rest with `before`. A number that cannot be read is refused, not guessed.
        let number = |name: &str| {
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
                .map(str::parse::<i64>)
                .transpose()
        };
        let (Ok(limit), Ok(before)) = (number("limit"), number("before")) else {
            return error(
                StatusCode::BAD_REQUEST,
                "limit and before are whole numbers",
            );
        };
        let limit =
            u32::try_from(limit.unwrap_or(100).clamp(1, i64::from(MAX_LIST))).unwrap_or(100);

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
                    store.create_agent(actor, &input.name, input.access, &input.secrets)?;
                let mut reply = self.apply(policy, &self.credentials(&input.name, &token));
                *reply.status_mut() = StatusCode::CREATED;
                Ok(reply)
            }),
            ("PUT", ["agents", name]) => parse::<UpdateAgent>(body).and_then(|input| {
                let policy =
                    store.update_agent(actor, name, input.access, input.secrets.as_deref())?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("POST", ["agents", name, "token"]) => store
                .rotate_agent_token(actor, name)
                .map(|(token, policy)| self.apply(policy, &self.credentials(name, &token))),
            ("DELETE", ["agents", name]) => store
                .delete_agent(actor, name)
                .map(|policy| self.apply(policy, &json!({}))),
            ("GET", ["settings"]) => store
                .default_access()
                .map(|on| ok(&json!({ "default_access": on })))
                .map_err(Error::from),
            ("PUT", ["settings"]) => parse::<Settings>(body).and_then(|input| {
                let policy = store.set_default_access(actor, input.default_access)?;
                Ok(self.apply(policy, &json!({ "default_access": input.default_access })))
            }),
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
            ("GET", ["audit"]) => store
                .audit(limit, before)
                .map(|v| ok(&v))
                .map_err(Error::from),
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

/// The value of one cookie the browser sent.
fn cookie(req: &Request<Incoming>, name: &str) -> Option<String> {
    req.headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
        .filter(|v| !v.is_empty() && v.len() <= 256)
        .map(str::to_string)
}

/// Sessions are kept by the hash of the cookie, so the map never holds a value that
/// would sign someone in.
fn session_key(cookie: &str) -> String {
    TokenHash::of(&Secret::new(cookie.as_bytes().to_vec())).to_hex()
}

fn set_cookie(reply: &mut Reply, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        reply.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn clear_cookie(reply: &mut Reply, name: &str, path: &str) {
    set_cookie(reply, &format!("{name}=; Path={path}; Max-Age=0; HttpOnly"));
}

fn redirect(to: &str) -> Reply {
    let mut reply = Response::new(Full::new(Bytes::new()));
    *reply.status_mut() = StatusCode::FOUND;
    match HeaderValue::from_str(to) {
        Ok(to) => {
            reply.headers_mut().insert(header::LOCATION, to);
            reply
        }
        Err(_) => error(
            StatusCode::BAD_GATEWAY,
            "the provider's address cannot be used",
        ),
    }
}

/// A short message for a person, as plain text: nothing in it is ever markup.
fn page(status: StatusCode, message: &str) -> Reply {
    let mut reply = Response::new(Full::new(Bytes::from(format!(
        "{message}\n\nGo back to the sign-in page to try again.\n"
    ))));
    *reply.status_mut() = status;
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    reply
}

/// Decodes `%XX` and `+` in a query value. `None` when it is not valid.
fn percent_decode(text: &str) -> Option<String> {
    if text.len() > 4096 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = text.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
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
