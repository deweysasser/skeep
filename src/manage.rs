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
use crate::store::{Error, Provisioner, Store, Who};

const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// A request body is a small JSON document; a secret value is the largest part.
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_LIST: u32 = 1000;
/// How long a sign-in lasts. Sessions are kept in memory: a restart ends them all.
const SESSION_TTL: Duration = Duration::from_hours(12);
const MAX_SESSIONS: usize = 1024;
/// Sessions one person may have at once.
const MAX_SESSIONS_EACH: usize = 8;
/// Time allowed for a request's body to arrive once its head has.
const BODY_TIMEOUT: Duration = Duration::from_secs(15);
/// How often clones whose time has passed are deleted.
const EXPIRY_SWEEP: Duration = Duration::from_secs(15);
const SESSION_COOKIE: &str = "skeep_session";
const LOGIN_COOKIE: &str = "skeep_login";

const INDEX_HTML: &str = include_str!("ui/index.html");
const APP_JS: &str = include_str!("ui/app.js");
const APP_CSS: &str = include_str!("ui/app.css");

/// The repository's index for programs. What is served is its part about using skeep.
const LLMS_TXT: &str = include_str!("../llms.txt");
/// Where the index turns from using skeep to working on its code, which an instance does not serve.
const LLMS_CUT: &str = "\n## Working on the code";
const MARKDOWN: &str = "text/markdown; charset=utf-8";
const PLAIN: &str = "text/plain; charset=utf-8";
/// The pages the index links, each at the path its link leads to from `/llms.txt`.
const DOCS: &[(&str, &str, &str)] = &[
    (
        "/docs/getting-started.md",
        MARKDOWN,
        include_str!("../docs/getting-started.md"),
    ),
    (
        "/docs/concepts.md",
        MARKDOWN,
        include_str!("../docs/concepts.md"),
    ),
    (
        "/docs/recipes.md",
        MARKDOWN,
        include_str!("../docs/recipes.md"),
    ),
    ("/docs/cli.md", MARKDOWN, include_str!("../docs/cli.md")),
    ("/docs/api.md", MARKDOWN, include_str!("../docs/api.md")),
    (
        "/docs/security.md",
        MARKDOWN,
        include_str!("../docs/security.md"),
    ),
    (
        "/skeep.example.toml",
        PLAIN,
        include_str!("../skeep.example.toml"),
    ),
    (
        "/README-TEMPLATE.md",
        MARKDOWN,
        include_str!("../README-TEMPLATE.md"),
    ),
    ("/LICENSE", PLAIN, include_str!("../LICENSE")),
];

/// Whether a path is the address of a screen of the UI: a tab, or one thing on it.
/// What is after the tab's name is read by the page, which asks the API for it as
/// whoever is signed in.
fn is_page(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut parts = rest.split('/');
    let (tab, item, more) = (parts.next(), parts.next(), parts.next());
    let one = item.is_none_or(|i| !i.is_empty() && i.len() <= 256);
    more.is_none()
        && one
        && match tab {
            Some("agents" | "secrets" | "rules") => true,
            Some("activity" | "users" | "audit" | "settings") => item.is_none(),
            _ => false,
        }
}

/// The index as an instance serves it: everything before the part about the code, which links files that are
/// only in the repository.
fn llms_txt() -> &'static str {
    LLMS_TXT.split(LLMS_CUT).next().unwrap_or(LLMS_TXT)
}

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
    person: Person,
    csrf: Secret,
    expires: Instant,
}

/// A signed-in person, as their session knows them.
#[derive(Clone)]
struct Person {
    /// The id of their user record.
    id: String,
    /// Their verified address, else the id.
    label: String,
    /// What the provider calls them, which they may have chosen.
    name: Option<String>,
    /// Whether the configuration names them an administrator.
    admin: bool,
}

impl Person {
    fn who(&self) -> Who {
        // The id is who they are, and the label what the provider vouches for.
        // The name is theirs to choose: it is set apart, so that it cannot be
        // read as either.
        let called = self
            .name
            .as_ref()
            .map_or_else(String::new, |name| format!(" called {name:?}"));
        let actor = if self.label == self.id {
            format!("user:{}{called}", self.id)
        } else {
            format!("user:{} ({}){called}", self.label, self.id)
        };
        Who::user(actor, self.id.as_str(), self.admin)
    }
}

/// Who is calling the API.
struct Caller {
    /// The name written to the logs.
    actor: String,
    /// A person or an API token. `None` is the holder of a provisioner token,
    /// who is answered by `provisioned` and reaches nothing else.
    who: Option<Who>,
    provisioner: Option<Provisioner>,
    /// Set for a signed-in person: the key of their session, its CSRF token, and
    /// who they are.
    session: Option<(String, String, Person)>,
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
struct CopyAgent {
    /// The name of the new agent.
    name: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CloneAgent {
    /// The clone is named `template-suffix`. Left out, it is given a random one.
    suffix: Option<String>,
    /// Seconds until the clone is deleted. Left out, it is not, unless it was
    /// made with a provisioner token.
    expires_in: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateProvisioner {
    name: String,
    templates: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetProvisioner {
    templates: Vec<String>,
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
    default_access: Option<bool>,
    /// `host` or `host:port`; empty goes back to the address the proxy listens on.
    proxy_address: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetOwner {
    /// A user's id; null is the system.
    owner: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareSecret {
    shared: Option<bool>,
    users: Option<Vec<String>>,
    groups: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateUser {
    admitted: Option<bool>,
    rules: Option<bool>,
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
        tokio::spawn(self.clone().expire(cancel.clone()));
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
        if let Some((_, csrf, _)) = &caller.session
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
        let body = Limited::new(req.into_body(), MAX_BODY_BYTES);
        // The body is read only for an authenticated caller, and without the store held.
        let actor = caller.actor.clone();
        // A body that never arrives must not hold the connection, and with it one
        // of the listener's few slots.
        let Ok(body) = tokio::time::timeout(BODY_TIMEOUT, body.collect()).await else {
            return finish(error(
                StatusCode::REQUEST_TIMEOUT,
                "the request body took too long",
            ));
        };
        let Ok(body) = body.map(http_body_util::Collected::to_bytes) else {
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
            let reply = self.answer(&mut store, &caller, &method, &path, &query, &body);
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

    /// Deletes clones whose time has passed, every little while, until `cancel`.
    async fn expire(self: Arc<Self>, cancel: CancellationToken) {
        let mut tick = tokio::time::interval(EXPIRY_SWEEP);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = tick.tick() => {}
            }
            let manage = self.clone();
            let swept = tokio::task::spawn_blocking(move || {
                let mut store = manage
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Given to the proxy with the store still held, as every change is.
                match store.expire() {
                    Ok(Some(policy)) => manage.shared.set_policy(policy),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::error!(error = format!("{e:#}"), "Expiring clones failed");
                    }
                }
            })
            .await;
            if swept.is_err() {
                tracing::error!("Expiring clones failed");
            }
        }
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
            // Both kinds of token are looked for, whichever it turns out to be.
            let (api, provisioner) = tokio::task::spawn_blocking(move || {
                let store = manage
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (store.api_token(&token), store.provisioner(&token))
            })
            .await
            .ok()?;
            if let Some(actor) = api {
                return Some(Caller {
                    actor: actor.clone(),
                    who: Some(Who::system(actor)),
                    provisioner: None,
                    session: None,
                });
            }
            let provisioner = provisioner?;
            return Some(Caller {
                actor: provisioner.actor(),
                who: None,
                provisioner: Some(provisioner),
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
        let who = session.person.who();
        Some(Caller {
            actor: who.actor.clone(),
            who: Some(who),
            provisioner: None,
            session: Some((
                key,
                String::from_utf8_lossy(session.csrf.expose()).into_owned(),
                session.person.clone(),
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

    /// The provider has sent the browser back. Check what it brought, record the
    /// person, and start a session if they have been admitted.
    async fn callback(
        self: &Arc<Self>,
        oidc: &Oidc,
        req: &Request<Incoming>,
        query: &str,
    ) -> Reply {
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
        let admin = oidc.is_admin(&who);
        // What they are called where they are shown and in the audit log, which
        // also gives the id.
        let label = who.label().to_string();
        // A token that says nothing of groups is not one that says there are none.
        // Where groups decide anything, it is not enough to sign in with.
        let expected = oidc.settings().admin_group.is_some();
        let user = match self.record(&who, admin, expected).await {
            Ok(user) => user,
            Err((status, why)) => return refused(status, why),
        };
        if !user.admitted {
            tracing::warn!(
                subject = who.subject,
                "Refused a sign-in by someone who has not been admitted"
            );
            return refused(
                StatusCode::FORBIDDEN,
                &format!(
                    "you are signed in as {label}, but an administrator has not admitted you \
                     yet; ask one, then sign in again"
                ),
            );
        }
        let (Ok(id), Ok(csrf)) = (generate_token(), generate_token()) else {
            return refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                "a session could not be made",
            );
        };
        let person = Person {
            id: who.subject.clone(),
            label,
            name: who.name.clone(),
            admin,
        };
        let actor = person.who().actor;
        self.keep(
            session_key(&String::from_utf8_lossy(id.expose())),
            Session {
                person,
                csrf,
                expires: Instant::now() + SESSION_TTL,
            },
        );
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

    /// Records a person who has just proved who they are, and says how they stand.
    async fn record(
        self: &Arc<Self>,
        who: &crate::oidc::Identity,
        admin: bool,
        groups_expected: bool,
    ) -> Result<crate::store::UserView, (StatusCode, &'static str)> {
        let manage = self.clone();
        let (id, label, name, groups, claimed) = (
            who.subject.clone(),
            who.label().to_string(),
            who.name.clone(),
            who.groups.clone(),
            who.groups_claimed,
        );
        let recorded = tokio::task::spawn_blocking(move || {
            let mut store = manage
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A person cannot drop their groups, and with them what is denied to
            // those groups, by getting a token that does not mention groups: asking
            // the provider for less is enough to get one.
            if !claimed
                && (groups_expected
                    || store.uses_groups()?
                    || store.user(&id)?.is_some_and(|u| !u.groups.is_empty()))
            {
                return anyhow::Ok(None);
            }
            let before = store.user(&id)?;
            let (user, policy) = store.sign_in_as(&id, &label, name.as_deref(), admin, &groups)?;
            // Their groups may have changed what their agents hold. When nothing
            // about them changed, the policy is as it was: replacing it would close
            // every agent's WebSocket that carries a secret, at anyone's sign-in.
            let same = before.is_some_and(|b| {
                b.admin == user.admin && b.admitted == user.admitted && b.groups == user.groups
            });
            if !same {
                manage.shared.set_policy(policy);
            }
            // A session from when they were an administrator does not outlast a
            // sign-in that finds they are not.
            if !admin {
                manage
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .retain(|_, s| !(s.person.id == id && s.person.admin));
            }
            anyhow::Ok(Some(user))
        })
        .await;
        match recorded {
            Ok(Ok(Some(user))) => Ok(user),
            Ok(Ok(None)) => {
                tracing::warn!(
                    user = who.subject,
                    "Refused a sign-in that would drop the person's groups"
                );
                Err((
                    StatusCode::FORBIDDEN,
                    "the provider said nothing of your groups, and groups decide things here; \
                     ask an administrator (the provider may need the groups scope)",
                ))
            }
            Ok(Err(e)) => {
                tracing::warn!(error = format!("{e:#}"), "A sign-in could not be recorded");
                Err((StatusCode::SERVICE_UNAVAILABLE, "you could not be recorded"))
            }
            Err(_) => Err((StatusCode::INTERNAL_SERVER_ERROR, "the store failed")),
        }
    }

    /// Ends the caller's session. Like any change under a session, it needs the
    /// CSRF token, so that another site cannot sign a person out.
    async fn logout(self: &Arc<Self>, req: &Request<Incoming>) -> Reply {
        let Some(Caller {
            actor,
            session: Some((key, csrf, _)),
            ..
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

    /// What anyone may fetch: the UI, the CA certificate and the documentation, which is public anyway.
    fn public(&self, method: &Method, path: &str) -> Reply {
        if method != Method::GET {
            return error(StatusCode::METHOD_NOT_ALLOWED, "use GET");
        }
        let (kind, body) = match path {
            "/" => ("text/html; charset=utf-8", INDEX_HTML),
            // Every screen of the UI has an address, and each is the one page.
            page if is_page(page) => ("text/html; charset=utf-8", INDEX_HTML),
            "/app.js" => ("text/javascript; charset=utf-8", APP_JS),
            "/app.css" => ("text/css; charset=utf-8", APP_CSS),
            "/ca.pem" => ("application/x-pem-file", self.ca_pem.as_str()),
            "/llms.txt" => (PLAIN, llms_txt()),
            _ => match DOCS.iter().find(|(at, ..)| *at == path) {
                Some(&(_, kind, body)) => (kind, body),
                None => return error(StatusCode::NOT_FOUND, "there is nothing here"),
            },
        };
        let mut reply = Response::new(Full::new(Bytes::copy_from_slice(body.as_bytes())));
        reply
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        reply
    }

    /// Answers one request from a caller who has been authenticated.
    fn answer(
        &self,
        store: &mut Store,
        caller: &Caller,
        method: &Method,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> Reply {
        // A provisioner token is answered here and goes no further.
        let Some(who) = &caller.who else {
            return match &caller.provisioner {
                Some(by) => self.provisioned(store, by, method, path, body),
                None => error(StatusCode::FORBIDDEN, "not allowed"),
            };
        };
        let mut rules = true;
        if let Some((key, csrf, person)) = &caller.session {
            // A person's standing is read on every request, so that shutting them
            // out or deleting them takes effect at once.
            let user = match store.user(&person.id) {
                Ok(Some(user)) if user.admitted => user,
                Ok(_) => {
                    self.sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(key);
                    return error(StatusCode::UNAUTHORIZED, "you are no longer admitted");
                }
                Err(e) => {
                    tracing::error!(error = format!("{e:#}"), "A management request failed");
                    return error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "the store failed; see the log",
                    );
                }
            };
            rules = person.admin || user.rules;
            if path == "/api/v1/session" && method == Method::GET {
                return ok(&json!({
                    "actor": caller.actor,
                    "via": "oidc",
                    "csrf": csrf,
                    "user": { "id": person.id, "label": person.label, "name": person.name },
                    "admin": person.admin,
                    "rules": rules,
                }));
            }
        } else if path == "/api/v1/session" && method == Method::GET {
            // An API token is an administrator and nothing else.
            return ok(&json!({
                "actor": caller.actor,
                "via": "token",
                "csrf": null,
                "user": null,
                "admin": true,
                "rules": rules,
            }));
        }
        self.api(store, who, method, path, query, body)
    }

    /// Everything a provisioner token may do: make a clone of one of its
    /// templates, list those clones, delete one, and replace one's token. Any
    /// other request is refused here, before it is read as anything else.
    fn provisioned(
        &self,
        store: &mut Store,
        by: &Provisioner,
        method: &Method,
        path: &str,
        body: &[u8],
    ) -> Reply {
        let rest = path.strip_prefix("/api/v1/").unwrap_or_default();
        let parts: Vec<&str> = rest.split('/').collect();
        let result: Result<Reply, Error> = match (method.as_str(), parts.as_slice()) {
            ("GET", ["session"]) => Ok(ok(&json!({
                "actor": by.actor(),
                "via": "provisioner",
                "csrf": null,
                "user": null,
                "admin": false,
                "rules": false,
            }))),
            ("GET", ["agents"]) => store.provisioned(by).map(|v| ok(&v)),
            ("POST", ["agents", template, "clones"]) => parse_or_default::<CloneAgent>(body)
                .and_then(|input| {
                    let ((name, token), policy) =
                        store.provision(by, template, input.suffix.as_deref(), input.expires_in)?;
                    let mut reply = self.made(policy, &self.credentials(store, &name, &token));
                    *reply.status_mut() = StatusCode::CREATED;
                    Ok(reply)
                }),
            ("POST", ["agents", name, "token"]) => store
                .reissue(by, name)
                .map(|(token, policy)| self.apply(policy, &self.credentials(store, name, &token))),
            ("DELETE", ["agents", name]) => store
                .unprovision(by, name)
                .map(|policy| self.apply(policy, &json!({}))),
            _ => Err(Error::Forbidden(
                "a provisioner token makes, lists and deletes clones of its templates, \
                 and nothing else"
                    .into(),
            )),
        };
        result.unwrap_or_else(refusal)
    }

    fn api(
        &self,
        store: &mut Store,
        who: &Who,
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
            ("GET", ["status"]) => self.status(store, who),
            ("GET", ["secrets"]) => store.secrets(who).map(|v| ok(&v)).map_err(Error::from),
            ("PUT", ["secrets", name]) => parse::<PutSecret>(body).and_then(|input| {
                let policy =
                    store.put_secret(who, name, input.value.as_ref(), input.bindings.as_deref())?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("PUT", ["secrets", name, "sharing"]) => parse::<ShareSecret>(body).and_then(|input| {
                let policy = store.share_secret(
                    who,
                    name,
                    input.shared,
                    input.users.as_deref(),
                    input.groups.as_deref(),
                )?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("PUT", ["secrets", name, "owner"]) => parse::<SetOwner>(body).and_then(|input| {
                let policy = store.set_secret_owner(who, name, input.owner.as_deref())?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("DELETE", ["secrets", name]) => store
                .delete_secret(who, name)
                .map(|policy| self.apply(policy, &json!({}))),
            ("GET", ["agents"]) => store.agents(who).map(|v| ok(&v)).map_err(Error::from),
            ("POST", ["agents"]) => parse::<CreateAgent>(body).and_then(|input| {
                let (token, policy) =
                    store.create_agent(who, &input.name, input.access, &input.secrets)?;
                let mut reply = self.made(policy, &self.credentials(store, &input.name, &token));
                *reply.status_mut() = StatusCode::CREATED;
                Ok(reply)
            }),
            ("PUT", ["agents", name]) => parse::<UpdateAgent>(body).and_then(|input| {
                let policy =
                    store.update_agent(who, name, input.access, input.secrets.as_deref())?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("PUT", ["agents", name, "owner"]) => parse::<SetOwner>(body).and_then(|input| {
                let policy = store.set_agent_owner(who, name, input.owner.as_deref())?;
                // What it did under one owner is not shown to the next.
                self.shared.replace(policy, |agent| agent == *name);
                Ok(ok(&json!({ "name": name })))
            }),
            ("POST", ["agents", template, "clones"]) => parse_or_default::<CloneAgent>(body)
                .and_then(|input| {
                    let ((name, token), policy) = store.clone_agent(
                        who,
                        template,
                        input.suffix.as_deref(),
                        input.expires_in,
                    )?;
                    let mut reply = self.made(policy, &self.credentials(store, &name, &token));
                    *reply.status_mut() = StatusCode::CREATED;
                    Ok(reply)
                }),
            ("POST", ["agents", from, "copy"]) => parse::<CopyAgent>(body).and_then(|input| {
                let (token, policy) = store.copy_agent(who, from, &input.name)?;
                let mut reply = self.made(policy, &self.credentials(store, &input.name, &token));
                *reply.status_mut() = StatusCode::CREATED;
                Ok(reply)
            }),
            // The same agent with the same token: what it did stays on its name.
            ("POST", ["agents", name, "detach"]) => store
                .detach_agent(who, name)
                .map(|policy| self.apply(policy, &json!({ "name": name }))),
            (_, ["provisioners", ..]) => self.provisioners(store, who, method, &parts, body),
            ("POST", ["agents", name, "token"]) => store
                .rotate_agent_token(who, name)
                .map(|(token, policy)| self.apply(policy, &self.credentials(store, name, &token))),
            ("DELETE", ["agents", name]) => store
                .delete_agent(who, name)
                .map(|policy| self.apply(policy, &json!({}))),
            _ => self.more(store, who, method, &parts, body, (limit, before)),
        };

        result.unwrap_or_else(refusal)
    }

    /// The routes by which an administrator manages provisioner tokens.
    fn provisioners(
        &self,
        store: &mut Store,
        who: &Who,
        method: &Method,
        parts: &[&str],
        body: &[u8],
    ) -> Result<Reply, Error> {
        match (method.as_str(), parts) {
            ("GET", ["provisioners"]) => store.provisioners(who).map(|v| ok(&v)),
            ("POST", ["provisioners"]) => parse::<CreateProvisioner>(body).and_then(|input| {
                let name = input.name;
                let (token, policy) = store.create_provisioner(who, &name, &input.templates)?;
                let mut reply = self.apply(
                    policy,
                    &json!({
                        "name": name,
                        "token": String::from_utf8_lossy(token.expose()),
                        "templates": input.templates,
                    }),
                );
                *reply.status_mut() = StatusCode::CREATED;
                Ok(reply)
            }),
            ("PUT", ["provisioners", name]) => parse::<SetProvisioner>(body).and_then(|input| {
                let policy = store.set_provisioner(who, name, &input.templates)?;
                Ok(self.apply(policy, &json!({ "name": name })))
            }),
            ("DELETE", ["provisioners", name]) => store
                .delete_provisioner(who, name)
                .map(|policy| self.apply(policy, &json!({}))),
            _ => Err(Error::NotFound("that path and method".into())),
        }
    }

    /// The routes for users, settings, rules and the two logs.
    fn more(
        &self,
        store: &mut Store,
        who: &Who,
        method: &Method,
        parts: &[&str],
        body: &[u8],
        (limit, before): (u32, Option<i64>),
    ) -> Result<Reply, Error> {
        // A user's id is whatever the provider made it, so it arrives encoded.
        let id =
            |part: &str| percent_decode(part).ok_or_else(|| Error::NotFound("that user".into()));
        match (method.as_str(), parts) {
            ("GET", ["users"]) => store.users(who).map(|v| ok(&v)),
            ("PUT", ["users", user]) => parse::<UpdateUser>(body).and_then(|input| {
                let user = id(user)?;
                let policy = store.update_user(who, &user, input.admitted, input.rules)?;
                if input.admitted == Some(false) {
                    self.sign_out(&user);
                }
                Ok(self.apply(policy, &json!({ "id": user })))
            }),
            ("DELETE", ["users", user, "groups"]) => id(user).and_then(|user| {
                let policy = store.clear_groups(who, &user)?;
                Ok(self.apply(policy, &json!({ "id": user })))
            }),
            ("DELETE", ["users", user]) => id(user).and_then(|user| {
                let policy = store.delete_user(who, &user)?;
                self.sign_out(&user);
                Ok(self.apply(policy, &json!({})))
            }),
            ("GET", ["settings"]) => self.settings(store),
            ("PUT", ["settings"]) => parse::<Settings>(body).and_then(|input| {
                // Empty is how a form says "none".
                let address = input
                    .proxy_address
                    .as_deref()
                    .map(|a| Some(a.trim()).filter(|a| !a.is_empty()));
                let policy = store.put_settings(who, input.default_access, address)?;
                self.shared.set_policy(policy);
                self.settings(store)
            }),
            ("GET", ["rules"]) => store.rules(who).map(|v| ok(&v)).map_err(Error::from),
            ("POST", ["rules"]) => parse::<RawRule>(body).and_then(|rule| {
                let (id, policy) = store.add_rule(who, &rule)?;
                let mut reply = self.apply(policy, &json!({ "id": id }));
                *reply.status_mut() = StatusCode::CREATED;
                Ok(reply)
            }),
            ("PUT", ["rules", id]) => match id.parse::<i64>() {
                Ok(id) => parse::<RawRule>(body).and_then(|rule| {
                    let policy = store.put_rule(who, id, &rule)?;
                    Ok(self.apply(policy, &json!({ "id": id })))
                }),
                Err(_) => Err(Error::NotFound("that rule".into())),
            },
            ("DELETE", ["rules", id]) => match id.parse::<i64>() {
                Ok(id) => store
                    .delete_rule(who, id)
                    .map(|policy| self.apply(policy, &json!({}))),
                Err(_) => Err(Error::NotFound("that rule".into())),
            },
            ("GET", ["audit"]) => store.audit(who, limit, before).map(|v| ok(&v)),
            ("GET", ["activity"]) => self.activity(store, who, limit as usize),
            _ => Err(Error::NotFound("that path and method".into())),
        }
    }

    /// Keeps a new session, making room for it if need be.
    fn keep(&self, key: String, session: Session) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, s| s.expires > Instant::now());
        // Nobody is kept out because others are signed in, or because one person
        // is signed in many times: the oldest session gives way, the person's
        // own first.
        let oldest = |sessions: &HashMap<String, Session>, of: Option<&str>| {
            sessions
                .iter()
                .filter(|(_, s)| of.is_none_or(|id| s.person.id == id))
                .min_by_key(|(_, s)| s.expires)
                .map(|(key, _)| key.clone())
        };
        let mine = sessions
            .values()
            .filter(|s| s.person.id == session.person.id)
            .count();
        let gives_way = if mine >= MAX_SESSIONS_EACH {
            oldest(&sessions, Some(&session.person.id))
        } else if sessions.len() >= MAX_SESSIONS {
            oldest(&sessions, None)
        } else {
            None
        };
        if let Some(key) = gives_way {
            sessions.remove(&key);
        }
        sessions.insert(key, session);
    }

    /// Ends every session of one person.
    fn sign_out(&self, user: &str) {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, s| s.person.id != user);
    }

    /// Puts a committed change into force and answers with `body`.
    ///
    /// The store lock is still held, so policies reach the proxy in commit order.
    fn apply(&self, policy: Policy, body: &Value) -> Reply {
        self.shared.set_policy(policy);
        ok(body)
    }

    /// Where agents are told to reach the proxy: the address an administrator
    /// set, else the one it listens on.
    fn proxy_url(&self, store: &Store) -> anyhow::Result<String> {
        let set = store.proxy_address()?;
        Ok(match set.as_deref().map(crate::store::proxy_address) {
            Some(Ok((host, port))) => {
                format!("http://{host}:{}", port.unwrap_or(self.proxy.port()))
            }
            // One that no longer reads as an address is not shown to anyone.
            Some(Err(_)) | None => format!("http://{}", self.proxy),
        })
    }

    fn settings(&self, store: &Store) -> Result<Reply, Error> {
        Ok(ok(&json!({
            "default_access": store.default_access()?,
            "proxy_address": store.proxy_address()?,
            "proxy": self.proxy_url(store)?,
            "listens": self.proxy.to_string(),
        })))
    }

    fn status(&self, store: &Store, who: &Who) -> Result<Reply, Error> {
        Ok(ok(&json!({
            "version": crate::VERSION,
            "proxy": self.proxy_url(store)?,
            "ca": "/ca.pem",
            "agents": store.agents(who)?.len(),
            "secrets": store.secrets(who)?.len(),
            "rules": store.rules(who)?.len(),
        })))
    }

    /// What the proxy has just done: all of it for an administrator, and for a user
    /// what their own agents did.
    fn activity(&self, store: &Store, who: &Who, limit: usize) -> Result<Reply, Error> {
        if who.user.is_none() {
            return Ok(ok(&self.shared.activity(limit)));
        }
        let own: Vec<String> = store.agents(who)?.into_iter().map(|a| a.name).collect();
        let events: Vec<_> = self
            .shared
            .activity(MAX_LIST as usize)
            .into_iter()
            .filter(|e| own.contains(&e.agent))
            .take(limit)
            .collect();
        Ok(ok(&events))
    }

    /// As `apply`, for a change that made the agent `credentials` names. A clone
    /// whose time had passed may have had that name until this very change, and
    /// been someone else's. What that one did is not shown as this one's.
    fn made(&self, policy: Policy, credentials: &Value) -> Reply {
        let name = credentials["name"].as_str().unwrap_or_default();
        self.shared.replace(policy, |agent| agent == name);
        ok(credentials)
    }

    /// What a new agent needs. This is the one place an agent token is written out.
    fn credentials(&self, store: &Store, name: &str, token: &Secret) -> Value {
        json!({
            "name": name,
            "token": String::from_utf8_lossy(token.expose()),
            "proxy": self
                .proxy_url(store)
                .unwrap_or_else(|_| format!("http://{}", self.proxy)),
            "ca": "/ca.pem",
        })
    }
}

/// Why a change was not made, as the caller is told it.
fn refusal(e: Error) -> Reply {
    match e {
        Error::NotFound(what) => error(StatusCode::NOT_FOUND, &format!("{what} does not exist")),
        Error::Exists(what) => error(StatusCode::CONFLICT, &format!("{what} already exists")),
        Error::Invalid(why) => error(StatusCode::BAD_REQUEST, &why),
        Error::Forbidden(why) => error(StatusCode::FORBIDDEN, &why),
        Error::Internal(e) => {
            tracing::error!(error = format!("{e:#}"), "A management request failed");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the store failed; see the log",
            )
        }
    }
}

/// As [`parse`], for a request whose every field may be left out: no body at all
/// is a body with none of them.
fn parse_or_default<T: serde::de::DeserializeOwned + Default>(body: &[u8]) -> Result<T, Error> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    parse(body)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The links of one page that lead to another file of this server, as the paths they lead to.
    fn links(from: &str, text: &str) -> Vec<String> {
        let dir = &from[..=from.rfind('/').unwrap()];
        text.split("](")
            .skip(1)
            .filter_map(|rest| rest.split(')').next())
            .map(|link| link.split('#').next().unwrap())
            .filter(|link| {
                !link.is_empty() && !link.contains("://") && !link.starts_with("mailto:")
            })
            .map(|link| {
                let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
                for part in link.split('/') {
                    match part {
                        ".." => {
                            parts.pop();
                        }
                        "." | "" => {}
                        part => parts.push(part),
                    }
                }
                format!("/{}", parts.join("/"))
            })
            .collect()
    }

    #[test]
    fn the_screens_of_the_ui_have_addresses_and_nothing_else_is_a_page() {
        for page in [
            "/agents",
            "/agents/Updates",
            "/secrets/github",
            "/rules",
            "/rules/3",
            "/activity",
            "/users",
            "/audit",
            "/settings",
            "/agents/a%20b",
        ] {
            assert!(is_page(page), "{page}");
        }
        for other in [
            "/",
            "/agents/",
            "/agents/a/b",
            "/activity/1",
            "/settings/x",
            "/api",
            "/api/v1/agents",
            "/auth/login",
            "/docs/api.md",
            "/agentsx",
            "/ca.pem",
            "//agents",
        ] {
            assert!(!is_page(other), "{other}");
        }
    }

    #[test]
    fn every_link_in_what_is_served_leads_to_something_served() {
        let served = llms_txt();
        assert!(
            served.len() < LLMS_TXT.len(),
            "the index has no part about the code to leave out"
        );
        assert!(served.contains("## Docs"));
        let mut pages = vec![("/llms.txt", served)];
        pages.extend(DOCS.iter().map(|&(at, _, body)| (at, body)));
        let mut linked = Vec::new();
        for (at, body) in &pages {
            for link in links(at, body) {
                assert!(
                    pages.iter().any(|(path, _)| *path == link),
                    "{at} links {link}, which is not served"
                );
                linked.push(link);
            }
        }
        for (at, ..) in DOCS {
            assert!(
                linked.iter().any(|l| l == at),
                "{at} is served but nothing links it"
            );
        }
    }
}
