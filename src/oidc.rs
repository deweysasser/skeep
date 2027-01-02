//! Signing a person in with `OpenID` Connect.
//!
//! The flow is authorization code with PKCE. `begin` sends the browser to the
//! provider; `finish` takes what the provider sent back, exchanges the code, and
//! checks the ID token: its signature against the provider's published keys, and its
//! issuer, audience, expiry and nonce. Nothing is taken from a token that fails any
//! of these.
//!
//! Everything the provider sends is hostile input until checked, and is limited in
//! size before it is parsed.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::SecureRandom;
use aws_lc_rs::signature;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::Deserialize;
use serde_json::Value;

use crate::secret::{Secret, TokenHash};

/// What a login cookie is sealed as, so that nothing else sealed under the key is one.
const LOGIN_AAD: &[u8] = b"skeep login cookie v1";
/// Answered states remembered at once.
const MAX_SPENT: usize = 4096;
/// How long a person has to finish signing in at the provider.
const LOGIN_TTL: Duration = Duration::from_mins(10);
/// How long the provider's endpoints and keys are kept before asking again.
const PROVIDER_TTL: Duration = Duration::from_hours(1);
/// Keys are fetched again for an unknown key id, but not more often than this.
const KEYS_RETRY: Duration = Duration::from_mins(1);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Clocks differ a little between machines.
const CLOCK_SKEW_SECONDS: i64 = 60;

/// What the configuration file says about the provider.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The issuer, exactly as the provider names itself.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<Secret>,
    /// The management UI's address as a browser reaches it, without a trailing slash.
    pub public_url: String,
    /// Subjects or verified email addresses of administrators.
    pub admins: Vec<String>,
    /// A group whose members are administrators, from the `groups` claim.
    pub admin_group: Option<String>,
    /// What is asked of the provider. Some send groups only when asked for them.
    pub scopes: Vec<String>,
}

/// What the provider calls the person, for showing: a username, else a full
/// name. Only one made of letters, digits, spaces and `. _ - '` is kept. That
/// leaves out what is not seen or turns text around, and what would let a name
/// read as an address or as the identifier it is shown beside.
fn shown_name(claims: &Value) -> Option<String> {
    // Four code points are letters that show as nothing.
    let unseen = |c: char| matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}');
    let plain = |c: char| (c.is_alphanumeric() && !unseen(c)) || " ._-'".contains(c);
    ["preferred_username", "name"]
        .iter()
        .filter_map(|claim| claims[*claim].as_str())
        .map(str::trim)
        .find(|n| !n.is_empty() && n.len() <= 64 && n.chars().all(plain))
        .map(str::to_string)
}

/// Who the provider says has signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: String,
    /// Only an address the provider says it has verified.
    pub email: Option<String>,
    /// What the provider calls them: a username, else a full name. Nobody has
    /// vouched for it, so it is shown and decides nothing.
    pub name: Option<String>,
    pub groups: Vec<String>,
    /// Whether the token said anything about groups. One that does not is not one
    /// that says there are none.
    pub groups_claimed: bool,
}

impl Identity {
    /// What identifies this person beside the subject: a verified address, else
    /// the subject. It is matched against the administrators, so it is never a
    /// name the person chose.
    #[must_use]
    pub fn label(&self) -> &str {
        self.email.as_deref().unwrap_or(&self.subject)
    }
}

/// The start of a sign-in: where to send the browser, and a cookie to give it.
#[derive(Debug)]
pub struct Begin {
    pub redirect: String,
    /// Ties the sign-in to the browser that started it.
    pub cookie: String,
}

/// What a sign-in in progress needs at its end. It is kept by the browser, sealed
/// in its login cookie, and not by the server: starting a sign-in needs no
/// credentials, so a table of them is one a stranger could fill or flush.
struct Pending {
    state: String,
    nonce: String,
    verifier: String,
}

#[derive(Clone)]
struct Provider {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    keys: Vec<Jwk>,
    fetched: Instant,
    keys_fetched: Instant,
}

/// One published key.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    usage: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

/// The `OpenID` Connect client.
pub struct Oidc {
    settings: Settings,
    http: reqwest::Client,
    provider: tokio::sync::Mutex<Option<Provider>>,
    /// Seals login cookies. Made at start, so no sign-in outlives a restart.
    sealing: LessSafeKey,
    /// States already answered, so that an answer is good once. Forgetting one
    /// early only lets the browser that holds its cookie use it again.
    spent: std::sync::Mutex<std::collections::HashMap<String, Instant>>,
}

impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oidc")
            .field("issuer", &self.settings.issuer)
            .finish_non_exhaustive()
    }
}

impl Oidc {
    /// Builds a client. Nothing is fetched until someone signs in.
    ///
    /// # Errors
    ///
    /// Fails when the HTTP client cannot be built.
    pub fn new(settings: Settings) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            // Never through a proxy, least of all this one; and the provider's
            // endpoints are where it says they are, not where a redirect points.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()?;
        let mut key = [0u8; 32];
        aws_lc_rs::rand::fill(&mut key)
            .map_err(|_| anyhow::anyhow!("the system random source failed"))?;
        let sealing = UnboundKey::new(&AES_256_GCM, &key)
            .map(LessSafeKey::new)
            .map_err(|_| anyhow::anyhow!("the login key could not be made"))?;
        Ok(Self {
            settings,
            http,
            provider: tokio::sync::Mutex::new(None),
            sealing,
            spent: std::sync::Mutex::default(),
        })
    }

    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Whether session cookies can be marked `Secure`.
    #[must_use]
    pub fn secure(&self) -> bool {
        self.settings.public_url.starts_with("https://")
    }

    fn redirect_uri(&self) -> String {
        format!("{}/auth/callback", self.settings.public_url)
    }

    /// Whether this person is an administrator.
    #[must_use]
    pub fn is_admin(&self, who: &Identity) -> bool {
        let named = |value: &str| self.settings.admins.iter().any(|a| a == value);
        // An entry with an `@` is an email address and is matched as one only: some
        // providers let a person choose a subject that looks like someone's address.
        (!who.subject.contains('@') && named(&who.subject))
            || who.email.as_deref().is_some_and(named)
            || self
                .settings
                .admin_group
                .as_ref()
                .is_some_and(|group| who.groups.iter().any(|g| g == group))
    }

    /// Whether someone recorded as an administrator would still be one, going by
    /// what was recorded at their last sign-in.
    #[must_use]
    pub fn still_admin(&self, user: &crate::store::UserView) -> bool {
        let named = |value: &str| self.settings.admins.iter().any(|a| a == value);
        (!user.id.contains('@') && named(&user.id))
            || (user.label != user.id && named(&user.label))
            || self
                .settings
                .admin_group
                .as_ref()
                .is_some_and(|group| user.groups.iter().any(|g| g == group))
    }

    /// Starts a sign-in.
    ///
    /// # Errors
    ///
    /// Fails when the provider cannot be reached or too many sign-ins are in progress.
    pub async fn begin(&self) -> Result<Begin, String> {
        let provider = self.provider(false).await?;
        let (state, nonce, verifier) = (random()?, random()?, random()?);
        let challenge = B64.encode(aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            verifier.as_bytes(),
        ));
        let query = form(&[
            ("response_type", "code"),
            ("client_id", &self.settings.client_id),
            ("redirect_uri", &self.redirect_uri()),
            ("scope", &self.settings.scopes.join(" ")),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let joiner = if provider.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let redirect = format!("{}{joiner}{query}", provider.authorization_endpoint);

        let cookie = self.seal(&Pending {
            state,
            nonce,
            verifier,
        })?;
        Ok(Begin { redirect, cookie })
    }

    /// Finishes a sign-in with what the provider sent to the callback.
    ///
    /// # Errors
    ///
    /// Returns why the sign-in is refused. The message names no token or code.
    pub async fn finish(&self, state: &str, code: &str, cookie: &str) -> Result<Identity, String> {
        // The cookie is the browser's half and the state the provider's. A code is
        // good once at the provider, which is what stops a second use.
        let pending = self
            .unseal(cookie)
            .ok_or("this sign-in was not started here, or has expired")?;
        if !TokenHash::of(&Secret::new(pending.state.clone().into_bytes()))
            .matches(&Secret::new(state.as_bytes().to_vec()))
        {
            return Err("this sign-in was started in a different browser".into());
        }
        {
            let mut spent = self
                .spent
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            spent.retain(|_, at| at.elapsed() < LOGIN_TTL);
            if spent.len() >= MAX_SPENT
                && let Some(oldest) = spent
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(state, _)| state.clone())
            {
                spent.remove(&oldest);
            }
            if spent
                .insert(pending.state.clone(), Instant::now())
                .is_some()
            {
                return Err("this sign-in was already answered".into());
            }
        }

        let provider = self.provider(false).await?;
        let redirect_uri = self.redirect_uri();
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", self.settings.client_id.as_str()),
            ("code_verifier", pending.verifier.as_str()),
        ];
        let secret = self
            .settings
            .client_secret
            .as_ref()
            .map(|s| String::from_utf8_lossy(s.expose()).into_owned());
        if let Some(secret) = &secret {
            fields.push(("client_secret", secret));
        }
        let request = self
            .http
            .post(&provider.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(form(&fields));
        let answer = fetch(request).await?;
        let id_token = answer["id_token"]
            .as_str()
            .ok_or("the provider gave no ID token")?;

        let now = jiff::Timestamp::now().as_second();
        let check = |keys: &[Jwk]| {
            verify(
                id_token,
                keys,
                &self.settings.issuer,
                &self.settings.client_id,
                &pending.nonce,
                now,
            )
        };
        match check(&provider.keys) {
            // The provider may have changed its keys since they were fetched.
            Err(Refusal::UnknownKey) => {
                let provider = self.provider(true).await?;
                check(&provider.keys).map_err(|e| e.to_string())
            }
            other => other.map_err(|e| e.to_string()),
        }
    }

    fn seal(&self, pending: &Pending) -> Result<String, String> {
        let expires =
            jiff::Timestamp::now().as_second() + i64::try_from(LOGIN_TTL.as_secs()).unwrap_or(600);
        let mut sealed = format!(
            "{expires}\n{}\n{}\n{}",
            pending.state, pending.nonce, pending.verifier
        )
        .into_bytes();
        let mut nonce = [0u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| "the system random source failed")?;
        self.sealing
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(LOGIN_AAD),
                &mut sealed,
            )
            .map_err(|_| "the sign-in could not be started")?;
        let mut cookie = nonce.to_vec();
        cookie.append(&mut sealed);
        Ok(B64.encode(cookie))
    }

    fn unseal(&self, cookie: &str) -> Option<Pending> {
        let mut bytes = B64.decode(cookie).ok()?;
        if bytes.len() < NONCE_LEN {
            return None;
        }
        let mut sealed = bytes.split_off(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(&bytes).ok()?;
        let plain = self
            .sealing
            .open_in_place(nonce, Aad::from(LOGIN_AAD), &mut sealed)
            .ok()?;
        let text = std::str::from_utf8(plain).ok()?;
        let mut parts = text.split('\n');
        let expires: i64 = parts.next()?.parse().ok()?;
        let pending = Pending {
            state: parts.next()?.to_string(),
            nonce: parts.next()?.to_string(),
            verifier: parts.next()?.to_string(),
        };
        (expires > jiff::Timestamp::now().as_second()).then_some(pending)
    }

    /// The provider's endpoints and keys, fetched when missing or old.
    async fn provider(&self, new_keys: bool) -> Result<Provider, String> {
        let mut slot = self.provider.lock().await;
        if let Some(known) = slot.as_ref()
            && known.fetched.elapsed() < PROVIDER_TTL
            && !(new_keys && known.keys_fetched.elapsed() >= KEYS_RETRY)
        {
            return Ok(known.clone());
        }
        let issuer = self.settings.issuer.trim_end_matches('/');
        let document = fetch(
            self.http
                .get(format!("{issuer}/.well-known/openid-configuration")),
        )
        .await?;
        // A document that names another issuer is not this provider's.
        if document["issuer"].as_str() != Some(self.settings.issuer.as_str()) {
            return Err("the provider's configuration names a different issuer".into());
        }
        let endpoint = |name: &str| -> Result<String, String> {
            let url = document[name]
                .as_str()
                .ok_or(format!("the provider's configuration has no {name}"))?;
            if url.starts_with("https://") || is_local(url) {
                Ok(url.to_string())
            } else {
                Err(format!("the provider's {name} is not an https address"))
            }
        };
        let jwks_uri = endpoint("jwks_uri")?;
        let keys = fetch(self.http.get(&jwks_uri)).await?;
        let keys: Vec<Jwk> = keys["keys"]
            .as_array()
            .ok_or("the provider's keys are not a key set")?
            .iter()
            .take(64)
            .filter_map(|k| serde_json::from_value(k.clone()).ok())
            .collect();
        let provider = Provider {
            authorization_endpoint: endpoint("authorization_endpoint")?,
            token_endpoint: endpoint("token_endpoint")?,
            jwks_uri,
            keys,
            fetched: Instant::now(),
            keys_fetched: Instant::now(),
        };
        tracing::debug!(
            issuer = %self.settings.issuer, keys = provider.keys.len(), jwks = %provider.jwks_uri,
            "Fetched the OIDC provider's configuration"
        );
        *slot = Some(provider.clone());
        Ok(provider)
    }
}

/// Whether a URL is plain HTTP to this machine, which is allowed for a provider run
/// beside the proxy and for tests.
#[must_use]
pub fn is_local(url: &str) -> bool {
    url.strip_prefix("http://").is_some_and(|rest| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        // With user information the real host is what follows the `@`.
        if authority.contains('@') {
            return false;
        }
        let host = authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host);
        host == "localhost" || host == "127.0.0.1" || host == "[::1]"
    })
}

/// Sends a request and reads a JSON answer of limited size.
async fn fetch(request: reqwest::RequestBuilder) -> Result<Value, String> {
    let mut response = request
        .send()
        .await
        .map_err(|e| format!("the provider cannot be reached: {}", e.without_url()))?;
    let status = response.status();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "the provider's answer could not be read")?
    {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err("the provider's answer is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        // The body may say why, and may also repeat what was sent. Only the
        // provider's own short error code is passed on.
        let code = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(plain))
            .unwrap_or_default();
        return Err(format!("the provider answered {} {code}", status.as_u16()));
    }
    serde_json::from_slice(&body).map_err(|_| "the provider's answer is not JSON".into())
}

/// Text from outside, cut down to what is safe to show and log.
fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' '))
        .take(64)
        .collect()
}

/// 32 random bytes as text that is safe in a URL and a cookie.
fn random() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "the system gave no random bytes".to_string())?;
    Ok(B64.encode(bytes))
}

/// `application/x-www-form-urlencoded`.
fn form(fields: &[(&str, &str)]) -> String {
    let encode = |text: &str| {
        let mut out = String::with_capacity(text.len());
        for b in text.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
        out
    };
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Why an ID token is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No published key has the token's key id. The keys may have changed.
    UnknownKey,
    Because(&'static str),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKey => {
                f.write_str("the ID token is signed with a key the provider does not publish")
            }
            Self::Because(why) => write!(f, "the ID token is refused: {why}"),
        }
    }
}

/// The most groups one identity may carry, and the longest name of one.
pub const MAX_GROUPS: usize = 256;
pub const MAX_GROUP_BYTES: usize = 128;

/// Checks an ID token and returns who it is for.
///
/// The signature is checked first, against a key the provider publishes and with an
/// algorithm from a short list; a token that says it needs no signature, or one made
/// with a shared secret, matches nothing on that list. Only then are the claims read.
///
/// # Errors
///
/// Returns why the token is refused.
pub fn verify(
    token: &str,
    keys: &[Jwk],
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<Identity, Refusal> {
    let because = Refusal::Because;
    let mut parts = token.split('.');
    let (Some(head), Some(body), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(because("it is not a signed token"));
    };
    let decode = |part: &str| {
        B64.decode(part)
            .map_err(|_| because("it is not well formed"))
    };
    let header: Value =
        serde_json::from_slice(&decode(head)?).map_err(|_| because("it is not well formed"))?;
    let signature = decode(sig)?;
    let signed = &token.as_bytes()[..head.len() + 1 + body.len()];

    let alg = header["alg"].as_str().unwrap_or_default();
    let kty = match alg {
        "RS256" => "RSA",
        "ES256" => "EC",
        _ => return Err(because("its signature algorithm is not accepted")),
    };
    let kid = header["kid"].as_str();
    let candidates: Vec<&Jwk> = keys
        .iter()
        .filter(|k| k.kty == kty && k.usage.as_deref().is_none_or(|u| u == "sig"))
        .filter(|k| kid.is_none() || k.kid.as_deref() == kid)
        .collect();
    if candidates.is_empty() {
        return Err(Refusal::UnknownKey);
    }
    if !candidates
        .iter()
        .any(|key| signed_by(key, signed, &signature))
    {
        return Err(because("its signature does not verify"));
    }

    let claims: Value =
        serde_json::from_slice(&decode(body)?).map_err(|_| because("it is not well formed"))?;
    if claims["iss"].as_str() != Some(issuer) {
        return Err(because("it is from a different issuer"));
    }
    let for_us = match &claims["aud"] {
        Value::String(aud) => aud == client_id,
        // A token for several audiences must say which one it was issued to.
        Value::Array(auds) => {
            auds.iter().any(|a| a.as_str() == Some(client_id))
                && (auds.len() == 1 || claims["azp"].as_str() == Some(client_id))
        }
        _ => false,
    };
    if !for_us {
        return Err(because("it was issued to a different client"));
    }
    match claims["exp"].as_i64() {
        Some(exp) if exp.saturating_add(CLOCK_SKEW_SECONDS) > now => {}
        _ => return Err(because("it has expired")),
    }
    if claims["nbf"]
        .as_i64()
        .is_some_and(|nbf| nbf.saturating_sub(CLOCK_SKEW_SECONDS) > now)
    {
        return Err(because("it is not valid yet"));
    }
    if nonce.is_empty() || claims["nonce"].as_str() != Some(nonce) {
        return Err(because("it does not answer this sign-in"));
    }
    let subject = claims["sub"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control))
        .ok_or(because("it names no subject"))?;
    let email = claims["email"]
        .as_str()
        .filter(|_| claims["email_verified"].as_bool() == Some(true))
        .filter(|e| !e.is_empty() && e.len() <= 255 && !e.chars().any(char::is_control));
    let name = shown_name(&claims);
    // All of the groups or no sign-in. Rules are written about groups, and one
    // left out here would be a deny rule that does not apply.
    // A provider that has too many groups for the token says so and leaves them
    // out (Entra ID does); that is the same as a list cut short.
    if claims["hasgroups"].as_bool() == Some(true) || !claims["_claim_names"]["groups"].is_null() {
        return Err(because("it leaves its groups out"));
    }
    let short = |group: &str| {
        !group.is_empty() && group.len() <= MAX_GROUP_BYTES && !group.chars().any(char::is_control)
    };
    let groups = match &claims["groups"] {
        Value::Null => Vec::new(),
        Value::String(group) if short(group) => vec![group.clone()],
        Value::Array(claimed) if claimed.len() <= MAX_GROUPS => claimed
            .iter()
            .map(|group| group.as_str().filter(|g| short(g)).map(str::to_string))
            .collect::<Option<_>>()
            .ok_or(because("it carries a group that is not a short name"))?,
        _ => return Err(because("its groups are not a list that can be kept")),
    };
    Ok(Identity {
        subject: subject.to_string(),
        email: email.map(str::to_string),
        name,
        groups,
        groups_claimed: !claims["groups"].is_null(),
    })
}

fn signed_by(key: &Jwk, message: &[u8], sig: &[u8]) -> bool {
    let part = |field: &Option<String>| field.as_deref().and_then(|t| B64.decode(t).ok());
    match key.kty.as_str() {
        "RSA" => {
            let (Some(n), Some(e)) = (part(&key.n), part(&key.e)) else {
                return false;
            };
            signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig)
                .is_ok()
        }
        "EC" if key.crv.as_deref() == Some("P-256") => {
            let (Some(x), Some(y)) = (part(&key.x), part(&key.y)) else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let point = [&[4u8][..], &x, &y].concat();
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(message, sig)
                .is_ok()
        }
        _ => false,
    }
}

/// A signing key and matching published key, for tests here and of the whole program.
#[doc(hidden)]
pub mod testing {
    use super::{B64, Engine};
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::{Value, json};

    pub struct Signer {
        pair: EcdsaKeyPair,
        pub kid: String,
    }

    impl Signer {
        /// # Panics
        ///
        /// When a key cannot be made.
        #[must_use]
        pub fn new(kid: &str) -> Self {
            let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            Self {
                pair,
                kid: kid.to_string(),
            }
        }

        /// The key as the provider would publish it.
        #[must_use]
        pub fn jwk(&self) -> Value {
            let point = self.pair.public_key().as_ref();
            json!({
                "kty": "EC", "crv": "P-256", "use": "sig", "kid": self.kid,
                "x": B64.encode(&point[1..33]), "y": B64.encode(&point[33..65]),
            })
        }

        /// A token with these claims, signed with this key.
        ///
        /// # Panics
        ///
        /// When signing fails.
        #[must_use]
        pub fn token(&self, claims: &Value) -> String {
            let header = json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid });
            let signed = format!(
                "{}.{}",
                B64.encode(header.to_string()),
                B64.encode(claims.to_string())
            );
            let sig = self
                .pair
                .sign(&aws_lc_rs::rand::SystemRandom::new(), signed.as_bytes())
                .unwrap();
            format!("{signed}.{}", B64.encode(sig.as_ref()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Signer;
    use super::*;
    use serde_json::json;

    const ISSUER: &str = "https://id.example.com";
    const NOW: i64 = 1_800_000_000;

    fn claims() -> Value {
        json!({
            "iss": ISSUER, "aud": "skeep", "sub": "u-1", "exp": NOW + 300,
            "nonce": "n-1", "email": "a@example.com", "email_verified": true,
            "groups": ["staff", "skeep-admins"],
        })
    }

    fn keys(signer: &Signer) -> Vec<Jwk> {
        vec![serde_json::from_value(signer.jwk()).unwrap()]
    }

    fn check(token: &str, keys: &[Jwk]) -> Result<Identity, Refusal> {
        verify(token, keys, ISSUER, "skeep", "n-1", NOW)
    }

    #[test]
    fn a_good_token_names_the_person() {
        let signer = Signer::new("k1");
        let who = check(&signer.token(&claims()), &keys(&signer)).unwrap();
        assert_eq!(who.subject, "u-1");
        assert_eq!(who.email.as_deref(), Some("a@example.com"));
        assert_eq!(who.groups, ["staff", "skeep-admins"]);
        assert_eq!(who.label(), "a@example.com");
        assert_eq!(who.name, None);
    }

    #[test]
    fn a_name_is_for_showing_and_is_not_who_they_are() {
        let signer = Signer::new("k1");
        let named = |username: Value, full: Value| {
            let mut c = claims();
            c["email_verified"] = json!(false);
            c["preferred_username"] = username;
            c["name"] = full;
            check(&signer.token(&c), &keys(&signer)).unwrap()
        };
        let who = named(json!("dewey"), json!("Dewey S"));
        assert_eq!(who.name.as_deref(), Some("dewey"));
        // It is not what they are matched by: that is still the subject.
        assert_eq!(who.label(), "u-1");
        assert_eq!(
            named(Value::Null, json!(" Dewey S ")).name.as_deref(),
            Some("Dewey S")
        );
        // A name that could not be shown safely is passed over, not a reason to refuse.
        assert_eq!(
            named(json!("a\u{1b}[2J"), json!("Dewey S")).name.as_deref(),
            Some("Dewey S")
        );
        assert_eq!(named(json!(""), json!(7)).name, None);
        // Nor one with characters that are not seen, or that turn the text around.
        // Nor one that reads as an address or as the identifier it stands beside.
        for sly in [
            "ann\u{202e}bob",
            "a\u{200b}nn",
            "\u{2066}ann\u{2069}",
            "a\u{ad}nn",
            "ann\u{fe0f}",
            "a\u{2028}nn",
            "\u{3164}",
            "a\u{115f}nn",
            "\u{ffa0}\u{1160}",
            "root@example.com",
            "ann (u-2)",
            "ann\" called \"bob",
        ] {
            assert_eq!(named(json!(sly), Value::Null).name, None, "{sly:?}");
        }
        assert_eq!(named(json!("x".repeat(65)), Value::Null).name, None);
        assert_eq!(
            named(json!("Zoë O'Neil-2"), Value::Null).name.as_deref(),
            Some("Zoë O'Neil-2")
        );
    }

    #[test]
    fn groups_are_all_kept_or_the_token_is_refused() {
        let signer = Signer::new("k1");
        let with = |groups: Value| {
            let mut c = claims();
            c["groups"] = groups;
            check(&signer.token(&c), &keys(&signer))
        };
        let many = |n: usize| json!((0..n).map(|n| format!("g{n}")).collect::<Vec<_>>());
        assert_eq!(with(many(MAX_GROUPS)).unwrap().groups.len(), MAX_GROUPS);
        assert!(with(many(MAX_GROUPS + 1)).is_err());
        assert!(with(json!(["staff", 7])).is_err());
        assert!(with(json!(["g".repeat(MAX_GROUP_BYTES + 1)])).is_err());
        assert_eq!(with(Value::Null).unwrap().groups.len(), 0);
        assert_eq!(with(json!("staff")).unwrap().groups, ["staff"]);
        assert!(with(json!({"staff": true})).is_err());
        assert!(with(json!(7)).is_err());
        for (claim, value) in [
            ("hasgroups", json!(true)),
            ("_claim_names", json!({"groups": "src1"})),
        ] {
            let mut c = claims();
            c[claim] = value;
            assert!(check(&signer.token(&c), &keys(&signer)).is_err());
        }
    }

    #[test]
    fn an_unverified_email_is_not_believed() {
        let signer = Signer::new("k1");
        for verified in [json!(false), json!("true"), Value::Null] {
            let mut c = claims();
            c["email_verified"] = verified;
            let who = check(&signer.token(&c), &keys(&signer)).unwrap();
            assert_eq!(who.email, None);
            assert_eq!(who.label(), "u-1");
        }
    }

    #[test]
    fn each_claim_is_checked() {
        let signer = Signer::new("k1");
        let cases: &[(&str, Value, &str)] = &[
            ("iss", json!("https://evil.example.com"), "different issuer"),
            ("aud", json!("other"), "different client"),
            ("aud", json!(["skeep", "other"]), "different client"),
            ("aud", Value::Null, "different client"),
            ("exp", json!(NOW - 61), "expired"),
            ("exp", Value::Null, "expired"),
            ("exp", json!("never"), "expired"),
            ("nbf", json!(NOW + 600), "not valid yet"),
            ("nonce", json!("n-2"), "does not answer"),
            ("nonce", Value::Null, "does not answer"),
            ("sub", json!(""), "no subject"),
            ("sub", json!(7), "no subject"),
        ];
        for (claim, value, why) in cases {
            let mut c = claims();
            c[*claim] = value.clone();
            let got = check(&signer.token(&c), &keys(&signer)).unwrap_err();
            assert!(got.to_string().contains(why), "{claim}={value}: {got}");
        }
        // Several audiences are accepted when the token says it was issued to us.
        let mut c = claims();
        c["aud"] = json!(["skeep", "other"]);
        c["azp"] = json!("skeep");
        check(&signer.token(&c), &keys(&signer)).unwrap();
    }

    #[test]
    fn the_signature_must_be_the_providers() {
        let signer = Signer::new("k1");
        let token = signer.token(&claims());

        // Signed by someone else, under the same key id.
        let other = Signer::new("k1");
        let got = check(&other.token(&claims()), &keys(&signer)).unwrap_err();
        assert!(got.to_string().contains("does not verify"), "{got}");

        // Signed by a key the provider does not publish.
        let unknown = Signer::new("k2");
        assert_eq!(
            check(&unknown.token(&claims()), &keys(&signer)).unwrap_err(),
            Refusal::UnknownKey
        );

        // The claims changed after signing.
        let mut parts: Vec<&str> = token.split('.').collect();
        let mut forged = claims();
        forged["sub"] = json!("admin");
        let body = B64.encode(forged.to_string());
        parts[1] = &body;
        let got = check(&parts.join("."), &keys(&signer)).unwrap_err();
        assert!(got.to_string().contains("does not verify"), "{got}");

        // No signature at all, or an algorithm that is not on the list.
        for alg in ["none", "HS256", "RS512", ""] {
            let header = B64.encode(json!({ "alg": alg, "kid": "k1" }).to_string());
            let bare = format!("{header}.{}.", B64.encode(claims().to_string()));
            let got = check(&bare, &keys(&signer)).unwrap_err();
            assert!(got.to_string().contains("not accepted"), "{alg}: {got}");
        }

        // An RSA header cannot be checked against the elliptic-curve key.
        let header = B64.encode(json!({ "alg": "RS256", "kid": "k1" }).to_string());
        let mixed = format!("{header}.{}.AAAA", B64.encode(claims().to_string()));
        assert_eq!(
            check(&mixed, &keys(&signer)).unwrap_err(),
            Refusal::UnknownKey
        );

        for junk in ["", "a.b", "a.b.c.d", "!!.!!.!!"] {
            assert!(check(junk, &keys(&signer)).is_err(), "{junk}");
        }
    }

    #[test]
    fn admins_are_named_by_subject_verified_email_or_group() {
        let oidc = |admins: &[&str], group: Option<&str>| {
            Oidc::new(Settings {
                issuer: ISSUER.into(),
                client_id: "skeep".into(),
                client_secret: None,
                public_url: "https://skeep.example.com".into(),
                admins: admins.iter().map(|a| (*a).to_string()).collect(),
                admin_group: group.map(str::to_string),
                scopes: vec!["openid".into()],
            })
            .unwrap()
        };
        let who = |email: Option<&str>| Identity {
            subject: "u-1".into(),
            name: None,
            email: email.map(str::to_string),
            groups: vec!["staff".into()],
            groups_claimed: true,
        };
        assert!(oidc(&["u-1"], None).is_admin(&who(None)));
        assert!(oidc(&["a@example.com"], None).is_admin(&who(Some("a@example.com"))));
        assert!(!oidc(&["a@example.com"], None).is_admin(&who(None)));
        assert!(oidc(&[], Some("staff")).is_admin(&who(None)));
        assert!(!oidc(&[], Some("skeep-admins")).is_admin(&who(None)));
        assert!(!oidc(&[], None).is_admin(&who(Some("a@example.com"))));
        // A chosen name that is an administrator's address makes nobody one.
        let mut called = who(None);
        called.name = Some("a@example.com".into());
        assert!(!oidc(&["a@example.com"], None).is_admin(&called));
        // A subject that looks like an administrator's address is not that address.
        let posing = Identity {
            subject: "a@example.com".into(),
            name: None,
            email: None,
            groups: Vec::new(),
            groups_claimed: true,
        };
        assert!(!oidc(&["a@example.com"], None).is_admin(&posing));
    }

    #[test]
    fn only_this_machine_is_reached_without_tls() {
        for (url, local) in [
            ("http://127.0.0.1:9000/token", true),
            ("http://localhost/token", true),
            ("http://[::1]:9000/", true),
            ("http://localhost.evil.example.com/token", false),
            ("http://localhost:x@evil.example.com/", false),
            ("http://127.0.0.1:80@evil.example.com/", false),
            ("http://localhost#@evil.example.com/", true),
            ("http://127.0.0.1.evil.example.com/", false),
            ("http://id.example.com/token", false),
            ("https://id.example.com/token", false),
        ] {
            assert_eq!(is_local(url), local, "{url}");
        }
    }

    #[test]
    fn form_fields_are_encoded() {
        assert_eq!(form(&[("a b", "c&d=e/é")]), "a%20b=c%26d%3De%2F%C3%A9");
    }
}
