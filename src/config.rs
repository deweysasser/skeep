//! The configuration file.
//!
//! One TOML file describes the listener, the certificate authority, the secrets, the
//! agents and the network rules. It is parsed and checked as a whole: a file with any
//! mistake in it is refused, and the proxy does not start on part of a policy.
//!
//! Error messages name the field that is wrong and never quote a secret value.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, anyhow, bail};
use http::Method;
use http::header::HeaderName;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::net::{Cidr, HostPattern};
use crate::policy::{Action, Agent, Binding, Grant, Policy, Rule, SecretDef, Target};
use crate::secret::{Secret, TokenHash};

/// Where the secret goes in a `format` string.
const PLACEHOLDER: &str = "{secret}";

/// Headers a binding may not write: the proxy and the HTTP framing own them.
/// The most a binding's path, format and header name may be.
const MAX_PATH_BYTES: usize = 1024;
const MAX_FORMAT_BYTES: usize = 256;
const MAX_HEADER_BYTES: usize = 128;

const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
];

/// Headers that ask a server to act on another method or path than the request's.
///
/// The proxy removes them from a request, and no binding may write one: a secret
/// is limited to methods and paths, and with one of these a second secret bound to
/// the same host would undo the limit of the first.
pub const OVERRIDE_HEADERS: [&str; 5] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

/// Whether a header is one of [`OVERRIDE_HEADERS`]. Some servers read `_` in a
/// header name as `-`.
#[must_use]
pub fn is_override(name: &str) -> bool {
    OVERRIDE_HEADERS.contains(&name.replace('_', "-").as_str())
}

/// A checked configuration.
#[derive(Debug)]
pub struct Config {
    pub listen: SocketAddr,
    /// Connections served at once; further ones wait to be accepted.
    pub max_connections: usize,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    /// Extra certificate authorities trusted for upstream servers, as PEM files.
    pub extra_ca: Vec<PathBuf>,
    pub policy: Policy,
    /// Set when agents, secrets and rules live in a store and are managed through
    /// the API. The file then defines none of them.
    pub store: Option<StoreConfig>,
}

/// Where the store is and where its API listens.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Directory holding the database, the master key and the first API token.
    pub dir: PathBuf,
    /// Address of the management API and UI.
    pub listen: SocketAddr,
    /// How people sign in to the UI. Without it, only an API token gets in.
    pub oidc: Option<crate::oidc::Settings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    proxy: RawProxy,
    #[serde(default)]
    ca: RawCa,
    #[serde(default)]
    upstream: RawUpstream,
    store: Option<RawStore>,
    manage: Option<RawManage>,
    oidc: Option<RawOidc>,
    /// Whether an agent that does not say may reach any public address.
    #[serde(default)]
    default_access: bool,
    #[serde(default, rename = "secret")]
    secrets: Vec<RawSecret>,
    #[serde(default, rename = "agent")]
    agents: Vec<RawAgent>,
    #[serde(default, rename = "rule")]
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawProxy {
    listen: SocketAddr,
    max_connections: usize,
}

impl Default for RawProxy {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 3128)),
            max_connections: 1024,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawCa {
    cert: PathBuf,
    key: PathBuf,
}

impl Default for RawCa {
    fn default() -> Self {
        Self {
            cert: "ca.pem".into(),
            key: "ca-key.pem".into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStore {
    dir: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManage {
    listen: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOidc {
    issuer: String,
    client_id: String,
    client_secret_file: Option<PathBuf>,
    public_url: String,
    #[serde(default)]
    admins: Vec<String>,
    admin_group: Option<String>,
    scopes: Option<Vec<String>>,
}

impl RawOidc {
    fn settings(self, base: &Path) -> anyhow::Result<crate::oidc::Settings> {
        // Tokens and session cookies cross these connections.
        let safe = |url: &str| url.starts_with("https://") || crate::oidc::is_local(url);
        if !safe(&self.issuer) {
            bail!("oidc.issuer must be an https address");
        }
        if !safe(&self.public_url) {
            bail!("oidc.public_url must be an https address (plain http only for this machine)");
        }
        if self.client_id.is_empty() {
            bail!("oidc.client_id is empty");
        }
        if self.admins.is_empty() && self.admin_group.is_none() {
            bail!("[oidc] names no administrator: set admins or admin_group");
        }
        let client_secret = self
            .client_secret_file
            .map(|file| {
                let path = base.join(file);
                warn_if_exposed(&path);
                let text = Zeroizing::new(
                    std::fs::read_to_string(&path)
                        .with_context(|| format!("cannot read {}", path.display()))?,
                );
                let text = text.trim();
                if text.is_empty() {
                    bail!("{} is empty", path.display());
                }
                Ok(Secret::new(text.as_bytes().to_vec()))
            })
            .transpose()?;
        let scopes = self
            .scopes
            .unwrap_or_else(|| ["openid", "email", "profile"].map(String::from).to_vec());
        let word = |s: &String| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        if !scopes.iter().any(|s| s == "openid") || !scopes.iter().all(word) {
            bail!("oidc.scopes must be words, and include \"openid\"");
        }
        Ok(crate::oidc::Settings {
            issuer: self.issuer,
            client_id: self.client_id,
            client_secret,
            public_url: self.public_url.trim_end_matches('/').to_string(),
            admins: self.admins,
            admin_group: self.admin_group,
            scopes,
        })
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawUpstream {
    extra_ca: Vec<PathBuf>,
}

/// A parse error's message with any value from the file taken out.
///
/// When a value has the wrong type or is not one of the words allowed, the parser
/// names the value it found. That value can be a secret written without its quotes.
fn without_values(message: &str) -> String {
    for (start, say) in [
        ("invalid type: ", "the wrong type of value"),
        ("invalid value: ", "a value that is not allowed"),
        ("unknown variant ", "a value that is not allowed"),
    ] {
        if message.starts_with(start) {
            return match message.rfind(", expected ") {
                Some(at) => format!("{say}{}", &message[at..]),
                None => say.to_string(),
            };
        }
    }
    message.to_string()
}

/// A secret as written: in the file, or by the store from its own records.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSecret {
    pub name: String,
    /// Exactly one of `value`, `file` and `env` says where the value comes from.
    pub value: Option<Secret>,
    pub file: Option<PathBuf>,
    pub env: Option<String>,
    #[serde(default, rename = "binding")]
    pub bindings: Vec<RawBinding>,
    /// Set by the store for a secret that belongs to a user; never read from a file.
    #[serde(skip)]
    pub public_only: bool,
}

/// A binding as written. Also its form in the API and in the store.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawBinding {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    pub header: String,
    #[serde(default = "default_format")]
    pub format: String,
}

fn default_port() -> u16 {
    443
}

fn default_format() -> String {
    PLACEHOLDER.into()
}

/// An agent as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawAgent {
    pub name: String,
    pub token_sha256: String,
    /// Left out, the agent follows the default.
    pub all_access: Option<bool>,
    #[serde(default)]
    pub secrets: Vec<String>,
    /// When it stops being an agent. Only a store sets this; a file cannot.
    #[serde(skip)]
    pub expires: Option<i64>,
}

/// A network rule as written. Also its form in the API and in the store.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawRule {
    pub action: RawAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<Vec<String>>,
    /// Users, by id: the rule is for every agent of theirs. Only in a store, which
    /// turns it into their agents before the policy is built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<Vec<String>>,
    /// Groups from the sign-in provider: the rule is for every agent of whoever was
    /// in one of them at their last sign-in. Only in a store, like `users`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
    /// What the rule is for, in its maker's words. It decides nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// The longest description of a rule.
pub const MAX_DESCRIPTION_BYTES: usize = 256;

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RawAction {
    Allow,
    Deny,
}

impl Config {
    /// Reads and checks the file at `path`. Relative paths inside it are relative to
    /// its directory.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, is not valid, or describes a policy that
    /// contradicts itself.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("cannot read {}", path.display()))?,
        );
        let base = path.parent().unwrap_or(Path::new("."));
        let config = Self::parse(&text, base, &|name| std::env::var(name).ok())
            .with_context(|| format!("invalid configuration in {}", path.display()))?;
        if text.contains("\nvalue") || text.starts_with("value") {
            warn_if_exposed(path);
        }
        Ok(config)
    }

    /// Checks configuration text. `base` resolves relative paths and `env` reads
    /// environment variables.
    ///
    /// # Errors
    ///
    /// As [`Config::load`].
    pub fn parse(
        text: &str,
        base: &Path,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        // toml's error can quote the offending line, which may hold a secret value.
        let raw: RawConfig = toml::from_str(text).map_err(|e| {
            let at = e
                .span()
                .map(|span| text[..span.start.min(text.len())].lines().count().max(1));
            let message = without_values(e.message());
            match at {
                Some(line) => anyhow!("line {line}: {message}"),
                None => anyhow!("{message}"),
            }
        })?;

        if raw.proxy.max_connections == 0 {
            bail!("proxy.max_connections must be at least 1");
        }

        if raw.oidc.is_some() && raw.store.is_none() {
            bail!("[oidc] needs [store]: it is how people sign in to manage what is stored");
        }
        let store = match (raw.store, raw.manage) {
            (Some(store), manage) => {
                if !(raw.secrets.is_empty()
                    && raw.agents.is_empty()
                    && raw.rules.is_empty()
                    && !raw.default_access)
                {
                    bail!(
                        "with [store], secrets, agents, rules and the default access are kept in the store; \
                         remove them from this file and add them through the API"
                    );
                }
                Some(StoreConfig {
                    dir: base.join(store.dir),
                    listen: manage.map_or(SocketAddr::from(([127, 0, 0, 1], 3129)), |m| m.listen),
                    oidc: raw.oidc.map(|o| o.settings(base)).transpose()?,
                })
            }
            (None, Some(_)) => bail!("[manage] needs [store]: the API manages what is stored"),
            (None, None) => None,
        };

        Ok(Self {
            listen: raw.proxy.listen,
            max_connections: raw.proxy.max_connections,
            ca_cert: base.join(raw.ca.cert),
            ca_key: base.join(raw.ca.key),
            extra_ca: raw.upstream.extra_ca.iter().map(|p| base.join(p)).collect(),
            policy: build_policy(
                raw.secrets,
                raw.agents,
                raw.rules,
                raw.default_access,
                base,
                env,
            )?,
            store,
        })
    }
}

/// Checks secrets, agents and rules as a whole and builds the policy they describe.
///
/// # Errors
///
/// Fails, naming the item at fault and never quoting a secret value, when any of
/// them is invalid or they contradict each other.
pub fn build_policy(
    raw_secrets: Vec<RawSecret>,
    raw_agents: Vec<RawAgent>,
    raw_rules: Vec<RawRule>,
    default_access: bool,
    base: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> anyhow::Result<Policy> {
    {
        let mut secrets: HashMap<String, Arc<SecretDef>> = HashMap::new();
        for raw_secret in raw_secrets {
            let name = raw_secret.name.clone();
            let secret =
                load_secret(raw_secret, base, env).with_context(|| format!("secret {name:?}"))?;
            if secrets.insert(name.clone(), Arc::new(secret)).is_some() {
                bail!("secret {name:?} is defined twice");
            }
        }

        let mut agents = Vec::new();
        for raw_agent in raw_agents {
            let name = raw_agent.name.clone();
            agents.push(
                load_agent(raw_agent, &secrets, default_access)
                    .with_context(|| format!("agent {name:?}"))?,
            );
        }
        let agent_names: std::collections::HashSet<&str> =
            agents.iter().map(|a| a.name.as_str()).collect();

        let mut rules = Vec::new();
        for (i, raw_rule) in raw_rules.into_iter().enumerate() {
            rules.push(
                load_rule(raw_rule, &agent_names).with_context(|| format!("rule {}", i + 1))?,
            );
        }

        Policy::new(agents, rules).map_err(|e| anyhow!(e))
    }
}

fn load_secret(
    raw: RawSecret,
    base: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> anyhow::Result<SecretDef> {
    check_name(&raw.name)?;
    let value = match (raw.value, raw.file, raw.env) {
        (Some(value), None, None) => value,
        (None, Some(file), None) => {
            let path = base.join(file);
            let bytes = Zeroizing::new(
                std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?,
            );
            warn_if_exposed(&path);
            // A file made with an editor or `echo` ends in a line break that is not
            // part of the secret.
            let end = bytes
                .iter()
                .rposition(|b| *b != b'\n' && *b != b'\r')
                .map_or(0, |i| i + 1);
            Secret::new(bytes[..end].to_vec())
        }
        (None, None, Some(var)) => Secret::new(
            env(&var)
                .ok_or_else(|| anyhow!("environment variable {var:?} is not set"))?
                .into_bytes(),
        ),
        _ => bail!("give exactly one of value, file and env"),
    };
    if raw.bindings.is_empty() {
        bail!("has no binding, so it could never be used");
    }
    let mut bindings = Vec::new();
    for (i, raw_binding) in raw.bindings.into_iter().enumerate() {
        let binding = load_binding(raw_binding).with_context(|| format!("binding {}", i + 1))?;
        // Fail now, not on the first request.
        binding.header_value(&value).map_err(|e| anyhow!(e))?;
        bindings.push(binding);
    }
    Ok(SecretDef {
        name: raw.name,
        value,
        bindings,
        any_address: !raw.public_only,
    })
}

fn load_binding(raw: RawBinding) -> anyhow::Result<Binding> {
    let host = HostPattern::parse(&raw.host).map_err(|e| anyhow!("host: {e}"))?;
    if raw.port == 0 {
        bail!("port must not be 0");
    }
    if let Some(path) = &raw.path
        && !path.starts_with('/')
    {
        bail!("path {path:?} must start with \"/\"");
    }
    // Every request and every change compares these; none needs to be long.
    if raw.path.as_ref().is_some_and(|p| p.len() > MAX_PATH_BYTES)
        || raw.format.len() > MAX_FORMAT_BYTES
        || raw.header.len() > MAX_HEADER_BYTES
    {
        bail!("the path, the header name or the format is too long");
    }
    let methods = raw
        .methods
        .map(|methods| parse_methods(&methods))
        .transpose()?
        .flatten();
    let header = HeaderName::from_bytes(raw.header.as_bytes())
        .map_err(|_| anyhow!("{:?} is not a header name", raw.header))?;
    let plain = header.as_str().replace('_', "-");
    if RESERVED_HEADERS.contains(&plain.as_str()) || is_override(header.as_str()) {
        bail!("header {header:?} cannot carry a secret");
    }
    let Some((prefix, suffix)) = raw.format.split_once(PLACEHOLDER) else {
        bail!("format must contain {PLACEHOLDER}");
    };
    if suffix.contains(PLACEHOLDER) {
        bail!("format must contain {PLACEHOLDER} only once");
    }
    if !raw.format.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        bail!("format may only contain printable ASCII");
    }
    Ok(Binding {
        host,
        port: raw.port,
        path_prefix: raw.path,
        methods,
        header,
        prefix: prefix.into(),
        suffix: suffix.into(),
    })
}

/// An agent's own answer to "may it reach any public address?".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Yes,
    No,
    /// Whatever the default says at the time.
    #[default]
    Default,
}

impl Access {
    /// As an agent's `all_access` is written, where leaving it out is the default.
    #[must_use]
    pub fn all_access(self) -> Option<bool> {
        match self {
            Self::Yes => Some(true),
            Self::No => Some(false),
            Self::Default => None,
        }
    }
}

/// Reads a set of methods as it is written. `read` stands for `GET`, `HEAD` and
/// `OPTIONS`; `write` for those and `POST`, `PUT`, `PATCH` and `DELETE`; `*` for every
/// method, which is `None`. The set is everything the words name together.
///
/// # Errors
/// Fails on an empty set, on a word that is not a method, and on `TRACE`.
pub fn parse_methods<S: AsRef<str>>(words: &[S]) -> anyhow::Result<Option<Vec<Method>>> {
    const READ: [Method; 3] = [Method::GET, Method::HEAD, Method::OPTIONS];
    const WRITE: [Method; 4] = [Method::POST, Method::PUT, Method::PATCH, Method::DELETE];
    let mut every = false;
    let mut set: Vec<Method> = Vec::new();
    for word in words {
        let word = word.as_ref().trim();
        let named: Vec<Method> = match word.to_ascii_lowercase().as_str() {
            "*" => {
                every = true;
                continue;
            }
            "read" => READ.to_vec(),
            "write" => READ.into_iter().chain(WRITE).collect(),
            "" => bail!("a method is left empty"),
            _ => vec![
                Method::from_bytes(word.to_ascii_uppercase().as_bytes())
                    .map_err(|_| anyhow!("{word:?} is not an HTTP method"))?,
            ],
        };
        for method in named {
            if !set.contains(&method) {
                set.push(method);
            }
        }
    }
    if set.contains(&Method::TRACE) {
        bail!("TRACE cannot carry a secret: the server would send it back");
    }
    if every {
        return Ok(None);
    }
    if set.is_empty() {
        bail!("no method is named; leave the methods out to mean every method");
    }
    Ok(Some(set))
}

/// Reads a grant as it is written: `name` for every method, or `name:` and a set of
/// methods with commas between, such as `name:read` or `name:read,POST`.
///
/// # Errors
/// As [`parse_methods`].
pub fn parse_grant(grant: &str) -> anyhow::Result<(&str, Option<Vec<Method>>)> {
    let Some((name, methods)) = grant.split_once(':') else {
        return Ok((grant, None));
    };
    let words: Vec<&str> = methods.split(',').collect();
    let methods = parse_methods(&words).with_context(|| format!("the grant of {name:?}"))?;
    Ok((name, methods))
}

fn load_agent(
    raw: RawAgent,
    secrets: &HashMap<String, Arc<SecretDef>>,
    default_access: bool,
) -> anyhow::Result<Agent> {
    check_name(&raw.name)?;
    let token = TokenHash::from_hex(&raw.token_sha256).map_err(|e| anyhow!("token_sha256: {e}"))?;
    let mut granted = Vec::new();
    for grant in &raw.secrets {
        let (name, methods) = parse_grant(grant)?;
        let secret = secrets
            .get(name)
            .ok_or_else(|| anyhow!("grants secret {name:?}, which is not defined"))?;
        if granted
            .iter()
            .any(|g: &Grant| Arc::ptr_eq(&g.secret, secret))
        {
            bail!("grants secret {name:?} twice");
        }
        granted.push(Grant {
            secret: secret.clone(),
            methods,
        });
    }
    Ok(Agent {
        name: raw.name,
        token,
        all_access: raw.all_access.unwrap_or(default_access),
        secrets: granted,
        expires: raw.expires,
    })
}

/// What a rule is about, as the policy takes it: the checks of a rule's target,
/// ports and description. A store runs them on every rule it is given, because a
/// rule for users or groups who have no agent yet is not otherwise read until
/// one of them makes an agent, and would then fail for them.
///
/// # Errors
///
/// Says which part is wrong.
pub fn rule_target(raw: &RawRule) -> anyhow::Result<Target> {
    let target = match (&raw.host, &raw.cidr) {
        (Some(host), None) => {
            Target::Host(HostPattern::parse(host).map_err(|e| anyhow!("host: {e}"))?)
        }
        (None, Some(cidr)) => Target::Cidr(Cidr::parse(cidr).map_err(|e| anyhow!("cidr: {e}"))?),
        _ => bail!("give exactly one of host and cidr"),
    };
    if raw
        .ports
        .as_ref()
        .is_some_and(|p| p.is_empty() || p.contains(&0))
    {
        bail!("ports must list at least one port, and not 0; leave it out for every port");
    }
    if raw.description.as_ref().is_some_and(|d| {
        d.is_empty() || d.len() > MAX_DESCRIPTION_BYTES || d.chars().any(char::is_control)
    }) {
        bail!(
            "description is 1 to {MAX_DESCRIPTION_BYTES} bytes on one line; leave it out for none"
        );
    }
    Ok(target)
}

fn load_rule(raw: RawRule, agent_names: &std::collections::HashSet<&str>) -> anyhow::Result<Rule> {
    let target = rule_target(&raw)?;
    if raw.users.is_some() || raw.groups.is_some() {
        bail!("a rule names users or groups only in a store");
    }
    if let Some(agents) = &raw.agents {
        if agents.is_empty() {
            bail!("agents must not be empty; leave it out for every agent");
        }
        // A misspelt name would make a deny rule apply to nobody.
        if let Some(unknown) = agents.iter().find(|a| !agent_names.contains(a.as_str())) {
            bail!("names agent {unknown:?}, which is not defined");
        }
    }
    Ok(Rule {
        action: match raw.action {
            RawAction::Allow => Action::Allow,
            RawAction::Deny => Action::Deny,
        },
        target,
        ports: raw.ports,
        agents: raw.agents,
    })
}

/// Names of agents and secrets appear in logs and in `Proxy-Authorization`, where the
/// colon separates name from token.
///
/// A name also goes into an API path, so it cannot be one a URL gives a meaning to
/// (`.` and `..`): it starts with a letter or a digit.
///
/// # Errors
///
/// Returns the rule a name must follow.
pub fn check_name(name: &str) -> anyhow::Result<()> {
    let ok = name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if ok {
        Ok(())
    } else {
        bail!(
            "a name is 1 to 64 letters, digits, \"-\", \"_\" or \".\", and starts with a letter or digit"
        )
    }
}

/// Warns when a file that holds a secret can be read by other users.
fn warn_if_exposed(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{mode:o}"),
                    "A file holding a secret is accessible to other users"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn parse(text: &str) -> anyhow::Result<Config> {
        Config::parse(text, Path::new("/etc/skeep"), &|name| {
            (name == "SET").then(|| "from-env".to_string())
        })
    }

    fn error(text: &str) -> String {
        format!("{:#}", parse(text).unwrap_err())
    }

    #[test]
    fn empty_file_is_a_proxy_that_allows_nothing() {
        let c = parse("").unwrap();
        assert_eq!(c.listen.to_string(), "127.0.0.1:3128");
        assert_eq!(c.ca_cert, Path::new("/etc/skeep/ca.pem"));
        assert_eq!(c.policy.agent_count(), 0);
    }

    #[test]
    fn full_example() {
        let c = parse(&format!(
            r#"
            [proxy]
            listen = "0.0.0.0:8080"

            [ca]
            cert = "/var/lib/skeep/ca.pem"
            key = "keys/ca-key.pem"

            [upstream]
            extra_ca = ["lan-ca.pem"]

            [[secret]]
            name = "anthropic"
            env = "SET"
            [[secret.binding]]
            host = "api.anthropic.com"
            header = "x-api-key"

            [[secret]]
            name = "github"
            value = "ghp_example"
            [[secret.binding]]
            host = "api.github.com"
            path = "/repos"
            methods = ["get", "POST"]
            header = "Authorization"
            format = "Bearer {{secret}}"

            [[agent]]
            name = "claude"
            token_sha256 = "{HASH}"
            all_access = true
            secrets = ["anthropic", "github"]

            [[rule]]
            action = "deny"
            cidr = "169.254.0.0/16"

            [[rule]]
            action = "allow"
            host = "*.lan"
            ports = [22, 443]
            agents = ["claude"]
            "#
        ))
        .unwrap();
        assert_eq!(c.listen.to_string(), "0.0.0.0:8080");
        assert_eq!(c.ca_cert, Path::new("/var/lib/skeep/ca.pem"));
        assert_eq!(c.ca_key, Path::new("/etc/skeep/keys/ca-key.pem"));
        assert_eq!(c.extra_ca, [Path::new("/etc/skeep/lan-ca.pem")]);
        assert_eq!(c.policy.agent_count(), 1);
        assert_eq!(c.policy.rule_count(), 2);
        assert!(
            c.policy
                .authenticate("claude", &Secret::new(b"test".to_vec()))
                .is_some()
        );
        assert!(!format!("{c:?}").contains("ghp_example"));
        assert!(!format!("{c:?}").contains("from-env"));
    }

    #[test]
    fn mistakes_are_refused_with_a_reason() {
        let secret = |body: &str| {
            format!(
                "[[secret]]\nname = \"s\"\n{body}\n[[secret.binding]]\nhost = \"a.com\"\nheader = \"x-key\"\n"
            )
        };
        let binding = |body: &str| {
            format!("[[secret]]\nname = \"s\"\nvalue = \"v\"\n[[secret.binding]]\n{body}\n")
        };
        let agent =
            |body: &str| format!("[[agent]]\nname = \"a\"\ntoken_sha256 = \"{HASH}\"\n{body}\n");
        let cases: Vec<(String, &str)> = vec![
            ("bogus = 1".into(), "unknown field"),
            ("[proxy]\nlisten = \"nope\"".into(), "line 2"),
            ("[proxy]\nmax_connections = 0".into(), "at least 1"),
            (secret(""), "exactly one of"),
            (secret("value = \"v\"\nenv = \"SET\""), "exactly one of"),
            (secret("env = \"UNSET\""), "is not set"),
            (secret("file = \"missing\""), "cannot read"),
            (secret("value = \"\""), "empty"),
            (secret("value = \"a\\nb\""), "not allowed in a header"),
            (
                "[[secret]]\nname = \"s\"\nvalue = \"v\"".into(),
                "no binding",
            ),
            (
                format!("{}{}", secret("value = \"v\""), secret("value = \"v\"")),
                "defined twice",
            ),
            (binding("host = \"a.*.com\"\nheader = \"x\""), "wildcard"),
            (
                binding("host = \"a.com\"\nheader = \"bad header\""),
                "not a header name",
            ),
            (
                binding("host = \"a.com\"\nheader = \"Host\""),
                "cannot carry a secret",
            ),
            (
                binding("host = \"a.com\"\nheader = \"x\"\nformat = \"Bearer\""),
                "must contain",
            ),
            (
                binding("host = \"a.com\"\nheader = \"x\"\nformat = \"{secret}{secret}\""),
                "only once",
            ),
            (
                binding("host = \"a.com\"\nheader = \"x\"\npath = \"v1\""),
                "must start with",
            ),
            (
                binding("host = \"a.com\"\nheader = \"x\"\nmethods = [\"G T\"]"),
                "not an HTTP method",
            ),
            (
                binding("host = \"a.com\"\nheader = \"x\"\nmethods = [\"trace\"]"),
                "TRACE cannot carry a secret",
            ),
            (
                binding("host = \"a.com\"\nheader = \"x\"\nport = 0"),
                "port must not be 0",
            ),
            (
                "[[agent]]\nname = \"a:b\"\ntoken_sha256 = \"x\"".into(),
                "a name is",
            ),
            (
                "[[agent]]\nname = \"a\"\ntoken_sha256 = \"abc\"".into(),
                "64 hex digits",
            ),
            (agent("secrets = [\"nope\"]"), "not defined"),
            (format!("{}{}", agent(""), agent("")), "defined twice"),
            (
                "[[rule]]\naction = \"allow\"".into(),
                "exactly one of host and cidr",
            ),
            (
                "[[rule]]\naction = \"maybe\"\nhost = \"a.com\"".into(),
                "a value that is not allowed",
            ),
            (
                "[[rule]]\naction = \"allow\"\ncidr = \"10.0.0.0/40\"".into(),
                "prefix length",
            ),
            (
                "[[rule]]\naction = \"allow\"\nhost = \"a.com\"\nports = []".into(),
                "at least one port",
            ),
            (
                "[[rule]]\naction = \"deny\"\nhost = \"a.com\"\nagents = [\"ghost\"]".into(),
                "not defined",
            ),
        ];
        for (text, want) in cases {
            let got = error(&text);
            assert!(
                got.contains(want),
                "{text}\n  wanted {want:?}\n  got {got:?}"
            );
        }
    }

    #[test]
    fn errors_never_quote_a_secret() {
        for text in [
            "[[secret]]\nname = \"s\"\nvalue = \"CANARY-1\\nx\"\n[[secret.binding]]\nhost = \"a.com\"\nheader = \"x\"",
            "[[secret]]\nname = \"s\"\nvalue = \"CANARY-1\" oops",
            "[[secret]]\nname = \"s\"\nvalue = \"CANARY-1\"\nvalue = \"CANARY-1\"",
            "[[secret]]\nname = \"s\"\nvalue = [\"CANARY-1\"]",
            // Written without quotes, a value is a number, a boolean or a date.
            "[[secret]]\nname = \"s\"\nvalue = 8675309421",
            "[[secret]]\nname = \"s\"\nvalue = 86753.09421",
            "[[secret]]\nname = \"s\"\nvalue = true",
            "[[secret]]\nname = \"s\"\nvalue = 1979-05-27T07:32:00Z",
            "[[secret]]\nname = 8675309421",
            "[[rule]]\naction = \"8675309421\"\nhost = \"a.com\"",
            "[proxy]\nlisten = \"8675309421\"",
        ] {
            let got = error(text);
            for leaked in ["CANARY", "8675309421", "86753", "true", "1979"] {
                assert!(!got.contains(leaked), "{got}");
            }
        }
    }

    #[test]
    fn secret_files_lose_their_trailing_newline() {
        let dir = std::env::temp_dir().join(format!("skeep-config-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key"), "from-file\r\n\n").unwrap();
        let c = Config::parse(
            &format!(
                "[[secret]]\nname = \"s\"\nfile = \"key\"\n[[secret.binding]]\nhost = \"a.com\"\nheader = \"x-key\"\n\
                 [[agent]]\nname = \"a\"\ntoken_sha256 = \"{HASH}\"\nsecrets = [\"s\"]\n"
            ),
            &dir,
            &|_| None,
        )
        .unwrap();
        let agent = c
            .policy
            .authenticate("a", &Secret::new(b"test".to_vec()))
            .unwrap();
        let host = crate::net::Host::parse("a.com").unwrap();
        let injections = agent.injections(&host, 443, &Method::GET, "/");
        let value = injections[0]
            .binding
            .header_value(&injections[0].secret.value)
            .unwrap();
        assert_eq!(value.as_bytes(), b"from-file");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
