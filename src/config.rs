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
use crate::policy::{Action, Agent, Binding, Policy, Rule, SecretDef, Target};
use crate::secret::{Secret, TokenHash};

/// Where the secret goes in a `format` string.
const PLACEHOLDER: &str = "{secret}";

/// Headers a binding may not write: the proxy and the HTTP framing own them.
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

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawUpstream {
    extra_ca: Vec<PathBuf>,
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
    #[serde(default)]
    pub all_access: bool,
    #[serde(default)]
    pub secrets: Vec<String>,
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
}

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
            match at {
                Some(line) => anyhow!("line {line}: {}", e.message()),
                None => anyhow!("{}", e.message()),
            }
        })?;

        if raw.proxy.max_connections == 0 {
            bail!("proxy.max_connections must be at least 1");
        }

        let store = match (raw.store, raw.manage) {
            (Some(store), manage) => {
                if !(raw.secrets.is_empty() && raw.agents.is_empty() && raw.rules.is_empty()) {
                    bail!(
                        "with [store], secrets, agents and rules are kept in the store; \
                         remove them from this file and add them through the API"
                    );
                }
                Some(StoreConfig {
                    dir: base.join(store.dir),
                    listen: manage.map_or(SocketAddr::from(([127, 0, 0, 1], 3129)), |m| m.listen),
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
            policy: build_policy(raw.secrets, raw.agents, raw.rules, base, env)?,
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
            agents
                .push(load_agent(raw_agent, &secrets).with_context(|| format!("agent {name:?}"))?);
        }
        let agent_names: Vec<&str> = agents.iter().map(|a| a.name.as_str()).collect();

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
    let methods = raw
        .methods
        .map(|methods| {
            methods
                .iter()
                .map(|m| {
                    Method::from_bytes(m.to_ascii_uppercase().as_bytes())
                        .map_err(|_| anyhow!("{m:?} is not an HTTP method"))
                })
                .collect::<anyhow::Result<Vec<_>>>()
        })
        .transpose()?;
    if methods.as_ref().is_some_and(|m| m.contains(&Method::TRACE)) {
        bail!("TRACE cannot carry a secret: the server would send it back");
    }
    let header = HeaderName::from_bytes(raw.header.as_bytes())
        .map_err(|_| anyhow!("{:?} is not a header name", raw.header))?;
    if RESERVED_HEADERS.contains(&header.as_str()) {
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

fn load_agent(raw: RawAgent, secrets: &HashMap<String, Arc<SecretDef>>) -> anyhow::Result<Agent> {
    check_name(&raw.name)?;
    let token = TokenHash::from_hex(&raw.token_sha256).map_err(|e| anyhow!("token_sha256: {e}"))?;
    let mut granted = Vec::new();
    for name in &raw.secrets {
        let secret = secrets
            .get(name)
            .ok_or_else(|| anyhow!("grants secret {name:?}, which is not defined"))?;
        if granted.iter().any(|s| Arc::ptr_eq(s, secret)) {
            bail!("grants secret {name:?} twice");
        }
        granted.push(secret.clone());
    }
    Ok(Agent {
        name: raw.name,
        token,
        all_access: raw.all_access,
        secrets: granted,
    })
}

fn load_rule(raw: RawRule, agent_names: &[&str]) -> anyhow::Result<Rule> {
    let target = match (raw.host, raw.cidr) {
        (Some(host), None) => {
            Target::Host(HostPattern::parse(&host).map_err(|e| anyhow!("host: {e}"))?)
        }
        (None, Some(cidr)) => Target::Cidr(Cidr::parse(&cidr).map_err(|e| anyhow!("cidr: {e}"))?),
        _ => bail!("give exactly one of host and cidr"),
    };
    if raw
        .ports
        .as_ref()
        .is_some_and(|p| p.is_empty() || p.contains(&0))
    {
        bail!("ports must list at least one port, and not 0; leave it out for every port");
    }
    if let Some(agents) = &raw.agents {
        if agents.is_empty() {
            bail!("agents must not be empty; leave it out for every agent");
        }
        // A misspelt name would make a deny rule apply to nobody.
        if let Some(unknown) = agents.iter().find(|a| !agent_names.contains(&a.as_str())) {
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
fn check_name(name: &str) -> anyhow::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if ok {
        Ok(())
    } else {
        bail!("a name is 1 to 64 letters, digits, \"-\", \"_\" or \".\"")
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
        Config::parse(text, Path::new("/etc/simp"), &|name| {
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
        assert_eq!(c.ca_cert, Path::new("/etc/simp/ca.pem"));
        assert_eq!(c.policy.agent_count(), 0);
    }

    #[test]
    fn full_example() {
        let c = parse(&format!(
            r#"
            [proxy]
            listen = "0.0.0.0:8080"

            [ca]
            cert = "/var/lib/simp/ca.pem"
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
        assert_eq!(c.ca_cert, Path::new("/var/lib/simp/ca.pem"));
        assert_eq!(c.ca_key, Path::new("/etc/simp/keys/ca-key.pem"));
        assert_eq!(c.extra_ca, [Path::new("/etc/simp/lan-ca.pem")]);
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
                "unknown variant",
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
        ] {
            let got = error(text);
            assert!(!got.contains("CANARY"), "{got}");
        }
    }

    #[test]
    fn secret_files_lose_their_trailing_newline() {
        let dir = std::env::temp_dir().join(format!("simp-config-test-{}", std::process::id()));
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
