//! Who may reach what, and which secret goes where.
//!
//! A [`Policy`] is an immutable snapshot. The proxy asks it two questions: may this
//! agent connect to this endpoint ([`Policy::decide`]), and which secrets belong in
//! this request ([`Agent::injections`]). Both are pure functions of the snapshot.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use aws_lc_rs::digest;
use http::Method;
use http::header::{HeaderName, HeaderValue};

use crate::net::{Cidr, Host, HostPattern, canonical, is_local, is_public};
use crate::secret::{Secret, TokenHash};

/// Everything the data plane needs to judge a request.
#[derive(Debug, Default)]
pub struct Policy {
    agents: HashMap<String, Arc<Agent>>,
    rules: Vec<Rule>,
    /// What each rule is called where it is kept; without it, its place in the list.
    numbers: Vec<i64>,
}

/// An agent and what it has been granted.
#[derive(Debug)]
pub struct Agent {
    pub name: String,
    pub token: TokenHash,
    /// May reach any public address.
    pub all_access: bool,
    pub secrets: Vec<Grant>,
    /// When it stops being an agent, in seconds since 1970. Only a clone in a
    /// store has one. It is checked here, each time the agent is looked up, so
    /// that it holds whether or not anything has got round to deleting the agent.
    pub expires: Option<i64>,
}

impl Agent {
    /// Whether its time has passed.
    #[must_use]
    pub fn expired(&self) -> bool {
        self.expires
            .is_some_and(|at| jiff::Timestamp::now().as_second() >= at)
    }

    /// A digest of everything a connection that was sent one of this agent's
    /// secrets depends on: which secrets it holds and for which methods, their
    /// values, and where each is sent. Two snapshots of an agent give the same
    /// digest exactly when none of that changed between them.
    #[must_use]
    pub fn holding(&self) -> [u8; 32] {
        let mut all = digest::Context::new(&digest::SHA256);
        for grant in &self.secrets {
            let secret = &grant.secret;
            let said = format!(
                "{:?}\0{:?}\0{:?}\0{}",
                secret.name, grant.methods, secret.bindings, secret.any_address
            );
            // Each part with its length before it, so that no two lists of
            // grants read as the same bytes.
            all.update(&u64::try_from(said.len()).unwrap_or(u64::MAX).to_le_bytes());
            all.update(said.as_bytes());
            all.update(&secret.value.sha256());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(all.finish().as_ref());
        out
    }
}

/// The use of one secret by one agent.
#[derive(Debug)]
pub struct Grant {
    pub secret: Arc<SecretDef>,
    /// The methods the agent may use it on; `None` is every method. A secret is
    /// injected only where its binding and the grant both allow the method.
    pub methods: Option<Vec<Method>>,
}

impl Grant {
    fn allows(&self, method: &Method) -> bool {
        self.methods.as_ref().is_none_or(|m| m.contains(method))
    }
}

/// A secret and where it is injected.
#[derive(Debug)]
pub struct SecretDef {
    pub name: String,
    pub value: Secret,
    pub bindings: Vec<Binding>,
    /// Whether having it approves an endpoint at a private address. A secret an
    /// administrator defined does. One a user defined approves public addresses
    /// only, and needs a rule for anything else, or a user could reach any
    /// machine on the network by binding a secret to it.
    pub any_address: bool,
}

/// Where one secret applies and how it is written into a request.
#[derive(Debug, Clone)]
pub struct Binding {
    pub host: HostPattern,
    pub port: u16,
    /// Applies to this path and everything below it. `None` is every path.
    pub path_prefix: Option<String>,
    /// `None` is every method.
    pub methods: Option<Vec<Method>>,
    pub header: HeaderName,
    /// The header value is `prefix`, the secret, `suffix`.
    pub prefix: String,
    pub suffix: String,
}

/// A network rule, independent of any secret.
#[derive(Debug, Clone)]
pub struct Rule {
    pub action: Action,
    pub target: Target,
    /// `None` is every port.
    pub ports: Option<Vec<u16>>,
    /// `None` is every agent.
    pub agents: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Debug, Clone)]
pub enum Target {
    Host(HostPattern),
    Cidr(Cidr),
}

/// What to do with a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Refuse. The text is shown to the agent and logged.
    Deny(String),
    /// Relay bytes without reading them.
    Passthrough(Reason),
    /// Terminate TLS and inject.
    Intercept,
}

/// Why a connection was allowed through untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// Index of the allow rule.
    Rule(i64),
    AllAccess,
}

/// One header to set on an upstream request.
#[derive(Debug)]
pub struct Injection<'a> {
    pub secret: &'a SecretDef,
    pub binding: &'a Binding,
}

impl Policy {
    /// Builds a snapshot.
    ///
    /// # Errors
    ///
    /// Returns a message when an agent name repeats, or when two bindings granted to
    /// one agent could write the same header on the same request.
    pub fn new(agents: Vec<Agent>, rules: Vec<Rule>) -> Result<Self, String> {
        let mut map = HashMap::new();
        for agent in agents {
            agent.check_conflicts()?;
            let name = agent.name.clone();
            if map.insert(name.clone(), Arc::new(agent)).is_some() {
                return Err(format!("agent {name:?} is defined twice"));
            }
        }
        Ok(Self {
            agents: map,
            rules,
            numbers: Vec::new(),
        })
    }

    /// The same policy, with its rules called by these numbers in what it says of
    /// them: the ids a store lists and deletes them by.
    #[must_use]
    pub fn numbered(mut self, numbers: Vec<i64>) -> Self {
        self.numbers = numbers;
        self
    }

    fn number(&self, index: usize) -> i64 {
        self.numbers
            .get(index)
            .copied()
            .unwrap_or_else(|| i64::try_from(index + 1).unwrap_or(i64::MAX))
    }

    /// The agent that `name` and `token` identify, if both are right.
    ///
    /// An unknown name still costs one hash comparison, so timing does not tell a
    /// caller which names exist.
    #[must_use]
    pub fn authenticate(&self, name: &str, token: &Secret) -> Option<Arc<Agent>> {
        match self.agents.get(name) {
            // The token is compared first, and whatever the time is.
            Some(agent) if agent.token.matches(token) && !agent.expired() => Some(agent.clone()),
            Some(_) => None,
            None => {
                let _ = TokenHash::ZERO.matches(token);
                None
            }
        }
    }

    /// The agent called `name`, as this snapshot has it. One whose time has
    /// passed is not an agent any more, though the snapshot was made with it.
    #[must_use]
    pub fn agent(&self, name: &str) -> Option<Arc<Agent>> {
        self.agents.get(name).filter(|a| !a.expired()).cloned()
    }

    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Judges a connection from `agent` to `host` at the resolved address `addr`.
    ///
    /// First match wins: an explicit deny; a secret bound to this host and port; an
    /// explicit allow; "all access" to a public address; otherwise deny.
    #[must_use]
    pub fn decide(&self, agent: &Agent, host: &Host, addr: IpAddr, port: u16) -> Decision {
        let applies = |rule: &Rule| rule.applies(&agent.name, host, addr, port);

        if let Some(i) = self
            .rules
            .iter()
            .position(|r| r.action == Action::Deny && applies(r))
        {
            return Decision::Deny(format!("denied by rule {}", self.number(i)));
        }
        // An allow rule for a name is how a private service is opened, so it holds
        // wherever the name resolves, but for this machine and the link it is on:
        // whoever answers for the name chooses the address, and those are never
        // what a name was allowed for. A rule about addresses opens them.
        let local = is_local(addr);
        let allowed = self
            .rules
            .iter()
            .position(|r| r.action == Action::Allow && applies(r) && !(local && r.by_name()));
        match agent.binding_for(host, port) {
            Some(any_address) if any_address || is_public(addr) || allowed.is_some() => {
                return Decision::Intercept;
            }
            Some(_) => {
                return Decision::Deny(format!(
                    "{host} is at a private address: the secret for it is a user's, and no rule allows it"
                ));
            }
            None => {}
        }
        if let Some(i) = allowed {
            return Decision::Passthrough(Reason::Rule(self.number(i)));
        }
        if agent.all_access {
            return if is_public(addr) {
                Decision::Passthrough(Reason::AllAccess)
            } else {
                Decision::Deny(format!(
                    "{host} is at a private address and no rule allows it"
                ))
            };
        }
        Decision::Deny("no secret or rule approves this endpoint".into())
    }

    /// Whether any address could make `decide` approve this endpoint for this agent.
    ///
    /// Asked before a name is looked up. A lookup sends the name to whoever serves
    /// its zone, so an agent that can reach nothing must not be able to cause one.
    /// This can say yes where `decide` will say no; it never says no where `decide`
    /// could say yes.
    #[must_use]
    pub fn could_allow(&self, agent: &Agent, host: &Host, port: u16) -> bool {
        let concerns = |rule: &Rule| {
            rule.ports.as_ref().is_none_or(|p| p.contains(&port))
                && rule
                    .agents
                    .as_ref()
                    .is_none_or(|a| a.iter().any(|n| n == &agent.name))
        };
        // A rule about addresses may match whatever the name resolves to.
        let by_name = |rule: &Rule| match &rule.target {
            Target::Host(HostPattern::Exact(Host::Ip(_))) | Target::Cidr(_) => None,
            Target::Host(pattern) => Some(pattern.matches(host)),
        };
        let mut rules = self.rules.iter().filter(|r| concerns(r));
        if rules
            .clone()
            .any(|r| r.action == Action::Deny && by_name(r) == Some(true))
        {
            return false;
        }
        agent.all_access
            || agent.binding_for(host, port).is_some()
            || rules.any(|r| r.action == Action::Allow && by_name(r) != Some(false))
    }
}

impl Rule {
    /// Whether the rule is about a name and not about addresses.
    fn by_name(&self) -> bool {
        // Every pattern of names, whatever its kind: only an address is not one.
        match &self.target {
            Target::Host(HostPattern::Exact(Host::Ip(_))) | Target::Cidr(_) => false,
            Target::Host(_) => true,
        }
    }

    fn applies(&self, agent: &str, host: &Host, addr: IpAddr, port: u16) -> bool {
        let target = match &self.target {
            // A rule that names an address is about that address, however the agent
            // wrote it (IPv4-mapped, NAT64) and whatever name resolved to it.
            Target::Host(HostPattern::Exact(Host::Ip(ip))) => canonical(*ip) == canonical(addr),
            Target::Host(pattern) => pattern.matches(host),
            Target::Cidr(cidr) if self.action == Action::Deny => cidr.covers(addr),
            Target::Cidr(cidr) => cidr.contains(addr),
        };
        target
            && self.ports.as_ref().is_none_or(|p| p.contains(&port))
            && self
                .agents
                .as_ref()
                .is_none_or(|a| a.iter().any(|n| n == agent))
    }
}

impl Agent {
    /// Whether a secret of this agent is bound to `host:port`, and if so whether one
    /// of them approves the endpoint wherever it is.
    fn binding_for(&self, host: &Host, port: u16) -> Option<bool> {
        self.secrets
            .iter()
            .filter(|g| {
                g.secret
                    .bindings
                    .iter()
                    .any(|b| b.port == port && b.host.matches(host))
            })
            .map(|g| g.secret.any_address)
            .reduce(|a, b| a || b)
    }

    /// The secrets to inject into a request to `host:port` with this method and path.
    #[must_use]
    pub fn injections(
        &self,
        host: &Host,
        port: u16,
        method: &Method,
        path: &str,
    ) -> Vec<Injection<'_>> {
        self.secrets
            .iter()
            .filter(|grant| grant.allows(method))
            .flat_map(|grant| {
                let secret = &grant.secret;
                secret
                    .bindings
                    .iter()
                    .filter(|b| b.matches(host, port, method, path))
                    .map(move |binding| Injection { secret, binding })
            })
            .collect()
    }

    fn check_conflicts(&self) -> Result<(), String> {
        let all: Vec<(&SecretDef, &Binding)> = self
            .secrets
            .iter()
            .flat_map(|g| {
                g.secret
                    .bindings
                    .iter()
                    .map(move |b| (g.secret.as_ref(), b))
            })
            .collect();
        for (i, (sa, a)) in all.iter().enumerate() {
            for (sb, b) in &all[i + 1..] {
                if a.conflicts_with(b) {
                    return Err(format!(
                        "agent {:?}: secrets {:?} and {:?} would both set header {:?} on \
                         requests to {}:{}",
                        self.name, sa.name, sb.name, a.header, a.host, a.port
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Binding {
    fn matches(&self, host: &Host, port: u16, method: &Method, path: &str) -> bool {
        // Never on TRACE, however it is written: the server would echo the secret
        // back in the response body.
        !["TRACE", "TRACK"]
            .iter()
            .any(|m| method.as_str().eq_ignore_ascii_case(m))
            && self.port == port
            && self.host.matches(host)
            && self.methods.as_ref().is_none_or(|m| m.contains(method))
            && self
                .path_prefix
                .as_ref()
                .is_none_or(|prefix| path_is_under(path, prefix))
    }

    /// Whether some request could match both bindings and get the same header from each.
    fn conflicts_with(&self, other: &Self) -> bool {
        // The cheap tests first: this runs for every pair of an agent's bindings.
        // `_` and `-` in a header name are one header to many servers, and to
        // `inject`, which removes the one when it writes the other.
        let same_header = || {
            let plain = |h: &HeaderName| h.as_str().replace('_', "-");
            self.header == other.header || plain(&self.header) == plain(&other.header)
        };
        if self.port != other.port || !same_header() || !self.host.overlaps(&other.host) {
            return false;
        }
        let methods_overlap = match (&self.methods, &other.methods) {
            (Some(a), Some(b)) => a.iter().any(|m| b.contains(m)),
            _ => true,
        };
        methods_overlap
            && match (&self.path_prefix, &other.path_prefix) {
                (Some(a), Some(b)) => path_is_under(a, b) || path_is_under(b, a),
                _ => true,
            }
    }

    /// The header value carrying `secret`, marked sensitive so it is kept out of
    /// HTTP/2 compression tables and out of `Debug` output.
    ///
    /// # Errors
    ///
    /// Fails when the secret holds bytes that cannot go in a header, such as a line
    /// break. The message does not contain the value.
    pub fn header_value(&self, secret: &Secret) -> Result<HeaderValue, &'static str> {
        let value = secret.expose();
        if value.is_empty() || value.iter().any(|b| !(0x20..0x7f).contains(b)) {
            return Err("the secret is empty or contains bytes that are not allowed in a header");
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(
            self.prefix.len() + value.len() + self.suffix.len(),
        ));
        bytes.extend_from_slice(self.prefix.as_bytes());
        bytes.extend_from_slice(value);
        bytes.extend_from_slice(self.suffix.as_bytes());
        let mut header = HeaderValue::from_bytes(&bytes)
            .map_err(|_| "the secret cannot be written as a header value")?;
        header.set_sensitive(true);
        Ok(header)
    }
}

/// Whether `path` is `prefix` or below it, by whole segments: `/v1` covers `/v1` and
/// `/v1/x`, not `/v10`.
///
/// A path with dot segments or an encoded dot or slash never matches, because the
/// upstream server may read it as a different path from the one compared here.
fn path_is_under(path: &str, prefix: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    // Everything a server might read differently from the comparison below: dot
    // segments, an empty segment, path parameters (";"), a backslash, and the encoded
    // forms of ".", "/", "\\", ";" and "%" itself (which would hide a second encoding).
    let inner = path.strip_prefix('/').unwrap_or(path);
    let inner = inner.strip_suffix('/').unwrap_or(inner);
    let tricky = (!inner.is_empty()
        && inner
            .split('/')
            .map(|seg| seg.replace("%20", ""))
            .any(|seg| seg.is_empty() || seg == "." || seg == ".."))
        || path.contains([';', '\\'])
        || ["%2e", "%2f", "%5c", "%3b", "%25"]
            .iter()
            .any(|encoded| lower.contains(encoded));
    if tricky || !plainly_encoded(path) {
        return false;
    }
    let prefix = prefix.strip_suffix('/').unwrap_or(prefix);
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether a path is written so that every server reads the same bytes: printable
/// ASCII, and each `%` the start of an escape for a printable ASCII character or a
/// space (a segment that is dots and spaces is refused where this is called).
///
/// Servers differ on the rest: a second layer of encoding, `%u` escapes, bytes that
/// are not valid UTF-8 or are a long way of writing a dot, characters that fold to
/// a dot or a slash, and the control characters and spaces some of them trim.
fn plainly_encoded(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !(0x21..0x7f).contains(&b) {
            return false;
        }
        if b == b'%' {
            let escape = bytes
                .get(i + 1..i + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok());
            match escape.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                Some(decoded) if (0x20..0x7f).contains(&decoded) => i += 2,
                _ => return false,
            }
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(name: &str, host: &str, port: u16, path: Option<&str>) -> Arc<SecretDef> {
        Arc::new(SecretDef {
            name: name.into(),
            value: Secret::new(b"s3cr3t".to_vec()),
            bindings: vec![Binding {
                host: HostPattern::parse(host).unwrap(),
                port,
                path_prefix: path.map(Into::into),
                methods: None,
                header: HeaderName::from_static("authorization"),
                prefix: "Bearer ".into(),
                suffix: String::new(),
            }],
            any_address: true,
        })
    }

    #[test]
    fn what_an_agent_holds_changes_only_with_its_own_secrets() {
        let one = secret("one", "api.example.com", 443, None);
        let two = secret("two", "other.example.com", 443, None);
        let held = agent("a", false, vec![one.clone()]).holding();
        // The same grants again, and whether it may reach public sites, say the same.
        assert_eq!(held, agent("a", true, vec![one.clone()]).holding());
        assert_eq!(held, agent("b", false, vec![one.clone()]).holding());
        // Another value, another place, another method, one more or one fewer do not.
        let changed = Arc::new(SecretDef {
            name: one.name.clone(),
            value: Secret::new(b"another".to_vec()),
            bindings: one.bindings.clone(),
            any_address: one.any_address,
        });
        let moved = secret("one", "api.example.com", 8443, None);
        let mut narrowed = agent("a", false, vec![one.clone()]);
        narrowed.secrets[0].methods = Some(vec![Method::GET]);
        for other in [
            agent("a", false, vec![changed]),
            agent("a", false, vec![moved]),
            narrowed,
            agent("a", false, vec![one.clone(), two]),
            agent("a", false, vec![]),
        ] {
            assert_ne!(held, other.holding());
        }
        // Nor is one whose time has passed an agent.
        let mut brief = agent("a", false, vec![one]);
        assert!(!brief.expired());
        brief.expires = Some(jiff::Timestamp::now().as_second() - 1);
        assert!(brief.expired());
        brief.expires = Some(jiff::Timestamp::now().as_second() + 60);
        assert!(!brief.expired());
    }

    fn agent(name: &str, all_access: bool, secrets: Vec<Arc<SecretDef>>) -> Agent {
        Agent {
            name: name.into(),
            token: TokenHash::of(&Secret::new(format!("token-{name}").into_bytes())),
            expires: None,
            all_access,
            secrets: secrets
                .into_iter()
                .map(|secret| Grant {
                    secret,
                    methods: None,
                })
                .collect(),
        }
    }

    #[test]
    fn a_users_secret_approves_a_private_address_only_with_a_rule() {
        let mut mine = secret("s", "printer.lan", 443, None);
        Arc::get_mut(&mut mine).unwrap().any_address = false;
        let other = agent("other", false, vec![]);
        let rule = |agents: Option<&[&str]>| Rule {
            action: Action::Allow,
            target: Target::Cidr(Cidr::parse("10.0.0.5/32").unwrap()),
            ports: None,
            agents: agents.map(|a| a.iter().map(|a| (*a).to_string()).collect()),
        };
        let name = Host::parse("printer.lan").unwrap();
        let private: IpAddr = "10.0.0.5".parse().unwrap();
        let elsewhere: IpAddr = "10.0.0.6".parse().unwrap();
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let decide = |rules: Vec<Rule>, addr: IpAddr| {
            let policy = Policy::new(
                vec![
                    agent("bot", false, vec![mine.clone()]),
                    agent("other", false, vec![]),
                ],
                rules,
            )
            .unwrap();
            let bot = policy.agent("bot").unwrap();
            assert!(policy.could_allow(&bot, &name, 443));
            policy.decide(&bot, &name, addr, 443)
        };
        let _ = other;
        // Wherever the name points in public is approved by the secret alone.
        assert_eq!(decide(vec![], public), Decision::Intercept);
        // A private address needs a rule that covers this agent and that address.
        assert!(matches!(decide(vec![], private), Decision::Deny(_)));
        assert!(matches!(
            decide(vec![rule(Some(&["other"]))], private),
            Decision::Deny(_)
        ));
        assert!(matches!(
            decide(vec![rule(None)], elsewhere),
            Decision::Deny(_)
        ));
        assert_eq!(
            decide(vec![rule(Some(&["bot"]))], private),
            Decision::Intercept
        );
        assert_eq!(decide(vec![rule(None)], private), Decision::Intercept);
    }

    #[test]
    fn a_secret_is_used_on_the_methods_the_binding_and_the_grant_both_allow() {
        let host = Host::parse("api.example.com").unwrap();
        let used = |bot: &Agent| -> Vec<Method> {
            [Method::GET, Method::HEAD, Method::POST, Method::DELETE]
                .into_iter()
                .filter(|m| !bot.injections(&host, 443, m, "/").is_empty())
                .collect()
        };
        let all = [Method::GET, Method::HEAD, Method::POST, Method::DELETE];

        // Neither limits: every method.
        let mut bot = agent(
            "bot",
            false,
            vec![secret("s", "api.example.com", 443, None)],
        );
        assert_eq!(used(&bot), all);
        // Only the grant limits.
        bot.secrets[0].methods = Some(vec![Method::GET, Method::POST]);
        assert_eq!(used(&bot), [Method::GET, Method::POST]);

        // Both limit: what they share, and nothing when they share nothing.
        let mut limited = secret("s", "api.example.com", 443, None);
        Arc::get_mut(&mut limited).unwrap().bindings[0].methods =
            Some(vec![Method::POST, Method::DELETE]);
        let mut bot = agent("bot", false, vec![limited]);
        assert_eq!(used(&bot), [Method::POST, Method::DELETE]);
        bot.secrets[0].methods = Some(vec![Method::GET, Method::POST]);
        assert_eq!(used(&bot), [Method::POST]);
        bot.secrets[0].methods = Some(vec![Method::GET, Method::HEAD]);
        assert_eq!(used(&bot), Vec::<Method>::new());
    }

    fn rule(action: Action, target: &str, ports: Option<Vec<u16>>) -> Rule {
        let target = if target.contains('/') {
            Target::Cidr(Cidr::parse(target).unwrap())
        } else {
            Target::Host(HostPattern::parse(target).unwrap())
        };
        Rule {
            action,
            target,
            ports,
            agents: None,
        }
    }

    fn host(s: &str) -> Host {
        Host::parse(s).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const PUBLIC: &str = "93.184.216.34";

    #[test]
    fn authentication_needs_the_right_name_and_token() {
        let policy = Policy::new(
            vec![agent("a", false, vec![]), agent("b", false, vec![])],
            vec![],
        )
        .unwrap();
        let token = |s: &str| Secret::new(s.as_bytes().to_vec());
        assert_eq!(
            policy.authenticate("a", &token("token-a")).unwrap().name,
            "a"
        );
        assert!(policy.authenticate("a", &token("token-b")).is_none());
        assert!(policy.authenticate("a", &token("")).is_none());
        assert!(policy.authenticate("nobody", &token("token-a")).is_none());
        assert!(policy.authenticate("", &token("")).is_none());
    }

    #[test]
    fn a_name_is_looked_up_only_when_something_could_approve_it() {
        let nothing = agent("nothing", false, vec![]);
        let roamer = agent("roamer", true, vec![]);
        let holder = agent(
            "holder",
            false,
            vec![secret("s", "api.example.com", 443, None)],
        );
        let scoped = |action, target, agents: &[&str]| Rule {
            agents: Some(agents.iter().map(|a| (*a).to_string()).collect()),
            ..rule(action, target, Some(vec![443]))
        };
        let could = |rules: Vec<Rule>, a: &Agent, name: &str, port| {
            Policy::new(vec![], rules)
                .unwrap()
                .could_allow(a, &host(name), port)
        };

        assert!(!could(vec![], &nothing, "leak.example.net", 443));
        assert!(could(vec![], &roamer, "leak.example.net", 443));
        assert!(could(vec![], &holder, "api.example.com", 443));
        assert!(!could(vec![], &holder, "api.example.com", 8443));
        assert!(!could(vec![], &holder, "other.example.com", 443));

        // An allow rule by name counts for that name, port and agent only.
        let by_name = || vec![scoped(Action::Allow, "*.example.net", &["nothing"])];
        assert!(could(by_name(), &nothing, "a.example.net", 443));
        assert!(!could(by_name(), &nothing, "a.example.net", 80));
        assert!(!could(by_name(), &nothing, "a.example.org", 443));
        assert!(!could(by_name(), &holder, "a.example.net", 443));

        // A rule about addresses may match whatever the name resolves to.
        let by_address = || vec![rule(Action::Allow, "10.0.0.0/8", None)];
        assert!(could(by_address(), &nothing, "anything.example.net", 443));

        // A deny by name settles it before any lookup; a deny by address cannot.
        let denied = || vec![rule(Action::Deny, "*.example.net", None)];
        assert!(!could(denied(), &roamer, "a.example.net", 443));
        assert!(could(denied(), &roamer, "a.example.org", 443));
        let denied_range = || vec![rule(Action::Deny, "10.0.0.0/8", None)];
        assert!(could(denied_range(), &roamer, "a.example.net", 443));
    }

    #[test]
    fn default_is_deny() {
        let a = agent("a", false, vec![]);
        let policy = Policy::default();
        assert!(matches!(
            policy.decide(&a, &host("example.com"), ip(PUBLIC), 443),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn a_secret_approves_its_endpoint_and_only_that() {
        let a = agent("a", false, vec![secret("s", "api.example.com", 443, None)]);
        let policy = Policy::default();
        assert_eq!(
            policy.decide(&a, &host("api.example.com"), ip(PUBLIC), 443),
            Decision::Intercept
        );
        assert!(matches!(
            policy.decide(&a, &host("api.example.com"), ip(PUBLIC), 8443),
            Decision::Deny(_)
        ));
        assert!(matches!(
            policy.decide(&a, &host("other.example.com"), ip(PUBLIC), 443),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn all_access_reaches_public_addresses_only() {
        let a = agent("a", true, vec![]);
        let policy = Policy::default();
        assert_eq!(
            policy.decide(&a, &host("example.com"), ip(PUBLIC), 443),
            Decision::Passthrough(Reason::AllAccess)
        );
        for private in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00::1",
        ] {
            assert!(
                matches!(
                    policy.decide(&a, &host("example.com"), ip(private), 443),
                    Decision::Deny(_)
                ),
                "all access must not reach {private}"
            );
        }
    }

    #[test]
    fn a_rule_with_a_wildcard_inside_the_name_is_a_rule_for_names() {
        let a = agent("a", false, vec![]);
        let policy = Policy::new(
            vec![],
            vec![
                rule(Action::Allow, "derp*.tailscale.com", Some(vec![443])),
                rule(Action::Deny, "bad*.example.com", None),
                rule(Action::Allow, "*.example.com", None),
            ],
        )
        .unwrap();
        let public = ip("93.184.216.34");
        assert_eq!(
            policy.decide(&a, &host("derp7.tailscale.com"), public, 443),
            Decision::Passthrough(Reason::Rule(1))
        );
        assert!(policy.could_allow(&a, &host("derp7.tailscale.com"), 443));
        for (name, port) in [
            ("derp7.tailscale.com", 80),
            ("login.tailscale.com", 443),
            ("derp7.x.tailscale.com", 443),
        ] {
            assert!(
                matches!(
                    policy.decide(&a, &host(name), public, port),
                    Decision::Deny(_)
                ),
                "{name}:{port}"
            );
            assert!(!policy.could_allow(&a, &host(name), port), "{name}:{port}");
        }
        // Like any rule for a name it holds at a private address, and never at
        // this machine or on its link.
        assert_eq!(
            policy.decide(&a, &host("derp7.tailscale.com"), ip("192.168.1.5"), 443),
            Decision::Passthrough(Reason::Rule(1))
        );
        for local in ["127.0.0.1", "169.254.169.254", "::1"] {
            assert!(matches!(
                policy.decide(&a, &host("derp7.tailscale.com"), ip(local), 443),
                Decision::Deny(_)
            ));
        }
        // A deny written that way beats an allow, before any name is looked up.
        assert!(matches!(
            policy.decide(&a, &host("bad1.example.com"), public, 443),
            Decision::Deny(_)
        ));
        assert!(!policy.could_allow(&a, &host("bad1.example.com"), 443));
        assert!(policy.could_allow(&a, &host("good.example.com"), 443));
    }

    #[test]
    fn allow_rules_open_private_addresses() {
        let a = agent("a", false, vec![]);
        let policy = Policy::new(
            vec![],
            vec![
                rule(Action::Allow, "10.0.0.0/8", Some(vec![22])),
                rule(Action::Allow, "*.lan", None),
            ],
        )
        .unwrap();
        assert_eq!(
            policy.decide(&a, &host("box"), ip("10.1.1.1"), 22),
            Decision::Passthrough(Reason::Rule(1))
        );
        assert!(matches!(
            policy.decide(&a, &host("box"), ip("10.1.1.1"), 23),
            Decision::Deny(_)
        ));
        // A rule for a name opens the name wherever it is.
        for addr in ["93.184.216.34", "192.168.1.5"] {
            assert_eq!(
                policy.decide(&a, &host("nas.lan"), ip(addr), 445),
                Decision::Passthrough(Reason::Rule(2))
            );
        }
        assert!(matches!(
            policy.decide(&a, &host("nas.example"), ip("192.168.1.5"), 445),
            Decision::Deny(_)
        ));
        // But never at this machine or on its link, which only a rule about
        // addresses opens.
        for addr in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                matches!(
                    policy.decide(&a, &host("nas.lan"), ip(addr), 445),
                    Decision::Deny(_)
                ),
                "{addr}"
            );
        }
        let by_address =
            Policy::new(vec![], vec![rule(Action::Allow, "127.0.0.0/8", None)]).unwrap();
        assert_eq!(
            by_address.decide(&a, &host("nas.lan"), ip("127.0.0.1"), 445),
            Decision::Passthrough(Reason::Rule(1))
        );
    }

    #[test]
    fn an_ipv6_range_denies_what_is_written_in_it_and_allows_only_what_is_there() {
        let a = agent("a", true, vec![]);
        // A private IPv4 address, written as the IPv6 address a NAT64 gateway uses.
        let wrapped = ip("64:ff9b::a00:1");
        let public = ip("64:ff9b::808:808");
        let allow = Policy::new(vec![], vec![rule(Action::Allow, "::/0", None)]).unwrap();
        assert!(matches!(
            allow.decide(&a, &host("x.example.com"), wrapped, 443),
            Decision::Deny(_)
        ));
        let deny = Policy::new(vec![], vec![rule(Action::Deny, "::/0", None)]).unwrap();
        assert!(matches!(
            deny.decide(&a, &host("x.example.com"), public, 443),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn deny_beats_everything() {
        let a = agent("a", true, vec![secret("s", "api.example.com", 443, None)]);
        let policy = Policy::new(
            vec![],
            vec![
                rule(Action::Allow, "*.example.com", None),
                rule(Action::Deny, "*.example.com", None),
            ],
        )
        .unwrap();
        assert_eq!(
            policy.decide(&a, &host("api.example.com"), ip(PUBLIC), 443),
            Decision::Deny("denied by rule 2".into())
        );
        let by_address =
            Policy::new(vec![], vec![rule(Action::Deny, "93.184.216.0/24", None)]).unwrap();
        assert!(matches!(
            by_address.decide(&a, &host("api.example.com"), ip(PUBLIC), 443),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn a_rule_naming_an_address_judges_the_address_however_it_is_written() {
        let a = agent("a", true, vec![]);
        let policy = Policy::new(vec![], vec![rule(Action::Deny, "203.0.114.5", None)]).unwrap();
        for (target, addr) in [
            ("203.0.114.5", "203.0.114.5"),
            ("[64:ff9b::cb00:7205]", "64:ff9b::cb00:7205"),
            ("[::ffff:203.0.114.5]", "203.0.114.5"),
            ("some.name.example", "203.0.114.5"),
        ] {
            assert!(
                matches!(
                    policy.decide(&a, &host(target), ip(addr), 443),
                    Decision::Deny(_)
                ),
                "{target}"
            );
        }
        assert!(matches!(
            policy.decide(&a, &host("203.0.114.6"), ip("203.0.114.6"), 443),
            Decision::Passthrough(_)
        ));
    }

    #[test]
    fn a_secret_wins_over_an_allow_rule() {
        let a = agent("a", false, vec![secret("s", "api.example.com", 443, None)]);
        let policy = Policy::new(vec![], vec![rule(Action::Allow, "*.example.com", None)]).unwrap();
        assert_eq!(
            policy.decide(&a, &host("api.example.com"), ip(PUBLIC), 443),
            Decision::Intercept
        );
    }

    #[test]
    fn rules_can_name_agents() {
        let mut r = rule(Action::Allow, "example.com", None);
        r.agents = Some(vec!["a".into()]);
        let policy = Policy::new(vec![], vec![r]).unwrap();
        assert!(matches!(
            policy.decide(
                &agent("a", false, vec![]),
                &host("example.com"),
                ip(PUBLIC),
                443
            ),
            Decision::Passthrough(_)
        ));
        assert!(matches!(
            policy.decide(
                &agent("b", false, vec![]),
                &host("example.com"),
                ip(PUBLIC),
                443
            ),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn injections_follow_host_port_and_path() {
        let a = agent(
            "a",
            false,
            vec![
                secret("v1", "api.example.com", 443, Some("/v1")),
                secret("v2", "api.example.com", 443, Some("/v2/")),
            ],
        );
        let names = |path: &str| -> Vec<String> {
            a.injections(&host("api.example.com"), 443, &Method::GET, path)
                .iter()
                .map(|i| i.secret.name.clone())
                .collect()
        };
        assert_eq!(names("/v1"), ["v1"]);
        assert_eq!(names("/v1/models"), ["v1"]);
        assert_eq!(names("/v2/x"), ["v2"]);
        assert_eq!(names("/v10"), Vec::<String>::new());
        assert_eq!(names("/"), Vec::<String>::new());
        assert_eq!(names("/v1/../v2/x"), Vec::<String>::new());
        assert_eq!(names("/v1/%2e%2e/v2"), Vec::<String>::new());
        assert_eq!(names("/v1/a%2Fb"), Vec::<String>::new());
        // Forms a server might read as a different path from the one compared.
        for tricky in [
            "/v1/..;/v2/x",
            "/v1;x=1/models",
            "/v1/%252e%252e/v2",
            "/v1/a%3Bb",
            "/v1//models",
            "//v1/models",
            "/v1/a\\b",
            // What only some servers decode, fold or trim.
            "/v1/%%32e%%32e/admin",
            "/v1/.%09./admin",
            "/v1/..%00/admin",
            "/v1/..%20/admin",
            "/v1/%20/admin",
            "/v1/%c0%ae%c0%ae/admin",
            "/v1/..%c0%afadmin",
            "/v1/%u002e%u002e/admin",
            "/v1/\u{ff0e}\u{ff0e}/admin",
            "/v1/..\u{ff0f}admin",
            "/v1/%zz/x",
            "/v1/%",
            "/v1/a b",
        ] {
            assert_eq!(names(tricky), Vec::<String>::new(), "{tricky}");
        }
        assert_eq!(names("/v1/"), ["v1"]);
        assert_eq!(names("/v1/a%20b"), ["v1"]);
        assert!(
            a.injections(&host("evil.example.net"), 443, &Method::GET, "/v1")
                .is_empty()
        );
        assert!(
            a.injections(&host("api.example.com"), 8443, &Method::GET, "/v1")
                .is_empty()
        );
    }

    #[test]
    fn method_limits_apply() {
        let mut s = SecretDef {
            name: "s".into(),
            value: Secret::new(b"x".to_vec()),
            bindings: secret("s", "a.com", 443, None).bindings.clone(),
            any_address: true,
        };
        s.bindings[0].methods = Some(vec![Method::GET]);
        let a = agent("a", false, vec![Arc::new(s)]);
        assert_eq!(
            a.injections(&host("a.com"), 443, &Method::GET, "/").len(),
            1
        );
        assert!(
            a.injections(&host("a.com"), 443, &Method::POST, "/")
                .is_empty()
        );
    }

    #[test]
    fn trace_never_gets_a_secret() {
        let a = agent("a", false, vec![secret("s", "a.com", 443, None)]);
        assert_eq!(
            a.injections(&host("a.com"), 443, &Method::GET, "/").len(),
            1
        );
        assert!(
            a.injections(&host("a.com"), 443, &Method::TRACE, "/")
                .is_empty()
        );
    }

    #[test]
    fn conflicting_grants_are_refused() {
        let conflict = agent(
            "a",
            false,
            vec![
                secret("one", "api.example.com", 443, None),
                secret("two", "*.example.com", 443, Some("/v1")),
            ],
        );
        let err = Policy::new(vec![conflict], vec![]).unwrap_err();
        assert!(err.contains("one") && err.contains("two"), "{err}");

        let fine = agent(
            "a",
            false,
            vec![
                secret("one", "api.example.com", 443, Some("/v1")),
                secret("two", "api.example.com", 443, Some("/v2")),
                secret("three", "api.example.com", 8443, None),
            ],
        );
        assert!(Policy::new(vec![fine], vec![]).is_ok());
    }

    #[test]
    fn duplicate_agents_are_refused() {
        let err = Policy::new(
            vec![agent("a", false, vec![]), agent("a", true, vec![])],
            vec![],
        )
        .unwrap_err();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn header_values_are_built_and_marked_sensitive() {
        let s = secret("s", "a.com", 443, None);
        let value = s.bindings[0].header_value(&s.value).unwrap();
        assert_eq!(value.as_bytes(), b"Bearer s3cr3t");
        assert!(value.is_sensitive());
        assert!(!format!("{value:?}").contains("s3cr3t"));
    }

    #[test]
    fn secrets_that_would_break_a_header_are_refused() {
        let s = secret("s", "a.com", 443, None);
        for bad in [
            "",
            "a\r\nX-Evil: 1",
            "a\nb",
            "a\0b",
            "caf\u{e9}",
            "tab\there",
        ] {
            let err = s.bindings[0]
                .header_value(&Secret::new(bad.as_bytes().to_vec()))
                .unwrap_err();
            assert!(!err.contains("Evil"), "the error must not quote the value");
        }
    }
}
