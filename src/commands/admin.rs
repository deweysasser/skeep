//! Commands that manage a running skeep through its API: `status`, `agent`, `secret`,
//! `rule`, `log` and `audit`. They do nothing the API does not offer.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Context, Run, RunFuture};

/// Environment variable that holds an API token, used in place of the token file.
const TOKEN_ENV: &str = "SKEEP_API_TOKEN";

/// How to reach the management API.
#[derive(Debug, Clone, Args)]
pub struct ApiArgs {
    /// Address of the management API.
    #[arg(
        long,
        env = "SKEEP_API",
        default_value = "http://127.0.0.1:3129",
        global = true
    )]
    pub api: String,

    /// File holding an API token. The `SKEEP_API_TOKEN` variable, when set, is used instead.
    #[arg(
        long,
        env = "SKEEP_TOKEN_FILE",
        default_value = "data/admin-token",
        global = true
    )]
    pub token_file: PathBuf,

    /// Print the API's answer as JSON.
    #[arg(long, global = true)]
    pub json: bool,
}

/// Show what the running proxy is and holds.
#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    #[command(flatten)]
    pub api: ApiArgs,
}

/// Show or set the address agents are told to reach the proxy at.
#[derive(Debug, Clone, Args)]
pub struct ProxyAddressArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    /// `host` or `host:port`, as agents reach the proxy. With none, shows it.
    #[arg(conflicts_with = "clear")]
    pub address: Option<String>,
    /// Go back to the address the proxy listens on.
    #[arg(long)]
    pub clear: bool,
}

/// Print a link that opens the web UI already signed in.
#[derive(Debug, Clone, Args)]
pub struct UiArgs {
    #[command(flatten)]
    pub api: ApiArgs,
}

/// Manage agents.
#[derive(Debug, Clone, Args)]
pub struct AgentArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    #[command(subcommand)]
    pub command: AgentCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AgentCommand {
    /// List agents and what each is granted.
    List,
    /// Create an agent and print its token, which is shown once.
    Add {
        name: String,
        /// Let it reach any public address. Without this it follows the default.
        #[arg(long)]
        all_access: bool,
        /// A secret to grant; repeat for more. `NAME:read`, `NAME:write` or `NAME:GET,POST`
        /// limits the methods it is used on. `!` after it (`NAME!`, `NAME:read!`) makes a
        /// grant that stays whatever the agent's owner holds.
        #[arg(long = "secret", value_name = "NAME[:METHODS][!]")]
        secrets: Vec<String>,
    },
    /// Change what an agent is granted. What is not named is kept.
    Set {
        name: String,
        /// Whether it may reach any public address: `yes`, `no`, or `default` to follow
        /// the default set with `rule default`.
        #[arg(long, value_name = "yes|no|default", value_parser = ["yes", "no", "default", "true", "false"])]
        all_access: Option<String>,
        /// The secrets it is to have, replacing the current set; repeat for more.
        /// `NAME:read`, `NAME:write` or `NAME:GET,POST` limits the methods it is used on.
        /// `!` after it (`NAME!`, `NAME:read!`) makes a grant that stays whatever the
        /// agent's owner holds; `agent list` shows such grants the same way.
        #[arg(long = "secret", value_name = "NAME[:METHODS][!]")]
        secrets: Vec<String>,
        /// Take every secret away.
        #[arg(long, conflicts_with = "secrets")]
        no_secrets: bool,
    },
    /// Make a new agent that starts out set up as another is, and print its token,
    /// which is shown once: the same owner, access, grants and rules. It is changed
    /// apart from the original afterwards.
    Copy {
        /// The agent to copy.
        from: String,
        /// The name of the new agent.
        name: String,
    },
    /// Make a clone of an agent and print its token, which is shown once. A clone
    /// has its own name and token; its access, grants and rules are its
    /// template's, now and whenever the template changes.
    Clone {
        /// The agent to clone: the template.
        template: String,
        /// The clone is named TEMPLATE-SUFFIX. Left out, it is given a random one.
        suffix: Option<String>,
        /// Delete the clone after this many seconds.
        #[arg(long, value_name = "SECONDS")]
        expires_in: Option<i64>,
    },
    /// Make a clone an agent in its own right, as if it had been a copy. It keeps
    /// its name and token, takes its template's access, grants and rules as they
    /// are now, and no longer expires or follows the template.
    Detach { name: String },
    /// Replace an agent's token. The old one stops working.
    Token { name: String },
    /// Give an agent to a user, by their id from `user list`, or to `system`.
    Owner { name: String, owner: String },
    /// Delete an agent.
    Rm { name: String },
}

/// Manage provisioner tokens: API tokens for a program that makes an agent for
/// each session. One may make clones of the templates it is given, list and
/// delete those clones and replace their tokens, and nothing else.
#[derive(Debug, Clone, Args)]
pub struct ProvisionerArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    #[command(subcommand)]
    pub command: ProvisionerCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ProvisionerCommand {
    /// List provisioner tokens and the templates each may clone.
    List,
    /// Make a provisioner token and print it, which is done once.
    Add {
        name: String,
        /// An agent it may make clones of; repeat for more.
        #[arg(long = "template", value_name = "AGENT", required = true)]
        templates: Vec<String>,
    },
    /// Replace the templates a provisioner token may clone.
    Set {
        name: String,
        /// An agent it may make clones of; repeat for more.
        #[arg(long = "template", value_name = "AGENT", required = true)]
        templates: Vec<String>,
    },
    /// Delete a provisioner token. The clones it made stay until they expire.
    Rm { name: String },
}

/// Manage secrets. A value can be set and replaced, never read.
#[derive(Debug, Clone, Args)]
pub struct SecretArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    #[command(subcommand)]
    pub command: SecretCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum SecretCommand {
    /// List secrets, where each is injected and who may use it.
    List,
    /// Create a secret, or replace its value or its binding.
    ///
    /// The value is read from standard input unless --value-file or --value-env says
    /// otherwise; it is never taken from the command line. With --host, the binding
    /// is replaced by the one described. With --keep-value, only the binding changes.
    Set {
        name: String,
        /// Host the secret is sent to: `api.example.com`, `*.example.com` or `api*.example.com`.
        #[arg(long, requires = "header")]
        host: Option<String>,
        #[arg(long, default_value_t = 443)]
        port: u16,
        /// Only for this path and below.
        #[arg(long)]
        path: Option<String>,
        /// Only for this method; repeat for more.
        #[arg(long = "method", value_name = "METHOD")]
        methods: Vec<String>,
        /// Header the secret is written into.
        #[arg(long, requires = "host")]
        header: Option<String>,
        /// The header value, with {secret} where the secret goes.
        #[arg(long, default_value = "{secret}")]
        format: String,
        /// Read the value from this file.
        #[arg(long, value_name = "FILE")]
        value_file: Option<PathBuf>,
        /// Read the value from this environment variable.
        #[arg(long, value_name = "VAR", conflicts_with = "value_file")]
        value_env: Option<String>,
        /// Leave the stored value as it is.
        #[arg(long, conflicts_with_all = ["value_file", "value_env"])]
        keep_value: bool,
    },
    /// Say who a system secret is shared with. Whoever it is shared with may grant
    /// it to their own agents. What is not named is kept.
    Share {
        name: String,
        /// Share it with every user, or stop: `yes` or `no`.
        #[arg(long, value_name = "yes|no", value_parser = ["yes", "no"])]
        everyone: Option<String>,
        /// The users it is shared with, replacing the current set, by id from
        /// `user list`; repeat for more.
        #[arg(long = "user", value_name = "ID")]
        users: Vec<String>,
        /// Share it with no named user.
        #[arg(long, conflicts_with = "users")]
        no_users: bool,
        /// The groups it is shared with, replacing the current set; repeat for more.
        #[arg(long = "group", value_name = "GROUP")]
        groups: Vec<String>,
        /// Share it with no group.
        #[arg(long, conflicts_with = "groups")]
        no_groups: bool,
    },
    /// Give a secret to a user, by their id from `user list`, or to `system`.
    /// Only a system secret can be shared.
    Owner { name: String, owner: String },
    /// Delete a secret. Agents granted it lose it.
    Rm { name: String },
}

/// Manage network rules.
#[derive(Debug, Clone, Args)]
pub struct RuleArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    #[command(subcommand)]
    pub command: RuleCommand,
}

/// What to change of a rule.
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct RuleEdit {
    /// The rule's id, from `rule list`.
    pub id: i64,
    /// `allow` or `deny`.
    #[arg(long, value_parser = ["allow", "deny"])]
    pub action: Option<String>,
    /// A host (`intranet.example`, `*.example.com`, `derp*.example.com`) or an address
    /// range (`10.0.0.0/8`).
    #[arg(long, value_name = "TARGET")]
    pub target: Option<String>,
    /// Only these ports, in place of the ones it has; repeat for more.
    #[arg(long = "port", value_name = "PORT", conflicts_with = "any_port")]
    pub ports: Vec<u16>,
    /// Every port.
    #[arg(long)]
    pub any_port: bool,
    /// Only these agents, in place of the ones it names; repeat for more.
    #[arg(long = "agent", value_name = "NAME", conflicts_with = "no_agents")]
    pub agents: Vec<String>,
    /// Name no agent.
    #[arg(long)]
    pub no_agents: bool,
    /// Every agent of these users, in place of the ones it names; repeat for more.
    #[arg(long = "user", value_name = "ID", conflicts_with = "no_users")]
    pub users: Vec<String>,
    /// Name no user.
    #[arg(long)]
    pub no_users: bool,
    /// Every agent of whoever is in these groups, in place of the ones it names; repeat for more.
    #[arg(long = "group", value_name = "GROUP", conflicts_with = "no_groups")]
    pub groups: Vec<String>,
    /// Name no group.
    #[arg(long)]
    pub no_groups: bool,
    /// Let the rule become one for every agent. Without this, a change that
    /// leaves a rule naming no agent, user or group is refused.
    #[arg(long)]
    pub every_agent: bool,
    /// What the rule is for.
    #[arg(long, value_name = "TEXT", conflicts_with = "no_description")]
    pub description: Option<String>,
    /// Take the description away.
    #[arg(long)]
    pub no_description: bool,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RuleCommand {
    /// List rules.
    List,
    /// Add a rule.
    Add {
        /// `allow` or `deny`.
        #[arg(value_parser = ["allow", "deny"])]
        action: String,
        /// A host (`intranet.example`, `*.example.com`, `derp*.example.com`) or an address
        /// range (`10.0.0.0/8`).
        target: String,
        /// Only this port; repeat for more.
        #[arg(long = "port", value_name = "PORT")]
        ports: Vec<u16>,
        /// Only this agent; repeat for more.
        #[arg(long = "agent", value_name = "NAME")]
        agents: Vec<String>,
        /// Every agent of this user, by id from `user list`; repeat for more.
        #[arg(long = "user", value_name = "ID")]
        users: Vec<String>,
        /// Every agent of whoever is in this group; repeat for more.
        #[arg(long = "group", value_name = "GROUP")]
        groups: Vec<String>,
        /// What the rule is for.
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
    },
    /// Change a rule. What is not given stays as it is.
    Edit(RuleEdit),
    /// Delete a rule by its id.
    Rm { id: i64 },
    /// Show or set what an agent may reach when it does not say: `allow` is any public
    /// address, `deny` is approved endpoints only.
    Default {
        #[arg(value_parser = ["allow", "deny"])]
        action: Option<String>,
    },
}

/// Manage the people who sign in. Each is known by the id the provider gives them.
#[derive(Debug, Clone, Args)]
pub struct UserArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    #[command(subcommand)]
    pub command: UserCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum UserCommand {
    /// List everyone who has signed in, with their ids and how they stand.
    List,
    /// Let in someone who is waiting.
    Admit { id: String },
    /// Shut someone out. Their agents go on working until they are deleted.
    ShutOut { id: String },
    /// Say whether someone may define network access for their own agents.
    Network {
        id: String,
        #[arg(value_parser = ["yes", "no"])]
        allowed: String,
    },
    /// Forget the groups someone had at their last sign-in.
    ClearGroups { id: String },
    /// Delete someone, with their agents, secrets and rules.
    Rm { id: String },
}

/// Show what the proxy has just done, newest first.
#[derive(Debug, Clone, Args)]
pub struct LogArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    /// How many events to show.
    #[arg(short = 'n', long, default_value_t = 30)]
    pub count: u32,
}

/// Show management changes, newest first.
#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    #[command(flatten)]
    pub api: ApiArgs,
    /// How many changes to show.
    #[arg(short = 'n', long, default_value_t = 30)]
    pub count: u32,
}

impl ApiArgs {
    fn token(&self) -> anyhow::Result<Zeroizing<String>> {
        if let Ok(token) = std::env::var(TOKEN_ENV) {
            return Ok(Zeroizing::new(token.trim().to_string()));
        }
        let text = std::fs::read_to_string(&self.token_file).with_context(|| {
            format!(
                "cannot read the API token from {} (set --token-file or {TOKEN_ENV})",
                self.token_file.display()
            )
        })?;
        Ok(Zeroizing::new(text.trim().to_string()))
    }

    /// A path for one named thing. The name is checked here as the server checks it,
    /// so that nothing in it can turn the path into a different one.
    fn named(kind: &str, name: &str) -> anyhow::Result<String> {
        crate::config::check_name(name)?;
        Ok(format!("{kind}/{name}"))
    }

    /// A path for one user. An id is whatever the provider made it, so every byte
    /// that could mean something in a path is escaped.
    fn user(id: &str) -> String {
        use std::fmt::Write as _;
        let mut path = String::from("users/");
        for byte in id.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                path.push(char::from(byte));
            } else {
                let _ = write!(path, "%{byte:02X}");
            }
        }
        path
    }

    /// Sends one request and returns the answer, or the API's own error message.
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<Value> {
        let token = self.token()?;
        // Never through a proxy: the environment may well name skeep itself as one.
        let client = reqwest::Client::builder()
            .no_proxy()
            // The token, and a secret's value, go to the address given and nowhere
            // that address points.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        let url = format!("{}/api/v1/{path}", self.api.trim_end_matches('/'));
        let mut request = client.request(method, &url).bearer_auth(token.as_str());
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&body)?);
        }
        let response = request
            .send()
            .await
            .map_err(|e| anyhow!("cannot reach the API at {}: {}", self.api, e.without_url()))?;
        let status = response.status();
        let answer: Option<Value> = serde_json::from_slice(&response.bytes().await?).ok();
        if status.is_success() {
            // Anything can answer 200 on a port. Only skeep's API answers in JSON.
            answer.ok_or_else(|| anyhow!("{} did not answer as the skeep API does", self.api))
        } else {
            let answer = answer.unwrap_or(Value::Null);
            bail!(
                "{}",
                answer["error"]
                    .as_str()
                    .map_or_else(|| format!("the API answered {status}"), str::to_string)
            )
        }
    }
}

/// Writes `answer` as JSON when asked to, otherwise as `plain` renders it.
fn show(
    ctx: &Context,
    api: &ApiArgs,
    answer: &Value,
    plain: impl FnOnce(&mut dyn Write, &Value) -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let mut out = ctx.stdout.clone();
    if api.json {
        writeln!(out, "{}", serde_json::to_string_pretty(answer)?)?;
    } else {
        plain(&mut out, answer)?;
    }
    Ok(())
}

/// Writes rows as aligned columns.
fn table(out: &mut dyn Write, head: &[&str], rows: &[Vec<String>]) -> std::io::Result<()> {
    if rows.is_empty() {
        return writeln!(out, "(none)");
    }
    let mut widths: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |out: &mut dyn Write, cells: &mut dyn Iterator<Item = &str>| {
        let text: Vec<String> = cells
            .zip(&widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect();
        writeln!(out, "{}", text.join("  ").trim_end())
    };
    line(out, &mut head.iter().copied())?;
    for row in rows {
        line(out, &mut row.iter().map(String::as_str))?;
    }
    Ok(())
}

fn text(value: &Value) -> String {
    match value {
        // Some of this text began with an agent. Nothing in it may drive the terminal.
        Value::String(s) => s
            .chars()
            .flat_map(|c| {
                let escaped = c.is_control().then(|| c.escape_default());
                escaped
                    .into_iter()
                    .flatten()
                    .chain((!c.is_control()).then_some(c))
            })
            .collect(),
        Value::Null => String::new(),
        Value::Array(items) => items.iter().map(text).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    }
}

fn rows(answer: &Value, row: impl Fn(&Value) -> Vec<String>) -> Vec<Vec<String>> {
    answer
        .as_array()
        .map_or_else(Vec::new, |items| items.iter().map(row).collect())
}

/// Prints a new agent's token and how to use it. This is where a token is meant to be shown.
fn credentials(out: &mut dyn Write, api: &ApiArgs, c: &Value) -> std::io::Result<()> {
    let (name, token, proxy) = (text(&c["name"]), text(&c["token"]), text(&c["proxy"]));
    let with_login = proxy.replacen("http://", &format!("http://{name}:{token}@"), 1);
    let ca = format!("{}{}", api.api.trim_end_matches('/'), text(&c["ca"]));
    writeln!(out, "agent:  {name}")?;
    writeln!(out, "token:  {token}   (shown once, stored nowhere)")?;
    writeln!(out, "proxy:  {proxy}")?;
    writeln!(out, "\ntry it, with a site this agent may reach:")?;
    writeln!(out, "  curl --proxy '{with_login}' https://example.com/")?;
    writeln!(
        out,
        "\nwhere skeep adds a secret it answers with its own certificate, so a program must trust\n\
         skeep's CA as well as the usual ones. One file with both, then its use:"
    )?;
    writeln!(
        out,
        "  curl -fsS {ca} -o skeep-ca.pem && \\\n    \
         cat /etc/ssl/certs/ca-certificates.crt skeep-ca.pem > skeep-ca-bundle.pem"
    )?;
    writeln!(
        out,
        "(that address is the one this command used for the API; from the agent's machine use\n \
         the name it reaches skeep by, or copy ca.pem there)"
    )?;
    writeln!(
        out,
        "  HTTPS_PROXY='{with_login}' SSL_CERT_FILE=skeep-ca-bundle.pem <program>"
    )?;
    if proxy.contains("//0.0.0.0:") || proxy.contains("//[::]:") {
        writeln!(
            out,
            "\nthat proxy address is where it listens, not a name to reach it by;\n\
             set one with: skeep proxy-address HOST[:PORT]"
        )?;
    }
    Ok(())
}

/// An owner as shown: a user's id, or `system`.
fn owner(value: &Value) -> String {
    if value.is_null() {
        "system".into()
    } else {
        text(value)
    }
}

/// The body that gives something to `owner`, where `system` is no user.
fn owned_by(owner: &str) -> Value {
    if owner == "system" {
        json!({ "owner": null })
    } else {
        json!({ "owner": owner })
    }
}

/// Who a secret is shared with, in words.
fn shared_with(secret: &Value) -> String {
    let list = |key: &str, what: &str| {
        secret[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| format!("{what}{}", text(v)))
            .collect::<Vec<_>>()
    };
    let mut with = Vec::new();
    if secret["shared"] == json!(true) {
        with.push("everyone".to_string());
    }
    with.extend(list("users", ""));
    with.extend(list("groups", "group "));
    with.join(", ")
}

/// Prints the rules as a table.
fn list_rules(out: &mut dyn Write, rules: &Value) -> std::io::Result<()> {
    let or = |v: &Value, all: &str| {
        if v.is_null() {
            all.to_string()
        } else {
            text(v)
        }
    };
    let rows = rows(rules, |r| {
        vec![
            text(&r["id"]),
            text(&r["action"]),
            format!("{}{}", text(&r["host"]), text(&r["cidr"])),
            or(&r["ports"], "any"),
            rule_scope(r),
            text(&r["description"]),
        ]
    });
    table(
        out,
        &["ID", "ACTION", "TARGET", "PORTS", "FOR", "DESCRIPTION"],
        &rows,
    )
}

/// The field a rule's target goes in: an address or a range is a cidr rule,
/// anything else is a host name.
fn target_key(target: &str) -> &'static str {
    if target.contains('/') || target.parse::<std::net::IpAddr>().is_ok() {
        "cidr"
    } else {
        "host"
    }
}

impl RuleEdit {
    /// Makes a rule as the API listed it into the rule to put in its place. Says
    /// no, having changed it all the same, when that would make a rule that named
    /// someone into one that names no one, which is a rule for every agent, and
    /// `--every-agent` was not given: taking the last name off must be meant.
    #[must_use]
    fn apply(&self, rule: &mut Value) -> bool {
        let named = |r: &Value| {
            ["agents", "users", "groups"]
                .iter()
                .any(|k| !r[*k].is_null())
        };
        let was_named = named(rule);
        self.change(rule);
        self.every_agent || !was_named || named(rule)
    }

    fn change(&self, rule: &mut Value) {
        let Some(fields) = rule.as_object_mut() else {
            return;
        };
        // What the list adds to a rule and the API does not take back.
        for shown in ["id", "owner", "mine"] {
            fields.remove(shown);
        }
        if let Some(action) = &self.action {
            fields.insert("action".into(), json!(action));
        }
        if let Some(target) = &self.target {
            fields.remove("host");
            fields.remove("cidr");
            fields.insert(target_key(target).into(), json!(target));
        }
        let mut list = |key: &str, none: bool, given: Value, empty: bool| {
            if none {
                fields.remove(key);
            } else if !empty {
                fields.insert(key.into(), given);
            }
        };
        list(
            "ports",
            self.any_port,
            json!(self.ports),
            self.ports.is_empty(),
        );
        list(
            "agents",
            self.no_agents,
            json!(self.agents),
            self.agents.is_empty(),
        );
        list(
            "users",
            self.no_users,
            json!(self.users),
            self.users.is_empty(),
        );
        list(
            "groups",
            self.no_groups,
            json!(self.groups),
            self.groups.is_empty(),
        );
        list(
            "description",
            self.no_description,
            json!(self.description),
            self.description.is_none(),
        );
    }
}

/// Whom a rule is for, in words.
fn rule_scope(rule: &Value) -> String {
    let list = |key: &str, what: &str| {
        rule[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| format!("{what}{}", text(v)))
            .collect::<Vec<_>>()
    };
    let mut scope = list("agents", "");
    scope.extend(list("users", "agents of "));
    scope.extend(list("groups", "agents of group "));
    if scope.is_empty() {
        "every agent".into()
    } else {
        scope.join(", ")
    }
}

fn describe_binding(b: &Value) -> String {
    let methods = text(&b["methods"]);
    format!(
        "{}{}:{}{} -> {}: {}",
        if methods.is_empty() {
            String::new()
        } else {
            format!("{methods} ")
        },
        text(&b["host"]),
        text(&b["port"]),
        text(&b["path"]),
        text(&b["header"]),
        text(&b["format"]),
    )
}

impl StatusArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        let answer = self.api.call(reqwest::Method::GET, "status", None).await?;
        show(ctx, &self.api, &answer, |out, s| {
            writeln!(out, "version:  {}", text(&s["version"]))?;
            writeln!(out, "proxy:    {}", text(&s["proxy"]))?;
            writeln!(
                out,
                "ca:       {}{}",
                self.api.api.trim_end_matches('/'),
                text(&s["ca"])
            )?;
            writeln!(
                out,
                "holds:    {} agents, {} secrets, {} rules",
                s["agents"], s["secrets"], s["rules"]
            )
        })
    }
}

impl ProxyAddressArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        use reqwest::Method;
        let set = if self.clear {
            Some("")
        } else {
            self.address.as_deref()
        };
        let answer = match set {
            Some(address) => {
                let body = json!({ "proxy_address": address });
                self.api.call(Method::PUT, "settings", Some(body)).await?
            }
            None => self.api.call(Method::GET, "settings", None).await?,
        };
        show(ctx, &self.api, &answer, |out, s| {
            writeln!(out, "agents use:  {}", text(&s["proxy"]))?;
            writeln!(out, "listens on:  {}", text(&s["listens"]))
        })
    }
}

impl ProvisionerArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        use reqwest::Method;
        let api = &self.api;
        match &self.command {
            ProvisionerCommand::List => {
                let answer = api.call(Method::GET, "provisioners", None).await?;
                show(ctx, api, &answer, |out, p| {
                    let rows = rows(p, |p| vec![text(&p["name"]), text(&p["templates"])]);
                    table(out, &["PROVISIONER", "TEMPLATES"], &rows)
                })
            }
            ProvisionerCommand::Add { name, templates } => {
                let body = json!({ "name": name, "templates": templates });
                let answer = api.call(Method::POST, "provisioners", Some(body)).await?;
                // This is where a provisioner token is meant to be shown.
                show(ctx, api, &answer, |out, p| {
                    writeln!(out, "provisioner: {}", text(&p["name"]))?;
                    writeln!(out, "templates:   {}", text(&p["templates"]))?;
                    writeln!(out, "token:       {}", text(&p["token"]))?;
                    writeln!(out, "\nIt is shown this once and not stored.")
                })
            }
            ProvisionerCommand::Set { name, templates } => {
                let path = ApiArgs::named("provisioners", name)?;
                let body = json!({ "templates": templates });
                let answer = api.call(Method::PUT, &path, Some(body)).await?;
                show(ctx, api, &answer, |out, _| writeln!(out, "updated {name}"))
            }
            ProvisionerCommand::Rm { name } => {
                let path = ApiArgs::named("provisioners", name)?;
                let answer = api.call(Method::DELETE, &path, None).await?;
                show(ctx, api, &answer, |out, _| writeln!(out, "deleted {name}"))
            }
        }
    }
}

/// One agent as `agent list` shows it.
fn agent_row(a: &Value) -> Vec<String> {
    let if_any = |field: &Value| field.as_str().map_or_else(String::new, |_| text(field));
    vec![
        text(&a["name"]),
        owner(&a["owner"]),
        text(&a["access"]),
        text(&a["secrets"]),
        if_any(&a["template"]),
        if_any(&a["expires"]),
    ]
}

/// A body with the parts that were not given left out, not sent as null.
fn given(mut body: Value) -> Value {
    if let Some(fields) = body.as_object_mut() {
        fields.retain(|_, value| !value.is_null());
    }
    body
}

impl AgentArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        use reqwest::Method;
        let api = &self.api;
        match &self.command {
            AgentCommand::List => {
                let answer = api.call(Method::GET, "agents", None).await?;
                show(ctx, api, &answer, |out, a| {
                    let rows = rows(a, agent_row);
                    table(
                        out,
                        &[
                            "AGENT",
                            "OWNER",
                            "ALL-ACCESS",
                            "SECRETS",
                            "CLONE-OF",
                            "EXPIRES",
                        ],
                        &rows,
                    )
                })
            }
            AgentCommand::Add {
                name,
                all_access,
                secrets,
            } => {
                let mut body = json!({ "name": name, "secrets": secrets });
                if *all_access {
                    body["access"] = json!("yes");
                }
                let answer = api.call(Method::POST, "agents", Some(body)).await?;
                show(ctx, api, &answer, |out, c| credentials(out, api, c))
            }
            AgentCommand::Set {
                name,
                all_access,
                secrets,
                no_secrets,
            } => {
                let mut body = serde_json::Map::new();
                if let Some(all_access) = all_access {
                    let value = match all_access.as_str() {
                        "true" => "yes",
                        "false" => "no",
                        other => other,
                    };
                    body.insert("access".into(), json!(value));
                }
                if *no_secrets || !secrets.is_empty() {
                    body.insert("secrets".into(), json!(secrets));
                }
                if body.is_empty() {
                    bail!("nothing to change: give --all-access, --secret or --no-secrets");
                }
                let path = ApiArgs::named("agents", name)?;
                let answer = api.call(Method::PUT, &path, Some(body.into())).await?;
                show(ctx, api, &answer, |out, _| writeln!(out, "updated {name}"))
            }
            AgentCommand::Copy { from, name } => {
                let path = format!("{}/copy", ApiArgs::named("agents", from)?);
                let body = json!({ "name": name });
                let answer = api.call(Method::POST, &path, Some(body)).await?;
                show(ctx, api, &answer, |out, c| credentials(out, api, c))
            }
            AgentCommand::Clone {
                template,
                suffix,
                expires_in,
            } => {
                let path = format!("{}/clones", ApiArgs::named("agents", template)?);
                let body = given(json!({ "suffix": suffix, "expires_in": expires_in }));
                let answer = api.call(Method::POST, &path, Some(body)).await?;
                show(ctx, api, &answer, |out, c| credentials(out, api, c))
            }
            AgentCommand::Detach { name } => {
                let path = format!("{}/detach", ApiArgs::named("agents", name)?);
                let answer = api.call(Method::POST, &path, None).await?;
                show(ctx, api, &answer, |out, _| writeln!(out, "detached {name}"))
            }
            AgentCommand::Token { name } => {
                let path = format!("{}/token", ApiArgs::named("agents", name)?);
                let answer = api.call(Method::POST, &path, None).await?;
                show(ctx, api, &answer, |out, c| credentials(out, api, c))
            }
            AgentCommand::Owner { name, owner } => {
                let path = format!("{}/owner", ApiArgs::named("agents", name)?);
                let answer = api.call(Method::PUT, &path, Some(owned_by(owner))).await?;
                show(ctx, api, &answer, |out, _| {
                    writeln!(out, "{name} now belongs to {owner}")
                })
            }
            AgentCommand::Rm { name } => {
                let answer = api
                    .call(Method::DELETE, &ApiArgs::named("agents", name)?, None)
                    .await?;
                show(ctx, api, &answer, |out, _| writeln!(out, "deleted {name}"))
            }
        }
    }
}

/// Reads a secret value from where the flags say, without its final line break.
fn read_value(file: Option<&PathBuf>, env: Option<&String>) -> anyhow::Result<Zeroizing<String>> {
    let raw = if let Some(path) = file {
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?
    } else if let Some(var) = env {
        std::env::var(var).map_err(|_| anyhow!("environment variable {var:?} is not set"))?
    } else {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            bail!(
                "the value is read from standard input, which is a terminal; pipe it in, or \
                 use --value-file or --value-env (or --keep-value to change only the binding)"
            );
        }
        std::io::read_to_string(stdin).context("cannot read the value from standard input")?
    };
    let raw = Zeroizing::new(raw);
    let value = raw.trim_end_matches(['\n', '\r']);
    if value.is_empty() {
        bail!("the value is empty");
    }
    Ok(Zeroizing::new(value.to_string()))
}

impl SecretArgs {
    /// Changes who a system secret is shared with.
    async fn share(
        &self,
        ctx: &Context,
        name: &str,
        body: serde_json::Map<String, Value>,
    ) -> anyhow::Result<()> {
        if body.is_empty() {
            bail!("nothing to change: give --everyone, --user, --group, --no-users or --no-groups");
        }
        let path = format!("{}/sharing", ApiArgs::named("secrets", name)?);
        let answer = self
            .api
            .call(reqwest::Method::PUT, &path, Some(body.into()))
            .await?;
        show(ctx, &self.api, &answer, |out, _| {
            writeln!(out, "updated {name}")
        })
    }

    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        use reqwest::Method;
        let api = &self.api;
        match &self.command {
            SecretCommand::List => {
                let answer = api.call(Method::GET, "secrets", None).await?;
                show(ctx, api, &answer, |out, s| {
                    let rows = rows(s, |s| {
                        let bindings: Vec<String> = s["bindings"]
                            .as_array()
                            .map_or_else(Vec::new, |b| b.iter().map(describe_binding).collect());
                        vec![
                            text(&s["name"]),
                            owner(&s["owner"]),
                            shared_with(s),
                            bindings.join("; "),
                            text(&s["agents"]),
                        ]
                    });
                    let head = [
                        "SECRET",
                        "OWNER",
                        "SHARED WITH",
                        "INJECTED INTO",
                        "GRANTED TO",
                    ];
                    table(out, &head, &rows)
                })
            }
            SecretCommand::Set {
                name,
                host,
                port,
                path,
                methods,
                header,
                format,
                value_file,
                value_env,
                keep_value,
            } => {
                let mut body = serde_json::Map::new();
                if let (Some(host), Some(header)) = (host, header) {
                    let mut binding = json!({
                        "host": host, "port": port, "header": header, "format": format,
                    });
                    if let Some(path) = path {
                        binding["path"] = json!(path);
                    }
                    if !methods.is_empty() {
                        binding["methods"] = json!(methods);
                    }
                    body.insert("bindings".into(), json!([binding]));
                }
                if !keep_value {
                    let value = read_value(value_file.as_ref(), value_env.as_ref())?;
                    body.insert("value".into(), json!(value.as_str()));
                }
                if body.is_empty() {
                    bail!("nothing to change: give a value, or --host and --header");
                }
                let url = ApiArgs::named("secrets", name)?;
                let answer = api.call(Method::PUT, &url, Some(body.into())).await?;
                show(ctx, api, &answer, |out, _| writeln!(out, "saved {name}"))
            }
            SecretCommand::Share {
                name,
                everyone,
                users,
                no_users,
                groups,
                no_groups,
            } => {
                let mut body = serde_json::Map::new();
                if let Some(everyone) = everyone {
                    body.insert("shared".into(), json!(everyone == "yes"));
                }
                if *no_users || !users.is_empty() {
                    body.insert("users".into(), json!(users));
                }
                if *no_groups || !groups.is_empty() {
                    body.insert("groups".into(), json!(groups));
                }
                self.share(ctx, name, body).await
            }
            SecretCommand::Owner { name, owner } => {
                let path = format!("{}/owner", ApiArgs::named("secrets", name)?);
                let answer = api.call(Method::PUT, &path, Some(owned_by(owner))).await?;
                show(ctx, api, &answer, |out, _| {
                    writeln!(out, "{name} now belongs to {owner}")
                })
            }
            SecretCommand::Rm { name } => {
                let answer = api
                    .call(Method::DELETE, &ApiArgs::named("secrets", name)?, None)
                    .await?;
                show(ctx, api, &answer, |out, _| writeln!(out, "deleted {name}"))
            }
        }
    }
}

impl RuleArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        use reqwest::Method;
        let api = &self.api;
        match &self.command {
            RuleCommand::List => {
                let answer = api.call(Method::GET, "rules", None).await?;
                show(ctx, api, &answer, list_rules)
            }
            RuleCommand::Add {
                action,
                target,
                ports,
                agents,
                users,
                groups,
                description,
            } => {
                let mut rule = json!({ "action": action });
                rule[target_key(target)] = json!(target);
                if let Some(description) = description {
                    rule["description"] = json!(description);
                }
                if !ports.is_empty() {
                    rule["ports"] = json!(ports);
                }
                if !agents.is_empty() {
                    rule["agents"] = json!(agents);
                }
                if !users.is_empty() {
                    rule["users"] = json!(users);
                }
                if !groups.is_empty() {
                    rule["groups"] = json!(groups);
                }
                let answer = api.call(Method::POST, "rules", Some(rule)).await?;
                show(ctx, api, &answer, |out, r| {
                    writeln!(out, "added rule {}", r["id"])
                })
            }
            RuleCommand::Edit(edit) => {
                let all = api.call(Method::GET, "rules", None).await?;
                let mut rule = all
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|r| r["id"] == json!(edit.id))
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("there is no rule {}", edit.id))?;
                if !edit.apply(&mut rule) {
                    anyhow::bail!(
                        "that would leave rule {} for every agent; say --every-agent if that is meant",
                        edit.id
                    );
                }
                let path = format!("rules/{}", edit.id);
                let answer = api.call(Method::PUT, &path, Some(rule)).await?;
                show(ctx, api, &answer, |out, r| {
                    writeln!(out, "changed rule {}", r["id"])
                })
            }
            RuleCommand::Default { action } => {
                let answer = match action {
                    Some(action) => {
                        let body = json!({ "default_access": action == "allow" });
                        api.call(Method::PUT, "settings", Some(body)).await?
                    }
                    None => api.call(Method::GET, "settings", None).await?,
                };
                show(ctx, api, &answer, |out, s| {
                    let what = if s["default_access"] == json!(true) {
                        "allow: any public address"
                    } else {
                        "deny: approved endpoints only"
                    };
                    writeln!(out, "default access: {what}")
                })
            }
            RuleCommand::Rm { id } => {
                let answer = api
                    .call(Method::DELETE, &format!("rules/{id}"), None)
                    .await?;
                show(ctx, api, &answer, |out, _| {
                    writeln!(out, "deleted rule {id}")
                })
            }
        }
    }
}

impl UserArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        use reqwest::Method;
        let api = &self.api;
        let (method, path, body, done) = match &self.command {
            UserCommand::List => {
                let answer = api.call(Method::GET, "users", None).await?;
                return show(ctx, api, &answer, |out, u| {
                    let yes = |v: &Value| if *v == json!(true) { "yes" } else { "no" }.to_string();
                    let rows = rows(u, |u| {
                        vec![
                            text(&u["id"]),
                            text(&u["label"]),
                            text(&u["name"]),
                            yes(&u["admitted"]),
                            yes(&u["rules"]),
                            text(&u["groups"]),
                            text(&u["agents"]),
                            text(&u["secrets"]),
                        ]
                    });
                    let head = [
                        "ID", "ADDRESS", "NAME", "ADMITTED", "NETWORK", "GROUPS", "AGENTS",
                        "SECRETS",
                    ];
                    table(out, &head, &rows)
                });
            }
            UserCommand::Admit { id } => {
                let body = json!({ "admitted": true });
                (
                    Method::PUT,
                    ApiArgs::user(id),
                    Some(body),
                    format!("admitted {id}"),
                )
            }
            UserCommand::ShutOut { id } => {
                let body = json!({ "admitted": false });
                (
                    Method::PUT,
                    ApiArgs::user(id),
                    Some(body),
                    format!("shut out {id}"),
                )
            }
            UserCommand::Network { id, allowed } => {
                let body = json!({ "rules": allowed == "yes" });
                let done = format!("{id} may define network access: {allowed}");
                (Method::PUT, ApiArgs::user(id), Some(body), done)
            }
            UserCommand::ClearGroups { id } => {
                let path = format!("{}/groups", ApiArgs::user(id));
                (
                    Method::DELETE,
                    path,
                    None,
                    format!("cleared the groups of {id}"),
                )
            }
            UserCommand::Rm { id } => (
                Method::DELETE,
                ApiArgs::user(id),
                None,
                format!("deleted {id}"),
            ),
        };
        let answer = api.call(method, &path, body).await?;
        show(ctx, api, &answer, |out, _| writeln!(out, "{done}"))
    }
}

impl LogArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        let path = format!("activity?limit={}", self.count);
        let answer = self.api.call(reqwest::Method::GET, &path, None).await?;
        show(ctx, &self.api, &answer, |out, events| {
            let rows = rows(events, |e| {
                vec![
                    text(&e["time"]),
                    text(&e["agent"]),
                    format!("{}:{}", text(&e["host"]), text(&e["port"])),
                    text(&e["decision"]),
                    text(&e["detail"]),
                ]
            });
            table(
                out,
                &["TIME", "AGENT", "DESTINATION", "DECISION", "DETAIL"],
                &rows,
            )
        })
    }
}

impl UiArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        // Ask first, so that a link is only printed for a token that works.
        self.api.call(reqwest::Method::GET, "status", None).await?;
        let token = self.api.token()?;
        anyhow::ensure!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "the API token has characters that cannot go in a link"
        );
        // After the '#', so the browser keeps it and never sends it to a server. The
        // page takes it from there and removes it from the address.
        let link = Zeroizing::new(format!(
            "{}/#token={}",
            self.api.api.trim_end_matches('/'),
            token.as_str()
        ));
        let mut out = ctx.stdout.clone();
        writeln!(out, "{}", link.as_str())?;
        Ok(())
    }
}

impl AuditArgs {
    async fn go(&self, ctx: &Context) -> anyhow::Result<()> {
        // The API gives at most 1000 changes at a time; ask again, for the ones
        // before the last seen, until there are as many as were asked for.
        let mut all: Vec<Value> = Vec::new();
        let wanted = self.count as usize;
        while all.len() < wanted {
            let page = (wanted - all.len()).min(1000);
            let before = all
                .last()
                .and_then(|c| c["id"].as_i64())
                .map_or(String::new(), |id| format!("&before={id}"));
            let path = format!("audit?limit={page}{before}");
            let answer = self.api.call(reqwest::Method::GET, &path, None).await?;
            let Value::Array(changes) = answer else {
                bail!("{} did not answer as the skeep API does", self.api.api);
            };
            let last = changes.len() < page;
            all.extend(changes);
            if last {
                break;
            }
        }
        let answer = Value::Array(all);
        show(ctx, &self.api, &answer, |out, changes| {
            let rows = rows(changes, |c| {
                vec![
                    text(&c["time"]),
                    text(&c["actor"]),
                    text(&c["action"]),
                    text(&c["target"]),
                    text(&c["detail"]),
                ]
            });
            table(out, &["TIME", "WHO", "ACTION", "TARGET", "DETAIL"], &rows)
        })
    }
}

macro_rules! runs {
    ($($args:ty => $name:literal),* $(,)?) => {$(
        impl Run for $args {
            fn name(&self) -> &'static str {
                $name
            }

            fn run<'a>(&'a self, ctx: &'a Context) -> RunFuture<'a> {
                Box::pin(self.go(ctx))
            }
        }
    )*};
}

runs! {
    StatusArgs => "status",
    ProxyAddressArgs => "proxy-address",
    UiArgs => "ui",
    AgentArgs => "agent",
    ProvisionerArgs => "provisioner",
    SecretArgs => "secret",
    RuleArgs => "rule",
    UserArgs => "user",
    LogArgs => "log",
    AuditArgs => "audit",
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        edit: RuleEdit,
    }

    fn edit(flags: &[&str]) -> RuleEdit {
        let mut line = vec!["x", "7"];
        line.extend(flags);
        Line::parse_from(line).edit
    }

    /// A rule as `GET rules` lists it, with every part set.
    fn listed() -> Value {
        json!({
            "id": 7, "owner": null, "mine": true,
            "action": "allow", "host": "a.example", "ports": [443, 8443],
            "agents": ["bot"], "users": ["u-1"], "groups": ["staff"], "description": "why",
        })
    }

    #[test]
    fn the_clone_copy_and_provisioner_commands_read_their_arguments() {
        #[derive(Parser)]
        struct Agents {
            #[command(subcommand)]
            command: AgentCommand,
        }
        #[derive(Parser)]
        struct Provisioners {
            #[command(subcommand)]
            command: ProvisionerCommand,
        }
        let agent = |line: &[&str]| Agents::try_parse_from(line).map(|a| a.command);
        assert!(matches!(
            agent(&["x", "clone", "dev"]),
            Ok(AgentCommand::Clone { template, suffix: None, expires_in: None }) if template == "dev"
        ));
        assert!(matches!(
            agent(&["x", "clone", "dev", "s1", "--expires-in", "60"]),
            Ok(AgentCommand::Clone { suffix: Some(suffix), expires_in: Some(60), .. }) if suffix == "s1"
        ));
        assert!(agent(&["x", "clone"]).is_err());
        assert!(agent(&["x", "clone", "dev", "s1", "--expires-in", "soon"]).is_err());
        assert!(matches!(
            agent(&["x", "copy", "dev", "dev2"]),
            Ok(AgentCommand::Copy { from, name }) if from == "dev" && name == "dev2"
        ));
        assert!(agent(&["x", "copy", "dev"]).is_err());
        assert!(matches!(
            agent(&["x", "detach", "dev-s1"]),
            Ok(AgentCommand::Detach { name }) if name == "dev-s1"
        ));

        let provisioner = |line: &[&str]| Provisioners::try_parse_from(line).map(|p| p.command);
        assert!(matches!(
            provisioner(&["x", "add", "ctl", "--template", "a", "--template", "b"]),
            Ok(ProvisionerCommand::Add { name, templates }) if name == "ctl" && templates == ["a", "b"]
        ));
        assert!(
            provisioner(&["x", "add", "ctl"]).is_err(),
            "a template is needed"
        );
        assert!(provisioner(&["x", "set", "ctl"]).is_err());
        assert!(matches!(
            provisioner(&["x", "set", "ctl", "--template", "a"]),
            Ok(ProvisionerCommand::Set { .. })
        ));
        assert!(matches!(
            provisioner(&["x", "rm", "ctl"]),
            Ok(ProvisionerCommand::Rm { .. })
        ));
        assert!(matches!(
            provisioner(&["x", "list"]),
            Ok(ProvisionerCommand::List)
        ));
    }

    #[test]
    fn an_edit_keeps_what_it_was_not_given() {
        let mut rule = listed();
        assert!(edit(&["--description", "new"]).apply(&mut rule));
        let mut want = listed();
        want["description"] = json!("new");
        for shown in ["id", "owner", "mine"] {
            want.as_object_mut().unwrap().remove(shown);
        }
        assert_eq!(rule, want);
        // What goes back is a rule the API takes: nothing the list added is left.
        serde_json::from_value::<crate::config::RawRule>(rule).unwrap();

        let mut rule = listed();
        let moved = ["--target", "10.0.0.0/8", "--any-port", "--action", "deny"];
        assert!(edit(&moved).apply(&mut rule));
        assert_eq!(rule["cidr"], "10.0.0.0/8");
        assert!(rule["host"].is_null() && rule["ports"].is_null());
        assert_eq!(rule["action"], "deny");
        assert_eq!(rule["agents"], json!(["bot"]));

        let mut rule = listed();
        assert!(edit(&["--agent", "a", "--agent", "b", "--no-description"]).apply(&mut rule));
        assert_eq!(rule["agents"], json!(["a", "b"]));
        assert!(rule["description"].is_null());
        assert_eq!(rule["groups"], json!(["staff"]));
    }

    #[test]
    fn taking_the_last_name_off_a_rule_must_be_meant() {
        let all = ["--no-agents", "--no-users", "--no-groups"];
        let mut rule = listed();
        assert!(!edit(&all).apply(&mut rule));
        let mut rule = listed();
        assert!(edit(&[&all[..], &["--every-agent"]].concat()).apply(&mut rule));
        assert!(rule["agents"].is_null() && rule["users"].is_null() && rule["groups"].is_null());
        // Some names left, or none to begin with, is no widening.
        let mut rule = listed();
        assert!(edit(&["--no-agents", "--no-users"]).apply(&mut rule));
        let mut rule = json!({ "id": 7, "action": "deny", "host": "a.example" });
        assert!(edit(&["--description", "for all"]).apply(&mut rule));
    }
}
