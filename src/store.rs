//! The store: agents, secrets, grants and rules in SQLite, with secret values sealed.
//!
//! Every change runs in one transaction that ends by building the whole policy from
//! what the store would then hold. A change that leaves the store describing an
//! invalid policy is rolled back, so the store never holds something the proxy
//! could not run.
//!
//! A secret value is sealed with AES-256-GCM under a key derived from the master key
//! file, with a fresh nonce and the secret's name as associated data, so a sealed
//! value copied to another row does not open. Values leave the store only inside a
//! [`Policy`]; nothing here returns one to a caller.

use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf;
use http::Method;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::config::{Access, RawAgent, RawBinding, RawRule, RawSecret, build_policy, parse_grant};
use crate::policy::Policy;
use crate::secret::{Secret, TokenHash, generate_token};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS secret (
    name    TEXT PRIMARY KEY,
    nonce   BLOB NOT NULL,
    sealed  BLOB NOT NULL,
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS binding (
    id     INTEGER PRIMARY KEY,
    secret TEXT NOT NULL REFERENCES secret(name) ON DELETE CASCADE,
    spec   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent (
    name         TEXT PRIMARY KEY,
    token_sha256 TEXT NOT NULL,
    all_access   INTEGER NOT NULL,
    created      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grant_ (
    agent  TEXT NOT NULL REFERENCES agent(name) ON DELETE CASCADE,
    secret TEXT NOT NULL REFERENCES secret(name) ON DELETE CASCADE,
    access TEXT NOT NULL DEFAULT '*',
    PRIMARY KEY (agent, secret)
);
CREATE TABLE IF NOT EXISTS rule (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    spec TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS setting (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_token (
    name    TEXT PRIMARY KEY,
    sha256  TEXT NOT NULL,
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    time   TEXT NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
);
";

/// File names inside the store directory.
const DATABASE: &str = "skeep.db";
const MASTER_KEY: &str = "master.key";
/// The first API token, written once when the store is created.
pub const ADMIN_TOKEN: &str = "admin-token";

/// Why a change was not made.
#[derive(Debug)]
pub enum Error {
    /// The thing named does not exist.
    NotFound(String),
    /// It exists already.
    Exists(String),
    /// The change is not valid; the text says why and holds no secret value.
    Invalid(String),
    /// The store itself failed.
    Internal(anyhow::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Internal(e.into())
    }
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

/// A secret as the API shows it: everything but the value.
#[derive(Debug, Serialize)]
pub struct SecretView {
    pub name: String,
    pub created: String,
    pub bindings: Vec<RawBinding>,
    /// Agents granted this secret.
    pub agents: Vec<String>,
}

/// An agent as the API shows it. The token is not stored, so it cannot be shown.
#[derive(Debug, Serialize)]
pub struct AgentView {
    pub name: String,
    pub created: String,
    pub access: Access,
    pub secrets: Vec<String>,
}

/// A rule and the id it is deleted by.
#[derive(Debug, Serialize)]
pub struct RuleView {
    pub id: i64,
    #[serde(flatten)]
    pub rule: RawRule,
}

/// One management change.
#[derive(Debug, Serialize)]
pub struct AuditView {
    pub id: i64,
    pub time: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

/// An open store.
pub struct Store {
    db: Connection,
    key: LessSafeKey,
    dir: PathBuf,
}

impl Store {
    /// Opens the store in `dir`, creating the directory, the master key, the database
    /// and the first API token when they do not exist.
    ///
    /// # Errors
    ///
    /// Fails when the directory or the master key can be read by other users, or when
    /// anything cannot be read or created.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        create_private_dir(dir)?;
        let key = load_or_create_key(&dir.join(MASTER_KEY))?;
        let db = Connection::open(dir.join(DATABASE))
            .with_context(|| format!("cannot open the database in {}", dir.display()))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.execute_batch(SCHEMA)?;
        // A store made before a grant could name methods: every grant in it was for all.
        let has_access = db
            .prepare("SELECT 1 FROM pragma_table_info('grant_') WHERE name = 'access'")?
            .exists([])?;
        if !has_access {
            db.execute_batch("ALTER TABLE grant_ ADD COLUMN access TEXT NOT NULL DEFAULT '*'")?;
        }
        let mut store = Self {
            db,
            key,
            dir: dir.to_path_buf(),
        };
        store.bootstrap()?;
        Ok(store)
    }

    /// Where the first API token was written.
    #[must_use]
    pub fn admin_token_path(&self) -> PathBuf {
        self.dir.join(ADMIN_TOKEN)
    }

    /// Makes the first API token when the store has none.
    fn bootstrap(&mut self) -> anyhow::Result<()> {
        let tokens: i64 = self
            .db
            .query_row("SELECT count(*) FROM api_token", [], |r| r.get(0))?;
        if tokens > 0 {
            return Ok(());
        }
        let token = generate_token()?;
        let path = self.admin_token_path();
        let _ = std::fs::remove_file(&path);
        write_private(&path, token.expose())?;
        self.db.execute(
            "INSERT INTO api_token (name, sha256, created) VALUES ('admin', ?1, ?2)",
            params![TokenHash::of(&token).to_hex(), now()],
        )?;
        tracing::info!(path = %path.display(), "Wrote the first API token");
        Ok(())
    }

    /// The name of the API token that `token` is, if it is one.
    ///
    /// Every stored token is compared, each in constant time, so the time taken does
    /// not depend on which one matched.
    #[must_use]
    pub fn api_token(&self, token: &Secret) -> Option<String> {
        let rows: Vec<(String, String)> = self
            .db
            .prepare("SELECT name, sha256 FROM api_token")
            .and_then(|mut q| {
                q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<_, _>>()
            })
            .unwrap_or_default();
        let mut found = None;
        for (name, hash) in rows {
            let matches = TokenHash::from_hex(&hash).is_ok_and(|h| h.matches(token));
            if matches {
                found = Some(name);
            }
        }
        found
    }

    /// The policy the store describes.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read, a value does not open under the master
    /// key, or the stored policy is invalid.
    pub fn policy(&self) -> anyhow::Result<Policy> {
        load_policy(&self.db, &self.key)
    }

    /// Runs `change`, checks the policy that results, records it in the audit log and
    /// commits. On any failure nothing is changed.
    fn change<T>(
        &mut self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &str,
        change: impl FnOnce(&Transaction<'_>, &LessSafeKey) -> Result<T, Error>,
    ) -> Result<(T, Policy), Error> {
        let tx = self.db.transaction()?;
        let value = change(&tx, &self.key)?;
        let policy = load_policy(&tx, &self.key).map_err(|e| Error::Invalid(format!("{e:#}")))?;
        tx.execute(
            "INSERT INTO audit (time, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now(), actor, action, target, detail],
        )?;
        tx.commit()?;
        Ok((value, policy))
    }

    /// Creates or replaces a secret. `value` may be left out when replacing, which
    /// keeps the stored value; `bindings` may be left out likewise.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn put_secret(
        &mut self,
        actor: &str,
        name: &str,
        value: Option<&Secret>,
        bindings: Option<&[RawBinding]>,
    ) -> Result<Policy, Error> {
        let detail = format!(
            "value {}, bindings {}",
            if value.is_some() { "set" } else { "kept" },
            bindings.map_or("kept".to_string(), |b| b.len().to_string())
        );
        let ((), policy) = self.change(actor, "put secret", name, &detail, |tx, key| {
            let exists = exists(tx, "secret", name)?;
            match (exists, value) {
                (false, None) => {
                    return Err(Error::Invalid("a new secret needs a value".into()));
                }
                (false, Some(value)) => {
                    let (nonce, sealed) = seal(key, name, value)?;
                    tx.execute(
                        "INSERT INTO secret (name, nonce, sealed, created) VALUES (?1, ?2, ?3, ?4)",
                        params![name, nonce, sealed, now()],
                    )?;
                }
                (true, Some(value)) => {
                    let (nonce, sealed) = seal(key, name, value)?;
                    tx.execute(
                        "UPDATE secret SET nonce = ?2, sealed = ?3 WHERE name = ?1",
                        params![name, nonce, sealed],
                    )?;
                }
                (true, None) => {}
            }
            match (exists, bindings) {
                (false, None) => return Err(Error::Invalid("a new secret needs a binding".into())),
                (_, Some(bindings)) => {
                    tx.execute("DELETE FROM binding WHERE secret = ?1", params![name])?;
                    for binding in bindings {
                        tx.execute(
                            "INSERT INTO binding (secret, spec) VALUES (?1, ?2)",
                            params![name, to_json(binding)?],
                        )?;
                    }
                }
                (true, None) => {}
            }
            Ok(())
        })?;
        Ok(policy)
    }

    /// Deletes a secret and every grant of it.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn delete_secret(&mut self, actor: &str, name: &str) -> Result<Policy, Error> {
        let ((), policy) = self.change(actor, "delete secret", name, "", |tx, _| {
            match tx.execute("DELETE FROM secret WHERE name = ?1", params![name])? {
                0 => Err(Error::NotFound(format!("secret {name:?}"))),
                _ => Ok(()),
            }
        })?;
        Ok(policy)
    }

    /// Creates an agent with its grants, and returns its token. The token is not
    /// stored; this is the only time it exists outside the agent.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn create_agent(
        &mut self,
        actor: &str,
        name: &str,
        access: Access,
        secrets: &[String],
    ) -> Result<(Secret, Policy), Error> {
        let detail = grant_detail(Some(access), Some(secrets));
        self.change(actor, "create agent", name, &detail, |tx, _| {
            if exists(tx, "agent", name)? {
                return Err(Error::Exists(format!("agent {name:?}")));
            }
            let token = generate_token()?;
            tx.execute(
                "INSERT INTO agent (name, token_sha256, all_access, created) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    name,
                    TokenHash::of(&token).to_hex(),
                    access_code(access),
                    now()
                ],
            )?;
            set_grants(tx, name, secrets)?;
            Ok(token)
        })
    }

    /// Changes what an agent is granted. A part left out is kept; `secrets` replaces
    /// the whole set.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn update_agent(
        &mut self,
        actor: &str,
        name: &str,
        access: Option<Access>,
        secrets: Option<&[String]>,
    ) -> Result<Policy, Error> {
        let detail = grant_detail(access, secrets);
        let ((), policy) = self.change(actor, "update agent", name, &detail, |tx, _| {
            if !exists(tx, "agent", name)? {
                return Err(Error::NotFound(format!("agent {name:?}")));
            }
            if let Some(access) = access {
                tx.execute(
                    "UPDATE agent SET all_access = ?2 WHERE name = ?1",
                    params![name, access_code(access)],
                )?;
            }
            if let Some(secrets) = secrets {
                set_grants(tx, name, secrets)?;
            }
            Ok(())
        })?;
        Ok(policy)
    }

    /// Replaces an agent's token and returns the new one. The old one stops working.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn rotate_agent_token(
        &mut self,
        actor: &str,
        name: &str,
    ) -> Result<(Secret, Policy), Error> {
        self.change(actor, "rotate agent token", name, "", |tx, _| {
            let token = generate_token()?;
            let changed = tx.execute(
                "UPDATE agent SET token_sha256 = ?2 WHERE name = ?1",
                params![name, TokenHash::of(&token).to_hex()],
            )?;
            if changed == 0 {
                return Err(Error::NotFound(format!("agent {name:?}")));
            }
            Ok(token)
        })
    }

    /// Whether an agent that does not say may reach any public address.
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read.
    pub fn default_access(&self) -> anyhow::Result<bool> {
        default_access(&self.db)
    }

    /// Sets the default that agents follow unless they say otherwise.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn set_default_access(&mut self, actor: &str, on: bool) -> Result<Policy, Error> {
        let detail = if on {
            "any public address"
        } else {
            "approved endpoints only"
        };
        let ((), policy) = self.change(actor, "set default access", "", detail, |tx, _| {
            tx.execute(
                "INSERT INTO setting (key, value) VALUES (?1, ?2) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![DEFAULT_ACCESS, if on { "true" } else { "false" }],
            )?;
            Ok(())
        })?;
        Ok(policy)
    }

    /// Deletes an agent and its grants.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn delete_agent(&mut self, actor: &str, name: &str) -> Result<Policy, Error> {
        let ((), policy) = self.change(actor, "delete agent", name, "", |tx, _| {
            if tx.execute("DELETE FROM agent WHERE name = ?1", params![name])? == 0 {
                return Err(Error::NotFound(format!("agent {name:?}")));
            }
            // A rule that names the agent must not stop the agent being deleted. The
            // name comes out of the rule; a rule left naming no one is deleted, for
            // a rule with no agents would mean every agent.
            let rules: Vec<(i64, String)> = tx
                .prepare("SELECT id, spec FROM rule")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            for (id, spec) in rules {
                let mut rule: RawRule = serde_json::from_str(&spec)
                    .map_err(|_| Error::Internal(anyhow!("rule {id} in the store is not valid")))?;
                let Some(agents) = rule.agents.as_mut() else {
                    continue;
                };
                let before = agents.len();
                agents.retain(|a| a != name);
                if agents.is_empty() {
                    tx.execute("DELETE FROM rule WHERE id = ?1", params![id])?;
                } else if agents.len() != before {
                    tx.execute(
                        "UPDATE rule SET spec = ?1 WHERE id = ?2",
                        params![to_json(&rule)?, id],
                    )?;
                }
            }
            Ok(())
        })?;
        Ok(policy)
    }

    /// Adds a network rule and returns its id.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn add_rule(&mut self, actor: &str, rule: &RawRule) -> Result<(i64, Policy), Error> {
        let detail = to_json(rule)?;
        self.change(actor, "add rule", "", &detail, |tx, _| {
            tx.execute("INSERT INTO rule (spec) VALUES (?1)", params![detail])?;
            Ok(tx.last_insert_rowid())
        })
    }

    /// Deletes a network rule.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn delete_rule(&mut self, actor: &str, id: i64) -> Result<Policy, Error> {
        let target = id.to_string();
        let ((), policy) = self.change(actor, "delete rule", &target, "", |tx, _| {
            match tx.execute("DELETE FROM rule WHERE id = ?1", params![id])? {
                0 => Err(Error::NotFound(format!("rule {id}"))),
                _ => Ok(()),
            }
        })?;
        Ok(policy)
    }

    /// Every secret, without its value.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn secrets(&self) -> anyhow::Result<Vec<SecretView>> {
        let mut out = Vec::new();
        for (name, created) in pairs(&self.db, "SELECT name, created FROM secret ORDER BY name")? {
            let bindings = strings(
                &self.db,
                "SELECT spec FROM binding WHERE secret = ?1 ORDER BY id",
                &name,
            )?
            .iter()
            .map(|spec| from_json(spec))
            .collect::<anyhow::Result<_>>()?;
            let agents = strings(
                &self.db,
                "SELECT agent FROM grant_ WHERE secret = ?1 ORDER BY agent",
                &name,
            )?;
            out.push(SecretView {
                name,
                created,
                bindings,
                agents,
            });
        }
        Ok(out)
    }

    /// Every agent.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn agents(&self) -> anyhow::Result<Vec<AgentView>> {
        let mut query = self
            .db
            .prepare("SELECT name, created, all_access FROM agent ORDER BY name")?;
        let rows: Vec<(String, String, i64)> = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for (name, created, all_access) in rows {
            let secrets = strings(&self.db, GRANTS, &name)?;
            out.push(AgentView {
                name,
                created,
                access: access_from(all_access),
                secrets,
            });
        }
        Ok(out)
    }

    /// Every rule, in the order the policy numbers them.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn rules(&self) -> anyhow::Result<Vec<RuleView>> {
        let mut query = self.db.prepare("SELECT id, spec FROM rule ORDER BY id")?;
        let rows: Vec<(i64, String)> = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        rows.into_iter()
            .map(|(id, spec)| {
                Ok(RuleView {
                    id,
                    rule: from_json(&spec)?,
                })
            })
            .collect()
    }

    /// The most recent management changes, newest first.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn audit(&self, limit: u32, before: Option<i64>) -> anyhow::Result<Vec<AuditView>> {
        let mut query = self.db.prepare(
            "SELECT id, time, actor, action, target, detail FROM audit \
             WHERE id < ?2 ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = query
            .query_map(params![limit, before.unwrap_or(i64::MAX)], |r| {
                Ok(AuditView {
                    id: r.get(0)?,
                    time: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target: r.get(4)?,
                    detail: r.get(5)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }
}

/// An agent's own answer to "any public address?" as the database keeps it. The
/// column holds 1 for yes and 2 for "follow the default"; anything else is no.
fn access_code(access: Access) -> i64 {
    match access {
        Access::No => 0,
        Access::Yes => 1,
        Access::Default => 2,
    }
}

fn access_from(code: i64) -> Access {
    match code {
        1 => Access::Yes,
        2 => Access::Default,
        _ => Access::No,
    }
}

const DEFAULT_ACCESS: &str = "default_access";

fn default_access(db: &Connection) -> anyhow::Result<bool> {
    let value: Option<String> = db
        .query_row(
            "SELECT value FROM setting WHERE key = ?1",
            params![DEFAULT_ACCESS],
            |r| r.get(0),
        )
        .optional()?;
    Ok(value.as_deref() == Some("true"))
}

fn grant_detail(access: Option<Access>, secrets: Option<&[String]>) -> String {
    let mut parts = Vec::new();
    if let Some(access) = access {
        parts.push(format!(
            "all access {}",
            match access {
                Access::Yes => "yes",
                Access::No => "no",
                Access::Default => "default",
            }
        ));
    }
    if let Some(secrets) = secrets {
        parts.push(format!("secrets [{}]", secrets.join(", ")));
    }
    parts.join(", ")
}

fn set_grants(tx: &Transaction<'_>, agent: &str, secrets: &[String]) -> Result<(), Error> {
    tx.execute("DELETE FROM grant_ WHERE agent = ?1", params![agent])?;
    for grant in secrets {
        let (secret, methods) = parse_grant(grant).map_err(|e| Error::Invalid(format!("{e:#}")))?;
        if !exists(tx, "secret", secret)? {
            return Err(Error::Invalid(format!("secret {secret:?} is not defined")));
        }
        // Kept as the methods themselves, so that what `read` stands for can change
        // without changing what was granted.
        let access = methods.map_or_else(
            || "*".to_string(),
            |m| m.iter().map(Method::as_str).collect::<Vec<_>>().join(","),
        );
        let added = tx.execute(
            "INSERT OR IGNORE INTO grant_ (agent, secret, access) VALUES (?1, ?2, ?3)",
            params![agent, secret, access],
        )?;
        if added == 0 {
            return Err(Error::Invalid(format!("secret {secret:?} is listed twice")));
        }
    }
    Ok(())
}

/// Whether `table` (a fixed name, never caller text) has a row called `name`.
fn exists(db: &Connection, table: &'static str, name: &str) -> Result<bool, Error> {
    let found: Option<i64> = db
        .query_row(
            &format!("SELECT 1 FROM {table} WHERE name = ?1"),
            params![name],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn pairs(db: &Connection, sql: &str) -> anyhow::Result<Vec<(String, String)>> {
    let mut query = db.prepare(sql)?;
    let rows = query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// An agent's grants as they are written: `name`, or `name:` and the methods.
const GRANTS: &str = "SELECT CASE access WHEN '*' THEN secret ELSE secret || ':' || access END \
                      FROM grant_ WHERE agent = ?1 ORDER BY secret";

fn strings(db: &Connection, sql: &str, arg: &str) -> anyhow::Result<Vec<String>> {
    let mut query = db.prepare(sql)?;
    let rows = query
        .query_map(params![arg], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

fn to_json<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value).map_err(|e| Error::Internal(e.into()))
}

fn from_json<T: serde::de::DeserializeOwned>(text: &str) -> anyhow::Result<T> {
    serde_json::from_str(text).map_err(|_| anyhow!("a stored record is not valid"))
}

/// Reads everything and builds the policy, with the same checks as the
/// configuration file.
fn load_policy(db: &Connection, key: &LessSafeKey) -> anyhow::Result<Policy> {
    let mut secrets = Vec::new();
    {
        let mut query = db.prepare("SELECT name, nonce, sealed FROM secret ORDER BY name")?;
        let rows: Vec<(String, Vec<u8>, Vec<u8>)> = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        for (name, nonce, sealed) in rows {
            let value = open(key, &name, &nonce, sealed)
                .with_context(|| format!("secret {name:?} does not open under the master key"))?;
            let bindings = strings(
                db,
                "SELECT spec FROM binding WHERE secret = ?1 ORDER BY id",
                &name,
            )?
            .iter()
            .map(|spec| from_json(spec))
            .collect::<anyhow::Result<_>>()?;
            secrets.push(RawSecret {
                name,
                value: Some(value),
                file: None,
                env: None,
                bindings,
            });
        }
    }

    let mut agents = Vec::new();
    {
        let mut query =
            db.prepare("SELECT name, token_sha256, all_access FROM agent ORDER BY name")?;
        let rows: Vec<(String, String, i64)> = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        for (name, token_sha256, all_access) in rows {
            let secrets = strings(db, GRANTS, &name)?;
            agents.push(RawAgent {
                name,
                token_sha256,
                all_access: access_from(all_access).all_access(),
                secrets,
            });
        }
    }

    let rules = {
        let mut query = db.prepare("SELECT spec FROM rule ORDER BY id")?;
        let specs: Vec<String> = query
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        specs
            .iter()
            .map(|spec| from_json(spec))
            .collect::<anyhow::Result<Vec<RawRule>>>()?
    };

    build_policy(
        secrets,
        agents,
        rules,
        default_access(db)?,
        Path::new("."),
        &|_| None,
    )
}

/// The associated data that ties a sealed value to its record.
fn aad(name: &str) -> Aad<Vec<u8>> {
    Aad::from([b"skeep secret\0", name.as_bytes()].concat())
}

fn seal(key: &LessSafeKey, name: &str, value: &Secret) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| Error::Internal(anyhow!("the system random source failed")))?;
    let mut sealed = value.expose().to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad(name), &mut sealed)
        .map_err(|_| Error::Internal(anyhow!("sealing failed")))?;
    Ok((nonce.to_vec(), sealed))
}

fn open(key: &LessSafeKey, name: &str, nonce: &[u8], sealed: Vec<u8>) -> anyhow::Result<Secret> {
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("bad nonce"))?;
    let mut buffer = Zeroizing::new(sealed);
    let plain = key
        .open_in_place(nonce, aad(name), &mut buffer)
        .map_err(|_| anyhow!("the sealed value is damaged or was sealed under another key"))?;
    Ok(Secret::new(plain.to_vec()))
}

/// Reads the master key, or makes one, and derives the sealing key from it.
fn load_or_create_key(path: &Path) -> anyhow::Result<LessSafeKey> {
    if !path.exists() {
        let mut master = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(master.as_mut())
            .map_err(|_| anyhow!("the system random source failed"))?;
        write_private(path, master.as_ref())?;
        tracing::info!(path = %path.display(), "Created the master key; back it up with the store");
    }
    refuse_if_exposed(path)?;
    let master = Zeroizing::new(
        std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?,
    );
    if master.len() != 32 {
        bail!("{} is not a master key (32 bytes)", path.display());
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"skeep").extract(&master);
    let info: &[&[u8]] = &[b"secret sealing v1"];
    let okm = prk
        .expand(info, &AES_256_GCM)
        .map_err(|_| anyhow!("deriving the sealing key failed"))?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
    }
    refuse_if_exposed(dir)
}

/// Fails when `path` can be reached by anyone but its owner.
fn refuse_if_exposed(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "{} is accessible to other users (mode {mode:o}); it must be owner-only",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Writes a new file readable by its owner only.
fn write_private(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", path.display()))
}

fn now() -> String {
    jiff::Timestamp::now().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RawAction;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("skeep-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn binding(host: &str) -> RawBinding {
        RawBinding {
            host: host.into(),
            port: 443,
            path: None,
            methods: None,
            header: "authorization".into(),
            format: "Bearer {secret}".into(),
        }
    }

    fn secret(text: &str) -> Secret {
        Secret::new(text.as_bytes().to_vec())
    }

    #[test]
    fn a_secret_survives_reopening_and_is_not_stored_in_the_clear() {
        let dir = temp("reopen");
        let token;
        {
            let mut store = Store::open(&dir).unwrap();
            store
                .put_secret(
                    "t",
                    "key",
                    Some(&secret("CANARY-value")),
                    Some(&[binding("a.com")]),
                )
                .unwrap();
            token = store
                .create_agent("t", "bot", Access::No, &["key".into()])
                .unwrap()
                .0;
        }
        let store = Store::open(&dir).unwrap();
        let policy = store.policy().unwrap();
        let agent = policy
            .authenticate("bot", &token)
            .expect("the token still works");
        assert_eq!(agent.secrets[0].secret.value.expose(), b"CANARY-value");

        for file in std::fs::read_dir(&dir).unwrap() {
            let bytes = std::fs::read(file.unwrap().path()).unwrap();
            assert!(!bytes.windows(12).any(|w| w == b"CANARY-value"));
            assert!(
                !bytes
                    .windows(token.expose().len())
                    .any(|w| w == token.expose())
                    || bytes == token.expose(),
                "an agent token is never stored"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sealed_value_moved_to_another_secret_does_not_open() {
        let dir = temp("moved");
        let mut store = Store::open(&dir).unwrap();
        for name in ["a", "b"] {
            store
                .put_secret(
                    "t",
                    name,
                    Some(&secret(name)),
                    Some(&[binding(&format!("{name}.com"))]),
                )
                .unwrap();
        }
        store
            .db
            .execute_batch(
                "UPDATE secret SET nonce = (SELECT nonce FROM secret WHERE name = 'a'), \
                 sealed = (SELECT sealed FROM secret WHERE name = 'a') WHERE name = 'b'",
            )
            .unwrap();
        let error = format!("{:#}", store.policy().unwrap_err());
        assert!(error.contains("\"b\" does not open"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_agent_named_in_a_rule_can_be_deleted() {
        let dir = temp("rule-agent");
        let mut store = Store::open(&dir).unwrap();
        store.create_agent("t", "bot", Access::No, &[]).unwrap();
        store.create_agent("t", "other", Access::No, &[]).unwrap();
        let rule = |agents: &[&str]| RawRule {
            action: crate::config::RawAction::Allow,
            host: Some("a.com".into()),
            cidr: None,
            ports: None,
            agents: Some(agents.iter().map(|a| (*a).to_string()).collect()),
        };
        store.add_rule("t", &rule(&["bot"])).unwrap();
        store.add_rule("t", &rule(&["bot", "other"])).unwrap();

        store.delete_agent("t", "bot").unwrap();
        // The rule that named only the deleted agent is gone, not widened to all.
        let rules = store.rules().unwrap();
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].rule.agents, Some(vec!["other".to_string()]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_grant_keeps_its_methods_and_an_old_store_reads_as_every_method() {
        let dir = temp("grant-methods");
        let mut store = Store::open(&dir).unwrap();
        store
            .put_secret("t", "key", Some(&secret("v")), Some(&[binding("a.com")]))
            .unwrap();
        let (token, policy) = store
            .create_agent("t", "bot", Access::No, &["key:read,purge".into()])
            .unwrap();
        let kept = ["key:GET,HEAD,OPTIONS,PURGE"];
        assert_eq!(store.agents().unwrap()[0].secrets, kept);
        let bot = policy.authenticate("bot", &token).unwrap();
        assert_eq!(bot.secrets[0].methods.as_ref().unwrap().len(), 4);

        for bad in ["key:", "key:G T", "key:trace", "key:read,"] {
            let refused = store.update_agent("t", "bot", None, Some(&[bad.into()]));
            assert!(
                matches!(refused, Err(Error::Invalid(_))),
                "{bad}: {refused:?}"
            );
        }
        assert_eq!(store.agents().unwrap()[0].secrets, kept);

        store
            .update_agent("t", "bot", None, Some(&["key:write,*".into()]))
            .unwrap();
        assert_eq!(store.agents().unwrap()[0].secrets, ["key"]);

        // A store from before a grant could name methods: the column is added.
        drop(store);
        let db = Connection::open(dir.join(DATABASE)).unwrap();
        db.execute_batch("ALTER TABLE grant_ DROP COLUMN access")
            .unwrap();
        drop(db);
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.agents().unwrap()[0].secrets, ["key"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_agent_follows_the_default_unless_it_says() {
        let dir = temp("default-access");
        let mut store = Store::open(&dir).unwrap();
        let mut tokens = Vec::new();
        for (name, access) in [
            ("yes", Access::Yes),
            ("no", Access::No),
            ("def", Access::Default),
        ] {
            tokens.push((name, store.create_agent("t", name, access, &[]).unwrap().0));
        }
        let reach = |policy: &Policy| -> Vec<bool> {
            tokens
                .iter()
                .map(|(name, token)| policy.authenticate(name, token).unwrap().all_access)
                .collect()
        };
        assert!(!store.default_access().unwrap());
        assert_eq!(reach(&store.policy().unwrap()), [true, false, false]);

        let policy = store.set_default_access("t", true).unwrap();
        assert_eq!(reach(&policy), [true, false, true]);
        assert_eq!(store.agents().unwrap()[0].access, Access::Default);

        // It is kept, and an agent can be told to stop following it.
        drop(store);
        let mut store = Store::open(&dir).unwrap();
        assert!(store.default_access().unwrap());
        let policy = store
            .update_agent("t", "def", Some(Access::No), None)
            .unwrap();
        assert_eq!(reach(&policy), [true, false, false]);
        let policy = store.set_default_access("t", false).unwrap();
        assert_eq!(reach(&policy), [true, false, false]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_audit_log_is_read_in_pages() {
        let dir = temp("audit-pages");
        let mut store = Store::open(&dir).unwrap();
        for n in 0..5 {
            store
                .create_agent("t", &format!("a{n}"), Access::No, &[])
                .unwrap();
        }
        let first = store.audit(2, None).unwrap();
        let rest = store.audit(100, Some(first[1].id)).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(
            first.len() + rest.len(),
            store.audit(100, None).unwrap().len()
        );
        assert!(rest.iter().all(|r| r.id < first[1].id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_invalid_change_changes_nothing() {
        let dir = temp("invalid");
        let mut store = Store::open(&dir).unwrap();
        store
            .put_secret("t", "one", Some(&secret("1")), Some(&[binding("a.com")]))
            .unwrap();
        store
            .put_secret("t", "two", Some(&secret("2")), Some(&[binding("a.com")]))
            .unwrap();
        // Both would write the same header to the same host.
        let refused = store.create_agent("t", "bot", Access::No, &["one".into(), "two".into()]);
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
        assert_eq!(store.agents().unwrap().len(), 0);

        assert!(matches!(
            store.create_agent("t", "bot", Access::No, &["missing".into()]),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            store.put_secret(
                "t",
                "bad",
                Some(&secret("x")),
                Some(&[binding("not a host")])
            ),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            store.put_secret("t", "new", None, Some(&[binding("b.com")])),
            Err(Error::Invalid(_))
        ));
        assert_eq!(store.secrets().unwrap().len(), 2);

        store
            .create_agent("t", "bot", Access::Yes, &["one".into()])
            .unwrap();
        let rule = RawRule {
            action: RawAction::Deny,
            host: Some("x.com".into()),
            cidr: None,
            ports: None,
            agents: Some(vec!["bot".into()]),
        };
        store.add_rule("t", &rule).unwrap();
        // A rule must name agents that exist.
        let ghost = RawRule {
            agents: Some(vec!["ghost".into()]),
            ..rule
        };
        assert!(matches!(
            store.add_rule("t", &ghost),
            Err(Error::Invalid(_))
        ));
        assert_eq!(store.rules().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_a_secret_removes_its_grants_and_the_audit_log_names_no_value() {
        let dir = temp("delete");
        let mut store = Store::open(&dir).unwrap();
        store
            .put_secret(
                "t",
                "key",
                Some(&secret("CANARY-value")),
                Some(&[binding("a.com")]),
            )
            .unwrap();
        store
            .create_agent("t", "bot", Access::No, &["key".into()])
            .unwrap();
        store.delete_secret("t", "key").unwrap();
        assert_eq!(store.agents().unwrap()[0].secrets, Vec::<String>::new());
        let audit = serde_json::to_string(&store.audit(100, None).unwrap()).unwrap();
        assert!(
            audit.contains("put secret") && !audit.contains("CANARY"),
            "{audit}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_tokens_are_checked_against_the_first_token_file() {
        let dir = temp("token");
        let store = Store::open(&dir).unwrap();
        let token = Secret::new(std::fs::read(store.admin_token_path()).unwrap());
        assert_eq!(store.api_token(&token).as_deref(), Some("admin"));
        assert_eq!(store.api_token(&secret("skeep_wrong")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
