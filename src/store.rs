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

use std::collections::{HashMap, HashSet};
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
CREATE TABLE IF NOT EXISTS user_ (
    id       TEXT PRIMARY KEY,
    label    TEXT NOT NULL,
    admitted INTEGER NOT NULL,
    rules    INTEGER NOT NULL,
    created  TEXT NOT NULL,
    seen     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS secret (
    name    TEXT PRIMARY KEY,
    nonce   BLOB NOT NULL,
    sealed  BLOB NOT NULL,
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_group (
    user TEXT NOT NULL REFERENCES user_(id) ON DELETE CASCADE,
    grp  TEXT NOT NULL,
    PRIMARY KEY (user, grp)
);
CREATE TABLE IF NOT EXISTS secret_group (
    secret TEXT NOT NULL REFERENCES secret(name) ON DELETE CASCADE,
    grp    TEXT NOT NULL,
    PRIMARY KEY (secret, grp)
);
CREATE TABLE IF NOT EXISTS secret_user (
    secret TEXT NOT NULL REFERENCES secret(name) ON DELETE CASCADE,
    user   TEXT NOT NULL REFERENCES user_(id) ON DELETE CASCADE,
    PRIMARY KEY (secret, user)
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
    by_admin INTEGER NOT NULL DEFAULT 0,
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
CREATE TABLE IF NOT EXISTS provisioner (
    name    TEXT PRIMARY KEY,
    sha256  TEXT NOT NULL,
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS provisioner_template (
    provisioner TEXT NOT NULL REFERENCES provisioner(name) ON DELETE CASCADE,
    template    TEXT NOT NULL REFERENCES agent(name) ON DELETE CASCADE,
    PRIMARY KEY (provisioner, template)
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

/// How an owner column is declared. Null is the system.
const OWNER: &str = "TEXT REFERENCES user_(id) ON DELETE CASCADE";

/// People who signed in and were never admitted. Anyone the provider knows can
/// become one, so this bounds what strangers can add to the store.
const MAX_WAITING: i64 = 256;
/// The most one secret may be bound to, and one agent be granted. Every change
/// checks each pair of an agent's bindings against each other, so these bound the
/// work one person can put on everyone.
const MAX_BINDINGS: usize = 16;
const MAX_GRANTS: usize = 32;
/// The longest secret value. It goes into a header.
const MAX_SECRET_BYTES: usize = 64 * 1024;
/// The most a user who is not an administrator may own of each kind, and the most
/// names one rule may list.
const MAX_OWNED_AGENTS: i64 = 1024;
const MAX_OWNED: i64 = 256;
const MAX_RULE_NAMES: usize = 256;
/// The most clones one agent may have. A rule that names a template is a rule
/// for each of its clones, and every change builds the policy for all of them.
const MAX_CLONES: i64 = 1024;
/// The longest a clone may be given to live, and how long one made with a
/// provisioner token lives when the request does not say.
const MAX_EXPIRY_SECS: i64 = 30 * 24 * 60 * 60;
const PROVISIONED_EXPIRY_SECS: i64 = 24 * 60 * 60;
/// The most provisioner tokens, and the most templates one may be given.
const MAX_PROVISIONERS: i64 = 64;
const MAX_TEMPLATES: usize = 64;
/// Groups kept for one user, or one secret, and the longest name of one.
use crate::oidc::{MAX_GROUP_BYTES, MAX_GROUPS};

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
    /// The caller may not do this.
    Forbidden(String),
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

/// Who is asking. Every read and every change is judged against this, here and
/// nowhere else.
#[derive(Debug, Clone)]
pub struct Who {
    /// The name written to the audit log.
    pub actor: String,
    /// The user, by id. What they make belongs to them. `None` is a program with an
    /// API token, and what it makes belongs to the system.
    pub user: Option<String>,
    /// An administrator sees and may change everything.
    pub admin: bool,
}

impl Who {
    /// A program holding an API token.
    #[must_use]
    pub fn system(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            user: None,
            admin: true,
        }
    }

    /// A person. An administrator is a user too, and owns what they make.
    #[must_use]
    pub fn user(actor: impl Into<String>, id: impl Into<String>, admin: bool) -> Self {
        Self {
            actor: actor.into(),
            user: Some(id.into()),
            admin,
        }
    }

    fn is_admin(&self) -> bool {
        self.admin
    }

    /// Whose things the caller sees: everyone's (`None`) for an administrator.
    fn scope(&self) -> Option<&str> {
        if self.admin {
            None
        } else {
            self.user.as_deref()
        }
    }

    /// Whether something with this owner is the caller's to change.
    fn owns(&self, owner: Option<&str>) -> bool {
        self.admin || (self.user.is_some() && self.user.as_deref() == owner)
    }

    fn admin_only(&self, what: &str) -> Result<(), Error> {
        if self.admin {
            Ok(())
        } else {
            Err(Error::Forbidden(format!(
                "only an administrator may {what}"
            )))
        }
    }
}

/// A person who has signed in.
#[derive(Debug, Clone, Serialize)]
pub struct UserView {
    /// The subject the provider gives them; it never changes.
    pub id: String,
    /// Their email address when the provider vouches for it, else the subject.
    pub label: String,
    /// What the provider calls them, if it says: shown in place of the label, and
    /// never what they are known by.
    pub name: Option<String>,
    /// Whether an administrator has let them in.
    pub admitted: bool,
    /// Whether they may define network rules for their own agents.
    pub rules: bool,
    /// Whether their last sign-in found them an administrator.
    pub admin: bool,
    /// The groups the provider put them in when they last signed in.
    pub groups: Vec<String>,
    pub created: String,
    pub seen: String,
    pub agents: i64,
    pub secrets: i64,
}

/// A secret as the API shows it: everything but the value.
#[derive(Debug, Serialize)]
pub struct SecretView {
    pub name: String,
    pub created: String,
    /// The user it belongs to; `None` is the system.
    pub owner: Option<String>,
    /// Whether the caller may change it.
    pub mine: bool,
    /// Whether the caller may grant it to their agents. A user also sees, without
    /// holding them, secrets an administrator granted to their agents.
    pub held: bool,
    /// A system secret every user holds.
    pub shared: bool,
    /// The users and the provider's groups a system secret is shared with. Shown
    /// to an administrator only.
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub bindings: Vec<RawBinding>,
    /// Agents granted this secret, of those the caller can see.
    pub agents: Vec<String>,
}

/// An agent as the API shows it. The token is not stored, so it cannot be shown.
#[derive(Debug, Serialize)]
pub struct AgentView {
    pub name: String,
    pub created: String,
    /// The user it belongs to; `None` is the system.
    pub owner: Option<String>,
    pub access: Access,
    pub secrets: Vec<String>,
    /// The agent this is a clone of. Its access and secrets are that agent's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// When a clone is deleted, if it is to be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

/// The holder of a provisioner token: a program that may make clones of the
/// templates the token was given, delete them and replace their tokens, and
/// nothing else. It is not a [`Who`], so that nothing written for a user or an
/// administrator can be reached with one.
#[derive(Debug, Clone)]
pub struct Provisioner {
    name: String,
    /// The hash of the token that was presented. It is matched again on every
    /// use, so that a token deleted and made again under the same name while a
    /// request waited is not mistaken for the one that sent the request.
    sha256: String,
}

impl Provisioner {
    /// The name written to the audit log and the request log.
    #[must_use]
    pub fn actor(&self) -> String {
        format!("provisioner:{}", self.name)
    }

    /// The standing its few changes are made with, once each has been checked
    /// against its templates. Nothing outside this file can get one.
    fn who(&self) -> Who {
        Who::system(self.actor())
    }
}

/// A clone as the holder of a provisioner token is shown it.
#[derive(Debug, Serialize)]
pub struct CloneView {
    pub name: String,
    pub template: String,
    pub created: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

/// A provisioner token as the API shows it. The token is not stored.
#[derive(Debug, Serialize)]
pub struct ProvisionerView {
    pub name: String,
    pub created: String,
    pub templates: Vec<String>,
}

/// A rule and the id it is deleted by.
#[derive(Debug, Serialize)]
pub struct RuleView {
    pub id: i64,
    /// The user who made it; `None` is the system.
    pub owner: Option<String>,
    /// Whether the caller may delete it.
    pub mine: bool,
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
        // Columns added since the first stores were made. A grant from before it
        // could name methods was for all of them. An owner that is null is the
        // system, which is what everything from before there were users belongs to.
        for (table, column, declaration) in [
            ("grant_", "access", "TEXT NOT NULL DEFAULT '*'"),
            ("grant_", "by_admin", "INTEGER NOT NULL DEFAULT 0"),
            ("agent", "owner", OWNER),
            (
                "agent",
                "template",
                "TEXT REFERENCES agent(name) ON DELETE CASCADE",
            ),
            ("agent", "expires", "INTEGER"),
            ("agent", "provisioned", "INTEGER NOT NULL DEFAULT 0"),
            ("secret", "owner", OWNER),
            ("secret", "shared", "INTEGER NOT NULL DEFAULT 0"),
            ("rule", "owner", OWNER),
            // Whether it came to its owner with an agent that was given to them.
            ("rule", "carried", "INTEGER NOT NULL DEFAULT 0"),
            ("user_", "admin", "INTEGER NOT NULL DEFAULT 0"),
            ("user_", "name", "TEXT"),
        ] {
            let has = db
                .prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?
                .exists(params![table, column])?;
            if !has {
                db.execute_batch(&format!(
                    "ALTER TABLE {table} ADD COLUMN {column} {declaration}"
                ))?;
            }
        }
        db.execute_batch("CREATE INDEX IF NOT EXISTS agent_template ON agent(template)")?;
        let mut store = Self {
            db,
            key,
            dir: dir.to_path_buf(),
        };
        store.bootstrap()?;
        // Nothing that expired while skeep was not running is in the first policy.
        store.sweep()?;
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

    /// Whether there is a clone whose time has passed.
    fn due(&self) -> anyhow::Result<bool> {
        Ok(self
            .db
            .prepare("SELECT 1 FROM agent WHERE expires IS NOT NULL AND expires <= ?1")?
            .exists(params![now_secs()])?)
    }

    /// Deletes the clones whose time has passed, and says whether there were any.
    fn sweep(&mut self) -> anyhow::Result<bool> {
        if !self.due()? {
            return Ok(false);
        }
        let tx = self.db.transaction()?;
        expire_in(&tx).map_err(internal)?;
        tx.commit()?;
        Ok(true)
    }

    /// Deletes the clones whose time has passed. Gives the policy without them, or
    /// `None` when none had expired. It is called on a timer: a clone is gone
    /// within one turn of that timer after it expires, and at once on any change.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read or written.
    pub fn expire(&mut self) -> anyhow::Result<Option<Policy>> {
        if !self.due()? {
            return Ok(None);
        }
        // Deleted only once the policy without them is built, so that a failure
        // leaves them to be found again and never leaves the proxy with a
        // policy the store no longer describes.
        let tx = self.db.transaction()?;
        expire_in(&tx).map_err(internal)?;
        let policy = load_policy(&tx, &self.key)?;
        tx.commit()?;
        Ok(Some(policy))
    }

    /// Runs `change`, checks the policy that results, records it in the audit log and
    /// commits. On any failure nothing is changed.
    fn change<T>(
        &mut self,
        who: &Who,
        action: &str,
        target: &str,
        detail: &str,
        change: impl FnOnce(&Transaction<'_>, &LessSafeKey) -> Result<T, Error>,
    ) -> Result<(T, Policy), Error> {
        let tx = self.db.transaction()?;
        expire_in(&tx)?;
        let value = change(&tx, &self.key)?;
        prune_grants(&tx)?;
        let policy = match load_policy(&tx, &self.key) {
            Ok(policy) => policy,
            Err(e) => return Err(Error::Invalid(discreet(&tx, who, format!("{e:#}"))?)),
        };
        tx.execute(
            "INSERT INTO audit (time, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now(), who.actor, action, target, detail],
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
        who: &Who,
        name: &str,
        value: Option<&Secret>,
        bindings: Option<&[RawBinding]>,
    ) -> Result<Policy, Error> {
        let detail = format!(
            "value {}, bindings {}",
            if value.is_some() { "set" } else { "kept" },
            bindings.map_or("kept".to_string(), |b| b.len().to_string())
        );
        let ((), policy) = self.change(who, "put secret", name, &detail, |tx, key| {
            if value.is_some_and(|v| v.expose().len() > MAX_SECRET_BYTES) {
                return Err(Error::Invalid("the value is too long".into()));
            }
            if bindings.is_some_and(|b| b.len() > MAX_BINDINGS) {
                return Err(Error::Invalid(format!(
                    "a secret has at most {MAX_BINDINGS} bindings"
                )));
            }
            let owner = owner_of(tx, "secret", name)?;
            let exists = match &owner {
                None => false,
                Some(Owner(owner)) if who.owns(owner.as_deref()) => true,
                // A user who only holds it may grant it, not change it. One who
                // cannot see it learns only that the name is taken.
                Some(_) if holds(tx, who, name)? => {
                    return Err(Error::Forbidden(format!(
                        "secret {name:?} is not yours to change"
                    )));
                }
                Some(_) => return Err(Error::Exists(format!("secret {name:?}"))),
            };
            if let Some(Owner(owner)) = &owner {
                // A value an administrator puts into a user's secret would be that
                // user's to send wherever they bind it.
                if value.is_some() && owner.is_some() && *owner != who.user {
                    return Err(Error::Forbidden(format!(
                        "secret {name:?} belongs to a user, who could send a new value \
                         anywhere; change its owner first, or use another name"
                    )));
                }
                // Nor does its owner go on deciding where it is sent, and what is
                // sent, once an agent that is not theirs uses it.
                let lent: bool = tx
                    .prepare(
                        "SELECT 1 FROM grant_ g JOIN agent a ON a.name = g.agent \
                         WHERE g.secret = ?1 AND a.owner IS NOT ?2 LIMIT 1",
                    )?
                    .exists(params![name, owner])?;
                if !who.admin && lent && (value.is_some() || bindings.is_some()) {
                    return Err(Error::Forbidden(format!(
                        "secret {name:?} is granted to an agent that is not yours; \
                         only an administrator may change it now"
                    )));
                }
            }
            match (exists, value) {
                (false, None) => {
                    return Err(Error::Invalid("a new secret needs a value".into()));
                }
                (false, Some(value)) => {
                    within_quota(tx, who, "secret")?;
                    let (nonce, sealed) = seal(key, name, value)?;
                    tx.execute(
                        "INSERT INTO secret (name, nonce, sealed, created, owner) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![name, nonce, sealed, now(), who.user],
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
    pub fn delete_secret(&mut self, who: &Who, name: &str) -> Result<Policy, Error> {
        let ((), policy) = self.change(who, "delete secret", name, "", |tx, _| {
            match owner_of(tx, "secret", name)? {
                Some(Owner(owner)) if who.owns(owner.as_deref()) => {}
                Some(_) if holds(tx, who, name)? => {
                    return Err(Error::Forbidden(format!(
                        "secret {name:?} is not yours to delete"
                    )));
                }
                _ => return Err(Error::NotFound(format!("secret {name:?}"))),
            }
            tx.execute("DELETE FROM secret WHERE name = ?1", params![name])?;
            Ok(())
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
        who: &Who,
        name: &str,
        access: Access,
        secrets: &[String],
    ) -> Result<(Secret, Policy), Error> {
        let detail = grant_detail(Some(access), Some(secrets));
        self.change(who, "create agent", name, &detail, |tx, _| {
            if exists(tx, "agent", name)? {
                return Err(Error::Exists(format!("agent {name:?}")));
            }
            if access != Access::Default {
                may_define_rules(tx, who)?;
            }
            within_quota(tx, who, "agent")?;
            let token = generate_token()?;
            tx.execute(
                "INSERT INTO agent (name, token_sha256, all_access, created, owner) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    name,
                    TokenHash::of(&token).to_hex(),
                    access_code(access),
                    now(),
                    who.user
                ],
            )?;
            set_grants(tx, who, name, secrets)?;
            Ok(token)
        })
    }

    /// Makes a new agent that starts out set up as `from` is, and returns its
    /// token: the same owner, the same answer about public addresses, the same
    /// grants, and a place beside `from` in every rule that names it. Unlike a
    /// clone it is an agent in its own right, and is changed apart from `from`
    /// from then on.
    ///
    /// It is all of that or nothing. A user may copy an agent of their own only
    /// when nothing about it was set by an administrator: a grant that stays, or
    /// a rule that is not the user's, was given to that one agent, and a copy
    /// would keep it after the original lost it.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn copy_agent(
        &mut self,
        who: &Who,
        from: &str,
        name: &str,
    ) -> Result<(Secret, Policy), Error> {
        let detail = format!("of {from:?}");
        self.change(who, "copy agent", name, &detail, |tx, _| {
            own_agent(tx, who, from)?;
            if let Some(template) = template_of(tx, from)? {
                return Err(Error::Invalid(format!(
                    "agent {from:?} is a clone of {template:?}; copy that"
                )));
            }
            if exists(tx, "agent", name)? {
                return Err(Error::Exists(format!("agent {name:?}")));
            }
            within_quota(tx, who, "agent")?;
            let (access, owner) = set_up_as(tx, who, from)?;
            let token = generate_token()?;
            tx.execute(
                "INSERT INTO agent (name, token_sha256, all_access, created, owner) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![name, TokenHash::of(&token).to_hex(), access, now(), owner],
            )?;
            stand_beside(tx, who, from, name)?;
            Ok(token)
        })
    }

    /// Makes a clone an agent in its own right: from here on it is as if it had
    /// been a copy of its template. It keeps its name and its token, so whatever
    /// is using it goes on working. It is given the template's owner, answer
    /// about public addresses and grants as they are now, and a place beside the
    /// template in every rule that names it; it no longer expires, and a
    /// provisioner token no longer reaches it.
    ///
    /// Whoever may copy the template may do this, for the result is the same.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn detach_agent(&mut self, who: &Who, name: &str) -> Result<Policy, Error> {
        let ((), policy) = self.change(who, "detach agent", name, "", |tx, _| {
            own_agent(tx, who, name)?;
            let Some(template) = template_of(tx, name)? else {
                return Err(Error::Invalid(format!("agent {name:?} is not a clone")));
            };
            let (access, owner) = set_up_as(tx, who, &template)?;
            // It stops being a clone first: a rule may then name it.
            tx.execute(
                "UPDATE agent SET all_access = ?2, owner = ?3, template = NULL, \
                 expires = NULL, provisioned = 0 WHERE name = ?1",
                params![name, access, owner],
            )?;
            // A clone has no grants of its own. Were a row left from anything, it
            // would be in the way of the template's.
            tx.execute("DELETE FROM grant_ WHERE agent = ?1", params![name])?;
            stand_beside(tx, who, &template, name)
        })?;
        Ok(policy)
    }

    /// Makes a clone of `from` and returns its name and its token. A clone is an
    /// agent with a name and a token of its own and nothing else of its own: its
    /// owner, its answer about public addresses and its grants are its template's,
    /// and a rule that names the template is a rule for it too. It keeps no copy
    /// of any of that, so a change to the template is a change to every clone of
    /// it, and deleting the template deletes them.
    ///
    /// It is named `from-suffix`; with no suffix it is given a random one. With
    /// `expires_in`, in seconds, it is deleted when that time has passed.
    ///
    /// Whoever may change an agent may clone it. A clone gives its owner nothing
    /// the template's token did not, and loses what the template loses.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn clone_agent(
        &mut self,
        who: &Who,
        from: &str,
        suffix: Option<&str>,
        expires_in: Option<i64>,
    ) -> Result<((String, Secret), Policy), Error> {
        self.clone_as(who, from, suffix, expires_in, false)
    }

    /// As [`Store::clone_agent`]. `provisioned` marks a clone made with a
    /// provisioner token, which is the only kind such a token reaches afterwards.
    fn clone_as(
        &mut self,
        who: &Who,
        from: &str,
        suffix: Option<&str>,
        expires_in: Option<i64>,
        provisioned: bool,
    ) -> Result<((String, Secret), Policy), Error> {
        let suffix = match suffix {
            Some(suffix) => suffix.to_string(),
            None => random_suffix()?,
        };
        // The whole name is checked when the policy is built. This keeps what is
        // written to the audit log below to a name's own characters.
        if suffix.is_empty()
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Error::Invalid(
                "a suffix is letters, digits, '.', '_' and '-'".into(),
            ));
        }
        let expires = match expires_in {
            Some(secs) if (1..=MAX_EXPIRY_SECS).contains(&secs) => Some(now_secs() + secs),
            Some(_) => {
                return Err(Error::Invalid(format!(
                    "expires_in is from 1 to {MAX_EXPIRY_SECS} seconds"
                )));
            }
            None => None,
        };
        let name = format!("{from}-{suffix}");
        let detail = format!(
            "of {from:?}{}",
            expires_in.map_or_else(String::new, |secs| format!(", for {secs} seconds"))
        );
        self.change(who, "clone agent", &name, &detail, |tx, _| {
            own_agent(tx, who, from)?;
            if let Some(template) = template_of(tx, from)? {
                return Err(Error::Invalid(format!(
                    "agent {from:?} is a clone of {template:?}; clone that"
                )));
            }
            if exists(tx, "agent", &name)? {
                return Err(Error::Exists(format!("agent {name:?}")));
            }
            within_quota(tx, who, "agent")?;
            let clones: i64 = tx.query_row(
                "SELECT count(*) FROM agent WHERE template = ?1",
                params![from],
                |r| r.get(0),
            )?;
            if clones >= MAX_CLONES {
                return Err(Error::Invalid(format!(
                    "agent {from:?} has {MAX_CLONES} clones, which is the most one may"
                )));
            }
            let owner: Option<String> = tx.query_row(
                "SELECT owner FROM agent WHERE name = ?1",
                params![from],
                |r| r.get(0),
            )?;
            // A clone is its template's owner's and counts as one of theirs,
            // whoever makes it. A program making clones of someone's agent must
            // not leave that person unable to make an agent.
            if let Some(owner) = &owner {
                let admin: bool = tx.query_row(
                    "SELECT admin FROM user_ WHERE id = ?1",
                    params![owner],
                    |r| r.get(0),
                )?;
                within_quota(tx, &Who::user("", owner.as_str(), admin), "agent")?;
            }
            let token = generate_token()?;
            // Its own answer about access is never read; it says no.
            tx.execute(
                "INSERT INTO agent \
                 (name, token_sha256, all_access, created, owner, template, expires, provisioned) \
                 VALUES (?1, ?2, 0, ?3, ?4, ?5, ?6, ?7)",
                params![
                    name,
                    TokenHash::of(&token).to_hex(),
                    now(),
                    owner,
                    from,
                    expires,
                    provisioned
                ],
            )?;
            Ok((name.clone(), token))
        })
    }

    /// Which provisioner token `token` is, if it is one. Every stored token is
    /// compared, each in constant time.
    #[must_use]
    pub fn provisioner(&self, token: &Secret) -> Option<Provisioner> {
        let rows: Vec<(String, String)> = self
            .db
            .prepare("SELECT name, sha256 FROM provisioner")
            .and_then(|mut q| {
                q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<_, _>>()
            })
            .unwrap_or_default();
        let mut found = None;
        for (name, hash) in rows {
            if TokenHash::from_hex(&hash).is_ok_and(|h| h.matches(token)) {
                found = Some(Provisioner { name, sha256: hash });
            }
        }
        found
    }

    /// The provisioner tokens, with the templates each may clone.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn provisioners(&self, who: &Who) -> Result<Vec<ProvisionerView>, Error> {
        who.admin_only("see provisioner tokens")?;
        let rows: Vec<(String, String)> = self
            .db
            .prepare("SELECT name, created FROM provisioner ORDER BY name")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for (name, created) in rows {
            let templates = templates_of(&self.db, &name)?;
            out.push(ProvisionerView {
                name,
                created,
                templates,
            });
        }
        Ok(out)
    }

    /// Makes a provisioner token for these templates and returns it. It is not
    /// stored; this is the only time it exists outside whoever is given it.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn create_provisioner(
        &mut self,
        who: &Who,
        name: &str,
        templates: &[String],
    ) -> Result<(Secret, Policy), Error> {
        who.admin_only("make a provisioner token")?;
        crate::config::check_name(name).map_err(|e| Error::Invalid(format!("{e:#}")))?;
        let detail = format!("templates {templates:?}");
        self.change(who, "create provisioner", name, &detail, |tx, _| {
            if exists(tx, "provisioner", name)? {
                return Err(Error::Exists(format!("provisioner {name:?}")));
            }
            let count: i64 = tx.query_row("SELECT count(*) FROM provisioner", [], |r| r.get(0))?;
            if count >= MAX_PROVISIONERS {
                return Err(Error::Invalid(format!(
                    "there are {MAX_PROVISIONERS} provisioner tokens, which is the most"
                )));
            }
            let token = generate_token()?;
            tx.execute(
                "INSERT INTO provisioner (name, sha256, created) VALUES (?1, ?2, ?3)",
                params![name, TokenHash::of(&token).to_hex(), now()],
            )?;
            set_templates(tx, name, templates)?;
            Ok(token)
        })
    }

    /// Replaces the templates a provisioner token may clone. The clones it has
    /// made of a template taken away stay, and are no longer its to touch.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn set_provisioner(
        &mut self,
        who: &Who,
        name: &str,
        templates: &[String],
    ) -> Result<Policy, Error> {
        who.admin_only("change a provisioner token")?;
        let detail = format!("templates {templates:?}");
        let ((), policy) = self.change(who, "set provisioner", name, &detail, |tx, _| {
            if !exists(tx, "provisioner", name)? {
                return Err(Error::NotFound(format!("provisioner {name:?}")));
            }
            set_templates(tx, name, templates)
        })?;
        Ok(policy)
    }

    /// Deletes a provisioner token. The clones it made stay until they expire or
    /// are deleted.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn delete_provisioner(&mut self, who: &Who, name: &str) -> Result<Policy, Error> {
        who.admin_only("delete a provisioner token")?;
        let ((), policy) = self.change(who, "delete provisioner", name, "", |tx, _| {
            match tx.execute("DELETE FROM provisioner WHERE name = ?1", params![name])? {
                0 => Err(Error::NotFound(format!("provisioner {name:?}"))),
                _ => Ok(()),
            }
        })?;
        Ok(policy)
    }

    /// Makes a clone of one of a provisioner's templates. It always expires: after
    /// `expires_in` seconds, or a day when that is left out.
    ///
    /// # Errors
    ///
    /// See [`Error`]. A template that is not the provisioner's is not there.
    pub fn provision(
        &mut self,
        by: &Provisioner,
        template: &str,
        suffix: Option<&str>,
        expires_in: Option<i64>,
    ) -> Result<((String, Secret), Policy), Error> {
        // Read again here, under the same hold of the store as the change: the
        // token may have lost the template, or been deleted, since it was checked.
        if !theirs(&self.db, by)?.iter().any(|t| t == template) {
            return Err(Error::NotFound(format!("agent {template:?}")));
        }
        let expires_in = expires_in.unwrap_or(PROVISIONED_EXPIRY_SECS);
        self.clone_as(&by.who(), template, suffix, Some(expires_in), true)
    }

    /// The clones of a provisioner's templates that were made with a provisioner
    /// token. A clone someone made by hand is theirs: it may not expire, and a
    /// new token for it would be a credential that outlives this one.
    ///
    /// Each is shown by its name, its template and its times, and nothing of
    /// what it is granted or whose it is: a provisioner token reads no grants.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn provisioned(&self, by: &Provisioner) -> Result<Vec<CloneView>, Error> {
        let mut query = self.db.prepare(
            "SELECT a.name, a.template, a.created, a.expires FROM agent a \
             JOIN provisioner_template t ON t.template = a.template \
             JOIN provisioner p ON p.name = t.provisioner \
             WHERE p.name = ?1 AND p.sha256 = ?2 AND a.provisioned = 1 ORDER BY a.name",
        )?;
        let rows = query
            .query_map(params![by.name, by.sha256], |r| {
                Ok(CloneView {
                    name: r.get(0)?,
                    template: r.get(1)?,
                    created: r.get(2)?,
                    expires: r.get::<_, Option<i64>>(3)?.and_then(timestamp),
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// Fails unless `name` is a clone of one of the provisioner's templates, made
    /// with a provisioner token. Any other agent is not there.
    fn provisioned_agent(&self, by: &Provisioner, name: &str) -> Result<(), Error> {
        let templates = theirs(&self.db, by)?;
        let clone: Option<(Option<String>, bool)> = self
            .db
            .query_row(
                "SELECT template, provisioned FROM agent WHERE name = ?1",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match clone {
            Some((Some(template), true)) if templates.contains(&template) => Ok(()),
            _ => Err(Error::NotFound(format!("agent {name:?}"))),
        }
    }

    /// Deletes a clone of one of a provisioner's templates.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn unprovision(&mut self, by: &Provisioner, name: &str) -> Result<Policy, Error> {
        self.provisioned_agent(by, name)?;
        self.delete_agent(&by.who(), name)
    }

    /// Replaces the token of a clone of one of a provisioner's templates.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn reissue(&mut self, by: &Provisioner, name: &str) -> Result<(Secret, Policy), Error> {
        self.provisioned_agent(by, name)?;
        self.rotate_agent_token(&by.who(), name)
    }

    /// Changes what an agent is granted. A part left out is kept; `secrets` replaces
    /// the whole set.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn update_agent(
        &mut self,
        who: &Who,
        name: &str,
        access: Option<Access>,
        secrets: Option<&[String]>,
    ) -> Result<Policy, Error> {
        let detail = grant_detail(access, secrets);
        let ((), policy) = self.change(who, "update agent", name, &detail, |tx, _| {
            own_agent(tx, who, name)?;
            not_a_clone(tx, name)?;
            if let Some(access) = access {
                may_define_rules(tx, who)?;
                tx.execute(
                    "UPDATE agent SET all_access = ?2 WHERE name = ?1",
                    params![name, access_code(access)],
                )?;
            }
            if let Some(secrets) = secrets {
                set_grants(tx, who, name, secrets)?;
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
    pub fn rotate_agent_token(&mut self, who: &Who, name: &str) -> Result<(Secret, Policy), Error> {
        self.change(who, "rotate agent token", name, "", |tx, _| {
            own_agent(tx, who, name)?;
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

    /// The address agents are told to reach the proxy at, when one has been set.
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read.
    pub fn proxy_address(&self) -> anyhow::Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT value FROM setting WHERE key = ?1",
                params![PROXY_ADDRESS],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Sets the address agents are told to reach the proxy at: `host` or
    /// `host:port`. `None` goes back to the address the proxy listens on. It
    /// changes what people are shown and nothing the proxy does.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn set_proxy_address(&mut self, who: &Who, address: Option<&str>) -> Result<Policy, Error> {
        who.admin_only("set the proxy's address")?;
        if let Some(address) = address {
            proxy_address(address).map_err(Error::Invalid)?;
        }
        let detail = address.unwrap_or("the address it listens on");
        self.change(who, "set proxy address", "", detail, |tx, _| {
            match address {
                Some(address) => tx.execute(
                    "INSERT INTO setting (key, value) VALUES (?1, ?2) \
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![PROXY_ADDRESS, address],
                )?,
                None => tx.execute("DELETE FROM setting WHERE key = ?1", params![PROXY_ADDRESS])?,
            };
            Ok(())
        })
        // Every change gives its policy back: it may have deleted clones whose
        // time had passed, and the proxy must be given the policy without them.
        .map(|((), policy)| policy)
    }

    /// Sets either or both settings in one change, so that a request for both is
    /// done whole or not at all. `address` is `Some(None)` to go back to the
    /// address the proxy listens on.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn put_settings(
        &mut self,
        who: &Who,
        default_access: Option<bool>,
        address: Option<Option<&str>>,
    ) -> Result<Policy, Error> {
        who.admin_only("change the settings")?;
        if let Some(Some(address)) = address {
            proxy_address(address).map_err(Error::Invalid)?;
        }
        let mut detail = Vec::new();
        if let Some(on) = default_access {
            detail.push(format!(
                "default access {}",
                if on { "allow" } else { "deny" }
            ));
        }
        if let Some(address) = address {
            detail.push(format!(
                "proxy address {}",
                address.unwrap_or("the one it listens on")
            ));
        }
        let detail = detail.join(", ");
        let ((), policy) = self.change(who, "change settings", "", &detail, |tx, _| {
            let set = |key: &str, value: Option<&str>| match value {
                Some(value) => tx.execute(
                    "INSERT INTO setting (key, value) VALUES (?1, ?2) \
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![key, value],
                ),
                None => tx.execute("DELETE FROM setting WHERE key = ?1", params![key]),
            };
            if let Some(on) = default_access {
                set(DEFAULT_ACCESS, Some(if on { "true" } else { "false" }))?;
            }
            if let Some(address) = address {
                set(PROXY_ADDRESS, address)?;
            }
            Ok(())
        })?;
        Ok(policy)
    }

    /// Sets the default that agents follow unless they say otherwise.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn set_default_access(&mut self, who: &Who, on: bool) -> Result<Policy, Error> {
        let detail = if on {
            "any public address"
        } else {
            "approved endpoints only"
        };
        who.admin_only("set the default access")?;
        let ((), policy) = self.change(who, "set default access", "", detail, |tx, _| {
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
    pub fn delete_agent(&mut self, who: &Who, name: &str) -> Result<Policy, Error> {
        let ((), policy) = self.change(who, "delete agent", name, "", |tx, _| {
            own_agent(tx, who, name)?;
            // Deleting an agent deletes the rules that name only it. A rule someone
            // else made about it is not the owner's to delete that way.
            if !who.admin {
                let others: Vec<String> = tx
                    .prepare("SELECT spec FROM rule WHERE owner IS NOT ?1")?
                    .query_map(params![who.user], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                for spec in others {
                    let rule: RawRule = from_json(&spec)?;
                    if rule.agents.is_some_and(|a| a.iter().any(|a| a == name)) {
                        return Err(Error::Forbidden(format!(
                            "a rule an administrator made names agent {name:?}; \
                             ask an administrator to delete it"
                        )));
                    }
                }
            }
            remove_agent(tx, &who.actor, name)
        })?;
        Ok(policy)
    }

    /// Adds a network rule and returns its id.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn add_rule(&mut self, who: &Who, rule: &RawRule) -> Result<(i64, Policy), Error> {
        let detail = to_json(rule)?;
        self.change(who, "add rule", "", &detail, |tx, _| {
            within_quota(tx, who, "rule")?;
            may_make_rule(tx, who, rule)?;
            let owner = rule_owner(tx, who.user.as_deref(), rule)?;
            tx.execute(
                "INSERT INTO rule (spec, owner) VALUES (?1, ?2)",
                params![detail, owner],
            )?;
            Ok(tx.last_insert_rowid())
        })
    }

    /// Replaces a network rule, which keeps its id. Whoever may delete the rule
    /// and may make the new one may do this.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn put_rule(&mut self, who: &Who, id: i64, rule: &RawRule) -> Result<Policy, Error> {
        let detail = to_json(rule)?;
        let target = id.to_string();
        let ((), policy) = self.change(who, "change rule", &target, &detail, |tx, _| {
            let old = rule_to_change(tx, who, id, "change")?;
            may_make_rule(tx, who, rule)?;
            // It stays its owner's only when its owner is who changes it. A user's
            // rule that an administrator changes is the system's from then on: it
            // may now deny, and its old owner must not be able to delete what was
            // imposed. A system rule never becomes a person's by being changed: it
            // would go when they do.
            let owner = match old {
                Some(owner) if who.user.as_deref() == Some(owner.as_str()) => {
                    rule_owner(tx, Some(&owner), rule)?
                }
                _ => None,
            };
            // Whatever it was, it is now what the person changing it decided: it
            // no longer counts as one that came with an agent.
            tx.execute(
                "UPDATE rule SET spec = ?1, owner = ?2, carried = 0 WHERE id = ?3",
                params![detail, owner, id],
            )?;
            Ok(())
        })?;
        Ok(policy)
    }

    /// Deletes a network rule.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn delete_rule(&mut self, who: &Who, id: i64) -> Result<Policy, Error> {
        let target = id.to_string();
        let ((), policy) = self.change(who, "delete rule", &target, "", |tx, _| {
            rule_to_change(tx, who, id, "delete")?;
            tx.execute("DELETE FROM rule WHERE id = ?1", params![id])?;
            Ok(())
        })?;
        Ok(policy)
    }

    /// The secrets the caller can see, without their values: all of them for an
    /// administrator, and for a user those they hold.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn secrets(&self, who: &Who) -> anyhow::Result<Vec<SecretView>> {
        let mut query = self
            .db
            .prepare("SELECT name, created, owner, shared FROM secret ORDER BY name")?;
        let rows: Vec<(String, String, Option<String>, bool)> = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for (name, created, owner, shared) in rows {
            let held = holds(&self.db, who, &name).map_err(internal)?;
            // A user also sees what an administrator granted to their agents.
            let granted: bool = self
                .db
                .prepare(
                    "SELECT 1 FROM grant_ g JOIN agent a ON a.name = g.agent \
                     WHERE g.secret = ?1 AND a.owner = ?2",
                )?
                .exists(params![name, who.scope()])?;
            if !held && !granted {
                continue;
            }
            let bindings = strings(
                &self.db,
                "SELECT spec FROM binding WHERE secret = ?1 ORDER BY id",
                &name,
            )?
            .iter()
            .map(|spec| from_json(spec))
            .collect::<anyhow::Result<_>>()?;
            // A user is not told which of other people's agents use a secret.
            let agents = self
                .db
                .prepare(
                    // A clone uses what its template is granted.
                    "SELECT a.name FROM grant_ g \
                     JOIN agent a ON COALESCE(a.template, a.name) = g.agent \
                     WHERE g.secret = ?1 AND (?2 IS NULL OR a.owner = ?2) ORDER BY a.name",
                )?
                .query_map(params![name, who.scope()], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            let shared_with = |table: &str, column: &str| -> anyhow::Result<Vec<String>> {
                if !who.is_admin() {
                    return Ok(Vec::new());
                }
                strings(
                    &self.db,
                    &format!("SELECT {column} FROM {table} WHERE secret = ?1 ORDER BY {column}"),
                    &name,
                )
            };
            out.push(SecretView {
                mine: who.owns(owner.as_deref()),
                held,
                users: shared_with("secret_user", "user")?,
                groups: shared_with("secret_group", "grp")?,
                name,
                created,
                owner,
                shared,
                bindings,
                agents,
            });
        }
        Ok(out)
    }

    /// Says who holds a system secret: every user, the users named, and the
    /// members of the provider's groups named. A part left out is kept.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may, and only for a secret that belongs
    /// to the system.
    pub fn share_secret(
        &mut self,
        who: &Who,
        name: &str,
        shared: Option<bool>,
        users: Option<&[String]>,
        groups: Option<&[String]>,
    ) -> Result<Policy, Error> {
        who.admin_only("share a secret")?;
        let list =
            |v: Option<&[String]>| v.map_or("kept".to_string(), |v| format!("[{}]", v.join(", ")));
        let detail = format!(
            "every user {}, users {}, groups {}",
            shared.map_or("kept".to_string(), |s| s.to_string()),
            list(users),
            list(groups)
        );
        let ((), policy) = self.change(who, "share secret", name, &detail, |tx, _| {
            match owner_of(tx, "secret", name)? {
                None => return Err(Error::NotFound(format!("secret {name:?}"))),
                Some(Owner(Some(_))) => {
                    return Err(Error::Invalid(format!(
                        "secret {name:?} belongs to a user; only a system secret is shared"
                    )));
                }
                Some(Owner(None)) => {}
            }
            if let Some(shared) = shared {
                tx.execute(
                    "UPDATE secret SET shared = ?2 WHERE name = ?1",
                    params![name, shared],
                )?;
            }
            if let Some(users) = users {
                tx.execute("DELETE FROM secret_user WHERE secret = ?1", params![name])?;
                for user in users {
                    if !user_exists(tx, user)? {
                        return Err(Error::Invalid(format!("there is no user {user:?}")));
                    }
                    tx.execute(
                        "INSERT OR IGNORE INTO secret_user (secret, user) VALUES (?1, ?2)",
                        params![name, user],
                    )?;
                }
            }
            if let Some(groups) = groups {
                if groups.len() > MAX_GROUPS {
                    return Err(Error::Invalid("too many groups".into()));
                }
                tx.execute("DELETE FROM secret_group WHERE secret = ?1", params![name])?;
                for group in groups {
                    if group.is_empty()
                        || group.len() > MAX_GROUP_BYTES
                        || group.chars().any(char::is_control)
                    {
                        return Err(Error::Invalid("a group name is empty or too long".into()));
                    }
                    tx.execute(
                        "INSERT OR IGNORE INTO secret_group (secret, grp) VALUES (?1, ?2)",
                        params![name, group],
                    )?;
                }
            }
            Ok(())
        })?;
        Ok(policy)
    }

    /// Gives a secret to a user, or to the system with `None`. A secret that leaves
    /// the system is no longer shared with anyone.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn set_secret_owner(
        &mut self,
        who: &Who,
        name: &str,
        owner: Option<&str>,
    ) -> Result<Policy, Error> {
        who.admin_only("give a secret to someone")?;
        let detail = format!("owner {}", owner.unwrap_or("system"));
        let ((), policy) = self.change(who, "set secret owner", name, &detail, |tx, _| {
            if let Some(owner) = owner {
                if !user_exists(tx, owner)? {
                    return Err(Error::Invalid(format!("there is no user {owner:?}")));
                }
                tx.execute("DELETE FROM secret_user WHERE secret = ?1", params![name])?;
                tx.execute("DELETE FROM secret_group WHERE secret = ?1", params![name])?;
            }
            match tx.execute(
                "UPDATE secret SET owner = ?2, shared = (shared AND ?2 IS NULL) WHERE name = ?1",
                params![name, owner],
            )? {
                0 => Err(Error::NotFound(format!("secret {name:?}"))),
                _ => Ok(()),
            }
        })?;
        Ok(policy)
    }

    /// Gives an agent to a user, or to the system with `None`. The agent goes on
    /// doing what it did: it keeps its token, its grants, its rules and its answer
    /// about public addresses. What the new owner could not have set up
    /// themselves they may take away and may not put back.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn set_agent_owner(
        &mut self,
        who: &Who,
        name: &str,
        owner: Option<&str>,
    ) -> Result<Policy, Error> {
        who.admin_only("give an agent to someone")?;
        let detail = format!("owner {}", owner.unwrap_or("system"));
        let ((), policy) = self.change(who, "set agent owner", name, &detail, |tx, _| {
            if let Some(owner) = owner
                && !user_exists(tx, owner)?
            {
                return Err(Error::Invalid(format!("there is no user {owner:?}")));
            }
            let Some(Owner(before)) = owner_of(tx, "agent", name)? else {
                return Err(Error::NotFound(format!("agent {name:?}")));
            };
            // A clone is its template's owner's, and a template's clones hold
            // tokens its old owner knows.
            not_a_clone(tx, name)?;
            if tx
                .prepare("SELECT 1 FROM agent WHERE template = ?1")?
                .exists(params![name])?
            {
                return Err(Error::Invalid(format!(
                    "agent {name:?} has clones; delete them first"
                )));
            }
            // A provisioner token was given this agent as it was: the system's,
            // or someone's. It does not go on making clones of it for the next.
            if tx
                .prepare("SELECT 1 FROM provisioner_template WHERE template = ?1")?
                .exists(params![name])?
            {
                return Err(Error::Invalid(format!(
                    "a provisioner token makes clones of agent {name:?}; \
                     take it off that token first"
                )));
            }
            if before.as_deref() == owner {
                return Ok(());
            }
            tx.execute(
                "UPDATE agent SET owner = ?2 WHERE name = ?1",
                params![name, owner],
            )?;
            // The agent is to go on doing what it does. Nothing about it changes
            // but whose it is: its token, its answer about public addresses, its
            // grants and its rules all come with it.
            //
            // A grant of what the new owner does not hold becomes one that stays,
            // as if the administrator doing this had made it. The new owner may
            // take it away and may not make it again (`set_grants`). A grant of
            // what they do hold is theirs like any they make, whatever it was
            // under the last owner: it goes if they stop holding the secret.
            if let Some(owner) = owner {
                tx.execute(
                    &format!(
                        "UPDATE grant_ SET by_admin = NOT EXISTS ( \
                             SELECT 1 FROM secret s WHERE s.name = grant_.secret AND {}) \
                         WHERE agent = ?1",
                        held_by("?2")
                    ),
                    params![name, owner],
                )?;
            }
            if let Some(before) = &before {
                carry_rules(tx, name, before, owner)?;
            }
            Ok(())
        })?;
        Ok(policy)
    }

    /// The agents the caller can see: all for an administrator, their own for a user.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn agents(&self, who: &Who) -> anyhow::Result<Vec<AgentView>> {
        // A clone is shown with what its template has.
        let mut query = self.db.prepare(
            "SELECT a.name, a.created, t.all_access, a.owner, a.template, a.expires \
             FROM agent a JOIN agent t ON t.name = COALESCE(a.template, a.name) \
             WHERE ?1 IS NULL OR a.owner = ?1 ORDER BY a.name",
        )?;
        let rows = query
            .query_map(params![who.scope()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::new();
        for (name, created, all_access, owner, template, expires) in rows {
            let secrets = strings(&self.db, GRANTS_SHOWN, template.as_deref().unwrap_or(&name))?;
            out.push(AgentView {
                name,
                created,
                owner,
                access: access_from(all_access),
                secrets,
                template,
                expires: expires.and_then(timestamp),
            });
        }
        Ok(out)
    }

    /// The rules the caller can see, in the order the policy numbers them. A user
    /// sees the rules that touch their agents, with other people's agents left out.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn rules(&self, who: &Who) -> anyhow::Result<Vec<RuleView>> {
        let mut query = self
            .db
            .prepare("SELECT id, spec, owner FROM rule ORDER BY id")?;
        let rows: Vec<(i64, String, Option<String>)> = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        let own: Option<Vec<String>> = if who.is_admin() {
            None
        } else {
            Some(self.agents(who)?.into_iter().map(|a| a.name).collect())
        };
        let mut out = Vec::new();
        for (id, spec, owner) in rows {
            let mut rule: RawRule = from_json(&spec)?;
            if let Some(own) = &own {
                // What of this rule is about the caller: their agents, and
                // themselves. A rule that names people and is about none of that
                // is not shown.
                let me = who.user.as_ref();
                let whole = serde_json::to_string(&rule)?;
                let names_me = rule
                    .users
                    .as_ref()
                    .is_some_and(|u| me.is_some_and(|m| u.contains(m)));
                let scoped = rule.agents.is_some() || rule.users.is_some() || rule.groups.is_some();
                // Of the groups, the ones the caller is in.
                if let (Some(groups), Some(me)) = (rule.groups.as_mut(), me) {
                    let mine = strings(&self.db, "SELECT grp FROM user_group WHERE user = ?1", me)?;
                    groups.retain(|g| mine.contains(g));
                }
                if rule.groups.as_ref().is_some_and(Vec::is_empty) {
                    rule.groups = None;
                }
                if let Some(named) = rule.agents.as_mut() {
                    named.retain(|a| own.contains(a));
                }
                if rule.agents.as_ref().is_some_and(Vec::is_empty) {
                    rule.agents = None;
                }
                rule.users = names_me.then(|| me.cloned().into_iter().collect());
                if scoped && rule.agents.is_none() && rule.users.is_none() && rule.groups.is_none()
                {
                    continue;
                }
                // What a rule is for may speak of those it names. Whoever is shown
                // less than the whole rule is not shown that.
                if serde_json::to_string(&rule)? != whole {
                    rule.description = None;
                }
            }
            out.push(RuleView {
                id,
                mine: who.owns(owner.as_deref()),
                owner,
                rule,
            });
        }
        Ok(out)
    }

    /// Records that a person signed in, and says how they stand, with the policy as
    /// it is now that their groups are known. Someone new is
    /// admitted at once when `admin`, and otherwise waits for an administrator.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read or written, and when too many people
    /// who were never admitted are already waiting.
    pub fn sign_in(
        &mut self,
        id: &str,
        label: &str,
        admin: bool,
        groups: &[String],
    ) -> anyhow::Result<(UserView, Policy)> {
        self.sign_in_as(id, label, None, admin, groups)
    }

    /// [`Store::sign_in`], with what the provider calls the person. The name is
    /// for showing and is as the last sign-in gave it.
    ///
    /// # Errors
    ///
    /// As [`Store::sign_in`].
    pub fn sign_in_as(
        &mut self,
        id: &str,
        label: &str,
        name: Option<&str>,
        admin: bool,
        groups: &[String],
    ) -> anyhow::Result<(UserView, Policy)> {
        let tx = self.db.transaction()?;
        if !user_exists(&tx, id).map_err(internal)? {
            let waiting: i64 =
                tx.query_row("SELECT count(*) FROM user_ WHERE admitted = 0", [], |r| {
                    r.get(0)
                })?;
            if !admin && waiting >= MAX_WAITING {
                bail!("too many people are waiting to be admitted");
            }
            tx.execute(
                "INSERT INTO user_ (id, label, admitted, rules, created, seen) \
                 VALUES (?1, ?2, ?3, 0, ?4, ?4)",
                params![id, label, admin, now()],
            )?;
            tx.execute(
                "INSERT INTO audit (time, actor, action, target, detail) \
                 VALUES (?1, ?2, 'first sign-in', ?3, ?4)",
                params![
                    now(),
                    format!("user:{label}"),
                    id,
                    if admin {
                        "admitted as an administrator"
                    } else {
                        "waiting to be admitted"
                    }
                ],
            )?;
        }
        // An administrator is always admitted; that is decided by the configuration.
        let was_admin: bool =
            tx.query_row("SELECT admin FROM user_ WHERE id = ?1", params![id], |r| {
                r.get(0)
            })?;
        tx.execute(
            "UPDATE user_ SET label = ?2, seen = ?3, admitted = admitted OR ?4, admin = ?4, \
             name = ?5 WHERE id = ?1",
            params![id, label, now(), admin, name],
        )?;
        if was_admin && !admin {
            demote(&tx, id).map_err(internal)?;
        }
        // Their groups are as the provider gave them this time. Sharing by group
        // follows them, so the agents' grants are checked again below.
        tx.execute("DELETE FROM user_group WHERE user = ?1", params![id])?;
        // All of them or none: a group left out would be a deny rule not applied.
        if groups.len() > MAX_GROUPS || groups.iter().any(|g| g.len() > MAX_GROUP_BYTES) {
            anyhow::bail!("the sign-in carries more groups, or a longer group name, than is kept");
        }
        for group in groups.iter().filter(|g| !g.is_empty()) {
            tx.execute(
                "INSERT OR IGNORE INTO user_group (user, grp) VALUES (?1, ?2)",
                params![id, group],
            )?;
        }
        prune_grants(&tx).map_err(internal)?;
        let policy = load_policy(&tx, &self.key)?;
        tx.commit()?;
        let user = self
            .user(id)?
            .ok_or_else(|| anyhow!("the user just recorded is missing"))?;
        Ok((user, policy))
    }

    /// Takes from everyone recorded as an administrator whom `still` no longer
    /// calls one what only an administrator may set. Run at start: someone taken
    /// off the list may never sign in again to be found out.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read or written.
    pub fn demote_unless(
        &mut self,
        still: &dyn Fn(&UserView) -> bool,
    ) -> anyhow::Result<Option<Policy>> {
        let gone: Vec<UserView> = self
            .all_users()?
            .into_iter()
            .filter(|u| u.admin && !still(u))
            .collect();
        if gone.is_empty() {
            return Ok(None);
        }
        let tx = self.db.transaction()?;
        for user in &gone {
            tx.execute("UPDATE user_ SET admin = 0 WHERE id = ?1", params![user.id])?;
            demote(&tx, &user.id).map_err(internal)?;
            tx.execute(
                "INSERT INTO audit (time, actor, action, target, detail) \
                 VALUES (?1, 'system', 'demote', ?2, 'no longer an administrator')",
                params![now(), user.id],
            )?;
        }
        prune_grants(&tx).map_err(internal)?;
        let policy = load_policy(&tx, &self.key)?;
        tx.commit()?;
        Ok(Some(policy))
    }

    /// One user, if there is such a user.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn user(&self, id: &str) -> anyhow::Result<Option<UserView>> {
        Ok(self.all_users()?.into_iter().find(|u| u.id == id))
    }

    /// Every user.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn users(&self, who: &Who) -> Result<Vec<UserView>, Error> {
        who.admin_only("list users")?;
        Ok(self.all_users()?)
    }

    fn all_users(&self) -> anyhow::Result<Vec<UserView>> {
        let mut query = self.db.prepare(
            "SELECT id, label, admitted, rules, created, seen, \
                 (SELECT count(*) FROM agent WHERE owner = user_.id), \
                 (SELECT count(*) FROM secret WHERE owner = user_.id), admin, name \
             FROM user_ ORDER BY coalesce(name, label), id",
        )?;
        let rows = query
            .query_map([], |r| {
                Ok(UserView {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    name: r.get(9)?,
                    admitted: r.get(2)?,
                    rules: r.get(3)?,
                    admin: r.get(8)?,
                    groups: Vec::new(),
                    created: r.get(4)?,
                    seen: r.get(5)?,
                    agents: r.get(6)?,
                    secrets: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<UserView>, _>>()?;
        rows.into_iter()
            .map(|mut user| {
                user.groups = strings(
                    &self.db,
                    "SELECT grp FROM user_group WHERE user = ?1 ORDER BY grp",
                    &user.id,
                )?;
                Ok(user)
            })
            .collect()
    }

    /// Admits a user or shuts them out, and says whether they may define network
    /// rules. A part left out is kept. A user who is shut out cannot sign in; their
    /// agents go on working until they are deleted.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn update_user(
        &mut self,
        who: &Who,
        id: &str,
        admitted: Option<bool>,
        rules: Option<bool>,
    ) -> Result<Policy, Error> {
        who.admin_only("change a user")?;
        let word = |v: Option<bool>| v.map_or("kept".to_string(), |v| v.to_string());
        let detail = format!("admitted {}, rules {}", word(admitted), word(rules));
        let ((), policy) = self.change(who, "update user", id, &detail, |tx, _| {
            if !user_exists(tx, id)? {
                return Err(Error::NotFound(format!("user {id:?}")));
            }
            tx.execute(
                "UPDATE user_ SET admitted = coalesce(?2, admitted), rules = coalesce(?3, rules) \
                 WHERE id = ?1",
                params![id, admitted, rules],
            )?;
            if rules == Some(false) {
                // What they decided while they were allowed to goes with the
                // permission: their rules, and their agents' own yes on access. A no stays a no.
                drop_rules_of(tx, id)?;
                tx.execute(
                    "UPDATE agent SET all_access = 2 WHERE owner = ?1 AND all_access = 1",
                    params![id],
                )?;
            }
            Ok(())
        })?;
        Ok(policy)
    }

    /// Whether any rule or any sharing is by group.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn uses_groups(&self) -> anyhow::Result<bool> {
        if self
            .db
            .prepare("SELECT 1 FROM secret_group LIMIT 1")?
            .exists([])?
        {
            return Ok(true);
        }
        let specs: Vec<String> = self
            .db
            .prepare("SELECT spec FROM rule")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for spec in specs {
            if from_json::<RawRule>(&spec)?.groups.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Forgets the groups a user had at their last sign-in. A sign-in that says
    /// nothing of groups is refused while the person has some, so that they cannot
    /// drop them; this is how an administrator lets such a person back in.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn clear_groups(&mut self, who: &Who, id: &str) -> Result<Policy, Error> {
        who.admin_only("clear a user's groups")?;
        let ((), policy) = self.change(who, "clear groups", id, "", |tx, _| {
            if !user_exists(tx, id)? {
                return Err(Error::NotFound(format!("user {id:?}")));
            }
            tx.execute("DELETE FROM user_group WHERE user = ?1", params![id])?;
            Ok(())
        })?;
        Ok(policy)
    }

    /// Ties the store's users to the provider they signed in at.
    ///
    /// A user is known by the subject the provider gives them, and a subject means
    /// something at one provider only: at another it may be someone else.
    ///
    /// # Errors
    ///
    /// Fails when the store has users from a different issuer.
    pub fn pin_issuer(&self, issuer: &str) -> anyhow::Result<()> {
        let pinned: Option<String> = self
            .db
            .query_row("SELECT value FROM setting WHERE key = 'issuer'", [], |r| {
                r.get(0)
            })
            .optional()?;
        let users: i64 = self
            .db
            .query_row("SELECT count(*) FROM user_", [], |r| r.get(0))?;
        if let Some(pinned) = &pinned
            && pinned != issuer
            && users > 0
        {
            bail!(
                "the store's users signed in at {pinned}, and [oidc] now names {issuer}: \
                 the same subject there may be a different person. Delete the users, or \
                 use a new store"
            );
        }
        self.db.execute(
            "INSERT INTO setting (key, value) VALUES ('issuer', ?1) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![issuer],
        )?;
        Ok(())
    }

    /// Deletes a user with their agents, secrets and rules.
    ///
    /// # Errors
    ///
    /// See [`Error`]. Only an administrator may.
    pub fn delete_user(&mut self, who: &Who, id: &str) -> Result<Policy, Error> {
        who.admin_only("delete a user")?;
        let ((), policy) = self.change(who, "delete user", id, "", |tx, _| {
            // Their agents go first, one at a time, so that each comes out of the
            // rules that name it.
            let agents: Vec<String> = tx
                .prepare("SELECT name FROM agent WHERE owner = ?1")?
                .query_map(params![id], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            for agent in agents {
                remove_agent(tx, &who.actor, &agent)?;
            }
            // They come out of the rules that name them; a rule left naming no one
            // is deleted, for it would otherwise be a rule for every agent.
            let rules: Vec<(i64, String)> = tx
                .prepare("SELECT id, spec FROM rule")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            for (rule_id, spec) in rules {
                let mut rule: RawRule = serde_json::from_str(&spec).map_err(|_| {
                    Error::Internal(anyhow!("rule {rule_id} in the store is not valid"))
                })?;
                let Some(users) = rule.users.as_mut() else {
                    continue;
                };
                let before = users.len();
                users.retain(|u| u != id);
                if users.is_empty() && rule.agents.is_none() && rule.groups.is_none() {
                    tx.execute("DELETE FROM rule WHERE id = ?1", params![rule_id])?;
                } else if users.len() != before {
                    if users.is_empty() {
                        rule.users = None;
                    }
                    tx.execute(
                        "UPDATE rule SET spec = ?1 WHERE id = ?2",
                        params![to_json(&rule)?, rule_id],
                    )?;
                }
            }
            match tx.execute("DELETE FROM user_ WHERE id = ?1", params![id])? {
                0 => Err(Error::NotFound(format!("user {id:?}"))),
                _ => Ok(()),
            }
        })?;
        Ok(policy)
    }

    /// The most recent management changes, newest first.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read.
    pub fn audit(
        &self,
        who: &Who,
        limit: u32,
        before: Option<i64>,
    ) -> Result<Vec<AuditView>, Error> {
        who.admin_only("read the audit log")?;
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
const PROXY_ADDRESS: &str = "proxy_address";

/// Reads `host` or `host:port` (`[address]:port` for IPv6) as the host and the
/// port, if one is given.
///
/// # Errors
///
/// Says what is wrong with it. It ends up inside a URL that people paste into a
/// shell, so it is a host name or an address and a port, and nothing else.
pub fn proxy_address(text: &str) -> Result<(String, Option<u16>), String> {
    let wrong = || "the address is a host name or an address, then optionally :port".to_string();
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(wrong)?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port),
            None if after.is_empty() => None,
            None => return Err(wrong()),
        };
        if !host.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_ipv6()) {
            return Err(wrong());
        }
        (format!("[{host}]"), port)
    } else {
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        };
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
        if host.len() > 253 || !host.chars().all(plain) || crate::net::Host::parse(host).is_err() {
            return Err(wrong());
        }
        (host.to_string(), port)
    };
    let port = port
        .map(|p| {
            p.parse::<u16>()
                .ok()
                .filter(|n| *n != 0 && p.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(wrong)
        })
        .transpose()?;
    Ok((host, port))
}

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
        // As text on one line, whatever the caller put between the words.
        let plain = |grant: &String| -> String {
            grant
                .chars()
                .filter(|c| !c.is_whitespace() && !c.is_control())
                .collect()
        };
        let grants: Vec<String> = secrets.iter().map(plain).collect();
        parts.push(format!("secrets [{}]", grants.join(", ")));
    }
    parts.join(", ")
}

fn set_grants(
    tx: &Transaction<'_>,
    who: &Who,
    agent: &str,
    secrets: &[String],
) -> Result<(), Error> {
    if secrets.len() > MAX_GRANTS {
        return Err(Error::Invalid(format!(
            "an agent is granted at most {MAX_GRANTS} secrets"
        )));
    }
    // A grant written with `!` after it stays whatever the agent's owner holds.
    // Only an administrator makes one. The owner may send one back as it was, to
    // keep it, or leave it out.
    let before: Vec<(String, String, bool)> = tx
        .prepare("SELECT secret, access, by_admin FROM grant_ WHERE agent = ?1")?
        .query_map(params![agent], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let owner = owner_of(tx, "agent", agent)?.and_then(|Owner(owner)| owner);
    tx.execute("DELETE FROM grant_ WHERE agent = ?1", params![agent])?;
    for grant in secrets {
        let (grant, stays) = grant
            .strip_suffix('!')
            .map_or((grant.as_str(), false), |grant| (grant, true));
        let (secret, methods) = parse_grant(grant).map_err(|e| Error::Invalid(format!("{e:#}")))?;
        // Kept as the methods themselves, so that what `read` stands for can change
        // without changing what was granted.
        let access = methods.map_or_else(
            || "*".to_string(),
            |m| m.iter().map(Method::as_str).collect::<Vec<_>>().join(","),
        );
        let same = |was: &String| {
            let set = |text: &str| {
                text.split(',')
                    .map(str::to_string)
                    .collect::<std::collections::BTreeSet<_>>()
            };
            set(was) == set(&access)
        };
        let kept = before
            .iter()
            .any(|(name, was, by_admin)| name == secret && *by_admin && same(was));
        if stays && !who.is_admin() && !kept {
            return Err(Error::Forbidden(
                "only an administrator makes a grant that stays".into(),
            ));
        }
        if !stays {
            // What does not stay is the owner's to have: they must hold it, or it
            // would be gone again before this change ended.
            let holder = match &owner {
                Some(owner) => Who::user("", owner.as_str(), false),
                None => Who::system(""),
            };
            if !holds(tx, who, secret)? || !holds(tx, &holder, secret)? {
                return Err(if who.is_admin() && exists(tx, "secret", secret)? {
                    Error::Invalid(format!(
                        "the agent's owner does not hold secret {secret:?}; \
                         grant it as one that stays"
                    ))
                } else {
                    Error::Invalid(format!("secret {secret:?} is not defined"))
                });
            }
        } else if who.is_admin() && !exists(tx, "secret", secret)? {
            return Err(Error::Invalid(format!("secret {secret:?} is not defined")));
        }
        let by_admin = stays;
        let added = tx.execute(
            "INSERT OR IGNORE INTO grant_ (agent, secret, access, by_admin) \
             VALUES (?1, ?2, ?3, ?4)",
            params![agent, secret, access, by_admin],
        )?;
        if added == 0 {
            return Err(Error::Invalid(format!("secret {secret:?} is listed twice")));
        }
    }
    Ok(())
}

/// Whether `who` may make an agent that is set up as `from` is, and the answer
/// about public addresses and the owner such an agent has.
///
/// A user may do so with an agent of their own only when nothing about it was
/// set by an administrator: the new agent would keep that after `from` lost it.
fn set_up_as(tx: &Transaction<'_>, who: &Who, from: &str) -> Result<(i64, Option<String>), Error> {
    let (access, owner): (i64, Option<String>) = tx.query_row(
        "SELECT all_access, owner FROM agent WHERE name = ?1",
        params![from],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if access_from(access) == Access::Yes {
        may_define_rules(tx, who)?;
    }
    if !who.is_admin()
        && tx
            .prepare("SELECT 1 FROM grant_ WHERE agent = ?1 AND by_admin = 1")?
            .exists(params![from])?
    {
        return Err(set_up_by_admin(from));
    }
    Ok((access, owner))
}

fn set_up_by_admin(from: &str) -> Error {
    Error::Forbidden(format!(
        "an administrator set up part of agent {from:?}; ask an administrator to do this"
    ))
}

/// Gives agent `name`, which has no grants and is in no rule, the grants of
/// `from` and a place beside it in every rule that names it.
fn stand_beside(tx: &Transaction<'_>, who: &Who, from: &str, name: &str) -> Result<(), Error> {
    // The grants as they are. Those that do not stay are the owner's, who is
    // the same and holds them; those that stay only an administrator gets this
    // far with.
    tx.execute(
        "INSERT INTO grant_ (agent, secret, access, by_admin) \
         SELECT ?2, secret, access, by_admin FROM grant_ WHERE agent = ?1",
        params![from, name],
    )?;
    let rules = tx
        .prepare("SELECT id, spec, owner, carried FROM rule ORDER BY id")?
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, spec, rule_owner, carried) in rules {
        let mut rule: RawRule = serde_json::from_str(&spec)
            .map_err(|_| Error::Internal(anyhow!("rule {id} in the store is not valid")))?;
        let Some(agents) = rule.agents.as_mut() else {
            continue;
        };
        if !agents.iter().any(|a| a == from) {
            continue;
        }
        // A deny rule left behind would let the new agent go where the other
        // may not, so a rule is never skipped: it is joined, or nothing is done.
        if !who.owns(rule_owner.as_deref()) {
            return Err(set_up_by_admin(from));
        }
        if carried {
            // A rule that came with an agent is kept when its owner may no
            // longer define network access. That is for the agent it came
            // with: this one gets a rule like it that its maker decided on.
            rule.agents = Some(vec![name.to_string()]);
            may_make_rule(tx, who, &rule)?;
            tx.execute(
                "INSERT INTO rule (spec, owner) VALUES (?1, ?2)",
                params![to_json(&rule)?, rule_owner],
            )?;
            continue;
        }
        agents.push(name.to_string());
        may_make_rule(tx, who, &rule)?;
        tx.execute(
            "UPDATE rule SET spec = ?1 WHERE id = ?2",
            params![to_json(&rule)?, id],
        )?;
    }
    Ok(())
}

/// Whether `table` (a fixed name, never caller text) has a row called `name`.
/// Deletes an agent and takes it out of the rules that name it.
///
/// Its clones go with it, and each is written to the audit log: that is the
/// only record of when a clone stopped being an agent.
fn remove_agent(tx: &Transaction<'_>, actor: &str, name: &str) -> Result<(), Error> {
    let clones = strings(
        tx,
        "SELECT name FROM agent WHERE template = ?1 ORDER BY name",
        name,
    )
    .map_err(Error::Internal)?;
    for clone in clones {
        tx.execute(
            "INSERT INTO audit (time, actor, action, target, detail) \
             VALUES (?1, ?2, 'delete agent', ?3, ?4)",
            params![now(), actor, clone, format!("with its template {name:?}")],
        )?;
    }
    tx.execute("DELETE FROM agent WHERE name = ?1", params![name])?;
    strip_from_rules(tx, name, None)
}

/// Refuses a user who is not an administrator one more of a kind than they may own.
fn within_quota(db: &Connection, who: &Who, table: &str) -> Result<(), Error> {
    let Some(user) = who.scope() else {
        return Ok(());
    };
    let owned: i64 = db.query_row(
        &format!("SELECT count(*) FROM {table} WHERE owner = ?1"),
        params![user],
        |r| r.get(0),
    )?;
    let most = if table == "agent" {
        MAX_OWNED_AGENTS
    } else {
        MAX_OWNED
    };
    if owned >= most {
        return Err(Error::Invalid(format!(
            "you have {most} of these, which is the most one person may; \
             an administrator can make more"
        )));
    }
    Ok(())
}

/// Whether the caller may make this rule, or make a rule into it.
fn may_make_rule(tx: &Transaction<'_>, who: &Who, rule: &RawRule) -> Result<(), Error> {
    // Read here and not only when the policy is built: a rule for people who
    // have no agent yet is left out of the policy until one of them has.
    crate::config::rule_target(rule).map_err(|e| Error::Invalid(e.to_string()))?;
    // A list with nothing in it is not "nobody": it would be kept as a rule
    // that names no one, and such a rule is for everyone.
    if rule.agents.as_ref().is_some_and(Vec::is_empty) {
        return Err(Error::Invalid(
            "agents must not be empty; leave it out".into(),
        ));
    }
    let count = |list: &Option<Vec<String>>| list.as_ref().map_or(0, Vec::len);
    if count(&rule.agents).max(count(&rule.users)) > MAX_RULE_NAMES {
        return Err(Error::Invalid("the rule names too many".into()));
    }
    if let Some(users) = &rule.users {
        who.admin_only("make a rule for users")?;
        if users.is_empty() {
            return Err(Error::Invalid(
                "users must not be empty; leave it out".into(),
            ));
        }
        for user in users {
            if !user_exists(tx, user)? {
                return Err(Error::Invalid(format!("there is no user {user:?}")));
            }
        }
    }
    if let Some(groups) = &rule.groups {
        who.admin_only("make a rule for groups")?;
        if groups.is_empty() || groups.len() > MAX_GROUPS {
            return Err(Error::Invalid(
                "groups must name at least one group, and not too many".into(),
            ));
        }
        if groups
            .iter()
            .any(|g| g.is_empty() || g.len() > 128 || g.chars().any(char::is_control))
        {
            return Err(Error::Invalid(
                "a group is 1 to 128 bytes with no control characters".into(),
            ));
        }
    }
    if !who.is_admin() {
        // A user's rule is about that user's agents and no others. A rule
        // that names no agent would be about every agent.
        may_define_rules(tx, who)?;
        let named = rule.agents.as_deref().unwrap_or_default();
        if named.is_empty() {
            return Err(Error::Forbidden(
                "only an administrator may make a rule for every agent".into(),
            ));
        }
        for agent in named {
            own_agent(tx, who, agent)?;
        }
    }
    // A clone has no rules of its own: it would no longer be as its template is.
    // This comes after the check above, so that nobody is told that an agent
    // they cannot see is a clone, or of what.
    for agent in rule.agents.as_deref().unwrap_or_default() {
        if let Some(template) = template_of(tx, agent)? {
            return Err(Error::Invalid(format!(
                "agent {agent:?} is a clone of {template:?}; name that"
            )));
        }
    }
    Ok(())
}

/// Whose a rule is. It is `maker`'s only when it is about their own agents and
/// nothing else. Any other is the system's, so that it does not go, a deny rule
/// least of all, when the administrator who made it does.
fn rule_owner(
    tx: &Transaction<'_>,
    maker: Option<&str>,
    rule: &RawRule,
) -> Result<Option<String>, Error> {
    let Some(maker) = maker else {
        return Ok(None);
    };
    let mut own = rule.users.is_none() && rule.groups.is_none() && rule.agents.is_some();
    for agent in rule.agents.as_deref().unwrap_or_default() {
        own &= matches!(owner_of(tx, "agent", agent)?, Some(Owner(Some(o))) if o == maker);
    }
    Ok(own.then(|| maker.to_string()))
}

/// The owner of a rule the caller may change or delete; refuses any other rule.
fn rule_to_change(
    tx: &Transaction<'_>,
    who: &Who,
    id: i64,
    verb: &str,
) -> Result<Option<String>, Error> {
    let owner: Option<Owner> = tx
        .query_row("SELECT owner FROM rule WHERE id = ?1", params![id], |r| {
            r.get(0).map(Owner)
        })
        .optional()?;
    match owner {
        Some(Owner(owner)) if who.owns(owner.as_deref()) => Ok(owner),
        // Rules for every agent are shown to users; those are the only
        // rules whose number a user is told is real and not theirs.
        Some(Owner(None)) if everyones(tx, id)? => Err(Error::Forbidden(format!(
            "rule {id} is not yours to {verb}"
        ))),
        _ => Err(Error::NotFound(format!("rule {id}"))),
    }
}

/// Whether a rule is for every agent, which is what makes it one every user sees.
fn everyones(db: &Connection, id: i64) -> Result<bool, Error> {
    let spec: String = db.query_row("SELECT spec FROM rule WHERE id = ?1", params![id], |r| {
        r.get(0)
    })?;
    let rule: RawRule = serde_json::from_str(&spec)
        .map_err(|_| Error::Internal(anyhow!("rule {id} in the store is not valid")))?;
    Ok(rule.agents.is_none() && rule.users.is_none() && rule.groups.is_none())
}

/// Why the policy could not be built, as the caller may be told it.
///
/// The policy is everyone's, and what is wrong with it can name an agent or a
/// secret of someone else: two secrets that would write the same header, say. A
/// user is told of such a clash without the names.
fn discreet(db: &Connection, who: &Who, why: String) -> Result<String, Error> {
    let Some(user) = who.scope() else {
        return Ok(why);
    };
    let others = strings(
        db,
        "SELECT name FROM agent WHERE owner IS NOT ?1 \
         UNION SELECT name FROM secret WHERE owner IS NOT ?1",
        user,
    )
    .map_err(Error::Internal)?;
    if others.iter().any(|name| why.contains(&format!("{name:?}"))) {
        return Ok(
            "that clashes with something that is not yours to see; ask an administrator".into(),
        );
    }
    Ok(why)
}

/// Whether a user may decide where their agents connect.
fn may_rule(db: &Connection, user: &str) -> Result<bool, Error> {
    Ok(db
        .query_row(
            "SELECT rules OR admin FROM user_ WHERE id = ?1",
            params![user],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(false))
}

/// What someone set up for their own agents as an administrator, they set up with
/// leave they no longer have: grants of what they do not hold, and, unless they
/// may define network access, their rules and yeses. Call it with `admin` cleared.
fn demote(tx: &Connection, id: &str) -> Result<(), Error> {
    tx.execute(
        "UPDATE grant_ SET by_admin = 0 \
         WHERE agent IN (SELECT name FROM agent WHERE owner = ?1)",
        params![id],
    )?;
    if !may_rule(tx, id)? {
        drop_rules_of(tx, id)?;
        tx.execute(
            "UPDATE agent SET all_access = 2 WHERE owner = ?1 AND all_access = 1",
            params![id],
        )?;
    }
    Ok(())
}

/// Gives the rules `before` made for agent `name` to its new owner, so that the
/// agent goes on reaching what it reached. A rule that names other agents of
/// `before` too is left to them, and the agent gets one like it of its own.
///
/// The new owner may delete a rule that came this way, and changes one only if
/// they may define network access. Someone who may not define it is given no
/// deny rule to delete: deleting one would widen what the agent reaches, so it
/// becomes the system's.
fn carry_rules(
    tx: &Transaction<'_>,
    name: &str,
    before: &str,
    owner: Option<&str>,
) -> Result<(), Error> {
    let trusted = match owner {
        Some(owner) => may_rule(tx, owner)?,
        None => true,
    };
    let rules: Vec<(i64, String)> = tx
        .prepare("SELECT id, spec FROM rule WHERE owner = ?1 ORDER BY id")?
        .query_map(params![before], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (id, spec) in rules {
        let mut rule: RawRule = serde_json::from_str(&spec)
            .map_err(|_| Error::Internal(anyhow!("rule {id} in the store is not valid")))?;
        let Some(agents) = rule.agents.as_mut() else {
            continue;
        };
        if !agents.iter().any(|a| a == name) {
            continue;
        }
        let theirs = if trusted || rule.action == crate::config::RawAction::Allow {
            owner
        } else {
            None
        };
        if agents.len() == 1 {
            tx.execute(
                "UPDATE rule SET owner = ?2, carried = 1 WHERE id = ?1",
                params![id, theirs],
            )?;
            continue;
        }
        agents.retain(|a| a != name);
        tx.execute(
            "UPDATE rule SET spec = ?1 WHERE id = ?2",
            params![to_json(&rule)?, id],
        )?;
        rule.agents = Some(vec![name.to_string()]);
        tx.execute(
            "INSERT INTO rule (spec, owner, carried) VALUES (?1, ?2, 1)",
            params![to_json(&rule)?, theirs],
        )?;
    }
    Ok(())
}

/// Deletes the rules a user made, when they may no longer define network
/// access. A rule that came to them with an agent was not their decision: it is
/// kept, as the system's, so that the agent goes on as it was and they no
/// longer decide whether it does.
fn drop_rules_of(tx: &Connection, id: &str) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM rule WHERE owner = ?1 AND carried = 0",
        params![id],
    )?;
    tx.execute("UPDATE rule SET owner = NULL WHERE owner = ?1", params![id])?;
    Ok(())
}

/// Takes an agent's name out of the rules, or out of those `maker` made.
///
/// A rule that names the agent must not stop the agent being deleted. A rule left
/// naming no one is deleted, for a rule with no agents would mean every agent.
fn strip_from_rules(tx: &Transaction<'_>, name: &str, maker: Option<&str>) -> Result<(), Error> {
    let rules: Vec<(i64, String)> = tx
        .prepare("SELECT id, spec FROM rule WHERE ?1 IS NULL OR owner = ?1")?
        .query_map(params![maker], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (id, spec) in rules {
        let mut rule: RawRule = serde_json::from_str(&spec)
            .map_err(|_| Error::Internal(anyhow!("rule {id} in the store is not valid")))?;
        let for_users = rule.users.is_some() || rule.groups.is_some();
        let Some(agents) = rule.agents.as_mut() else {
            continue;
        };
        let before = agents.len();
        agents.retain(|a| a != name);
        if agents.is_empty() && !for_users {
            tx.execute("DELETE FROM rule WHERE id = ?1", params![id])?;
        } else if agents.len() != before {
            if agents.is_empty() {
                rule.agents = None;
            }
            tx.execute(
                "UPDATE rule SET spec = ?1 WHERE id = ?2",
                params![to_json(&rule)?, id],
            )?;
        }
    }
    Ok(())
}

fn user_exists(db: &Connection, id: &str) -> Result<bool, Error> {
    let found: Option<i64> = db
        .query_row("SELECT 1 FROM user_ WHERE id = ?1", params![id], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(found.is_some())
}

fn internal(e: Error) -> anyhow::Error {
    match e {
        Error::Internal(e) => e,
        other => anyhow!("{other:?}"),
    }
}

/// The owner of an agent or a secret, or `None` when there is no such thing.
fn owner_of(db: &Connection, table: &'static str, name: &str) -> Result<Option<Owner>, Error> {
    Ok(db
        .query_row(
            &format!("SELECT owner FROM {table} WHERE name = ?1"),
            params![name],
            |r| r.get(0).map(Owner),
        )
        .optional()?)
}

/// Whose something is: a user's, by id, or with `None` the system's.
struct Owner(Option<String>);

/// Deletes the clones whose time has passed, and records each in the audit log.
fn expire_in(tx: &Connection) -> Result<(), Error> {
    let now_secs = now_secs();
    let due = {
        let mut query = tx.prepare(
            "SELECT name FROM agent WHERE expires IS NOT NULL AND expires <= ?1 ORDER BY name",
        )?;
        query
            .query_map(params![now_secs], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for name in due {
        tx.execute("DELETE FROM agent WHERE name = ?1", params![name])?;
        tx.execute(
            "INSERT INTO audit (time, actor, action, target, detail) \
             VALUES (?1, 'skeep', 'expire agent', ?2, '')",
            params![now(), name],
        )?;
    }
    Ok(())
}

/// A suffix for a clone that was not given one.
fn random_suffix() -> Result<String, Error> {
    let mut bytes = [0u8; 6];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| Error::Internal(anyhow!("the system random source failed")))?;
    Ok(bytes.iter().fold(String::new(), |mut hex, b| {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}

/// The templates the holder of a provisioner token may clone now. None if the
/// token they presented has been deleted, whatever has its name since.
fn theirs(db: &Connection, by: &Provisioner) -> Result<Vec<String>, Error> {
    let mut query = db.prepare(
        "SELECT t.template FROM provisioner_template t \
         JOIN provisioner p ON p.name = t.provisioner \
         WHERE p.name = ?1 AND p.sha256 = ?2 ORDER BY t.template",
    )?;
    let rows = query
        .query_map(params![by.name, by.sha256], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The templates a provisioner token may clone. None if there is no such token.
fn templates_of(db: &Connection, provisioner: &str) -> Result<Vec<String>, Error> {
    strings(
        db,
        "SELECT template FROM provisioner_template WHERE provisioner = ?1 ORDER BY template",
        provisioner,
    )
    .map_err(Error::Internal)
}

/// Replaces the templates of a provisioner token. Each is an agent, and not a clone.
fn set_templates(tx: &Transaction<'_>, name: &str, templates: &[String]) -> Result<(), Error> {
    if templates.is_empty() || templates.len() > MAX_TEMPLATES {
        return Err(Error::Invalid(format!(
            "a provisioner token is given from 1 to {MAX_TEMPLATES} templates"
        )));
    }
    tx.execute(
        "DELETE FROM provisioner_template WHERE provisioner = ?1",
        params![name],
    )?;
    for template in templates {
        if !exists(tx, "agent", template)? {
            return Err(Error::Invalid(format!("there is no agent {template:?}")));
        }
        if let Some(of) = template_of(tx, template)? {
            return Err(Error::Invalid(format!(
                "agent {template:?} is a clone of {of:?}; give that"
            )));
        }
        let added = tx.execute(
            "INSERT OR IGNORE INTO provisioner_template (provisioner, template) VALUES (?1, ?2)",
            params![name, template],
        )?;
        if added == 0 {
            return Err(Error::Invalid(format!("{template:?} is listed twice")));
        }
    }
    Ok(())
}

/// The agent `name` is a clone of, if it is one.
fn template_of(db: &Connection, name: &str) -> Result<Option<String>, Error> {
    Ok(db
        .query_row(
            "SELECT template FROM agent WHERE name = ?1",
            params![name],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// Refuses a change to what a clone is granted or whose it is: those are its
/// template's.
fn not_a_clone(db: &Connection, name: &str) -> Result<(), Error> {
    match template_of(db, name)? {
        Some(template) => Err(Error::Invalid(format!(
            "agent {name:?} is a clone of {template:?}; change that"
        ))),
        None => Ok(()),
    }
}

/// Fails unless the agent exists and is the caller's. To anyone else it is not there.
fn own_agent(db: &Connection, who: &Who, name: &str) -> Result<(), Error> {
    match owner_of(db, "agent", name)? {
        Some(Owner(owner)) if who.owns(owner.as_deref()) => Ok(()),
        _ => Err(Error::NotFound(format!("agent {name:?}"))),
    }
}

/// Whatever a change was, no agent of a user is left with a secret that user does
/// not hold, unless an administrator granted it. This is what takes a secret away
/// from a user's agents when it is taken away from the user.
fn prune_grants(tx: &Connection) -> Result<(), Error> {
    tx.execute(
        &format!(
            "DELETE FROM grant_ WHERE rowid IN ( \
                 SELECT g.rowid FROM grant_ g \
                 JOIN agent a ON a.name = g.agent JOIN secret s ON s.name = g.secret \
                 WHERE a.owner IS NOT NULL AND g.by_admin = 0 AND NOT {})",
            held_by("a.owner")
        ),
        [],
    )?;
    Ok(())
}

/// The condition, on a secret `s`, that the user named by `user` holds it: it is
/// theirs, or it is the system's and shared with everyone, with them, or with a
/// group the provider puts them in.
fn held_by(user: &str) -> String {
    format!(
        "(s.owner IS {user} OR (s.owner IS NULL AND (s.shared = 1 \
            OR EXISTS (SELECT 1 FROM secret_user su WHERE su.secret = s.name AND su.user = {user}) \
            OR EXISTS (SELECT 1 FROM secret_group sg JOIN user_group ug ON ug.grp = sg.grp \
                       WHERE sg.secret = s.name AND ug.user = {user}))))"
    )
}

/// Whether the caller may grant this secret: an administrator any, a user one they
/// hold.
fn holds(db: &Connection, who: &Who, secret: &str) -> Result<bool, Error> {
    let Some(user) = who.scope() else {
        return exists(db, "secret", secret);
    };
    let found: Option<i64> = db
        .query_row(
            &format!(
                "SELECT 1 FROM secret s WHERE s.name = ?1 AND {}",
                held_by("?2")
            ),
            params![secret, user],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// Fails unless the caller may decide where agents connect: an administrator, or a
/// user an administrator has allowed to.
fn may_define_rules(db: &Connection, who: &Who) -> Result<(), Error> {
    let Some(user) = who.scope() else {
        return Ok(());
    };
    let allowed: Option<bool> = db
        .query_row(
            "SELECT rules FROM user_ WHERE id = ?1",
            params![user],
            |r| r.get(0),
        )
        .optional()?;
    if allowed == Some(true) {
        Ok(())
    } else {
        Err(Error::Forbidden(
            "an administrator has not let you define network access".into(),
        ))
    }
}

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

/// An agent's grants as they are written: `name`, or `name:` and the methods.
/// The same for showing, with `!` after a grant that stays whatever the agent's owner
/// holds. Sent back as it is, it is kept as it is.
const GRANTS_SHOWN: &str = "SELECT CASE access WHEN '*' THEN secret ELSE secret || ':' || access END \
                            || CASE by_admin WHEN 1 THEN '!' ELSE '' END \
                            FROM grant_ WHERE agent = ?1 ORDER BY secret";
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
        let mut query =
            db.prepare("SELECT name, nonce, sealed, owner IS NOT NULL FROM secret ORDER BY name")?;
        let rows: Vec<(String, Vec<u8>, Vec<u8>, bool)> = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?;
        for (name, nonce, sealed, public_only) in rows {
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
                public_only,
            });
        }
    }

    let mut agents = Vec::new();
    {
        // A clone has its template's access and grants, read here each time and
        // kept nowhere, so that it cannot come to differ from its template.
        let mut query = db.prepare(
            "SELECT a.name, a.token_sha256, t.all_access, t.name, a.expires \
             FROM agent a JOIN agent t ON t.name = COALESCE(a.template, a.name) \
             ORDER BY a.name",
        )?;
        let rows = query
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (name, token_sha256, all_access, template, expires) in rows {
            let secrets = strings(db, GRANTS, &template)?;
            agents.push(RawAgent {
                name,
                token_sha256,
                all_access: access_from(all_access).all_access(),
                secrets,
                // The policy holds to this itself. Deleting the row, which the
                // timer and every change do, is tidying up after it.
                expires,
            });
        }
    }

    let (ids, rules) = load_rules(db)?;

    // A rule is spoken of by the id it is listed and deleted by.
    build_policy(
        secrets,
        agents,
        rules,
        default_access(db)?,
        Path::new("."),
        &|_| None,
    )
    .map(|policy| policy.numbered(ids))
}

/// The rules as the policy takes them, with the id of each: a rule for users or
/// groups becomes a rule for their agents.
fn load_rules(db: &Connection) -> anyhow::Result<(Vec<i64>, Vec<RawRule>)> {
    let mut ids = Vec::new();
    let mut query = db.prepare("SELECT id, spec FROM rule ORDER BY id")?;
    let specs: Vec<(i64, String)> = query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    // Read once, not once for each name in each rule.
    let mut clones: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut query = db
            .prepare("SELECT template, name FROM agent WHERE template IS NOT NULL ORDER BY name")?;
        let pairs =
            query.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for pair in pairs {
            let (template, name) = pair?;
            clones.entry(template).or_default().push(name);
        }
    }
    let mut rules = Vec::new();
    for (id, spec) in specs {
        let mut rule: RawRule = from_json(&spec)?;
        // A rule for users or groups is a rule for their agents, whichever they
        // have now. A group is whoever was in it when they last signed in.
        if rule.users.is_some() || rule.groups.is_some() {
            let mut named = rule.agents.take().unwrap_or_default();
            let mut found = Vec::new();
            let denies = rule.action == crate::config::RawAction::Deny;
            let theirs = if denies {
                "SELECT name FROM agent WHERE owner = ?1"
            } else {
                "SELECT a.name FROM agent a JOIN user_ u ON u.id = a.owner \
                 WHERE a.owner = ?1 AND u.admitted = 1"
            };
            for user in rule.users.take().unwrap_or_default() {
                found.extend(strings(db, theirs, &user)?);
            }
            // Someone who is no longer admitted gains nothing from a group, and
            // is still bound by what is denied to it.
            let members = if rule.action == crate::config::RawAction::Deny {
                "SELECT a.name FROM agent a JOIN user_group g ON g.user = a.owner \
                 WHERE g.grp = ?1"
            } else {
                "SELECT a.name FROM agent a JOIN user_group g ON g.user = a.owner \
                 JOIN user_ u ON u.id = a.owner WHERE g.grp = ?1 AND u.admitted = 1"
            };
            for group in rule.groups.take().unwrap_or_default() {
                found.extend(strings(db, members, &group)?);
            }
            for agent in found {
                if !named.contains(&agent) {
                    named.push(agent);
                }
            }
            // With no agent to apply to it says nothing. It must not be read as
            // a rule that names no one, which is a rule for every agent.
            if named.is_empty() {
                continue;
            }
            rule.agents = Some(named);
        }
        // A rule that names an agent names its clones.
        if let Some(named) = rule.agents.as_mut() {
            let mut seen: HashSet<String> = named.iter().cloned().collect();
            let templates = named.clone();
            for template in &templates {
                for clone in clones.get(template).into_iter().flatten() {
                    if seen.insert(clone.clone()) {
                        named.push(clone.clone());
                    }
                }
            }
        }
        ids.push(id);
        rules.push(rule);
    }
    Ok((ids, rules))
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

/// An expiry as it is shown.
fn timestamp(secs: i64) -> Option<String> {
    jiff::Timestamp::from_second(secs)
        .ok()
        .map(|at| at.to_string())
}

/// The time in seconds, which is how an expiry is kept: it is compared as a number.
fn now_secs() -> i64 {
    jiff::Timestamp::now().as_second()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys() -> Who {
        Who::system("t")
    }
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
                    &sys(),
                    "key",
                    Some(&secret("CANARY-value")),
                    Some(&[binding("a.com")]),
                )
                .unwrap();
            token = store
                .create_agent(&sys(), "bot", Access::No, &["key".into()])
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
                    &sys(),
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
        store.create_agent(&sys(), "bot", Access::No, &[]).unwrap();
        store
            .create_agent(&sys(), "other", Access::No, &[])
            .unwrap();
        let rule = |agents: &[&str]| RawRule {
            description: None,
            action: crate::config::RawAction::Allow,
            host: Some("a.com".into()),
            cidr: None,
            ports: None,
            agents: Some(agents.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        store.add_rule(&sys(), &rule(&["bot"])).unwrap();
        store.add_rule(&sys(), &rule(&["bot", "other"])).unwrap();

        store.delete_agent(&sys(), "bot").unwrap();
        // The rule that named only the deleted agent is gone, not widened to all.
        let rules = store.rules(&sys()).unwrap();
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].rule.agents, Some(vec!["other".to_string()]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_grant_keeps_its_methods_and_an_old_store_reads_as_every_method() {
        let dir = temp("grant-methods");
        let mut store = Store::open(&dir).unwrap();
        store
            .put_secret(&sys(), "key", Some(&secret("v")), Some(&[binding("a.com")]))
            .unwrap();
        let (token, policy) = store
            .create_agent(&sys(), "bot", Access::No, &["key:read,purge".into()])
            .unwrap();
        let kept = ["key:GET,HEAD,OPTIONS,PURGE"];
        assert_eq!(store.agents(&sys()).unwrap()[0].secrets, kept);
        let bot = policy.authenticate("bot", &token).unwrap();
        assert_eq!(bot.secrets[0].methods.as_ref().unwrap().len(), 4);

        for bad in ["key:", "key:G T", "key:trace", "key:read,"] {
            let refused = store.update_agent(&sys(), "bot", None, Some(&[bad.into()]));
            assert!(
                matches!(refused, Err(Error::Invalid(_))),
                "{bad}: {refused:?}"
            );
        }
        assert_eq!(store.agents(&sys()).unwrap()[0].secrets, kept);

        store
            .update_agent(&sys(), "bot", None, Some(&["key:write,*".into()]))
            .unwrap();
        assert_eq!(store.agents(&sys()).unwrap()[0].secrets, ["key"]);

        // A store from before a grant could name methods: the column is added.
        drop(store);
        let db = Connection::open(dir.join(DATABASE)).unwrap();
        db.execute_batch("ALTER TABLE grant_ DROP COLUMN access")
            .unwrap();
        drop(db);
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.agents(&sys()).unwrap()[0].secrets, ["key"]);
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
            tokens.push((
                name,
                store.create_agent(&sys(), name, access, &[]).unwrap().0,
            ));
        }
        let reach = |policy: &Policy| -> Vec<bool> {
            tokens
                .iter()
                .map(|(name, token)| policy.authenticate(name, token).unwrap().all_access)
                .collect()
        };
        assert!(!store.default_access().unwrap());
        assert_eq!(reach(&store.policy().unwrap()), [true, false, false]);

        let policy = store.set_default_access(&sys(), true).unwrap();
        assert_eq!(reach(&policy), [true, false, true]);
        assert_eq!(store.agents(&sys()).unwrap()[0].access, Access::Default);

        // It is kept, and an agent can be told to stop following it.
        drop(store);
        let mut store = Store::open(&dir).unwrap();
        assert!(store.default_access().unwrap());
        let policy = store
            .update_agent(&sys(), "def", Some(Access::No), None)
            .unwrap();
        assert_eq!(reach(&policy), [true, false, false]);
        let policy = store.set_default_access(&sys(), false).unwrap();
        assert_eq!(reach(&policy), [true, false, false]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store with a system secret and agent, two users, and for each user a
    /// secret and an agent of their own.
    fn peopled(name: &str) -> (std::path::PathBuf, Store, Who, Who) {
        let dir = temp(name);
        let mut store = Store::open(&dir).unwrap();
        store
            .sign_in("ann", "ann@example.com", false, &["staff".into()])
            .unwrap();
        store.sign_in("bob", "bob@example.com", false, &[]).unwrap();
        store.update_user(&sys(), "ann", Some(true), None).unwrap();
        store.update_user(&sys(), "bob", Some(true), None).unwrap();
        let ann = Who::user("user:ann", "ann", false);
        let bob = Who::user("user:bob", "bob", false);
        for (who, key, host, agent) in [
            (&sys(), "sys-key", "sys.com", "sys-bot"),
            (&ann, "ann-key", "ann.com", "ann-bot"),
            (&bob, "bob-key", "bob.com", "bob-bot"),
        ] {
            store
                .put_secret(who, key, Some(&secret("v")), Some(&[binding(host)]))
                .unwrap();
            store
                .create_agent(who, agent, Access::Default, &[])
                .unwrap();
        }
        (dir, store, ann, bob)
    }

    fn names<T>(items: &[T], name: impl Fn(&T) -> &str) -> Vec<String> {
        items.iter().map(|i| name(i).to_string()).collect()
    }

    #[test]
    fn a_user_sees_and_changes_only_their_own() {
        let (dir, mut store, ann, bob) = peopled("users-own");
        assert_eq!(
            names(&store.agents(&ann).unwrap(), |a| &a.name),
            ["ann-bot"]
        );
        assert_eq!(
            names(&store.secrets(&ann).unwrap(), |s| &s.name),
            ["ann-key"]
        );
        assert_eq!(store.agents(&sys()).unwrap().len(), 3);
        assert_eq!(store.secrets(&sys()).unwrap().len(), 3);
        assert_eq!(store.agents(&ann).unwrap()[0].owner.as_deref(), Some("ann"));
        assert_eq!(store.agents(&sys()).unwrap()[2].owner, None);

        // Another's agent is, to a user, not there.
        for refused in [
            store.update_agent(&ann, "bob-bot", None, Some(&[])).err(),
            store.rotate_agent_token(&ann, "bob-bot").err(),
            store.delete_agent(&ann, "bob-bot").err(),
            store.delete_agent(&ann, "sys-bot").err(),
        ] {
            assert!(matches!(refused, Some(Error::NotFound(_))), "{refused:?}");
        }
        // Nor is another's secret: it cannot be granted, replaced or deleted, and
        // taking its name says only that the name is taken.
        for key in ["bob-key", "sys-key", "nope"] {
            let refused = store.update_agent(&ann, "ann-bot", None, Some(&[key.into()]));
            assert!(
                matches!(refused, Err(Error::Invalid(_))),
                "{key}: {refused:?}"
            );
        }
        let refused = store.put_secret(&ann, "bob-key", Some(&secret("mine now")), None);
        assert!(matches!(refused, Err(Error::Exists(_))), "{refused:?}");
        let refused = store.delete_secret(&ann, "bob-key");
        assert!(matches!(refused, Err(Error::NotFound(_))), "{refused:?}");

        // What is an administrator's alone.
        for refused in [
            store.users(&ann).err(),
            store.audit(&ann, 10, None).err(),
            store.set_default_access(&ann, true).err(),
            store.update_user(&ann, "ann", None, Some(true)).err(),
            store.delete_user(&ann, "bob").err(),
            store
                .share_secret(&ann, "ann-key", Some(true), None, None)
                .err(),
            store.set_secret_owner(&ann, "sys-key", Some("ann")).err(),
            store.set_agent_owner(&ann, "sys-bot", Some("ann")).err(),
        ] {
            assert!(matches!(refused, Some(Error::Forbidden(_))), "{refused:?}");
        }

        // Their own they may use as they like.
        store
            .update_agent(&ann, "ann-bot", None, Some(&["ann-key:read".into()]))
            .unwrap();
        store
            .update_agent(&bob, "bob-bot", None, Some(&["bob-key".into()]))
            .unwrap();
        assert_eq!(store.secrets(&ann).unwrap()[0].agents, ["ann-bot"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_system_secret_is_held_by_those_it_is_shared_with() {
        let (dir, mut store, ann, bob) = peopled("users-share");
        let grant = |store: &mut Store, who: &Who, bot: &str| {
            store.update_agent(who, bot, None, Some(&["sys-key".into()]))
        };
        let has = |store: &Store, bot: &str| {
            let agents = store.agents(&sys()).unwrap();
            !agents
                .iter()
                .find(|a| a.name == bot)
                .unwrap()
                .secrets
                .is_empty()
        };
        assert!(grant(&mut store, &ann, "ann-bot").is_err());

        // By name.
        store
            .share_secret(&sys(), "sys-key", None, Some(&["ann".into()]), None)
            .unwrap();
        grant(&mut store, &ann, "ann-bot").unwrap();
        assert!(grant(&mut store, &bob, "bob-bot").is_err());
        let seen = &store.secrets(&ann).unwrap()[1];
        assert!(seen.held && !seen.mine && seen.users.is_empty(), "{seen:?}");
        // Holding it is not owning it.
        let refused = store.put_secret(&ann, "sys-key", Some(&secret("x")), None);
        assert!(matches!(refused, Err(Error::Forbidden(_))), "{refused:?}");
        let refused = store.delete_secret(&ann, "sys-key");
        assert!(matches!(refused, Err(Error::Forbidden(_))), "{refused:?}");

        // Taking it back takes it from her agent, and from the policy.
        let policy = store
            .share_secret(&sys(), "sys-key", None, Some(&[]), None)
            .unwrap();
        assert!(!has(&store, "ann-bot"));
        assert!(policy.agent("ann-bot").unwrap().secrets.is_empty());

        // By a group the provider puts her in; and gone when she leaves the group.
        store
            .share_secret(&sys(), "sys-key", None, None, Some(&["staff".into()]))
            .unwrap();
        grant(&mut store, &ann, "ann-bot").unwrap();
        assert!(grant(&mut store, &bob, "bob-bot").is_err());
        let (_, policy) = store.sign_in("ann", "ann@example.com", false, &[]).unwrap();
        assert!(!has(&store, "ann-bot"));
        assert!(policy.agent("ann-bot").unwrap().secrets.is_empty());

        // With everyone.
        store
            .share_secret(&sys(), "sys-key", Some(true), None, Some(&[]))
            .unwrap();
        grant(&mut store, &bob, "bob-bot").unwrap();

        // Only a system secret is shared; one given to the system can be.
        let refused = store.share_secret(&sys(), "ann-key", Some(true), None, None);
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
        store.set_secret_owner(&sys(), "ann-key", None).unwrap();
        assert!(
            store
                .secrets(&ann)
                .unwrap()
                .iter()
                .all(|s| s.name != "ann-key")
        );
        store
            .share_secret(&sys(), "ann-key", Some(true), None, None)
            .unwrap();
        // Given to a user, it is shared with no one.
        store
            .set_secret_owner(&sys(), "sys-key", Some("ann"))
            .unwrap();
        assert!(!has(&store, "bob-bot"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_administrator_may_grant_any_secret_to_any_agent() {
        let (dir, mut store, ann, _bob) = peopled("users-admin-grant");
        let admin = Who::user("user:root", "ann", true);
        store
            .update_agent(&sys(), "ann-bot", None, Some(&["sys-key:read!".into()]))
            .unwrap();
        // Without the mark it would be hers to hold, and she does not hold it.
        let plain = store.update_agent(&sys(), "ann-bot", None, Some(&["sys-key".into()]));
        assert!(matches!(plain, Err(Error::Invalid(_))), "{plain:?}");
        // She sees it on her agent, without holding it.
        let seen = store.secrets(&ann).unwrap();
        let sys_key = seen.iter().find(|s| s.name == "sys-key").unwrap();
        assert!(!sys_key.held && !sys_key.mine);
        // She may keep it while changing other grants, but not widen it, and once
        // she leaves it out she cannot put it back.
        store
            .update_agent(
                &ann,
                "ann-bot",
                None,
                Some(&["sys-key:OPTIONS,HEAD,GET!".into(), "ann-key".into()]),
            )
            .unwrap();
        assert_eq!(
            store.agents(&ann).unwrap()[0].secrets,
            ["ann-key", "sys-key:OPTIONS,HEAD,GET!"]
        );
        let wider = store.update_agent(&ann, "ann-bot", None, Some(&["sys-key!".into()]));
        assert!(matches!(wider, Err(Error::Forbidden(_))), "{wider:?}");
        let own = store.update_agent(&ann, "ann-bot", None, Some(&["ann-key!".into()]));
        assert!(matches!(own, Err(Error::Forbidden(_))), "{own:?}");
        // It outlives an unrelated change to who holds what.
        store
            .share_secret(&sys(), "sys-key", Some(false), Some(&[]), None)
            .unwrap();
        assert_eq!(store.agents(&ann).unwrap()[0].secrets.len(), 2);
        store
            .update_agent(&ann, "ann-bot", None, Some(&["ann-key".into()]))
            .unwrap();
        let refused = store.update_agent(&ann, "ann-bot", None, Some(&["sys-key".into()]));
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
        // A grant she made herself is hers, and still hers after an administrator
        // narrows it without saying that it stays: it goes when she stops holding
        // the secret.
        store
            .share_secret(&sys(), "sys-key", None, Some(&["ann".into()]), None)
            .unwrap();
        store
            .update_agent(&ann, "ann-bot", None, Some(&["sys-key".into()]))
            .unwrap();
        store
            .update_agent(&sys(), "ann-bot", None, Some(&["sys-key:read".into()]))
            .unwrap();
        assert_eq!(
            store.agents(&ann).unwrap()[0].secrets,
            ["sys-key:GET,HEAD,OPTIONS"]
        );
        let policy = store
            .share_secret(&sys(), "sys-key", None, Some(&[]), None)
            .unwrap();
        assert!(policy.agent("ann-bot").unwrap().secrets.is_empty());
        // An agent given to a user keeps what it was granted. What the user does
        // not hold stays as an administrator's grant, which they may take away
        // and may not make again.
        store
            .update_agent(
                &sys(),
                "sys-bot",
                None,
                Some(&["sys-key".into(), "ann-key".into()]),
            )
            .unwrap();
        let policy = store
            .set_agent_owner(&sys(), "sys-bot", Some("ann"))
            .unwrap();
        assert_eq!(
            store.agents(&ann).unwrap()[1].secrets,
            ["ann-key", "sys-key!"]
        );
        assert_eq!(policy.agent("sys-bot").unwrap().secrets.len(), 2);
        let kept = ["ann-key".to_string(), "sys-key!".to_string()];
        assert!(
            store
                .update_agent(&ann, "sys-bot", None, Some(&kept))
                .is_ok()
        );
        let policy = store
            .update_agent(&ann, "sys-bot", None, Some(&kept[..1]))
            .unwrap();
        assert_eq!(policy.agent("sys-bot").unwrap().secrets.len(), 1);
        for back in ["sys-key!", "sys-key"] {
            let again = ["ann-key".to_string(), back.to_string()];
            assert!(
                store
                    .update_agent(&ann, "sys-bot", None, Some(&again))
                    .is_err(),
                "{back}"
            );
        }
        // An administrator who is also a user owns what they make, and sees all.
        store
            .create_agent(&admin, "root-bot", Access::Yes, &["bob-key!".into()])
            .unwrap();
        assert_eq!(store.agents(&admin).unwrap().len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_access_is_for_users_who_are_allowed_it() {
        let (dir, mut store, ann, _bob) = peopled("users-rules");
        let rule = |agents: Option<&[&str]>| RawRule {
            description: None,
            action: crate::config::RawAction::Allow,
            host: Some("a.com".into()),
            cidr: None,
            ports: None,
            agents: agents.map(|a| a.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        for refused in [
            store.add_rule(&ann, &rule(Some(&["ann-bot"]))).err(),
            store
                .update_agent(&ann, "ann-bot", Some(Access::Yes), None)
                .err(),
            store.create_agent(&ann, "ann-two", Access::Yes, &[]).err(),
        ] {
            assert!(matches!(refused, Some(Error::Forbidden(_))), "{refused:?}");
        }
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        let (id, _) = store.add_rule(&ann, &rule(Some(&["ann-bot"]))).unwrap();
        store
            .update_agent(&ann, "ann-bot", Some(Access::Yes), None)
            .unwrap();
        // Still only about her own agents, and never about every agent.
        let refused = store.add_rule(&ann, &rule(Some(&["ann-bot", "bob-bot"])));
        assert!(matches!(refused, Err(Error::NotFound(_))), "{refused:?}");
        let refused = store.add_rule(&ann, &rule(None));
        assert!(matches!(refused, Err(Error::Forbidden(_))), "{refused:?}");

        let (every, _) = store.add_rule(&sys(), &rule(None)).unwrap();
        let (mixed, _) = store
            .add_rule(&sys(), &rule(Some(&["ann-bot", "bob-bot"])))
            .unwrap();
        store.add_rule(&sys(), &rule(Some(&["bob-bot"]))).unwrap();
        // She sees the rules that touch her agents, without other people's agents.
        let seen = store.rules(&ann).unwrap();
        assert_eq!(
            seen.iter().map(|r| r.id).collect::<Vec<_>>(),
            [id, every, mixed]
        );
        assert_eq!(seen[2].rule.agents, Some(vec!["ann-bot".to_string()]));
        assert!(seen[0].mine && !seen[1].mine && !seen[2].mine);
        assert!(store.delete_rule(&ann, every).is_err());
        assert!(store.delete_rule(&ann, mixed).is_err());
        store.delete_rule(&ann, id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two people of a household may each use their own key for a service inside the
    /// network; a third, who has an agent and may make secrets, may not reach it.
    #[test]
    fn a_rule_for_a_group_by_name_opens_a_private_service_to_its_members_only() {
        let (dir, mut store, ann, bob) = peopled("users-rule-by-name");
        store.sign_in("sue", "sue@example.com", false, &[]).unwrap();
        store.update_user(&sys(), "sue", Some(true), None).unwrap();
        let sue = Who::user("user:sue", "sue", false);
        for id in ["ann", "bob"] {
            store.sign_in(id, id, false, &["residents".into()]).unwrap();
        }
        let mut policy = None;
        for (who, name) in [(&ann, "ann"), (&bob, "bob"), (&sue, "sue")] {
            let key = format!("{name}-ha");
            store
                .put_secret(
                    who,
                    &key,
                    Some(&secret("v")),
                    Some(&[binding("ha.example.org")]),
                )
                .unwrap();
            let made = store.create_agent(who, &format!("{name}-claw"), Access::Default, &[key]);
            policy = Some(made.unwrap().1);
        }
        let host = crate::net::Host::parse("ha.example.org").unwrap();
        let lan: std::net::IpAddr = "10.0.0.20".parse().unwrap();
        let decide = |policy: &Policy, bot: &str| {
            let agent = policy.agent(bot).unwrap();
            policy.decide(&agent, &host, lan, 443)
        };
        // A secret of one's own is not a way into the network.
        for bot in ["ann-claw", "bob-claw", "sue-claw"] {
            let decision = decide(policy.as_ref().unwrap(), bot);
            assert!(
                matches!(decision, crate::policy::Decision::Deny(_)),
                "{bot}"
            );
        }
        // Nor is a rule of one's own, without leave to make them.
        let rule = RawRule {
            description: None,
            action: crate::config::RawAction::Allow,
            host: Some("ha.example.org".into()),
            cidr: None,
            ports: Some(vec![443]),
            agents: Some(vec!["sue-claw".into()]),
            users: None,
            groups: None,
        };
        assert!(matches!(
            store.add_rule(&sue, &rule),
            Err(Error::Forbidden(_))
        ));
        let for_residents = RawRule {
            description: None,
            agents: None,
            groups: Some(vec!["residents".into()]),
            ..rule
        };
        let (_, policy) = store.add_rule(&sys(), &for_residents).unwrap();
        for bot in ["ann-claw", "bob-claw"] {
            assert_eq!(
                decide(&policy, bot),
                crate::policy::Decision::Intercept,
                "{bot}"
            );
        }
        assert!(matches!(
            decide(&policy, "sue-claw"),
            crate::policy::Decision::Deny(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_clone_follows_its_template() {
        let (dir, mut store, ann, bob) = peopled("clone");
        let lan: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let host = crate::net::Host::parse("nas.lan").unwrap();
        let reaches = |policy: &Policy, bot: &str| {
            let agent = policy.agent(bot).unwrap();
            !matches!(
                policy.decide(&agent, &host, lan, 443),
                crate::policy::Decision::Deny(_)
            )
        };
        let rule = |action, agents: &[&str]| RawRule {
            description: None,
            action,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: None,
            agents: Some(agents.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        let shown = |store: &Store, who: &Who, bot: &str| -> (Access, Vec<String>) {
            let all = store.agents(who).unwrap();
            let agent = all.into_iter().find(|a| a.name == bot).unwrap();
            (agent.access, agent.secrets)
        };
        let secrets = |policy: &Policy, bot: &str| -> Vec<String> {
            let agent = policy.agent(bot).unwrap();
            agent
                .secrets
                .iter()
                .map(|g| g.secret.name.clone())
                .collect()
        };

        // A clone has the template's access, grants and rules, and its own token.
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store
            .update_agent(
                &ann,
                "ann-bot",
                Some(Access::Yes),
                Some(&["ann-key:GET".into()]),
            )
            .unwrap();
        let (id, _) = store
            .add_rule(&ann, &rule(RawAction::Allow, &["ann-bot"]))
            .unwrap();
        let ((name, token), policy) = store
            .clone_agent(&ann, "ann-bot", Some("two"), None)
            .unwrap();
        assert_eq!(name, "ann-bot-two");
        let (old, new) = (
            policy.agent("ann-bot").unwrap(),
            policy.agent("ann-bot-two").unwrap(),
        );
        assert!(new.all_access && reaches(&policy, "ann-bot-two"));
        assert_eq!(new.token.to_hex(), TokenHash::of(&token).to_hex());
        assert_ne!(new.token.to_hex(), old.token.to_hex());
        assert_eq!(secrets(&policy, "ann-bot-two"), ["ann-key"]);
        assert_eq!(
            shown(&store, &ann, "ann-bot-two"),
            shown(&store, &ann, "ann-bot")
        );
        let agents = store.agents(&ann).unwrap();
        let two = agents.iter().find(|a| a.name == "ann-bot-two").unwrap();
        assert_eq!(two.owner.as_deref(), Some("ann"));
        assert_eq!(two.template.as_deref(), Some("ann-bot"));
        // The rule is kept as it was written: it names the template.
        let rules = store.rules(&ann).unwrap();
        assert!(rules.len() == 1 && rules[0].id == id);
        assert_eq!(rules[0].rule.agents.as_deref().unwrap(), ["ann-bot"]);

        // A change to the template is a change to the clone, at once.
        let policy = store
            .update_agent(&ann, "ann-bot", Some(Access::No), Some(&[]))
            .unwrap();
        assert!(!policy.agent("ann-bot-two").unwrap().all_access);
        assert_eq!(secrets(&policy, "ann-bot-two"), Vec::<String>::new());
        let policy = store.delete_rule(&ann, id).unwrap();
        assert!(!reaches(&policy, "ann-bot-two"));
        let (id, policy) = store
            .add_rule(&ann, &rule(RawAction::Allow, &["ann-bot"]))
            .unwrap();
        assert!(reaches(&policy, "ann-bot-two"));
        // A rule that denies the template denies the clone, whoever made it.
        let (deny, policy) = store
            .add_rule(&sys(), &rule(RawAction::Deny, &["ann-bot"]))
            .unwrap();
        assert!(!reaches(&policy, "ann-bot") && !reaches(&policy, "ann-bot-two"));
        let policy = store.delete_rule(&sys(), deny).unwrap();
        assert!(reaches(&policy, "ann-bot-two"));
        // So does a grant that stays, and it goes when the template loses it.
        let policy = store
            .update_agent(&sys(), "ann-bot", None, Some(&["sys-key!".into()]))
            .unwrap();
        assert_eq!(secrets(&policy, "ann-bot-two"), ["sys-key"]);
        let policy = store
            .update_agent(&sys(), "ann-bot", None, Some(&["ann-key".into()]))
            .unwrap();
        assert_eq!(secrets(&policy, "ann-bot-two"), ["ann-key"]);

        // A clone has nothing of its own to change, and no rule names one.
        assert!(matches!(
            store.update_agent(&ann, "ann-bot-two", Some(Access::Yes), None),
            Err(Error::Invalid(_))
        ));
        assert!(
            store
                .update_agent(&ann, "ann-bot-two", None, Some(&["ann-key".into()]))
                .is_err()
        );
        assert!(
            store
                .add_rule(&ann, &rule(RawAction::Allow, &["ann-bot-two"]))
                .is_err()
        );
        assert!(
            store
                .put_rule(
                    &ann,
                    id,
                    &rule(RawAction::Allow, &["ann-bot", "ann-bot-two"])
                )
                .is_err()
        );
        // Neither it nor its template is given to someone else.
        for bot in ["ann-bot-two", "ann-bot"] {
            assert!(
                store.set_agent_owner(&sys(), bot, Some("bob")).is_err(),
                "{bot}"
            );
        }
        // Its token is replaced like any other.
        let (again, policy) = store.rotate_agent_token(&ann, "ann-bot-two").unwrap();
        assert!(policy.agent("ann-bot-two").unwrap().token.matches(&again));
        assert!(!policy.agent("ann-bot-two").unwrap().token.matches(&token));

        // Not someone else's agent, not a clone of a clone, not onto a name that
        // is taken, not of an agent that is not there, and not for ever and a day.
        // Someone else's agent is not there, whatever the suffix.
        assert!(matches!(
            store.clone_agent(&bob, "ann-bot", Some("fresh"), None),
            Err(Error::NotFound(_))
        ));
        for (who, from, suffix, expires_in) in [
            (&bob, "ann-bot", Some("two"), None),
            (&ann, "ann-bot-two", Some("three"), None),
            (&ann, "ann-bot", Some("two"), None),
            (&ann, "nobody", Some("three"), None),
            (&ann, "ann-bot", Some("bad name"), None),
            (&ann, "ann-bot", Some(""), None),
            (&ann, "ann-bot", Some("x"), Some(0)),
            (&ann, "ann-bot", Some("x"), Some(MAX_EXPIRY_SECS + 1)),
        ] {
            assert!(
                store.clone_agent(who, from, suffix, expires_in).is_err(),
                "{from} {suffix:?} {expires_in:?}"
            );
        }
        // Someone who names another person's clone in a rule is told what they
        // are told of any agent that is not theirs, and not that it is a clone.
        let theirs = store.add_rule(&bob, &rule(RawAction::Allow, &["ann-bot"]));
        let clone = store.add_rule(&bob, &rule(RawAction::Allow, &["ann-bot-two"]));
        assert!(matches!(
            theirs,
            Err(Error::Forbidden(_) | Error::NotFound(_))
        ));
        assert_eq!(
            format!("{:?}", theirs.unwrap_err()).replace("ann-bot", "X"),
            format!("{:?}", clone.unwrap_err()).replace("ann-bot-two", "X")
        );
        // With no suffix it is given one.
        let ((random, _), _) = store.clone_agent(&ann, "ann-bot", None, None).unwrap();
        assert!(random.starts_with("ann-bot-") && random.len() == "ann-bot-".len() + 12);
        store.delete_agent(&ann, &random).unwrap();
        assert_eq!(store.agents(&sys()).unwrap().len(), 4);

        // A clone goes alone, even with an administrator's rule on its template;
        // the template takes its clones with it.
        store
            .add_rule(&sys(), &rule(RawAction::Deny, &["sys-bot"]))
            .unwrap();
        store
            .clone_agent(&sys(), "sys-bot", Some("two"), None)
            .unwrap();
        store
            .clone_agent(&ann, "ann-bot", Some("three"), None)
            .unwrap();
        let policy = store.delete_agent(&ann, "ann-bot-three").unwrap();
        assert!(policy.agent("ann-bot-three").is_none() && policy.agent("ann-bot-two").is_some());
        let policy = store.delete_agent(&ann, "ann-bot").unwrap();
        assert!(policy.agent("ann-bot").is_none() && policy.agent("ann-bot-two").is_none());
        assert!(policy.agent("sys-bot-two").is_some());
        assert!(store.agents(&ann).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_starts_as_its_original_and_is_separate_after() {
        let (dir, mut store, ann, bob) = peopled("copy");
        let lan: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let host = crate::net::Host::parse("nas.lan").unwrap();
        let reaches = |policy: &Policy, bot: &str| {
            let agent = policy.agent(bot).unwrap();
            !matches!(
                policy.decide(&agent, &host, lan, 443),
                crate::policy::Decision::Deny(_)
            )
        };
        let rule = |action, agents: &[&str]| RawRule {
            description: None,
            action,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: None,
            agents: Some(agents.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        let granted = |store: &Store, who: &Who, bot: &str| -> Vec<String> {
            let all = store.agents(who).unwrap();
            all.into_iter().find(|a| a.name == bot).unwrap().secrets
        };

        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store
            .update_agent(
                &ann,
                "ann-bot",
                Some(Access::Yes),
                Some(&["ann-key:GET".into()]),
            )
            .unwrap();
        let (id, _) = store
            .add_rule(&ann, &rule(RawAction::Allow, &["ann-bot"]))
            .unwrap();
        let (token, policy) = store.copy_agent(&ann, "ann-bot", "ann-two").unwrap();
        let new = policy.agent("ann-two").unwrap();
        assert!(new.all_access && reaches(&policy, "ann-two") && new.token.matches(&token));
        assert!(!policy.agent("ann-bot").unwrap().token.matches(&token));
        assert_eq!(granted(&store, &ann, "ann-two"), ["ann-key:GET"]);
        let agents = store.agents(&ann).unwrap();
        let two = agents.iter().find(|a| a.name == "ann-two").unwrap();
        assert!(two.owner.as_deref() == Some("ann") && two.template.is_none());
        // The rule is still the one rule, still hers, and names both.
        let rules = store.rules(&ann).unwrap();
        assert!(rules.len() == 1 && rules[0].mine && rules[0].id == id);
        assert_eq!(
            rules[0].rule.agents.as_deref().unwrap(),
            ["ann-bot", "ann-two"]
        );
        // They are separate afterwards, each way.
        let policy = store
            .update_agent(&ann, "ann-two", Some(Access::No), Some(&[]))
            .unwrap();
        assert!(policy.agent("ann-bot").unwrap().all_access);
        assert_eq!(granted(&store, &ann, "ann-bot"), ["ann-key:GET"]);
        let policy = store.delete_agent(&ann, "ann-bot").unwrap();
        assert!(policy.agent("ann-two").is_some() && reaches(&policy, "ann-two"));
        store.copy_agent(&ann, "ann-two", "ann-bot").unwrap();

        // Not someone else's agent, not a clone, not onto a name that is taken,
        // not of an agent that is not there.
        store.clone_agent(&ann, "ann-bot", Some("c"), None).unwrap();
        for (who, from, name) in [
            (&bob, "ann-bot", "bob-two"),
            (&ann, "ann-bot-c", "ann-three"),
            (&ann, "ann-bot", "ann-two"),
            (&ann, "ann-bot", "bob-bot"),
            (&ann, "nobody", "ann-three"),
            (&ann, "ann-bot", "bad name"),
        ] {
            assert!(store.copy_agent(who, from, name).is_err(), "{from} {name}");
        }
        assert_eq!(store.agents(&ann).unwrap().len(), 3);

        // What an administrator set up for one agent is not its owner's to copy:
        // a rule that denies it least of all.
        let (deny, _) = store
            .add_rule(&sys(), &rule(RawAction::Deny, &["ann-bot"]))
            .unwrap();
        assert!(matches!(
            store.copy_agent(&ann, "ann-bot", "ann-three"),
            Err(Error::Forbidden(_))
        ));
        // An administrator copies it, and the copy is denied as the original is.
        let (_, policy) = store.copy_agent(&sys(), "ann-bot", "ann-three").unwrap();
        assert!(!reaches(&policy, "ann-bot") && !reaches(&policy, "ann-three"));
        store.delete_rule(&sys(), deny).unwrap();
        store.delete_agent(&sys(), "ann-three").unwrap();
        // Nor is a grant that stays.
        store
            .update_agent(&sys(), "ann-bot", None, Some(&["sys-key!".into()]))
            .unwrap();
        assert!(matches!(
            store.copy_agent(&ann, "ann-bot", "ann-three"),
            Err(Error::Forbidden(_))
        ));
        store.copy_agent(&sys(), "ann-bot", "ann-three").unwrap();
        assert_eq!(granted(&store, &sys(), "ann-three"), ["sys-key!"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_is_not_yours_is_not_cloned_or_copied_and_limits_hold() {
        let (dir, mut store, ann, bob) = peopled("clone-limits");
        // No rule names ann-bot here, so nothing but ownership refuses these.
        assert!(matches!(
            store.copy_agent(&bob, "ann-bot", "bob-two"),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            store.clone_agent(&bob, "ann-bot", Some("x"), None),
            Err(Error::NotFound(_))
        ));
        assert_eq!(store.agents(&sys()).unwrap().len(), 3);

        // An answer about public sites that an administrator gave is not copied
        // by someone who may not give it.
        store
            .update_agent(&sys(), "ann-bot", Some(Access::Yes), None)
            .unwrap();
        assert!(matches!(
            store.copy_agent(&ann, "ann-bot", "ann-two"),
            Err(Error::Forbidden(_))
        ));
        store
            .update_agent(&sys(), "ann-bot", Some(Access::Default), None)
            .unwrap();

        // An agent has so many clones and no more.
        let seed = |store: &Store, prefix: &str, n: i64, owner: Option<&str>, of: Option<&str>| {
            for i in 0..n {
                store
                    .db
                    .execute(
                        "INSERT INTO agent (name, token_sha256, all_access, created, owner, template) \
                         VALUES (?1, ?2, 0, ?3, ?4, ?5)",
                        params![format!("{prefix}{i}"), "00".repeat(32), now(), owner, of],
                    )
                    .unwrap();
            }
        };
        seed(&store, "sys-bot-n", MAX_CLONES, None, Some("sys-bot"));
        let full = store.clone_agent(&sys(), "sys-bot", Some("more"), None);
        assert!(matches!(full, Err(Error::Invalid(why)) if why.contains("clones")));
        store
            .db
            .execute("DELETE FROM agent WHERE template = 'sys-bot'", [])
            .unwrap();

        // A clone is its template's owner's, and counts as theirs whoever makes
        // it: a program making clones does not get past what one person may own.
        let one = ["ann-bot".to_string()];
        let (token, _) = store
            .create_provisioner(&sys(), "controller", &one)
            .unwrap();
        let by = store.provisioner(&token).unwrap();
        seed(&store, "ann-n", MAX_OWNED_AGENTS - 1, Some("ann"), None);
        for made in [
            store.provision(&by, "ann-bot", Some("s1"), None).err(),
            store.clone_agent(&sys(), "ann-bot", Some("s1"), None).err(),
        ] {
            assert!(
                matches!(&made, Some(Error::Invalid(why)) if why.contains("one person")),
                "{made:?}"
            );
        }
        store
            .db
            .execute("DELETE FROM agent WHERE name LIKE 'ann-n%'", [])
            .unwrap();

        // So many provisioner tokens, each with so many templates.
        let many: Vec<String> = (0..=MAX_TEMPLATES).map(|i| format!("t{i}")).collect();
        seed(&store, "t", i64::try_from(many.len()).unwrap(), None, None);
        assert!(store.create_provisioner(&sys(), "wide", &many).is_err());
        assert!(
            store
                .create_provisioner(&sys(), "wide", &many[..MAX_TEMPLATES])
                .is_ok()
        );
        for i in 2..MAX_PROVISIONERS {
            store
                .create_provisioner(&sys(), &format!("p{i}"), &one)
                .unwrap();
        }
        assert!(store.create_provisioner(&sys(), "last", &one).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clones_go_and_are_counted_with_what_they_follow() {
        let (dir, mut store, ann, _) = peopled("clone-follows");
        let lan: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let host = crate::net::Host::parse("nas.lan").unwrap();
        let reaches = |policy: &Policy, bot: &str| {
            let agent = policy.agent(bot).unwrap();
            !matches!(
                policy.decide(&agent, &host, lan, 443),
                crate::policy::Decision::Deny(_)
            )
        };
        let for_ann = |action| RawRule {
            description: None,
            action,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: None,
            agents: None,
            users: Some(vec!["ann".into()]),
            groups: None,
        };
        store
            .update_agent(&ann, "ann-bot", None, Some(&["ann-key".into()]))
            .unwrap();
        store.clone_agent(&ann, "ann-bot", Some("a"), None).unwrap();

        // A secret's list of agents has the clones that use it.
        let secrets = store.secrets(&ann).unwrap();
        let key = secrets.iter().find(|s| s.name == "ann-key").unwrap();
        assert_eq!(key.agents, ["ann-bot", "ann-bot-a"]);

        // A rule for a person is a rule for their clones, those made after it too.
        let (allow, policy) = store.add_rule(&sys(), &for_ann(RawAction::Allow)).unwrap();
        assert!(reaches(&policy, "ann-bot-a"));
        let (_, policy) = store.clone_agent(&ann, "ann-bot", Some("b"), None).unwrap();
        assert!(reaches(&policy, "ann-bot-b"));
        let (_, policy) = store.add_rule(&sys(), &for_ann(RawAction::Deny)).unwrap();
        assert!(!reaches(&policy, "ann-bot-a") && !reaches(&policy, "ann-bot-b"));
        let (_, policy) = store.clone_agent(&ann, "ann-bot", Some("c"), None).unwrap();
        assert!(!reaches(&policy, "ann-bot-c"));
        store.delete_rule(&sys(), allow).unwrap();

        // A clone whose time has passed is no agent in a policy built before
        // anything has deleted it.
        let (_, policy) = store
            .clone_agent(&ann, "ann-bot", Some("brief"), Some(60))
            .unwrap();
        assert!(policy.agent("ann-bot-brief").is_some());
        store
            .db
            .execute(
                "UPDATE agent SET expires = ?1 WHERE name = 'ann-bot-brief'",
                params![now_secs() - 1],
            )
            .unwrap();
        let policy = store.policy().unwrap();
        assert!(policy.agent("ann-bot-brief").is_none());
        assert!(policy.agent("ann-bot-a").is_some());
        assert_eq!(
            store.agents(&ann).unwrap().len(),
            5,
            "the row is still there"
        );

        // Deleting a template writes each of its clones to the audit log.
        store
            .clone_agent(&sys(), "sys-bot", Some("x"), None)
            .unwrap();
        store.delete_agent(&sys(), "sys-bot").unwrap();
        let audit = store.audit(&sys(), 5, None).unwrap();
        assert!(audit.iter().any(|a| a.action == "delete agent"
            && a.target == "sys-bot-x"
            && a.detail.contains("sys-bot")));

        // Deleting a person deletes their templates and clones, takes the
        // templates from any provisioner token, and leaves no rule about them.
        let one = ["ann-bot".to_string()];
        store
            .create_provisioner(&sys(), "controller", &one)
            .unwrap();
        let policy = store.delete_user(&sys(), "ann").unwrap();
        for gone in ["ann-bot", "ann-bot-a", "ann-bot-b", "ann-bot-c"] {
            assert!(policy.agent(gone).is_none(), "{gone}");
        }
        assert_eq!(
            names(&store.agents(&sys()).unwrap(), |a| &a.name),
            ["bob-bot"]
        );
        assert_eq!(
            store.provisioners(&sys()).unwrap()[0].templates,
            Vec::<String>::new()
        );
        assert_eq!(store.rules(&sys()).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_provisioner_token_is_an_administrators_to_manage() {
        let (dir, mut store, ann, _) = peopled("provisioner-admin");
        let one = ["sys-bot".to_string()];
        let (token, _) = store
            .create_provisioner(&sys(), "controller", &one)
            .unwrap();
        for refused in [
            store.set_provisioner(&ann, "controller", &one).err(),
            store.delete_provisioner(&ann, "controller").err(),
        ] {
            assert!(matches!(refused, Some(Error::Forbidden(_))), "{refused:?}");
        }
        // A change that names an agent that is not there changes nothing.
        let bad = ["bob-bot".to_string(), "nobody".to_string()];
        assert!(store.set_provisioner(&sys(), "controller", &bad).is_err());
        assert_eq!(store.provisioners(&sys()).unwrap()[0].templates, one);
        assert!(store.set_provisioner(&sys(), "nobody", &one).is_err());

        // Its template, with no clone yet, is not given to someone else.
        let kept = store.set_agent_owner(&sys(), "sys-bot", Some("ann"));
        assert!(matches!(kept, Err(Error::Invalid(why)) if why.contains("provisioner")));

        // A clone it makes lives a day unless it asks otherwise.
        let by = store.provisioner(&token).unwrap();
        store.provision(&by, "sys-bot", Some("s1"), None).unwrap();
        let left: i64 = store
            .db
            .query_row(
                "SELECT expires - ?1 FROM agent WHERE name = 'sys-bot-s1'",
                params![now_secs()],
                |r| r.get(0),
            )
            .unwrap();
        assert!((PROVISIONED_EXPIRY_SECS - 5..=PROVISIONED_EXPIRY_SECS).contains(&left));
        // What it is shown of a clone says nothing of grants or owners.
        let shown = serde_json::to_value(store.provisioned(&by).unwrap()).unwrap();
        let mut fields: Vec<&String> = shown[0].as_object().unwrap().keys().collect();
        fields.sort();
        assert_eq!(fields, ["created", "expires", "name", "template"]);

        // A token deleted and made again under its name is another token: what
        // held the old one can do nothing with the new one's templates.
        store.delete_provisioner(&sys(), "controller").unwrap();
        let (again, _) = store
            .create_provisioner(&sys(), "controller", &one)
            .unwrap();
        assert!(store.provision(&by, "sys-bot", Some("s2"), None).is_err());
        assert!(store.unprovision(&by, "sys-bot-s1").is_err());
        assert!(store.provisioned(&by).unwrap().is_empty());
        let by = store.provisioner(&again).unwrap();
        assert_eq!(
            names(&store.provisioned(&by).unwrap(), |a| &a.name),
            ["sys-bot-s1"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_detached_clone_is_a_copy_that_kept_its_token() {
        let (dir, mut store, ann, bob) = peopled("detach");
        let rule = |agents: &[&str]| RawRule {
            description: None,
            action: RawAction::Allow,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: None,
            agents: Some(agents.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        let shown = |store: &Store, bot: &str| {
            let all = store.agents(&sys()).unwrap();
            all.into_iter().find(|a| a.name == bot).unwrap()
        };
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store
            .update_agent(&ann, "ann-bot", None, Some(&["ann-key:GET".into()]))
            .unwrap();
        let (id, _) = store.add_rule(&ann, &rule(&["ann-bot"])).unwrap();
        let one = ["ann-bot".to_string()];
        let (controller, _) = store
            .create_provisioner(&sys(), "controller", &one)
            .unwrap();
        let by = store.provisioner(&controller).unwrap();
        let ((name, token), _) = store.provision(&by, "ann-bot", Some("s1"), None).unwrap();
        assert!(shown(&store, &name).expires.is_some());

        // Not someone else's, and not an agent that is no clone.
        assert!(matches!(
            store.detach_agent(&bob, &name),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            store.detach_agent(&ann, "ann-bot"),
            Err(Error::Invalid(_))
        ));

        let policy = store.detach_agent(&ann, &name).unwrap();
        // The same token, the template's grants, a place in its rule, no end.
        assert!(policy.agent(&name).unwrap().token.matches(&token));
        let now = shown(&store, &name);
        assert!(now.template.is_none() && now.expires.is_none());
        assert!(now.owner.as_deref() == Some("ann") && now.secrets == ["ann-key:GET"]);
        let rules = store.rules(&ann).unwrap();
        assert!(rules.len() == 1 && rules[0].id == id && rules[0].mine);
        assert_eq!(
            rules[0].rule.agents.as_deref().unwrap(),
            ["ann-bot", name.as_str()]
        );
        // The provisioner token no longer sees or reaches it.
        assert_eq!(store.provisioned(&by).unwrap().len(), 0);
        assert!(store.reissue(&by, &name).is_err());
        assert!(store.unprovision(&by, &name).is_err());

        // It is changed on its own, and the template's changes pass it by.
        store
            .update_agent(&ann, "ann-bot", None, Some(&[]))
            .unwrap();
        assert_eq!(shown(&store, &name).secrets, ["ann-key:GET"]);
        store.update_agent(&ann, &name, None, Some(&[])).unwrap();
        // Deleting the template leaves it.
        let policy = store.delete_agent(&ann, "ann-bot").unwrap();
        assert!(policy.agent(&name).is_some());
        assert_eq!(
            store.rules(&ann).unwrap()[0]
                .rule
                .agents
                .as_deref()
                .unwrap(),
            [name.as_str()]
        );

        // What an administrator set up for the template, its owner does not
        // carry off on a clone.
        store
            .update_agent(&sys(), "bob-bot", None, Some(&["sys-key!".into()]))
            .unwrap();
        let ((clone, _), _) = store.clone_agent(&bob, "bob-bot", Some("c"), None).unwrap();
        assert!(matches!(
            store.detach_agent(&bob, &clone),
            Err(Error::Forbidden(_))
        ));
        assert!(shown(&store, &clone).template.is_some(), "nothing changed");
        assert!(store.detach_agent(&sys(), &clone).is_ok());

        // It goes on working with the token it has when it is given to someone.
        let one = ["sys-bot".to_string()];
        store.set_provisioner(&sys(), "controller", &one).unwrap();
        let by = store.provisioner(&controller).unwrap();
        let ((name, token), _) = store.provision(&by, "sys-bot", Some("s1"), None).unwrap();
        let policy = store.detach_agent(&sys(), &name).unwrap();
        assert!(policy.agent(&name).unwrap().token.matches(&token));
        let policy = store.set_agent_owner(&sys(), &name, Some("bob")).unwrap();
        assert!(policy.agent(&name).unwrap().token.matches(&token));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn an_agent_given_away_goes_on_as_it_was() {
        let (dir, mut store, ann, bob) = peopled("given-away");
        let lan: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let host = crate::net::Host::parse("nas.lan").unwrap();
        let reaches = |policy: &Policy, bot: &str, port: u16| {
            let agent = policy.agent(bot).unwrap();
            !matches!(
                policy.decide(&agent, &host, lan, port),
                crate::policy::Decision::Deny(_)
            )
        };
        let rule = |action, port: u16, agents: &[&str]| RawRule {
            description: None,
            action,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: Some(vec![port]),
            agents: Some(agents.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        // Ann may define network access and Bob may not.
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store
            .create_agent(&ann, "ann-two", Access::Default, &[])
            .unwrap();
        store
            .update_agent(
                &ann,
                "ann-bot",
                Some(Access::Yes),
                Some(&["ann-key:GET".into()]),
            )
            .unwrap();
        let both = ["ann-bot", "ann-two"];
        let (own, _) = store
            .add_rule(&ann, &rule(RawAction::Allow, 443, &["ann-bot"]))
            .unwrap();
        let (shared, _) = store
            .add_rule(&ann, &rule(RawAction::Allow, 8443, &both))
            .unwrap();
        let (deny, policy) = store
            .add_rule(&ann, &rule(RawAction::Deny, 22, &["ann-bot"]))
            .unwrap();
        let token = policy.agent("ann-bot").unwrap().token.to_hex();

        let policy = store
            .set_agent_owner(&sys(), "ann-bot", Some("bob"))
            .unwrap();
        let moved = policy.agent("ann-bot").unwrap();
        assert!(moved.all_access && moved.token.to_hex() == token);
        assert!(reaches(&policy, "ann-bot", 443) && reaches(&policy, "ann-bot", 8443));
        assert!(!reaches(&policy, "ann-bot", 22));
        assert!(
            reaches(&policy, "ann-two", 8443),
            "the other agent keeps its rule"
        );
        // The grant of what Bob does not hold came too, as one that stays.
        let shown = |store: &Store| {
            let all = store.agents(&bob).unwrap();
            all.into_iter().find(|a| a.name == "ann-bot").unwrap()
        };
        assert_eq!(shown(&store).secrets, ["ann-key:GET!"]);
        assert_eq!(moved.secrets.len(), 1);

        // Ann's rules no longer name it, and she decides nothing about it.
        let hers = store.rules(&ann).unwrap();
        assert_eq!(
            names(&hers, |r| r.rule.agents.as_ref().unwrap()[0].as_str()),
            ["ann-two"]
        );
        assert_eq!(hers[0].id, shared);
        // Bob has the two allow rules, each naming his agent alone. The deny
        // rule is the system's: he may not widen what the agent reaches.
        let all = store.rules(&sys()).unwrap();
        let of = |id: i64| all.iter().find(|r| r.id == id).unwrap();
        assert_eq!(of(own).owner.as_deref(), Some("bob"));
        assert_eq!(of(deny).owner, None);
        let his = store.rules(&bob).unwrap();
        let his: Vec<&RuleView> = his.iter().filter(|r| r.mine).collect();
        assert_eq!(his.len(), 2);
        assert!(
            his.iter()
                .all(|r| r.rule.agents.as_deref().unwrap() == ["ann-bot"])
        );
        assert!(store.delete_rule(&bob, deny).is_err());
        // He may not change one, or make another, and may take one away.
        assert!(matches!(
            store.put_rule(&bob, own, &rule(RawAction::Allow, 80, &["ann-bot"])),
            Err(Error::Forbidden(_))
        ));
        assert!(
            store
                .add_rule(&bob, &rule(RawAction::Allow, 80, &["ann-bot"]))
                .is_err()
        );
        let policy = store.delete_rule(&bob, own).unwrap();
        assert!(!reaches(&policy, "ann-bot", 443) && reaches(&policy, "ann-bot", 8443));
        // The same of the grant: away, and not back.
        let policy = store
            .update_agent(&bob, "ann-bot", None, Some(&[]))
            .unwrap();
        assert!(policy.agent("ann-bot").unwrap().secrets.is_empty());
        for back in ["ann-key:GET!", "ann-key:GET", "ann-key"] {
            let again = [back.to_string()];
            assert!(
                store
                    .update_agent(&bob, "ann-bot", None, Some(&again))
                    .is_err(),
                "{back}"
            );
        }

        // Saying again that Bob may not define network access deletes nothing
        // that came with the agent; it stops being his to delete.
        let policy = store.update_user(&sys(), "bob", None, Some(false)).unwrap();
        assert!(reaches(&policy, "ann-bot", 8443) && !reaches(&policy, "ann-bot", 22));
        assert_eq!(
            store.rules(&bob).unwrap().iter().filter(|r| r.mine).count(),
            0
        );

        // A rule he changes once he may define access is his decision, and goes
        // when that leave does. So does a rule made for a copy of the agent.
        store.update_user(&sys(), "bob", None, Some(true)).unwrap();
        store
            .set_agent_owner(&sys(), "ann-bot", Some("ann"))
            .unwrap();
        store
            .add_rule(&ann, &rule(RawAction::Allow, 8080, &["ann-bot"]))
            .unwrap();
        let policy = store
            .set_agent_owner(&sys(), "ann-bot", Some("bob"))
            .unwrap();
        assert!(reaches(&policy, "ann-bot", 8080));
        let his = store.rules(&bob).unwrap();
        let carried = his.iter().find(|r| r.mine).unwrap().id;
        let (_, policy) = store.copy_agent(&sys(), "ann-bot", "bob-copy").unwrap();
        assert!(reaches(&policy, "bob-copy", 8080));
        let policy = store
            .put_rule(&bob, carried, &rule(RawAction::Allow, 9000, &["ann-bot"]))
            .unwrap();
        assert!(reaches(&policy, "ann-bot", 9000) && reaches(&policy, "bob-copy", 8080));
        let policy = store.update_user(&sys(), "bob", None, Some(false)).unwrap();
        assert!(!reaches(&policy, "ann-bot", 9000) && !reaches(&policy, "bob-copy", 8080));
        // A grant that stayed under one owner is the next owner's own if they
        // hold the secret, and goes when they stop holding it.
        store
            .update_agent(&sys(), "ann-bot", None, Some(&["sys-key!".into()]))
            .unwrap();
        store
            .share_secret(&sys(), "sys-key", None, Some(&["ann".into()]), None)
            .unwrap();
        store
            .set_agent_owner(&sys(), "ann-bot", Some("ann"))
            .unwrap();
        assert_eq!(store.agents(&ann).unwrap()[0].secrets, ["sys-key"]);
        let policy = store
            .share_secret(&sys(), "sys-key", None, Some(&[]), None)
            .unwrap();
        assert!(policy.agent("ann-bot").unwrap().secrets.is_empty());

        // Given to someone who may define it, the deny rule is theirs too.
        store
            .add_rule(&ann, &rule(RawAction::Deny, 25, &["ann-two"]))
            .unwrap();
        store.update_user(&sys(), "bob", None, Some(true)).unwrap();
        let policy = store
            .set_agent_owner(&sys(), "ann-two", Some("bob"))
            .unwrap();
        assert!(!reaches(&policy, "ann-two", 25) && reaches(&policy, "ann-two", 8443));
        assert_eq!(
            store.rules(&ann).unwrap().iter().filter(|r| r.mine).count(),
            0
        );
        assert_eq!(
            store.rules(&bob).unwrap().iter().filter(|r| r.mine).count(),
            2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clone_expires() {
        let (dir, mut store, ann, _) = peopled("clone-expires");
        let ((name, _), policy) = store
            .clone_agent(&ann, "ann-bot", Some("brief"), Some(60))
            .unwrap();
        assert!(policy.agent(&name).is_some());
        assert!(store.agents(&ann).unwrap()[1].expires.is_some());
        assert!(store.expire().unwrap().is_none(), "it is not time yet");

        // Its time passes. The timer finds it, and says so in the audit log.
        let past = |store: &Store, name: &str| {
            store
                .db
                .execute(
                    "UPDATE agent SET expires = ?2 WHERE name = ?1",
                    params![name, now_secs() - 1],
                )
                .unwrap();
        };
        past(&store, &name);
        let policy = store.expire().unwrap().expect("one had expired");
        assert!(policy.agent(&name).is_none() && policy.agent("ann-bot").is_some());
        let audit = store.audit(&sys(), 10, None).unwrap();
        assert!(
            audit
                .iter()
                .any(|a| a.action == "expire agent" && a.target == name)
        );
        assert!(store.expire().unwrap().is_none());

        // Any change finds it too, and so does opening the store.
        store
            .clone_agent(&ann, "ann-bot", Some("brief"), Some(60))
            .unwrap();
        past(&store, &name);
        let (_, policy) = store
            .clone_agent(&ann, "ann-bot", Some("other"), None)
            .unwrap();
        assert!(policy.agent(&name).is_none() && policy.agent("ann-bot-other").is_some());
        store
            .clone_agent(&ann, "ann-bot", Some("brief"), Some(60))
            .unwrap();
        past(&store, &name);
        drop(store);
        let store = Store::open(&dir).unwrap();
        let policy = store.policy().unwrap();
        assert!(policy.agent(&name).is_none() && policy.agent("ann-bot-other").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_provisioner_token_reaches_the_clones_of_its_templates_and_nothing_else() {
        let (dir, mut store, ann, _) = peopled("provisioner");
        // Only an administrator makes one, for agents that are there and are not clones.
        let one = ["sys-bot".to_string()];
        assert!(matches!(
            store.create_provisioner(&ann, "controller", &one),
            Err(Error::Forbidden(_))
        ));
        assert!(store.provisioners(&ann).is_err());
        store
            .clone_agent(&sys(), "ann-bot", Some("mine"), None)
            .unwrap();
        for templates in [
            vec![],
            vec!["nobody".to_string()],
            vec!["ann-bot-mine".to_string()],
            vec!["sys-bot".to_string(), "sys-bot".to_string()],
        ] {
            assert!(
                store
                    .create_provisioner(&sys(), "controller", &templates)
                    .is_err(),
                "{templates:?}"
            );
        }
        assert!(store.create_provisioner(&sys(), "bad name", &one).is_err());
        let (token, _) = store
            .create_provisioner(&sys(), "controller", &one)
            .unwrap();
        assert!(
            store
                .create_provisioner(&sys(), "controller", &one)
                .is_err()
        );
        assert_eq!(store.provisioners(&sys()).unwrap()[0].templates, one);

        // The token is a provisioner's and not an administrator's, and an
        // administrator's is not a provisioner's.
        let by = store.provisioner(&token).expect("the token is known");
        assert!(store.api_token(&token).is_none());
        assert!(store.provisioner(&secret("skeep_wrong")).is_none());
        let admin = std::fs::read(store.admin_token_path()).unwrap();
        assert!(store.provisioner(&Secret::new(admin)).is_none());

        // It makes clones of its template, which always expire.
        let ((name, agent_token), policy) =
            store.provision(&by, "sys-bot", Some("s1"), None).unwrap();
        assert_eq!(name, "sys-bot-s1");
        assert!(policy.agent(&name).unwrap().token.matches(&agent_token));
        let clones = store.provisioned(&by).unwrap();
        assert_eq!(names(&clones, |a| &a.name), ["sys-bot-s1"]);
        assert!(clones[0].expires.is_some());
        assert!(
            store
                .provision(&by, "sys-bot", Some("s2"), Some(MAX_EXPIRY_SECS + 1))
                .is_err()
        );
        let audit = store.audit(&sys(), 1, None).unwrap();
        assert_eq!(audit[0].actor, "provisioner:controller");

        // No other agent is there for it: not a template that is not its own,
        // not that template's clones, not its own template itself.
        assert!(matches!(
            store.provision(&by, "ann-bot", Some("s1"), None),
            Err(Error::NotFound(_))
        ));
        for other in ["ann-bot", "ann-bot-mine", "sys-bot", "nobody"] {
            assert!(
                matches!(store.unprovision(&by, other), Err(Error::NotFound(_))),
                "{other}"
            );
            assert!(
                matches!(store.reissue(&by, other), Err(Error::NotFound(_))),
                "{other}"
            );
        }
        assert_eq!(store.agents(&sys()).unwrap().len(), 5);

        // A clone of its template that someone made by hand is not its to touch
        // or to see: a new token for one would be a credential that does not expire.
        store
            .clone_agent(&sys(), "sys-bot", Some("hand"), None)
            .unwrap();
        assert!(matches!(
            store.reissue(&by, "sys-bot-hand"),
            Err(Error::NotFound(_))
        ));
        assert!(store.unprovision(&by, "sys-bot-hand").is_err());
        assert_eq!(
            names(&store.provisioned(&by).unwrap(), |a| &a.name),
            ["sys-bot-s1"]
        );
        store.delete_agent(&sys(), "sys-bot-hand").unwrap();
        // Its template is not given to someone else while it is its template.
        assert!(matches!(
            store.set_agent_owner(&sys(), "sys-bot", Some("ann")),
            Err(Error::Invalid(_))
        ));

        // It replaces a clone's token and deletes a clone.
        let (again, policy) = store.reissue(&by, &name).unwrap();
        assert!(policy.agent(&name).unwrap().token.matches(&again));
        assert!(!policy.agent(&name).unwrap().token.matches(&agent_token));
        let policy = store.unprovision(&by, &name).unwrap();
        assert!(policy.agent(&name).is_none());

        // A template taken from it is out of its reach at once, with its clones.
        store.provision(&by, "sys-bot", Some("s3"), None).unwrap();
        let both = ["ann-bot".to_string(), "bob-bot".to_string()];
        store.set_provisioner(&sys(), "controller", &both).unwrap();
        assert!(store.provision(&by, "sys-bot", Some("s4"), None).is_err());
        assert!(store.unprovision(&by, "sys-bot-s3").is_err());
        assert!(store.provisioned(&by).unwrap().is_empty());
        store.provision(&by, "ann-bot", Some("s4"), None).unwrap();
        assert_eq!(
            names(&store.provisioned(&by).unwrap(), |a| &a.name),
            ["ann-bot-s4"]
        );
        // A template that is deleted goes from its list.
        store.delete_agent(&sys(), "bob-bot").unwrap();
        assert_eq!(
            store.provisioners(&sys()).unwrap()[0].templates,
            ["ann-bot"]
        );

        // A deleted token is no one, and what it held can do nothing more.
        store.delete_provisioner(&sys(), "controller").unwrap();
        assert!(store.provisioner(&token).is_none());
        assert!(store.provision(&by, "ann-bot", Some("s5"), None).is_err());
        assert!(store.unprovision(&by, "ann-bot-mine").is_err());
        assert!(store.provisioned(&by).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rule_for_a_user_lets_their_secret_reach_a_private_address() {
        let (dir, mut store, ann, bob) = peopled("users-rule-for-user");
        let lan: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let other: std::net::IpAddr = "10.0.0.6".parse().unwrap();
        let host = crate::net::Host::parse("ann.com").unwrap();
        let reaches = |policy: &Policy, bot: &str, addr| {
            let agent = policy.agent(bot).unwrap();
            !matches!(
                policy.decide(&agent, &host, addr, 443),
                crate::policy::Decision::Deny(_)
            )
        };
        let policy = store
            .update_agent(&ann, "ann-bot", None, Some(&["ann-key".into()]))
            .unwrap();
        // Her own secret, bound to a name that points into the network: refused.
        assert!(!reaches(&policy, "ann-bot", lan));

        let rule = |users: Option<&[&str]>| RawRule {
            description: None,
            action: crate::config::RawAction::Allow,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: None,
            agents: None,
            users: users.map(|u| u.iter().map(|u| (*u).to_string()).collect()),
            groups: None,
        };
        let for_group = |group: &str| RawRule {
            description: None,
            users: None,
            groups: Some(vec![group.to_string()]),
            ..rule(None)
        };
        // Only an administrator makes a rule for users, and for users there are.
        assert!(matches!(
            store.add_rule(&ann, &rule(Some(&["ann"]))),
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            store.add_rule(&sys(), &rule(Some(&["nobody"]))),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            store.add_rule(&sys(), &rule(Some(&[]))),
            Err(Error::Invalid(_))
        ));

        let (id, policy) = store.add_rule(&sys(), &rule(Some(&["ann"]))).unwrap();
        // Now that address, for her agents, and no other address or person.
        assert!(reaches(&policy, "ann-bot", lan));
        assert!(!reaches(&policy, "ann-bot", other));
        assert!(!reaches(&policy, "bob-bot", lan));
        assert!(!reaches(&policy, "sys-bot", lan));
        // It covers agents she makes later, and she sees it without being able to delete it.
        let (_, policy) = store
            .create_agent(&ann, "ann-two", Access::Default, &[])
            .unwrap();
        assert!(reaches(&policy, "ann-two", lan));
        let seen = store.rules(&ann).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].rule.users, Some(vec!["ann".to_string()]));
        assert!(store.rules(&bob).unwrap().is_empty());
        assert!(store.delete_rule(&ann, id).is_err());

        // A rule for a group is for whoever was in it at their last sign-in.
        assert!(matches!(
            store.add_rule(&ann, &for_group("staff")),
            Err(Error::Forbidden(_))
        ));
        let (gid, policy) = store.add_rule(&sys(), &for_group("staff")).unwrap();
        assert!(!reaches(&policy, "bob-bot", lan));
        assert!(store.rules(&bob).unwrap().is_empty());
        let (_, policy) = store
            .sign_in("bob", "bob", false, &["staff".into()])
            .unwrap();
        assert!(reaches(&policy, "bob-bot", lan));
        assert!(!reaches(&policy, "bob-bot", other));
        assert!(!reaches(&policy, "sys-bot", lan));
        assert_eq!(
            store.rules(&bob).unwrap()[0].rule.groups,
            Some(vec!["staff".to_string()])
        );
        let (_, policy) = store.sign_in("bob", "bob", false, &[]).unwrap();
        assert!(!reaches(&policy, "bob-bot", lan));
        store.delete_rule(&sys(), gid).unwrap();

        // A rule for a user with no agents is for no one, not for everyone.
        store.delete_agent(&ann, "ann-bot").unwrap();
        let policy = store.delete_agent(&ann, "ann-two").unwrap();
        assert!(!reaches(&policy, "bob-bot", lan));
        assert_eq!(store.rules(&sys()).unwrap().len(), 1);
        // And it goes with her.
        store.delete_user(&sys(), "ann").unwrap();
        assert!(store.rules(&sys()).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_a_user_was_allowed_ends_when_the_allowance_does() {
        let (dir, mut store, ann, bob) = peopled("users-revocation");
        let admin = Who::user("user:root", "root", true);
        store
            .sign_in("root", "root@example.com", true, &[])
            .unwrap();
        let lan: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let host = crate::net::Host::parse("nas.lan").unwrap();
        let reaches = |policy: &Policy, bot: &str| {
            let agent = policy.agent(bot).unwrap();
            !matches!(
                policy.decide(&agent, &host, lan, 443),
                crate::policy::Decision::Deny(_)
            )
        };
        let rule = |action, agents: Option<&[&str]>, groups: Option<&[&str]>| RawRule {
            description: None,
            action,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: None,
            agents: agents.map(|a| a.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: groups.map(|g| g.iter().map(|g| (*g).to_string()).collect()),
        };
        let allow = RawAction::Allow;

        // No binding writes a header that changes the method a server acts on.
        let mut sly = binding("sys.com");
        sly.header = "X_HTTP_Method-Override".into();
        assert!(
            store
                .put_secret(&ann, "sly", Some(&secret("v")), Some(&[sly]))
                .is_err()
        );

        // A user's rules and their agents' own say on access go with the permission.
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store
            .add_rule(&ann, &rule(allow, Some(&["ann-bot"]), None))
            .unwrap();
        let policy = store
            .update_agent(&ann, "ann-bot", Some(Access::Yes), None)
            .unwrap();
        assert!(reaches(&policy, "ann-bot"));
        let policy = store.update_user(&sys(), "ann", None, Some(false)).unwrap();
        assert!(!reaches(&policy, "ann-bot"));
        assert!(!policy.agent("ann-bot").unwrap().all_access);
        assert!(store.rules(&sys()).unwrap().is_empty());
        // An agent that said no still says no, whatever the default is.
        store
            .update_agent(&sys(), "ann-bot", Some(Access::No), None)
            .unwrap();
        store.update_user(&sys(), "ann", None, Some(false)).unwrap();
        assert_eq!(store.agents(&ann).unwrap()[0].access, Access::No);
        store
            .update_agent(&sys(), "ann-bot", Some(Access::Default), None)
            .unwrap();

        // An agent given away goes on as it was: its rule, its yes and its token.
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store
            .add_rule(&ann, &rule(allow, Some(&["ann-bot"]), None))
            .unwrap();
        let policy = store
            .update_agent(&ann, "ann-bot", Some(Access::Yes), None)
            .unwrap();
        let token = policy.agent("ann-bot").unwrap().token.to_hex();
        let policy = store
            .set_agent_owner(&sys(), "ann-bot", Some("bob"))
            .unwrap();
        let moved = policy.agent("ann-bot").unwrap();
        assert!(reaches(&policy, "ann-bot") && moved.all_access);
        assert_eq!(moved.token.to_hex(), token);
        let rules = store.rules(&sys()).unwrap();
        assert!(rules.len() == 1 && rules[0].owner.as_deref() == Some("bob"));
        store.delete_rule(&sys(), rules[0].id).unwrap();

        // A grant the owner made is still the owner's after an administrator saves the list.
        store
            .share_secret(&sys(), "sys-key", None, Some(&["bob".into()]), None)
            .unwrap();
        store
            .update_agent(&bob, "bob-bot", None, Some(&["sys-key".into()]))
            .unwrap();
        store
            .update_agent(&admin, "bob-bot", None, Some(&["sys-key".into()]))
            .unwrap();
        let policy = store
            .share_secret(&sys(), "sys-key", None, Some(&[]), None)
            .unwrap();
        assert!(policy.agent("bob-bot").unwrap().secrets.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_name_is_as_the_last_sign_in_gave_it_and_is_not_the_label() {
        let dir = temp("user-name");
        let mut store = Store::open(&dir).unwrap();
        let (user, _) = store
            .sign_in_as("u-1", "u-1", Some("dewey"), false, &[])
            .unwrap();
        assert_eq!(user.name.as_deref(), Some("dewey"));
        assert_eq!((user.id.as_str(), user.label.as_str()), ("u-1", "u-1"));
        // A store from before names were kept, and a provider that stops saying.
        let (user, _) = store.sign_in("u-1", "u-1", false, &[]).unwrap();
        assert_eq!(user.name, None);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_proxys_address_is_a_host_and_a_port_and_an_administrators_to_set() {
        for (text, host, port) in [
            ("skeep.internal", "skeep.internal", None),
            ("skeep.internal:3128", "skeep.internal", Some(3128)),
            ("10.0.0.7:8080", "10.0.0.7", Some(8080)),
            ("[fd00::7]:3128", "[fd00::7]", Some(3128)),
            ("[fd00::7]", "[fd00::7]", None),
        ] {
            assert_eq!(proxy_address(text), Ok((host.to_string(), port)), "{text}");
        }
        for bad in [
            "",
            "http://skeep.internal",
            "skeep.internal:0",
            "skeep.internal:99999",
            "skeep.internal:+80",
            "skeep.internal/x",
            "a b",
            "x';rm -rf ~;'",
            "user@host",
            "$(id).example",
            "fd00::7",
            "[skeep.internal]:1",
            "[fd00::7]x",
            "host:",
        ] {
            assert!(proxy_address(bad).is_err(), "{bad:?}");
        }

        let (dir, mut store, ann, _bob) = peopled("proxy-address");
        assert_eq!(store.proxy_address().unwrap(), None);
        assert!(matches!(
            store.set_proxy_address(&ann, Some("evil.example")),
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            store.set_proxy_address(&sys(), Some("a b")),
            Err(Error::Invalid(_))
        ));
        assert_eq!(store.proxy_address().unwrap(), None);
        store
            .set_proxy_address(&sys(), Some("skeep.internal:3128"))
            .unwrap();
        assert_eq!(
            store.proxy_address().unwrap().as_deref(),
            Some("skeep.internal:3128")
        );
        store.set_proxy_address(&sys(), None).unwrap();
        assert_eq!(store.proxy_address().unwrap(), None);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rule_is_changed_by_whoever_may_delete_it_and_make_the_new_one() {
        let (dir, mut store, ann, bob) = peopled("rule-edit");
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store.update_user(&sys(), "bob", None, Some(true)).unwrap();
        let rule = |host: &str, agents: Option<&[&str]>, description: Option<&str>| RawRule {
            description: description.map(str::to_string),
            action: RawAction::Allow,
            host: Some(host.into()),
            cidr: None,
            ports: Some(vec![443]),
            agents: agents.map(|a| a.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        let only = |store: &Store, id: i64| {
            let mut all = store.rules(&sys()).unwrap();
            all.retain(|r| r.id == id);
            all.pop().unwrap()
        };
        let (hers, _) = store
            .add_rule(&ann, &rule("a.example", Some(&["ann-bot"]), None))
            .unwrap();
        let (everyones, _) = store
            .add_rule(&sys(), &rule("all.example", None, Some("for all")))
            .unwrap();
        let (for_bob, _) = store
            .add_rule(&sys(), &rule("b.example", Some(&["bob-bot"]), None))
            .unwrap();

        // She changes her own rule. It keeps its id, and the policy follows.
        let host = crate::net::Host::parse("new.example").unwrap();
        let public: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        let policy = store
            .put_rule(
                &ann,
                hers,
                &rule("new.example", Some(&["ann-bot"]), Some("the new place")),
            )
            .unwrap();
        let bot = policy.agent("ann-bot").unwrap();
        assert!(!matches!(
            policy.decide(&bot, &host, public, 443),
            crate::policy::Decision::Deny(_)
        ));
        let now = only(&store, hers);
        assert_eq!(now.rule.host.as_deref(), Some("new.example"));
        assert_eq!(now.rule.description.as_deref(), Some("the new place"));
        assert_eq!(now.owner.as_deref(), Some("ann"));
        assert_eq!(store.rules(&sys()).unwrap().len(), 3);

        // She cannot make it a rule about someone else's agent, or about everyone.
        for wider in [Some(&["ann-bot", "bob-bot"][..]), None] {
            assert!(matches!(
                store.put_rule(&ann, hers, &rule("new.example", wider, None)),
                Err(Error::Forbidden(_) | Error::NotFound(_))
            ));
        }
        // Nor change a rule that is not hers: one for everyone she is shown and
        // told so, any other does not exist for her.
        assert!(matches!(
            store.put_rule(
                &ann,
                everyones,
                &rule("x.example", Some(&["ann-bot"]), None)
            ),
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            store.put_rule(&ann, for_bob, &rule("x.example", Some(&["ann-bot"]), None)),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            store.put_rule(&bob, hers, &rule("x.example", Some(&["bob-bot"]), None)),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            store.put_rule(&sys(), 9999, &rule("x.example", None, None)),
            Err(Error::NotFound(_))
        ));
        // Nothing of that changed anything.
        assert_eq!(only(&store, hers).rule.host.as_deref(), Some("new.example"));
        assert_eq!(
            only(&store, everyones).rule.description.as_deref(),
            Some("for all")
        );
        assert_eq!(
            only(&store, for_bob).rule.host.as_deref(),
            Some("b.example")
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_rule_is_the_systems_and_a_description_goes_with_the_whole_rule() {
        let (dir, mut store, ann, _bob) = peopled("rule-edit-owner");
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        let rule = |agents: Option<&[&str]>, description: Option<&str>| RawRule {
            description: description.map(str::to_string),
            action: RawAction::Allow,
            host: Some("a.example".into()),
            cidr: None,
            ports: None,
            agents: agents.map(|a| a.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: None,
        };
        let seen = |store: &Store, who: &Who, id: i64| {
            let mut all = store.rules(who).unwrap();
            all.retain(|r| r.id == id);
            all.pop().unwrap()
        };
        let mine = Some(&["ann-bot"][..]);
        let (hers, _) = store.add_rule(&ann, &rule(mine, Some("mine"))).unwrap();
        let (all, _) = store
            .add_rule(&sys(), &rule(None, Some("for all")))
            .unwrap();
        let (both, _) = store
            .add_rule(
                &sys(),
                &rule(Some(&["ann-bot", "bob-bot"]), Some("bob is on notice")),
            )
            .unwrap();

        // What a rule is for is shown to whoever is shown all of it, and to no one else.
        assert_eq!(
            seen(&store, &ann, hers).rule.description.as_deref(),
            Some("mine")
        );
        assert_eq!(
            seen(&store, &ann, all).rule.description.as_deref(),
            Some("for all")
        );
        assert_eq!(seen(&store, &ann, both).rule.description, None);
        assert_eq!(
            seen(&store, &sys(), both).rule.description.as_deref(),
            Some("bob is on notice")
        );

        // The same when what she is not shown is a user or a group.
        let mut people = rule(None, Some("about bob too"));
        people.users = Some(vec!["ann".into(), "bob".into()]);
        let (for_two, _) = store.add_rule(&sys(), &people).unwrap();
        people.users = Some(vec!["ann".into()]);
        let (for_her, _) = store.add_rule(&sys(), &people).unwrap();
        let mut grouped = rule(None, Some("about the others too"));
        grouped.groups = Some(vec!["staff".into(), "others".into()]);
        let (for_groups, _) = store.add_rule(&sys(), &grouped).unwrap();
        assert_eq!(seen(&store, &ann, for_two).rule.description, None);
        assert_eq!(seen(&store, &ann, for_groups).rule.description, None);
        assert_eq!(
            seen(&store, &ann, for_her).rule.description.as_deref(),
            Some("about bob too")
        );

        // A rule an administrator changes is the system's from then on, as one they
        // made would be: she cannot delete or change what was imposed on her agent.
        assert_eq!(seen(&store, &sys(), hers).owner.as_deref(), Some("ann"));
        let mut deny = rule(mine, None);
        deny.action = RawAction::Deny;
        store.put_rule(&sys(), hers, &deny).unwrap();
        assert_eq!(seen(&store, &sys(), hers).owner, None);
        assert!(store.delete_rule(&ann, hers).is_err());
        assert!(store.put_rule(&ann, hers, &rule(mine, None)).is_err());
        assert_eq!(seen(&store, &sys(), hers).rule.action, RawAction::Deny);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changing_a_rule_never_hands_it_to_whoever_changed_it() {
        let (dir, mut store, ann, _bob) = peopled("rule-edit-admin");
        store.update_user(&sys(), "ann", None, Some(true)).unwrap();
        store
            .sign_in("root", "root@example.com", true, &[])
            .unwrap();
        let root = Who::user("user:root", "root", true);
        store
            .create_agent(&root, "root-bot", Access::Default, &[])
            .unwrap();
        let rule = |action, agent: &str, description: Option<&str>| RawRule {
            description: description.map(str::to_string),
            action,
            host: Some("a.example".into()),
            cidr: None,
            ports: None,
            agents: Some(vec![agent.into()]),
            users: None,
            groups: None,
        };
        let owner = |store: &Store, id: i64| {
            let mut all = store.rules(&sys()).unwrap();
            all.retain(|r| r.id == id);
            all.pop().unwrap().owner
        };
        // A deny the system put on an administrator's own agent stays the system's
        // when that administrator changes it, so it does not go when they do.
        let (imposed, _) = store
            .add_rule(&sys(), &rule(RawAction::Deny, "root-bot", None))
            .unwrap();
        store
            .put_rule(
                &root,
                imposed,
                &rule(RawAction::Deny, "root-bot", Some("noted")),
            )
            .unwrap();
        assert_eq!(owner(&store, imposed), None);
        // A signed-in administrator changing a user's rule makes it the system's.
        let (hers, _) = store
            .add_rule(&ann, &rule(RawAction::Allow, "ann-bot", None))
            .unwrap();
        store
            .put_rule(&root, hers, &rule(RawAction::Deny, "ann-bot", None))
            .unwrap();
        assert_eq!(owner(&store, hers), None);
        assert!(store.delete_rule(&ann, hers).is_err());
        // Their own rule, changed by them, stays theirs.
        let (own, _) = store
            .add_rule(&root, &rule(RawAction::Allow, "root-bot", None))
            .unwrap();
        store
            .put_rule(
                &root,
                own,
                &rule(RawAction::Allow, "root-bot", Some("mine")),
            )
            .unwrap();
        assert_eq!(owner(&store, own).as_deref(), Some("root"));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rule_for_people_with_no_agent_yet_is_read_when_it_is_made() {
        let dir = temp("rule-unread");
        let mut store = Store::open(&dir).unwrap();
        let rule = |host: &str, ports: Option<Vec<u16>>, description: Option<&str>| RawRule {
            description: description.map(str::to_string),
            action: RawAction::Deny,
            host: Some(host.into()),
            cidr: None,
            ports,
            agents: None,
            users: None,
            groups: Some(vec!["nobody-yet".into()]),
        };
        let (id, _) = store
            .add_rule(&sys(), &rule("x.example", None, Some("fine")))
            .unwrap();
        for bad in [
            rule("x.example", None, Some("")),
            rule("x.example", None, Some("two\nlines")),
            rule("x.example", None, Some(&"x".repeat(257))),
            rule("not a host", None, None),
            rule("x.example", Some(vec![0]), None),
        ] {
            assert!(matches!(
                store.add_rule(&sys(), &bad),
                Err(Error::Invalid(_))
            ));
            assert!(matches!(
                store.put_rule(&sys(), id, &bad),
                Err(Error::Invalid(_))
            ));
        }
        assert_eq!(store.rules(&sys()).unwrap().len(), 1);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_change_together_or_not_at_all() {
        let (dir, mut store, ann, _bob) = peopled("settings");
        assert!(matches!(
            store.put_settings(&ann, Some(true), None),
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            store.put_settings(&sys(), Some(true), Some(Some("a b"))),
            Err(Error::Invalid(_))
        ));
        assert!(!store.default_access().unwrap());
        store
            .put_settings(&sys(), Some(true), Some(Some("skeep.internal")))
            .unwrap();
        assert!(store.default_access().unwrap());
        // One of them alone leaves the other as it is.
        store.put_settings(&sys(), None, Some(None)).unwrap();
        assert!(store.default_access().unwrap());
        assert_eq!(store.proxy_address().unwrap(), None);
        store.put_settings(&sys(), Some(false), None).unwrap();
        assert!(!store.default_access().unwrap());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_description_is_short_and_on_one_line() {
        let dir = temp("rule-description");
        let mut store = Store::open(&dir).unwrap();
        let rule = |description: &str| RawRule {
            description: Some(description.into()),
            action: RawAction::Allow,
            host: Some("all.example".into()),
            cidr: None,
            ports: None,
            agents: None,
            users: None,
            groups: None,
        };
        let (id, _) = store.add_rule(&sys(), &rule("for all")).unwrap();
        for bad in ["", "two\nlines", &"x".repeat(257)] {
            assert!(store.put_rule(&sys(), id, &rule(bad)).is_err(), "{bad:?}");
            assert!(store.add_rule(&sys(), &rule(bad)).is_err(), "{bad:?}");
        }
        // A change that is refused changes nothing.
        let all = store.rules(&sys()).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].rule.description.as_deref(), Some("for all"));
        store.put_rule(&sys(), id, &rule(&"x".repeat(256))).unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_for_others_outlast_their_maker_and_deny_rules_bind_everyone() {
        let (dir, mut store, _ann, _bob) = peopled("users-rule-owners");
        let admin = Who::user("user:root", "root", true);
        store
            .sign_in("root", "root@example.com", true, &[])
            .unwrap();
        let lan: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let host = crate::net::Host::parse("nas.lan").unwrap();
        let reaches = |policy: &Policy, bot: &str| {
            let agent = policy.agent(bot).unwrap();
            !matches!(
                policy.decide(&agent, &host, lan, 443),
                crate::policy::Decision::Deny(_)
            )
        };
        let rule = |action, agents: Option<&[&str]>, groups: Option<&[&str]>| RawRule {
            description: None,
            action,
            host: None,
            cidr: Some("10.0.0.5/32".into()),
            ports: None,
            agents: agents.map(|a| a.iter().map(|a| (*a).to_string()).collect()),
            users: None,
            groups: groups.map(|g| g.iter().map(|g| (*g).to_string()).collect()),
        };
        let (allow, deny) = (crate::config::RawAction::Allow, RawAction::Deny);

        // An administrator's rule about others is the system's, and outlives them.
        // Their rule about their own agent is theirs.
        store
            .create_agent(&admin, "root-bot", Access::Default, &[])
            .unwrap();
        store.add_rule(&admin, &rule(deny, None, None)).unwrap();
        store
            .add_rule(&admin, &rule(deny, Some(&["bob-bot"]), None))
            .unwrap();
        store
            .add_rule(&admin, &rule(allow, Some(&["root-bot"]), None))
            .unwrap();
        let owners: Vec<_> = store
            .rules(&sys())
            .unwrap()
            .into_iter()
            .map(|r| r.owner)
            .collect();
        assert_eq!(owners, [None, None, Some("root".to_string())]);
        store.delete_user(&sys(), "root").unwrap();
        assert_eq!(store.rules(&sys()).unwrap().len(), 2);
        for r in store.rules(&sys()).unwrap() {
            store.delete_rule(&sys(), r.id).unwrap();
        }

        // What is denied to a group binds its members who are shut out; what is
        // allowed to it does not reach them.
        store
            .sign_in("bob", "bob", false, &["staff".into()])
            .unwrap();
        let (id, policy) = store
            .add_rule(&sys(), &rule(allow, None, Some(&["staff"])))
            .unwrap();
        assert!(reaches(&policy, "bob-bot"));
        let policy = store.update_user(&sys(), "bob", Some(false), None).unwrap();
        assert!(!reaches(&policy, "bob-bot"));
        store.delete_rule(&sys(), id).unwrap();
        store
            .add_rule(&sys(), &rule(allow, Some(&["bob-bot"]), None))
            .unwrap();
        let (_, policy) = store
            .add_rule(&sys(), &rule(deny, None, Some(&["staff"])))
            .unwrap();
        assert!(!reaches(&policy, "bob-bot"));

        // A sign-in with more groups than are kept is refused, not cut short.
        let many: Vec<String> = (0..=MAX_GROUPS).map(|n| format!("g{n}")).collect();
        assert!(store.sign_in("ann", "ann", false, &many).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_person_cannot_load_the_store_without_limit() {
        let (dir, mut store, ann, bob) = peopled("users-limits");
        let many = |n: usize| {
            (0..n)
                .map(|i| binding(&format!("h{i}.ann.com")))
                .collect::<Vec<_>>()
        };
        assert!(
            store
                .put_secret(&ann, "wide", Some(&secret("v")), Some(&many(MAX_BINDINGS)))
                .is_ok()
        );
        assert!(
            store
                .put_secret(&ann, "wide", None, Some(&many(MAX_BINDINGS + 1)))
                .is_err()
        );
        let long = Secret::new(vec![b'x'; MAX_SECRET_BYTES + 1]);
        assert!(
            store
                .put_secret(&ann, "long", Some(&long), Some(&[binding("l.ann.com")]))
                .is_err()
        );
        let grants = vec!["ann-key".to_string(); MAX_GRANTS + 1];
        assert!(
            store
                .update_agent(&ann, "ann-bot", None, Some(&grants))
                .is_err()
        );
        // A person owns so many agents and secrets; an administrator is not held to it.
        // A person owns so many of a kind; an administrator is not held to it.
        let mut made = store
            .secrets(&ann)
            .unwrap()
            .iter()
            .filter(|s| s.mine)
            .count();
        while store
            .put_secret(
                &ann,
                &format!("k{made}"),
                Some(&secret("v")),
                Some(&[binding(&format!("k{made}.ann.com"))]),
            )
            .is_ok()
        {
            made += 1;
        }
        assert_eq!(i64::try_from(made).unwrap(), MAX_OWNED);
        assert!(
            store
                .create_agent(&bob, "bob-two", Access::Default, &[])
                .is_ok()
        );
        for i in 0..4 {
            store
                .create_agent(&sys(), &format!("s{i}"), Access::Default, &[])
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_administrator_no_longer_one_loses_what_only_one_may_set() {
        let (dir, mut store, _ann, _bob) = peopled("users-demoted");
        let root = Who::user("user:root", "root", true);
        store.sign_in("root", "root", true, &[]).unwrap();
        store
            .create_agent(
                &root,
                "root-bot",
                Access::Yes,
                &["sys-key!".into(), "bob-key!".into()],
            )
            .unwrap();
        let rule = RawRule {
            description: None,
            action: RawAction::Allow,
            host: None,
            cidr: Some("10.0.0.0/8".into()),
            ports: None,
            agents: Some(vec!["root-bot".into()]),
            users: None,
            groups: None,
        };
        store.add_rule(&root, &rule).unwrap();
        // An empty list of agents is refused, not kept as a rule for everyone.
        let empty = RawRule {
            description: None,
            agents: Some(vec![]),
            users: Some(vec!["ann".into()]),
            ..rule.clone()
        };
        assert!(matches!(
            store.add_rule(&sys(), &empty),
            Err(Error::Invalid(_))
        ));

        let (_, policy) = store.sign_in("root", "root", false, &[]).unwrap();
        let bot = policy.agent("root-bot").unwrap();
        assert_eq!(bot.secrets.len(), 0);
        assert!(!bot.all_access);
        assert!(store.rules(&sys()).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_an_agent_does_not_delete_what_an_administrator_ruled_about_it() {
        let (dir, mut store, _ann, bob) = peopled("users-delete-ruled");
        let deny = RawRule {
            description: None,
            action: crate::config::RawAction::Deny,
            host: Some("x.example".into()),
            cidr: None,
            ports: None,
            agents: Some(vec!["bob-bot".into()]),
            users: None,
            groups: None,
        };
        let (id, _) = store.add_rule(&sys(), &deny).unwrap();
        let gone = store.delete_agent(&bob, "bob-bot");
        assert!(matches!(gone, Err(Error::Forbidden(_))), "{gone:?}");
        assert_eq!(store.rules(&sys()).unwrap()[0].id, id);
        store.delete_agent(&sys(), "bob-bot").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_binding_is_short_and_two_spellings_of_a_header_are_one() {
        let dir = temp("binding-limits");
        let mut store = Store::open(&dir).unwrap();
        let long = RawBinding {
            path: Some(format!("/{}", "a".repeat(2000))),
            ..binding("a.example")
        };
        let refused = store.put_secret(&sys(), "long", Some(&secret("v")), Some(&[long]));
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
        for header in ["content_length", "transfer_encoding"] {
            let odd = RawBinding {
                header: header.into(),
                ..binding("a.example")
            };
            let refused = store.put_secret(&sys(), "odd", Some(&secret("v")), Some(&[odd]));
            assert!(matches!(refused, Err(Error::Invalid(_))), "{header}");
        }
        for (name, header) in [("one", "x-api-key"), ("two", "x_api_key")] {
            let bound = RawBinding {
                header: header.into(),
                ..binding("a.example")
            };
            store
                .put_secret(&sys(), name, Some(&secret("v")), Some(&[bound]))
                .unwrap();
        }
        let both = store.create_agent(&sys(), "bot", Access::No, &["one".into(), "two".into()]);
        assert!(
            matches!(both, Err(Error::Invalid(_))),
            "one would replace the other"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rule_is_spoken_of_by_the_id_it_is_deleted_by() {
        let (dir, mut store, _ann, _bob) = peopled("rule-ids");
        let deny = |host: &str| RawRule {
            description: None,
            action: crate::config::RawAction::Deny,
            host: Some(host.into()),
            cidr: None,
            ports: None,
            agents: None,
            users: None,
            groups: None,
        };
        let (first, _) = store.add_rule(&sys(), &deny("a.example")).unwrap();
        let (second, _) = store.add_rule(&sys(), &deny("b.example")).unwrap();
        let policy = store.delete_rule(&sys(), first).unwrap();
        let agent = policy.agent("sys-bot").unwrap();
        let host = crate::net::Host::parse("b.example").unwrap();
        assert_eq!(
            policy.decide(&agent, &host, "93.184.216.34".parse().unwrap(), 443),
            crate::policy::Decision::Deny(format!("denied by rule {second}"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_first_provider_is_the_only_one_while_there_are_users() {
        let dir = temp("issuer-pin");
        let mut store = Store::open(&dir).unwrap();
        store.pin_issuer("https://a.example").unwrap();
        store.pin_issuer("https://b.example").unwrap();
        store.sign_in("ann", "ann@example.com", false, &[]).unwrap();
        store.pin_issuer("https://b.example").unwrap();
        assert!(store.pin_issuer("https://a.example").is_err());
        store.pin_issuer("https://b.example").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn someone_taken_off_the_administrators_list_is_found_out_at_start() {
        let (dir, mut store, _ann, _bob) = peopled("users-demote-start");
        store
            .sign_in("root", "root@example.com", true, &[])
            .unwrap();
        let root = Who::user("user:root", "root", true);
        store
            .create_agent(&root, "root-bot", Access::Yes, &["bob-key!".into()])
            .unwrap();
        assert!(store.demote_unless(&|_| true).unwrap().is_none());
        let policy = store.demote_unless(&|u| u.id != "root").unwrap().unwrap();
        let bot = policy.agent("root-bot").unwrap();
        assert!(bot.secrets.is_empty() && !bot.all_access);
        assert!(store.demote_unless(&|_| false).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_user_is_not_told_of_what_is_not_theirs() {
        let (dir, mut store, ann, bob) = peopled("users-discreet");
        // An administrator grants ann's secret to bob's agent; bob's own secret is
        // bound to another host. Ann may no longer say where hers is sent, for it
        // would be sent from bob's agent; she is refused without being told whose.
        store
            .update_agent(&bob, "bob-bot", None, Some(&["bob-key".into()]))
            .unwrap();
        store
            .update_agent(
                &sys(),
                "bob-bot",
                None,
                Some(&["bob-key".into(), "ann-key!".into()]),
            )
            .unwrap();
        for (value, bindings) in [
            (None, Some(vec![binding("bob.com")])),
            (None, Some(vec![binding("ann.example")])),
            (Some(secret("other")), None),
        ] {
            let moved = store.put_secret(&ann, "ann-key", value.as_ref(), bindings.as_deref());
            let Err(Error::Forbidden(why)) = moved else {
                panic!("not refused")
            };
            assert!(!why.contains("bob"), "{why}");
        }
        // Nor does an administrator put a value into a secret that is a user's.
        let filled = store.put_secret(&sys(), "ann-key", Some(&secret("house")), None);
        assert!(matches!(filled, Err(Error::Forbidden(_))), "{filled:?}");
        // The system is told all of it.
        let Err(Error::Invalid(why)) =
            store.put_secret(&sys(), "ann-key", None, Some(&[binding("bob.com")]))
        else {
            panic!("not refused")
        };
        assert!(why.contains("bob-bot"), "{why}");
        // A rule about others has no number a user can learn; one for everyone does.
        let rule = |agents: Option<Vec<String>>| RawRule {
            description: None,
            action: RawAction::Deny,
            host: Some("x.com".into()),
            cidr: None,
            ports: None,
            agents,
            users: None,
            groups: None,
        };
        let (hidden, _) = store
            .add_rule(&sys(), &rule(Some(vec!["bob-bot".into()])))
            .unwrap();
        let (shown, _) = store.add_rule(&sys(), &rule(None)).unwrap();
        assert!(matches!(
            store.delete_rule(&ann, hidden),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            store.delete_rule(&ann, shown),
            Err(Error::Forbidden(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn people_wait_to_be_admitted_and_leave_with_what_is_theirs() {
        let dir = temp("users-admit");
        let mut store = Store::open(&dir).unwrap();
        let (new, _) = store.sign_in("u1", "one@example.com", false, &[]).unwrap();
        assert!(!new.admitted && !new.rules);
        // Signing in again changes nothing about that; an administrator is let in.
        assert!(
            !store
                .sign_in("u1", "one@example.com", false, &[])
                .unwrap()
                .0
                .admitted
        );
        assert!(
            store
                .sign_in("root", "root@example.com", true, &[])
                .unwrap()
                .0
                .admitted
        );
        store.update_user(&sys(), "u1", Some(true), None).unwrap();
        let one = Who::user("user:one", "u1", false);
        store
            .put_secret(&one, "k", Some(&secret("v")), Some(&[binding("a.com")]))
            .unwrap();
        store
            .create_agent(&one, "bot", Access::Default, &["k".into()])
            .unwrap();
        assert_eq!(store.user("u1").unwrap().unwrap().agents, 1);

        let policy = store.delete_user(&sys(), "u1").unwrap();
        assert!(policy.agent("bot").is_none());
        assert!(store.agents(&sys()).unwrap().is_empty());
        assert!(store.secrets(&sys()).unwrap().is_empty());
        assert!(store.user("u1").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_audit_log_is_read_in_pages() {
        let dir = temp("audit-pages");
        let mut store = Store::open(&dir).unwrap();
        for n in 0..5 {
            store
                .create_agent(&sys(), &format!("a{n}"), Access::No, &[])
                .unwrap();
        }
        let first = store.audit(&sys(), 2, None).unwrap();
        let rest = store.audit(&sys(), 100, Some(first[1].id)).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(
            first.len() + rest.len(),
            store.audit(&sys(), 100, None).unwrap().len()
        );
        assert!(rest.iter().all(|r| r.id < first[1].id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_invalid_change_changes_nothing() {
        let dir = temp("invalid");
        let mut store = Store::open(&dir).unwrap();
        store
            .put_secret(&sys(), "one", Some(&secret("1")), Some(&[binding("a.com")]))
            .unwrap();
        store
            .put_secret(&sys(), "two", Some(&secret("2")), Some(&[binding("a.com")]))
            .unwrap();
        // Both would write the same header to the same host.
        let refused = store.create_agent(&sys(), "bot", Access::No, &["one".into(), "two".into()]);
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
        assert_eq!(store.agents(&sys()).unwrap().len(), 0);

        assert!(matches!(
            store.create_agent(&sys(), "bot", Access::No, &["missing".into()]),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            store.put_secret(
                &sys(),
                "bad",
                Some(&secret("x")),
                Some(&[binding("not a host")])
            ),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            store.put_secret(&sys(), "new", None, Some(&[binding("b.com")])),
            Err(Error::Invalid(_))
        ));
        assert_eq!(store.secrets(&sys()).unwrap().len(), 2);

        store
            .create_agent(&sys(), "bot", Access::Yes, &["one".into()])
            .unwrap();
        let rule = RawRule {
            description: None,
            action: RawAction::Deny,
            host: Some("x.com".into()),
            cidr: None,
            ports: None,
            agents: Some(vec!["bot".into()]),
            users: None,
            groups: None,
        };
        store.add_rule(&sys(), &rule).unwrap();
        // A rule must name agents that exist.
        let ghost = RawRule {
            description: None,
            agents: Some(vec!["ghost".into()]),
            ..rule
        };
        assert!(matches!(
            store.add_rule(&sys(), &ghost),
            Err(Error::Invalid(_))
        ));
        assert_eq!(store.rules(&sys()).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_a_secret_removes_its_grants_and_the_audit_log_names_no_value() {
        let dir = temp("delete");
        let mut store = Store::open(&dir).unwrap();
        store
            .put_secret(
                &sys(),
                "key",
                Some(&secret("CANARY-value")),
                Some(&[binding("a.com")]),
            )
            .unwrap();
        store
            .create_agent(&sys(), "bot", Access::No, &["key".into()])
            .unwrap();
        store.delete_secret(&sys(), "key").unwrap();
        assert_eq!(
            store.agents(&sys()).unwrap()[0].secrets,
            Vec::<String>::new()
        );
        let audit = serde_json::to_string(&store.audit(&sys(), 100, None).unwrap()).unwrap();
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
