# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Status

Step 1 of the build order in `wiki/Spec.md` §14 is built: the data plane, configured from one TOML file. A first cut
of steps 2 and 3 is built: with `[store]` in the configuration, agents, secrets and rules live in SQLite and are
managed through an HTTP API, CLI commands and a web UI. People sign in to the UI with OIDC (`[oidc]`) and are users:
each owns what they make, an administrator sees everything, and what predates users or is made with the API token
belongs to the system. Programs use the one API token, which is an administrator, or a provisioner token, which
only makes and removes clones of the agents it is given. `README.md` lists what works and what does not.

Rust, started from the `deweysasser/rust-program` template (git remote `template`). Keep the template's behaviour (CLI
and logging flags, metrics, Makefile targets, CI, image, release process); adding to it is fine, changing or removing
any of it needs Dewey's OK first. Decided departures: the licence is AGPL-3.0, not the template's MIT; the template's
`hello` command is replaced by `serve` (the default), `check` and `token`. The store will be SQLite.

Treat the entire project as a security surface, and every agent as hostile. `wiki/Spec.md` §11 lists the rules the
code must follow (fail closed, secret values in a type that cannot be logged, limits everywhere, and so on); they apply
from the first line, not as later hardening.

## Commands

```bash
make              # release build
make test         # cargo test
make vet          # cargo fmt --check + clippy --all-targets -D warnings (pedantic is on)
make deny         # cargo-deny (install with `make tools`)
cargo test --test proxy                  # end-to-end proxy tests only
cargo test -- injects_the_secret         # one test by name
cargo run -- check --config skeep.toml    # validate a configuration
make image IMAGE_PROFILE=quick            # an image to try, built without LTO (under a minute once warm); never released
```

`cargo` is in `~/.cargo/bin`, which is not always on `PATH` in this environment.

## Code layout

Template modules (`main.rs`, `lib.rs`, `cli.rs`, `logging.rs`, `stats/`, `io.rs`, `signals.rs`) are as the template's
own notes describe: `App::new` parses and builds the logger, `App::run` runs a `commands::Run`, logs go to stderr and
program output to stdout, nothing but `main.rs` touches global state.

The proxy is layered so that every decision is a pure function that can be tested without a socket:

- **`secret.rs`**: `Secret` (no `Display`, `Debug` prints `[redacted]`, wiped on drop, bytes only through `expose()`),
  `TokenHash` (SHA-256, constant-time compare). Anything that is a credential uses these types; that is what keeps
  values out of logs.
- **`net.rs`**: `Host`, `HostPattern`, `Cidr`, and `is_public`, the allowlist that decides what "all access" may
  reach. Raw strings from agents or configuration are parsed into these at the edge and go no further.
- **`policy.rs`**: `Policy`, an immutable snapshot. `Policy::decide(agent, host, addr, port)` gives deny, passthrough or
  intercept; `Agent::injections(host, port, method, path)` gives the secrets for one request. `Policy::new` refuses two
  bindings that could write the same header on the same request.
- **`config.rs`**: TOML to `Policy`. Errors name the field and never quote a value. `build_policy` is the one set of
  checks, used for the file and for the store.
- **`store.rs`**: SQLite. Every change is one transaction that ends by building the whole policy; an invalid result
  rolls back. Secret values are sealed (AES-256-GCM, key derived from `master.key`, the secret's name as associated
  data) and leave the store only inside a `Policy`.
  Every read and change takes a `Who` and is judged there and nowhere else: a user sees and changes their own, a
  system secret is held by those it is shared with (`held_by`), and `prune_grants` runs in every change so that no
  agent of a user keeps a secret its owner stopped holding, unless an administrator granted it.
- **`manage.rs`**: the management API (`/api/v1/`) and the static UI in `src/ui/`. A caller is an API token
  (`Authorization: Bearer`) or an OIDC session (cookie, plus `X-CSRF-Token` on anything but `GET`); sessions live in
  memory. `/auth/login`, `/auth/callback`, `/auth/logout` are here. After a change commits it calls
  `Shared::set_policy` while still holding the store lock.
- **`oidc.rs`**: authorization code flow with PKCE. `verify` is the pure check of an ID token (signature against the
  provider's keys, RS256 or ES256 only, then issuer, audience, expiry, nonce); `testing::Signer` makes tokens for tests.
- **`commands/admin.rs`**: `status`, `proxy-address`, `agent`, `secret`, `rule`, `user`, `log`, `audit`. They are API clients and
  nothing more.
- **`ca.rs`**: loads or creates the CA, mints leaf certificates, caches a `rustls::ServerConfig` per host and protocol.
- **`proxy.rs`**: the listener. `request` authenticates, then `connect` (or `plain_http`) calls `open`, which resolves
  once, judges each address and connects to the first allowed one. Passthrough is `copy_bidirectional`. `intercept`
  reads the client's TLS hello, opens verified TLS upstream offering the same protocols, finishes the client handshake
  with the protocol the upstream chose, and runs `forward` per request: check the request names the tunnel's host,
  strip hop-by-hop headers, inject, send on the tunnel's own upstream connection, redact reflected secrets from
  response headers.

Things that are easy to get wrong here:

- The upstream connection of an intercepted tunnel belongs to that tunnel. Do not add a shared connection pool.
- `forward` must refuse (`421`) before looking up injections when `Host`/`:authority` differs from the `CONNECT` target.
- Nothing may be forwarded when a step fails. There is no "send it without the secret" path.
- Before authentication the proxy parses headers and nothing else: no DNS, no target parsing.
- No name is looked up before `Policy::could_allow` says something could approve it. It must never say no where
  `decide` could say yes.
- A destination is judged in one place, `destination` in `proxy.rs`, for a new connection and for an open one.
- The policy can change under an open tunnel. `forward` asks `still_allowed` on every request; keep it first. A relay
  of raw bytes (passthrough, or an upgrade) has no request to judge, so it runs in a `select!` with `revoked`.
- Every UI screen has an address (`/agents/NAME`, `/rules/ID`, ...). `is_page` in `manage.rs` serves the one page
  for each, and `address`/`route` in `app.js` are the only two places that map state to a path and back; a new
  screen goes in all three. Tables sort and filter on the page (`table` in `app.js`), never by asking the API.
- The UI has no private endpoints and puts server data on the page as text only (`textContent`, never markup). The
  page's CSP allows no inline script.
- A secret value never goes into an API answer, the audit log or the activity list. A CLI never takes one as an
  argument.
- A user's secret (`SecretDef.any_address == false`) approves only public addresses; an allow rule is what opens a
  private one. Do not let a binding alone reach a private address.
- A grant is the agent's owner's unless an administrator marks it as one that stays (`name!`, `by_admin`). Only
  those survive the owner no longer holding the secret; `prune_grants` removes the rest in every change.
- Giving an agent to another owner (`set_agent_owner`) changes whose it is and nothing it does. Its token and
  access stay; a grant the new owner does not hold becomes one that stays; the old owner's rules for it become
  the new owner's (`carry_rules`, marked `rule.carried`), except a deny rule for someone who may not define
  network access, which becomes the system's. The new owner can only narrow what came over. Do not add a step
  here that takes something from the agent.
- Whoever owns a secret decides where it is sent. `put_secret` therefore refuses an owner's change once the
  secret is on someone else's agent, and refuses a value from anyone but the owner for a user's secret.
- What the policy says of a rule (`denied by rule N`, `rule N`) is the store's id (`Policy::numbered`), the one
  `rule rm` takes; in file mode it is the position.
- A clone (`agent.template`) keeps nothing of its own but a name and a token. Its owner, access and grants are
  read from its template in `load_policy` and `agents`, and `load_rules` adds it to every rule that names its
  template. Do not copy any of that onto the clone's row, and keep every change to a clone's grants, owner or
  rules refused (`not_a_clone`, `may_make_rule`): a clone that can differ from its template is a second agent
  to manage. The one way out is `detach_agent`, which makes it a copy (`set_up_as`, `stand_beside`, the same
  two steps `copy_agent` takes) and clears `template`, `expires` and `provisioned` together.
- A provisioner token is not a `Who`. `Manage::answer` sends it to `provisioned` before anything else, and the
  store's four functions for it (`provision`, `provisioned`, `unprovision`, `reissue`) each read its templates
  again and check the agent against them before acting. It reaches only clones marked `provisioned`, which
  always expire: a new token for a clone made by hand would be a credential that outlives it. Do not give it a `Who`, and do not add a route for it
  to `api`: a `Who` with no user and no admin flag sees everything (`scope`).
- Only a clone expires, and the policy is what holds it to that: `Agent::expires` is checked in
  `Policy::authenticate` and `Policy::agent`, so an expired clone is no agent whether or not its row is gone.
  Deleting the row is tidying up: `expire_in` at the start of every change, when the store opens, and from the
  timer in `Manage::expire`. Do not make expiry depend on the deletion.
- A relay that was sent a secret ends when what its agent holds changes (`Agent::holding`), not on any policy
  change: agents are made and deleted all the time, and that must not cut everyone else's WebSockets. Anything
  new that decides what a secret-bearing connection may go on doing belongs in that digest.
- A `Provisioner` carries the hash of the token presented, and every use matches name and hash again (`theirs`).
  Do not look its templates up by name alone.
- A rule is changed in place (`put_rule`) only by someone who may delete the old rule and may make the new one:
  both checks, `rule_to_change` and `may_make_rule`. It stays its owner's only when the owner is who changes it;
  otherwise it is the system's, and a system rule never becomes a person's. The guard against a change that
  leaves a rule naming no one is in the CLI and the UI, not the store.
- `may_make_rule` reads a rule's target, ports and description itself (`config::rule_target`): a rule for users
  or groups with no agent yet is not in the policy, so building the policy does not check it.
  A description is shown only with the whole rule (`Store::rules`).
- A rule for users or groups is expanded to agents in `load_policy`. A rule left with no subject is dropped, never
  widened to every agent.
- A `*` inside a host pattern (`HostPattern::Glob`) never crosses a dot and never sits in the last two labels.
  `overlaps` may say yes too often for such patterns and must never say no wrongly: it guards against two bindings
  writing one header.
- A `Cidr` matches an address as the destination it stands for (`contains`). Only a deny rule also matches the
  address as written (`covers`).
- Sign-ins in progress live in a sealed cookie, sessions in memory with a cap per person. Neither may become a table
  a stranger can fill.

## Testing

- Unit tests sit beside the code. `net.rs` and `policy.rs` hold the address and decision tables; add a row there when
  a rule changes.
- `tests/proxy.rs` runs the whole program in-process (`Skeep::start`), a real TLS upstream (`Upstream::start`) and
  reqwest as the agent. It uses a canary secret and asserts that neither it nor the agent token appears in the logs.
  New behaviour in `proxy.rs` needs a test here. `the_api_manages_agents_and_secrets_while_the_proxy_runs` covers
  managed mode end to end.
- `local/` (ignored by git) holds a managed-mode instance for trying things by hand: `cd local && ../target/release/skeep`.
- `tests/app.rs`, `binary.rs`, `stats.rs`, `logging.rs` are the template's, adapted to the `check` and `token` commands.

`docs/` is what a user reads (getting started, concepts, recipes, CLI, API, security model) and `llms.txt` indexes
it. The binary embeds them and the management port serves them to anyone (`/llms.txt`, `/docs/*.md`): the index
up to its "Working on the code" heading, and the pages in `DOCS` in `manage.rs`. A test fails when a served page
links a file that is not served, so a new page goes in `DOCS` and in the index together. When behaviour, a command, a route or a limit changes, change the page that states it in the same commit.

`wiki/Design.md` is the source of truth for intent. Read it before proposing architecture, and update it when a design
decision changes. `wiki/Spec.md` is a draft elaboration of it: much of it is proposal, not decision, and it lists its
open decisions at the end. Where the two disagree, Design wins.

## What this is

skeep (short for "secrets keeper"; first called SIMP) is an egress proxy for AI agents that injects credentials into
outbound requests so that an agent can *use* a secret without ever *knowing* it. It is inspired by
[OneCLI](https://onecli.sh/) but targets a homelab or small team (several users, several agents) and is meant to be
genuinely free software.

## Core model

- **Agent**: an AI agent, identified by a token.
- **Secret**: something an agent may be allowed to use but MUST NOT learn.
- **User**: a human who defines secrets and grants agents the use of them.
- **Admin**: assigns secrets and agents to users, marks secrets as usable by all users, lets users define network
  rules, and connects system-level 1Password vaults.

Grants flow admin → user → agent: a user can grant an agent only the secrets that the user holds, and only for agents
that the user manages.

## Design constraints

These shape most implementation choices:

- **The proxy is the general egress point and network ACL control point**, not only a secrets injector. It serves
  traffic to sites with no injected secret, and it gateways to both private resources and the public internet.
- **Default deny by endpoint.** An agent connects only to approved endpoints. Any endpoint for which the agent has a
  secret is implicitly approved.
- **Two approval modes.** Endpoints with a secret are intercepted (TLS terminated, secret injected). Endpoints approved
  without a secret are passed through untouched, because some use pinned certificates (Windows Update, for example).
- **"All access"** is a grantable default that means all *non-private* addresses. RFC 1918 addresses stay blocked
  unless specifically allowed. A shortcut for the attached tailnet, if there is one, is wanted.
- **User authentication is delegated to OIDC.** Do not build local user authn.
- **OIDC is also a secret source.** A user can log in to a provider such as Google or GitHub and grant an agent the use
  of the resulting credentials.
- **External secret stores**: 1Password integration, at both system (admin) and user level.
  VaultWarden is wanted later, not now.
- **Threat model**: secrets stored in the proxy must stay out of logs and away from agents. Hiding them from an admin
  is explicitly a non-goal.
