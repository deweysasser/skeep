# skeep specification (draft)

Elaborates [[Design]]. Where the two disagree, Design wins and this file is wrong. Everything here that Design does
not state is a proposal; the ones most worth arguing about are collected in [Open decisions](#open-decisions).

## 1. Purpose

skeep is an egress proxy for AI agents. It does three jobs:

1. **Secret injection.** It adds credentials to an agent's outbound requests, so the agent can use a secret without
   ever holding it.
2. **Network access control.** It is the only way out of the agent's network, and it connects an agent only to
   approved endpoints.
3. **Delegated management.** An admin hands secrets and agents to users; users decide which of their agents may use
   which of their secrets.

Target: a homelab or small team. A handful of users, tens of agents, one instance.

The whole of skeep is a security surface. It holds every credential its agents use and it is the wall between those
agents and the network, so an agent is treated as hostile throughout: assume it has been prompt-injected and is
actively trying to read a secret, send one somewhere else, or reach something it should not. §11 states what that
requires.

### Non-goals

- Hiding stored secrets from an admin.
- Multi-tenant or hosted operation, high availability, horizontal scaling.
- Local user accounts and passwords. Users authenticate by OIDC only.
- Controlling traffic that does not go through the proxy. skeep is a control point only if the agent's network has no
  other route out; that is the deployer's firewall, not skeep.

## 2. Terms

| Term | Meaning |
|---|---|
| Agent | An AI agent. Identified by a token. Has no access to the management interface. |
| User | A human, authenticated by OIDC. Manages their own secrets and the agents assigned to them. |
| Admin | A user with system-wide rights. |
| Secret | A credential plus the rules for where and how it is injected. |
| Binding | The part of a secret that says where it applies: host, port, path, and injection method. |
| Grant | A record that a principal (user or agent) may use a secret. |
| Network rule | An allow or deny rule for an endpoint, independent of any secret. |
| Intercept | skeep terminates the agent's TLS, reads the requests, and opens its own TLS connection upstream. |
| Passthrough | skeep relays bytes without reading them. |

## 3. Architecture

One process, one binary, four parts:

- **Data plane**: the proxy listener that agents connect to.
- **Control plane**: the management HTTP API and the web UI served from it, on a separate listener.
- **Store**: configuration, grants, encrypted local secrets, audit log.
- **Secret providers**: pluggable sources that turn a reference into a value at request time (local store, 1Password,
  OAuth connection).

The data plane reads policy from an in-memory snapshot that the control plane replaces on every change, so a policy
change takes effect on the next request and a request never waits on the database.

## 4. Data plane

### 4.1 How an agent connects

skeep is an explicit HTTP forward proxy. An agent is configured with the standard variables:

```
HTTPS_PROXY=http://<agent-name>:<token>@skeep.example:3128
HTTP_PROXY=http://<agent-name>:<token>@skeep.example:3128
```

and with skeep's CA certificate in its trust store (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, or the
system store).

- The agent authenticates with `Proxy-Authorization: Basic`, the token as the password.
- The proxy listener also accepts TLS (`https://` proxy URL), so the token is not sent in clear on an untrusted
  network.
- A request with a missing or wrong token gets `407`. Nothing else about the request is evaluated or logged beyond the
  source address.
- The control plane serves the CA certificate and a ready-made environment snippet at an unauthenticated URL.

### 4.2 Request handling

For `CONNECT host:port` (the normal case):

1. Authenticate the agent.
2. Resolve `host`. The address chosen here is the address connected to in step 5; it is never resolved a second time
   (this closes DNS rebinding).
3. Evaluate policy on (agent, host, address, port). The result is `deny`, `passthrough`, or `intercept`. See §6.
4. `deny`: answer `403` with a body that names the reason and the rule. Log it.
5. `passthrough`: connect, answer `200`, relay bytes both ways.
6. `intercept`: answer `200`, present a leaf certificate for `host` signed by skeep's CA, and handle each request inside
   the tunnel as in §4.3.

Plain HTTP requests (absolute-URI form, no `CONNECT`) go through the same policy. skeep can read them regardless, but
it injects a secret into a plain HTTP request only if the binding explicitly allows clear-text injection.

### 4.3 Intercepted requests

For each request inside an intercepted connection:

1. Check that the request's `Host` header or `:authority` names the host and port of the `CONNECT`. If it does not,
   answer `421` and inject nothing. Without this check an agent could open a tunnel to an approved host on a shared
   CDN and name a different site on the same CDN inside it, and the secret would be delivered to that site.
2. Find the bindings of the agent's granted secrets that match host, port, method and path. Bindings are matched per
   request, so one host can take different secrets on different paths.
3. Remove whatever the agent sent in each location a matching binding writes to, then write the secret there. An agent
   cannot override an injected credential.
4. If no binding matches, forward the request unchanged. The endpoint is still approved.
5. Forward over a TLS connection to upstream that skeep verifies against the system roots plus any CA certificates the
   admin has added (homelab services with a private CA).
6. Relay the response.

Requirements:

- HTTP/1.1 and HTTP/2 on both sides, negotiated by ALPN.
- WebSocket and other upgrades: inject on the handshake request, then relay.
- Streaming request and response bodies are relayed without buffering (SSE and long LLM responses must work).
- Hop-by-hop and proxy headers (`Proxy-Authorization` among them) never reach upstream.
- An upstream connection that has carried an injected secret is reused only for the same agent and the same host.
  Connections are never shared between agents.
- skeep does not follow redirects. A redirect goes back to the agent, and the agent's next request is judged as any
  other, so a redirect cannot carry a secret to a new host.

### 4.4 Injection methods

| Method | Effect |
|---|---|
| Header | Sets a named header from a template, for example `Authorization: Bearer {secret}` or `x-api-key: {secret}`. |
| Basic auth | Sets `Authorization: Basic` from a username and the secret. |
| Query parameter | Sets a named query parameter. |
| Placeholder | Replaces a fixed dummy string, wherever it appears in headers or URL, with the secret. |

Placeholder exists because many SDKs refuse to start without an API key in the environment. The agent is given a
dummy such as `skeep-placeholder-github`, and skeep swaps it on the way out. It is replaced only in requests that match
the binding; anywhere else the dummy goes out as the meaningless string it is.

### 4.5 What keeps a secret secret

- A secret is written only into requests that match one of its bindings. An agent cannot have it sent to another host.
- A secret value never appears in a log, an error message, an API response, or the UI after it is saved.
- Upstream can still echo a credential back (a debug endpoint that returns request headers). skeep replaces any
  response header value that contains an injected value. Bodies are not searched, so binding a secret to a host that
  reflects requests is the binder's mistake.

## 5. Secrets

### 5.1 Structure

A secret has:

- a name and an owner (the system, or one user);
- a **source**: where the value comes from (§5.2);
- one or more **bindings**: host pattern (exact or `*.example.com`), port (default 443), optional path prefix, optional
  method list, and an injection method (§4.4).

Two bindings available to the same agent must not match the same request and write to the same location. This is
checked when a grant is made, and the grant is refused if it would create the conflict.

### 5.2 Sources

- **Local.** Entered in the UI or API. Stored encrypted under a master key supplied to the process by file or
  environment, never stored beside the data.
- **1Password.** An admin connects system-level vaults; a user connects their own. A secret holds an
  `op://vault/item/field` reference, and the value is read at request time and cached in memory for a short TTL.
  Rotating the item in 1Password rotates it in skeep.
- **OAuth connection.** An admin registers skeep as an OAuth client of a provider (Google, GitHub, …) with the scopes
  and the host bindings for that provider's API. A user clicks "connect", completes the provider's consent screen, and
  skeep stores the refresh token. The secret's value is a current access token, which skeep refreshes as needed. This is
  what Design calls the OIDC client feature; the protocol is OAuth 2.0 authorization code flow, with OIDC used only to
  label the connection with the account it belongs to.

A provider failure (vault unreachable, refresh token revoked) fails the request with `502` and a reason. skeep does not
forward the request without the credential.

## 6. Authorization

### 6.1 Rights

Admin:

- grant a secret to an agent directly;
- grant a user the right to use one or more secrets;
- mark a secret as usable by all users;
- assign an agent to a user;
- allow a user to define network rules;
- connect system-level 1Password vaults;
- everything a user can do, for any user.

User:

- create agents, which are then assigned to them, and delete agents assigned to them (expected to be rare by hand;
  it is what an orchestrator's API token does);
- create API tokens that act for them;
- define secrets (local, from their own vault connections, or by OAuth connection);
- grant any secret they may use to any agent assigned to them;
- define network rules for their agents, if an admin has allowed it.

Agent:

- use the proxy. Nothing else.

### 6.2 Rules

- The secrets a user may use are: the ones they own, the ones an admin granted them, and the ones marked for all users.
- An agent's effective secrets are the direct admin grants plus the grants made by its user.
- Revocation cascades. When a user loses a secret, every grant that user made of it is removed. When an agent is
  reassigned, the grants made by its previous user are removed.
- Deleting a user deletes their secrets, connections and grants. Their agents become unassigned and keep only direct
  admin grants.
- Admins are named by an OIDC claim (a group) or by a list of subjects in the configuration file. There is no way to
  become admin from inside the UI when neither is configured.

### 6.3 Network policy

A network rule has a match (host pattern, CIDR, or a named set; and a port or port range) and an action (allow or
deny). Rules are system-wide (admin) or scoped to one user's agents.

Evaluation, first match wins:

1. An explicit deny rule → `deny`.
2. The agent has a secret with a binding for this host and port → `intercept`.
3. An explicit allow rule → `passthrough`. skeep does not put itself in the stream, so pinned-certificate clients work.
4. The agent has "all access" and the resolved address is public → `passthrough`.
5. Otherwise → `deny`.

"Private" means everything that is not globally routable: RFC 1918, loopback, link-local (which covers cloud metadata
at 169.254.169.254), CGNAT 100.64.0.0/10, IPv6 ULA and link-local, and the addresses of skeep itself. "All access" never
reaches these; only steps 2 and 3 do.

Named sets give shortcuts for common cases. `tailnet` is the tailnet skeep's host is attached to, read from the local
tailscaled (its address range and MagicDNS suffix); the set is empty when there is none.

Passthrough `CONNECT` carries any TCP protocol, so an allow rule for `host:22` gives an agent SSH through the proxy.
For passthrough to port 443, skeep reads the TLS ClientHello and refuses the connection if the SNI is not the host that
was approved.

## 7. Agents and tokens

- An agent has a name, an optional assigned user, an "all access" flag, an optional expiry, and one or more tokens.
- Agents are either long-lived (made by hand, kept) or created and destroyed by an orchestrator through the API (§8).
  They are the same object; the second kind usually has an expiry so that a crashed orchestrator leaves nothing
  behind.
- A token is random, shown once at creation, and stored only as a hash.
- Tokens can carry an expiry and can be revoked individually, so a token is rotated by adding a second one and then
  removing the first.
- Revoking a token closes that agent's open connections.

## 8. Control plane

The API is the product; the UI is one client of it. Anything that can be done to skeep can be done through the API, and
the UI has no private endpoints. The API is described by an OpenAPI document that the server publishes.

**Callers.** A human logs in by OIDC against one of the configured issuers and gets a session cookie. A program
presents an API token. An API token belongs to a user, acts with that user's rights or a stated subset of them, and
can carry an expiry. It is shown once and stored as a hash, like an agent token.

**Dynamic agents.** The case the API must serve well is an orchestrator that starts an agent, gives it credentials,
and later throws it away:

- One call creates an agent and its grants together: name, secrets to grant, "all access" flag, network rules,
  optional expiry. It either does all of that or nothing.
- The response is everything the new agent needs: its token, the proxy URL, and the URL of the CA certificate.
- The agent is assigned to the user who owns the API token, and the call can grant only what that user could grant
  by hand (§6.2). An orchestrator cannot hand out a secret its owner may not use.
- An agent's secrets can be replaced as a set in one call, and take effect on the agent's next request.
- Deleting an agent, or its expiry passing, removes its tokens and grants and closes its connections.

**Other rules.**

- The management listener is separate from the proxy listener and can be bound to a different interface. The proxy
  refuses to proxy to the management listener.
- Every management change is written to the audit log with who, what and when.

## 9. Logging and audit

One record per proxied connection, and one per request on intercepted connections: time, agent, destination host,
address and port, decision and the rule that produced it, method and path (query string removed), names of the
secrets injected, response status, byte counts, duration.

Never logged: secret values, request or response bodies, the query string, the `Authorization` and `Cookie` headers.

The UI shows an agent's recent traffic and its denials; a denial is the usual starting point for adding a rule, so it
links to "allow this".

Prometheus metrics for request counts by decision, provider latency and failures.

## 10. Storage and deployment

- One container or binary; SQLite in a data directory. No external database.
- The CA key pair is generated on first start, or supplied. The private key is stored encrypted under the master key.
  Leaf certificates are minted on demand and cached in memory.
- Configuration file for what must exist before anyone can log in: listeners, OIDC issuers, admin mapping, master key
  location. Everything else is in the store and edited through the API.
- Each stored secret is sealed with an AEAD cipher under a key derived from the master key, with a fresh nonce and
  with the record's identity as associated data, so a ciphertext moved to another row does not decrypt.
- skeep refuses to start if the master key file or the data directory is readable by group or other.
- Backup is a copy of the data directory plus the master key.

## 11. Security requirements

### 11.1 Who attacks what

| Attacker | Wants | Main defence |
|---|---|---|
| Agent | to read a secret | Values never travel toward the agent (§4.5); nothing in the proxy's replies or errors contains one. |
| Agent | to send a secret to another destination | Bindings (§4.3), the `Host` check, no redirect following, per-agent upstream connections. |
| Agent | to reach a forbidden address | Policy on the resolved address (§6.3); one resolution per connection. |
| Agent | to reach skeep's own management API | The proxy refuses the management listener's address; agent tokens are not accepted by the API. |
| User | another user's secrets, or admin rights | One authorization layer checked on every API call, per object. |
| Upstream server | to crash or confuse the proxy | Strict HTTP parsing, size and time limits, no body interpretation. |
| Network neighbour | an agent token | TLS on the proxy listener. |
| Thief of the data directory | the stored secrets | Encryption under a master key kept elsewhere. |

Accepted, and stated so nobody assumes otherwise:

- An agent can do anything its secrets allow at the bound host. A GitHub token injected for `api.github.com` lets a
  hostile agent push to any repository that token can write. Narrow the credential at the provider.
- An agent with a passthrough route can send out any data it holds. skeep protects secrets it injects, not files the
  agent can read.
- An admin, or anyone with the master key and the data directory, has every secret.

### 11.2 Rules for the code

1. **Fail closed.** Any error in authentication, policy, resolution or a secret provider denies the request. No code
   path forwards a request "without the secret instead".
2. **Secret values have their own type.** It cannot be formatted, logged, serialized or compared except through
   named functions, and it is wiped when dropped. Keeping secrets out of logs is then a property the compiler
   enforces, not a filter that must catch every case. The same goes for agent tokens, API tokens, the master key and
   OAuth refresh tokens.
3. **Tokens** are 256 random bits, stored as a hash, compared in constant time.
4. **All input is hostile**: agent requests, upstream responses, API calls, OIDC and OAuth responses, vault responses,
   and the contents of the database after a restore. Parse into validated types at the edge; nothing downstream
   handles raw strings for hosts, addresses, header names or patterns.
5. **Limits everywhere.** Header size and count, time to complete `CONNECT`, time to complete a TLS handshake, idle
   time, connections per agent, connections in total, leaf certificate cache size. Before an agent has authenticated,
   skeep does no DNS lookup and no work that grows with the input.
6. **An injected value must be a legal header value.** A secret containing a line break or control character fails
   the request; it is never written.
7. **Address classification is an allowlist.** An address is public only if it is positively known to be globally
   routable. IPv4-mapped and NAT64 IPv6 forms are unwrapped and judged as the IPv4 address inside.
8. **Upstream TLS is always verified.** The only adjustment is adding a CA for named hosts. There is no switch that
   turns verification off.
9. **A failure in one connection stays in that connection.** A panic there ends that task and nothing else.
10. **The management API**: OIDC with authorization code and PKCE, `state` and `nonce` checked, issuer and audience
    validated. Session cookies are `Secure`, `HttpOnly`, `SameSite=Strict`, and state-changing requests carry a CSRF
    token. The UI is served with a content security policy that allows no inline script. Repeated authentication
    failures are rate-limited on both listeners.
11. **skeep's own outbound calls obey the address policy.** A URL that a user supplies (a vault endpoint, for example)
    is fetched under the same private-address rules as an agent's request, so the management API cannot be used to
    probe the internal network.
12. **Everything shown in the UI or written to a log that came from an agent or an upstream is data.** Hostnames,
    paths and header names are escaped in the UI and written as fields of structured logs, never spliced into text.

### 11.3 Verification

- **Canary tests.** The test suite runs requests with known secret values through every injection method and every
  failure path, then searches all logs, API responses, error bodies and agent-visible bytes for them. A hit fails the
  build.
- **Authorization matrix.** A test enumerates every API route against every role and against objects owned by
  somebody else, from the OpenAPI document, so a new route without a rule fails the build.
- **Fuzzing** for the code that reads hostile bytes and decides something: host pattern matching, policy evaluation,
  address classification, placeholder substitution, `CONNECT` parsing.
- **Property tests** for policy: no sequence of rules lets an agent without a matching allow reach a private address.
- **Dependencies** are checked on every build for advisories, licences and unknown sources, and each new one needs a
  reason. Builds use the lockfile.

## 12. Implementation

Rust, started from the `deweysasser/rust-program` template, and keeping what the template provides:

- Its command line, logging flags and formats, signal handling, metrics backends (the Prometheus metrics of §9 are the
  template's `stats` module), Makefile targets, container image (static musl binary, distroless, non-root), CI and
  release process.
- `unsafe_code = "forbid"`, clippy pedantic as errors in CI, `cargo deny`.
- Tokio, hyper, and rustls with aws-lc-rs, which the template already depends on. TLS and all cryptography go through
  rustls and aws-lc-rs; nothing links OpenSSL.

The licence is AGPL-3.0, replacing the template's MIT `LICENSE` and the `license` field in `Cargo.toml`. Two things
follow. Section 13 of the AGPL gives anyone who uses skeep over a network the right to its source, so the UI and the
API each state the running version and where its source is. And `deny.toml` keeps its allowlist of permissive
licences for dependencies: all of them can be combined into an AGPL program, and a dependency under anything else
still needs a decision.

skeep adds commands to the template's CLI: one to run the server, and administrative ones that need access to the
data directory, not the API (print the CA certificate, rotate the master key).

Performance matters in the data plane and nowhere else:

- A request reads policy from an immutable snapshot behind an atomic pointer. It takes no lock and touches no
  database.
- Passthrough is a byte copy between two sockets.
- Intercepted bodies are streamed, never collected.
- Minted leaf certificates and resolved provider values are cached in memory, with bounds.
- The audit log is written through a bounded queue, off the request path. If the queue is full, requests wait: a
  request that cannot be logged is not served.

Where speed and safety conflict, safety wins, and the conflict is written down.

## 13. Later, not now

- VaultWarden as a secret source, on the same model as 1Password (a connection plus a reference per secret). It has
  no service-account API; reading an item means acting as a Bitwarden client and decrypting with a user's key, so the
  likely first version drives the `bw` CLI or `bw serve`.
- Credentials that are not a string in a request: AWS SigV4 signing, mTLS client certificates, SSH keys.
- Transparent interception, for agents that ignore proxy settings.
- SOCKS5.
- Per-agent rate limits and budgets.
- Approval prompts: an agent's denied request asks its user for permission in real time.

## 14. Build order

1. Proxy with agent tokens, static configuration file, passthrough and intercept, header injection from local
   secrets. No UI. This proves the data plane. **Built**; the README lists what it leaves out.
2. Store, the complete API, API tokens, OIDC login, the admin/user/agent grant model, dynamic agent creation, audit
   log. skeep is usable from scripts at the end of this step. **Built, except** administrator API tokens beyond the first (provisioner tokens, which only clone the agents they are given, are built), which
   is written to a file in the store directory (open decision 6), and the rate limit on failed authentication
   (§11). The documents in `docs/` describe what is built; where they and this file disagree, they are right.
3. Web UI, built only on the API from step 2. **Built.**
4. Network rules in full: private address handling, named sets, tailnet.
5. 1Password provider, then OAuth connections.

## Decided

- Rust, from the `deweysasser/rust-program` template (§12).
- Users can create agents. It is expected to be rare by hand.
- VaultWarden is not an immediate target (§13).
- SQLite for the store. It is C code in a process whose own source forbids `unsafe`; that is accepted for the sake of
  SQL and of SQLite's test record. It is built from the bundled source, so the version is pinned by the lockfile.
- Licence: AGPL-3.0 (§12).
- Explicit deny rules exist, and beat everything else (§6.3).
- "All access" covers every port. The address check is what protects private resources.
- Response redaction covers headers only (§4.5).
- One user per agent. An administrator grants across owners, with a grant that stays (was open decision 1).
- A user's secret approves its endpoint only at a public address; an allow rule is what opens a private one, and
  an administrator writes it for the users or groups who may reach it (was open decision 2).
- One right, "may define network access", covers a user's rules for their own agents, private addresses included
  (was open decision 3).

## Open decisions

Each has my recommendation; none is settled.

Numbers 1 to 3 are decided; see above.

4. **Agents whose HTTP client will not send proxy credentials.** Options: identify by source address, or give each
   agent its own listener port. Recommend source address as an optional second identifier, later.
5. **Profiles.** "Assign them a set of secrets" can be a list in the create call, or a named, stored set ("claude-code"
    = Anthropic key + GitHub + all access) that an agent is created from. Recommend the list first. A profile raises a
    question the list does not: when the profile changes, do existing agents change with it?
6. **The first API token.** An API token is made by a logged-in user, so a fresh install needs a browser before any
    script can run. For a fully scripted install, the configuration file could name a bootstrap admin token. Recommend
    supporting it, off by default.
7. **API token scope.** Decided in part: a provisioner token (Design, "Core model") is the orchestrator's token,
    and is worth no more than the clones it makes. What follows is still open for a user's own tokens. A token with all of its user's rights can read nothing secret (values are never returned) but
    can grant every secret the user holds to an agent it then controls. Recommend that a token can be limited to a
    named list of secrets and to agent management only, so an orchestrator's token is worth no more than the agents it
    creates.
