# SIMP specification (draft)

Elaborates [[Design]]. Where the two disagree, Design wins and this file is wrong. Everything here that Design does
not state is a proposal; the ones most worth arguing about are collected in [Open decisions](#open-decisions).

## 1. Purpose

SIMP is an egress proxy for AI agents. It does three jobs:

1. **Secret injection.** It adds credentials to an agent's outbound requests, so the agent can use a secret without
   ever holding it.
2. **Network access control.** It is the only way out of the agent's network, and it connects an agent only to
   approved endpoints.
3. **Delegated management.** An admin hands secrets and agents to users; users decide which of their agents may use
   which of their secrets.

Target: a homelab or small team. A handful of users, tens of agents, one instance.

### Non-goals

- Hiding stored secrets from an admin.
- Multi-tenant or hosted operation, high availability, horizontal scaling.
- Local user accounts and passwords. Users authenticate by OIDC only.
- Controlling traffic that does not go through the proxy. SIMP is a control point only if the agent's network has no
  other route out; that is the deployer's firewall, not SIMP.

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
| Intercept | SIMP terminates the agent's TLS, reads the requests, and opens its own TLS connection upstream. |
| Passthrough | SIMP relays bytes without reading them. |

## 3. Architecture

One process, one binary, four parts:

- **Data plane**: the proxy listener that agents connect to.
- **Control plane**: the management HTTP API and the web UI served from it, on a separate listener.
- **Store**: configuration, grants, encrypted local secrets, audit log.
- **Secret providers**: pluggable sources that turn a reference into a value at request time (local store, 1Password,
  VaultWarden, OAuth connection).

The data plane reads policy from an in-memory snapshot that the control plane replaces on every change, so a policy
change takes effect on the next request and a request never waits on the database.

## 4. Data plane

### 4.1 How an agent connects

SIMP is an explicit HTTP forward proxy. An agent is configured with the standard variables:

```
HTTPS_PROXY=http://<agent-name>:<token>@simp.example:3128
HTTP_PROXY=http://<agent-name>:<token>@simp.example:3128
```

and with SIMP's CA certificate in its trust store (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, or the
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
6. `intercept`: answer `200`, present a leaf certificate for `host` signed by SIMP's CA, and handle each request inside
   the tunnel as in §4.3.

Plain HTTP requests (absolute-URI form, no `CONNECT`) go through the same policy. SIMP can read them regardless, but
it injects a secret into a plain HTTP request only if the binding explicitly allows clear-text injection.

### 4.3 Intercepted requests

For each request inside an intercepted connection:

1. Find the bindings of the agent's granted secrets that match host, port, method and path. Bindings are matched per
   request, so one host can take different secrets on different paths.
2. Remove whatever the agent sent in each location a matching binding writes to, then write the secret there. An agent
   cannot override an injected credential.
3. If no binding matches, forward the request unchanged. The endpoint is still approved.
4. Forward over a TLS connection to upstream that SIMP verifies against the system roots plus any CA certificates the
   admin has added (homelab services with a private CA).
5. Relay the response.

Requirements:

- HTTP/1.1 and HTTP/2 on both sides, negotiated by ALPN.
- WebSocket and other upgrades: inject on the handshake request, then relay.
- Streaming request and response bodies are relayed without buffering (SSE and long LLM responses must work).
- Hop-by-hop and proxy headers (`Proxy-Authorization` among them) never reach upstream.

### 4.4 Injection methods

| Method | Effect |
|---|---|
| Header | Sets a named header from a template, for example `Authorization: Bearer {secret}` or `x-api-key: {secret}`. |
| Basic auth | Sets `Authorization: Basic` from a username and the secret. |
| Query parameter | Sets a named query parameter. |
| Placeholder | Replaces a fixed dummy string, wherever it appears in headers or URL, with the secret. |

Placeholder exists because many SDKs refuse to start without an API key in the environment. The agent is given a
dummy such as `simp-placeholder-github`, and SIMP swaps it on the way out. It is replaced only in requests that match
the binding; anywhere else the dummy goes out as the meaningless string it is.

### 4.5 What keeps a secret secret

- A secret is written only into requests that match one of its bindings. An agent cannot have it sent to another host.
- A secret value never appears in a log, an error message, an API response, or the UI after it is saved.
- Upstream can still echo a credential back (a debug endpoint that returns request headers). SIMP redacts exact
  occurrences of an injected value in response headers and in non-streamed response bodies. This is best effort, and
  binding a secret to a host that reflects it is the binder's mistake.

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
  Rotating the item in 1Password rotates it in SIMP.
- **VaultWarden.** Same model as 1Password: a connection plus a reference per secret.
- **OAuth connection.** An admin registers SIMP as an OAuth client of a provider (Google, GitHub, …) with the scopes
  and the host bindings for that provider's API. A user clicks "connect", completes the provider's consent screen, and
  SIMP stores the refresh token. The secret's value is a current access token, which SIMP refreshes as needed. This is
  what Design calls the OIDC client feature; the protocol is OAuth 2.0 authorization code flow, with OIDC used only to
  label the connection with the account it belongs to.

A provider failure (vault unreachable, refresh token revoked) fails the request with `502` and a reason. SIMP does not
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
3. An explicit allow rule → `passthrough`. SIMP does not put itself in the stream, so pinned-certificate clients work.
4. The agent has "all access" and the resolved address is public → `passthrough`.
5. Otherwise → `deny`.

"Private" means everything that is not globally routable: RFC 1918, loopback, link-local (which covers cloud metadata
at 169.254.169.254), CGNAT 100.64.0.0/10, IPv6 ULA and link-local, and the addresses of SIMP itself. "All access" never
reaches these; only steps 2 and 3 do.

Named sets give shortcuts for common cases. `tailnet` is the tailnet SIMP's host is attached to, read from the local
tailscaled (its address range and MagicDNS suffix); the set is empty when there is none.

Passthrough `CONNECT` carries any TCP protocol, so an allow rule for `host:22` gives an agent SSH through the proxy.
For passthrough to port 443, SIMP reads the TLS ClientHello and refuses the connection if the SNI is not the host that
was approved.

## 7. Agents and tokens

- An agent has a name, an optional assigned user, an "all access" flag, and one or more tokens.
- A token is random, shown once at creation, and stored only as a hash.
- Tokens can carry an expiry and can be revoked individually, so a token is rotated by adding a second one and then
  removing the first.
- Revoking a token closes that agent's open connections.

## 8. Control plane

- REST API; the web UI is a client of it and has no private endpoints.
- Login by OIDC against one or more configured issuers. Session cookie for the UI; the API also accepts personal
  access tokens so that agents and vaults can be managed by script.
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
- Backup is a copy of the data directory plus the master key.

## 11. Later, not now

- Credentials that are not a string in a request: AWS SigV4 signing, mTLS client certificates, SSH keys.
- Transparent interception, for agents that ignore proxy settings.
- SOCKS5.
- Per-agent rate limits and budgets.
- Approval prompts: an agent's denied request asks its user for permission in real time.

## 12. Build order

1. Proxy with agent tokens, static configuration file, passthrough and intercept, header injection from local
   secrets. No UI. This proves the data plane.
2. Store, API, OIDC login, the admin/user/agent grant model, audit log.
3. Web UI.
4. Network rules in full: private address handling, named sets, tailnet.
5. 1Password provider, then OAuth connections, then VaultWarden.

## Open decisions

Each has my recommendation; none is settled.

1. **Implementation language.** Go: one static binary, and the standard library covers the proxy, TLS and HTTP/2.
2. **May users create agents, or only admins?** Design says an admin assigns an agent to a user. Recommend letting an
   admin give a user the right to create their own, because otherwise every new agent needs an admin.
3. **One user per agent, or several?** Recommend one. Shared agents can be handled by direct admin grants.
4. **Can a user's secret approve a private endpoint?** Step 2 of §6.3 approves any host a secret is bound to, so a user
   who binds a secret to `10.0.0.5` has given their agent a private address. Recommend requiring the network-rule
   right for a binding whose host resolves to a private address.
5. **May a user's network rules reach private addresses at all?** Recommend making it a separate right from defining
   public rules.
6. **Agents whose HTTP client will not send proxy credentials.** Options: identify by source address, or give each
   agent its own listener port. Recommend source address as an optional second identifier, later.
7. **VaultWarden access method.** It has no service-account API like 1Password's; reading an item means acting as a
   Bitwarden client and decrypting with a user's key. Recommend driving the `bw` CLI or `bw serve` first, and
   deciding on a native client after it has been used.
8. **Response redaction (§4.5).** It costs buffering on non-streamed bodies and can only ever be partial. Recommend
   headers only in the first version.
9. **Ports under "all access".** Any port, or 80 and 443 only? Recommend any port, since the address check is what
   protects private resources.
10. **Deny rules.** Design mentions only approval. Recommend keeping explicit deny, since "all access except these" is
    otherwise impossible to express.
