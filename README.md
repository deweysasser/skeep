# skeep

A secrets keeper: an egress proxy for AI agents.

An agent sends its traffic through skeep. Skeep adds credentials to the requests the agent is allowed to make, so the
agent can use a secret without ever holding it, and it refuses connections to anything that has not been approved.

Design and specification are in [wiki/Design.md](wiki/Design.md) and [wiki/Spec.md](wiki/Spec.md).

## Status

Step 1 of the build order in the specification is built: the proxy itself. A first cut of steps 2 and 3 is built
too: a store, a management API, command-line management and a web UI, with users who sign in through OIDC and own
what they make.

Working:

- Agents authenticate with a token (`Proxy-Authorization`).
- **Intercept**: for a host an agent holds a secret for, skeep terminates TLS with its own CA, sets the secret in a
  header on each matching request, and forwards over verified TLS. HTTP/1.1 and HTTP/2.
- **Passthrough**: for a host approved by a rule, or any public address for an agent with `all_access`, skeep relays
  bytes untouched.
- **Deny** for everything else. Private addresses are never reached by `all_access`, only by a rule or a secret.
- Plain `http://` requests are forwarded when a rule or `all_access` approves the destination, and never carry a
  secret. An endpoint approved only because a secret is bound to it is refused in plain HTTP.
- A name is looked up only when something could approve it for that agent, so an agent that may reach nothing cannot
  send data out through DNS. An agent with `all_access`, or covered by a rule about addresses, still causes lookups.

- **Managed mode** (`[store]` in the configuration): agents, secrets and rules live in SQLite with secret values
  sealed under a master key, and are changed while the proxy runs through the API, the `skeep agent`, `secret`,
  `rule` and `user` commands, or the UI. A change takes effect on the next request. See "Managed mode" below.

Not built yet: API tokens beyond the first, and a way to replace that one; TLS on either listener (put the
management listener behind a reverse proxy when it is not on loopback; agent tokens cross the proxy listener in
clear); agent expiry; an OpenAPI document; 1Password and OAuth sources; injection other than by header; the
server-name check on passthrough connections; a limit on the name lookups one agent can cause. WebSocket upgrade
through an intercepted connection is written but has no test.

## Try it

```bash
make                                  # builds target/release/skeep
cp skeep.example.toml skeep.toml        # then edit it
target/release/skeep token             # prints a token and the hash for the configuration file
target/release/skeep check             # checks skeep.toml
target/release/skeep                   # runs the proxy; creates ca.pem and ca-key.pem on first start
```

Then, as the agent:

```bash
export HTTPS_PROXY=http://<agent-name>:<token>@127.0.0.1:3128
export HTTP_PROXY=$HTTPS_PROXY
export SSL_CERT_FILE=/path/to/ca.pem          # or NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, curl --cacert
curl https://api.github.com/user              # arrives with the Authorization header skeep adds
```

`SSL_CERT_FILE` replaces the trust store, which then holds only skeep's CA; passthrough connections present the
site's real certificate and need the system's authorities too. Append `ca.pem` to a copy of the system bundle, or use
a variable that adds to the store (`NODE_EXTRA_CA_CERTS`).

## Configuration

One TOML file, `skeep.toml` by default (`--config`, `SKEEP_CONFIG`). See [skeep.example.toml](skeep.example.toml) for
every setting. A file with any mistake in it is refused as a whole.

A connection is judged in this order, and the first match wins:

1. a `deny` rule matches: refused;
2. the agent holds a secret bound to this host and port: intercepted;
3. an `allow` rule matches: passed through;
4. the agent has `all_access` and the address is public: passed through. An agent that does not say follows
   the default (`default_access` in the file; `skeep rule default allow|deny` or the Rules page with a store);
5. otherwise: refused.

The name is resolved once, the resulting address is judged, and that address is the one connected to.

Inside an intercepted connection, a request must name the host the connection was opened to (`421` otherwise), and a
secret is written only into requests that match one of its bindings. Whatever the agent put in that header is
replaced. If the upstream certificate does not verify, the request is not sent.

## Managed mode

```toml
[proxy]
listen = "127.0.0.1:3128"

[store]
dir = "data"                  # skeep.db, master.key and admin-token; created on first start, owner-only

[manage]
listen = "127.0.0.1:3129"     # the API and the UI
```

With `[store]`, the file defines no secrets, agents or rules. The first start writes an API token to
`data/admin-token`. The commands read it from `--token-file` (default `data/admin-token`) or `SKEEP_API_TOKEN`, and
reach the API at `--api` or `SKEEP_API`.

People sign in to the UI, at the `[manage]` address, with OIDC:

```toml
[oidc]
issuer = "https://auth.example.com/application/o/skeep/"   # exactly as the provider names itself
client_id = "skeep"
client_secret_file = "oidc-client-secret"   # leave out for a public client; PKCE is always used
public_url = "https://skeep.example.com"     # how a browser reaches the UI; https unless on this machine
admins = ["you@example.com"]                # subjects, or email addresses the provider has verified
admin_group = "skeep-admins"                 # and/or a group from the `groups` claim
```

Register `<public_url>/auth/callback` as the redirect address at the provider. A session lasts 12 hours and does
not survive a restart.

Whoever signs in is a user. Someone new waits until an administrator admits them on the Users page; the
administrators named in `[oidc]` are always admitted.

- **Ownership.** An agent, a secret or a rule belongs to the user who made it. What an API token makes, and
  everything from before there were users, belongs to the system. A user sees and changes only their own.
- **Administrators** are users too: what they make is theirs. They also see and may change everything, and may
  give an agent or a secret to another owner, including the system.
- **Sharing.** Only a system secret is shared: with every user, with named users, or with groups from the
  provider's `groups` claim (as of the person's last sign-in). Whoever it is shared with may grant it to their own
  agents, and cannot change it. Take it back and it leaves their agents at once.
- **Grants that stay.** A grant is the agent's owner's: they must hold the secret, and it goes when they stop. An
  administrator may instead make one that stays whatever the owner holds (the "Stays" box; `name!` or
  `name:read!` in the API and the CLI), for any secret and any agent. The owner may withdraw such a grant, and
  cannot widen it or put it back.
- **A secret that is lent.** Once a secret is granted to an agent that is not its owner's, only an administrator
  may change its value or where it is sent. An administrator does not put a value into a secret that is a user's:
  make it the system's first.
- **Rules about one agent.** A user cannot delete an agent that an administrator's rule names. To restrict a
  person, write the rule for the user or a group: a rule for one agent says nothing of the next agent they make.
- **Administrators.** Someone taken off `admins`, or out of the administrators' group as of their last sign-in,
  loses at the next start what only an administrator may set for their own agents.
- **Limits.** A secret has at most 16 bindings and an agent at most 32 secrets; there is no limit on how many
  agents use one secret. A user who is not an administrator owns at most 1024 agents, 256 secrets and 256 rules.
- **Groups cannot be dropped.** A sign-in whose token says nothing of groups is refused when groups decide
  anything (`admin_group` is set, or a rule or a share is by group) and while the person has groups on record; an
  administrator can clear those on the Users page. A provider must then send the claim for everyone, empty for
  someone in no group. Set `scopes` in `[oidc]` when the provider
  sends groups only if asked (`scopes = ["openid", "email", "profile", "groups"]`).
- **One provider.** A user is known by the provider's subject. A store with users refuses to start under a
  different `issuer`.
- **A user's secret and private addresses.** A secret approves its own endpoint. One that belongs to the system
  does so wherever the endpoint is. One that belongs to a user does so for public addresses only; for a private
  address an allow rule must also cover the agent. An administrator's rule can be for a user
  or for a group from the provider (every agent of theirs, now and later; group membership is as of each person's
  last sign-in), so "let Ann reach 10.0.0.5" lets her bind a secret to that machine and no other.
- **Names and local addresses.** An allow rule for a name opens it wherever the name resolves, a private address
  included, but never at loopback or link-local addresses (this machine, and where cloud metadata services
  live): whoever answers for a name chooses its address. A rule about addresses (`cidr`, or an address as `host`)
  opens those.
- **Network access.** A user decides where their agents connect (rules for their own agents, and the yes/no/default
  choice) only when an administrator has allowed them to. Rules for every agent are an administrator's.
- A user who is no longer admitted cannot sign in, and their session ends at their next request; their agents go
  on working until they are deleted. Deleting a user deletes their agents, secrets and rules. Without
`[oidc]`, or to get in before it works, `skeep ui` prints a link that opens the UI signed in with the API token.

```bash
skeep ui                                                # a link to the UI, signed in with the API token
skeep status
printf %s "$KEY" | skeep secret set github --host api.github.com --header Authorization --format 'Bearer {secret}'
skeep agent add claude --all-access --secret github     # prints the agent's token, once
skeep agent set claude --secret github:read             # read methods only; takes effect on the next request
skeep agent set claude --no-secrets                     # takes every secret away
skeep agent token claude                                # replaces the token
skeep rule add allow 10.0.0.5 --port 443 --agent claude
skeep rule add deny '*.example.com'
skeep rule default deny                                 # agents reach approved endpoints only, unless they say
skeep agent set claude --all-access default             # yes, no, or follow the default
skeep user list                                         # who has signed in, with the ids the rest take
skeep user admit 'id'                                   # also: shut-out, network yes|no, clear-groups, rm
skeep secret share github --group staff --user 'id'     # who may grant a system secret to their own agents
skeep secret owner github system                        # or a user's id; likewise `skeep agent owner`
skeep rule add allow ha.example.org --port 443 --group residents   # every agent of whoever is in the group
skeep agent set claude --secret 'github:read!'          # a grant that stays whatever the agent's owner holds
skeep log                                               # what the proxy has just done
skeep audit                                             # management changes
```

A secret's binding and a grant each name the methods they cover: `read` (`GET`, `HEAD`, `OPTIONS`), `write` (read,
and `POST`, `PUT`, `PATCH`, `DELETE`), single methods, or any mix, as in `github:read,DELETE`. Leaving them out means
every method. The secret is injected only on a method that both the binding and the grant allow.

Every command takes `--json`. The API is under `/api/v1/` (`status`, `secrets`, `agents`, `rules`, `users`, `settings`, `activity`,
`audit`, `session`) with `Authorization: Bearer <token>`, or with the session cookie of a signed-in person plus,
for any change, the session's CSRF token in `X-CSRF-Token`; the UI uses nothing else. `audit` gives at most 1000
changes at a time and takes `before=<id>` for older ones. No answer contains a secret value. An agent
token appears once, in the answer that creates or replaces it. Back up `data/` whole: a database without its
`master.key` cannot be opened.

A change takes effect on connections that are already open. An intercepted tunnel is judged again at each request. A
passed-through tunnel, or a WebSocket inside an intercepted one, is judged again when the policy changes and closed if
it is no longer allowed; a WebSocket that was opened with a secret is closed by any policy change.

## What it does not protect against

- An agent can do anything its secrets allow at the hosts they are bound to. Narrow the credential at the provider.
- An agent with a passthrough route can send out any data it holds.
- Only response headers are searched for a reflected secret. Do not bind a secret to a host that echoes requests.
- A rule on a host name judges the name the agent asked for. An agent with "all access" can reach the same server
  by its address, and a passed-through connection is not inspected, so its TLS server name is not checked. To block
  a destination for certain, write the `deny` rule with `cidr`.
- Anyone who can read the configuration file has the secrets in it. In managed mode, anyone who can read the store
  directory has the master key, and with the API token can grant any secret to an agent of their own.
- A user's own secret approves the public endpoint it is bound to, whatever "may reach public sites" says for
  the agent, and a binding may be for `*.example.com`. That setting decides what an agent reaches without a
  secret; it does not stop a user giving their agent a secret for a public site.
- A plain `http://` exchange that is under way is not cut short when the policy changes; the next request is
  judged afresh.
- One agent can crowd the others: it can keep the name lookups busy, and fill the list of recent activity (500
  events) with its own. It cannot take every connection: an agent has at most half of them.
- A user sees the owner and the bindings of a secret an administrator granted to their agent.
- The API token is an administrator, is not tied to a person, and cannot yet be replaced without replacing the store's
  `admin-token` file by hand.
- Skeep controls only the traffic sent through it. The agent's network must have no other way out.

## Development

```bash
make test       # cargo test
make vet        # rustfmt check and clippy (pedantic, warnings are errors)
make deny       # dependency advisories, licences and sources
cargo test --test proxy                  # the end-to-end proxy tests
cargo test -- injects_the_secret         # one test by name
```

The command line, logging, metrics, exit codes, CI and release process come from the
[rust-program](https://github.com/deweysasser/rust-program) template and are described in
[README-TEMPLATE.md](README-TEMPLATE.md).

## Licence

AGPL-3.0; see [LICENSE](LICENSE).
