# Security model

Skeep treats every agent as hostile. A user is trusted with their own things and no one else's. An administrator
is trusted with everything: hiding a secret from an administrator is not a goal.

## What it holds to

- An agent never receives a secret's value: not in a response header, a trailer, a status line, a log or an API
  answer. A value goes out only inside a request to a host its binding names, over TLS that verified.
- A secret is injected only on the host, port, path and method that both its binding and the grant allow.
- Nothing is sent when a step fails. There is no path that forwards a request without the secret it should carry.
- An agent connects only to what a secret, a rule or "may reach public sites" approves. Private, loopback and
  link-local addresses are never "public".
- Before an agent has authenticated, skeep parses its headers and nothing else. No name is looked up unless
  something could approve it for that agent.
- One user cannot see or change another's agents, secrets or rules, and cannot reach an internal service by
  defining a secret for it.
- Secret values are sealed in the store (AES-256-GCM under `master.key`). Agent tokens are stored as hashes.
- A change takes effect on connections that are already open.

## What it does not protect against

- An agent can do anything its secrets allow at the hosts they are bound to. Narrow the credential at the provider.
- An agent with a passed-through route can send out any data it holds.
- A secret reflected in a response **body** is not removed. Do not bind a secret to a host that echoes requests.
- A rule for a host name judges the name the agent asked for. An agent that may reach public sites can reach the
  same server by its address, and a passed-through connection is not inspected. To block a destination for
  certain, write the `deny` rule with `cidr`.
- An allow rule for a name opens whatever that name resolves to, a private address included. Whoever controls
  the name's DNS chooses the address. Skeep refuses only loopback, link-local and cloud metadata addresses there.
- A user's own secret approves the public endpoint it is bound to, whatever "may reach public sites" says for the
  agent, and a binding may be for `*.example.com`. That setting decides what an agent reaches without a secret.
- A user with leave to define network access can open internal addresses for their own agents.
- Anyone who can read the store directory has the master key and the API token. In file mode, anyone who can read
  the configuration has the secrets in it.
- The API token is an administrator, is not tied to a person, and cannot yet be replaced except by replacing
  `data/admin-token` by hand.
- A provisioner token makes as many clones of its templates as an agent may have (1024 each), each with the
  template's whole access, up to what the template's owner may own: it can use up that person's agents. Nothing
  limits how fast it asks, and each clone it makes or deletes is a line in the audit log. It cannot be replaced,
  only deleted and made again.
- An agent given to another owner by an administrator goes on as it was, and so does a clone made
  independent: the same token, grants and rules. Whoever held the token before still does. The new owner may
  then have an agent that uses a secret they do not hold and reaches what they could not have allowed; they can
  take those away and cannot add to them. Replace the token (`agent token`) when the old holder should lose it.
  Once a person's secret is on an agent that is someone else's, only an administrator may change that secret.
- Neither listener speaks TLS. An agent's token crosses the proxy listener in clear.
- One agent can crowd the others: it can keep name lookups busy and fill the list of recent activity with its own.
- A plain `http://` exchange that is under way is not cut short when the policy changes.
- Group membership, and whether someone is an administrator by group, is as of their last sign-in.
- Skeep controls only the traffic sent through it. The agent's network must have no other way out.

## Not built yet

Administrator API tokens beyond the first; TLS on the listeners; expiry for an agent that is not a clone; an
OpenAPI document; 1Password and OAuth as
sources of secrets; injection other than by header; a limit on the name lookups one agent can cause; rate limits
on failed authentication.
