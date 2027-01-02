# Concepts

## The parts

- **Agent**: a program that sends its traffic through skeep. It is known by a name and a token, sent as
  `Proxy-Authorization`. It has an owner.
- **Secret**: a value and its **bindings**. A binding says where the value goes: a host (`api.github.com` or
  `*.example.com`), a port, optionally a path and methods, a header, and a format such as `Bearer {secret}`.
- **Grant**: an agent's use of a secret, optionally for fewer methods than the binding.
- **Rule**: `allow` or `deny`, for a host name or an address range, optionally for certain ports, agents, users or
  groups. It can carry a description, which decides nothing and is shown to whoever is shown the whole rule.
- **User**: a person who signs in through OIDC.
- **The system**: the owner of whatever an API token makes, and of everything from before there were users.

## How a connection is judged

The agent asks for `host:port`. The first of these that applies decides:

1. A `deny` rule matches: refused.
2. The agent holds a secret bound to this host and port: **intercepted**. Skeep terminates TLS with its own CA,
   writes the secret into each request that matches a binding, and forwards over verified TLS.
3. An `allow` rule matches: **passed through**. Bytes are relayed untouched, so pinned certificates work.
4. The agent may reach public sites, and the address is public: passed through.
5. Otherwise: refused.

The name is resolved once, the address is judged, and that address is the one connected to. A name is not looked
up at all unless something could approve it for that agent.

Step 2 has one condition: a secret that belongs to a **user** approves its endpoint only at a public address. At a
private address an allow rule must also cover the agent. A secret that belongs to the system approves its endpoint
wherever it is. See [Private addresses](#private-addresses).

Step 4 has three settings per agent: yes, no, or follow the default. The default is set on the Rules page, with
`skeep rule default allow|deny`, or as `default_access` in file mode.

Inside an intercepted connection every request is judged again: it must name the host the connection was opened
to (`421` otherwise), and the secret is written only on a request that matches a binding and a method the grant
allows. Whatever the agent put in that header is replaced. If the upstream certificate does not verify, nothing is
sent.

## Methods

A binding and a grant each name the methods they cover: `read` (`GET`, `HEAD`, `OPTIONS`), `write` (read, and
`POST`, `PUT`, `PATCH`, `DELETE`), single methods, or a mix such as `read,DELETE`. Leaving them out means every
method. The secret is injected only on a method both allow. `TRACE` is never forwarded on an intercepted
connection.

## Private addresses

"Public sites" never includes private, loopback or link-local addresses. Those are reached only through a rule or
a secret.

- An allow rule for a **name** opens it wherever the name resolves, a private address included, but never at
  loopback or link-local addresses or a cloud metadata service: whoever answers for a name chooses its address.
- An allow rule for **addresses** (`cidr`, or an address as the host) opens exactly those.
- A user's own secret does not open a private address. This is what stops someone from reaching an internal
  service by defining a secret for it.

To block a destination for certain, write the `deny` rule with `cidr`: a rule for a name judges the name the agent
asked for, and the same server may be reachable by another name or by its address.

## Users and ownership

- A user is the subject the provider gives them, which never changes. They are shown by the username or name the
  provider sends (`preferred_username`, else `name`), always beside their verified address or subject: a name is
  theirs to choose, so it decides nothing and no administrator is named by it. A name of anything but letters, digits, spaces
  and `. _ - '` is not kept.
- An agent, a secret or a rule belongs to the user who made it. A user sees and changes only their own.
- A **copy** is a new agent that starts out set up as another is: the same owner, grants and answer about public
  sites, and a place in every rule that names the other. From then on it is its own agent and is changed apart.
- A **clone** is an agent made from another, its **template**. It has its own name and token, so what it does is
  logged under its own name. Its owner, its grants and its answer about public sites are the template's, and a
  rule that names the template is a rule for the clone. None of that is copied: change the template and every
  clone changes with it, at its next request. Deleting the template deletes its clones. A clone cannot be changed
  apart from its template, cannot be cloned, and cannot be named in a rule; a template with clones cannot be
  given to another owner. A clone can be made independent (`agent detach`, or the button on its page): it keeps
  its name and token, takes what its template has at that moment, and from then on is an agent of its own, as a
  copy would be. That is not undone, it no longer expires, and a provisioner token that made it no longer
  reaches it. It is named `template-suffix`, which like any agent's name is at most 64 characters.
  It can be given a time to live: its token stops working the moment that time passes, and it is deleted within
  about fifteen seconds after. A clone is its template's owner's and counts as one of their agents. An agent has
  at most 1024 clones.
- A **provisioner token** is an API token that can make clones of the templates an administrator gave it, list and
  delete those clones and replace their tokens. It can do nothing else: it sees no secret, rule, setting or
  person, and no agent but those clones, of which it is shown the name, the template and the times and nothing
  of what they are granted. Every clone it makes expires. A clone made by hand is not its to see
  or touch, and an agent that is a token's template cannot be given to another owner.
- **Administrators** are users too: what they make is theirs. They also see and may change everything, and may
  give an agent or a secret to another owner, including the system. An agent given to someone goes on doing
  what it did: it keeps its token, its grants, its rules and its answer about public sites. The rules its old
  owner made for it become the new owner's. What the new owner could not have set up themselves they may take
  away and may not put back: a grant of a secret they do not hold, or a rule when they may not define network
  access. A deny rule is not theirs to take away unless they may define network access; it becomes the system's.
  Rules for a person or a group are about the owner, not the agent: the agent leaves its old owner's and comes
  under its new owner's.
- Someone new waits until an administrator admits them. Someone shut out cannot sign in; their agents go on
  working until they are deleted. Deleting a user deletes their agents, secrets and rules.
- A user is known by the provider's subject. A store with users refuses to start under a different `issuer`.
- Groups are the provider's `groups` claim as of the person's last sign-in. Where groups decide anything (an
  administrators' group, a rule or a share by group), a sign-in that says nothing of groups is refused, so that
  nobody sheds a group by asking the provider for less. An administrator can clear a person's recorded groups.
- Someone taken off the administrators' list loses, at the next start or at their next sign-in, what only an
  administrator may set for their own agents.

## Sharing and grants

- Only a **system** secret is shared: with every user, with named users, or with groups. Whoever it is shared with
  **holds** it: they may grant it to their own agents, and cannot change it. Take it back and it leaves their
  agents at once.
- A grant is the agent's owner's: they must hold the secret, and the grant goes when they stop.
- An administrator may instead make a grant that **stays** whatever the owner holds (the "Stays" box; `name!` or
  `name:read!` in the CLI and the API), for any secret and any agent. The owner may withdraw such a grant, and
  cannot widen it or put it back.
- Once a secret is granted to an agent that is not its owner's, only an administrator may change its value or
  where it is sent.
- An administrator does not put a value into a secret that is a user's. Make it the system's first.

## Who may define network access

A user writes rules for their own agents, and sets whether they may reach public sites, only when an administrator
has allowed that user to (`skeep user network <id> yes`, or the Users page). Rules for every agent, for users and
for groups are an administrator's.

A rule for a user or a group covers every agent of theirs, now and later. To restrict a person, write the rule for
the user or a group: a rule for one agent says nothing of the next agent they make. A user cannot delete an agent
that someone else's rule names.

## When a change takes effect

At the next request. An intercepted connection is judged again at each request. A passed-through connection, or a
WebSocket inside an intercepted one, is judged again when the policy changes and closed if it is no longer
allowed; a WebSocket opened with a secret is also closed when what its agent holds changes: a secret it is
granted, that secret's value, where it is sent or for which methods. A change that is about other agents leaves
it open.

## Host patterns

A binding's host and a rule's host are written one of three ways:

- `api.example.com`: that name.
- `*.example.com`: every name below `example.com`, at any depth, and not `example.com` itself.
- `derp*.example.com`, `mirror-*.p*.example.com`: a `*` inside a label stands for any run of characters, none
  included, in that one label. It never stands for a dot, so `derp*.example.com` matches `derp7.example.com` and
  not `derp7.x.example.com`. A label that is only `*` is exactly one label. The last two labels hold no `*`, a
  pattern holds at most four, and a leading `*.` cannot be combined with another.

A pattern is as safe as the domain it ends in. Where anyone can register a name under that domain
(`api*.co.uk`, `mybucket-*.s3.amazonaws.com`, `myorg-*.github.io`), a stranger can make a name that fits, and a
secret bound to the pattern is sent there. Use a wildcard only under a domain whose every name is one owner's. A
pattern with a `*` inside has at most ten labels.

Two bindings that could write the same header on the same request are refused. With a `*` inside a label this
check may refuse two patterns that no name fits both; write them apart.

## Limits

- A secret has at most 16 bindings; an agent at most 32 secrets. Any number of agents may use one secret.
- A user who is not an administrator owns at most 1024 agents, 256 secrets and 256 rules. Clones count, whoever
  made them.
- There are at most 64 provisioner tokens, each with at most 64 templates.
- A secret's value is at most 64 KiB; a binding's path 1024 bytes. A rule's description is at most 256 bytes, on
  one line.
- An agent holds at most half of the proxy's connections (`max_connections`, 1024 by default).
- A session lasts 12 hours and does not survive a restart. A person has at most 8.
