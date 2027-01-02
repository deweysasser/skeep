# Management API

Everything the UI and the commands do goes through this API, on the `[manage]` listener under `/api/v1/`. There is
no OpenAPI document yet.

## Calling it

- **With the API token**: `Authorization: Bearer <token>`. The token is in `data/admin-token`. It is an
  administrator and acts for the system.
- **With a provisioner token**: the same header. It reaches five routes and no others; see
  [Provisioner tokens](#provisioner-tokens).
- **With a session**: the cookie a sign-in sets, plus the session's CSRF token in `X-CSRF-Token` on anything but
  `GET`. `GET /api/v1/session` gives the token.

Bodies and answers are JSON. A body with a field the API does not know is refused. An error is
`{"error": "..."}` with `400` (invalid), `401` (no or wrong credentials), `403` (not allowed), `404`, `409`
(the name is taken) or `413`.

No answer contains a secret's value. An agent's token appears once, in the answer that creates or replaces it.

```bash
T=$(cat data/admin-token); A=http://127.0.0.1:3129/api/v1
curl -H "Authorization: Bearer $T" $A/agents
curl -H "Authorization: Bearer $T" -X POST $A/agents -d '{"name":"claude","secrets":["github:read"]}'
```

## Routes

| Method and path | Body | Answer |
| --- | --- | --- |
| `GET status` | | version, proxy address, counts |
| `GET session` | | who is calling, whether an administrator, the CSRF token |
| `GET secrets` | | every secret the caller can see |
| `PUT secrets/{name}` | `value`, `bindings` | creates or changes; a new secret needs both |
| `PUT secrets/{name}/sharing` | `shared`, `users`, `groups` | what is left out is kept |
| `PUT secrets/{name}/owner` | `owner` (a user id, or `null` for the system) | |
| `DELETE secrets/{name}` | | agents granted it lose it |
| `GET agents` | | name, owner, access, grants; for a clone also `template`, whose access and grants are the ones shown, and `expires` if it has a time to go |
| `POST agents` | `name`, `access`, `secrets` | `201` with `name`, `token`, `proxy`, `ca` |
| `PUT agents/{name}` | `access`, `secrets` | what is left out is kept |
| `PUT agents/{name}/owner` | `owner` | |
| `POST agents/{name}/detach` | | makes a clone an agent of its own, as if it had been a copy of its template: it keeps its name and token, takes the template's owner, access, grants and rules as they are, and no longer expires. Whoever may copy the template may |
| `POST agents/{name}/copy` | `name` (of the new agent) | `201` as `POST agents`, for an agent that starts with `{name}`'s owner, access, grants and rules |
| `POST agents/{template}/clones` | `suffix`, `expires_in` (seconds); both may be left out, and so may the body | `201` as `POST agents`, for a clone named `{template}-{suffix}` |
| `GET provisioners` | | each with its `name` and `templates`; administrators only, as are the three below |
| `POST provisioners` | `name`, `templates` | `201` with `name`, `templates` and `token`, which is shown this once |
| `PUT provisioners/{name}` | `templates` | replaces the templates it may clone |
| `DELETE provisioners/{name}` | | the clones it made stay until they expire or are deleted |
| `POST agents/{name}/token` | | a new token; the old one stops working |
| `DELETE agents/{name}` | | |
| `GET rules` | | each with its `id` and `owner` |
| `POST rules` | a rule | its `id` |
| `PUT rules/{id}` | a rule | replaces the rule, which keeps its `id`; for whoever may delete it and may make the new one |
| `DELETE rules/{id}` | | |
| `GET settings`, `PUT settings` | `default_access`, `proxy_address` | either or both; administrators only to change. `proxy_address` is `host` or `host:port` as agents reach the proxy, and empty clears it. The answer also has `proxy`, the URL agents are told, and `listens` |
| `GET users` | | administrators only; `name` is what the provider calls them, for showing, and `label` their verified address or subject |
| `PUT users/{id}` | `admitted`, `rules` | |
| `DELETE users/{id}/groups` | | forgets their recorded groups |
| `DELETE users/{id}` | | with their agents, secrets and rules |
| `GET activity?limit=` | | what the proxy just did; at most the last 500 events |
| `GET audit?limit=&before=` | | management changes, newest first |

`audit` gives at most 1000 changes at a time (100 unless `limit` says otherwise); pass the smallest `id` received
as `before` for older ones. The other lists are complete.

A user id in a path is percent-encoded.

## Shapes

A **binding**:

```json
{ "host": "api.github.com", "port": 443, "path": "/repos", "methods": ["read"],
  "header": "Authorization", "format": "Bearer {secret}" }
```

`port` defaults to 443, `format` to `{secret}`; `path` and `methods` may be left out for every path and method.

A **grant**, in an agent's `secrets`: `"github"`, `"github:read"`, `"github:GET,POST"`, and with `!` at the end
for one that stays whatever the owner holds. `GET agents` shows them the same way.

`access` is `"yes"`, `"no"` or `"default"`.

A **rule**:

```json
{ "action": "allow", "host": "ha.example.org", "ports": [443],
  "agents": ["claude"], "users": ["auth0|123"], "groups": ["residents"],
  "description": "Home Assistant, for residents" }
```

Give `host` or `cidr`, not both. `ports`, `agents`, `users`, `groups` and `description` may be left out; with none
of `agents`, `users` and `groups` the rule is for every agent. Only an administrator names users or groups.
`description` is at most 256 bytes on one line and decides nothing.

`PUT rules/{id}` takes the whole rule, not a part of it: what is left out is gone. The rule stays its
owner's only when its owner is who changes it: a user's rule that an administrator changes becomes the system's,
and a system rule stays the system's.

A user who is shown only part of a rule, because it also names agents, users or groups that are not theirs, is not
shown its description.

## Signing in

`GET /auth/login` starts the OIDC flow and `GET /auth/callback` ends it; `POST /auth/logout` ends the session and
needs the CSRF token. `GET /auth/info` says whether OIDC is configured. `GET /ca.pem` is the CA certificate agents
must trust.

## The web UI

Every screen has its own address, so a link opens it: `/agents`, `/agents/NAME`, `/secrets`, `/secrets/NAME`,
`/rules`, `/rules/ID` (opens the rule for editing), `/activity`, `/users`, `/audit` and `/settings`. Each serves
the same page, which asks the API for what it shows as whoever is signed in. Someone who is not signed in is
taken to the screen they asked for once they are.

## Documentation

Anyone who can reach the management port can read the documentation, with no token: `GET /llms.txt` is an index
written for programs, and it links these pages as `/docs/<page>.md`, with `/skeep.example.toml`,
`/README-TEMPLATE.md` and `/LICENSE`. The UI's header links `/llms.txt`.

## Provisioner tokens

A provisioner token is for a program that makes an agent for each session and deletes it afterwards. An
administrator makes one and gives it templates: agents it may make clones of. With it, a program can do this and
nothing more:

| Method and path | Body | Answer |
| --- | --- | --- |
| `POST agents/{template}/clones` | `suffix`, `expires_in` (seconds); both may be left out | `201` with `name`, `token`, `proxy`, `ca` |
| `GET session` | | `actor`, which is `provisioner:` and the token's name, and `via`, which is `provisioner` |
| `GET agents` | | the clones of its templates that a provisioner token made: `name`, `template`, `created`, `expires` and nothing else |
| `POST agents/{name}/token` | | a new token for one of those clones |
| `DELETE agents/{name}` | | deletes one of those clones |

`{template}` must be one of its templates, and `{name}` a clone of one that was made with a provisioner token;
anything else is `404`, as an agent that does not exist is. A clone someone made by hand is not a provisioner's. Every other route is `403`. A clone made this way always expires: after `expires_in` seconds,
or after a day when that is left out, and at most after 30 days. A clone follows its template (see
[Concepts](concepts.md)), so the most a program holding this token can do is make more agents with exactly a
template's access.

```bash
P=$(cat provisioner-token)
curl -H "Authorization: Bearer $P" -X POST $A/agents/developer/clones -d '{"suffix":"4f2a","expires_in":3600}'
curl -H "Authorization: Bearer $P" -X DELETE $A/agents/developer-4f2a
```
