# Command line

`skeep` is the proxy and its own client. `skeep <command> --help` gives every flag.

## Running

| Command | What it does |
| --- | --- |
| `skeep` or `skeep serve` | Runs the proxy. `--config` or `SKEEP_CONFIG` names the file; `skeep.toml` by default. |
| `skeep check` | Reads the configuration and says what is wrong with it. |
| `skeep token` | File mode: prints a new agent token and the hash to put in the file. |

Logging, metrics and exit codes come from the template this program is built on; see
[README-TEMPLATE.md](../README-TEMPLATE.md).

## Managing

These are clients of the [API](api.md) and need managed mode. They find it with:

- `--api` or `SKEEP_API`: the management address, `http://127.0.0.1:3129` by default.
- `--token-file` or `SKEEP_TOKEN_FILE`: a file holding the API token, `data/admin-token` by default.
  `SKEEP_API_TOKEN`, when set, is used instead.
- `--json`: print the API's answer as it came.

### Overview

```bash
skeep status             # version, proxy address, counts
skeep ui                 # a link that opens the UI signed in with the API token
skeep log -n 50          # what the proxy has just done, newest first (it keeps the last 500 events)
skeep audit -n 50        # management changes, newest first
```

### Secrets

```bash
skeep secret list
skeep secret set NAME [--host H --header NAME] [--port 443] [--path /v1] [--method GET]... \
                      [--format 'Bearer {secret}'] [--value-file F | --value-env VAR | --keep-value]
skeep secret share NAME [--everyone yes|no] [--user ID]... [--group G]... [--no-users] [--no-groups]
skeep secret owner NAME ID|system
skeep secret rm NAME
```

`set` creates a secret or replaces its value or its binding. The value is read from standard input unless
`--value-file` or `--value-env` says otherwise; it is never an argument. With `--host` the binding is replaced by
the one described; with `--keep-value` only the binding changes. A secret with several bindings is made in the UI
or through the API.

`share` replaces the users or the groups it names and keeps what it does not name.

### Agents

```bash
skeep agent list
skeep agent add NAME [--all-access] [--secret GRANT]...      # prints the token, once
skeep agent set NAME [--all-access yes|no|default] [--secret GRANT]... [--no-secrets]
skeep agent copy FROM NAME                                   # starts as FROM, separate after; prints its token
skeep agent clone TEMPLATE [SUFFIX] [--expires-in SECONDS]   # TEMPLATE-SUFFIX; prints its token, once
skeep agent detach NAME                                      # a clone becomes an agent of its own, same token
skeep agent token NAME                                       # replaces the token
skeep agent owner NAME ID|system
skeep agent rm NAME
```

A `GRANT` is `NAME` (every method), `NAME:read`, `NAME:write`, `NAME:GET,POST` or a mix. A `!` at the end
(`NAME!`, `NAME:read!`) makes a grant that stays whatever the agent's owner holds; only an administrator may.
`--secret` on `set` replaces the whole set of grants.

A copy starts with the owner, access and grants of the agent it is made from, and joins every rule that names
that agent. After that the two are changed separately. A user copies an agent of their own unless an
administrator set up part of it (a grant that stays, or a rule of the administrator's that names it); then an
administrator copies it. `detach` makes a clone into such a copy where it stands, keeping its name and token,
and is allowed to the same people.

A clone has a name and a token of its own. Everything else is its template's: `agent set` and `agent owner` refuse
a clone, and no rule names one. `agent list` shows it with its template's access and grants. With no `SUFFIX` it
is given a random one. With `--expires-in` it is deleted when that many seconds have passed, 30 days at most.

### Provisioner tokens

```bash
skeep provisioner list
skeep provisioner add NAME --template AGENT...               # prints the token, once
skeep provisioner set NAME --template AGENT...               # replaces its templates
skeep provisioner rm NAME
```

A provisioner token is an API token for a program that makes clones. It may clone the templates it is given, list
and delete those clones and replace their tokens, and nothing else; [the API page](api.md#provisioner-tokens) has
its routes. Only an administrator manages them, here or on the Settings page of the UI.

### Settings

```bash
skeep proxy-address                  # what agents are told, and where the proxy listens
skeep proxy-address HOST[:PORT]      # the name agents reach the proxy by
skeep proxy-address --clear
```

The address is only what a new agent's instructions, `status` and the UI show. Without one they show the address
the proxy listens on, which is no use to an agent when that is `0.0.0.0`.

### Rules

```bash
skeep rule list
skeep rule add allow|deny TARGET [--port N]... [--agent NAME]... [--user ID]... [--group G]... [--description TEXT]
skeep rule edit ID [--action allow|deny] [--target TARGET] [--port N]... [--agent NAME]... [--user ID]...
                   [--group G]... [--description TEXT] [--every-agent]
skeep rule rm ID
skeep rule default [allow|deny]      # what an agent may reach when it does not say
```

`TARGET` is a host (`intranet.example`, `*.example.com`, `derp*.example.com`), an address or a range
(`10.0.0.0/8`). With no
`--agent`, `--user` or `--group` the rule is for every agent.

`rule edit` changes what is given and keeps the rest; the rule keeps its id. A list that is given replaces the one
the rule has. `--any-port`, `--no-agents`, `--no-users`, `--no-groups` and `--no-description` take a part away. A rule left
naming no agent, user or group would be a rule for every agent, so that is refused unless `--every-agent` is given.

### Users

```bash
skeep user list                      # ids, verified addresses, names, standing, groups
skeep user admit ID
skeep user shut-out ID
skeep user network ID yes|no         # may they define network access for their own agents
skeep user clear-groups ID
skeep user rm ID                     # with their agents, secrets and rules
```

An id is the subject the provider gives the person. Quote it: it often holds `|` or `@`.
