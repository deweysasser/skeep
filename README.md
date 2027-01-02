# skeep

A secrets keeper: an egress proxy that lets AI agents use credentials without holding them.

## The problem

An agent that can call GitHub, Anthropic or your home automation needs a credential for each. The usual way is to
hand it the key, in an environment variable or a file. From then on the key is the agent's: a prompt injection, a
bad tool or a bug can copy it anywhere, and the only remedy is to rotate it everywhere. The agent can also connect
to any host it likes, so nothing stands between what it has read and the rest of the internet.

## What skeep does

The agent sends its traffic through skeep, and skeep is the only way out of the agent's network.

- **The agent never has the secret.** Skeep adds the credential to each request the agent is allowed to make, on
  the way out. The agent holds only a token for the proxy, which is worth nothing anywhere else and is replaced
  with one command.
- **A credential goes only where it was meant to.** A secret is bound to a host, and optionally to a path and to
  methods, so one agent can read with a key that another may write with.
- **The agent reaches only what is approved.** Everything else is refused: hosts with a secret, hosts a rule
  allows, and public sites if you say so. Nothing inside your network counts as a public site.
- **Changes apply at once.** Withdraw a secret or delete an agent and the next request is refused, on connections
  that are already open too.
- **You can see what happened.** Recent connections and requests are listed with the reason each was allowed or
  refused, and every management change is in an audit log.

## Why this one

Skeep is for a homelab or a small team: several people, many agents, one proxy.

- **Several users.** People sign in through your OIDC provider. Each owns the agents and secrets they make. An
  administrator shares a secret with everyone, with named people or with a group, and decides who may reach what
  inside the network.
- **A network control point as well as a secrets injector.** It serves traffic that carries no secret, passes
  through sites with pinned certificates untouched, and gateways to private services and to the public internet.
- **Built for automation.** Everything the web UI does goes through one HTTP API, and the `skeep` command is a
  client of it, so agents can be created and given secrets by a script.
- **One binary, one directory.** Rust, SQLite, no other service. Secret values are sealed on disk.
- **Free software.** AGPL-3.0, with nothing held back for a paid edition.

It is inspired by [OneCLI](https://onecli.sh/), which is aimed at one person.

## A first look

```bash
make                                   # builds target/release/skeep
skeep                                  # runs with skeep.toml; see docs/getting-started.md

printf %s "$GITHUB_TOKEN" | skeep secret set github \
    --host api.github.com --header Authorization --format 'Bearer {secret}'
skeep agent add claude --secret github:read      # prints the agent's token, once
```

Then, as the agent:

```bash
export HTTPS_PROXY=http://claude:<token>@127.0.0.1:3128
export CURL_CA_BUNDLE=/path/to/ca.pem   # skeep's CA; for other programs see docs/getting-started.md
curl https://api.github.com/user       # arrives with the Authorization header skeep adds
curl -X DELETE https://api.github.com/user/repos/x   # sent without it: the grant is read-only
curl https://example.org/              # refused, unless a rule or "public sites" allows it
```

## Documentation

- [Getting started](docs/getting-started.md): configure, sign in, make a secret and an agent.
- [Concepts](docs/concepts.md): how a connection is judged, users, sharing, grants and limits.
- [Recipes](docs/recipes.md): common setups, such as letting some people reach an internal service.
- [Command line](docs/cli.md) and [API](docs/api.md).
- [Security model](docs/security.md): what skeep holds to, and what it does not protect against. Read this before
  relying on it.
- [skeep.example.toml](skeep.example.toml): every setting of the configuration file.
- [Design](wiki/Design.md) and [specification](wiki/Spec.md): why it is the way it is, and what is planned.
- [llms.txt](llms.txt): an index of the above for language models.

## Status

The proxy, the store, the API, the command line, the web UI and users with OIDC sign-in work and are tested. It
has had a security review and fuzzing, and has not yet been run by anyone but its author.

Not built yet: more than one administrator API token; TLS on the listeners themselves (put a reverse proxy in front of the
management listener when it is not on loopback); 1Password and OAuth as sources of secrets; an OpenAPI document.
The [security model](docs/security.md) has the full list.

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
