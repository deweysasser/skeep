# Getting started

This sets up skeep in managed mode: a store, the web UI and sign-in through your OIDC provider. For a single file
with no store, see [File mode](#file-mode) at the end.

## 1. Build

From a release, when there is one: a zip for each platform on the repository's Releases page, and the image
`ghcr.io/deweysasser/skeep` at the version, `latest` and `stable`.

From `main`, to try what is not released yet:

```bash
docker pull ghcr.io/deweysasser/skeep:branch-main
gh run download --repo deweysasser/skeep --name skeep-linux-amd64    # the latest build of main; then chmod +x skeep
```

The binaries of `main` are kept for 30 days and are for `linux`, `darwin` and `windows`, each `amd64` and `arm64`.

From source:

```bash
make                       # target/release/skeep
make image                 # or a container image
```

## 2. Configure

Put this in `skeep.toml`, in the directory skeep will run from. Relative paths are relative to the file.

```toml
[proxy]
listen = "127.0.0.1:3128"     # where agents connect

[store]
dir = "data"                  # skeep.db, master.key and admin-token; created on first start, owner-only

[manage]
listen = "127.0.0.1:3129"     # the API and the UI

[oidc]
issuer = "https://auth.example.com/application/o/skeep/"   # exactly as the provider names itself
client_id = "skeep"
client_secret_file = "oidc-client-secret"   # leave out for a public client; PKCE is always used
public_url = "https://skeep.example.com"    # how a browser reaches the UI; https unless on this machine
admins = ["you@example.com"]                # subjects, or email addresses the provider has verified
admin_group = "skeep-admins"                # and/or a group from the `groups` claim
# scopes = ["openid", "email", "profile", "groups"]   # when the provider sends groups only if asked
```

At the provider, register `<public_url>/auth/callback` as the redirect address.

If you will share secrets with groups, write rules for groups, or set `admin_group`, the provider must send a
`groups` claim for everyone, empty for someone in no group. A sign-in that says nothing of groups is then refused.

Neither listener speaks TLS. Keep both on loopback or a trusted network, and put the management listener behind a
reverse proxy that does when people reach it from elsewhere.

## 3. Start

```bash
skeep check        # reads skeep.toml and says what is wrong with it
skeep              # runs; creates ca.pem, ca-key.pem and data/ on first start
```

The first start writes an API token to `data/admin-token`. The `skeep` commands use it; it is an administrator.
Back up `data/` whole: the database cannot be opened without its `master.key`.

## 4. Sign in

Open the `[manage]` address (or `public_url`). The administrators named in `[oidc]` are let in at once. Anyone else
who signs in waits until an administrator admits them on the Users page, or with `skeep user admit`.

Without `[oidc]`, or to get in before it works, `skeep ui` prints a link that opens the UI signed in with the API
token.

## 5. A secret and an agent

In the UI: Secrets, then New secret; Agents, then New agent. Or from the command line:

```bash
printf %s "$GITHUB_TOKEN" | skeep secret set github \
    --host api.github.com --header Authorization --format 'Bearer {secret}'
skeep agent add claude --secret github     # prints the agent's token, once
```

A secret's value is read from standard input, a file or an environment variable, never from the command line, and
no command or API call gives it back.

## 6. Point the agent at the proxy

```bash
export HTTPS_PROXY=http://claude:<token>@127.0.0.1:3128
export HTTP_PROXY=$HTTPS_PROXY
curl https://example.com/                      # a site passed through: works as it is, if the agent may reach it
```

Where skeep injects a secret it terminates TLS and answers with a certificate from its own CA (`ca.pem`, also
served at `/ca.pem` by the management listener). A site that is passed through still presents its real
certificate. So a program needs both skeep's CA and the system's, and most settings *replace* the trust store:
`curl --cacert ca.pem` alone breaks every site that is passed through. Make one file with both and use that:

```bash
curl -fsS http://127.0.0.1:3129/ca.pem -o skeep-ca.pem &&
  cat /etc/ssl/certs/ca-certificates.crt skeep-ca.pem > skeep-ca-bundle.pem
export SSL_CERT_FILE=$PWD/skeep-ca-bundle.pem  # also CURL_CA_BUNDLE, REQUESTS_CA_BUNDLE
curl https://api.github.com/user               # arrives with the Authorization header skeep adds
```

Node adds to its trust store instead: `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` is enough there. The system's bundle
is `/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu and `/etc/pki/tls/certs/ca-bundle.crt` on Fedora.

When agents reach the proxy by a name, tell skeep so that its instructions show it: `skeep proxy-address
skeep.example.com:3128`, or the Settings page.

Skeep controls only what is sent through it. Give the agent's network no other way out.

`skeep log` shows what the proxy just did, with the reason for each refusal.

## File mode

Without `[store]`, everything is in the one file: secrets, agents and rules, read at start. There is no API, UI or
user. See [skeep.example.toml](../skeep.example.toml) for every setting.

```bash
cp skeep.example.toml skeep.toml     # then edit it
skeep token                          # prints a token and the hash to put in the file
skeep check
skeep
```
