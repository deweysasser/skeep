# simp

Secret Injecting Management Proxy: an egress proxy for AI agents.

An agent sends its traffic through simp. Simp adds credentials to the requests the agent is allowed to make, so the
agent can use a secret without ever holding it, and it refuses connections to anything that has not been approved.

Design and specification are in [wiki/Design.md](wiki/Design.md) and [wiki/Spec.md](wiki/Spec.md).

## Status

Step 1 of the build order in the specification: the proxy itself, configured from one file.

Working:

- Agents authenticate with a token (`Proxy-Authorization`).
- **Intercept**: for a host an agent holds a secret for, simp terminates TLS with its own CA, sets the secret in a
  header on each matching request, and forwards over verified TLS. HTTP/1.1 and HTTP/2.
- **Passthrough**: for a host approved by a rule, or any public address for an agent with `all_access`, simp relays
  bytes untouched.
- **Deny** for everything else. Private addresses are never reached by `all_access`, only by a rule or a secret.
- Plain `http://` requests are forwarded when the destination is approved, and never carry a secret.

Not built yet: the management API and UI, users and OIDC, the encrypted store, 1Password and OAuth sources, injection
other than by header, the server-name check on passthrough connections, per-agent connection limits and idle
timeouts. WebSocket upgrade through an intercepted connection is written but has no test.

## Try it

```bash
make                                  # builds target/release/simp
cp simp.example.toml simp.toml        # then edit it
target/release/simp token             # prints a token and the hash for the configuration file
target/release/simp check             # checks simp.toml
target/release/simp                   # runs the proxy; creates ca.pem and ca-key.pem on first start
```

Then, as the agent:

```bash
export HTTPS_PROXY=http://<agent-name>:<token>@127.0.0.1:3128
export HTTP_PROXY=$HTTPS_PROXY
export SSL_CERT_FILE=/path/to/ca.pem          # or NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, curl --cacert
curl https://api.github.com/user              # arrives with the Authorization header simp adds
```

`SSL_CERT_FILE` replaces the trust store, which then holds only simp's CA; passthrough connections present the
site's real certificate and need the system's authorities too. Append `ca.pem` to a copy of the system bundle, or use
a variable that adds to the store (`NODE_EXTRA_CA_CERTS`).

## Configuration

One TOML file, `simp.toml` by default (`--config`, `SIMP_CONFIG`). See [simp.example.toml](simp.example.toml) for
every setting. A file with any mistake in it is refused as a whole.

A connection is judged in this order, and the first match wins:

1. a `deny` rule matches: refused;
2. the agent holds a secret bound to this host and port: intercepted;
3. an `allow` rule matches: passed through;
4. the agent has `all_access` and the address is public: passed through;
5. otherwise: refused.

The name is resolved once, the resulting address is judged, and that address is the one connected to.

Inside an intercepted connection, a request must name the host the connection was opened to (`421` otherwise), and a
secret is written only into requests that match one of its bindings. Whatever the agent put in that header is
replaced. If the upstream certificate does not verify, the request is not sent.

## What it does not protect against

- An agent can do anything its secrets allow at the hosts they are bound to. Narrow the credential at the provider.
- An agent with a passthrough route can send out any data it holds.
- Only response headers are searched for a reflected secret. Do not bind a secret to a host that echoes requests.
- A rule on a host name judges the name the agent asked for. An agent with "all access" can reach the same server
  by its address, and a passed-through connection is not inspected, so its TLS server name is not checked. To block
  a destination for certain, write the `deny` rule with `cidr`.
- Anyone who can read the configuration file has the secrets in it.
- Simp controls only the traffic sent through it. The agent's network must have no other way out.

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
