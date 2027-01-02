# rust-program

A template repository for Rust CLI programs, with batteries included.

## Features

- **CLI parsing**: [clap](https://docs.rs/clap) derive, with an environment variable for each logging flag
- **Async**: [Tokio](https://tokio.rs) multi-threaded runtime; commands get a `CancellationToken`
  cancelled on SIGINT/SIGTERM
- **Structured logging**: [tracing](https://docs.rs/tracing) on stderr, human-readable in a terminal and JSON
  elsewhere, with field layouts for Datadog, Elastic (ECS), Google Cloud, Loki, OpenTelemetry and VictoriaLogs
- **Metrics**: one API (`stats::count`, `gauge`, `observe`) sending to StatsD, Prometheus and OpenTelemetry (OTLP), each off until its switch is set, any number at once
- **Unix exit codes**: 0, 1 for errors, 2 for usage errors, 128+N for signal N
- **Version from git**: `build.rs` embeds a semver string derived from `git describe`
- **Testing**: the whole program runs in-process with captured stdout/stderr; end-to-end tests run the binary
- **Linting**: rustfmt, clippy (pedantic) and cargo-deny, in pre-commit hooks and CI
- **Releases**: static Linux (musl), macOS and Windows binaries for amd64 and arm64, a changelog, and a
  distroless container image on ghcr.io

It is the Rust counterpart of [golang-program](https://github.com/deweysasser/golang-program). The two
have the same logging flags and environment variables, `--log-target` layouts, exit codes and release
process, so deployments configure them the same way. Rust additions: `--log-level` also accepts
tracing directives and falls back to `RUST_LOG`, and JSON logs carry the emitting module (the
**Module** column below). Keep shared behavior in step: a change to it belongs in both.

## Getting Started

1. **Clone the template**
   ```bash
   git clone https://github.com/deweysasser/rust-program your-project-name
   cd your-project-name
   ```

2. **Rename it.** This updates the package, binary and crate names and the repository URL:
   ```bash
   make update-repo NEWREPO=github.com/yourusername/your-project-name
   ```
   Or, once the git `origin` remote points at your repository:
   ```bash
   make update-repo
   ```

3. **Build and run**
   ```bash
   make
   ./target/release/your-project-name --help
   ```

4. **Install the git hooks** (needs [pre-commit](https://pre-commit.com)):
   ```bash
   make hooks
   ```

### Keeping up to date with this template

Add the template as a remote and merge from it; git keeps your changes to template files.

```bash
git remote add template https://github.com/deweysasser/rust-program
git fetch template
git pull template main
```

## Writing Commands

The example command is `HelloArgs` in `src/commands/hello.rs`, which also runs when no
command is named. Replace it with your own:

```rust
#[derive(Debug, Clone, Args)]
pub struct ProcessArgs {
    /// File to process.
    pub input: PathBuf,

    /// Give up after this long.
    #[arg(long, value_parser = parse_duration, default_value = "30s")]
    pub timeout: Duration,
}

impl ProcessArgs {
    async fn process(&self, ctx: &Context) -> anyhow::Result<()> {
        tracing::info!(input = %self.input.display(), "Processing"); // logs go to stderr

        let output = tokio::select! {
            () = ctx.cancel.cancelled() => anyhow::bail!("cancelled"),
            out = tokio::process::Command::new("wc").arg("-l").arg(&self.input).output() => out?,
        };

        ctx.stdout.clone().write_all(&output.stdout)?; // program output goes to stdout
        Ok(())
    }
}

impl Run for ProcessArgs {
    fn name(&self) -> &'static str { "process" }
    fn run<'a>(&'a self, ctx: &'a Context) -> RunFuture<'a> { Box::pin(self.process(ctx)) }
}
```

Then add it to `Command` in `src/cli.rs`, and to the `match` in `Cli::command`:

```rust
pub enum Command {
    /// Process a file.
    Process(ProcessArgs),
}
```

- The `default` field of `Cli` is the command that runs when none is named. Delete it (and the
  `None` arm in `Cli::command`) once a program has several commands and none is the obvious default.
- Long-running work should race against `ctx.cancel.cancelled()` with `tokio::select!`. The first
  SIGINT/SIGTERM cancels it; a second exits immediately.
- Write program output to `ctx.stdout`, not `println!`, so tests can capture it.

## Exit Codes

Unix conventions: `0` success, `1` the command returned an error, `2` invalid command line
(reported on stderr, nothing on stdout), `128+N` when signal N interrupted a command that then
failed (`130` for Ctrl-C, `143` for SIGTERM). The constants are `EXIT_OK`, `EXIT_ERROR` and
`EXIT_USAGE` in `src/lib.rs`.

## Logging

Logs go to **stderr**; stdout is left for program output. Each flag has an environment variable,
so a deployment can configure logging once for every program.

| Flag | Env | Default | |
|---|---|---|---|
| `--log-level` | `LOG_LEVEL` | `$RUST_LOG`, then `info` | `trace`, `debug`, `info`, `warn`, `error`, or tracing directives such as `info,my_crate::db=debug` |
| `-d`, `--debug` | | | Shorthand for `--log-level=debug` |
| `-q`, `--quiet` | | | Shorthand for `--log-level=warn` |
| `--log-format` | `LOG_FORMAT` | `auto` | `console` when stderr is a terminal, `json` otherwise |
| `--log-target` | `LOG_TARGET` | `generic` | JSON field layout, below |

Logging flags are global: they work before or after the command name.

**Console** (stderr is a terminal):
```
2026-01-02T15:04:05.123456Z DEBUG Starting version="v1.0.0" command="hello"
```

**JSON** (anything else). Timestamps are UTC with millisecond precision. Every line is structured
and carries its level, so collectors that treat stderr as errors (Datadog, Google Cloud) use the
level field instead. Records from the `log` crate, used by many dependencies, are converted too.
Fields of enclosing spans are included, the innermost span winning on name clashes.

| `--log-target` | Time | Level | Message | Error | Module | Notes |
|---|---|---|---|---|---|---|
| `generic` | `timestamp`, `time` | `level`, `severity` | `message` | `error` | `target` | Works with systems that detect fields: Datadog, Google Cloud, Loki/Grafana, CloudWatch |
| `datadog` | `timestamp` | `status` | `message` | `error.message` | `logger.name` | Datadog reserved and standard attributes |
| `ecs` | `@timestamp` | `log.level` | `message` | `error.message` | `log.logger` | Elastic Common Schema; adds `ecs.version` |
| `gcp` | `time` | `severity` | `message` | `error` | `target` | Cloud Logging special fields |
| `loki` | `timestamp` | `level` | `message` | `error` | `target` | Minimal; Grafana detects `level` |
| `otel` | `timestamp` | `severity_text`, `severity_number` | `body` | `exception.message` | `scope.name` | OpenTelemetry log data model names; map them in the collector's `filelog` receiver |
| `victoria` | `_time` | `level` | `_msg` | `error` | `target` | VictoriaLogs native fields; no `_time_field`/`_msg_field` needed |

```json
{"timestamp":"2026-01-02T15:04:05.123Z","time":"2026-01-02T15:04:05.123Z","level":"info","message":"Starting","target":"my_tool","command":"hello","severity":"INFO"}
```

The **Error** column is where a field named `error` goes, e.g. `tracing::error!(error = %e, "failed")`.

## Metrics

Record metrics with the `stats` module. Every backend that is on receives every measurement;
with none on, the calls do nothing.

```rust
use crate::stats;

stats::count("jobs.done", 1, &[("queue", queue)]);
stats::gauge("queue.depth", depth as f64, &[]);
let started = std::time::Instant::now();
// ...
stats::since("job.duration", started, &[]); // a histogram, in seconds
```

| Flag | Env | Backend |
|---|---|---|
| `--statsd[=HOST[:PORT]]` | `STATSD_ADDR` | StatsD over UDP, DogStatsD tags (`name:1\|c\|#queue:fast`); default `localhost:8125` |
| `--prometheus[=[HOST:]PORT]` | `PROMETHEUS_LISTEN` | Serves `/metrics`; default `:9464`. For long-running programs |
| `--otlp-metrics <URL>` | `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | OTLP/HTTP, e.g. `http://localhost:4318/v1/metrics` |
| `--stats-prefix <PREFIX>` | `STATS_PREFIX` | Prefix for every name; default the program name |

`--statsd` and `--prometheus` work bare, with the conventional address, or with a value after
`=` (`--statsd=metrics-host`, `--prometheus=9100`); a missing host or port is filled from the
default. Their env vars take the same values or `true`/`false` (`STATSD_ADDR=true`).
8125 is the port every StatsD daemon and agent listens on. Prometheus has no default port for
applications (its own server uses 9090), so 9464, the port of OpenTelemetry's Prometheus
exporter, is used.

- Nothing is sent and no port is opened unless a switch is set. Each one that is set runs alongside the others.
- If a backend can't start (port in use, bad URL), the program exits 1 before running the command.
- StatsD and OTLP are buffered and flushed on exit, so short-lived programs still deliver.
  OTLP also exports every `OTEL_METRIC_EXPORT_INTERVAL` (default 60s), and honors the standard
  `OTEL_EXPORTER_OTLP_*` variables (headers, timeout, compression) and `OTEL_SERVICE_NAME`/`OTEL_RESOURCE_ATTRIBUTES`.
  https uses rustls with aws-lc-rs, which supports post-quantum key exchange.
- Names are dot-separated and prefixed: `rust-program.jobs.done` in StatsD and OTLP,
  `rust_program_jobs_done_total` in Prometheus (counters get `_total`). Prometheus also serves
  `process_*` metrics on Linux.
- Prometheus fixes a metric's labels at first use; later uses of that name with other tag keys are dropped, with a warning.
- Keep tag values low-cardinality: each distinct value is a separate series.

## Building and Testing

```bash
make                    # release build: target/release/<name>
make test               # cargo test
make vet                # rustfmt --check and clippy -D warnings
make deny               # cargo-deny: advisories, licenses, duplicate crates, sources (make tools installs it)
make install            # cargo install into ~/.cargo/bin
make image              # container image
make package            # zip of the release binary in dist/
```

Tests:

- `tests/app.rs` runs the program in-process through `App` (`tests/common::run`), returning the
  exit code, stdout and stderr. The logger is installed per thread, so tests run in parallel.
- `tests/logging.rs` pins the JSON layout of every `--log-target`; a new target needs a case there.
- `tests/binary.rs` runs the built binary: real exit codes, environment variables, and SIGINT.

In-process tests read `LOG_LEVEL`, `LOG_FORMAT`, `LOG_TARGET` and `RUST_LOG` from the environment
like the real program does, so unset them when running tests.

### Versioning

`build.rs` embeds a version from `utils/version.sh`, which maps `git describe` to semver
(`v1.2.0`, `v1.2.0-dev+3.gabc1234`, `v1.2.0-dev+dirty`). A `VERSION` environment variable overrides
it (the Dockerfile uses this, since its build context has no `.git`). Without either, the version
in `Cargo.toml` is used.

## CI/CD and Releases

Three GitHub Actions workflows. **Nothing is published (images, release binaries) unless lint,
the dependency audit and the tests on Linux, macOS and Windows pass.** Actions are pinned by commit
SHA, downloaded tools are verified by checksum, and each job's token has only the permissions it needs.

- **Checks** (`checks.yaml`, on pull requests from forks, called by Build and Release, or on demand): `make vet` (rustfmt,
  clippy) and a build; cargo-deny; `cargo test` on Linux, macOS and Windows.
- **Build** (`build.yaml`, every push): Checks, then build and push a container image tagged
  `branch-<name>`, so branch builds can't overwrite release tags.
- **Release** (`release.yml`, `v*` tags): a first job rejects tags that aren't versions; then Checks;
  then binaries for linux/darwin/windows × amd64/arm64, each tested on its own runner before it is
  built (Linux binaries are static musl builds), zipped; a changelog of the tagged version from
  Conventional Commits; a GitHub Release (a draft for `-rc.` tags); and container images tagged with
  the version and, for non-prerelease tags, `latest` and `stable`.

The arm64 Linux and Windows builds use GitHub's arm64 runners, which are free for public repositories.

```bash
git tag v1.0.0
git push origin v1.0.0
```

The container image is a static binary on `gcr.io/distroless/static:nonroot`: no shell, non-root user.

## Project Structure

```
.
├── build.rs                 # Embeds the version from git
├── src/
│   ├── main.rs              # Installs the logger, starts Tokio, handles signals
│   ├── lib.rs               # App: parse, set up logging, run; exit codes
│   ├── cli.rs               # Root command line and Command enum
│   ├── logging.rs           # Logging flags, log targets, JSON formatter
│   ├── stats/               # Metrics flags and API; statsd.rs, prometheus.rs, otlp.rs backends
│   ├── io.rs                # Injectable stdout/stderr
│   ├── signals.rs           # SIGINT/SIGTERM and exit statuses
│   └── commands/
│       ├── mod.rs           # Context and the Run trait
│       └── hello.rs         # Example command: replace with your own
├── tests/                   # In-process, logging layout and binary tests
├── utils/                   # version.sh, update-repo.sh
├── Makefile, Dockerfile, deny.toml, .pre-commit-config.yaml
└── .github/workflows/
```

## License

AGPL-3.0-only; see [LICENSE](LICENSE).
