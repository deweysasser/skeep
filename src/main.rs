use std::process::ExitCode;
use std::time::Duration;

use rust_program::io::Io;
use rust_program::{App, EXIT_ERROR, signals};
use tokio_util::sync::CancellationToken;

fn main() -> ExitCode {
    let app = match App::new(std::env::args_os(), Io::process()) {
        Ok(app) => app,
        Err(code) => return ExitCode::from(code),
    };

    // Install the logger for every thread, and forward records from the `log` crate
    // (used by many dependencies) to it so they come out structured too.
    let _ = tracing::dispatcher::set_global_default(app.dispatch().clone());
    let _ = tracing_log::LogTracer::init();

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "Cannot start the async runtime");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let code = runtime.block_on(async {
        let cancel = CancellationToken::new();
        let watcher = signals::watch(cancel.clone());
        let code = app.run(cancel).await;
        signals::exit_status(watcher.received(), code)
    });

    // Give stray tasks a moment, without letting one hold the process open.
    runtime.shutdown_timeout(Duration::from_secs(1));
    ExitCode::from(code)
}
