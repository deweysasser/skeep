//! Injectable stdout and stderr, so tests can capture what the program writes.

use std::io::{self, IsTerminal, Write};
use std::sync::{Arc, Mutex, MutexGuard};

use tracing_subscriber::fmt::MakeWriter;

/// The program's output streams.
pub struct Io {
    pub stdout: Output,
    pub stderr: Output,
}

impl Io {
    /// The process's real stdout and stderr.
    #[must_use]
    pub fn process() -> Self {
        Self {
            stdout: Output::stdout(),
            stderr: Output::stderr(),
        }
    }

    /// In-memory streams, returned with handles for reading what was written.
    #[must_use]
    pub fn captured() -> (Self, Captured, Captured) {
        let (stdout, out) = Output::capture();
        let (stderr, err) = Output::capture();
        (Self { stdout, stderr }, out, err)
    }
}

/// A shareable writer. Each `write` call holds a lock, so lines from concurrent
/// writers are not interleaved mid-write.
#[derive(Clone)]
pub struct Output {
    inner: Arc<Mutex<dyn Write + Send>>,
    terminal: bool,
}

impl Output {
    #[must_use]
    pub fn stdout() -> Self {
        Self {
            inner: Arc::new(Mutex::new(io::stdout())),
            terminal: io::stdout().is_terminal(),
        }
    }

    #[must_use]
    pub fn stderr() -> Self {
        Self {
            inner: Arc::new(Mutex::new(io::stderr())),
            terminal: io::stderr().is_terminal(),
        }
    }

    /// An in-memory writer and a handle for reading it.
    #[must_use]
    pub fn capture() -> (Self, Captured) {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let output = Self {
            inner: buffer.clone(),
            terminal: false,
        };
        (output, Captured(buffer))
    }

    /// Whether this writes to a terminal.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn lock(&self) -> MutexGuard<'_, dyn Write + Send + 'static> {
        // A panic while writing leaves the writer usable; keep going.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.lock().write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.lock().write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.lock().flush()
    }
}

impl<'a> MakeWriter<'a> for Output {
    type Writer = Output;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Read handle for an in-memory [`Output`].
#[derive(Clone)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// Everything written so far, as UTF-8 (lossily).
    #[must_use]
    pub fn contents(&self) -> String {
        let buffer = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&buffer).into_owned()
    }
}
