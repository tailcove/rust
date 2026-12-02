use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::mask::{MASKING_FAILED, SecretKeys, mask_context, mask_text};
use crate::{Level, LogLine, time};

/// Where lines go unless [`Options::endpoint`] says otherwise.
pub const DEFAULT_ENDPOINT: &str = "https://ingest.tailcove.dev/api/v1/logs";

/// Lines waiting to be sent past this many are dropped (and counted in the next error).
const QUEUE_CAPACITY: usize = 10_000;

/// Called with each line after masking, right before it's queued. Return the line (changed or not) to
/// send it, or `None` to drop it.
pub type BeforeSend = Arc<dyn Fn(LogLine) -> Option<LogLine> + Send + Sync>;

/// Called when a batch can't be sent or a hook fails. Errors are otherwise dropped silently.
pub type OnError = Arc<dyn Fn(&Error) + Send + Sync>;

/// What went wrong on the way to Tailcove. Never returned to the code that logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The ingest endpoint answered with something other than 2xx.
    Status(u16),
    /// The request didn't get an answer: DNS, TLS, a timeout, a refused connection.
    Transport(String),
    /// Lines were dropped because the queue was full.
    QueueFull(u64),
    /// The `before_send` hook panicked; the masked line was sent as it was.
    BeforeSendPanicked,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "tailcove: ingest endpoint responded with status {status}"),
            Self::Transport(reason) => write!(f, "tailcove: request to ingest endpoint failed ({reason})"),
            Self::QueueFull(count) => write!(f, "tailcove: dropped {count} lines because the queue was full"),
            Self::BeforeSendPanicked => write!(f, "tailcove: before_send panicked; the masked line was sent"),
        }
    }
}

impl std::error::Error for Error {}

/// How the client sends. Only the token is required.
#[derive(Clone)]
pub struct Options {
    /// The source's ingest token.
    pub token: String,
    /// Defaults to `https://ingest.tailcove.dev/api/v1/logs`.
    pub endpoint: String,
    /// Send once this many lines are waiting. Defaults to 50.
    pub batch_size: usize,
    /// Send once the oldest waiting line is this old. Defaults to 2 seconds.
    pub batch_interval: Duration,
    /// How long one delivery may take. Defaults to 2 seconds.
    pub timeout: Duration,
    /// Lines below this level are not sent. Defaults to [`Level::Debug`] (everything).
    pub level: Level,
    /// Lines at or above this level are sent right away instead of waiting for the batch. Defaults to
    /// [`Level::Error`].
    pub flush_level: Level,
    /// Merged into every line's context, underneath the line's own fields.
    pub context: Map<String, Value>,
    /// The `host` field. Defaults to the machine's hostname.
    pub host: String,
    /// `false` keeps the client silent: nothing is queued or sent. Defaults to `true`.
    pub enabled: bool,
    /// Mask passwords, tokens, API keys and other secrets before a line leaves the process. Defaults
    /// to `true`.
    pub mask_secrets: bool,
    /// Extra key names to treat as secret, on top of the built-in ones (`customer_ssn`).
    pub secret_keys: Vec<String>,
    /// See [`BeforeSend`].
    pub before_send: Option<BeforeSend>,
    /// See [`OnError`].
    pub on_error: Option<OnError>,
}

impl Options {
    /// Options with every default and this token.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            batch_size: 50,
            batch_interval: Duration::from_secs(2),
            timeout: Duration::from_secs(2),
            level: Level::Debug,
            flush_level: Level::Error,
            context: Map::new(),
            host: gethostname::gethostname().to_string_lossy().into_owned(),
            enabled: true,
            mask_secrets: true,
            secret_keys: Vec::new(),
            before_send: None,
            on_error: None,
        }
    }

    /// Send to this ingest URL (a self-hosted Tailcove, or a test server).
    #[must_use]
    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// See [`Options::level`].
    #[must_use]
    pub const fn level(mut self, level: Level) -> Self {
        self.level = level;
        self
    }

    /// Add a value to every line's context.
    #[must_use]
    pub fn context(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.context.insert(key.into(), value.into());
        self
    }

    /// See [`Options::secret_keys`].
    #[must_use]
    pub fn secret_keys<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.secret_keys = names.into_iter().map(Into::into).collect();
        self
    }

    /// See [`BeforeSend`].
    #[must_use]
    pub fn before_send(mut self, hook: impl Fn(LogLine) -> Option<LogLine> + Send + Sync + 'static) -> Self {
        self.before_send = Some(Arc::new(hook));
        self
    }

    /// See [`OnError`].
    #[must_use]
    pub fn on_error(mut self, hook: impl Fn(&Error) + Send + Sync + 'static) -> Self {
        self.on_error = Some(Arc::new(hook));
        self
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("token", &"[redacted]")
            .field("endpoint", &self.endpoint)
            .field("batch_size", &self.batch_size)
            .field("batch_interval", &self.batch_interval)
            .field("timeout", &self.timeout)
            .field("level", &self.level)
            .field("enabled", &self.enabled)
            .field("mask_secrets", &self.mask_secrets)
            .finish_non_exhaustive()
    }
}

enum Command {
    Line(LogLine),
    SendNow,
    Flush(mpsc::Sender<()>),
    Close,
}

struct Inner {
    options: Options,
    secret_keys: SecretKeys,
    sender: Option<SyncSender<Command>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(sender) = &self.sender {
            let _ = sender.send(Command::Close);
        }

        let worker = self.worker.get_mut().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }
}

/// Sends log lines to a Tailcove source. Cheap to clone; every clone shares one queue and one
/// background thread, which sends what is left when the last clone is dropped.
///
/// Logging never fails, blocks on the network or panics: a line that can't be sent is reported to
/// [`Options::on_error`] and dropped.
#[derive(Clone)]
pub struct Tailcove {
    inner: Arc<Inner>,
}

impl fmt::Debug for Tailcove {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tailcove")
            .field("options", &self.inner.options)
            .finish()
    }
}

impl Tailcove {
    /// Starts the background sender. With `enabled: false` or an empty token, nothing is started and
    /// every call does nothing.
    pub fn new(options: Options) -> Self {
        let secret_keys = SecretKeys::new(&options.secret_keys);
        let active = options.enabled && !options.token.trim().is_empty();

        let (sender, worker) = if active {
            let (sender, receiver) = mpsc::sync_channel(QUEUE_CAPACITY);
            let worker = Worker::new(&options);
            let handle = thread::Builder::new()
                .name("tailcove-sender".into())
                .spawn(move || worker.run(&receiver))
                .ok();

            match handle {
                Some(handle) => (Some(sender), Some(handle)),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        Self {
            inner: Arc::new(Inner {
                options,
                secret_keys,
                sender,
                worker: Mutex::new(worker),
            }),
        }
    }

    /// The options the client was built with.
    pub fn options(&self) -> &Options {
        &self.inner.options
    }

    /// Whether lines at this level are sent at all.
    pub fn enabled_for(&self, level: Level) -> bool {
        self.inner.sender.is_some() && level >= self.inner.options.level
    }

    /// Queues one line. The context is merged over the client's own context.
    pub fn log(&self, level: Level, message: impl Into<String>, context: Map<String, Value>) {
        if !self.enabled_for(level) {
            return;
        }

        let mut merged = self.inner.options.context.clone();
        merged.extend(context);

        self.push(LogLine {
            message: message.into(),
            level,
            context: merged,
            host: self.inner.options.host.clone(),
            ts: time::now_rfc3339(),
        });
    }

    /// Masks, runs `before_send` and queues a line that is already built.
    pub(crate) fn push(&self, line: LogLine) {
        let Some(sender) = &self.inner.sender else {
            return;
        };

        let level = line.level;
        let Some(line) = self.prepare(line) else {
            return;
        };

        match sender.try_send(Command::Line(line)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.report(&Error::QueueFull(1)),
            Err(TrySendError::Disconnected(_)) => return,
        }

        if level >= self.inner.options.flush_level {
            let _ = sender.try_send(Command::SendNow);
        }
    }

    fn prepare(&self, line: LogLine) -> Option<LogLine> {
        let line = self.masked(line);

        let Some(hook) = &self.inner.options.before_send else {
            return Some(line);
        };

        let fallback = line.clone();
        match catch_unwind(AssertUnwindSafe(|| hook(line))) {
            Ok(result) => result,
            Err(_) => {
                // A broken hook loses nothing: report it and send the masked line as it was.
                self.report(&Error::BeforeSendPanicked);
                Some(fallback)
            }
        }
    }

    fn masked(&self, mut line: LogLine) -> LogLine {
        if !self.inner.options.mask_secrets {
            return line;
        }

        let keys = &self.inner.secret_keys;
        let masked = catch_unwind(AssertUnwindSafe(|| {
            (mask_text(&line.message, keys), mask_context(&line.context, keys))
        }));

        match masked {
            Ok((message, context)) => {
                line.message = message;
                line.context = context;
            }
            Err(_) => {
                // Never send what couldn't be checked.
                line.message = MASKING_FAILED.to_owned();
                line.context = Map::new();
            }
        }

        line
    }

    /// Sends every queued line now and waits up to `timeout` for that to finish. Returns `false` if it
    /// didn't finish in time (or the client is off). Call it before the process exits.
    pub fn flush(&self, timeout: Duration) -> bool {
        let Some(sender) = &self.inner.sender else {
            return false;
        };

        let (done, finished) = mpsc::channel();
        let deadline = Instant::now() + timeout;

        // The queue may be full: keep trying until the deadline rather than blocking forever.
        let mut command = Command::Flush(done);
        loop {
            match sender.try_send(command) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(back)) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    command = back;
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }

        finished
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }

    fn report(&self, error: &Error) {
        if let Some(hook) = &self.inner.options.on_error {
            let _ = catch_unwind(AssertUnwindSafe(|| hook(error)));
        }
    }
}

struct Worker {
    endpoint: String,
    authorization: String,
    batch_size: usize,
    batch_interval: Duration,
    agent: ureq::Agent,
    on_error: Option<OnError>,
}

thread_local! {
    /// Set on the sender thread, so the HTTP client's own log events are never sent (a loop).
    pub(crate) static SENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl Worker {
    fn new(options: &Options) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(options.timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .user_agent(concat!("tailcove-rust/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();

        Self {
            endpoint: options.endpoint.clone(),
            authorization: format!("Bearer {}", options.token.trim()),
            batch_size: options.batch_size.max(1),
            batch_interval: options.batch_interval,
            agent,
            on_error: options.on_error.clone(),
        }
    }

    fn run(self, receiver: &Receiver<Command>) {
        SENDING.with(|sending| sending.set(true));

        let mut batch: Vec<LogLine> = Vec::new();
        let mut deadline: Option<Instant> = None;

        loop {
            let command = match deadline {
                None => receiver.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(deadline) => receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())),
            };

            match command {
                Ok(Command::Line(line)) => {
                    batch.push(line);
                    deadline.get_or_insert_with(|| Instant::now() + self.batch_interval);
                }
                Ok(Command::SendNow) => {
                    self.send(&mut batch);
                    deadline = None;
                }
                Ok(Command::Flush(done)) => {
                    self.send(&mut batch);
                    deadline = None;
                    let _ = done.send(());
                    continue;
                }
                Ok(Command::Close) | Err(RecvTimeoutError::Disconnected) => {
                    self.send(&mut batch);
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }

            if !batch.is_empty()
                && (batch.len() >= self.batch_size || deadline.is_some_and(|deadline| Instant::now() >= deadline))
            {
                self.send(&mut batch);
                deadline = None;
            }
        }
    }

    fn send(&self, batch: &mut Vec<LogLine>) {
        if batch.is_empty() {
            return;
        }

        let body: String = batch
            .drain(..)
            .map(|line| line.to_json().to_string())
            .collect::<Vec<_>>()
            .join("\n");

        let result = self
            .agent
            .post(&self.endpoint)
            .header("Authorization", &self.authorization)
            .header("Content-Type", "application/x-ndjson")
            .send(body);

        let error = match result {
            Ok(response) if response.status().is_success() => return,
            Ok(response) => Error::Status(response.status().as_u16()),
            Err(error) => Error::Transport(error.to_string()),
        };

        if let Some(hook) = &self.on_error {
            let _ = catch_unwind(AssertUnwindSafe(|| hook(&error)));
        }
    }
}
