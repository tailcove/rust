//! Send your Rust app's logs to [Tailcove](https://tailcove.dev).
//!
//! The crate is a [`tracing`] layer: every `tracing::info!`, `warn!` and `error!` in your app (and in the
//! crates it uses) becomes a line in your Tailcove source. Lines are batched and sent from a background
//! thread, so logging never waits on the network. Passwords, tokens and API keys are masked before a
//! line leaves the process.
//!
//! ```no_run
//! use tracing_subscriber::prelude::*;
//!
//! let tailcove = tailcove::Tailcove::new(tailcove::Options::new("your-source-token"));
//!
//! tracing_subscriber::registry().with(tailcove.layer()).init();
//!
//! tracing::info!(user_id = 42, "Signed in");
//!
//! // Before the process exits, send what is still queued.
//! tailcove.flush(std::time::Duration::from_secs(2));
//! ```
//!
//! With Laravel Rust, enable the `laravel` feature and add [`TailcoveServiceProvider`] to your
//! application's providers; it reads `TAILCOVE_TOKEN` and the other settings from the environment.

#![forbid(unsafe_code)]

mod client;
mod layer;
pub mod mask;
mod time;

#[cfg(feature = "laravel")]
mod laravel;

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{Map, Value};

pub use client::{BeforeSend, DEFAULT_ENDPOINT, Error, OnError, Options, Tailcove};
#[cfg(feature = "laravel")]
pub use laravel::{TailcoveConfig, TailcoveServiceProvider};
pub use layer::TailcoveLayer;

/// The levels Tailcove stores, in order. `tracing`'s `TRACE` and `DEBUG` are both `debug`, and `WARN` is
/// `warning`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Debug,
    Info,
    Notice,
    Warning,
    Error,
    Critical,
    Alert,
    Emergency,
}

impl Level {
    /// The name on the wire: `debug`, `info`, `warning` and so on.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
            Self::Alert => "alert",
            Self::Emergency => "emergency",
        }
    }

    /// The level of a `tracing` event.
    pub const fn from_tracing(level: tracing::Level) -> Self {
        match level {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warning,
            tracing::Level::INFO => Self::Info,
            _ => Self::Debug,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A level name that isn't one of Tailcove's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownLevel(pub String);

impl fmt::Display for UnknownLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown log level \"{}\"", self.0)
    }
}

impl std::error::Error for UnknownLevel {}

impl FromStr for Level {
    type Err = UnknownLevel;

    /// Any case; `trace` is `debug`, `warn` is `warning`, `crit` is `critical`, `emerg` is `emergency`.
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Ok(match name.trim().to_ascii_lowercase().as_str() {
            "trace" | "debug" => Self::Debug,
            "info" => Self::Info,
            "notice" => Self::Notice,
            "warn" | "warning" => Self::Warning,
            "error" | "err" => Self::Error,
            "critical" | "crit" => Self::Critical,
            "alert" => Self::Alert,
            "emergency" | "emerg" => Self::Emergency,
            _ => return Err(UnknownLevel(name.to_owned())),
        })
    }
}

/// One line as it is sent: one JSON object per line of the NDJSON body.
#[derive(Debug, Clone, PartialEq)]
pub struct LogLine {
    pub message: String,
    pub level: Level,
    pub context: Map<String, Value>,
    pub host: String,
    /// RFC 3339 in UTC, to the millisecond.
    pub ts: String,
}

impl LogLine {
    /// The JSON the ingest endpoint receives.
    pub fn to_json(&self) -> Value {
        let mut line = Map::new();
        line.insert("message".into(), self.message.clone().into());
        line.insert("level".into(), self.level.as_str().into());
        line.insert("context".into(), Value::Object(self.context.clone()));
        line.insert("host".into(), self.host.clone().into());
        line.insert("ts".into(), self.ts.clone().into());
        Value::Object(line)
    }
}

static GLOBAL: OnceLock<Tailcove> = OnceLock::new();

/// Makes this client the one [`flush`] sends. The service provider does this; set it yourself when
/// you build the client by hand and want to flush from elsewhere. Only the first call counts.
pub fn set_global(client: Tailcove) -> bool {
    GLOBAL.set(client).is_ok()
}

/// The client set with [`set_global`], if any.
pub fn global() -> Option<&'static Tailcove> {
    GLOBAL.get()
}

/// Sends what the global client still has queued, waiting up to `timeout`. Call it at the end of
/// `main`, after the application stops. Returns `false` when there is no global client or the
/// send didn't finish in time.
pub fn flush(timeout: Duration) -> bool {
    GLOBAL.get().is_some_and(|client| client.flush(timeout))
}
