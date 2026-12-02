//! The Laravel Rust integration: one service provider that reads its settings from the environment and
//! adds the Tailcove layer next to the app's own log channels.

use std::time::Duration;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

use crate::{Level, Options, Tailcove, set_global};

/// Tailcove's settings, read from the environment. Replace any of them in `with_config` with
/// `config.section_mut::<TailcoveConfig>()`.
#[derive(Debug, Clone)]
pub struct TailcoveConfig {
    /// `TAILCOVE_TOKEN`: the source's ingest token. Nothing is sent without it.
    pub token: String,
    /// `TAILCOVE_ENDPOINT`: defaults to `https://ingest.tailcove.dev/api/v1/logs`.
    pub endpoint: String,
    /// `TAILCOVE_LEVEL`: lines below it are not sent. Defaults to `info`, so the framework's own
    /// `debug` lines (each query, each cache hit) stay local.
    pub level: Level,
    /// `TAILCOVE_ENABLED`: `false` turns sending off. Defaults to `true`.
    pub enabled: bool,
    /// `TAILCOVE_MASK_SECRETS`: `false` sends passwords and tokens as they are. Defaults to `true`.
    pub mask_secrets: bool,
    /// `TAILCOVE_SECRET_KEYS`: extra key names to mask, separated by commas.
    pub secret_keys: Vec<String>,
    /// `TAILCOVE_BATCH_SIZE`: defaults to 50 lines.
    pub batch_size: usize,
    /// `TAILCOVE_BATCH_MS`: defaults to 2000.
    pub batch_interval: Duration,
}

impl TailcoveConfig {
    /// Reads every setting, with its default when unset or invalid.
    pub fn from_env(env: &Env) -> Self {
        let defaults = Options::new("");

        Self {
            token: env
                .get::<String>("TAILCOVE_TOKEN")
                .unwrap_or_default()
                .trim()
                .to_owned(),
            endpoint: env
                .get::<String>("TAILCOVE_ENDPOINT")
                .filter(|endpoint| !endpoint.trim().is_empty())
                .unwrap_or(defaults.endpoint),
            level: env.get::<Level>("TAILCOVE_LEVEL").unwrap_or(Level::Info),
            enabled: env.get::<bool>("TAILCOVE_ENABLED").unwrap_or(true),
            mask_secrets: env.get::<bool>("TAILCOVE_MASK_SECRETS").unwrap_or(true),
            secret_keys: env
                .get::<String>("TAILCOVE_SECRET_KEYS")
                .map(|names| {
                    names
                        .split(',')
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            batch_size: env
                .get::<usize>("TAILCOVE_BATCH_SIZE")
                .filter(|size| *size > 0)
                .unwrap_or(defaults.batch_size),
            batch_interval: env
                .get::<u64>("TAILCOVE_BATCH_MS")
                .map_or(defaults.batch_interval, Duration::from_millis),
        }
    }

    /// The client options these settings make.
    pub fn options(&self) -> Options {
        let mut options = Options::new(self.token.clone())
            .endpoint(self.endpoint.clone())
            .level(self.level)
            .secret_keys(self.secret_keys.clone());
        options.enabled = self.enabled;
        options.mask_secrets = self.mask_secrets;
        options.batch_size = self.batch_size;
        options.batch_interval = self.batch_interval;
        options
    }
}

/// Sends the application's logs to Tailcove. Add it in `src/app.rs`:
///
/// ```ignore
/// providers.add(tailcove::TailcoveServiceProvider);
/// ```
///
/// With no `TAILCOVE_TOKEN`, or `TAILCOVE_ENABLED=false`, it adds nothing, so local development and
/// tests stay quiet. The client it builds is the global one, so `tailcove::flush` sends what is still
/// queued when `main` returns.
#[derive(Debug, Clone, Copy, Default)]
pub struct TailcoveServiceProvider;

impl ServiceProvider for TailcoveServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(TailcoveConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        let settings = app.config().section::<TailcoveConfig>().clone();

        if !settings.enabled || settings.token.is_empty() {
            return;
        }

        let client = Tailcove::new(settings.options());
        // The first application in the process is the one `tailcove::flush` sends for.
        set_global(client.clone());
        app.logging().layer(client.layer());
    }
}
