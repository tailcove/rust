//! The service provider inside a real Laravel Rust application.

mod support;

use std::time::Duration;

use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use support::Server;
use tailcove::{Level, TailcoveConfig, TailcoveServiceProvider};

fn configure(envs: &[(&str, &str)]) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs.iter().map(|(key, value)| (key.to_string(), value.to_string())))
        .with_config(|config, _| config.logging.channels = Vec::new())
        .with_providers(|providers| {
            providers.add(TailcoveServiceProvider);
        })
}

#[test]
fn reads_its_settings_from_the_environment() {
    let app = configure(&[]).create();
    let config = app.config().section::<TailcoveConfig>();

    assert_eq!(config.token, "");
    assert_eq!(config.endpoint, "https://ingest.tailcove.dev/api/v1/logs");
    assert_eq!(config.level, Level::Info);
    assert!(config.enabled);
    assert!(config.mask_secrets);
    assert_eq!(config.batch_size, 50);

    let app = configure(&[
        ("TAILCOVE_TOKEN", " abc "),
        ("TAILCOVE_LEVEL", "warn"),
        ("TAILCOVE_ENABLED", "off"),
        ("TAILCOVE_MASK_SECRETS", "no"),
        ("TAILCOVE_SECRET_KEYS", "customer_ssn, tax_id,"),
        ("TAILCOVE_BATCH_SIZE", "0"),
        ("TAILCOVE_BATCH_MS", "500"),
    ])
    .create();
    let config = app.config().section::<TailcoveConfig>();

    assert_eq!(config.token, "abc");
    assert_eq!(config.level, Level::Warning);
    assert!(!config.enabled);
    assert!(!config.mask_secrets);
    assert_eq!(config.secret_keys, ["customer_ssn", "tax_id"]);
    assert_eq!(config.batch_size, 50, "zero is not a batch size");
    assert_eq!(config.batch_interval, Duration::from_millis(500));
}

#[test]
fn refuses_to_boot_on_an_unparseable_setting() {
    // Laravel Rust checks the environment at boot, so a typo can't quietly switch masking off.
    let Err(error) = configure(&[("TAILCOVE_MASK_SECRETS", "maybe"), ("TAILCOVE_LEVEL", "loud")]).try_create() else {
        panic!("an invalid environment booted");
    };
    let error = error.to_string();

    assert!(error.contains("TAILCOVE_MASK_SECRETS"), "{error}");
    assert!(error.contains("TAILCOVE_LEVEL"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sends_the_apps_logs_with_its_context() {
    let server = Server::start(202);
    let app = configure(&[
        ("TAILCOVE_TOKEN", "source-token"),
        ("TAILCOVE_ENDPOINT", server.endpoint.as_str()),
        ("TAILCOVE_LEVEL", "info"),
    ])
    .create();

    // What `Application::run` does for every command.
    let _guard = app.init_logging().expect("no other subscriber in this test binary");

    app.scope(async || {
        laravel::context::add("tenant", "acme");
        tracing::debug!("left out: below TAILCOVE_LEVEL");
        tracing::info!(order_id = 7, "Order shipped with password=hunter2");
    })
    .await;

    assert!(tailcove::flush(Duration::from_secs(5)));

    let lines = server.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["message"], "Order shipped with password=[redacted]");
    assert_eq!(lines[0]["level"], "info");
    assert_eq!(lines[0]["context"]["order_id"], 7);
    assert_eq!(lines[0]["context"]["context"]["tenant"], "acme");
    assert_eq!(
        server.requests()[0].header("authorization"),
        Some("Bearer source-token")
    );
}
