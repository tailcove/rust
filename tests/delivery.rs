mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, json};
use support::Server;
use tailcove::{Error, Level, Options, Tailcove};
use tracing_subscriber::prelude::*;

const WAIT: Duration = Duration::from_secs(5);

fn options(server: &Server) -> Options {
    let mut options = Options::new("source-token").endpoint(&server.endpoint);
    options.host = "web-1".into();
    options
}

/// Runs `log` with only the Tailcove layer installed, then flushes.
fn capture(client: &Tailcove, log: impl FnOnce()) {
    let subscriber = tracing_subscriber::registry().with(client.layer());
    tracing::subscriber::with_default(subscriber, log);
    assert!(client.flush(WAIT));
}

#[test]
fn sends_a_line_with_its_fields_as_ndjson() {
    let server = Server::start(202);
    let client = Tailcove::new(options(&server).context("release", "1.2.3"));

    capture(&client, || {
        tracing::info!(user_id = 42, admin = false, ratio = 0.5, "Signed in as {}", "ada");
        tracing::warn!(target: "billing", "Card expiring");
    });

    let requests = server.requests();
    assert_eq!(requests.len(), 1, "one batch");
    assert_eq!(requests[0].header("authorization"), Some("Bearer source-token"));
    assert_eq!(requests[0].header("content-type"), Some("application/x-ndjson"));

    let lines = requests[0].lines();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["message"], "Signed in as ada");
    assert_eq!(lines[0]["level"], "info");
    assert_eq!(lines[0]["host"], "web-1");
    assert_eq!(lines[0]["context"]["user_id"], 42);
    assert_eq!(lines[0]["context"]["admin"], false);
    assert_eq!(lines[0]["context"]["ratio"], 0.5);
    assert_eq!(lines[0]["context"]["release"], "1.2.3");
    assert_eq!(lines[0]["context"]["target"], "delivery");
    assert_eq!(lines[1]["level"], "warning");
    assert_eq!(lines[1]["context"]["target"], "billing");

    let ts = lines[0]["ts"].as_str().unwrap();
    assert_eq!(ts.len(), 24, "{ts}");
    assert!(ts.ends_with('Z'));
}

#[test]
fn maps_every_tracing_level() {
    let server = Server::start(202);
    let client = Tailcove::new(options(&server));

    capture(&client, || {
        tracing::trace!("t");
        tracing::debug!("d");
        tracing::info!("i");
        tracing::warn!("w");
        tracing::error!("e");
    });

    let levels: Vec<_> = server
        .lines()
        .iter()
        .map(|line| line["level"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(levels, ["debug", "debug", "info", "warning", "error"]);
}

#[test]
fn leaves_out_lines_below_the_level() {
    let server = Server::start(202);
    let client = Tailcove::new(options(&server).level(Level::Warning));

    capture(&client, || {
        tracing::info!("quiet");
        tracing::warn!("loud");
    });

    let messages: Vec<_> = server.lines().iter().map(|line| line["message"].clone()).collect();
    assert_eq!(messages, [json!("loud")]);
}

#[test]
fn masks_secrets_before_sending() {
    let server = Server::start(202);
    let client = Tailcove::new(options(&server).secret_keys(["customer_ssn"]));

    capture(&client, || {
        tracing::info!(
            password = "hunter2",
            customer_ssn = "123",
            note = "key AKIAIOSFODNN7EXAMPLE",
            "GET /login?token=abc123"
        );
    });

    let line = &server.lines()[0];
    assert_eq!(line["message"], "GET /login?token=[redacted]");
    assert_eq!(line["context"]["password"], "[redacted]");
    assert_eq!(line["context"]["customer_ssn"], "[redacted]");
    assert_eq!(line["context"]["note"], "key [key]");
    assert!(!server.requests()[0].body.contains("hunter2"));
}

#[test]
fn sends_secrets_as_they_are_when_masking_is_off() {
    let server = Server::start(202);
    let mut options = options(&server);
    options.mask_secrets = false;
    let client = Tailcove::new(options);

    capture(&client, || tracing::info!("token=abc"));

    assert_eq!(server.lines()[0]["message"], "token=abc");
}

#[test]
fn before_send_sees_the_masked_line_and_can_change_or_drop_it() {
    let server = Server::start(202);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let client = Tailcove::new(options(&server).before_send(move |mut line| {
        record.lock().unwrap().push(line.message.clone());
        if line.message == "health check" {
            return None;
        }
        line.context.insert("checked".into(), true.into());
        Some(line)
    }));

    capture(&client, || {
        tracing::info!("token=abc");
        tracing::info!("health check");
    });

    assert_eq!(*seen.lock().unwrap(), ["token=[redacted]", "health check"]);
    let lines = server.lines();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["message"], "token=[redacted]");
    assert_eq!(lines[0]["context"]["checked"], true);
}

#[test]
fn a_panicking_before_send_loses_nothing() {
    let server = Server::start(202);
    let errors = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&errors);
    let client = Tailcove::new(
        options(&server)
            .before_send(|_| panic!("hook bug"))
            .on_error(move |error| record.lock().unwrap().push(error.clone())),
    );

    capture(&client, || tracing::info!("token=abc"));

    assert_eq!(server.lines()[0]["message"], "token=[redacted]");
    assert_eq!(*errors.lock().unwrap(), [Error::BeforeSendPanicked]);
}

#[test]
fn reports_a_refused_batch_and_never_panics() {
    let server = Server::start(500);
    let errors = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&errors);
    let client = Tailcove::new(options(&server).on_error(move |error| record.lock().unwrap().push(error.clone())));

    capture(&client, || tracing::info!("hello"));

    assert_eq!(*errors.lock().unwrap(), [Error::Status(500)]);
}

#[test]
fn reports_an_endpoint_that_is_down() {
    let errors = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&errors);
    // Nothing listens on port 9 of localhost.
    let client = Tailcove::new(
        Options::new("t")
            .endpoint("http://127.0.0.1:9/api/v1/logs")
            .on_error(move |error| record.lock().unwrap().push(error.clone())),
    );

    capture(&client, || tracing::error!("hello"));

    assert!(matches!(errors.lock().unwrap().as_slice(), [Error::Transport(_)]));
}

#[test]
fn sends_a_full_batch_without_waiting_and_the_rest_on_flush() {
    let server = Server::start(202);
    let mut options = options(&server);
    options.batch_size = 3;
    options.batch_interval = Duration::from_secs(60);
    let client = Tailcove::new(options);

    let subscriber = tracing_subscriber::registry().with(client.layer());
    tracing::subscriber::with_default(subscriber, || {
        for n in 0..4 {
            tracing::info!(n, "line");
        }
    });

    let started = std::time::Instant::now();
    while server.requests().is_empty() && started.elapsed() < WAIT {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.requests()[0].lines().len(), 3);

    assert!(client.flush(WAIT));
    assert_eq!(server.requests().len(), 2);
    assert_eq!(server.requests()[1].lines().len(), 1);
}

#[test]
fn sends_an_error_right_away() {
    let server = Server::start(202);
    let mut options = options(&server);
    options.batch_interval = Duration::from_secs(60);
    let client = Tailcove::new(options);

    let subscriber = tracing_subscriber::registry().with(client.layer());
    tracing::subscriber::with_default(subscriber, || tracing::error!("boom"));

    let started = std::time::Instant::now();
    while server.requests().is_empty() && started.elapsed() < WAIT {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.lines()[0]["message"], "boom");
}

#[test]
fn sends_what_is_queued_when_the_last_clone_is_dropped() {
    let server = Server::start(202);
    let mut options = options(&server);
    options.batch_interval = Duration::from_secs(60);
    let client = Tailcove::new(options);

    client.log(Level::Info, "bye", Map::new());
    drop(client);

    assert_eq!(server.lines()[0]["message"], "bye");
}

#[test]
fn does_nothing_without_a_token_or_when_disabled() {
    let server = Server::start(202);

    let mut disabled = options(&server);
    disabled.enabled = false;

    for client in [
        Tailcove::new(Options::new("  ").endpoint(&server.endpoint)),
        Tailcove::new(disabled),
    ] {
        let subscriber = tracing_subscriber::registry().with(client.layer());
        tracing::subscriber::with_default(subscriber, || tracing::error!("hello"));
        assert!(!client.flush(Duration::from_millis(200)));
    }

    std::thread::sleep(Duration::from_millis(100));
    assert!(server.requests().is_empty());
}

#[test]
fn carries_span_fields() {
    let server = Server::start(202);
    let client = Tailcove::new(options(&server));

    capture(&client, || {
        let request = tracing::info_span!(target: "laravel::request", "request", method = "GET", path = "/orders");
        let _request = request.enter();
        let checkout = tracing::info_span!("checkout", order_id = 7);
        let _checkout = checkout.enter();
        tracing::info!("charged");
    });

    let context = &server.lines()[0]["context"];
    assert_eq!(context["request"], json!({"method": "GET", "path": "/orders"}));
    assert_eq!(context["spans"]["checkout"], json!({"order_id": 7}));
}

#[test]
fn sends_a_laravel_error_in_the_shared_exception_shape() {
    let server = Server::start(202);
    let client = Tailcove::new(options(&server));

    capture(&client, || {
        tracing::error!(
            target: "laravel::errors",
            r#type = "app::billing::CardDeclined",
            location = "src/billing.rs:42:9",
            causes = tracing::field::display(json!(["insufficient funds"])),
            "could not charge password=hunter2"
        );
    });

    let line = &server.lines()[0];
    assert_eq!(line["message"], "could not charge password=[redacted]");
    assert_eq!(
        line["context"]["exception"],
        json!({
            "class": "app::billing::CardDeclined",
            "message": "could not charge password=[redacted]",
            "location": "src/billing.rs:42:9",
            "trace": [],
            "causes": ["insufficient funds"],
        })
    );
    assert!(line["context"].get("type").is_none());
}

#[test]
fn never_sends_the_http_clients_own_events() {
    let server = Server::start(202);
    let client = Tailcove::new(options(&server));

    capture(&client, || {
        tracing::debug!(target: "ureq::unversioned", "connecting");
        tracing::debug!(target: "rustls::client", "handshake");
        tracing::info!("kept");
    });

    let messages: Vec<_> = server.lines().iter().map(|line| line["message"].clone()).collect();
    assert_eq!(messages, [json!("kept")]);
}
