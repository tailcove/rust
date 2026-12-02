//! `TAILCOVE_TOKEN=... cargo run --example basic`

use std::time::Duration;

use tracing_subscriber::prelude::*;

fn main() {
    let tailcove = tailcove::Tailcove::new(tailcove::Options::new(
        std::env::var("TAILCOVE_TOKEN").unwrap_or_default(),
    ));

    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(tailcove.layer())
        .init();

    tracing::info!(user_id = 42, "Signed in");
    tracing::error!(order_id = 99, reason = "card_declined", "Payment failed");

    tailcove.flush(Duration::from_secs(2));
}
