use std::fmt;

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_log::NormalizeEvent;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use crate::client::SENDING;
use crate::{Level, LogLine, Tailcove, time};

/// Spans that stand for a unit of work (a request, a command, a job). Their fields become an object of
/// that name in the line's context, the way Laravel Rust's own JSON lines carry them, with the field
/// that names the work as `name`. Every other span goes under `spans`, by name.
const WORK_SPANS: &[(&str, &str, &str, Option<&str>)] = &[
    ("laravel::request", "request", "request", None),
    ("laravel::console", "command", "command", Some("command")),
    ("laravel::queue", "job", "job", Some("job")),
    ("laravel::schedule", "scheduled_task", "scheduled_task", Some("task")),
    ("laravel::tick", "tick", "tick", Some("tick")),
    ("laravel::workflow", "workflow", "workflow", Some("name")),
];

/// Targets whose events are never sent: the HTTP client this crate sends with, so a failed send can't
/// log a line that is sent and fails again.
const OWN_TARGETS: &[&str] = &["ureq", "ureq_proto", "rustls", "tailcove::"];

/// A [`tracing_subscriber::Layer`] that sends every event to Tailcove. Build it with
/// [`Tailcove::layer`].
#[derive(Debug, Clone)]
pub struct TailcoveLayer {
    client: Tailcove,
}

impl Tailcove {
    /// A `tracing` layer that sends through this client.
    pub fn layer(&self) -> TailcoveLayer {
        TailcoveLayer { client: self.clone() }
    }
}

/// The fields recorded on a span, kept in its extensions.
struct SpanFields(Map<String, Value>);

impl<S> tracing_subscriber::Layer<S> for TailcoveLayer
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };

        let mut fields = Fields::default();
        attrs.record(&mut fields);
        span.extensions_mut().insert(SpanFields(fields.values));
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };

        let mut fields = Fields::default();
        values.record(&mut fields);

        let mut extensions = span.extensions_mut();
        match extensions.get_mut::<SpanFields>() {
            Some(existing) => existing.0.extend(fields.values),
            None => extensions.insert(SpanFields(fields.values)),
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if SENDING.with(std::cell::Cell::get) {
            return;
        }

        let normalized = event.normalized_metadata();
        let metadata = normalized.as_ref().unwrap_or_else(|| event.metadata());
        let level = Level::from_tracing(*metadata.level());

        if !self.client.enabled_for(level) || OWN_TARGETS.iter().any(|own| metadata.target().starts_with(own)) {
            return;
        }

        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut values = fields.values;
        let message = match values.remove("message") {
            Some(Value::String(message)) => message,
            Some(other) => other.to_string(),
            None => String::new(),
        };

        let mut context = self.client.options().context.clone();

        if metadata.target() == "laravel::errors" {
            context.insert("exception".into(), exception(&message, &mut values));
        }

        work_context(&ctx, event, &mut context);
        laravel_context(&mut context);

        context.insert("target".into(), metadata.target().into());
        context.extend(values);

        self.client.push(LogLine {
            message,
            level,
            context,
            host: self.client.options().host.clone(),
            ts: time::now_rfc3339(),
        });
    }
}

/// Laravel Rust's reported error, in the exception shape every Tailcove client sends.
fn exception(message: &str, values: &mut Map<String, Value>) -> Value {
    let class = values.remove("type").unwrap_or(Value::Null);
    let location = values.remove("location").unwrap_or(Value::Null);
    // The framework records the causes as the text of a JSON list.
    let causes = match values.remove("causes") {
        Some(Value::String(text)) => serde_json::from_str(&text).unwrap_or(Value::String(text)),
        Some(other) => other,
        None => Value::Array(Vec::new()),
    };

    let mut exception = Map::new();
    exception.insert("class".into(), class);
    exception.insert("message".into(), message.into());
    exception.insert("location".into(), location);
    exception.insert("trace".into(), Value::Array(Vec::new()));
    exception.insert("causes".into(), causes);
    Value::Object(exception)
}

fn work_context<S>(ctx: &Context<'_, S>, event: &Event<'_>, context: &mut Map<String, Value>)
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    let Some(scope) = ctx.event_scope(event) else {
        return;
    };

    let mut spans = Map::new();

    for span in scope.from_root() {
        let fields = span
            .extensions()
            .get::<SpanFields>()
            .map(|fields| fields.0.clone())
            .unwrap_or_default();
        let metadata = span.metadata();

        let work = WORK_SPANS
            .iter()
            .find(|(target, name, _, _)| *target == metadata.target() && *name == metadata.name());

        let Some((_, _, object, name_field)) = work else {
            spans.insert(metadata.name().to_owned(), Value::Object(fields));
            continue;
        };

        let mut fields = fields;
        let mut work = Map::new();
        if let Some(value) = name_field.and_then(|field| fields.remove(field)) {
            work.insert("name".into(), value);
        }
        work.extend(fields);
        context.insert((*object).to_owned(), Value::Object(work));
    }

    if !spans.is_empty() {
        context.insert("spans".into(), Value::Object(spans));
    }
}

#[cfg(feature = "laravel")]
fn laravel_context(context: &mut Map<String, Value>) {
    // `laravel::context::all()` panics outside the application, so check first.
    if laravel::context::Context::current().is_some() {
        let values = laravel::context::all();
        if !values.is_empty() {
            context.insert("context".into(), Value::Object(values));
        }
    }
}

#[cfg(not(feature = "laravel"))]
const fn laravel_context(_context: &mut Map<String, Value>) {}

#[derive(Default)]
struct Fields {
    values: Map<String, Value>,
}

impl Fields {
    fn insert(&mut self, field: &Field, value: Value) {
        // `log` records forwarded by tracing-log carry their metadata as fields; it is in the line already.
        if field.name().starts_with("log.") {
            return;
        }

        self.values.insert(field.name().to_owned(), value);
    }
}

impl Visit for Fields {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(
            field,
            serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number),
        );
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.into());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.insert(
            field,
            i64::try_from(value).map_or_else(|_| value.to_string().into(), Value::from),
        );
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.insert(
            field,
            u64::try_from(value).map_or_else(|_| value.to_string().into(), Value::from),
        );
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.into());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.insert(field, value.to_string().into());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, format!("{value:?}").into());
    }
}
