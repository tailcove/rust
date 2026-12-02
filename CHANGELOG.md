# Changelog

## 0.1.0

- First release: a `tracing` layer that batches lines and sends them to Tailcove from a background thread.
- Secrets are masked before a line leaves the process, with the same rules as the server and the other clients.
- `TailcoveServiceProvider` for Laravel Rust (the `laravel` feature), configured from `TAILCOVE_*` variables.
