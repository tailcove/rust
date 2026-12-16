# Tailcove for Rust

## Introduction

`tailcove` is a `tracing` layer that sends your Rust app's logs to Tailcove. It batches lines and sends them from its own thread, so it needs no async runtime and works the same in Axum, Actix, a CLI or a worker. In a Laravel Rust app, it's one service provider and `TAILCOVE_TOKEN` in `.env`.

## Installation

```bash
cargo add tailcove

# in a Laravel Rust app
cargo add tailcove --features laravel
```

Requires Rust 1.88 or newer.

## Official documentation

Setup, options and examples for Tailcove for Rust are in the [Tailcove documentation](https://tailcove.dev/docs/sending-logs/rust).

## Contributing

Thank you for considering contributing to Tailcove for Rust! Please read the [contribution guide](https://github.com/tailcove/.github/blob/main/CONTRIBUTING.md) before you open a pull request.

## Code of conduct

To keep the Tailcove community welcoming to everyone, please review and follow the [Code of Conduct](https://github.com/tailcove/.github/blob/main/CODE_OF_CONDUCT.md).

## Security vulnerabilities

Please review [our security policy](https://github.com/tailcove/.github/blob/main/SECURITY.md) on how to report a security vulnerability. Don't open a public issue for one.

## License

Tailcove for Rust is open-source software licensed under the [MIT license](https://github.com/tailcove/rust/blob/main/LICENSE).
