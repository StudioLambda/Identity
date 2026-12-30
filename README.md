# Identity

An open source identity provider (IDP) built entirely in Rust. It aims to be simple, minimal and easy
to use.

**Status:** just started. There is nothing to use yet.

## Goals

- **API-first.** Everything can be done through the API.
- **Scales horizontally.** Made to run as many instances side by side.
- **Small and fast to start.** A small container that is ready quickly.
- **Optional management UI.** Off unless you turn it on, and built with
  [StudioLambda/Design](https://github.com/StudioLambda/Design).

## Development

It needs a stable [Rust](https://rustup.rs) toolchain.

```sh
IDENTITY_ISSUER=http://localhost:8080 IDENTITY_MASTER_KEY=$(openssl rand -hex 32) cargo run -- serve
```

## License

[Apache 2.0](LICENSE)
