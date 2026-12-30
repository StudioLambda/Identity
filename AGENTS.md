# Identity

An open source identity provider (IDP) built entirely in Rust. The goal is simplicity, minimalism and
ease of use.

**Status:** only the project skeleton exists. No protocol, storage or web framework has been chosen, so ask
before settling one.

## Principles

1. **Simple and minimal.** Fewer features, options and dependencies. Add an abstraction only when a second
   use needs it.
2. **API-first.** Every capability is in the API. The UI is only a client of it.
3. **Horizontally scalable.** Instances run side by side, so no instance may hold state that another one
   needs.
4. **Small and fast to start.** Weigh every dependency and startup step against the size of the container
   and the time to be ready.
5. **The management UI is opt-in.** Identity works fully without it. It must use
   [StudioLambda/Design](https://github.com/StudioLambda/Design) (`@studiolambda/design`), and no other
   design system.

## Layout

A Cargo workspace. Every crate lives in `crates/` and inherits its version, edition, licence and lints from
the root `Cargo.toml`.

- `crates/identity`: the server, a library plus a thin binary.

A crate that others depend on, such as a Rust client, becomes its own crate here, and never pulls in the
server's dependencies.

## Skills

- `identity-rust`: load before writing or reviewing Rust.

Skills live in `.agents/skills`, and `.claude/skills` links to them. When a decision changes a rule, update
the skill in the same change.

## Commands

- `cargo run -- serve`, with `IDENTITY_ISSUER` and `IDENTITY_MASTER_KEY` set
- `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo fmt --all`
- `cargo deny check` (install it with `cargo install cargo-deny --locked`)

Before calling work done, run `cargo fmt --all --check`, clippy and the tests, all with no findings. CI runs the
same three and `cargo deny check`, with the toolchain that `rust-toolchain.toml` pins.
