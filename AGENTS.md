# Identity

An open source identity provider (IDP) built entirely in Rust. The goal is simplicity, minimalism and
ease of use.

**Status:** an instance is a working OpenID Connect provider: settings, the embedded store,
the HTTP server, the container image, key storage and rotation, JWKS, discovery, token signing, users and
groups, passwords, sessions, the login page, one-time links, the first administrator, clients, the
authorization code flow with PKCE, refresh tokens, client credentials, consent, UserInfo, revocation,
introspection, logout, the cleanup of expired rows, scheduled key rotation, a master key that can be changed, a second factor at login (TOTP and
recovery codes), passkeys, limits on failed logins and on requests per address, a brand (a primary color and a logo), clients that are limited to
some groups, tokens for your own APIs, attributes of users, logins on devices without a browser, clients that nobody registered, email over SMTP for links and forgotten passwords, open sign-up, logins with other providers (Google, GitHub or any with OpenID Connect), back-channel logout, and webhooks. The management API covers users, groups,
clients, APIs, attributes, keys, the brand, who can sign up, the providers, the webhooks, the audit log and a user's own account, and has a Rust client. The opt-in console is a client of that API. The [implementation plan](https://claude.ai/artifact/FMWkm3AE839tUh2tbw5Ng7) has the design, and
the GitHub milestones have the order of the work.

## Principles

1. **Simple and minimal.** Fewer features, options and dependencies. Add an abstraction only when a second
   use needs it.
2. **API-first.** Every capability is in the API. The UI is only a client of it.
3. **Horizontally scalable.** Instances run side by side as one cluster. Every instance holds the whole
   state in its embedded store, and no instance holds state that only it has: what is in memory can be rebuilt
   from the store, and a stale copy of it is safe.
4. **Small and fast to start.** Weigh every dependency and startup step against the size of the container
   and the time to be ready.
5. **The management UI is opt-in.** Identity works fully without it. It must use
   [StudioLambda/Design](https://github.com/StudioLambda/Design) (`@studiolambda/design`), and no other
   design system.

## Decisions

Erik confirmed the first seven. The rest are the plan's recommendations, taken because they are easy to change:
say so to change one.

| Question          | Choice                                                    | Why                                                                           |
| ----------------- | --------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Protocol          | OpenID Connect on OAuth 2.1, no SAML                      | What current apps and libraries speak. SAML doubles the attack surface        |
| Storage           | Hiqlite: SQLite in every instance, replicated with Raft   | One binary to deploy and no external database. Instances are stateful         |
| Web framework     | axum on tokio                                             | Small, no macros, the most used                                               |
| Login pages       | Built into the binary, always on                          | A provider that cannot log anyone in is not usable alone                      |
| Login page script | React and Design in the browser, only from our own origin | One component library for every page. Erik chose it over server templates     |
| Tenancy           | One issuer per deployment, no realms                      | Simpler everywhere. Realms later would be a migration of every table          |
| Repository layout | A Cargo workspace                                         | A Rust client must not pull in the server's dependencies                      |
| Pull requests     | Opened and merged without review                          | Erik asked for it                                                             |
| Database access   | Hiqlite's `sql!` macros                                   | SQL errors at compile time, with nothing added to the tree                    |
| Signing algorithm | ES256 by default, RS256 for each client that asks         | Small keys and fast signing. RS256 is what the specification requires of all  |
| Crypto libraries  | RustCrypto for tokens, ring only for TLS between instances | The smaller build                                                             |
| Console sign-in   | A public client in the browser, with PKCE                 | Keeps the console a pure API client                                           |
| Console packaging | A `-console` image built with a Cargo feature             | The default image stays free of it                                            |
| Second factor     | TOTP in 1.0, passkeys in 1.1                              | TOTP is small and needs no hardware                                           |
| Administrators    | A second factor to manage, on by default                  | They can change everything. `IDENTITY_ADMIN_SECOND_FACTOR=false` turns it off |
| Crates            | Never on crates.io: `publish = false` in every crate      | Erik decided it. Identity ships as a container image                          |
| Email             | Optional, over SMTP. Without it, the API returns the links | No outbound dependency for whoever does not want one                          |
| Sign-up           | By invitation, until an administrator or a setting opens it | Each company decides. It needs email, which proves the address                |
| Other providers   | Added by an administrator, closed until they open them    | GitHub is the only one with code of its own. Who may get in is their decision |
| Migrations        | At start, through the Raft log, once for the cluster      | An embedded store has no database for a separate command to connect to        |
| TLS               | Terminated by the proxy. Identity listens on plain HTTP   | Fewer dependencies and a smaller image                                        |
| HTTP client       | reqwest with rustls and ring, in the Rust client only     | The most used, and ring is already built. aws-lc would be a second one        |
| Settings          | Variables, or one TOML file with the same names           | One list of settings. A variable wins, so secrets can stay out of the file    |
| Brand             | Fixed when it is in the settings, else in the console     | Simple either way. Fixing it keeps a stolen administrator from changing it   |
| OpenAPI           | Made from the handlers with utoipa, served with a setting | Erik chose it over a file to keep up. Three small crates                      |

Defaults with no specification behind them, free to change: access tokens of 5 minutes, codes of 60 seconds,
sessions of 14 days that end after 1 idle day, key rotation every 90 days, the `/oauth` and `/api/v1` paths,
and the scope names `identity:manage` and `identity:account`.

## Layout

A Cargo workspace. Every crate lives in `crates/` and inherits its version, edition, licence and lints from
the root `Cargo.toml`.

- `crates/identity`: the server, a library plus a thin binary.
- `ui`: an npm workspace on Node 26, with the toolchain of Design. Its TypeScript follows the `code-style`,
  `react-components` and `testing` skills of the [Design repository](https://github.com/StudioLambda/Design).
- `ui/console`: the management console, a static site. Its pages are made of Design components alone, with no
  `className`, `style` or CSS of their own. What a component cannot do is a prop to add in Design.
- Motion: the console moves with `<ViewTransition>`. The address changes at once in the navigation, and the page
  before stays until the next one has its data. In the public pages, a CSS animation pops the box into place.
- A page of one person or thing in the console is a `ProfileLayout`: who it is on a card, and what belongs to it in a
  `Panel` each. What is done rarely, or cannot be undone, is in its `More` menu, behind a dialog.
- People without a picture have their initials, from the `Avatar` of Design. Pictures are milestone M9.
- `ui/login`: the public pages, a React app of Design components in the browser. The server answers with a
  document that holds the name and the data of the page as JSON, see `page::show`, and the forms post back to it, so
  every check stays in Rust. The props of a page are the fields of its struct. `crates/identity/build.rs`
  has npm build them into `ui/login/dist` whenever their source changed, and the console with its feature, and the
  server puts them in its binary. With `IDENTITY_PAGES_BUILT` set it takes the built files as they are, as the
  `Dockerfile` does.
- Nothing generated is committed, and we write no JavaScript, only Rust and TypeScript. The `Dockerfile` and CI build
  the frontend, so a pull request never has a local build to keep up. The scripts of
  the `impeccable` skill are the only exception, because they are not ours.

- The contract of the management API is made from the handlers: `#[utoipa::path]`, and the documentation of a
  handler and of the fields it reads and answers. `api/contract.rs` adds what they share, and the server serves it
  when `IDENTITY_OPENAPI` is `true`. In `ui`, `npm run typecheck` and `npm run dev` have Cargo write it, check it, and
  write the types of the console from it. Those are never committed.

- The brand is one CSS variable, `--λ-color-primary` of Design, and one logo. `brand.rs` serves both to the public
  pages as `/assets/brand.css`, which nobody caches, and the console reads them from the API. So a change is on every page
  at once. Design derives the readable colors from it: never add a second color here.
- A new setting is a constant in `config.rs`, in its list `NAMES`, and the settings file has it with that.

- A column that holds a sealed value has `sealed` in its name and is in `reseal::COLUMNS`, or changing the master key would
  lose it. A test compares the two.

- An account at a provider is a row of `connections`, known by its subject and never by its address. `connection.rs` alone
  decides whose user it is. `federation.rs` talks to the provider, and `login/federated.rs` has the pages.

- Who may use a client is decided by `client::admits` alone, in the authorization, token and introspection endpoints. A new
  way to get tokens for a person calls it too. A field of a change that can also be removed is a `change::Field`.

- A client that requires a second factor is held to it in `authorize.rs` and in `Login::load` of `exchange.rs`, for every way
  a person gets tokens. `factor.rs` has the pages where they give one, or add the first.

- An API of the deployment and its scopes are in `resource.rs`, and `docs/apis.md` says how they behave. An access token is for
  one audience: an API, or Identity itself. `resource::resolve` alone picks it, in every grant, and
  `user::allowed_scopes` alone says which scopes a person gets.

- A login on a device without a browser is in `device.rs`, its page in `device/page.rs` and its grant in
  `exchange/device.rs`. Waiting never writes to the store. The session it opens has a `client_id`, and no browser ever holds it.

- A client that nobody registered is in `document.rs`: its id is the address of its document, and it is a row of `clients` that the
  authorization endpoint writes. The view `known_clients` alone says which scopes it has, so read clients from the view.
  `document::is_accepted` says whether the settings still take it.

- What the deployment keeps about users besides the columns of `users` is in `attribute.rs`. `attribute::released` alone says
  which values a scope gives an app. The scope of an attribute, of an API and a built-in one never share a name.

- `crates/identity/src/api.rs`: what every API handler shares. A handler takes `Administrator` or `Person` as
  an argument to be allowed in, reads its body with `Body` and answers errors with `Problem`. One file in `api/`
  holds the routes of one resource.

- Every call to another server that has to arrive goes through `deliver.rs`: a row of `deliveries`, written in the transaction
  of what it is about, and made by the instance that leads. A new kind of call is a `deliver::Kind`. Whatever ends a session only
  deletes its row: a trigger queues the calls. Whatever gives a client a login in a session writes `session_clients`.

- `webhook.rs` has the servers that hear of events. `event::record` queues the calls in the transaction of the event, so a new
  kind of event is told on its own. It is added to `event::Kind::ALL`, the documentation in `api/events.rs` and
  `ui/console/src/events/kinds.ts`, and a test fails when the last two differ.

- `conformance/`: runs the OpenID conformance suite against the server. Its README has the result and the
  reason for each accepted warning.

- `docs/`: the guides for whoever runs Identity. Every setting of `config.rs` has a row in `docs/configuration.md`
  or `docs/backup.md`, and a test fails without one.

- `load/`: the load test, with its results and what was decided from them.

- `crates/identity-client`: the Rust client of the management API, one file for each resource. Its package is
  `studiolambda-identity-client`, and its library is
  `identity_client`. A new operation in the contract needs a method here: `tests/suite/rust_client.rs` of the server
  fails without one.

Paths in the issues are relative to `crates/identity`, except `ui/`, which sits at the root.

A crate that others depend on becomes its own crate here, and never pulls in the server's dependencies.

## Skills

- `identity-rust`: load before writing or reviewing Rust.
- `impeccable`: load before shaping, polishing or reviewing a page. It comes from
  [pbakaus/impeccable](https://github.com/pbakaus/impeccable), `skills-lock.json` says which commit, and it is
  never edited here. The rules of Design win over it, and its hook is not installed.

Skills live in `.agents/skills`, and `.claude/skills` links to them. When a decision changes a rule, update
the skill in the same change.

## Tests

The whole suite takes about 25 seconds, and has to stay that way. The tests are three programs: `tests/suite`
for what needs a store, `tests/unit` for what does not, and `tests/ready.rs` for what measures speed. Never add
another program: put a new file in one of the two folders. Every test runs at once with every other on one
shared store, so it owns what it creates, never waits a fixed time and never depends on another test. The Tests
section of `identity-rust` has the rules. When a test makes the suite slower, make it faster or say why in the
pull request.

## Commands

Cargo builds the pages, so it needs Node 26 too.

- `cargo run -- serve`, with `IDENTITY_ISSUER` and `IDENTITY_MASTER_KEY` set
- `cargo test --workspace`, or `cargo test -p identity --test suite consent::` for one file of the suite
- `cargo test -p identity --features console --test suite console::`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo fmt --all`
- In `ui`: `npm run dev`, `format:check`, `lint`, `typecheck`, `test`, and `build`. For `dev`, run Identity
  with `IDENTITY_ISSUER=http://localhost:5173`, since Vite passes its routes on.
- `cargo deny check` (install it with `cargo install cargo-deny --locked`)

Before calling work done, run `cargo fmt --all --check`, clippy and the tests, all with no findings. CI runs the
same three and `cargo deny check`, with the toolchain that `rust-toolchain.toml` pins.

## Releases

`.github/workflows/release.yml` is started by hand on `main`. git-cliff picks the version from the commits, every check
of CI runs, and then it publishes both images to GitHub's registry, signed, and a GitHub release with the changelog.
Without its `publish` box it is a dry run. Never write a version or a changelog by hand. Only Erik decides to publish.
