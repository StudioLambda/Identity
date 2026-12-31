---
name: identity-rust
description: >
  Identity's Rust code style: builders, errors, naming, ownership, layout, functional style,
  docs and tests. Use when writing, changing or reviewing Rust code
  in this repository.
---

# Identity Rust rules

These are Identity's choices on top of idiomatic Rust. rustfmt (default settings) and
the lints in the workspace `Cargo.toml` (`[workspace.lints]`, plus `clippy.toml`),
which every crate inherits with `[lints] workspace = true`,
enforce formatting and most mechanical rules, so they are not repeated here.
Fix a lint rather than silencing it; when an exception is justified, use
`#[expect(lint, reason = "...")]` on the smallest item.

Simple and fast wins: reach for a cleverer design only when a concrete need
justifies it, and say what the need is.

## Size

Check these before reporting a change; no lint enforces them exactly.

- **Complexity:** 10 or less per function, ideally under 8. Count one for the
  function plus each `if`, `match` arm beyond the first, loop, `&&` and `||`.
  A flat mapping `match`, whose arms only return values, counts as one.
- **Wiring several optional parts:** one method per part, each opening with a
  guard clause for the absent case, so the top-level function reads as plain
  sequential calls.
- **File size:** a file holds one idea, and up to about 800 lines of code
  (not docs, comments or blank lines) is fine when it does. Past that, or when
  a file holds two ideas, split along the idea: a part a reader could name and
  use alone (`select.rs`, `invariants.rs`, `diagnose.rs`). Never split by kind
  of code (types here, errors there, the flow in a third file): a module's
  types, flow and `Error` stay together.
- **When to extract:** extract a step the caller reads as one action (a
  validation, a lookup with its error mapping, a rendering pass). Keep a branch
  inline when moving it would only create a single-use wrapper.
- **Safety steps** (checks that must pass before an action) stay in order,
  each with its comment.

## Construction

Every type with two or more optional settings is built through a **consuming
builder**:

```rust
let server = server::Server::builder(address)
    .request_timeout(timeout)
    .tls(tls::Settings::default())
    .build()?;
```

- `Thing::builder(required...)` takes the required inputs positionally: values
  the caller already has first, then settings with no safe default. The builder
  type is `<module>::Builder` (or a distinct role name like `RouteBuilder`).
- Setters are `#[must_use] fn setting(mut self, value: T) -> Self` (so are
  `with_<setting>` methods). A later call replaces
  the earlier one; list settings append one item per call (`.route(a)`).
- Calling a setter turns its feature on, and not calling it leaves it off. A
  feature with no settings takes `feature(enabled: bool)`. Names are positive:
  `tls(..)`, `compression(true)`.
- `build()` validates everything at once and returns `Result<Thing, Error>`,
  naming the offending setting in the error. A builder that cannot fail returns
  `Thing`. Builders do no I/O; I/O lives in methods on the built value.
- Types with at most one optional setting, and functions, use plain
  constructors: `Address::new(host, port)`. The one
  optional setting is a chained `with_<setting>` method on the value, never an
  `Option` argument; for a list it appends one item per call:

  ```rust
  let error = Error::new(ErrorKind::User, message).with_source(source);
  ```

## Naming

- No stutter: `config::Builder`, `server::Error`, never `config::ConfigBuilder`.
- Closure parameters and locals carry their role: `|service|`, `manifest`,
  `address`, never single letters or `builder`.
- Standard Rust casing (`Url`, `HttpClient`, `TtlSeconds`), American spelling
  (`canceled`).
- Wire enums (JSON, TOML) use `#[serde(rename_all = "snake_case")]`
  and keep variant names stable: renaming one changes the wire format.

## Ownership and types

- Take `&str` / `&[T]` / `&Path` when a function only reads. Constructors and
  setters that store a string take `impl Into<String>` (`impl Into<PathBuf>`
  for paths), so call sites pass literals without `.into()` or `.to_owned()`.
  Other stored values take the owned type (`Vec<T>`). Return owned values.
- Structs own their data. Clone rather than add a lifetime parameter, unless a
  measured cost justifies it.
- Concrete types first. Add a trait when a second real implementation exists.
  Generics in arguments are `impl Trait`; use `dyn Trait` only to store one.
  If testing starts to need a trait or fake, ask before adding it.
- `async fn` only for I/O or waiting. Everything else stays synchronous.
- No global state. State shared across one run (a cache, a client)
  is a value created once and passed by reference to every step that needs it.
- **Named over positional.** Return and pass values with names a reader can
  see: a small struct with named fields, or an existing domain type, never a
  tuple of same-typed values (`(&str, &str, &str)`) whose meaning lives in the
  callee. A pair is fine only when the type says it all (`(Vec<Line>, bool)` is
  not: return `Tail { lines, truncated }`). The same goes for strings: a value
  with a fixed set of meanings is an enum, and a repeated literal is a named
  constant.

## Modules

- `foo.rs` plus a `foo/` directory for children. `mod.rs` appears only in
  `tests/common/mod.rs`, where Cargo requires it.
- **No tiny files.** A file under about 150 lines merges into its closest
  neighbour unless it is a real seam (its own idea, used from several places).
- **No near-duplicate names.** Two modules whose names a reader could confuse
  (`env` and `environment`) merge or get names that say how they differ.
- Items are `pub` only when the binary or the tests need them; other helpers are
  private or `pub(crate)`. No preludes, no glob imports or re-exports.

## Imports

rustfmt on stable cannot group imports, so these are review rules.

- **Three groups**, separated by a blank line and sorted in plain ASCII order
  within: `std`, then external crates, then
  `crate`/`super`. `mod` declarations come after the groups.
- **One line per `use`.** A `use` never wraps; when an item list would wrap,
  import the module instead.
- **Import modules and qualify at the call site** (`config::Settings`,
  `server::DEFAULT_PORT`), so the reader sees where each name comes from. Import
  an item by name only for traits whose methods you call (`StreamExt`, `Read`),
  the current module's own `Error`/`Result`, or a type used so often that the
  prefix is noise. Derive macros are qualified too (`#[derive(serde::Serialize)]`)
  unless the trait's methods are called.
- **No `as` renames**: reach a clashing name through its module
  (`serde_json::Error`).

```rust
use std::collections::HashMap;
use std::io::Read;

use futures_util::StreamExt;
use serde_json::Value;

use crate::config;
use crate::server::{self, Error};
```

## Errors

- Each module that can fail has one `Error` enum built with
  `thiserror`. Variants name the operation; their data lives in a named struct
  (see [Layout](#layout)), so the enum stays a flat list:
  `#[error(transparent)] Read(#[from] ReadError)`, where `ReadError` carries
  `path` and `source` and its own `#[error("reading {path}")]`.
  Never use `anyhow`.
- Propagate with `?`. `unwrap`/`expect` appear only in tests and doctests, or
  on an invariant with a comment proving it holds.
- Every discarded result is `let _ = ...;` with a comment saying why.

## Style

- Guard clauses and early returns: `let ... else`, `?`, no `else` after
  `return`.
- Prefer the functional style: iterator chains and combinators (`map`,
  `filter_map`, `and_then`, `ok_or_else`, `then_some`, `map_or_else`,
  `unwrap_or_default`)
  over loops, flags and nested `match`. Use a `for` loop when the work is side
  effects or needs shared mutable state, or when a chain stops reading as one
  pipeline.
- `match` shines as a whole function body: a small function that returns one
  `match` is a good shape.
- Each step reads as one flat line. When a condition needs several
  unwrapping steps, name the step instead of stacking them: a helper that
  returns `Option` (e.g. `Settings::read(path)`: read and parse, `None` when
  absent), then one `if let` / `let ... else` guard per step. Same for
  repeated "do X, then the same X on a fallback": one helper, called twice.
  This rules out `let` chains (`if let Some(a) = x && let Some(b) = f(a)?`),
  nested `if let` pyramids, and `.map(f).transpose()?.flatten()` soup.
- Prefer std helpers (`split_once`, `strip_prefix`, `retain`, `entry`) over
  hand-written loops and single-use helpers.

## Layout

rustfmt owns horizontal formatting; vertical spacing and nesting are ours.

- **Paragraphs.** A function body reads as paragraphs separated by one blank
  line. A run of plain `let` bindings that prepare one step stays together.
  Every block statement (`if`, `if let`, `match`, `for`, `while`, `loop`)
  stands alone with a blank line before and after it, and the final
  expression or `return` gets a blank line before it. Any statement that
  spans several lines (a multi-line `let`, a wrapped method chain or macro
  call) also stands alone between blank lines; only single-line `let`s group:

  ```rust
  let arguments = Arguments::parse();
  let result = run(&arguments);
  let rendered = render::render(&result);

  if let Some(text) = rendered.stdout {
      println!("{text}");
  }

  if let Some(text) = rendered.stderr {
      eprintln!("{text}");
  }

  std::process::exit(rendered.exit_code);
  ```

- **Members.** Struct fields, enum variants and items in an `impl` block are
  separated by a blank line, each with its doc comment directly above it.
- **Flat enums.** Variants are unit or single-value tuple variants. A variant
  that carries several values wraps one named struct, declared and documented
  on its own: `Read(ReadError)`, not `Read { path: PathBuf, source: io::Error }`.
- **No nested calls.** An argument is a name, a literal or one short call.
  When rustfmt would break a call across lines because its arguments are
  calls, bind those values to named locals first, so each line does one thing:

  ```rust
  let message = format!("`{name}` is not a known setting");
  let error = Error::new(ErrorKind::User, message);

  Err(error.with_source(source))
  ```

- Aim for code that reads top to bottom like prose: short lines, one idea per
  line, names that make comments about *what* unnecessary.

## Docs

Documentation is for a reader who has never seen the code. Each comment adds
what the name and signature cannot say: purpose, meaning, units, defaults,
invariants, and how the item fits the flow. A comment that restates the name
(`/// The name.`) is noise; write what the value is for and where it comes
from instead.

- Every item gets a `///` doc comment, private ones included: functions,
  types, fields, variants, constants and every `impl` block (what the block
  provides and when to use it). Modules get `//!` describing their role in
  Identity and how their parts fit together.
- The first line is a third-person summary sentence ("Returns the address
  the server listens on."). The following paragraphs cover behavior, inputs,
  ownership and edge cases. Functions that return `Result` have an `# Errors`
  section naming each failure; functions that can panic have `# Panics`.
- In `api/`, a handler with `#[utoipa::path]` and a type with `utoipa::ToSchema` are the contract
  of the management API, so their documentation is for the people who call it. That of a handler
  starts with a short imperative without a full stop ("List the users"), then says what the caller
  has to know. What only concerns the code is a `//` comment.
- Every `pub` item carries an `# Examples` section with a doctest that runs. In
  `identity-client` the builders and the crate itself do, and a call that needs a server is
  `no_run`: its other items are fields and one-line calls.
  Private items need no examples.
- Inline `//` comments explain why: the constraint, the trade-off, the
  invariant a step protects. Code says what.

## Store

The embedded store is Hiqlite: SQLite in every instance, replicated with Raft. There is no
storage trait and no repository layer. A module keeps its queries next to its types and
runs them on `store.client()`.

- **SQL goes through `sql!`** (`hiqlite::macros::sql`), which prepares the statement against
  `crates/identity/migrations/` at compile time. `sql_map!` also checks the columns against
  the mapped type, and `sql_batch!` checks every statement of a transaction. Only SQL that
  is built at run time, and DDL in tests, is a plain string.
- **Parameters are `?1`, `?2`**, never `$1`. SQLite treats `$1` as a name and numbers it by
  where it first appears, so `SET a = $2 WHERE id = $1` binds the two the wrong way round.
- **A writing statement never calls `now()` or `random()`**, or any other function whose
  result differs between instances: every instance replays the statement. The instance that
  takes the request binds its clock and its random values as parameters.
- **Time is a parameter.** Times are Unix seconds. A function whose result depends on the
  time takes `now: i64`, and its caller reads `store::now()` once. Tests pass their own
  time, so none waits for a delay to pass.
- **Secrets go through `secret`.** No other module calls a hash, a cipher or the random
  source for a secret: a bearer value is a `secret::Token`, stored as its `secret::Digest`,
  and what must be read back is sealed with `secret::seal` under a context that names its
  row.
- **A transaction is a batch** (`client.txn([...])`): several statements in one log entry,
  with no read in between. Each statement carries its own condition, such as
  `WHERE used_at IS NULL` or `WHERE changes() = 1` after the statement it depends on.
- **Single use is one statement**: `UPDATE ... SET used_at = ?1 WHERE used_at IS NULL
  RETURNING ...`. The leader applies statements one at a time, so exactly one request wins.
- **Reads are local** and can trail the leader by a few milliseconds. A read that finds no
  row for a credential it was just handed (a code, a token, a session id) is repeated with
  `query_consistent` before it answers no. Nothing else uses a consistent read.
- **Migrations** are `migrations/<n>_<name>.sql`, forward only and never edited once merged.
  Each one must work while the previous release still runs. Tables are `STRICT`, times are
  Unix seconds, and ids are UUID version 7 as text.

## Tests

- Black-box only: tests use the crate's public API or run the binary. They are
  `tests/suite/<area>.rs` or `tests/unit/<area>.rs`, with helpers in
  `tests/common/mod.rs`. Doctests count. No `#[cfg(test)]` modules. The helpers file opens with one
  `#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, reason = "...")]`:
  each test program uses only part of it, and helpers panic to fail the test. A
  test file that needs a helper uses it through `common`, never a local copy. A
  helper that unwraps belongs there too: clippy's `unwrap_used` applies to
  helpers in test files.
- **Fast.** Speed is a design goal of every test: each does the least work
  that proves its scenario. Reach the logic through pure functions whenever
  no external service is needed. Share expensive fixtures (one database for
  the whole suite) instead of recreating them per test.
  Never sleep a fixed time: poll on a short interval with a deadline.
- **Three programs, no more.** Every program links the whole server, and Cargo runs one after
  the other, so a new file in `tests/` itself costs seconds in every run. A new test file goes in
  a folder and is declared in its `main.rs`; `unit::layout` fails when it is not.
  - `tests/suite`: whatever needs a store. The file lists its tests with `crate::harness![...]`,
    and `main.rs` adds its `cases()`. Each test is an `async fn(app: common::App)`: the program
    opens one migrated store, runs every test of every file at once against it, then closes it.
  - `tests/unit`: whatever needs no store, with `#[test]` and `#[tokio::test]`.
  - `tests/ready.rs`: only what measures speed, because it needs the processor to itself. Nowhere
    else may a test fail because the machine is slow: a deadline is generous, never a target.
- **One shared store.** A test names what it creates with `common::unique()` and never counts,
  lists or expects rows it did not create. A lifetime is a setting, so a test that needs something
  expired asks `app.router_with(..)` for zero. Only a test that depends on every row there is, or
  that restarts its store, opens its own with `App::private()` or in a `common::TempDir`.
- **Clusters.** A cluster takes six seconds to start, so use one only for what a single node cannot
  show. The tests in `suite/cluster.rs` are split into groups that run at once, each on its own
  cluster, and the tests of a group take turns in any order. Add a test to the quickest group, and
  start a new group when a test destroys its cluster or makes its group the slowest of all.
- **Parallel.** Every test runs concurrently with every other: no global
  locks, no fixed names, ports or paths, no shared mutable state. Each test
  owns uniquely named resources (temp directories, names carrying a unique
  suffix), so tests never see each other's data. A port comes from
  `common::free_port()`, because one the system picked can be taken again before it is bound.
- **Clean up.** Each test removes what it created, on failure too (a guard
  that cleans up on drop). A shared fixture is created once and torn down
  once, by the harness, after every test has run.
- Assertions use the standard library: `assert!`, `assert_eq!`,
  `assert!(matches!(..))`. A test crate is welcome when it makes tests
  significantly faster or removes a lot of code (`libtest-mimic` for a
  harness with shared setup and teardown).
- One `#[test]` per scenario, named for it: `address_rejects_missing_port`.
  A loop is fine when every input expects the same outcome under a name that
  says what they share (`address_accepts_valid_hosts`); inputs with different
  expectations get separate tests.
