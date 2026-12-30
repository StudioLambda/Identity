# Identity

An open source identity provider (IDP) built entirely in Rust. It aims to be simple, minimal and easy
to use.

**Status:** early. It signs people in and speaks OpenID Connect to apps: the authorization code flow
with PKCE, refresh tokens, client credentials, UserInfo, revocation, introspection and logout. Users, groups
and apps are managed through an API.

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

Set `IDENTITY_BOOTSTRAP_EMAIL` at the first start to get the first administrator. The log
then carries a link that sets their password. It works once, for seven days.

The management console is opt-in. The image tagged `<version>-console` has it inside the same binary, and
`IDENTITY_CONSOLE=true` turns it on at `/console/`. From source, run `npm ci && npm run build` in `ui/` and
then `cargo run --features identity/console -- serve`. The plain image has no trace of it.

The setting also registers `identity-console`, the client the console signs in with. So the plain image works
with a console served as static files: put `ui/console/dist/client` at `/console/` of the same address.

To work on the console, run Identity with `IDENTITY_ISSUER=http://localhost:5173`, and
then `npm ci && npm run dev` in `ui/`, with Node 26. It opens at `http://localhost:5173/console/`.

## Container

The image is one static binary on an empty file system. It runs as a non-root user, needs
one volume at `/data`, and works with a read-only root file system.

```sh
docker build -t identity .
docker run --read-only -v identity:/data -p 8080:8080 \
  -e IDENTITY_ISSUER=http://localhost:8080 \
  -e IDENTITY_MASTER_KEY=$(openssl rand -hex 32) \
  identity
```

[`deploy/kubernetes/identity.yaml`](deploy/kubernetes/identity.yaml) runs a cluster of
three as a StatefulSet.

### Behind a proxy

Identity listens on plain HTTP, so a proxy in front of it terminates TLS. Set
`IDENTITY_TRUSTED_PROXIES` to the networks of that proxy, such as `10.0.0.0/8`. Without it every
request seems to come from the proxy, and all users share one request limit.

One address may send 600 requests a minute to the login page, the token endpoint and the API.
`IDENTITY_ADDRESS_REQUEST_LIMIT` changes that, and `0` turns it off. Each instance counts on its own, so
with three instances an address can reach three times the setting.

### Applications in the browser

An application that runs in the browser may read the answers of the token endpoint, UserInfo and the API when
its origin is the one of a redirect address of a registered client. Name any other origin in
`IDENTITY_CORS_ORIGINS`, separated by commas.

### Backups

Each instance backs its store up every night, and can send an encrypted copy to an S3 bucket.
[Backups and recovery](docs/backup.md) has the settings and the steps to bring a cluster back.

## Management API

Everything can be managed over `/api/v1`. The contract is [`api/openapi.yaml`](api/openapi.yaml), and every instance
serves it at `/api/v1/openapi.json`.

A Rust app can use the client in [`crates/identity-client`](crates/identity-client/src/lib.rs). Register a client
for the grant `client_credentials` with the scope `identity:manage`, and give it the id and the secret:

```rust
let identity = Client::builder("https://id.example.com")
    .credentials("provisioning", secret)
    .build()?;

let ada = identity.users().create(&users::Create::new("ada@example.com")).await?;
let invite = identity.users().link(&ada.id, users::Purpose::Invite).await?;
```

Registering that client takes the API too, so set `IDENTITY_BOOTSTRAP_CLIENT_SECRET` at the first start to get the
first one: `identity-bootstrap`, with that secret, which has at least 32 characters. It may do everything. Use it to
register clients of your own, then remove the setting and delete it.

### Audit log

`/api/v1/events` tells who signed in, who failed to, and who changed what. Events are kept for 90 days.
`IDENTITY_EVENT_RETENTION` changes that, in seconds, and `0` keeps them for good. Every instance holds all of
them.

### Metrics

`GET /metrics` has the counts of one instance as Prometheus text: requests and their duration by route,
logins by outcome, tokens by grant, the password hashes that run now, and whether the instance leads the
cluster and is ready. No label names a user, a client or an address. It asks for no credentials, so keep it
on the private network: the proxy should not pass `/metrics` on.

## License

[Apache 2.0](LICENSE)
