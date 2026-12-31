# Identity

An open source identity provider (IDP) built entirely in Rust. It aims to be simple, minimal and easy
to use.

**Status:** early. It signs people in and speaks OpenID Connect to apps: the authorization code flow
with PKCE, refresh tokens, client credentials, UserInfo, revocation, introspection and logout. People can add
a passkey or an authenticator app. Users, groups and apps are managed through an API.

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
cat >identity.env <<END
IDENTITY_ISSUER=http://localhost:8080
IDENTITY_MASTER_KEY=$(openssl rand -hex 32)
IDENTITY_BOOTSTRAP_EMAIL=you@example.com
END

docker run --rm --read-only -v identity:/data -p 8080:8080 --env-file identity.env \
  ghcr.io/studiolambda/identity
```

The log has a link that sets the password of the first administrator. Open it, and sign in at
`http://localhost:8080/login`. Keep `identity.env`: the data in the volume needs the same master key at every start.

[`deploy/kubernetes/identity.yaml`](deploy/kubernetes/identity.yaml) runs a cluster of
three as a StatefulSet.

Each [release](https://github.com/StudioLambda/Identity/releases) has its changelog, and its images for x86-64 and arm64.
They are signed by the workflow that built them, which [cosign](https://github.com/sigstore/cosign) can check:

```sh
cosign verify ghcr.io/studiolambda/identity:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/StudioLambda/Identity/.github/workflows/release.yml@refs/heads/main
```

To build one yourself, run `docker build -t identity .`

## Running it for others

- [Deployment](docs/deployment.md): one instance, three machines, Kubernetes, the proxy, updates and failures.
- [Configuration](docs/configuration.md): every setting.
- [Backups and recovery](docs/backup.md): what is taken every night, and how to bring a cluster back.
- [Security](docs/security.md): what Identity protects against, and what it does not.
- [Load test](load/README.md): what one instance and three can take.

## Management API

Everything can be managed over `/api/v1`. The contract is [`api/openapi.yaml`](api/openapi.yaml), and every instance
serves it at `/api/v1/openapi.json`.

A Rust app can use the client in [`crates/identity-client`](crates/identity-client/src/lib.rs). It is not on crates.io, so
add it with `cargo add --git https://github.com/StudioLambda/Identity studiolambda-identity-client`. Register a client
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
