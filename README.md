# Identity

An open source identity provider (IDP) built entirely in Rust. It aims to be simple, minimal and easy
to use.

**Status:** early. It signs people in and speaks OpenID Connect to apps: the authorization code flow
with PKCE, refresh tokens, client credentials, UserInfo, revocation, introspection and logout. Apps and
users are not yet managed through an API.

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

## License

[Apache 2.0](LICENSE)
