# syntax=docker/dockerfile:1

# The Identity image: one static binary on an empty file system. The target `console` is the
# same image with the management console inside the binary.
#
# The build stage always runs on the machine's own architecture and cross-compiles to the
# target one, so an arm64 image needs no emulation. `xx` supplies the C cross toolchain
# that the bundled SQLite and ring need.

FROM --platform=$BUILDPLATFORM tonistiigi/xx:1.6.1 AS xx

FROM --platform=$BUILDPLATFORM rust:1.100.1-alpine AS toolchain

COPY --from=xx / /

RUN apk add --no-cache clang lld

ARG TARGETPLATFORM

RUN xx-apk add --no-cache musl-dev gcc

WORKDIR /src

# The dependencies are compiled in a layer of their own, from the manifests and empty
# sources, so that a change to our code does not compile them again. A new crate needs its
# line here.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/identity/Cargo.toml crates/identity/
COPY crates/identity-client/Cargo.toml crates/identity-client/

RUN mkdir -p crates/identity/src crates/identity/tests/suite crates/identity-client/src \
    && echo 'fn main() {}' | tee crates/identity/src/main.rs crates/identity/tests/suite/main.rs \
    && touch crates/identity/src/lib.rs crates/identity-client/src/lib.rs \
    && xx-cargo build --release --locked --bin identity

# Compiles our own code to /identity, with the arguments it gets. Both images use it.
#
# Cargo compares times, and the sources can be older than the empty ones they replace. The
# pages come from the stage with Node, so Cargo does not build them here.
#
# The data directory is made here because `scratch` has no `mkdir`. A new volume mounted
# on it takes its owner, so the non-root user can write to it.
COPY --chmod=755 <<'SCRIPT' /compile
#!/bin/sh
set -eu
touch crates/identity/src/lib.rs crates/identity/src/main.rs
export IDENTITY_PAGES_BUILT=true
xx-cargo build --release --locked --bin identity "$@"
cp "target/$(xx-cargo --print-target-triple)/release/identity" /identity
xx-verify --static /identity
mkdir /data
SCRIPT

# The pages and the console are static files, the same for every architecture.
FROM --platform=$BUILDPLATFORM node:26-alpine AS ui

WORKDIR /ui

COPY ui/package.json ui/package-lock.json ./
COPY ui/contract/package.json contract/
COPY ui/console/package.json console/
COPY ui/login/package.json login/

RUN --mount=type=cache,target=/root/.npm npm ci --workspace login --workspace console

COPY ui ./

RUN npm run build --workspace login

FROM ui AS ui-console

RUN npm run build --workspace console

FROM toolchain AS build

COPY api api
COPY crates crates
COPY --from=ui /ui/login/dist ui/login/dist

RUN /compile

FROM toolchain AS build-console

COPY api api
COPY crates crates
COPY --from=ui /ui/login/dist ui/login/dist
COPY --from=ui-console /ui/console/dist/client ui/console/dist/client

RUN /compile --features identity/console

FROM scratch AS runtime

# The certificate authorities that a bucket for backups is verified against. Nothing else
# here connects to a public address.
COPY --from=toolchain /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# No shell, no package manager, no libc: the binary is all that runs. It runs as a user
# with no name and no rights, and writes only to the data volume, so the root file system
# can be mounted read-only.
USER 65532:65532

ENV IDENTITY_DATA_DIR=/data \
    IDENTITY_LISTEN=0.0.0.0:8080

EXPOSE 8080

ENTRYPOINT ["/identity"]

CMD ["serve"]

# `docker build --target console` builds the image with the management console.
FROM runtime AS console

COPY --from=build-console /identity /identity
COPY --from=build-console --chown=65532:65532 /data /data

VOLUME /data

# The last stage is the default one: the image without the console.
FROM runtime

COPY --from=build /identity /identity
COPY --from=build --chown=65532:65532 /data /data

VOLUME /data
