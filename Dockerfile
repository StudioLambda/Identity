# syntax=docker/dockerfile:1

# The Identity image: one static binary on an empty file system.
#
# The build stage always runs on the machine's own architecture and cross-compiles to the
# target one, so an arm64 image needs no emulation. `xx` supplies the C cross toolchain
# that the bundled SQLite and ring need.

FROM --platform=$BUILDPLATFORM tonistiigi/xx:1.6.1 AS xx

FROM --platform=$BUILDPLATFORM rust:1.100.1-alpine AS build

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

COPY . .

# Cargo compares times, and the sources can be older than the empty ones they replace.
#
# The data directory is made here because `scratch` has no `mkdir`. A new volume mounted
# on it takes its owner, so the non-root user can write to it.
RUN touch crates/identity/src/lib.rs crates/identity/src/main.rs \
    && xx-cargo build --release --locked --bin identity \
    && cp "target/$(xx-cargo --print-target-triple)/release/identity" /identity \
    && xx-verify --static /identity \
    && mkdir /data

FROM scratch

COPY --from=build /identity /identity
COPY --from=build --chown=65532:65532 /data /data

# No shell, no package manager, no libc: the binary is all there is. It runs as a user
# with no name and no rights, and writes only to the data volume, so the root file system
# can be mounted read-only.
USER 65532:65532

ENV IDENTITY_DATA_DIR=/data \
    IDENTITY_LISTEN=0.0.0.0:8080

VOLUME /data

EXPOSE 8080

ENTRYPOINT ["/identity"]

CMD ["serve"]
