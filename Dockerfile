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

COPY . .

# The data directory is made here because `scratch` has no `mkdir`. A new volume mounted
# on it takes its owner, so the non-root user can write to it.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=target-$TARGETPLATFORM \
    xx-cargo build --release --locked --bin identity \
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
