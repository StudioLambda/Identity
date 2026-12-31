#!/usr/bin/env bash
# Runs the OpenID Foundation conformance suite against Identity on this machine.
#
#   conformance/run.sh <suite> <output>
#
# <suite> is a checkout of the suite, patched and built as README.md says. <output>
# receives the logs and the result of every test. The run fails when a result differs
# from expected-warnings.json and expected-skips.json.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
suite=$(cd "$1" && pwd)
mkdir -p "$2"
output=$(cd "$2" && pwd)

suite_client=https://localhost:8443/test/a/identity
callback=$suite_client/callback
work=$(mktemp -d)
pids=()

stop() {
    docker rm --force conformance-nginx conformance-mongo >/dev/null 2>&1 || true

    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done

    rm -rf "$work"
}
trap stop EXIT

# Waits until a URL answers with success, for up to two minutes.
wait_for() {
    for _ in $(seq 240); do
        curl --silent --fail --insecure --output /dev/null "$1" && return
        sleep 0.5
    done

    echo "$1 did not answer" >&2
    exit 1
}

mkdir "$work/tls"

# Identity calls the suite when somebody signs out, and checks its certificate. It refuses one that
# signed itself, so there is an authority for this run alone.
openssl req -x509 -nodes -days 2 -newkey rsa:2048 -subj "/CN=Conformance run" \
    -keyout "$work/tls/authority-key.pem" -out "$work/tls/authority.pem" 2>/dev/null
openssl req -x509 -nodes -days 2 -newkey rsa:2048 -subj /CN=localhost \
    -CA "$work/tls/authority.pem" -CAkey "$work/tls/authority-key.pem" \
    -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
    -keyout "$work/tls/key.pem" -out "$work/tls/cert.pem" 2>/dev/null

# The browser of the suite needs JavaScript, so the types are taken out.
node --disable-warning=ExperimentalWarning --input-type=module - "$here/login.ts" >"$work/login.js" <<'SCRIPT'
import { readFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'

process.stdout.write(stripTypeScriptTypes(readFileSync(process.argv[2], 'utf8')))
SCRIPT

export IDENTITY_ISSUER=https://localhost:9443
export IDENTITY_LISTEN=127.0.0.1:8080
export IDENTITY_DATA_DIR=$work/data
export IDENTITY_MASTER_KEY
IDENTITY_MASTER_KEY=$(openssl rand -hex 32)
# The suite sends every request of every test from one address.
export IDENTITY_ADDRESS_REQUEST_LIMIT=0
# The suite is on this machine, which Identity calls only when it is told to.
export IDENTITY_OUTBOUND_NETWORKS=127.0.0.0/8,::1/128

cargo build --release --locked --manifest-path "$here/../Cargo.toml" --bin identity --example seed
target=${CARGO_TARGET_DIR:-$here/../target}/release

"$target/examples/seed" "$callback" "$callback?dummy1=lorem&dummy2=ipsum" \
    "signed-out=$suite_client/post_logout_redirect" \
    "notice=$suite_client/backchannel_logout" >"$work/seeded.json"
jq --from-file "$here/config.jq" "$work/seeded.json" >"$work/identity.json"

SSL_CERT_FILE=$work/tls/authority.pem "$target/identity" serve >"$output/identity.log" 2>&1 &
pids+=($!)

docker run --detach --name conformance-mongo --network host mongo:6.0.13 \
    --bind_ip 127.0.0.1 >/dev/null
docker run --detach --name conformance-nginx --network host \
    --volume "$here/nginx.conf:/etc/nginx/nginx.conf:ro" \
    --volume "$work/login.js:/etc/nginx/login.js:ro" \
    --volume "$work/tls:/etc/nginx/tls:ro" nginx:1.31.9 >/dev/null

java -Dserver.port=8081 \
    -Dfintechlabs.devmode=true \
    -Dfintechlabs.base_url=https://localhost:8443 \
    -Dfintechlabs.base_mtls_url=https://localhost:8444 \
    -Dspring.mongodb.uri=mongodb://127.0.0.1:27017/test_suite \
    -jar "$suite/target/fapi-test-suite.jar" >"$output/suite.log" 2>&1 &
pids+=($!)

wait_for https://localhost:9443/readyz
wait_for https://localhost:8443/api/runner/available

export CONFORMANCE_SERVER=https://localhost:8443/
export CONFORMANCE_SERVER_MTLS=https://localhost:8444/
export CONFORMANCE_DEV_MODE=1

python3 "$suite/scripts/run-test-plan.py" --verbose --export-dir "$output" \
    --expected-failures-file "$here/expected-warnings.json" \
    --expected-skips-file "$here/expected-skips.json" \
    "oidcc-config-certification-test-plan" "$work/identity.json" \
    "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" "$work/identity.json" \
    "oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]" "$work/identity.json"
