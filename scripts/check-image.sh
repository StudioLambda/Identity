#!/usr/bin/env bash
# Checks a built Identity image against the plan's targets, and prints what it measured.
#
# usage: scripts/check-image.sh <image> [console]
#
# It fails when the compressed image is over 15 MB, or 17 MB with the console, when the image holds anything but the
# binary and its data directory, when it serves the console and was not named as the image
# with it or the other way round, or when a single node on existing data takes over 100 ms
# from the start of the process to ready.
set -euo pipefail

image=${1:?usage: scripts/check-image.sh <image> [console]}
max_bytes=$((15 * 1024 * 1024))
console_status=404

if [ "${2:-}" = "console" ]; then
    max_bytes=$((17 * 1024 * 1024))
    console_status=200
fi

max_ready_ms=100
name="identity-check-$$"
volume="identity-check-$$"

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm -f "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Size, as a registry stores it: the layers, compressed.
bytes=$(docker save "$image" | gzip -9 | wc -c)
echo "compressed size: $bytes bytes (limit $max_bytes)"
[ "$bytes" -le "$max_bytes" ] || { echo "the image is too large"; exit 1; }

# Contents: no shell and no package manager means nothing but our two paths.
docker create --name "$name" "$image" >/dev/null
files=$(docker export "$name" | tar -t | grep -Ev '^(\.dockerenv|dev/|etc/|proc/|sys/)' | sort | tr '\n' ' ')
docker rm "$name" >/dev/null
echo "files: $files"
[ "$files" = "data/ identity " ] || { echo "the image holds more than the binary and its data directory"; exit 1; }

# Starts the container on the volume and prints the milliseconds its `ready` log line reports.
start() {
    docker run -d --name "$name" --read-only -v "$volume:/data" -p 127.0.0.1::8080 \
        -e IDENTITY_ISSUER=http://localhost:8080 \
        -e IDENTITY_CONSOLE=true \
        -e IDENTITY_MASTER_KEY=0707070707070707070707070707070707070707070707070707070707070707 \
        "$image" >/dev/null

    for _ in $(seq 1 300); do
        line=$(docker logs "$name" 2>&1 | grep '"message":"ready"' || true)
        [ -n "$line" ] && break
        sleep 0.1
    done

    [ -n "$line" ] || { docker logs "$name"; echo "the container never became ready"; exit 1; }
    echo "$line" | sed -E 's/.*"milliseconds":([0-9]+).*/\1/'
}

first=$(start)
echo "start to ready on an empty volume: $first ms"
docker stop -t 20 "$name" >/dev/null
docker rm "$name" >/dev/null

# The fastest of five, because the disk of a shared runner can stall any one of them. A change
# that makes the start slower makes all of them slower.
second=$(start)
times=$second

for _ in 1 2 3 4; do
    docker stop -t 20 "$name" >/dev/null
    docker rm "$name" >/dev/null
    next=$(start)
    times="$times $next"
    [ "$next" -ge "$second" ] || second=$next
done

echo "start to ready on existing data: $second ms (limit $max_ready_ms, measured $times)"
[ "$second" -le "$max_ready_ms" ] || { echo "the start is too slow"; exit 1; }

# The setting is on in both images, so only the build decides.
status=$(curl -s -o /dev/null -w '%{http_code}' "http://$(docker port "$name" 8080/tcp | head -n 1)/console/")
echo "console: $status (expected $console_status)"
[ "$status" = "$console_status" ] || { echo "the console is in the wrong image"; exit 1; }

user=$(docker inspect --format '{{.Config.User}}' "$image")
echo "user: $user"
[ "$user" = "65532:65532" ] || { echo "the image must not run as root"; exit 1; }
