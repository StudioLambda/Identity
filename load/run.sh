#!/usr/bin/env bash
# Measures one instance and a cluster of three on this machine, in about four minutes.
#
# usage: load/run.sh
#
# Every instance runs on one CPU of its own and the client on another, so the machine needs
# four. The three instances share one disk, which a real cluster does not. It needs Linux,
# for `taskset` and `/proc`.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
seconds=${SECONDS_PER_RUN:-8}
# What the client signs in with: the file that the seed of a run printed.
seeded=seeded
work=$(mktemp -d)
pids=()

stop() {
    [ ${#pids[@]} -eq 0 ] && return
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
    pids=()
}
trap 'stop; rm -rf "$work"' EXIT

cargo build --release --locked --manifest-path "$here/../Cargo.toml" --bin identity --example load
target=${CARGO_TARGET_DIR:-$here/../target}/${CARGO_BUILD_TARGET:+$CARGO_BUILD_TARGET/}release

export IDENTITY_ISSUER=http://localhost:8080
export IDENTITY_MASTER_KEY=0707070707070707070707070707070707070707070707070707070707070707
# Every request comes from one address.
export IDENTITY_ADDRESS_REQUEST_LIMIT=0

IDENTITY_DATA_DIR=$work/seed "$target/examples/load" seed 256 >"$work/seeded.json"
IDENTITY_DATA_DIR=$work/seed-hook IDENTITY_OUTBOUND_NETWORKS=127.0.0.0/8 LOAD_WEBHOOK=http://127.0.0.1:9201/hook \
    "$target/examples/load" seed 256 >"$work/seeded-hook.json"
export IDENTITY_RESTORE=file:$(echo "$work"/seed/state_machine/backups/*.sqlite)

# Starts instance $1 on CPUs $2, with more variables from the rest.
start() {
    local id=$1 cpus=$2
    shift 2
    env IDENTITY_DATA_DIR="$work/$run-$id" IDENTITY_LISTEN="127.0.0.1:808$id" "$@" \
        taskset -c "$cpus" "$target/identity" serve >"$work/$run-$id.log" 2>&1 &
    pids+=($!)
}

wait_for() {
    for _ in $(seq 1 300); do
        curl --silent --fail --output /dev/null "http://127.0.0.1:808$1/readyz" && return
        sleep 0.1
    done
    echo "instance $1 is not ready" >&2
    tail -n 20 "$work/$run-$1.log" >&2
    exit 1
}

# Prints the CPU time each instance has used, in hundredths of a second.
cpu() {
    for pid in "${pids[@]}"; do
        awk '{ print $14 + $15 }' "/proc/$pid/stat"
    done
}

# Runs one kind of load: the kind, the connections and the addresses.
load() {
    local kind=$1 connections=$2
    shift 2
    cpu >"$work/before"
    taskset -c 3 "$target/examples/load" run "$kind" "$connections" "$seconds" "$token" "$@" \
        <"$work/$seeded.json"
    cpu | paste "$work/before" - | awk -v seconds="$seconds" \
        '{ printf "  cpu%d=%d%%", NR, ($2 - $1) / seconds } END { print "" }'
    token=$((token + connections))
}

memory() {
    for pid in "${pids[@]}"; do
        awk '/VmHWM|VmRSS/ { printf "%s %d MB  ", $1, $2 / 1024 } END { print "" }' "/proc/$pid/status"
    done
}

run=one
token=0
echo "== one instance"
start 1 0
wait_for 1
memory
for step in "login 1" "login 8" "refresh 1" "refresh 32" "client 1" "client 32"; do
    # shellcheck disable=SC2086
    load $step 127.0.0.1:8081
done
memory
echo "database: $(du -k "$work/one-1/state_machine/db" | cut -f1) KB, all files: $(du -sk "$work/one-1" | cut -f1) KB"
stop

# What a webhook of every event costs. Its receiver shares the CPU of the client.
run=hook
seeded=seeded-hook
token=0
echo "== one instance with a webhook of every event"
taskset -c 3 "$target/examples/load" receive 127.0.0.1:9201 >/dev/null &
receiver=$!
start 1 0 IDENTITY_OUTBOUND_NETWORKS=127.0.0.0/8 \
    IDENTITY_RESTORE="file:$(echo "$work"/seed-hook/state_machine/backups/*.sqlite)"
wait_for 1
load client 32 127.0.0.1:8081
for _ in $(seq 1 60); do
    waiting=$(curl --silent http://127.0.0.1:8081/metrics | awk '/^identity_calls_waiting/ { print $2 }')
    echo "calls that wait: $waiting"
    [ "$waiting" = 0 ] && break
    sleep 1
done
memory
stop
kill "$receiver"
seeded=seeded

# Whether the threads of one instance get in each other's way.
run=wide
token=0
echo "== one instance on three CPUs"
start 1 0-2
wait_for 1
for step in "login 24" "refresh 96" "client 96"; do
    # shellcheck disable=SC2086
    load $step 127.0.0.1:8081
done
memory
stop

run=three
token=0
echo "== three instances"
nodes="1 127.0.0.1:8101 127.0.0.1:8201;2 127.0.0.1:8102 127.0.0.1:8202;3 127.0.0.1:8103 127.0.0.1:8203"
for id in 1 2 3; do
    start "$id" $((id - 1)) IDENTITY_NODE_ID="$id" IDENTITY_NODES="$nodes" \
        IDENTITY_SECRET_RAFT=a-raft-secret-for-load IDENTITY_SECRET_STORE=a-store-secret-for-load
done
for id in 1 2 3; do wait_for "$id"; done
for id in 1 2 3; do
    curl --silent "http://127.0.0.1:808$id/metrics" | awk -v id="$id" '/^identity_store_leader 1/ { print id }'
done >"$work/leader"
leader=$(cat "$work/leader")
follower=$((leader % 3 + 1))
all=(127.0.0.1:8081 127.0.0.1:8082 127.0.0.1:8083)

load login 24 "${all[@]}"
echo "through the leader, instance $leader:"
load refresh 1 "127.0.0.1:808$leader"
echo "through a follower, instance $follower:"
load refresh 1 "127.0.0.1:808$follower"
echo "through all three:"
load refresh 96 "${all[@]}"
load client 96 "${all[@]}"
memory
