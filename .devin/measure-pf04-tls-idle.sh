#!/usr/bin/env bash
# Measure steady-state scheduler wake-ups and CPU for a TLS-enabled daemon in
# an isolated Linux user/network namespace. The configuration deliberately
# starts every current TCP listener family: loopback explicit/transparent
# IPv4+IPv6 listeners, forwarded-transparent wildcard IPv4+IPv6 listeners, and
# one exact-address LAN explicit proxy listener. IPC uses the daemon's real
# length-prefixed JSON protocol through the Linux abstract local socket.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    exec "$ROOT/.devin/run-capped.sh" "$0" "$@"
fi

BIN=${1:-$ROOT/target/release/spacenetmond}
DURATION=${2:-10}
if [ ! -x "$BIN" ]; then
    echo "pf04-measure: daemon binary is not executable: $BIN" >&2
    exit 64
fi
case "$DURATION" in
    ''|*[!0-9]*) echo "pf04-measure: duration must be whole seconds" >&2; exit 64 ;;
esac
if [ "$DURATION" -lt 2 ]; then
    echo "pf04-measure: duration must be at least 2 seconds" >&2
    exit 64
fi
for tool in unshare ip socat nft timeout awk sed date getconf; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf04-measure: required Linux measurement tool is unavailable: $tool" >&2
        exit 96
    fi
done
PROTOCOL=$(sed -n 's/^pub const IPC_PROTOCOL_VERSION: u16 = \([0-9][0-9]*\);/\1/p' \
    "$ROOT/crates/snm-core/src/lib.rs" | head -1)
case "$PROTOCOL" in
    ''|*[!0-9]*) echo "pf04-measure: cannot read daemon IPC protocol version" >&2; exit 96 ;;
esac
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "pf04-measure: this sandbox does not permit user/network namespace creation" >&2
    exit 96
fi

NS=${PF04_MEASURE_NS:-pf04measure-$$}
if [ "${PF04_MEASURE_IN_NETNS:-0}" != 1 ]; then
    exec unshare -Urn env PF04_MEASURE_IN_NETNS=1 PF04_MEASURE_NS="$NS" \
        "$ROOT/.devin/measure-pf04-tls-idle.sh" "$BIN" "$DURATION"
fi

ipc_request() {
    local json=$1 out=$2 len shift oct
    len=${#json}
    {
        for shift in 0 8 16 24; do
            oct=$(printf '%03o' $(((len >> shift) & 255)))
            printf '%b' "\\$oct"
        done
        printf %s "$json"
    } | timeout 4 socat -t2 - "ABSTRACT-CONNECT:$NS" >"$out" 2>/dev/null
}

ipc_payload() {
    dd if="$1" bs=4 skip=1 status=none 2>/dev/null
}

tmp=$(mktemp -d)
pid=""
cleanup() {
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        sleep 0.2
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

# lo is required for the explicit/transparent loopback listeners. The veth
# pair stays inside this throwaway namespace and supplies one private exact
# address for the opt-in LAN explicit proxy binding; no host LAN is touched.
ip link set lo up
ip link add vethsnmpf0 type veth peer name vethsnmpf1
ip link set vethsnmpf0 up
ip link set vethsnmpf1 up
ip addr add 192.168.230.1/24 dev vethsnmpf0
ip addr add 192.168.230.2/24 dev vethsnmpf1
ip addr add fd00:230::1/64 dev vethsnmpf0 nodad 2>/dev/null || true

mkdir -p "$tmp/state" "$tmp/ipc"
env SNM_DAEMON_STATE_DIR="$tmp/state" SNM_IPC_DIR="$tmp/ipc" \
    SNM_IPC_NAMESPACE="$NS" \
    "$BIN" run >"$tmp/daemon.log" 2>&1 &
pid=$!

ready=0
for _ in $(seq 1 120); do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "pf04-measure: daemon exited before becoming ready" >&2
        cat "$tmp/daemon.log" >&2 || true
        exit 1
    fi
    if ipc_request "{\"version\":$PROTOCOL,\"command\":\"hello\",\"client\":\"pf04-measure\"}" "$tmp/hello-response" \
        && ipc_payload "$tmp/hello-response" | grep -q '"result":"hello_ok"'; then
        ready=1
        break
    fi
    sleep 0.05
done
if [ "$ready" -ne 1 ]; then
    echo "pf04-measure: daemon IPC did not become ready" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

config_json='{"version":'"$PROTOCOL"',"command":"set_tls_inspection_config","config":{"enabled":true,"fail_closed":false,"store_headers":false,"proxy_port":0,"transparent_enabled":true,"quic_mode":"pass_through","scope":[{"id":"measurement","enabled":true,"kind":"domain","action":"inspect","value":"example.com","ports":[{"start":443,"end":443}],"note":""}],"extra_never_intercept":[],"expert_never_intercept_override":false,"removed_default_never_intercept":[],"forwarded_devices":["192.168.230.0/24","fd00:230::/64"],"lan_proxy":{"enabled":true,"port":18443,"bindings":[{"interface":"vethsnmpf0","address":"192.168.230.1"}],"allowed_sources":["192.168.230.0/24"],"block_udp443_fallback":false,"exposure_acknowledged":true}}}'
if ! ipc_request "$config_json" "$tmp/config-response"; then
    echo "pf04-measure: TLS configuration IPC request failed" >&2
    exit 1
fi
config_payload=$(ipc_payload "$tmp/config-response")
printf '%s\n' "$config_payload" >"$tmp/config-payload.json"
if ! printf '%s' "$config_payload" | grep -q '"result":"tls_inspection_status"' \
    || ! printf '%s' "$config_payload" | grep -q '"proxy_running":true'; then
    echo "pf04-measure: TLS proxy did not start; configuration response follows" >&2
    printf '%s\n' "$config_payload" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi
if ! printf '%s' "$config_payload" | grep -q '"transparent_active":true' \
    || ! printf '%s' "$config_payload" | grep -q '"forwarded_active":true'; then
    echo "pf04-measure: transparent/forwarded TLS redirection did not become active; configuration response follows" >&2
    printf '%s\n' "$config_payload" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

lan_ready=0
for _ in $(seq 1 80); do
    if ipc_request "{\"version\":$PROTOCOL,\"command\":\"tls_inspection_status\"}" "$tmp/status-response"; then
        status_payload=$(ipc_payload "$tmp/status-response")
        if printf '%s' "$status_payload" | grep -q '"lan_proxy_endpoints":\[[^]]' \
            && printf '%s' "$status_payload" | grep -q '1/1 exact-address binding'; then
            lan_ready=1
            printf '%s\n' "$status_payload" >"$tmp/status-payload.json"
            break
        fi
    fi
    sleep 0.05
done
if [ "$lan_ready" -ne 1 ]; then
    echo "pf04-measure: LAN explicit proxy exact-address listener did not become active" >&2
    [ -s "$tmp/status-response" ] && ipc_payload "$tmp/status-response" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

snapshot_tasks() {
    local proc_dir=$1 out_dir=$2 total_sched=0 total_ticks=0 task tid sched ticks comm
    mkdir -p "$out_dir"
    for task in "$proc_dir"/task/*; do
        [ -r "$task/schedstat" ] || continue
        tid=${task##*/}
        sched=$(awk '{print $3 + 0}' "$task/schedstat" 2>/dev/null || echo 0)
        ticks=$(awk '{print $14 + $15}' "$task/stat" 2>/dev/null || echo 0)
        comm=$(cat "$task/comm" 2>/dev/null || echo unknown)
        printf '%s %s %s\n' "$sched" "$ticks" "$comm" >"$out_dir/$tid"
        total_sched=$((total_sched + sched))
        total_ticks=$((total_ticks + ticks))
    done
    printf '%s %s\n' "$total_sched" "$total_ticks"
}

# Let CA generation, ruleset installation, LAN supervisor startup, and daemon
# maintenance settle before measuring a steady TLS-enabled idle window.
sleep 2
if [ ! -r "/proc/$pid/task/$pid/schedstat" ]; then
    echo "pf04-measure: Linux per-task schedstat accounting is unavailable for pid $pid" >&2
    exit 96
fi
read -r start_sched start_ticks < <(snapshot_tasks "/proc/$pid" "$tmp/start-tasks")
start_files=("$tmp/start-tasks"/*)
if [ ! -e "${start_files[0]}" ]; then
    echo "pf04-measure: no daemon task accounting could be captured at measurement start" >&2
    exit 96
fi
start_ns=$(date +%s%N)
sleep "$DURATION"
end_ns=$(date +%s%N)
read -r end_sched end_ticks < <(snapshot_tasks "/proc/$pid" "$tmp/end-tasks")
end_files=("$tmp/end-tasks"/*)
if [ ! -e "${end_files[0]}" ]; then
    echo "pf04-measure: daemon exited or task accounting disappeared before measurement end" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

elapsed_ns=$((end_ns - start_ns))
sched_delta=$((end_sched - start_sched))
ticks_delta=$((end_ticks - start_ticks))
clk_tck=$(getconf CLK_TCK)
sched_per_s=$(awk -v delta="$sched_delta" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", delta * 1000000000 / ns}')
cpu_percent=$(awk -v ticks="$ticks_delta" -v clk="$clk_tck" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", ticks * 100 * 1000000000 / (clk * ns)}')

printf 'pf04-tls-idle: binary=%s duration=%ss sched_delta=%s sched_per_s=%s cpu_ticks_delta=%s cpu_percent=%s\n' \
    "$BIN" "$DURATION" "$sched_delta" "$sched_per_s" "$ticks_delta" "$cpu_percent"
for start_file in "$tmp/start-tasks"/*; do
    [ -f "$start_file" ] || continue
    tid=${start_file##*/}
    end_file="$tmp/end-tasks/$tid"
    [ -f "$end_file" ] || continue
    read -r task_start_sched task_start_ticks comm <"$start_file"
    read -r task_end_sched task_end_ticks _ <"$end_file"
    task_sched_delta=$((task_end_sched - task_start_sched))
    task_ticks_delta=$((task_end_ticks - task_start_ticks))
    [ "$task_sched_delta" -ne 0 ] || [ "$task_ticks_delta" -ne 0 ] || continue
    task_sched_per_s=$(awk -v delta="$task_sched_delta" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", delta * 1000000000 / ns}')
    task_cpu_percent=$(awk -v ticks="$task_ticks_delta" -v clk="$clk_tck" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", ticks * 100 * 1000000000 / (clk * ns)}')
    printf 'pf04-tls-idle-task: tid=%s comm=%s sched_delta=%s sched_per_s=%s cpu_ticks_delta=%s cpu_percent=%s\n' \
        "$tid" "$comm" "$task_sched_delta" "$task_sched_per_s" "$task_ticks_delta" "$task_cpu_percent"
done
printf 'pf04-tls-idle-env: kernel=%s machine=%s cpu=%s memory_kib=%s\n' \
    "$(uname -sr)" "$(uname -m)" \
    "$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1)" \
    "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
if [ -s "$tmp/daemon.log" ]; then
    echo 'pf04-tls-idle-log:'
    sed 's/^/  /' "$tmp/daemon.log"
fi

# No client has connected during the measurement window. Therefore this normal
# IPC shutdown is also the accept-loop regression oracle: a design that waits
# for accidental client traffic cannot pass it.
if ! ipc_request "{\"version\":$PROTOCOL,\"command\":\"shutdown\"}" "$tmp/shutdown-response" \
    || ! ipc_payload "$tmp/shutdown-response" | grep -q '"result":"ack"'; then
    echo "pf04-measure: normal IPC shutdown request failed" >&2
    exit 1
fi
for _ in $(seq 1 100); do
    if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" 2>/dev/null || true
        pid=""
        exit 0
    fi
    sleep 0.05
done
echo "pf04-measure: daemon did not exit within 5 seconds after IPC shutdown without client traffic" >&2
exit 1
