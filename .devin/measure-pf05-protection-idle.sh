#!/usr/bin/env bash
# Measure steady-state scheduler wake-ups and CPU for a protection-enabled daemon in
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
MAX_SCHED_PER_S=${3:-${PF05_MAX_SCHED_PER_S:-${PF05_DAEMON_WAKEUP_BUDGET:-}}}
if [ ! -x "$BIN" ]; then
    echo "pf05-measure: daemon binary is not executable: $BIN" >&2
    exit 64
fi
case "$DURATION" in
    ''|*[!0-9]*) echo "pf05-measure: duration must be whole seconds" >&2; exit 64 ;;
esac
if [ "$DURATION" -lt 2 ]; then
    echo "pf05-measure: duration must be at least 2 seconds" >&2
    exit 64
fi
if [ -n "$MAX_SCHED_PER_S" ] && ! awk -v value="$MAX_SCHED_PER_S" 'BEGIN {exit !(value+0 > 0)}'; then
    echo "pf05-measure: scheduler-event budget must be a positive number" >&2
    exit 64
fi
for tool in unshare ip socat nft timeout awk sed date getconf python3 dd grep; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf05-measure: required Linux measurement tool is unavailable: $tool" >&2
        exit 96
    fi
done
PROTOCOL=$(sed -n 's/^pub const IPC_PROTOCOL_VERSION: u16 = \([0-9][0-9]*\);/\1/p' \
    "$ROOT/crates/snm-core/src/lib.rs" | head -1)
case "$PROTOCOL" in
    ''|*[!0-9]*) echo "pf05-measure: cannot read daemon IPC protocol version" >&2; exit 96 ;;
esac
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "pf05-measure: this sandbox does not permit user/network namespace creation" >&2
    exit 96
fi

NS=${PF05_MEASURE_NS:-pf05measure-$$}
if [ "${PF05_MEASURE_IN_NETNS:-0}" != 1 ]; then
    exec unshare -Urn env PF05_MEASURE_IN_NETNS=1 PF05_MEASURE_NS="$NS" \
        "$ROOT/.devin/measure-pf05-protection-idle.sh" "$BIN" "$DURATION" "$MAX_SCHED_PER_S"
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
        echo "pf05-measure: daemon exited before becoming ready" >&2
        cat "$tmp/daemon.log" >&2 || true
        exit 1
    fi
    if ipc_request "{\"version\":$PROTOCOL,\"command\":\"hello\",\"client\":\"pf05-measure\"}" "$tmp/hello-response" \
        && ipc_payload "$tmp/hello-response" | grep -q '"result":"hello_ok"'; then
        ready=1
        break
    fi
    sleep 0.05
done
if [ "$ready" -ne 1 ]; then
    echo "pf05-measure: daemon IPC did not become ready" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

config_json='{"version":'"$PROTOCOL"',"command":"set_tls_inspection_config","config":{"enabled":true,"fail_closed":false,"store_headers":false,"proxy_port":0,"transparent_enabled":true,"quic_mode":"block","scope":[{"id":"measurement","enabled":true,"kind":"domain","action":"inspect","value":"example.com","ports":[{"start":443,"end":443}],"note":""}],"extra_never_intercept":[],"expert_never_intercept_override":false,"removed_default_never_intercept":[],"forwarded_devices":["192.168.230.0/24","fd00:230::/64"],"lan_proxy":{"enabled":true,"port":18443,"bindings":[{"interface":"vethsnmpf0","address":"192.168.230.1"}],"allowed_sources":["192.168.230.0/24"],"block_udp443_fallback":false,"exposure_acknowledged":true}}}'
if ! ipc_request "$config_json" "$tmp/config-response"; then
    echo "pf05-measure: TLS configuration IPC request failed" >&2
    exit 1
fi
config_payload=$(ipc_payload "$tmp/config-response")
printf '%s\n' "$config_payload" >"$tmp/config-payload.json"
if ! printf '%s' "$config_payload" | grep -q '"result":"tls_inspection_status"' \
    || ! printf '%s' "$config_payload" | grep -q '"proxy_running":true'; then
    echo "pf05-measure: TLS proxy did not start; configuration response follows" >&2
    printf '%s\n' "$config_payload" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi
if ! printf '%s' "$config_payload" | grep -q '"transparent_active":true' \
    || ! printf '%s' "$config_payload" | grep -q '"forwarded_active":true'; then
    echo "pf05-measure: transparent/forwarded TLS redirection did not become active; configuration response follows" >&2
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
    echo "pf05-measure: LAN explicit proxy exact-address listener did not become active" >&2
    [ -s "$tmp/status-response" ] && ipc_payload "$tmp/status-response" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

# Enable every Linux NFQUEUE worker family without generating client traffic:
# Ask mode owns the prompt queue, the TCP block rule owns outbound/inbound
# block-log queues, numeric threat enforcement owns the threat-correlation
# queue, and the TLS configuration above owns the scoped QUIC classifier.
rule_json='{"id":"pf05-measure-block","enabled":true,"action":"Block","direction":"Both","remote_host":"192.0.2.53","remote_ports":[{"start":443,"end":443}],"protocol":"tcp"}'
replace_rules_json='{"version":'"$PROTOCOL"',"command":"replace_firewall_rules","rules":['"$rule_json"']}'
if ! ipc_request "$replace_rules_json" "$tmp/rules-response"     || ! ipc_payload "$tmp/rules-response" | grep -q '"result":"firewall_status"'; then
    echo "pf05-measure: firewall rule replacement failed" >&2
    [ -s "$tmp/rules-response" ] && ipc_payload "$tmp/rules-response" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi
for request_name in mode input_policy threat; do
    case "$request_name" in
        mode) request_json='{"version":'"$PROTOCOL"',"command":"set_firewall_mode","mode":"ask"}' ;;
        input_policy) request_json='{"version":'"$PROTOCOL"',"command":"set_firewall_input_policy","policy":"drop"}' ;;
        threat) request_json='{"version":'"$PROTOCOL"',"command":"set_firewall_threat_intel","config":{"enabled":true,"revision":1,"ips":["192.0.2.10"],"cidrs":["192.0.2.0/24"],"ipports":["192.0.2.10:443"],"domains":[],"domain_indicators":0,"forward_exceptions":[]}}' ;;
    esac
    if ! ipc_request "$request_json" "$tmp/$request_name-response"         || ! ipc_payload "$tmp/$request_name-response" | grep -q '"result":"firewall_status"'; then
        echo "pf05-measure: firewall $request_name configuration failed" >&2
        [ -s "$tmp/$request_name-response" ] && ipc_payload "$tmp/$request_name-response" >&2
        cat "$tmp/daemon.log" >&2 || true
        exit 1
    fi
done
enable_json='{"version":'"$PROTOCOL"',"command":"set_firewall_enabled","enabled":true}'
if ! ipc_request "$enable_json" "$tmp/enable-response"; then
    echo "pf05-measure: firewall enable IPC request failed" >&2
    exit 1
fi
enable_payload=$(ipc_payload "$tmp/enable-response")
printf '%s\n' "$enable_payload" >"$tmp/enable-payload.json"
if ! printf '%s' "$enable_payload" | grep -q '"result":"firewall_status"'     || ! printf '%s' "$enable_payload" | grep -q '"active":true'     || ! printf '%s' "$enable_payload" | grep -q '"threat_firewall_active":true'; then
    echo "pf05-measure: firewall/threat enforcement did not become active; response follows" >&2
    printf '%s\n' "$enable_payload" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi
# Safe apply is active for this restrictive configuration. Confirm it through
# the real IPC path so rollback cannot fire immediately after a longer gate.
confirm_json='{"version":'"$PROTOCOL"',"command":"confirm_firewall_apply"}'
ipc_request "$confirm_json" "$tmp/confirm-response" >/dev/null 2>&1 || true

count_comm() {
    local wanted=$1 count=0 commfile comm
    for commfile in /proc/"$pid"/task/*/comm; do
        [ -r "$commfile" ] || continue
        comm=$(cat "$commfile" 2>/dev/null || true)
        [ "$comm" = "$wanted" ] && count=$((count + 1))
    done
    printf '%s\n' "$count"
}

# A low wake-up count is meaningful only if every queue worker family really
# started. Assert the truncated Linux thread names instead of letting a queue
# setup failure masquerade as an idle measurement improvement.
workers_ready=0
for _ in $(seq 1 80); do
    if [ "$(count_comm snm-firewall-pr)" -ge 1 ] \
        && [ "$(count_comm snm-firewall-bl)" -ge 2 ] \
        && [ "$(count_comm snm-threat-hits)" -ge 1 ] \
        && [ "$(count_comm snm-quic-classi)" -ge 1 ]; then
        workers_ready=1
        break
    fi
    sleep 0.05
done
if [ "$workers_ready" -ne 1 ]; then
    echo "pf05-measure: expected NFQUEUE worker threads did not all start; observed thread names follow" >&2
    cat /proc/"$pid"/task/*/comm 2>/dev/null >&2 || true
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
    echo "pf05-measure: Linux per-task schedstat accounting is unavailable for pid $pid" >&2
    exit 96
fi
snapshot_tasks "/proc/$pid" "$tmp/sched-0" >/dev/null
start_files=("$tmp/sched-0"/*)
if [ ! -e "${start_files[0]}" ]; then
    echo "pf05-measure: no daemon task accounting could be captured at measurement start" >&2
    exit 96
fi
clk_tck=$(getconf CLK_TCK)
start_ns=$(date +%s%N)
for second in $(seq 1 "$DURATION"); do
    sleep 1
    snapshot_tasks "/proc/$pid" "$tmp/sched-$second" >/dev/null
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "pf05-measure: daemon exited during measurement" >&2
        cat "$tmp/daemon.log" >&2 || true
        exit 1
    fi
done
end_ns=$(date +%s%N)
elapsed_ns=$((end_ns - start_ns))

set +e
python3 - "$tmp" "$DURATION" "$elapsed_ns" "$clk_tck" "$BIN" <<'PY' >"$tmp/measurement.txt"
import os
import sys

tmp, duration_text, elapsed_text, clk_text, binary = sys.argv[1:6]
duration = int(duration_text)
elapsed_ns = int(elapsed_text)
clk = int(clk_text)

def read_snapshot(index):
    result = {}
    directory = os.path.join(tmp, f"sched-{index}")
    for name in os.listdir(directory):
        try:
            sched, ticks, comm = open(os.path.join(directory, name), encoding="utf-8").read().split()
            result[name] = (int(sched), int(ticks), comm)
        except Exception:
            pass
    return result

snapshots = [read_snapshot(index) for index in range(duration + 1)]
if not snapshots[0] or not snapshots[-1]:
    print("pf05-measure: daemon task accounting disappeared before measurement end", file=sys.stderr)
    sys.exit(1)

sched_delta = 0
ticks_delta = 0
attribution = {}
for index in range(1, len(snapshots)):
    previous = snapshots[index - 1]
    current = snapshots[index]
    for tid, (sched, ticks, comm) in current.items():
        if tid in previous:
            ds = sched - previous[tid][0]
            dt = ticks - previous[tid][1]
            if ds < 0:
                ds = sched
            if dt < 0:
                dt = ticks
        else:
            ds = sched
            dt = ticks
        if ds > 0 or dt > 0:
            sched_delta += max(0, ds)
            ticks_delta += max(0, dt)
            key = (tid, comm)
            old_sched, old_ticks = attribution.get(key, (0, 0))
            attribution[key] = (old_sched + max(0, ds), old_ticks + max(0, dt))

sched_per_s = sched_delta * 1_000_000_000 / elapsed_ns
cpu_percent = ticks_delta * 100 * 1_000_000_000 / (clk * elapsed_ns)
print(
    f"pf05-protection-idle: binary={binary} duration={duration}s "
    f"sched_delta={sched_delta} sched_per_s={sched_per_s:.3f} "
    f"cpu_ticks_delta={ticks_delta} cpu_percent={cpu_percent:.3f}"
)
for (tid, comm), (ds, dt) in sorted(attribution.items(), key=lambda item: item[1][0], reverse=True):
    if ds == 0 and dt == 0:
        continue
    task_sched_per_s = ds * 1_000_000_000 / elapsed_ns
    task_cpu_percent = dt * 100 * 1_000_000_000 / (clk * elapsed_ns)
    print(
        f"pf05-protection-idle-task: tid={tid} comm={comm} sched_delta={ds} "
        f"sched_per_s={task_sched_per_s:.3f} cpu_ticks_delta={dt} cpu_percent={task_cpu_percent:.3f}"
    )
with open(os.path.join(tmp, "measurement-values"), "w", encoding="utf-8") as values:
    values.write(f"sched_per_s={sched_per_s:.3f}\n")
    values.write(f"cpu_percent={cpu_percent:.3f}\n")
    values.write(f"sched_delta={sched_delta}\n")
    values.write(f"cpu_ticks_delta={ticks_delta}\n")
PY
measurement_rc=$?
set -e
if [ "$measurement_rc" -ne 0 ]; then
    cat "$tmp/measurement.txt" >&2 || true
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi
cat "$tmp/measurement.txt"
sched_per_s=$(sed -n 's/^sched_per_s=//p' "$tmp/measurement-values")
cpu_percent=$(sed -n 's/^cpu_percent=//p' "$tmp/measurement-values")

budget_failed=0
if [ -n "$MAX_SCHED_PER_S" ]; then
    if awk -v measured="$sched_per_s" -v budget="$MAX_SCHED_PER_S" 'BEGIN {exit !(measured+0 <= budget+0)}'; then
        printf 'pf05-protection-idle-budget: PASS measured=%s/s budget=%s/s\n' "$sched_per_s" "$MAX_SCHED_PER_S"
    else
        printf 'pf05-protection-idle-budget: FAIL measured=%s/s budget=%s/s\n' "$sched_per_s" "$MAX_SCHED_PER_S" >&2
        budget_failed=1
    fi
fi
printf 'pf05-protection-idle-env: kernel=%s machine=%s cpu=%s memory_kib=%s\n' \
    "$(uname -sr)" "$(uname -m)" \
    "$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1)" \
    "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
if [ -s "$tmp/daemon.log" ]; then
    echo 'pf05-protection-idle-log:'
    sed 's/^/  /' "$tmp/daemon.log"
fi

# No client has connected during the measurement window. Therefore this normal
# IPC shutdown is also the accept-loop regression oracle: a design that waits
# for accidental client traffic cannot pass it.
if ! ipc_request "{\"version\":$PROTOCOL,\"command\":\"shutdown\"}" "$tmp/shutdown-response" \
    || ! ipc_payload "$tmp/shutdown-response" | grep -q '"result":"ack"'; then
    echo "pf05-measure: normal IPC shutdown request failed" >&2
    exit 1
fi
for _ in $(seq 1 100); do
    if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" 2>/dev/null || true
        pid=""
        if [ "$budget_failed" -ne 0 ]; then
            exit 1
        fi
        exit 0
    fi
    sleep 0.05
done
echo "pf05-measure: daemon did not exit within 5 seconds after IPC shutdown without client traffic" >&2
exit 1
