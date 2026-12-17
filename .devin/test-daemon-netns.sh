#!/usr/bin/env bash
# Run every netns_* daemon integration test in its own throwaway user+network
# namespace, strictly one at a time. Unlike the row-specific small runners,
# this is a final-gate enforcement script: unavailable namespace support is a
# failure rather than a silent skip.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

missing=0
for tool in unshare ip nft nsenter socat nc timeout; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "daemon-netns: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "daemon-netns: user/network namespace creation is unavailable" >&2
    exit 97
fi
if ! unshare -Urn bash -c 'ip link add snmfinalprobe0 type veth peer name snmfinalprobe1' >/dev/null 2>&1; then
    echo "daemon-netns: veth creation inside a user/network namespace is unavailable" >&2
    exit 97
fi

echo "daemon-netns: compiling snm-daemon ipc integration test binary"
.devin/run-capped.sh cargo test -p snm-daemon --test ipc --no-run

mapfile -t tests < <(sed -n 's/^fn \(netns_[A-Za-z0-9_]*\)().*/\1/p' crates/snm-daemon/tests/ipc.rs)

# Feature-off TLS checks earlier in QL06 can leave a second ipc-* binary that
# is newer than the feature-enabled binary cargo just validated. Select by
# actual libtest contents rather than timestamp, then require every source
# netns_* test to be present in that binary.
test_bin=""
while IFS= read -r candidate; do
    if [[ -x "$candidate" && "$candidate" != *.d ]]; then
        if "$candidate" --list 2>/dev/null | grep -q '^netns_quic_block_installs_without_tcp_transparent_redirect: test$'; then
            test_bin="$candidate"
            break
        fi
    fi
done < <(ls -t target/debug/deps/ipc-* 2>/dev/null || true)
if [[ -z "$test_bin" ]]; then
    echo "daemon-netns: could not find feature-enabled snm-daemon ipc integration test binary" >&2
    exit 1
fi
echo "daemon-netns: test binary: $test_bin"

binary_tests=$("$test_bin" --list 2>/dev/null || true)
missing_binary_test=0
for test_name in "${tests[@]}"; do
    if ! printf '%s\n' "$binary_tests" | grep -q "^$test_name: test$"; then
        echo "daemon-netns: selected binary is missing $test_name" >&2
        missing_binary_test=1
    fi
done
if [ "$missing_binary_test" -ne 0 ]; then
    exit 1
fi
if [ "${#tests[@]}" -eq 0 ]; then
    echo "daemon-netns: no netns_* tests found in crates/snm-daemon/tests/ipc.rs" >&2
    exit 1
fi

echo "daemon-netns: running ${#tests[@]} tests sequentially"
passed=0
failed=0
for test_name in "${tests[@]}"; do
    echo
    echo "==> $test_name"
    if timeout 180 unshare -Urn env SNM_TEST_NETNS=1 "$test_bin" "$test_name" --exact --nocapture --test-threads=1; then
        echo "<== PASS: $test_name"
        passed=$((passed + 1))
    else
        rc=$?
        echo "<== FAIL($rc): $test_name"
        failed=$((failed + 1))
    fi
done

echo "daemon-netns-summary: $passed passed, $failed failed, ${#tests[@]} total"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
