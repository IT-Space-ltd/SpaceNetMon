#!/usr/bin/env bash
# PF03-focused daemon namespace regression tests. These two tests exercise the
# maintenance-driven kernel-counter expiry and process-lifetime scan paths whose
# cadence changed from a fixed 100 ms poll to evented/one-second maintenance.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

missing=0
for tool in unshare ip nft timeout; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf03-daemon-netns: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "pf03-daemon-netns: user/network namespace creation is unavailable" >&2
    exit 97
fi

echo "pf03-daemon-netns: compiling snm-daemon ipc integration test binary"
.devin/run-capped.sh cargo test -p snm-daemon --test ipc --no-run

tests=(
    netns_once_block_rule_expires_after_first_kernel_hit
    netns_until_app_exits_program_rule_expires_after_script_process_exit
)

test_bin=""
while IFS= read -r candidate; do
    if [[ -x "$candidate" && "$candidate" != *.d ]]; then
        if "$candidate" --list 2>/dev/null | grep -q '^netns_once_block_rule_expires_after_first_kernel_hit: test$'; then
            test_bin="$candidate"
            break
        fi
    fi
done < <(ls -t target/debug/deps/ipc-* 2>/dev/null || true)
if [[ -z "$test_bin" ]]; then
    echo "pf03-daemon-netns: could not find snm-daemon ipc integration test binary" >&2
    exit 1
fi
echo "pf03-daemon-netns: test binary: $test_bin"

passed=0
failed=0
for test_name in "${tests[@]}"; do
    echo
    echo "==> $test_name"
    if timeout 180 unshare -Urn env SNM_TEST_NETNS=1 \
        "$test_bin" "$test_name" --exact --nocapture --test-threads=1; then
        echo "<== PASS: $test_name"
        passed=$((passed + 1))
    else
        rc=$?
        echo "<== FAIL($rc): $test_name"
        failed=$((failed + 1))
    fi
done

echo "pf03-daemon-netns-summary: $passed passed, $failed failed, ${#tests[@]} total"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
