#!/usr/bin/env bash
set -euo pipefail

# Exact topology: one isolated user+network namespace containing only lo. The
# test uses loopback UDP/TCP sockets, so no host LAN traffic or interface is
# touched. Loopback capture copy behavior is calibrated inside the test rather
# than assumed; sent/counted packets and bytes are compared after accounting
# for that measured copy count. The UDP replay is valid DNS-response-shaped
# traffic, and a TCP TLS ClientHello-shaped write is made while the replay is
# active so passive-DNS and SNI correlation are checked under load.

echo "capture namespace stress test: starting"

if ! command -v unshare >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
    echo "SKIP: unshare and ip are required for the capture namespace stress test" >&2
    exit 0
fi
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "SKIP: this sandbox does not permit user/network namespace creation" >&2
    exit 0
fi

.devin/run-capped.sh cargo test -p snm-app --test capture_netns --no-run
test_bin=""
while IFS= read -r candidate; do
    if [[ -x "$candidate" && "$candidate" != *.d ]]; then
        if "$candidate" --list 2>/dev/null | grep -q '^netns_high_rate_capture_preserves_counts_dns_and_sni: test$'; then
            test_bin="$candidate"
            break
        fi
    fi
done < <(ls -t target/debug/deps/capture_netns-* 2>/dev/null || true)
if [[ -z "$test_bin" ]]; then
    echo "could not find capture_netns test binary containing the expected namespace test" >&2
    exit 1
fi

unshare -Urn bash -euo pipefail -c '
    ip link set lo up
    export SNM_TEST_NETNS=1
    export SNM_CAPTURE_INTERFACE=lo
    "$1" netns_high_rate_capture_preserves_counts_dns_and_sni --nocapture
' -- "$test_bin"

echo "capture namespace stress test: PASS"
