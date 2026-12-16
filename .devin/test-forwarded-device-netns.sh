#!/usr/bin/env bash
set -euo pipefail

# FD03 acceptance topology, executed outside the implementation agent. The
# test itself builds a router/client/upstream three-network-namespace veth
# topology inside one throwaway user+network namespace. It must not run on the
# host network namespace.

for tool in unshare ip nft nsenter socat nc timeout; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP: $tool is required for the forwarded-device namespace test" >&2
        exit 0
    fi
done
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "SKIP: this sandbox does not permit user/network namespace creation" >&2
    exit 0
fi
if ! unshare -Urn bash -c 'ip link add snmfwdprobe0 type veth peer name snmfwdprobe1' >/dev/null 2>&1; then
    echo "SKIP: this sandbox does not permit veth creation inside a user/network namespace" >&2
    exit 0
fi

.devin/run-capped.sh cargo test -p snm-daemon --test ipc --no-run
test_bin=""
while IFS= read -r candidate; do
    if [[ -x "$candidate" && "$candidate" != *.d ]]; then
        test_bin="$candidate"
        break
    fi
done < <(ls -t target/debug/deps/ipc-* 2>/dev/null || true)
if [[ -z "$test_bin" ]]; then
    echo "could not find snm-daemon ipc integration test binary" >&2
    exit 1
fi

unshare -Urn env SNM_TEST_NETNS=1 "$test_bin" \
    netns_forwarded_device_rules_match_mac_and_follow_neighbour_ip_changes \
    --exact --nocapture --test-threads=1
