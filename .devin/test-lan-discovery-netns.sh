#!/usr/bin/env bash
set -euo pipefail

# Exact topology: one isolated user+network namespace containing lo plus a
# same-namespace veth pair. vethsnm0 is 192.168.230.1/24 and is the scanned
# source interface; vethsnm1 is 192.168.230.2/24 and hosts a local TCP
# responder on port 9100. Because both ends remain in that test namespace,
# this exercises target validation, bounded scanning, TCP connect evidence,
# and result merging without touching the host LAN; it is not an ARP/
# neighbour-resolution fidelity test across two separate namespaces.

echo "LAN discovery namespace test: starting"

if ! command -v unshare >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
    echo "SKIP: unshare and ip are required for the LAN discovery namespace test" >&2
    exit 0
fi
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "SKIP: this sandbox does not permit user/network namespace creation" >&2
    exit 0
fi
if ! unshare -Urn bash -c 'ip link add snmprobe0 type veth peer name snmprobe1' >/dev/null 2>&1; then
    echo "SKIP: this sandbox does not permit veth creation inside a user/network namespace" >&2
    exit 0
fi

.devin/run-capped.sh cargo test -p snm-app --test lan_discovery_netns --no-run
test_bin=""
while IFS= read -r candidate; do
    if [[ -x "$candidate" && "$candidate" != *.d ]]; then
        if "$candidate" --list 2>/dev/null | grep -q '^netns_scanner_observes_tcp_responder: test$'; then
            test_bin="$candidate"
            break
        fi
    fi
done < <(ls -t target/debug/deps/lan_discovery_netns-* 2>/dev/null || true)
if [[ -z "$test_bin" ]]; then
    echo "could not find lan_discovery_netns test binary containing the expected namespace test" >&2
    exit 1
fi

unshare -Urn bash -euo pipefail -c '
    ip link set lo up
    ip link add vethsnm0 type veth peer name vethsnm1
    ip link set vethsnm0 up
    ip link set vethsnm1 up
    ip addr add 192.168.230.1/24 dev vethsnm0
    ip addr add 192.168.230.2/24 dev vethsnm1
    export SNM_TEST_NETNS=1
    export SNM_SCAN_INTERFACE=vethsnm0
    export SNM_SCAN_TARGET_IP=192.168.230.2
    "$1" netns_scanner_observes_tcp_responder --nocapture
' -- "$test_bin"

echo "LAN discovery namespace test: PASS"
