#!/usr/bin/env bash
# Dependency/source boundary for spacenetmon-ai. The helper is not a network
# client; even on platforms without hard socket sandboxing this check is the
# enforced safeguard required by the owner guidance. The package list is an
# explicit allowlist rather than a best-effort network-crate denylist: every
# newly introduced dependency, even an innocent utility crate, fails here until
# the developer reviews whether it belongs inside the no-network helper.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() {
    echo "snm-ai no-network audit FAIL: $*" >&2
    exit 1
}

command -v cargo >/dev/null 2>&1 || fail 'cargo is not available'

allowed_file=$(mktemp)
actual_file=$(mktemp)
trap 'rm -f "$allowed_file" "$actual_file"' EXIT

cat >"$allowed_file" <<'ALLOWED'
itoa
libc
memchr
proc-macro2
quote
serde
serde_core
serde_derive
serde_json
snm-ai
syn
unicode-ident
windows-link
windows-sys
zmij
ALLOWED

if ! cargo tree -p snm-ai --target all --prefix none --format '{p}' \
    | awk '{print $1}' \
    | sort -u >"$actual_file"; then
    fail 'cargo tree failed for snm-ai'
fi

unexpected=$(comm -13 <(sort -u "$allowed_file") "$actual_file")
if [ -n "$unexpected" ]; then
    printf '%s\n' "$unexpected" >&2
    fail 'unreviewed crate(s) entered the snm-ai dependency tree; audit network capability before allowlisting'
fi

if grep -RniE '(std::net::|TcpStream|TcpListener|UdpSocket|reqwest::|ureq::|hyper::|socket2::|tokio::net|hickory_|trust_dns|libc::(syscall|socket|socketpair|bind|connect|listen|accept|accept4|sendto|sendmsg|sendmmsg|recvfrom|recvmsg|recvmmsg)|Win32_Networking|WSASocket|ws2_32)' crates/snm-ai/src crates/snm-ai/tests crates/snm-ai/build.rs >/dev/null 2>&1; then
    grep -RniE '(std::net::|TcpStream|TcpListener|UdpSocket|reqwest::|ureq::|hyper::|socket2::|tokio::net|hickory_|trust_dns|libc::(syscall|socket|socketpair|bind|connect|listen|accept|accept4|sendto|sendmsg|sendmmsg|recvfrom|recvmsg|recvmmsg)|Win32_Networking|WSASocket|ws2_32)' crates/snm-ai/src crates/snm-ai/tests crates/snm-ai/build.rs >&2 || true
    fail 'network API use was found in snm-ai source or tests'
fi

if sed -n '/windows-sys/,/\]/p' crates/snm-ai/Cargo.toml | grep -q 'Win32_Network'; then
    fail 'snm-ai enables a windows-sys networking feature'
fi

printf '%s\n' 'snm-ai no-network dependency/source audit: PASS'
