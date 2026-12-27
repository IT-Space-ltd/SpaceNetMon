#!/usr/bin/env python3
"""Read-only MAC00-fix03 static gate for ordinary proxy accepted-socket mode repair."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "crates" / "snm-daemon" / "src" / "tls_proxy.rs"
DOC = ROOT / "docs" / "macos-ci.md"
HANDOVER = ROOT / "HANDOVER.md"
VERIFY = ROOT / ".devin" / "verify-task.sh"

failures = []


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


source = SOURCE.read_text(encoding="utf-8")

restore_start = source.find("fn restore_accepted_proxy_client_blocking")
require(restore_start >= 0, "missing restore_accepted_proxy_client_blocking helper")
if restore_start >= 0:
    restore_end = source.find("\nfn prepare_accepted_proxy_client", restore_start)
    require(restore_end > restore_start, "restore helper must precede preparation helper")
    restore_body = source[
        restore_start : restore_end if restore_end > restore_start else len(source)
    ]
    require(
        "stream.set_nonblocking(false)" in restore_body,
        "restore helper must explicitly clear nonblocking mode on the accepted socket",
    )
    require(
        "set_nonblocking(true)" not in restore_body,
        "restore helper must not re-enable nonblocking mode",
    )

require(
    "fn prepare_accepted_proxy_client" in source,
    "missing injected preparation helper for accepted explicit/transparent proxy clients",
)
require(
    "restore_blocking(&stream)?;" in source,
    "preparation must fail closed when blocking-mode restoration returns an error",
)

accept_start = source.find("fn proxy_loop")
accept_end = source.find("\n/// Which optional identity fields", accept_start)
require(accept_start >= 0 and accept_end > accept_start, "proxy_loop body not found")
if accept_start >= 0 and accept_end > accept_start:
    accept_body = source[accept_start:accept_end]
    prepare_pos = accept_body.find("prepare_accepted_proxy_client")
    spawn_pos = accept_body.find("thread::spawn(move || handle_client")
    require(prepare_pos >= 0, "ordinary accept loop does not prepare accepted clients")
    require(spawn_pos >= 0, "ordinary accept loop client handoff not found")
    if prepare_pos >= 0 and spawn_pos >= 0:
        require(
            prepare_pos < spawn_pos,
            "blocking restoration must occur before CONNECT/transparent tunnel handoff",
        )
    require(
        re.search(
            r"prepare_accepted_proxy_client\(\s*stream,\s*restore_accepted_proxy_client_blocking,?\s*\)",
            accept_body,
        )
        is not None,
        "ordinary accept loop must use the production blocking-mode restoration helper",
    )
    require(
        "Err(_) => continue" in accept_body,
        "blocking-mode restoration failure must close the client before request processing",
    )
    require(
        "set_nonblocking(true)" not in accept_body,
        "accepted clients must not be put back into nonblocking mode in proxy_loop",
    )

start_start = source.find("pub fn start_listener")
start_end = source.find("\nfn restore_accepted_proxy_client_blocking", start_start)
require(start_start >= 0 and start_end > start_start, "start_listener body boundary not found")
if start_start >= 0 and start_end > start_start:
    start_body = source[start_start:start_end]
    require(
        ".set_nonblocking(true)" in start_body,
        "ordinary explicit/transparent listeners must remain nonblocking for evented shutdown",
    )
    require(
        "AcceptWaiter::new" in start_body,
        "the evented accept-shutdown waiter design must remain in start_listener",
    )

for test_name in (
    "accepted_proxy_client_preparation_is_fail_closed_on_restore_error",
    "restore_accepted_proxy_client_blocking_clears_socket_nonblocking_mode",
    "connect_tunnel_passes_bytes_without_inspection",
    "proxy_stop_without_client_traffic_is_prompt",
):
    require(test_name in source, f"missing focused test: {test_name}")

require(
    "#[cfg(unix)]\n    fn unix_socket_nonblocking" in source,
    "direct socket-mode inspection must remain explicitly Unix-scoped and honest",
)

if DOC.is_file():
    doc = DOC.read_text(encoding="utf-8")
    require(
        "ordinary loopback explicit-proxy listeners" in doc,
        "docs/macos-ci.md must document the ordinary proxy accepted-socket repair",
    )
    require(
        "portable socket-mode introspection is unavailable on windows" in doc.lower(),
        "docs/macos-ci.md must state the direct-coverage platform boundary",
    )
else:
    failures.append("docs/macos-ci.md is missing")

if HANDOVER.is_file():
    handover = HANDOVER.read_text(encoding="utf-8")
    require(
        "MAC00-fix03 implementation state" in handover,
        "HANDOVER.md must record the MAC00-fix03 implementation state",
    )
else:
    failures.append("HANDOVER.md is missing")

if VERIFY.is_file():
    verify = VERIFY.read_text(encoding="utf-8")
    require(
        'if [ "$ID" = "MAC00-fix03" ]; then' in verify,
        "verify-task.sh must contain the MAC00-fix03 verification block",
    )
    require(
        "cargo test -p snm-daemon tls_proxy::tests::connect_tunnel_passes_bytes_without_inspection" in verify,
        "verify-task.sh must run the plain CONNECT byte-tunnel regression",
    )
else:
    failures.append(".devin/verify-task.sh is missing")

if failures:
    print("MAC00-fix03 static gate: FAIL")
    for failure in failures:
        print(f"- {failure}")
    sys.exit(1)

print("MAC00-fix03 static gate: PASS")
print("- ordinary listeners remain nonblocking for evented shutdown")
print("- accepted explicit/transparent clients are restored to blocking mode before request processing")
print("- restoration failure closes the client before CONNECT/transparent bytes are honored")
print("- focused injected-failure, Unix socket-mode, shutdown, and CONNECT pipeline tests are present")
print("- documentation and verify-task wiring are present")
