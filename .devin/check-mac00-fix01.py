#!/usr/bin/env python3
"""Read-only MAC00-fix01 static gate for LAN-proxy accepted-socket mode repair."""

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

restore_start = source.find("fn restore_accepted_lan_client_blocking")
require(restore_start >= 0, "missing restore_accepted_lan_client_blocking helper")
if restore_start >= 0:
    restore_end = source.find("\nfn prepare_accepted_lan_client", restore_start)
    require(restore_end > restore_start, "restore helper must precede preparation helper")
    restore_body = source[restore_start:restore_end if restore_end > restore_start else len(source)]
    require(
        "stream.set_nonblocking(false)" in restore_body,
        "restore helper must explicitly clear nonblocking mode on the accepted socket",
    )
    require(
        "set_nonblocking(true)" not in restore_body,
        "restore helper must not re-enable nonblocking mode",
    )

require(
    "fn prepare_accepted_lan_client" in source,
    "missing injected preparation helper for accepted LAN clients",
)
require(
    "restore_blocking(&stream)?;" in source,
    "preparation must fail closed when blocking-mode restoration returns an error",
)

accept_start = source.find("fn lan_proxy_accept_loop")
accept_end = source.find("\nfn update_lan_proxy_state", accept_start)
require(accept_start >= 0 and accept_end > accept_start, "lan_proxy_accept_loop body not found")
if accept_start >= 0 and accept_end > accept_start:
    accept_body = source[accept_start:accept_end]
    reject_pos = accept_body.find("lan_proxy_rejected_total")
    prepare_pos = accept_body.find("prepare_accepted_lan_client")
    spawn_pos = accept_body.find("thread::spawn(move || handle_client")
    require(reject_pos >= 0, "LAN ACL rejection counter path is missing")
    require(prepare_pos >= 0, "accept loop does not prepare accepted clients")
    require(spawn_pos >= 0, "accept loop client handoff not found")
    if reject_pos >= 0 and prepare_pos >= 0 and spawn_pos >= 0:
        require(
            reject_pos < prepare_pos < spawn_pos,
            "ACL rejection must remain first, then blocking restoration, then tunnel handoff",
        )
    require(
        re.search(
            r"prepare_accepted_lan_client\(\s*stream,\s*restore_accepted_lan_client_blocking,?\s*\)",
            accept_body,
        )
        is not None,
        "accept loop must use the production blocking-mode restoration helper",
    )
    require(
        "Err(_) => continue" in accept_body,
        "blocking-mode restoration failure must close the client without CONNECT processing",
    )

bind_start = source.find("fn bind_lan_proxy_listener")
bind_end = source.find("\n/// Wait after a nonblocking accept", bind_start)
require(bind_start >= 0 and bind_end > bind_start, "LAN listener binding body not found")
if bind_start >= 0 and bind_end > bind_start:
    bind_body = source[bind_start:bind_end]
    require(
        ".set_nonblocking(true)" in bind_body,
        "the LAN listener itself must remain nonblocking for evented shutdown",
    )

for test_name in (
    "accepted_lan_client_preparation_is_fail_closed_on_restore_error",
    "restore_accepted_lan_client_blocking_clears_socket_nonblocking_mode",
    "lan_proxy_acl_allows_connect_pipeline_but_never_local_application_scope",
):
    require(test_name in source, f"missing focused test: {test_name}")

require(
    "#[cfg(unix)]\n    fn unix_socket_nonblocking" in source,
    "direct socket-mode inspection must remain explicitly Unix-scoped and honest",
)

if DOC.is_file():
    doc = DOC.read_text(encoding="utf-8")
    require(
        "accepted client sockets are explicitly restored to blocking mode" in doc,
        "docs/macos-ci.md must document the accepted-socket blocking-mode repair",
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
        "MAC00-fix01 implementation state" in handover,
        "HANDOVER.md must record the MAC00-fix01 implementation state",
    )
else:
    failures.append("HANDOVER.md is missing")

if VERIFY.is_file():
    verify = VERIFY.read_text(encoding="utf-8")
    require(
        'if [ "$ID" = "MAC00-fix01" ]; then' in verify,
        "verify-task.sh must contain the MAC00-fix01 verification block",
    )
    require(
        "cargo test -p snm-daemon tls_proxy::tests::lan_proxy" in verify,
        "verify-task.sh must run the focused LAN proxy tests",
    )
else:
    failures.append(".devin/verify-task.sh is missing")

if failures:
    print("MAC00-fix01 static gate: FAIL")
    for failure in failures:
        print(f"- {failure}")
    sys.exit(1)

print("MAC00-fix01 static gate: PASS")
print("- listener remains nonblocking for evented shutdown")
print("- accepted LAN clients are restored to blocking mode before CONNECT processing")
print("- restoration failure closes the client before any oracle response")
print("- ACL rejection remains ordered before socket preparation and tunnel handoff")
print("- focused injected-failure, Unix socket-mode, and LAN pipeline tests are present")
print("- documentation and verify-task wiring are present")
