#!/usr/bin/env python3
"""Read-only MAC02 static gate for the capture-helper token handshake."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
CAPTURE = ROOT / "crates" / "snm-app" / "src" / "capture.rs"
MAIN = ROOT / "crates" / "snm-app" / "src" / "main.rs"
MANIFEST = ROOT / "crates" / "snm-app" / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
README = ROOT / "README.md"
DOC = ROOT / "docs" / "capture-helper.md"
VALIDATION = ROOT / "docs" / "platform-validation.md"
VERIFY = ROOT / ".devin" / "verify-task.sh"

failures = []


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


capture = CAPTURE.read_text(encoding="utf-8")
main = MAIN.read_text(encoding="utf-8")
manifest = MANIFEST.read_text(encoding="utf-8")
lock = LOCK.read_text(encoding="utf-8")
readme = README.read_text(encoding="utf-8")
doc = DOC.read_text(encoding="utf-8") if DOC.exists() else ""
validation = VALIDATION.read_text(encoding="utf-8")
verify = VERIFY.read_text(encoding="utf-8")

for needle, message in [
    ("const CAPTURE_HELPER_PROTOCOL_VERSION: u8 = 2;", "internal helper protocol constant is not bumped to 2"),
    ("const CAPTURE_HELPER_TOKEN_BYTES: usize = 32;", "32-byte token size constant missing"),
    ("const CAPTURE_HELPER_TOKEN_TIMEOUT: Duration = Duration::from_secs(2);", "2-second handshake timeout constant missing"),
    ("getrandom::fill(&mut token)", "token generation does not use the existing getrandom dependency"),
    ("tempfile::NamedTempFile::new()", "token file is not a tempfile::NamedTempFile"),
    ("file.into_temp_path()", "token file handle is not closed into a path before the helper opens it"),
    ("fn encode_helper_token", "hex token encoder missing"),
    ("fn decode_helper_token", "strict hex token decoder missing"),
    ("fn verify_helper_token", "pure verify_helper_token function missing"),
    ("stream.read_exact(&mut actual).is_err()", "token verifier does not require exactly 32 bytes"),
    ("difference |= actual_byte ^ expected_byte;", "constant-time token comparison shape missing"),
    ("fn read_helper_token_file", "helper-side token file reader missing"),
    ("fn restore_accepted_capture_helper_blocking", "accepted-stream blocking restoration helper missing"),
    ("fn prepare_accepted_capture_helper(", "injected accepted-stream preparation helper missing"),
    ("restore_blocking(&stream)?;\n    install_read_timeout(&stream)?;", "blocking restoration does not strictly precede timeout installation"),
    ("fn prepare_accepted_capture_helper_for_handshake", "production accepted-stream handshake preparation wrapper missing"),
]:
    require(needle in capture, message)

helper_start = capture.find("pub fn run_capture_helper")
helper_end = capture.find("#[cfg(any(target_os = \"macos\", test))]", helper_start)
require(helper_start >= 0 and helper_end > helper_start, "run_capture_helper body not found")
if helper_start >= 0 and helper_end > helper_start:
    helper_body = capture[helper_start:helper_end]
    positions = [
        helper_body.find("read_helper_token_file(token_file)?"),
        helper_body.find("write_all(&token)"),
        helper_body.find("write_helper_frame(&mut stream"),
    ]
    require(
        all(position >= 0 for position in positions) and positions == sorted(positions),
        "helper must read the token file and write the raw token before the first frame",
    )
    require(
        "std::fs::remove_file" not in helper_body and ".close()" not in helper_body,
        "helper must not delete the token file",
    )

for needle, message in [
    (".arg(token_file)", "Linux pkexec command does not pass the token file argument"),
    ("shell_quote(token_file)", "macOS token path is not passed through shell_quote"),
    ("powershell_process_argument_quote(token_file)", "Windows token path is not passed through the PowerShell argument quoting helper"),
    ("format!(\"\\\"{}\\\"\", powershell_quote(value))", "Windows process argument quoting does not preserve spaces while escaping apostrophes"),
    ("fn spawn_privileged_helper(\n    port: u16,\n    encoded_devices: &str,\n    token_file: &str,", "spawn_privileged_helper does not accept the token file path"),
]:
    require(needle in capture, message)

for needle, message in [
    ("prepare_accepted_capture_helper_for_handshake(stream)", "accept loop does not prepare the accepted stream through the fail-closed helper"),
    (".set_read_timeout(Some(CAPTURE_HELPER_TOKEN_TIMEOUT))", "accepted helper connection does not receive the 2-second read timeout"),
    ("verify_helper_token(&mut stream, &expected_token)", "accepted connection is not authenticated before use"),
    ("path.close()", "successful handshake does not delete the token file"),
    (".set_read_timeout(None)", "successful handshake does not clear the temporary read timeout"),
    ("Duration::from_secs(45)", "existing 45-second permission-prompt limit is missing"),
]:
    require(needle in capture, message)

accept_start = capture.find("let stream = loop {")
accept_end = capture.find("stream.set_nodelay(true).ok();", accept_start)
require(accept_start >= 0 and accept_end > accept_start, "capture accept loop not found")
if accept_start >= 0 and accept_end > accept_start:
    accept_body = capture[accept_start:accept_end]
    prepare_at = accept_body.find("prepare_accepted_capture_helper_for_handshake(stream)")
    verify_at = accept_body.find("verify_helper_token(&mut stream, &expected_token)")
    require(
        prepare_at >= 0 and verify_at > prepare_at,
        "accepted streams must be restored to blocking mode and given the timeout before token verification",
    )

for needle, message in [
    ("fn helper_token_file_contains_64_hex_chars_and_decodes_to_the_random_token", "token file shape/mode test missing"),
    ("fn verify_helper_token_accepts_the_correct_token", "correct-token test missing"),
    ("fn verify_helper_token_rejects_a_wrong_token", "wrong-token test missing"),
    ("fn verify_helper_token_rejects_short_and_empty_streams", "short/empty-stream tests missing"),
    ("fn verify_helper_token_rejects_a_slow_stream_that_times_out", "mock timeout test missing"),
    ("std::io::ErrorKind::TimedOut", "mock timeout does not inject a timeout error"),
    ("fn accepted_capture_helper_preparation_restores_blocking_before_timeout", "blocking-before-timeout ordering test missing"),
    ("fn accepted_capture_helper_preparation_is_fail_closed_on_restore_error", "injected restoration-failure fail-closed test missing"),
    ("fn accepted_capture_helper_preparation_is_fail_closed_on_timeout_error", "injected timeout-failure fail-closed test missing"),
    ("fn restore_accepted_capture_helper_blocking_clears_socket_nonblocking_mode", "direct nonblocking restoration test missing"),
    ("fn handshake_preparation_clears_socket_nonblocking_mode", "production nonblocking handshake-preparation test missing"),
    ("fn verify_helper_token_rejects_the_old_frame_header_first_protocol", "old frame-header-first protocol rejection test missing"),
    ("fn macos_helper_command_quotes_a_token_path_with_space_and_apostrophe", "macOS quoting test missing"),
    ("fn windows_helper_script_quotes_a_token_path_with_space_and_apostrophe", "Windows quoting test missing"),
]:
    require(needle in capture, message)

require(
    'if args.len() == 5 && args[1] == "--capture-helper"' in main
    and "run_capture_helper(port, &args[3], &args[4])?" in main,
    "main does not parse the new --capture-helper <port> <devices> <tokenfile> shape",
)
require('getrandom = "=0.4.4"' in manifest, "snm-app manifest lacks the pinned existing getrandom dependency")
require('tempfile = "=3.27.0"' in manifest, "snm-app manifest lacks the pinned existing tempfile dependency")
require(
    '"getrandom 0.4.4",' in lock and '"tempfile",' in lock,
    "Cargo.lock does not record getrandom/tempfile as snm-app dependencies",
)

require(
    "one-time 32-byte random helper token" in readme
    and "not a security boundary against a process already running as the same desktop user" in readme,
    "README does not document the capture-helper token behavior and same-user boundary",
)
require(
    "Capture helper token handshake" in doc
    and "protocol version 2" in doc
    and "same desktop user" in doc
    and "not runtime validation" in doc,
    "docs/capture-helper.md lacks the design, boundary, and evidence-status documentation",
)
require(
    "packet-capture helper authentication" in validation,
    "platform-validation scope does not include capture-helper authentication",
)
require(
    'if [ "$ID" = "MAC02" ]; then' in verify and "check-mac02-capture-token.py" in verify,
    "verify-task.sh lacks the MAC02 verification block",
)

if failures:
    for failure in failures:
        print(f"MAC02 gate failure: {failure}", file=sys.stderr)
    sys.exit(1)

print("MAC02 capture-helper token static gate passed")
