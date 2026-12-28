#!/usr/bin/env python3
"""Read-only MAC11 static gate for macOS capture buffer sizing and WM02 oracles."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
failures: list[str] = []


def read(relative: str) -> str:
    path = ROOT / relative
    if not path.is_file():
        failures.append(f"missing {relative}")
        return ""
    return path.read_text(encoding="utf-8")


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


def require_text(text: str, needle: str, where: str) -> None:
    if needle not in text:
        failures.append(f"{where} missing required text: {needle}")


capture = read("crates/snm-app/src/capture.rs")
probe_manifest = read(".devin/mac11-capture-probe/Cargo.toml")
probe_lib = read(".devin/mac11-capture-probe/src/lib.rs")
probe_lock_path = ROOT / ".devin/mac11-capture-probe/Cargo.lock"
gitignore = read(".gitignore")
validation = read("docs/platform-validation.md")
capture_doc = read("docs/capture-helper.md")
readme = read("README.md")
requirements = read("REQUIREMENTS.md")
changelog = read("CHANGELOG.md")
agents = read("AGENTS.md")
handover = read("HANDOVER.md")
verify = read(".devin/verify-task.sh")
automation = read(".devin/README.md")

for needle, message in [
    ("const MACOS_CAPTURE_BUFFER_BYTES: c_int = 2 * 1024 * 1024;", "2 MiB macOS buffer constant missing or changed"),
    ("type Create = unsafe extern \"C\" fn(*const c_char, *mut c_char) -> *mut PcapT;", "pcap_create function type missing"),
    ("type Activate = unsafe extern \"C\" fn(*mut PcapT) -> c_int;", "pcap_activate function type missing"),
    ("optional_symbol(&lib, b\"pcap_create\\0\")", "dynamic pcap_create lookup missing"),
    ("optional_symbol(&lib, b\"pcap_set_buffer_size\\0\")", "dynamic pcap_set_buffer_size lookup missing"),
    ("optional_symbol(&lib, b\"pcap_activate\\0\")", "dynamic pcap_activate lookup missing"),
    ("enum CaptureHostPlatform", "platform-input enum missing"),
    ("fn capture_open_configuration(platform: CaptureHostPlatform)", "platform-injected open configuration missing"),
    ("CaptureHostPlatform::Macos => Some(MACOS_CAPTURE_BUFFER_BYTES)", "macOS input does not select the 2 MiB buffer"),
    ("CaptureHostPlatform::Linux\n            | CaptureHostPlatform::Windows\n            | CaptureHostPlatform::Other => None", "Linux/Windows/other inputs do not preserve the no-buffer-override shape"),
    ("fn capture_activation_steps(config: CaptureOpenConfiguration)", "testable activation-step plan missing"),
    ("CaptureActivationStep::SetBufferSizeBytes(buffer_size)", "buffer-size activation step missing"),
    ("steps.push(CaptureActivationStep::Activate);", "activation step is not explicitly last after options"),
    ("impl FnMut(&T, CaptureActivationStep) -> Result<(), String>", "activation application is not injected"),
    ("close(&handle);\n        Err(error)", "failure path does not close the inactive handle before returning"),
    ("libpcap does not provide the activation APIs required", "missing activation symbols do not produce an explicit failure"),
    ("CaptureActivationStep::Activate => unsafe { (api.activate)(ptr) }", "production pcap_activate step missing"),
    ("result < 0", "positive pcap_activate warnings are not distinguished from negative errors"),
    ("Self::open_configured(lib, device, &name, configuration)?", "configured macOS activation path is not selected"),
    ("(lib.open_live)(", "legacy pcap_open_live path missing"),
    ("configuration.snapshot_length", "legacy open does not retain the configured snapshot length"),
    ("configuration.promiscuous", "legacy open does not retain the configured promiscuous-mode value"),
    ("configuration.timeout_ms", "legacy open does not retain the configured timeout"),
    ("fn open_configured(", "configured create/activate open helper missing"),
    ("let api = ConfiguredCaptureApi::load(lib, device)?;", "configured open does not require the complete activation API"),
    ("let ptr = unsafe { (api.create)(name.as_ptr(), errbuf.as_mut_ptr()) };", "configured open does not use pcap_create"),
    ("apply_capture_activation_step(lib, &api, *handle, step)", "configured open does not use the injected activation interpreter"),
    ("(lib.close)(*handle)", "configured open failure does not close through pcap_close"),
    ("fn macos_capture_configuration_requests_two_mib_buffer_before_activation", "macOS exact-order/buffer unit test missing"),
    ("fn non_macos_capture_configurations_keep_the_legacy_open_live_shape", "non-macOS regression unit test missing"),
    ("fn configured_activation_applies_steps_in_order_and_returns_the_handle_on_success", "injected success-order unit test missing"),
    ("fn configured_activation_stops_at_the_first_failure_and_closes_the_inactive_handle", "injected fail-closed unit test missing"),
    ("fn missing_configured_capture_symbols_are_reported_in_required_order", "injected missing-symbol unit test missing"),
    ("fn activation_failure_classification_preserves_positive_activate_warnings", "activation warning/error classification unit test missing"),
]:
    require_text(capture, needle, "capture.rs")

# The configured activation branch must be selected by injected configuration,
# not by putting untestable decision logic inside a macOS cfg block.
require(
    "if cfg!(target_os = \"macos\")" in capture,
    "host platform is not exposed through the compile-time cfg! input used by the testable configuration path",
)
require(
    "CaptureHostPlatform::Macos => Some(MACOS_CAPTURE_BUFFER_BYTES)" in capture
    and "CaptureHostPlatform::Linux" in capture
    and "CaptureHostPlatform::Windows" in capture,
    "platform configuration is not explicit for macOS and the non-macOS regression inputs",
)

for needle, message in [
    ('name = "mac11-capture-probe"', "probe package name missing"),
    ('snm-core = { path = "../../crates/snm-core" }', "probe does not use the real snm-core path dependency"),
    ('libloading = "=0.9.1"', "probe does not pin the real libloading dependency"),
    ('getrandom = "=0.4.4"', "probe does not pin the real getrandom dependency"),
    ('tempfile = "=3.27.0"', "probe does not pin the real tempfile dependency"),
    ('libc = "=0.2.191"', "probe does not pin libc for Unix/macOS typechecking"),
]:
    require_text(probe_manifest, needle, "mac11-capture-probe/Cargo.toml")

for needle, message in [
    ('#[path = "../../../crates/snm-app/src/control.rs"]', "probe does not compile the real control.rs"),
    ('#[path = "../../../crates/snm-app/src/capture.rs"]', "probe does not compile the real capture.rs"),
    ("pub use control::ControlState;", "probe does not satisfy capture's real ControlState type"),
    ("pub mod capture;", "probe does not expose the real capture module"),
]:
    require_text(probe_lib, needle, "mac11-capture-probe/src/lib.rs")
require(
    "snm-app-ui" not in probe_manifest and "\nsnm-app =" not in probe_manifest,
    "compile probe must not compile snm-app or the Slint UI crate",
)
require(probe_lock_path.is_file() and probe_lock_path.stat().st_size > 0, "probe Cargo.lock missing or empty")
require_text(gitignore, ".devin/mac11-capture-probe/target/", ".gitignore")

for needle, message in [
    ("### M-12 — Packet-capture startup and drop accounting", "M-12 macOS capture validation section missing"),
    ("live packets appear within 5 seconds of capture start", "WM02 live-packet five-second oracle missing"),
    ("first nonzero packet count", "live-packet oracle does not require actual packet evidence"),
    ("Sixty-second download drop oracle", "WM02 60-second download oracle missing"),
    ("the `dropped` counter remains exactly `0` at every sample", "zero-drop oracle missing or weakened"),
    ("full 60-second observation window", "download oracle does not require the full duration"),
    ("deliberately skips a before/after drop-rate comparison", "owner-skipped before/after measurement boundary missing"),
    ("not a before/after measurement of the MAC11 buffer-size change", "M-12 does not prohibit a false before/after measurement claim"),
    ("interface-dropped", "interface-drop evidence boundary missing"),
]:
    require_text(validation, needle, "docs/platform-validation.md")

for needle, message in [
    ("## macOS activation-time buffer request", "capture-helper macOS buffer documentation missing"),
    ("`pcap_set_buffer_size` before activation", "capture-helper does not document pre-activation buffer sizing"),
    ("Linux, Windows, and other platforms keep that legacy open shape", "non-macOS behavior boundary missing"),
    ("unactivated handle is closed", "failure cleanup documentation missing"),
    ("owner explicitly skipped the real-Mac before/after drop measurement", "owner-skipped measurement boundary missing"),
    ("no drop-rate improvement or runtime benefit is claimed", "capture-helper does not prohibit an unmeasured benefit claim"),
    (".devin/mac11-capture-probe", "capture-helper does not document the compile probe"),
    ("no macOS binary was executed", "capture-helper does not state the no-runtime boundary"),
]:
    require_text(capture_doc, needle, "docs/capture-helper.md")

for text, name in [
    (readme, "README.md"),
    (requirements, "REQUIREMENTS.md"),
    (changelog, "CHANGELOG.md"),
]:
    require_text(text, "2 MiB", name)
    require_text(text, "pcap_open_live", name)

require_text(requirements, "request a 2 MiB libpcap capture buffer", "REQUIREMENTS.md")
require_text(readme, "no real-Mac runtime or before/after drop measurement is claimed", "README.md")
require_text(changelog, "owner explicitly skipped the before/after drop comparison", "CHANGELOG.md")
require_text(agents, "macOS handles request a 2 MiB libpcap capture buffer", "AGENTS.md")
require_text(handover, "MAC11 implementation state", "HANDOVER.md")
require_text(handover, "real-Mac before/after drop comparison remains skipped", "HANDOVER.md")

for forbidden in [
    "measured drop-rate improvement",
    "proven drop-rate improvement",
    "real-Mac runtime validated",
    "before/after comparison passed",
]:
    for text, name in [
        (validation, "docs/platform-validation.md"),
        (capture_doc, "docs/capture-helper.md"),
        (readme, "README.md"),
        (requirements, "REQUIREMENTS.md"),
        (changelog, "CHANGELOG.md"),
        (handover, "HANDOVER.md"),
    ]:
        require(forbidden not in text, f"{name} contains forbidden measurement claim: {forbidden}")

require_text(verify, 'if [ "$ID" = "MAC11" ]; then', "verify-task.sh")
require_text(verify, "check-mac11-capture-buffer.py", "verify-task.sh")
require_text(verify, "mac11-capture-probe/Cargo.toml --target x86_64-apple-darwin --tests", "verify-task.sh")
require_text(verify, "capture::tests::", "verify-task.sh")
require_text(automation, "check-mac11-capture-buffer.py", ".devin/README.md")
require_text(automation, "mac11-capture-probe", ".devin/README.md")

if failures:
    print("MAC11 capture-buffer static gate FAILED:", file=sys.stderr)
    for failure in failures:
        print(f"- {failure}", file=sys.stderr)
    sys.exit(1)

print("MAC11 capture-buffer static gate PASS")
print("- macOS uses an explicit create/configure/activate path with a 2 MiB pre-activation buffer request")
print("- Linux/Windows capture opening remains on the legacy pcap_open_live shape")
print("- WM02 M-12 records the live-packet and 60-second zero-drop oracles without claiming the skipped measurement")
