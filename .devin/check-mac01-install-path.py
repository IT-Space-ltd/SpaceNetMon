#!/usr/bin/env python3
"""Read-only MAC01 static gate for the hardened macOS daemon install path."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
SERVICE = ROOT / "crates" / "snm-daemon" / "src" / "service.rs"
PLIST = ROOT / "packaging" / "macos" / "com.spacenetmon.daemon.plist"
CORE = ROOT / "crates" / "snm-core" / "src" / "lib.rs"
STATE = ROOT / "crates" / "snm-daemon" / "src" / "state.rs"
SERVER = ROOT / "crates" / "snm-daemon" / "src" / "server.rs"
APP_STRINGS = ROOT / "crates" / "snm-app" / "src" / "service_install.rs"
APP_UI = ROOT / "crates" / "snm-app" / "src" / "firewall_ui.rs"
README = ROOT / "README.md"
VALIDATION = ROOT / "docs" / "platform-validation.md"
VERIFY = ROOT / ".devin" / "verify-task.sh"

failures = []


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


service = SERVICE.read_text(encoding="utf-8")
plist = PLIST.read_text(encoding="utf-8")
core = CORE.read_text(encoding="utf-8")
state = STATE.read_text(encoding="utf-8")
server = SERVER.read_text(encoding="utf-8")
app_strings = APP_STRINGS.read_text(encoding="utf-8")
app_ui = APP_UI.read_text(encoding="utf-8")
readme = README.read_text(encoding="utf-8")
validation = VALIDATION.read_text(encoding="utf-8")
verify = VERIFY.read_text(encoding="utf-8")

new_path = "/Library/PrivilegedHelperTools/com.spacenetmon.daemon"
legacy_path = "/usr/local/libexec/spacenetmond"

plist_start = service.find('const MACOS_PLIST: &str = r#"')
require(plist_start >= 0, "embedded MACOS_PLIST raw string not found")
if plist_start >= 0:
    content_start = plist_start + len('const MACOS_PLIST: &str = r#"')
    content_end = service.find('"#;', content_start)
    require(content_end > content_start, "embedded MACOS_PLIST terminator not found")
    if content_end > content_start:
        embedded = service[content_start:content_end]
        require(embedded == plist, "embedded and packaged launchd plists differ")
require(new_path in plist, "packaged plist does not use the PrivilegedHelperTools path")
require(
    f"<string>{new_path}</string><string>run</string>" in plist,
    "packaged plist ProgramArguments must be the helper path plus run",
)
require(legacy_path not in plist, "packaged plist still references the legacy libexec path")
require(
    f'const INSTALL_BIN: &str = "{new_path}";' in service,
    "INSTALL_BIN does not use the hardened helper path",
)
require(
    f'const LEGACY_INSTALL_BIN: &str = "{legacy_path}";' in service,
    "legacy install path constant missing for migration/uninstall",
)

for needle, message in [
    ("pub(crate) enum PathCheckError", "PathCheckError enum missing"),
    ("pub(crate) fn check_root_owned_path", "pure check_root_owned_path missing"),
    ("uid_of: impl Fn(&Path) -> io::Result<u32>", "uid callback is not injected"),
    ("mode_of: impl Fn(&Path) -> io::Result<u32>", "mode callback is not injected"),
    ("SYMLINK_FILE_TYPE: u32 = 0o120000", "symlink file-type rejection missing"),
    ("GROUP_OR_OTHER_WRITE: u32 = 0o022", "group/other write-bit rejection missing"),
    ("current = candidate.parent();", "checker must walk every ancestor"),
    ("root_owned_path_accepts_root_owned_nonwritable_binary_and_ancestors", "all-fine fixture test missing"),
    ("root_owned_path_rejects_group_writable_file", "group-writable file test missing"),
    ("root_owned_path_rejects_other_writable_parent", "other-writable parent test missing"),
    ("root_owned_path_rejects_nonroot_owned_homebrew_style_ancestor", "non-root ancestor test missing"),
    ("root_owned_path_rejects_a_symlink_anywhere_in_the_path", "symlink rejection test missing"),
    ("fn chown_root_wheel", "root:wheel ownership helper missing"),
    ("std::os::unix::fs::chown(path, Some(0), Some(0))", "root:wheel chown syscall helper missing"),
    ("fn set_mode_0755", "mode helper missing"),
    ("fs::Permissions::from_mode(0o755)", "mode 0755 permission construction missing"),
    ("chown_root_wheel(install_dir)?;", "install does not chown helper directory root:wheel"),
    ("chown_root_wheel(dest_path)?;", "install does not chown helper binary root:wheel"),
    ("set_mode_0755(install_dir)?;", "install does not force helper directory mode 0755"),
    ("set_mode_0755(dest_path)?;", "install does not force helper binary mode 0755"),
    ("refusing to install the daemon at an insecure path", "install must refuse an insecure final path"),
    ("xattr", "quarantine removal command missing"),
    ("com.apple.quarantine", "quarantine attribute name missing"),
    ("verify in WM02", "quarantine behavior must be marked verify-in-WM02"),
    ("LEGACY_INSTALL_BIN", "legacy migration/removal wiring missing"),
]:
    require(needle in service, message)

require(
    core.count("pub install_path_insecure: bool") == 2
    and "#[serde(default)]" in core
    and "pub const IPC_PROTOCOL_VERSION: u16 = 11;" in core,
    "DaemonStatus/FirewallDaemonStatus lack the additive serde-default install_path_insecure flags or the unchanged additive-compatible protocol version is missing",
)
require(
    "service::check_own_install_path()" in state,
    "daemon startup does not evaluate its own install path",
)
require(
    "status.install_path_insecure = guard.install_path_insecure" in server,
    "IPC firewall status does not surface the startup install-path flag",
)
require(
    "install_path_insecure: guard.install_path_insecure" in server,
    "general daemon status does not surface the startup install-path flag",
)
require(
    'DAEMON_INSTALL_PATH_INSECURE_KEY: &str = "daemon.install_path_insecure"' in app_strings,
    "approved keyed string constant missing",
)
require(
    "The firewall service is installed in a folder that other users can change." in app_strings,
    "exact approved install-path warning text missing",
)
require(
    "firewall_diagnostic_text" in app_ui
    and "DAEMON_INSTALL_PATH_INSECURE_KEY" in app_ui
    and "install_path_insecurity_uses_exact_keyed_warning_in_existing_diagnostic_area" in app_ui,
    "existing firewall diagnostic area does not display/test the keyed warning",
)

require(new_path in readme, "README macOS section does not name the hardened helper path")
require(legacy_path in readme, "README macOS section does not document legacy migration")
require(new_path in validation, "platform validation does not name the hardened helper path")
require(
    "root-owned with no group/other write bit" in validation,
    "platform validation lacks the ancestry ownership/mode oracle",
)
require(
    "xattr -l /Library/PrivilegedHelperTools/com.spacenetmon.daemon" in validation,
    "WM02 platform validation lacks the installed-helper quarantine evidence step",
)
require(
    'if [ "$ID" = "MAC01" ]; then' in verify and "check-mac01-install-path.py" in verify,
    "verify-task.sh lacks the MAC01 verification block",
)

if failures:
    for failure in failures:
        print(f"MAC01 gate failure: {failure}", file=sys.stderr)
    sys.exit(1)

print("MAC01 install-path static gate passed")
