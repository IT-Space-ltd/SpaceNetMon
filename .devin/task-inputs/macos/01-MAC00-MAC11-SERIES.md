# MAC series: macOS fixes (owner input, recorded verbatim 2026-12-25/26)

Global rules

One row per run, in the order of the table. Use taskfile.sh add, with the details under ## Task details. Pass all existing gates. Run heavy commands through run-capped.sh.
Devin cannot run macOS code. Write every new check as a platform-independent function with injected inputs (a uid, a path, command output text), so it is unit-tested on Linux. Call it from #[cfg(target_os = "macos")] code. Never put logic that can only be tested on a Mac in a cfg block.
Don't change any approved card text. The only text change allowed is in MAC03, exactly as written there.
No new daemon IPC commands, no new threads, no new polling timers. Use the existing maintenance tick (the 30-second slow tick in server.rs).
If a fact or API is missing, mark that row blocked-manual with the missing item named. Don't guess.
After each row, update docs/ and add a verify block to verify-task.sh.

| Row | Task | Starts when |
|---|---|---|
| MAC00 | macOS CI job | now |
| MAC01 | Daemon install location and ownership | MAC00 |
| MAC02 | Capture helper token | MAC00 |
| MAC03 | Platform-aware blocking text, adjust actions | MAC00 |
| MAC03b | macOS firewall UI strings | blocked-manual until owner approves strings |
| MAC04 | pf anchor self-check | MAC01 |
| MAC05 | QoS classes on background threads | after PF15 numbers (blocked-manual) |
| MAC06 | Socket listing cost | after PF15 numbers (blocked-manual) |
| MAC07 | Identity subprocess cache | MAC00 |
| MAC08 | Unsigned-build instructions and signing cleanup | MAC00 |
| MAC09 | Daemon log volume | needs a real Mac (blocked-manual) |
| MAC10 | Info.plist metadata | MAC00 |
| MAC11 | Capture buffer and live check | needs a real Mac (blocked-manual) |

## MAC00: macOS CI job

Goal: the macOS-only code compiles and its tests run on every push.

VERIFY first: does .github/workflows/ci.yml already have a macOS job? If it does, only add what's missing below.
Add a job on macos-latest that runs: cargo check for the whole workspace, cargo clippy with the same flags as the Linux job, and cargo test for snm-fw, snm-daemon, snm-dns, snm-core and snm-app (the existing #[cfg(test)] macOS tests, such as the notifier bundle-id tests, must actually run).
Add a second target check on the same job: cargo check --target x86_64-apple-darwin.
Same caching and timeout as the Linux job. It is not part of quality-gate.sh, since that runs locally on Linux. Add a line to HANDOVER.md saying the macOS job is the gate for macOS code.
Done when the job is green on the current branch HEAD. If tests fail on macOS today, list them and don't fix them in this row. Add them as MAC00-fix rows.

## MAC01: daemon install location and ownership

Problem: the daemon (root) is installed at /usr/local/libexec/spacenetmond. On Intel Macs with Homebrew, /usr/local/libexec is often user-writable, so a user process can replace a binary that launchd runs as root.

Changes:

New install path: /Library/PrivilegedHelperTools/com.spacenetmon.daemon (Apple's convention for root helpers, named after the launchd label). Change it in three places: INSTALL_BIN and MACOS_PLIST in service.rs, and packaging/macos/com.spacenetmon.daemon.plist. Keep the two plists identical (add a test that compares them).
New pure function check_root_owned_path(path, uid_of, mode_of) -> Result<(), PathCheckError> in snm-daemon. It walks the path and every ancestor up to /. Each must be owned by uid 0 and have no group-write or other-write bit set. uid_of and mode_of are injected so Linux tests can use fakes. Tests: all fine; the file writable by group; the parent writable by other; an ancestor owned by a non-root uid (the Homebrew case); a symlink anywhere in the path (reject).
install_macos:
create the folder if missing with mode 0755 owned by root:wheel (std::os::unix::fs::chown and set_permissions);
copy the binary, then chown root:wheel and mode 0755;
run check_root_owned_path on the final path and refuse to install if it fails, with the failing path in the message;
remove the quarantine attribute from the installed binary, best effort (xattr -d com.apple.quarantine <path>, ignore failure). Mark this "verify in WM02".
Migration: if /usr/local/libexec/spacenetmond exists, bootout the service, delete the old binary, write the new plist, bootstrap. If deletion fails, warn but continue.
uninstall_macos removes both the new and the old path.
On every daemon start, run check_root_owned_path on its own path. If it fails, keep running (don't leave the user unprotected) but log a warning and set a install_path_insecure: true flag in the daemon status. Show it in the existing firewall status area using the existing warning mechanism. No new card, no new text beyond one keyed string: daemon.install_path_insecure: "The firewall service is installed in a folder that other users can change." Owner approved this exact sentence.
Docs: docs/ install notes and the README macOS section list the new path.

Done when the pure tests pass on Linux, the macOS CI job is green, and the verify block asserts both plists match and name the new path.

## MAC02: capture helper token

Problem: the app listens on 127.0.0.1:<random port> and accepts the first connection. A local process can connect first and feed fake packets.

Design (shared by Linux, macOS, Windows, since the channel is shared):

Before spawning the helper, the app creates a token file: tempfile::NamedTempFile (created with O_EXCL, mode 0600), containing 32 random bytes as 64 hex characters. VERIFY a random source already in the dependency tree (getrandom, rand or /dev/urandom through std). Do not add a new crate.
The helper command line gets one more argument: the token file path. Update --capture-helper <port> <devices> <tokenfile> on all three platforms (pkexec, osascript and Start-Process). The quoting helpers (shell_quote, powershell_quote) must be used for the new argument, with a test for a path containing a space and an apostrophe.
The helper reads the file, then sends the 32 raw token bytes as the first bytes on the stream, before any frame. It does not delete the file.
The app, after accept, sets a 2-second read timeout, reads exactly 32 bytes, and compares them in constant time. On any mismatch, short read or timeout: close the connection and continue accepting until the existing 45-second limit. On a match: delete the token file, clear the timeout, continue as today.
Pure function verify_helper_token(stream: &mut impl Read, expected: &[u8; 32]) -> bool with tests: correct token, wrong token, short read, empty stream, a slow stream (timeout through a mock).
Wire-compatibility: this changes the helper protocol. Bump an internal protocol constant. Since the helper is the same binary as the app, there is no cross-version case, but add a test that the app rejects a helper that sends a frame header first (the old protocol).

Done when the Linux tests pass, the macOS and Windows compile in CI, and the existing capture tests are unchanged.

## MAC03: platform-aware blocking text

Problem: on macOS, pf cannot match a program (macos_rule_support rejects program rules, prompt rules, until-app-exits lifetimes and SHA-256 pins). Cards that say "{app} loses network access" are false there.

Approved sentence (verbatim, keyed string assistant.macos.no_program_rules):

On this computer, rules cannot target a single program, so blocking applies to the destination instead.

Changes:

Render rule: on macOS, for every flagged card, render this sentence as one extra line directly after the if_blocked text. Don't change cards.json, the other goldens, or any card text. Linux and Windows output stays byte-identical.
Flag rule (computed by the card lint, not hand-listed): a card is flagged if its if_blocked contains {app}, or any of its steps contains the word "block" (case-insensitive). Add a lint test that regenerates the list. Commit the list as macos-flagged-cards.txt and send it to me for review before merging. I will check the list against the cards by eye.
Platform is an input, not a cfg: the renderer takes a Platform enum argument so the test can render the macOS variant on Linux.
Golden file: add macos-golden-renders.txt for the flagged cards in the macOS variant. The existing golden files must not change.
Adjust actions on macOS: any adjust action that would create a rule naming a program must not be offered on macOS. If the finding has a known destination, prefill a destination rule (IP or CIDR or hostname); if not, open the Firewall page with no prefill. VERIFY the adjust registry (assistant/adjust.rs) for which actions create program rules. List them in the PR notes. Add tests that render the adjust list per platform.
Coverage: the coverage report gets a column "macOS note shown" for flagged cards.

Done when the flagged list is approved, Linux goldens are unchanged, and macOS goldens exist.

## MAC03b: macOS firewall UI strings (waiting for approval)

I will send you short strings for the Firewall editor on macOS: the program picker, the prompt action, the until-app-exits lifetime and the SHA-256 pin field, each disabled with a one-line reason. Devin does not write them. Devin can prepare the code (disable the controls on macOS, keyed strings empty) and mark the row blocked-manual until the strings arrive.

## MAC04: pf anchor self-check

Problem: the rules are loaded through an anchor reference block in /etc/pf.conf. A major macOS update can restore that file, and enforcement would stop without notice. VERIFY first: find all callers of install_main_anchor_reference, and note whether anything re-checks it after startup.

Changes:

Pure function pf_enforcement_state(conf_text, pfctl_info_text, anchor_rules_text) -> EnforcementState with these states: Enforcing, NotEnforcing(AnchorReferenceMissing), NotEnforcing(PfDisabled), NotEnforcing(AnchorEmpty), Unknown. Tests use fixture text for each (Status: Enabled, Status: Disabled, an empty anchor, a conf missing the begin/end markers).
On the existing 30-second slow tick, only when the firewall is enabled, call pfctl -s info and pfctl -a <anchor> -s rules (read-only) and read /etc/pf.conf. No new thread.
On NotEnforcing(AnchorReferenceMissing), re-run the existing apply path once. Rate limit: at most once per 60 seconds and at most 3 attempts per hour. After that, stop retrying and keep reporting.
Report the state in the daemon status (additive field, versioned). Show it in the existing firewall status area using the existing mechanism. For the text, reuse existing strings if one exists for "not enforcing"; otherwise mark the string part blocked-manual and I'll supply it.
Cost: measure with check-cpu.sh and keep within the Part 0 budget (no more than +0.3 percentage points idle CPU or +2 wake-ups per second).

## MAC05 and MAC06: performance (waiting for PF15 numbers)

Don't start these until the real MacBook numbers from PF15 are back. Then:

MAC05: set the thread QoS class with pthread_set_qos_class_self_np at the top of the collector, DNS log writer and Scorecard worker threads (utility class, or background for the log writer). No change on other platforms. Keep it behind a small fn set_background_qos() with an empty body on non-macOS. Measure with the PF15 kit before and after.
MAC06: read socket_enum_us from the collector phase profile on a real Mac first. If it's more than 30 ms per tick at idle, propose an alternative (a cheaper socket listing, an owner cache like Linux's, a longer interval in Low Power Mode or on battery). Send me the numbers and the proposal before building anything.

## MAC07: identity subprocess cache

VERIFY where collect_signing_identity (codesign) and macos_service_identity (launchctl procinfo) results are stored. If there is no cache, add one.
Key: (executable path, modified time, size). Store: signing_identity, publisher. Use the existing snm_core::cache::LruCache with capacity 512. Cache failures (an unsigned or unreadable file) for 10 minutes so they aren't retried every tick.
Run these subprocesses one at a time (a Mutex around the spawn), and run them through taskpolicy -b if taskpolicy exists, so they run at background priority.
Tests: a fake command runner is injected. The same key calls it once; a changed modified time calls it again; a failure is not retried inside 10 minutes.

## MAC08: unsigned-build instructions and signing cleanup

You decided not to pay for Developer ID now, so we ship ad-hoc signed.

README: add a section "Installing on macOS (unsigned build)". It explains that the app is not notarized and gives the steps: open the app once, then System Settings, Privacy & Security, "Open Anyway", then enter your password. It adds the older-macOS variant (right-click, Open). I'll provide the exact wording for approval, so Devin adds the section as blocked-manual text.
release.yml: sign the two binaries, then sign the app bundle without --deep. Add a step codesign --verify --strict --verbose=2 "$app" and make the job fail if it fails. Keep ad-hoc signing (--sign -).
Do not add any notarization or Developer ID steps.

## MAC09: daemon log volume (needs a real Mac)

My earlier idea of a newsyslog entry would not work well. newsyslog renames the file, but the daemon keeps writing to the old one. So: after PF15 and WM02 runs on a Mac, record the bytes written per day to /var/log/spacenetmond.*.log at idle and under normal use. If it's under about 1 MB per day, do nothing and write the number into the docs. If it's more, the daemon needs its own size-capped log writer (two files of 2 MB each, reopened by the daemon itself). Don't build anything before the numbers.

## MAC10: Info.plist metadata

Add LSApplicationCategoryType = public.app-category.utilities.
Add NSHumanReadableCopyright. VERIFY the exact holder name and licence line from the repo's LICENSE file and use it unchanged.
Keep the version in step with the release check. For 2.0.0, Info.plist, nm-app/Cargo.toml and the NSIS installer must all change together. Add a test or gate that compares all three and fails if they differ.
VERIFY: when the window is hidden to the tray, does the Dock icon stay? If it does, report it as a question to me. Don't change behaviour.

## MAC11: capture buffer and live check (needs a real Mac)

In the WM02 platform kit, add checks: live packets appear within 5 seconds of starting capture, and the drop counter stays at 0 during a 60-second download.
If the code doesn't set the libpcap buffer size, set it to 2 MB on macOS (pcap_set_buffer_size) and note it in the PR. Compare the drop counter before and after on the Mac.
