# MAC series: owner approval received (2026-12-26). Embed the strings below.

Rules:

All text below is approved and frozen. Copy it exactly. Do not change words, punctuation or capitalisation. If something looks wrong, stop and tell me.
These are keyed strings. Add them to the existing string store, and keep Hungarian empty for now.
This releases three parts: MAC03b (strings and UI wiring), the MAC04 status strings, and the MAC08 README section. The rest of the MAC rows stay as before.

## MAC03b: Firewall editor on macOS. Disable the controls on macOS and show the one-line reason next to each.

fw.macos.program_unavailable = Not available on macOS: rules cannot match a single program.
fw.macos.prompt_unavailable = Not available on macOS: the firewall cannot pause a connection to ask you.
fw.macos.until_exit_unavailable = Not available on macOS: the firewall cannot tell when a program closes.
fw.macos.pin_unavailable = Not available on macOS: rules cannot check the contents of a program file.

Wire them to: the program picker, the prompt action, the until-app-exits lifetime and the SHA-256 pin field. Add a test that renders the editor state for macOS, and one for Linux and Windows showing no change.

## MAC04: enforcement status. Show the text in the existing firewall status area, using the state from pf_enforcement_state.

daemon.enforcement.active = Firewall rules are active.
daemon.enforcement.anchor_missing = The firewall rules are not active. macOS removed the link to them, and the app is restoring it.
daemon.enforcement.anchor_missing_gave_up = The firewall rules are not active. The app could not restore the link to them.
daemon.enforcement.pf_disabled = The firewall rules are not active. The macOS packet filter is switched off.
daemon.enforcement.anchor_empty = The firewall rules are not active. The rule set loaded into macOS is empty.
daemon.enforcement.unknown = The app could not check whether the firewall rules are active.

Use anchor_missing_gave_up once the 3 repairs in an hour are used up. Add a test for each state, using the fixture texts from the MAC04 spec.

## MAC01 (already approved earlier):

daemon.install_path_insecure = The firewall service is installed in a folder that other users can change.

## MAC08: README. Add this section under the macOS install heading, exactly as written:

### Installing on macOS (unsigned build)

The macOS download is not notarized by Apple, so macOS asks you to confirm it the first time you open it. Only download it from this project's Releases page.

1\. Open the disk image and drag Space Net Monitor to Applications.
2\. Open the app once. macOS says it cannot verify it. Close that message.
3\. Open System Settings, then Privacy & Security. Scroll down and choose Open Anyway next to Space Net Monitor. Enter your password.
4\. On macOS 14 and earlier you can instead right-click the app and choose Open.

Add a test or gate that checks this section is present in README.md and that its heading matches. Do not add anything about Developer ID or notarization steps. The release.yml changes in MAC08 (no --deep, plus the verify step) go ahead as already written.
