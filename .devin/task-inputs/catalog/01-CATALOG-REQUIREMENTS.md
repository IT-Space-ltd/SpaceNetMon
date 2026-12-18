# Catalog improvements: detailed requirements (CB01 to CB05)

These requirements are based on the code at commit `8d2a525`. They were supplied by the owner in chat. Anything marked “verify” is not confirmed; no assumption in this file is a substitute for inspecting the current code and official evidence.

## 0. Facts the requirements build on

The bundled catalog is `crates/snm-app/assets/catalog.sqlite` (about 13 MB, schema 2). It is rebuilt by `cargo run -p snm-app --bin catalog-builder` from the files in `catalog-sources/`. The three files that matter here are:

- `core-entries.tsv` (13 columns);
- `core-identifiers.tsv` (5 columns);
- `core-process-aliases.tsv`.

The builder already enforces these rules:

- LF line endings;
- non-empty kind, platform, name, display name, summary, description, publisher, category, source id, licence and attribution;
- entry names are unique;
- Windows `exe_name` values must end in `.exe`;
- each `(id_type, value)` pair can belong to only one entry;
- icon ids must exist in the icon pack.

Allowed identifier types are `exe_name`, `exe_path`, `bundle_id`, `systemd_unit`, `win_service`, `launchd_label`, `domain`, `domain_suffix` and `signing_identity`.

Process lookup is `Catalog::lookup_process(app, exe)`. It tries an exact `exe_name` match, then the process aliases. The scorecard calls `lookup_exe_path` first (`scorecard/context.rs`). The UI calls `lookup_process_catalog_match` in `main.rs`, with an LRU cache.

Matches by name show `confidence: name only; another program can imitate this name`. This wording must stay.

Process entries today: 153 (54 user apps). macOS has 19 entries and Windows 24.

## 1. Goals and non-goals

- CAT-01 Common apps on all three platforms get a description, publisher and category from the offline catalog.
- CAT-02 Apps that are not in the catalog get honest, clearly labelled information from the app's own metadata, with no network use.
- CAT-03 The owner can see which apps on their computer lack information, locally, without telemetry.
- CAT-04 Non-goals:
  - no network lookups;
  - no automatic trust or allow decisions from catalog or metadata information;
  - no signature verification (a separate task);
  - no new icons (a separate task);
  - no entries for other personal-firewall or connection-monitor products in this batch.

## 2. CB02: matching improvements

- CAT-05 New lookup order for processes: user override, then `exe_path` exact, then macOS `bundle_id`, then `exe_name`, then the process alias, then the version-stripped name (CAT-08).
- CAT-06 macOS bundle id. Derive the bundle id of the enclosing `.app` from the executable path. Reuse `macos_bundle_identity` from `icons.rs`. It may need to move into a shared non-UI module in `lib.rs`; verify that this keeps the lib/UI split (AGENTS.md says the split is load-bearing).
- CAT-07 macOS helper processes. A helper inside an app bundle (for example `.../Foo.app/Contents/Frameworks/Foo Helper.app/...`) resolves to the outermost `.app` before lookup. Verify with a real Chrome or Electron helper process.
- CAT-08 Version suffix. If nothing matches, strip a trailing version from the name (`python3.12` becomes `python3`, `node-v20` becomes `node`) and look up once more. Rules: the result must be at least 3 characters, only a trailing `[-_]?v?\d+(\.\d+)*` is removed, and the second lookup uses name-only confidence.
- CAT-09 Windows names: lowercase the name and keep `.exe`. Linux and macOS names are lowercase for matching. Keep the current behaviour for existing entries.
- CAT-10 Confidence labels are unchanged. A bundle-id match is shown as “name only” too, because any program can claim a bundle id. Nothing becomes “verified identity” without signature verification, which is out of scope.
- CAT-11 Linux packaging: for Flatpak (`/app/` or `flatpak/app/<id>/`) and Snap (`/snap/<name>/`) paths, use the package name as an extra alias candidate. This uses the existing alias table only, with no new identifier types.
- CAT-12 Aliases stay bounded: at most 2 per entry.
- CAT-13 The process cache keeps its LRU limit. A lookup must not run in the UI paint path without the cache.

## 3. CB03: local metadata fallback (“from the app itself”)

- CAT-14 New non-UI module `snm-app/src/app_metadata.rs`. Function: `read_app_metadata(exe_path) -> Option<AppMetadata>` with `display_name`, `publisher`, `version`, `description`, `copyright`, `category_hint` and `origin` (`macos_plist`, `windows_version_info`, `linux_desktop`).
- CAT-15 It is used only when the catalog has no match and the user has no override.
- CAT-16 macOS: read `Contents/Info.plist` of the enclosing `.app`:
  - `CFBundleDisplayName` or `CFBundleName` for the name;
  - `CFBundleShortVersionString` for the version;
  - `NSHumanReadableCopyright` for the copyright text (shown as copyright, not as publisher);
  - `LSApplicationCategoryType` for the category hint.
  The existing `plist_string_value` reads only XML plists. Binary plists need handling: either the `plist` crate (it is not in `Cargo.lock` today, so check its licence against `deny.toml`) or skipping them. Report how many installed apps use binary plists.
- CAT-17 Windows: read the file version resource: `FileDescription`, `ProductName`, `CompanyName`, `ProductVersion`, `LegalCopyright`. The project pins `windows-sys = 0.61.2`, so verify which feature flag the version API needs. Adding a feature to the existing crate is acceptable; adding a new crate is not without the owner's approval.
- CAT-18 Linux: reuse the desktop-entry index in `icons.rs` (`desktop_entries`). Take the unlocalized `Name`, `GenericName`, `Comment` and `Categories`, matched by the executable's file name.
- CAT-19 Map category hints to the existing category list. Anything unknown becomes `other`. Never invent a category.
- CAT-20 Untrusted text. Metadata is written by the app and can lie. Before display:
  - remove control and bidirectional override characters;
  - collapse whitespace;
  - cap lengths (name 80, publisher 80, description 240, copyright 120);
  - show as plain text only.
- CAT-21 Never a decision input. Metadata must not change the scorecard, firewall prompts' trust wording, rule suggestions, auto-allow or any default. The scorecard's catalog factor treats metadata as “no catalog match”. This must be covered by a test.
- CAT-22 UI wording. The details panel gets a section titled “About this app (from the app itself)”. Each value is labelled “not verified”. If there is both a catalog match and metadata, only the catalog is shown. The prompt text line becomes `Application: not in the offline catalog · from the app itself: <name>, <publisher>`.
- CAT-23 Performance. Reads happen on a background worker, never on the UI thread. A bounded queue (256) is deduplicated by path. File reads are capped (plist 1 MiB, desktop entry 64 KiB). No process is spawned. Results are cached in memory by `(path, mtime, size)` with an LRU limit of 2048. Rows update when the result is ready, as icons already do.
- CAT-24 Safety. Read only the executable's own bundle or install directory. Do not follow symlinks outside it. Ignore anything that is not an absolute path.
- CAT-25 Privacy. Nothing read here leaves the computer.

## 4. CB04: coverage report (“what is missing on this computer”)

- CAT-26 New command `spacenetmon --catalog-report`. It lists apps seen in the local database that have no catalog match, sorted by connection count (most first).
- CAT-27 Columns (tab-separated): app name, executable file name, platform, macOS bundle id (if any), metadata name and publisher (if any), connection count, last seen. This is plain TSV, so it can be pasted into a spreadsheet.
- CAT-28 Paths are not included by default. The home directory is replaced with `~` if they are added with `--include-paths`.
- CAT-29 Settings, Data & storage shows one line: `N of M apps seen have no catalog information`, with an `Export list…` button that writes the same TSV where the user chooses. It is never uploaded.
- CAT-30 Both outputs are generated from local data only. No telemetry is added.

## 5. CB01: curated catalog batches

### Content rules

- CAT-31 Each entry is project-written text, source `SRC-PROJECT`, licence `CC0`, attribution `Space Net Monitor project-curated factual summary` (as the existing entries).
- CAT-32 Style, enforced by lint (CAT-48):
  - the summary is up to 60 characters;
  - the description is 1–2 factual sentences, up to 240 characters;
  - no marketing wording;
  - no safety verdicts (no `safe`, `secure`, `malware` or `recommended`);
  - the publisher is the company or project;
  - the homepage is the official https site.
- CAT-33 Do not copy text from Wikipedia, vendor marketing or other sources. Facts such as publisher and homepage are fine.
- CAT-34 One entry per app, platform `any`. Per-platform names go in `core-identifiers.tsv` using the platform column. Example shape: eM Client has one entry, a Windows `.exe` identifier, a macOS executable name and a macOS bundle id. Verify each name; the names in this document are not verified identifiers.
- CAT-35 No guessed identifiers. Every identifier must be verified from an official source or an installed copy (vendor docs, package manifests such as Homebrew casks, winget or Debian file lists). If a platform's name cannot be verified, that platform is left out and the app is listed in the task report as “skipped”.
- CAT-36 Categories use the existing vocabulary. New categories are allowed only for: `backup`, `password-manager`, `network-tools`, `productivity`, `creative`, `file-transfer`. Each new category needs a glyph mapping (`category_icon_id` in `icons.rs`); the existing test `category_icon_ids_cover_required_catalog_and_list_categories` must pass.
- CAT-37 Icons: set an icon id only if the id already exists in the icon pack; the builder validates this. Do not add icons here.
- CAT-38 Handle collisions: if an identifier is already owned by another entry, the builder fails. Resolve it and report it, not by deleting an existing entry.
- CAT-39 Rebuild `catalog.sqlite` only once at the end of each batch task, not after each edit (it is a 13 MB binary in git). Update the catalog `catalog_version` date. Schema stays 2.

### Batches

Each batch is a separate queue row, at most about 80 entries per run. These are the programs to cover, not verified identifiers. The first batch target is at least 300 new entries in total.

| Batch | Group | Programs |
| --- | --- | --- |
| CB01a | Sync, backup, mail, passwords, security | rclone, restic, BorgBackup, Duplicati, Duplicacy, Kopia, Resilio Sync, MEGAsync, pCloud, Backblaze, iCloud, Cryptomator, Veeam Agent, Synology Drive, Time Machine; eM Client, Mailspring, Evolution, Postbox, Airmail, Spark, Betterbird, KMail, Geary, Proton Mail and Bridge; 1Password, Bitwarden, KeePass, KeePassXC, LastPass, Dashlane, Proton Pass; Malwarebytes, ClamAV, Avast, AVG, Kaspersky, Norton, Bitdefender, ESET, Sophos, CrowdStrike Falcon, SentinelOne |
| CB01b | Network tools, VPN, dev, VMs | FileZilla, WinSCP, PuTTY, Cyberduck, Transmit, Termius, rsync, nmap, Wireshark, tcpdump, mtr, iperf3, aria2, yt-dlp, Postman, Insomnia, Bruno, Tor; Tailscale (apps), ZeroTier, Cloudflare WARP, NordVPN, ExpressVPN, ProtonVPN, Mullvad, Surfshark, Private Internet Access, Windscribe; JetBrains IDEs, Android Studio, Xcode, GitHub Desktop and CLI, GitKraken, Sourcetree, Cargo, rustup, Go, Deno, Bun, npm, pnpm, yarn, pip, Gradle, Maven, kubectl, Helm, Terraform, Ansible, Vagrant, Podman, Cursor, Zed, Sublime Text, Notepad++, Neovim, Vim, Emacs, CotEditor, BBEdit; VirtualBox, VMware, Parallels, UTM, QEMU, libvirt, Multipass |
| CB01c | Productivity, chat, media, games | Notion, Obsidian, Evernote, Joplin, Logseq, Zotero, LibreOffice, OnlyOffice, WPS Office, Pages, Numbers, Keynote, Adobe Acrobat and Creative Cloud, Figma; Skype, Webex, Element, Viber, Line, WeChat, Mattermost; Plex, Jellyfin, Kodi, Emby, mpv, HandBrake, Audacity, GIMP, Inkscape, Blender, Krita, DaVinci Resolve, Calibre, Kindle, Tidal, Deezer, Amazon Music; GOG Galaxy, Ubisoft Connect, Minecraft Launcher, Roblox, Heroic, Lutris, Playnite, Xbox app, Rockstar Launcher |
| CB01d | OS utilities, updaters, remote access, browsers | macOS: Keka, The Unarchiver, Alfred, Raycast, Rectangle, CleanMyMac, Bartender, iStat Menus, Homebrew, AppCleaner, Karabiner, BetterTouchTool; Windows: 7-Zip, WinRAR, Everything, PowerToys, Process Explorer, TreeSize, CCleaner, Rufus, Ventoy, AutoHotkey, Windows Terminal; Linux: Timeshift, Flameshot, Deluge, Remmina, TigerVNC; remote: RustDesk, Parsec, Moonlight, Sunshine, Input Leap; browsers: Tor Browser, Arc, Zen, LibreWolf, Waterfox, Orion, DuckDuckGo; updaters and background helpers: Google Update, Adobe updaters, Java updater, Logitech, Razer Synapse, Corsair iCUE, NVIDIA App, AMD Software, Dell, HP and Lenovo update tools |
| CB01e | Linux desktop/network-visible system processes | GNOME, KDE, Xfce, X11, Wayland, and remote/desktop-integration processes that open sockets or otherwise appear in connection lists |
| CB01f | macOS system daemons | Network-visible macOS daemons and agents such as mDNSResponder, nsurlsessiond, cloudd, symptomsd, softwareupdated, mobileassetd, akd, parsecd, appstoreagent, and WiFiAgent |
| CB01g | Windows system processes | Network-visible Windows system processes and services such as SearchHost, TiWorker, UsoClient, Windows Update, Delivery Optimization, Microsoft Edge Update, dasHost, and backgroundTaskHost |

- CAT-40 If the owner supplies a list from the CB04 report, the batches are reordered by what actually appears on the owner's computers.

### CB01e: Linux desktop/network-visible system processes

- CAT-51 Scope: Linux only. Include a process only if it opens sockets, owns DNS or network traffic, or is something a user would see in a connection list. Pure UI helpers that never use the network are left out.
- CAT-52 Target size: about 100 entries, in three groups (GNOME about 40, KDE about 40, Xfce, X11, Wayland and remote tools about 20). Xfce has few network processes, so it will be small.
- CAT-53 One entry per program, platform `linux`, with identifiers `exe_name` and `systemd_unit` where a unit exists. Many of these are user services started over D-Bus.
- CAT-54 Versions and renames need care, and the developer must verify them against distro package file lists, not from memory:
  - Plasma 5 and Plasma 6 use different executable names (for example `kded5` and `kded6`), so both names are listed for one entry;
  - GNOME's file indexer was renamed between releases (Tracker miners to LocalSearch), so both names go on one entry;
  - the exact `gsd-*` plugin names differ by GNOME version.
- CAT-55 X11 and Wayland wording: say what the program is, not what is “safe”. Xorg and Xwayland entries must not imply remote access. Remote X11 over TCP (ports 6000–6063) is normally off, and the port entries already come from IANA. Add one sentence about that to the port-related text only if the existing port entry doesn't cover it.
- CAT-56 Check whether user-level `systemd_unit` names are matched by the lookup. If they aren't, use `exe_name` and skip the unit identifier, and report it.
- CAT-57 Categories use the existing ones (`desktop-integration`, `desktop`, `file-sharing`, `networking`, `remote-access`, `session-management`). No new categories.
- CAT-58 Same content rules as the other batches: our own CC0 text, no marketing, no safety verdicts, and no identifiers that were not verified.
- CAT-59 Add rows to `coverage-names.tsv` for each group (for example one row per desktop), so a rename that breaks a lookup fails the test.

### CB01f: macOS system daemons

- CAT-60 Scope: macOS only. Include system daemons or agents only when they open sockets, mediate network traffic, or are plausibly visible in a connection list. Examples to consider are `mDNSResponder`, `nsurlsessiond`, `cloudd`, `symptomsd`, `softwareupdated`, `mobileassetd`, `akd`, `parsecd`, `appstoreagent`, and `WiFiAgent`; this is not an exhaustive inclusion list and pure UI helpers stay out.
- CAT-61 One entry per daemon or closely bounded system component, platform `macos`, with `exe_name` and `launchd_label` identifiers where they exist. Add `bundle_id` only when verified as a real lookup-relevant value.
- CAT-62 Verify identifiers from Apple documentation/support material, system bundle/plist evidence, installed-copy evidence, or another authoritative inspectable source. Do not copy guesses from memory or third-party lists. If an identifier cannot be verified, omit it and report the skipped platform/daemon.
- CAT-63 Some examples may already exist (for example `mDNSResponder`). Reuse or extend the existing entry when it is the same component; never create a duplicate or bypass a collision by deleting prior data.
- CAT-64 Descriptions must state the daemon's factual network/system role without safety verdicts, marketing language, or claims that absence/presence proves trustworthiness.
- CAT-65 Add coverage rows for representative executable and launchd-label lookups so renames or matching regressions fail the harness.

### CB01g: Windows system processes

- CAT-66 Scope: Windows only. Include system processes/services only when they open sockets, mediate network traffic, or are plausibly visible in a connection list. Examples to consider are `SearchHost`, `TiWorker`, `UsoClient`, Windows Update/`wuauserv`, Delivery Optimization, `MicrosoftEdgeUpdate`, `dasHost`, and `backgroundTaskHost`; this is not an exhaustive inclusion list.
- CAT-67 One entry per bounded Windows component, platform `windows`, with verified `exe_name` identifiers and `win_service` identifiers where a service exists. Do not confuse a service name with an executable name: for example `wuauserv` is a service identifier, not proof of a `wuauserv.exe` process name.
- CAT-68 Verify identifiers from Microsoft documentation, Windows file/service metadata, installed-copy evidence, or authoritative package/installer evidence. Delivery Optimization service/process names in particular must be verified rather than written from memory. If an identifier cannot be verified, omit it and report it.
- CAT-69 Some examples may already exist (for example `SearchHost`). Reuse or extend the existing entry when it is the same component; never create duplicates or bypass collisions by deleting prior data.
- CAT-70 Descriptions must state the factual update/search/network/hosting role without safety verdicts, marketing language, or claims that a Microsoft signature has been verified; signature verification remains out of scope.
- CAT-71 Add coverage rows for representative executable and service lookups so renames or matching regressions fail the harness.

## 6. CB05: tests and lint

- CAT-41 New file `catalog-sources/coverage-names.tsv` with at least 200 rows: platform, app name, exe name or bundle id, expected display name. Each batch adds its rows, and a test fails if any row does not resolve.
- CAT-42 The test also checks the CAT-08 version-suffix rule, the helper-process rule (CAT-07), and that bundle-id lookups never report “verified identity”.
- CAT-43 Metadata tests: a fake plist, version resource and desktop entry; hostile strings (control characters, bidirectional overrides, 10,000 characters) are cleaned and capped; metadata never changes scorecard output (CAT-21).
- CAT-44 Report tests: the TSV has the right columns, paths are excluded by default and `~` replaces the home directory when included.
- CAT-45 Builder lint (new or extended) fails the build on:
  - a summary over 60 characters or a description over 240;
  - a forbidden word (see CAT-32);
  - a non-https homepage;
  - an unknown category;
  - an entry without at least one identifier.
- CAT-46 Existing tests stay green: `check-static.sh`, `check-leaks.sh`, `check-cpu.sh`, `check-security.sh`, `quality-gate.sh`, and `final-quality-gate.sh` for the tasks that touch their areas.
- CAT-47 Size and speed budgets: the catalog grows by less than 1 MB. A process lookup (cache miss) stays under 1 ms. A metadata read stays under 20 ms per app on the worker.

## 7. Documentation

- CAT-48 `docs/catalog-contributing.md`: how to add an entry, which identifiers to verify, how to run the builder and the coverage test.
- CAT-49 The README catalog section describes the metadata fallback and the coverage report.
- CAT-50 `REQUIREMENTS.md` gets a line stating that metadata-derived information is informational only and never drives a decision.

## 8. Queue rows

Order matters. The harness and matching come first, so the data batches are tested from the start.

| ID | Task | Covers |
| --- | --- | --- |
| CB05 | Coverage test harness, builder lint, first 40 test rows | CAT-41, CAT-45 |
| CB02 | Matching: bundle id, helper processes, version suffix, Linux package alias | CAT-05 to CAT-13 |
| CB04 | `--catalog-report` and the Settings line with export | CAT-26 to CAT-30, CAT-44 |
| CB03 | Local metadata fallback, UI section, tests | CAT-14 to CAT-25, CAT-43 |
| CB01a | Batch a | CAT-31 to CAT-39 |
| CB01b | Batch b | same |
| CB01c | Batch c | same |
| CB01d | Batch d | same |
| CB01e | Linux desktop/network-visible system processes | CAT-51 to CAT-59 |
| CB01f | macOS system daemons | CAT-60 to CAT-65 |
| CB01g | Windows system processes | CAT-66 to CAT-71 |
| CB06 | Docs and final quality gate | CAT-46 to CAT-50 |

## 9. Verify first (not confirmed)

- Which `windows-sys` feature the version-info API needs, and that it builds with the pinned `=0.61.2`.
- How many real macOS apps use binary `Info.plist` files, and whether the `plist` crate passes `cargo deny`.
- That `macos_bundle_identity` can move to a shared module without breaking the lib/UI split.
- Real macOS helper-process paths (Chrome, Electron apps) resolve to the outer app.
- The exact executable names and bundle ids per platform for every app in CB01. None were verified in this document.
- Whether user-level `systemd_unit` identifiers are actually matched by production lookup; CB01e must test this before relying on unit identifiers.
- Exact Plasma 5/6, Tracker/LocalSearch, and version-dependent `gsd-*` names against distro package file lists.
- Exact launchd labels and executable names for macOS system daemons, especially where Apple documentation is incomplete.
- Exact Windows service-to-executable mapping for Windows Update, Delivery Optimization, device association, and background-task infrastructure.
- Which brand icon ids exist in the pack for the new apps.
- Identifier collisions with existing entries, reported by the builder.
- That the new categories map to a glyph.

## 10. Out of scope

- Signature verification and “verified identity” for apps.
- Network lookups of any kind.
- Adding new brand icons.
- Entries for other personal-firewall or connection-monitor products.
- Automatic changes to rules or trust from catalog or metadata information.
