# Windows 11 and macOS runtime validation kit

This document is the manual runtime-validation kit for Space Net Monitor on Windows 11 and macOS. It is **not** runtime evidence. The Windows Filtering Platform (WFP) and macOS pf implementations in this repository are compile-checked and unit-tested where host-independent logic allows, but they have **not** been runtime-validated from the Linux development host used for this task.

A validation run is complete only when a human executes the applicable checklist on real Windows 11 and macOS systems, records the evidence requested here, and files/links defects for every mismatch. Do not edit this document to claim success merely because a step compiled or because the GUI displayed a success notice; kernel/service state must independently match the expected result.

## 1. Scope and non-negotiable honesty rules

Validate these areas on each platform:

- privileged service install, start, stop, boot persistence, uninstall, and IPC authorization;
- firewall rule enforcement, platform-unsupported Ask/Reject/script/lifetime behavior, safe-apply rollback/recovery, and the `disable-all` CLI subcommand;
- DNS ownership, restoration, encrypted DNS, captive-portal behavior, adblock interactions, and the explicitly unenforced DNS-bypass platform boundary;
- numeric threat-intelligence firewall enforcement and hit attribution;
- TLS inspection boundaries: explicit CONNECT proxy availability where implemented, but transparent/forwarded-device/QUIC features stored-unenforced on Windows/macOS;
- packet-capture helper authentication and real elevated capture startup, including successful token-handshake cleanup and rejection of frame-header-first local clients; see `docs/capture-helper.md` for the protocol and its same-user security boundary. The macOS checklist additionally validates live-packet startup latency and zero capture-buffer drops in M-12;
- tray icon/menu/quick-panel behavior, update-lists behavior, and desktop notifications;
- upgrade, downgrade, reboot, crash, and uninstall recovery.

Desktop uninstall/service recovery intentionally does **not** delete the ordinary user application database. Network-graph device inventory rows, labels/overrides, scan evidence, retention state, and graph positions are local rows/settings in `~/.spacenetmon/spacenetmon.db` (or `SPACENETMON_DATA_DIR`); validate full user-data cleanup by using Settings → Network graph export/clear as applicable and then removing that database/data directory after the application and daemon have stopped. Never treat daemon artifact removal as removal of those retained device rows.

Do not treat these as valid substitutes for runtime evidence:

- `cargo check` or cross-compilation;
- a GUI notice without independent service/kernel/DNS state;
- behavior observed only on Linux;
- source-code intent when the running system behaves differently.

If behavior differs from this document, the running behavior wins as evidence: record it precisely, mark the step failed or inconclusive, and link a defect. If this document itself is wrong, file a documentation defect with the source-code or runtime evidence.

## 2. Testbed requirements

Use disposable systems or VMs with snapshots. Do not run these destructive network tests on a production machine.

### Common requirements

1. A clean Windows 11 system and a clean macOS system. VMs are acceptable if virtual networking is not filtered in a way that invalidates results; record the hypervisor and network mode.
2. Local console access. Restrictive firewall tests can disconnect SSH/RDP/VNC. If remote access is used, keep a working console recovery path.
3. An administrator account for service operations and a second non-authorized user account for the IPC negative test.
4. A controlled LAN TCP endpoint. This can be another test machine running any TCP service. You need its IP address and port. It must be reachable before SpaceNetMon rules are installed.
5. Internet access for encrypted-DNS and upstream list-update tests. If internet is unavailable, mark those rows `inconclusive/offline`, not failed or passed.
6. Matching `spacenetmon` and `spacenetmond` binaries from the same commit/build. Place them side by side for development validation or set `SPACENETMON_DAEMON_BINARY` explicitly. The GUI searches beside the application (and nearby `../sbin`/`../libexec` package layouts); macOS additionally falls back to the installed `/Library/PrivilegedHelperTools/com.spacenetmon.daemon` helper, while Windows does not search `%ProgramFiles%` when choosing the installer binary.
7. A packet/state-inspection shell:
   - Windows: elevated PowerShell;
   - macOS: an administrator shell using `sudo` only for service/pf/system-state commands.
8. No Python is required or added by this kit. Use the documented PowerShell, POSIX shell, existing CLI commands, and GUI.

### Controlled-endpoint variables

Choose concrete values before starting. Examples below use placeholders; replace them everywhere.

- `<TARGET_HOST>`: IPv4 address of the controlled endpoint, for example `192.168.1.50`.
- `<TARGET_PORT>`: open TCP port on that endpoint, for example `445`, `80`, or another verified service port.
- `<TARGET_CIDR>`: narrow network-base CIDR covering `<TARGET_HOST>`, preferably no broader than the LAN `/24` (for example `192.168.1.0/24`, not `192.168.1.50/24`).
- `<PEER_HOST>`: address of the second machine used for inbound tests.
- `<WINDOWS_IP>` / `<MACOS_IP>`: address of the machine under test.
- `<LOCAL_SERVICE_PORT>`: TCP port already listening on the machine under test. Identify it before use; do not assume RDP/SMB exists.

Verify and record the baseline before enabling enforcement:

```powershell
# Windows PowerShell on the machine under test
$TargetHost = '<TARGET_HOST>'
$TargetPort = <TARGET_PORT>
Test-NetConnection $TargetHost -Port $TargetPort -InformationLevel Detailed
```

```sh
# macOS shell on the machine under test
TARGET_HOST='<TARGET_HOST>'
TARGET_PORT=<TARGET_PORT>
nc -vz -w 3 "$TARGET_HOST" "$TARGET_PORT"
```

The baseline must succeed. If it does not, fix the testbed before continuing. PowerShell/shell variables do not survive reboots or new terminals: after every restart either rerun the assignments above or substitute literal values in the commands.

## 3. Evidence package requirements

Create one evidence directory per platform and keep raw command output rather than retyped summaries.

Suggested layout:

```text
snm-validation-evidence/
  windows11/
    evidence-index.csv
    W-01-system.txt
    ...
  macos/
    evidence-index.csv
    M-01-system.txt
    ...
```

Every row in `evidence-index.csv` must use this header:

```csv
check_id,result,tester,utc_time,git_commit,binary_sha256,action_or_command,expected_summary,evidence_files,defect_links,notes
```

Rules:

- `result` is exactly one of `pass`, `fail`, `blocked`, `inconclusive`, or `not-run`.
- Record the full commit hash and SHA-256 of both binaries.
- Name screenshots/logs with the check ID, for example `W-04b-wfp-state.xml` or `M-07c-dns-screenshot.png`.
- Include exact commands and complete error text. Do not paraphrase unexpected errors.
- For safe-apply tests, include wall-clock UTC times for apply, confirm/no-confirm decision, rollback, and recovery.
- A defect link is required for every `fail`. If the defect tracker is not available, create a local `defects.md` and link its entry path/anchor in the CSV.
- Screenshots are required for GUI-only state (safe-apply countdown, tray menu, notification content, TLS status text). Command output is required where a command is specified.
- Do not copy the daemon policy database, TLS CA private key, or other secret-bearing state into a shared evidence bundle. The commands below intentionally collect configuration state through IPC, DNS backup JSON, service metadata, logs, screenshots, and kernel exports rather than the raw `policy.redb`/TLS key material. Treat evidence as network-sensitive and redact public infrastructure addresses when the report leaves the test team.

### Artifact identity commands

Windows, in PowerShell from the directory containing the test artifacts:

```powershell
Get-ComputerInfo | Select-Object OsName,OsVersion,OsBuildNumber,OsArchitecture | Format-List
(Get-Item .\spacenetmon.exe).VersionInfo | Format-List
Get-FileHash .\spacenetmon.exe, .\spacenetmond.exe -Algorithm SHA256
```

macOS:

```sh
sw_vers
uname -a
shasum -a 256 ./spacenetmon ./spacenetmond
for f in ./spacenetmon ./spacenetmond; do spctl -a -vv "$f" 2>&1 || true; done
```

The commit hash must come from the source checkout used to build the artifacts (run `git rev-parse HEAD` there before copying them) or from the maintainer's signed build manifest. Do not run `git rev-parse` in an arbitrary artifact directory and record an unrelated repository by mistake.

For macOS release validation, use the exact artifact produced by the release workflow. Current release artifacts are ad-hoc signed and are not notarized by Apple. Record the `codesign --verify --strict --verbose=2` result, Gatekeeper/`spctl` assessment, and the exact user approval step; do not silently bypass platform security and then treat the result as release evidence.

## 4. Shared deterministic fixtures

### 4.1 Adblock fixture

Create `snm-validation-adblock.txt` with exactly:

```text
||snm-blocked.test^
||sub.snm-blocked.test^
```

Import it through the existing daemon CLI rather than adding a helper script:

```powershell
# Windows; run as the installing/authorized user while the daemon is running
& "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" import-adblock-list 900001 "SNM validation list" CC0-1.0 - C:\snm-validation\snm-validation-adblock.txt
```

```sh
# macOS; run as the installing/authorized user while the daemon is running
/Library/PrivilegedHelperTools/com.spacenetmon.daemon import-adblock-list 900001 "SNM validation list" CC0-1.0 - /tmp/snm-validation-adblock.txt
```

The `snm-blocked.test` name is deliberately non-public. Its block decision must come from the local list, not from network DNS.

### 4.2 Threat-intelligence fixture

Create `snm-validation-threats.txt` after substituting the controlled endpoint values:

```text
# exact IPv4 indicator
<TARGET_HOST>
# narrow covering CIDR
<TARGET_CIDR>
# exact IP:port indicator
<TARGET_HOST>:<TARGET_PORT>
```

For example, if the controlled endpoint is `192.168.1.50` port `445` on a `/24` LAN:

```text
192.168.1.50
192.168.1.0/24
192.168.1.50:445
```

Import it in the GUI at **Settings -> Threat intelligence -> Threat intelligence import -> Import file**. Keep the file itself as evidence. The three rows intentionally overlap so covering-indicator attribution can be checked.

### 4.3 Script-scoped firewall-rule probe fixture

The normal rule editor does not expose a script field. Script scoping can still arrive through a versioned firewall-group import. This JSON fixture is therefore genuinely useful; it is data, not a Python/helper-script dependency. Create the file, adjust paths, import it through **Firewall -> Rules -> Import group**, confirm the import, then enable **both** the imported rule and its imported group. Imported rules intentionally start disabled; backend validation is deferred for disabled rules/groups, so the validation must happen only after both are enabled.

Windows example (`snm-script-probe-windows.json`):

```json
{
  "format": "spacenetmon-firewall-group",
  "version": 1,
  "group": {
    "name": "Validation script probe",
    "enabled": false,
    "built_in": false,
    "protected": false,
    "note": "manual validation probe"
  },
  "rules": [
    {
      "id": "script-probe",
      "enabled": true,
      "action": "Block",
      "direction": "Outbound",
      "program": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "program_script": "C:\\snm-validation\\probe.ps1",
      "remote_host": "any",
      "protocol": "tcp",
      "lifetime": { "kind": "permanent" },
      "group": "Validation script probe",
      "note": "must be rejected on Windows"
    }
  ]
}
```

macOS example (`snm-script-probe-macos.json`): use `/bin/zsh` as `program`, `/tmp/probe.sh` as `program_script`, and the same remaining structure.

Pass criterion for this probe is not “the rule is absent because import starts disabled.” After the tester deliberately enables it, the daemon must reject it with a precise platform reason and must not broaden it to a plain program rule.

### 4.4 Windows mismatched executable-pin probe fixture

The normal Windows rule editor computes the correct SHA-256 from the file when **Pin SHA-256** is checked; it deliberately does not expose arbitrary hash editing. A mismatched pin is still meaningful because it can arrive through daemon configuration/group import. This fixture is therefore useful for validating the documented fail-visible-unenforced behavior. Create `snm-windows-pin-probe.json`, substitute `<TARGET_HOST>` and `<TARGET_PORT>`, import/confirm it, and enable both the imported rule and group only when W-04 reaches that step:

```json
{
  "format": "spacenetmon-firewall-group",
  "version": 1,
  "group": {
    "name": "Validation pin mismatch probe",
    "enabled": false,
    "built_in": false,
    "protected": false,
    "note": "manual validation probe"
  },
  "rules": [
    {
      "id": "pin-mismatch-probe",
      "enabled": true,
      "action": "Block",
      "direction": "Outbound",
      "program": "C:\\snm-validation\\ps-test.exe",
      "program_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "remote_host": "<TARGET_HOST>",
      "remote_port": <TARGET_PORT>,
      "protocol": "tcp",
      "lifetime": { "kind": "permanent" },
      "group": "Validation pin mismatch probe",
      "note": "pin intentionally does not match the executable"
    }
  ]
}
```

Do not run this probe while the GUI-created correct-pin rule for the same program/destination/port still exists; overlapping match signatures can make the negative test ambiguous.

## 5. Windows 11 checklist

Use an elevated PowerShell only where elevation is explicitly needed. GUI interactions should normally run as the unelevated desktop user; UAC approval is expected for service installation.

### W-01 — Baseline and artifact inventory

Create the evidence/work directory first from elevated PowerShell: `New-Item -ItemType Directory -Force C:\snm-validation`. Run later WFP exports and file copies from a shell that can write there.

1. Record artifact identity using section 3 into `W-01-system.txt`.
2. Record the initial firewall/DNS state:

   ```powershell
   Get-Service SpaceNetMonDaemon -ErrorAction SilentlyContinue | Format-List *
   Test-Path "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe"
   Get-DnsClientServerAddress |
     Select-Object InterfaceAlias,AddressFamily,ServerAddresses |
     ConvertTo-Json | Out-File W-01-dns-before.json -Encoding utf8
   netsh wfp show state file=C:\snm-validation\W-01-wfp-before.xml
   ```

3. Confirm the controlled endpoint baseline succeeds and save `W-01-target-before.txt`.

**Expected:** no `SpaceNetMonDaemon` service or `%ProgramFiles%\SpaceNetMon\spacenetmond.exe` on a truly clean machine; controlled endpoint reachable; no SpaceNetMon WFP provider/sublayer GUIDs in the state export.

### W-02 — Service install and IPC authorization

1. Start `spacenetmon.exe` as the desktop user.
2. Open the **Firewall** tab. If the service is absent, choose **Install service**, read the disclosure, confirm, and approve UAC.
3. Do not treat the GUI notice alone as proof. Independently run:

   ```powershell
   sc.exe query SpaceNetMonDaemon
   sc.exe qc SpaceNetMonDaemon
   Test-Path "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe"
   & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" status
   ```

   Save all output as `W-02-install.txt`.

4. Verify the service binary path is the quoted expanded install path plus the `run` argument, normally `"C:\Program Files\SpaceNetMon\spacenetmond.exe" run`; startup is automatic; and the process is running. The literal `%ProgramFiles%` text should not remain unexpanded in the service configuration.
5. Verify the GUI changes to “Protection service: connected”.
6. Verify policy-state hardening and save the output:

   ```powershell
   icacls "$env:ProgramData\SpaceNetMon"
   icacls "$env:ProgramData\SpaceNetMon\policy.redb"
   ```

   Expected: inheritance is removed and access is limited to LocalSystem (`S-1-5-18`) and Administrators (`S-1-5-32-544`). The installing desktop user must not need direct database access; user access is mediated by the authenticated IPC service.
7. Negative IPC test: sign in as a second non-authorized user or use `runas` if available, run `& "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" status` (or the equivalent full path inside `runas`), and save the output. It must fail closed. Administrators/LocalSystem are intentionally allowed by design; use a non-administrator second account for a meaningful denial test.

**Expected:** one UAC prompt; service installed and started; no DNS/firewall network configuration is changed merely by installation; authorized user status returns JSON; unauthorized non-admin user cannot issue daemon commands; policy state is ACL-hardened.

**Static-review note:** the Windows GUI service runner captures the elevated child exit status and redirected service output before reporting a result. Because `Start-Process -Verb RunAs` cannot directly redirect a target process's output streams, the UAC-visible elevated process is a PowerShell wrapper that immediately invokes the exact daemon binary with `install` or `uninstall` and redirects its output; this is deliberate, not a bypass of UAC. That GUI notice is still not independent evidence: `sc.exe query` and IPC `status` remain mandatory. If the GUI reports success while the service is absent, file a defect specifically about the false-positive installer result.

### W-03 — Service stop/start and boot persistence

1. In elevated PowerShell:

   ```powershell
   sc.exe stop SpaceNetMonDaemon
   $stopDeadline = (Get-Date).AddSeconds(20)
   while (Get-Process spacenetmond -ErrorAction SilentlyContinue) {
     if ((Get-Date) -ge $stopDeadline) { throw 'spacenetmond did not exit within 20 seconds' }
     Start-Sleep -Milliseconds 500
   }
   sc.exe query SpaceNetMonDaemon
   & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" status
   sc.exe start SpaceNetMonDaemon
   sc.exe query SpaceNetMonDaemon
   & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" status
   ```

   Save as `W-03-service-cycle.txt`.

2. While stopped, the GUI must visibly report the protection service as unavailable rather than showing stale active protection.
3. Restart Windows. After login, verify the service started automatically and the GUI reconnects:

   ```powershell
   sc.exe query SpaceNetMonDaemon
   & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" status
   ```

**Expected:** clean stop/start, fail-closed GUI/CLI errors while stopped, automatic start after reboot, no duplicate service instances.

### W-04 — Firewall object installation and outbound/inbound enforcement

Use elevated PowerShell for WFP exports, `netsh`, and copying files under `C:\snm-validation`; ordinary traffic commands may be run in the same shell unless a step contrasts process identity.

1. In **Firewall -> Overview**, enable the firewall and set outbound mode to **Silent allow** and inbound policy to **Allow all**. Confirm the backend text is `windows-wfp` or otherwise clearly identifies the WFP backend.
2. Export state and verify ownership objects:

   ```powershell
   netsh wfp show state file=C:\snm-validation\W-04a-wfp-active.xml
   Select-String -Path C:\snm-validation\W-04a-wfp-active.xml -CaseSensitive:$false -Pattern `
     '8f9b3a51-8f7f-4d52-9d25-1ab6f7f36201','5f753f60-b2fb-4d67-8d7e-2ce37fd0a102','Space Net Monitor'
   ```

   The first GUID is the SpaceNetMon WFP provider; the second is its sublayer. Save the `Select-String` output.
3. Outbound exact destination rule:
   - Open **Firewall -> Rules**.
   - Action **Block**, direction **Outbound**, protocol **TCP**.
   - Destination `<TARGET_HOST>`, ports `<TARGET_PORT>`.
   - Lifetime **Permanent**, no program or user scope.
   - Click **Add rule**.
4. Immediately test and export state:

   ```powershell
   Test-NetConnection $TargetHost -Port $TargetPort -InformationLevel Detailed | Out-File W-04b-blocked-connect.txt
   netsh wfp show state file=C:\snm-validation\W-04b-wfp-block.xml
   ```

5. Expected behavior: the connection fails while the rule is enabled. The exact socket error may vary; record it. The WFP XML must contain a SpaceNetMon filter matching the destination/port. Do not require ordinary-rule hit counters: the UI itself documents that Windows hit counters are backend-limited.
6. Disable/delete the rule and repeat `Test-NetConnection`; it must succeed again. Save `W-04c-after-delete.txt`.
7. Program-path differential test:
   - Copy PowerShell for a distinct process-image path:

     ```powershell
     Copy-Item C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe C:\snm-validation\ps-test.exe
     netsh wfp show appid file=C:\snm-validation\ps-test.exe | Out-File W-04d-appid.txt
     ```

   - Baseline from both normal PowerShell and the copy:

     ```powershell
     Test-NetConnection $TargetHost -Port $TargetPort -InformationLevel Quiet
     & C:\snm-validation\ps-test.exe -NoProfile -Command "Test-NetConnection '$TargetHost' -Port $TargetPort -InformationLevel Quiet"
     ```

     The variables in the double-quoted `-Command` string are expanded by the outer PowerShell before `ps-test.exe` starts. If expansion is uncertain, substitute the literal host and port.
   - Add Block/outbound/TCP/`<TARGET_HOST>`/`<TARGET_PORT>` with application executable path `C:\snm-validation\ps-test.exe`. For this base path-scope test, clear **Pin SHA-256** so the test is specifically WFP `ALE_APP_ID` path identity rather than pin verification.
   - Expected: connection from `ps-test.exe` fails, while the same connection from normal PowerShell still succeeds. Then delete the rule and verify both succeed. Save command output and a WFP state export as `W-04d-*`.
   - SHA-256 pin differential: repeat the narrow path rule but leave **Pin SHA-256** checked (the GUI computes the correct pin from the file). Expected enforcement still applies only to the `C:\snm-validation\ps-test.exe` process-image path. Compare the rule's stored pin with `(Get-FileHash C:\snm-validation\ps-test.exe -Algorithm SHA256).Hash.ToLowerInvariant()` if useful. Capture the UI/ruleset text stating that pins are verified against the on-disk binary at each apply. WFP has no kernel content-hash condition: the correct pin is not continuous runtime binary identity. An optional advanced proof is to append one byte to the test copy after the rule is applied, verify that the hash changed, and observe that the stale WFP path match still applies until the next apply; after disabling/re-enabling the rule, apply-time verification must instead leave it unenforced with a warning and the connection must succeed. Restore the original copy before other tests. For an Allow rule under a restrictive outbound mode, the same stale path match would continue to allow a replacement binary until reapply, so any UI/status wording that implies continuous kernel hash enforcement is a defect. Delete this correct-pin rule before continuing.
   - Mismatched-pin probe: import and enable the section 4.4 JSON probe only after the correct-pin rule has been deleted. Because WFP has no kernel content-hash condition, the daemon verifies the file at apply time: the mismatched rule must remain unenforced and the firewall status must carry an explicit pin-mismatch/unverified warning rather than silently enforcing the mere path. Verify `ps-test.exe` can connect again in that unverified-pin state, capture the exact warning and a WFP state export, then delete the imported rule/group. This validates the documented identity-safe behavior; it is not a bypass of an active verified rule, but it also means a pin-mismatched Block rule no longer blocks traffic and that limitation must remain visible.
8. Inbound rule test (requires the controlled peer):
   - Identify an existing local listener:

     ```powershell
     Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | Sort-Object LocalPort | Out-File W-04e-listeners.txt
     ```

   - Choose `<LOCAL_SERVICE_PORT>` and verify from the peer that `<WINDOWS_IP>:<LOCAL_SERVICE_PORT>` is reachable.
   - Add Block/inbound/TCP with remote host `<PEER_HOST>` and remote port left empty unless the service definition requires otherwise. (For an inbound rule, the remote host is the peer/source.)
   - Expected: a newly initiated peer connection fails while other permitted traffic continues. Close the baseline connection before applying the rule; WFP ALE filtering does not prove retroactive teardown of an already-established flow. Delete the rule and verify a fresh connection succeeds. Save peer output and `W-04e-wfp-inbound.xml`.

**Pass criteria:** each behavioral transition is observable, reversible, and backed by WFP XML. An XML filter without an actual traffic effect is not a pass; a traffic failure without a matching owned filter is also not a pass.

### W-05 — Unsupported Windows firewall choices and lifetime behavior

For every negative test, capture the exact GUI error text and confirm the previous mode/rules remain unchanged. The desired behavior is either that the unsupported control is unavailable/clearly labeled before use or that the daemon rejects it with a precise reason. Silent storage, silent downgrade, or partial application is a failure.

1. **Ask outbound mode:** in **Firewall -> Overview**, choose outbound **Ask**. The current GUI may open the Ask-mode wizard even on Windows. Confirm it without selecting offers. Expected final result: mode must not become Ask; the error must explain that userspace WFP cannot hold/pend packets like Linux NFQUEUE and that SpaceNetMon does not install a kernel callout driver. The wizard must never create broad unintended rules.
2. **Inbound policy Reject:** choose inbound policy **Reject**. Expected rejection explaining that userspace WFP cannot emit TCP resets/ICMP unreachable responses at ALE layers; policy must remain the prior value.
3. **Prompt rule action:** in the rule editor choose action **Prompt**, outbound, any narrow destination, then **Add rule**. Expected precise rejection of interactive prompt rules; no enabled no-op rule appears.
4. **Inbound Reject rule:** action **Reject**, direction **Inbound**. Expected precise rejection of inbound Reject; no silent conversion to Block.
5. **Outbound Reject rule:** action **Reject**, direction **Outbound**, destination `<TARGET_HOST>`, port `<TARGET_PORT>`. This is intentionally supported as WFP Block at connect time because refusing the outbound connect does not require emitting a reset to the peer. Expected: connection fails. Record exact error/latency, then delete the rule. Do not claim a TCP reset was sent.
6. **Script scope probe:** import and enable the Windows JSON probe from section 4.3. Expected rejection explaining that WFP application identity covers only the process image executable and interpreted-script identity cannot be scoped or pinned. It must not degrade to a plain executable path rule.
7. **Once lifetime:** add a narrow Block rule with lifetime **Once**. Expected current-platform rejection explaining that Once needs runtime hit/process tracking implemented only on Linux. If it is accepted, that is a defect unless enforcement and first-hit expiry are both independently demonstrated.
8. **Until app exits lifetime:** repeat with **Until app exits**, using the real `C:\snm-validation\ps-test.exe` executable path so the generic “application pin required” form validation cannot mask the platform result. Expected rejection for the same Windows runtime hit/process-tracking reason. If accepted, defect unless exact process tracking is demonstrated.
9. **Until reboot lifetime:** add a narrow Block rule with **Until reboot**. Reboot the machine. Correct end-state behavior must be one of:
   - the rule is present before reboot and absent afterward because a real boot identity changed; or
   - the platform rejects this lifetime at edit time because boot identity is unavailable.

   **Static-review watch item:** `current_boot_id()` currently returns an empty value outside Linux, so source review suggests Windows/macOS cannot invalidate Until-reboot rules across reboot. Treat a rule surviving reboot as a defect unless the runtime evidence proves a platform boot identity is now implemented. Record the post-reboot result, then remove any surviving probe rule before continuing.
10. **Timed lifetime:** add a narrow Block rule with lifetime **5 minutes** and verify it blocks immediately. Continue other checklist work while it ages. At the deadline, expected behavior is host-independent daemon pruning: within roughly fifteen seconds after five minutes the rule must disappear from the active rules/status, the owned WFP filter must be removed, and the controlled connection must succeed again. Save exact creation/expiry test times and the WFP before/after exports. If the daemon crashes or the machine reboots during this window, mark only this sub-step inconclusive rather than extrapolating. Complete the connectivity check before enabling the W-08 threat fixture; otherwise threat blocking can mask the timed-rule result.

### W-06 — Safe-apply, crash recovery, and `disable-all`

1. Start from firewall enabled, inbound policy **Allow all**, and no pending countdown. If the GUI detects SSH/RDP/VNC and shows the remote-access acknowledgement, do not tick it unless the console/snapshot recovery path from section 2 is actually available; capture that acknowledgement as part of the evidence.
2. Select inbound policy **Block (drop)**. A pending safe-apply confirmation must appear because this is restrictive. Do **not** confirm. Record the time and a screenshot.
3. Wait at least 35 seconds. Expected: automatic rollback to the previous policy, rollback count/notification or GUI evidence increments/appears, and connectivity is not stranded. Save `W-06a-rollback.png` plus exact times.
4. Repeat the change and click the countdown-labeled **Apply (...)** confirmation button within 30 seconds. Expected: the restrictive policy remains. Then return it to **Allow all** and verify no stale countdown remains.
5. Crash recovery:
   - Select **Block (drop)** again and do not confirm.
   - Before 30 seconds expire, force-stop the daemon process (`Stop-Process` for the service PID or `sc.exe stop` if force is unnecessary), then start the service again.
   - Expected after the original deadline: persisted pending state is rolled back or safely expired, the GUI reports the rollback count/reason honestly, and no inconsistent input policy remains. Save times and screenshots.
6. `disable-all` online test: with firewall enabled, adblock/encrypted DNS enabled if already configured, and at least one firewall rule active, run the IPC command as the ordinary authorized desktop user. If earlier cleanup removed every rule, first add one narrow `<TARGET_HOST>`/`<TARGET_PORT>` validation rule so artifact removal is meaningful. Run only the independent kernel/DNS inspection commands from elevated PowerShell:

   ```powershell
   & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" disable-all | Tee-Object W-06d-disable-all.json
   netsh wfp show state file=C:\snm-validation\W-06d-wfp-after-disable.xml
   Get-DnsClientServerAddress |
     Select-Object InterfaceAlias,AddressFamily,ServerAddresses |
     ConvertTo-Json | Out-File W-06d-dns-after-disable.json -Encoding utf8
   ```

   Expected: JSON report exists; `kernel_objects_removed` is true only if cleanup actually succeeded; protection is persisted off; DNS is restored; the SpaceNetMon provider/sublayer/filter objects are gone **while the service process is still running**. Run the same command a second time and save it as `W-06d-disable-all-repeat.json`; it must be idempotent and must not recreate objects.
7. Offline recovery test: stop the service and wait until `Get-Process spacenetmond` no longer reports the daemon, then run `& "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" disable-all` from **elevated** PowerShell (offline DNS/firewall/state recovery cannot be meaningfully tested unprivileged), then start the service. Expected: offline cleanup is attempted, protection is persisted off, no artifact returns, and the report honestly warns that the daemon was unreachable. Optionally repeat the same offline command unprivileged as a negative robustness probe: it must fail honestly without pretending recovery succeeded.

   **Static-review watch item:** on Windows `snm_fw::remove_owned_kernel_objects()` currently has no WFP cleanup branch, and `FirewallManager::recovery_disable()` does not clear the live backend. Because WFP objects are dynamic-session objects they should disappear when the daemon process exits, but source review predicts they may remain active during the *online* daemon `disable-all` test while the service continues running. W-06.6 is therefore critical. If filters remain, file a high-severity recovery defect; do not reinterpret the step as passing merely because process exit would eventually clean them.

### W-07 — DNS ownership, adblock, and encrypted DNS

1. Ensure the baseline DNS JSON from W-01 is available.
2. Import the adblock fixture with the CLI command in section 4.1. Save the JSON result.
3. Enable adblock from the GUI. Expected: local resolver starts on loopback port 53 and system DNS is changed only after a backup is captured.
4. Verify ownership and backup. Run these state-inspection commands from elevated PowerShell; access denial to an unprivileged user is part of the expected ACL behavior, not a test failure:

   ```powershell
   Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Format-Table -AutoSize
   Get-NetTCPConnection -State Listen -LocalPort 53 -ErrorAction SilentlyContinue | Format-Table -AutoSize
   Get-DnsClientServerAddress |
     Select-Object InterfaceAlias,AddressFamily,ServerAddresses |
     ConvertTo-Json | Out-File W-07a-dns-owned.json -Encoding utf8
   Get-Content "$env:ProgramData\SpaceNetMon\system-dns-backup.json" | Out-File W-07a-dns-backup.txt
   icacls "$env:ProgramData\SpaceNetMon" | Out-File W-07a-state-acls.txt
   ```

   Expected: active interfaces that were captured in the backup point at `127.0.0.1` and `::1`; backup exists in `%ProgramData%\SpaceNetMon`; ACLs restrict it to SYSTEM/Administrators rather than ordinary users.
5. Validate filtering:

   ```powershell
   & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" adblock-test snm-blocked.test | Tee-Object W-07b-adblock-test.json
   Resolve-DnsName snm-blocked.test -ErrorAction Continue | Tee-Object W-07b-blocked-dns.txt
   ```

   Expected: CLI decision JSON says blocked with the validation list/pattern; the default zero-address answer is returned for A/AAAA as applicable. If `Resolve-DnsName` prints a warning for a zero/empty answer but the raw answer is visible, preserve the complete output rather than treating presentation alone as failure.
6. Pause interaction: pause adblock for five minutes from the tray or GUI. Expected: filtering is paused but DNS still goes through the local resolver; live DNS resolution reflects the pause; a notification appears if enabled. Use a unique subdomain such as `pause-<unix-time>.snm-blocked.test` for the pause query so a cached zero/NXDOMAIN answer from the earlier positive test cannot masquerade as evidence. The `adblock-test` CLI is a matcher diagnostic and may still report the underlying list decision while paused, so do not use it as the pause oracle. Resume before continuing.
7. DNS ownership repair: manually change one active adapter back to a non-loopback server:

   ```powershell
   Set-DnsClientServerAddress -InterfaceAlias '<ACTIVE_ALIAS>' -ServerAddresses '<ORIGINAL_DNS_SERVER>'
   ```

   Within about 45 seconds the daemon maintenance loop should reapply loopback ownership. Record before/after output. Expected: ownership is restored without duplicate backup overwriting; no network lockout occurs.
8. Encrypted DNS:
   - In **Firewall -> Encrypted DNS** (or the equivalent encrypted-DNS controls in the Adblock UI), select **Cloudflare DoT**.
   - Click **Test**. Save a screenshot of the exact result.
   - Resolve a real domain if internet is available, then capture the status text. Expected status identifies the last server/protocol as Cloudflare/DoT with latency or otherwise reports an explicit failure. Plaintext fallback must remain off unless explicitly enabled.
   - Click **Network DNS 5 min**. Expected captive-portal status shows plaintext network DNS with a five-minute countdown; after expiry the status returns to encrypted operation. Screenshots at start and after expiry are required.
9. DNS-bypass protection platform boundary:
   - With the firewall enabled and the resolver owning system DNS, enable **DNS bypass protection** and **Block public DoH** in **Firewall -> Encrypted DNS** (or the equivalent Resolver-options controls).
   - Expected status on Windows is the explicit configured-but-unenforced form, naming the `windows-wfp` backend; it must never say the protection is active. Capture a screenshot as `W-07h-dns-bypass-status.png`.
   - Export `netsh wfp show state file=C:\snm-validation\W-07h-wfp-dns-bypass.xml`. There must be no owned generic refuse/drop filter for remote TCP/UDP ports 53/853 and no bounded public-DoH bypass filter set. Narrow upstream or user-configured accepts are not evidence of bypass enforcement.
   - If internet policy permits, `Resolve-DnsName example.com -Server 1.1.1.1` may be recorded as supporting evidence: success proves the port-53 bypass block is not enforced, while failure is inconclusive because the test network may independently block external DNS. Never use that traffic result alone as the oracle; UI/kernel state are primary.
   - Leave the setting enabled long enough to capture the evidence, then disable it before shutdown-order cleanup unless a later step explicitly needs it.
10. Adblock/encrypted-DNS interaction and shutdown order:
   - With encrypted DNS still enabled, disable adblock. Expected: adblock filtering stops, but the resolver and loopback system-DNS ownership remain because encrypted DNS still needs the resolver. Capture status and DNS output as `W-07i-adblock-off-edns-on.*`.
   - Then select encrypted DNS **Off**. Expected: once neither adblock nor encrypted DNS needs the loopback resolver, the resolver shuts down, original static/DHCP DNS servers are restored from the backup, and `system-dns-backup.json` is removed. Capture and compare with W-01:

     ```powershell
     Get-DnsClientServerAddress |
       Select-Object InterfaceAlias,AddressFamily,ServerAddresses |
       ConvertTo-Json | Out-File W-07j-dns-restored.json -Encoding utf8
     Test-Path "$env:ProgramData\SpaceNetMon\system-dns-backup.json" | Out-File W-07j-backup-present.txt
     Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-File W-07j-port53.txt
     ```

### W-08 — Threat-intelligence enforcement and attribution

1. Import `snm-validation-threats.txt` through **Settings -> Threat intelligence -> Threat intelligence import -> Import file**.
2. Enable **Firewall/DNS-enforce threat indicators**. Ensure the firewall itself is enabled.
3. Wait for the status text to report numeric firewall active with three numeric indicators. The status must retain the honest “compile-checked but not runtime-validated” limitation.
4. Export WFP state:

   ```powershell
   netsh wfp show state file=C:\snm-validation\W-08a-wfp-threats.xml
   ```

   Expected: bounded WFP drop filters for outbound, inbound, and forward paths corresponding to the exact/CIDR/IP:port fixture. Because exact IP and CIDR networks may aggregate, verify the covered address/range semantically rather than requiring three separate network filters.
5. Generate one fresh outbound connection attempt to `<TARGET_HOST>:<TARGET_PORT>`:

   ```powershell
   Test-NetConnection $TargetHost -Port $TargetPort -InformationLevel Detailed | Tee-Object W-08b-threat-connect.txt
   ```

   Expected: connection fails. ALE classification is per-flow, so use a new connection; do not infer retroactive teardown of a flow established before enforcement. Because the fixture intentionally overlaps, correct attribution may count all covering exact-IP, CIDR, and IP:port rows. In the threat table, `Used`/`Last used` should update for the covering rows after the next daemon/UI poll. Windows attribution is based on bounded classification-drop net-event correlation; do not require Linux-style detailed blocked-connection rows.
6. Capture raw net-event evidence even when attribution works:

   ```powershell
   netsh wfp show netevents file=C:\snm-validation\W-08c-netevents.xml protocol=6 remoteaddr=<TARGET_HOST> remoteport=<TARGET_PORT> timewindow=120
   ```

   Inspect whether the emitted ALE event actually exposes the remote address **and port**. If the port is absent, attribution for the overlapping IP:port row may honestly degrade or become unresolved; the status must say so rather than guess. Mark enforcement and attribution as separate results. Unresolvable or overflowed events must be warnings, never fabricated hits.
7. Inbound attribution: if the controlled endpoint can also initiate a fresh TCP connection to an existing listener on the Windows machine, initiate it on `<TARGET_HOST>` toward `<WINDOWS_IP>:<LOCAL_SERVICE_PORT>`. The source must be `<TARGET_HOST>` because that is the imported threat indicator; if a different inbound peer is used, the fixture/topology is invalid for this subtest unless a corresponding additional indicator is deliberately imported and accounted for. Expected: the inbound threat drop blocks the new connection and attribution updates or reports a precise unresolved/unsupported-event warning. If no controlled inbound client/listener exists, mark this row `inconclusive`, not passed.
8. Restart/replay boundary:
   - The GUI polls status automatically, so for a deterministic boundary first use **Quit (protection keeps running)** to exit the GUI process while the daemon continues. Generate a drop, immediately restart `SpaceNetMonDaemon`, then relaunch the GUI and watch the usage counts for at least one additional poll cycle. Merely closing the window may not stop the GUI/status worker. If the GUI was left running and a pre-restart poll won the race, that run cannot distinguish legitimate pre-restart attribution from replay; repeat it or mark only this subtest inconclusive.
   - Expected: drops preceding daemon restart/subscription are **not replayed** as new indicator hits. After restart, generate a fresh connection and verify only the fresh drop is counted. Save times and counts before/after plus any available service output/Event Viewer evidence; if the Windows service has no useful log stream, record that limitation explicitly instead of inventing log evidence.
9. Routed/forwarded traffic (optional advanced topology): if the Windows machine is deliberately configured as a test router and forwarding is enabled in SpaceNetMon, send a fresh packet from a routed client toward `<TARGET_HOST>:<TARGET_PORT>`. Expected: the IPFORWARD threat filter drops it; because IPFORWARD classifies packets rather than only new local flows, even forwarded traffic may be stricter than local ALE behavior. If this topology is unavailable, mark `not-run` with the reason; do not extrapolate from local outbound success.
10. Disable the threat enforcement switch afterward or proceed to cleanup; do not leave test indicators active.

### W-09 — TLS inspection platform boundaries

1. Open **Firewall -> TLS inspection**.
2. Record initial status. `implementation_available` may be true because the explicit CONNECT proxy implementation exists; this must not be interpreted as transparent redirection support.
3. Enable consent and inspection with proxy port `18080`; do not enable transparent redirection yet.
4. Optional explicit-proxy validation (internet required):
   - Choose one controlled HTTPS test domain and enter it exactly in **Inspected domains**. An empty inspected-scope field is not a valid positive interception test.
   - Export the local CA using the GUI.
   - Inspect the PEM export before trust: it must contain the local CA certificate only, never private-key material. Trust it only in the disposable test VM using the normal Windows certificate-management flow, documenting exactly where it was installed. Do not copy raw daemon state or any private key into shared evidence.
   - Configure one browser or `curl.exe` to use `127.0.0.1:18080` as an HTTPS proxy. A reproducible command-line positive/negative pair is:

     ```powershell
     curl.exe --proxy http://127.0.0.1:18080 --cacert C:\snm-validation\snm-local-ca.pem -I "https://<IN_SCOPE_HTTPS_DOMAIN>/" | Tee-Object W-09-explicit-in-scope.txt
     curl.exe --proxy http://127.0.0.1:18080 -I "https://<OUT_OF_SCOPE_HTTPS_DOMAIN>/" | Tee-Object W-09-explicit-out-of-scope.txt
     ```

     Use the actual exported PEM path and substitute real test domains. On macOS use `curl` and POSIX paths. The positive command deliberately trusts the exported local CA; the negative command uses the normal system trust store so pass-through can be distinguished from mistaken interception. If the platform curl build reports that its TLS backend cannot use the PEM file, use the already-configured browser trust path for interception evidence instead; never disable certificate verification.
   - Visit/open that controlled HTTPS site.
   - Expected: proxy statistics/recent metadata advance or an explicit error is shown. Also visit/use one out-of-scope HTTPS site and verify it is not represented as intercepted. Remove the test CA afterward.
5. Enable **Transparent IPv4+IPv6 redirection (Linux)** and **Gate QUIC/HTTP3 by TLS scope (Linux)**. Expected on Windows: settings may be stored, but status/error text must clearly identify transparent redirection as Linux-only/inactive and QUIC/HTTP3 gating as unavailable or stored-unenforced on this platform; depending on the current error path this may be an explicit “unavailable … explicit CONNECT proxying is still active” diagnostic rather than the exact stored-unenforced sentence. No active/enforced claim is acceptable.
6. Add a forwarded-device entry such as `<TARGET_CIDR>`. Expected status must include the Windows-specific stored-unenforced reason: routed transparent redirection requires a kernel-mode WFP callout driver, user-mode WFP filters cannot modify/reinject forwarding-path packets, and SpaceNetMon does not install such a driver.
7. Add an application-scoped TLS entry for the test browser/curl executable. Expected status accurately limits it to permission-dependent explicit CONNECT proxy flows on Windows; unidentified/forwarded/transparent processes do not match. Hash pins, if used, must be described as on-disk file checks at connection time rather than Linux running-inode identity.
8. LAN explicit CONNECT proxy validation (two controlled test devices recommended):
   - Enable TLS inspection, then enable the LAN proxy with the exposure acknowledgement, port `18081`, one exact private `<windows-interface-name>=<WINDOWS_PRIVATE_IP>` binding, and a narrow ACL containing only the controlled client's exact IPv4/IPv6 address or small network. Also enable the UDP/443 fallback switch so its platform status can be inspected.
   - Record listeners, for example with `netstat -ano | findstr ":18081"`. Expected: only the selected exact private address/port is listening; there must be no `0.0.0.0:18081` or `[::]:18081` wildcard listener. Removing the interface address should move status to inactive/rebinding rather than widening the bind; restore it afterward.
   - From the ACL-covered client, configure `http://<WINDOWS_PRIVATE_IP>:18081` as the HTTPS proxy and repeat a controlled in-scope/out-of-scope curl pair. Expected: the existing CONNECT pipeline statistics/decisions advance exactly as for loopback explicit proxying. A remote client must never match a host-local application-scoped entry; domain scope still applies.
   - From a second controlled client outside the ACL (or after removing the first client from the ACL in a separate run), attempt the same proxy connection. Expected: no CONNECT response or proxied traffic; the connection is closed before any useful oracle response, and only the aggregate unauthorized-rejection count advances. Windows has no extra platform input-filter defense in this implementation, so exact binding plus this daemon ACL is the enforcement boundary.
   - Expected UDP/443 fallback status on Windows is stored-but-unenforced with the exact reason that SpaceNetMon has no runtime-validated exact-source forwarded-packet firewall implementation there. Do not infer forwarded QUIC blocking from the switch state.
   - Disable the LAN proxy and remove test CA/trust/client proxy configuration afterward.
9. Record whether the build used for W-09 was actually produced from a tree containing the XP01 LAN-proxy implementation. Older validation builds legitimately lack these controls and must mark this subtest `not-run`, not failed.

### W-10 — Tray, update lists, and notifications

1. Tray presence: after GUI start, verify the tray icon appears. Hover and capture the tooltip. Expected traffic rates plus protection/TLS/pending state when applicable.
2. Left-click the icon. Expected: quick activity panel opens near the tray within the containing monitor, does not steal incorrect focus, and closes on outside click/Escape. Capture screenshots at 100% and, if possible, 150%/200% display scaling.
3. Right-click the icon. Expected menu contains dynamic entries equivalent to:
   - protection state title;
   - Open quick activity;
   - Open Space Net Monitor;
   - Adblock on/off;
   - Pause/resume Adblock;
   - Update lists now;
   - Firewall on/off;
   - Firewall mode;
   - Inbound policy;
   - Pending connections;
   - Encrypted DNS on/off;
   - Open Adblock tab;
   - Open Firewall tab;
   - Quit (protection keeps running);
   - Quit and stop protection.
4. Dynamic labels: toggle adblock/firewall/encrypted DNS in the main GUI and confirm the menu text updates within a few seconds. Capture before/after screenshots.
5. Firewall mode cycling: repeatedly choose the tray **Firewall mode** action. On Windows it must cycle only supported modes (`Silent allow`/`Silent deny`) and must never activate Ask. Inbound policy cycling must never activate Reject on Windows.
6. Pending connections: choosing the entry on Windows must not fabricate a Linux NFQUEUE prompt. It may open the relevant UI or report none/unsupported, but must be honest.
7. Update lists behavior:
   - Record enabled adblock list names/rule counts.
   - Choose **Update lists now** from the tray.
   - With internet, expected GUI/Events completion evidence (`Updated ...` or equivalent) and refreshed URL-backed lists without duplicates. A successful manual update is not currently required to raise an OS notification; do not invent that requirement.
   - Then disable the test machine's network and repeat. Expected visible failure notice(s) and, when the list-update-failed notification preference is enabled, an OS failure notification. Existing list contents/rules must remain in use; no list is replaced by an empty or partial download. Re-enable networking afterward. If the tray path shows only a GUI error but no OS notification while the same failure through the automatic/update scheduler path does notify, file a tray-path notification defect rather than treating the inconsistency as cosmetic.
   - Rule-update invariant from source: HTTPS-only URLs, maximum 50 MiB content, empty replacement rejected, and a replacement shrinking by more than 80% rejected. If the tester can safely construct such a feed locally, validate it; otherwise mark those invariant rows `not-run` rather than guessing.
8. Notifications:
   - Trigger safe-apply rollback from W-06 or pause/resume adblock.
   - Expected notification appears once per distinct event key (subject to the intentional five-minute cooldown), uses the OS notification facility, and does not leak application/host names when **Hide application and host names** is enabled.
   - Toggle the relevant notification preference off and repeat with a distinct event; expected no notification. Restore settings afterward.
   - If sound is enabled, record whether the OS sound path works. Failure to play sound must not break the notification/action.
9. Quit actions:
   - Choose **Quit (protection keeps running)**. Expected: only the GUI exits; the service remains installed/running and active firewall/DNS enforcement artifacts remain. Verify independently with `sc.exe query`, IPC `status`, and the controlled traffic/DNS check, then relaunch the GUI.
   - Choose **Quit and stop protection**. Expected: the GUI exits and the daemon receives the same disable-all recovery semantics as W-06. Verify independently that protection is persisted off and artifacts/DNS ownership are removed. Capture any mismatch as a high-impact recovery defect. Re-enable only the protection needed for subsequent upgrade/uninstall tests.

### W-11 — Upgrade/downgrade, reboot, and uninstall recovery

Use the newest validation build plus the nearest previous release/build supplied by the maintainer. Record both hashes. Ideally revert to snapshots between the upgrade and downgrade runs.

1. Upgrade path:
   - Install/configure the older daemon and GUI. Enable the firewall, adblock, encrypted DNS, and at least one narrow validation rule. Capture IPC `status`, DNS ownership, WFP state, versions, and hashes as `W-11-upgrade-before.*`.
   - In elevated PowerShell stop the service and wait until the daemon process is gone:

     ```powershell
     sc.exe stop SpaceNetMonDaemon
     $stopDeadline = (Get-Date).AddSeconds(20)
     while (Get-Process spacenetmond -ErrorAction SilentlyContinue) {
       if ((Get-Date) -ge $stopDeadline) { throw 'spacenetmond did not exit within 20 seconds' }
       Start-Sleep -Milliseconds 500
     }
     Get-Process spacenetmond -ErrorAction SilentlyContinue
     ```

     Only after the process has exited, replace the installed binary with the newer validation build and start the service:

     ```powershell
     Copy-Item .\spacenetmond-new.exe "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" -Force
     sc.exe start SpaceNetMonDaemon
     & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" status
     ```

     Use the matching newer GUI. Expected: service starts; state is migrated or explicitly rejected; configured protection is either correctly reapplied or visibly failed with a recoverable error; no silent inactive-but-“enabled” state; DNS backup remains usable; no duplicate WFP provider/sublayer/filter sets appear. Capture the same evidence as `W-11-upgrade-after.*`.
2. Downgrade path:
   - Prefer a snapshot revert to the post-upgrade configured state, then repeat the same binary replacement in reverse with the older daemon/GUI. Record both directions; do not test downgrade by mixing an old GUI with a new daemon or vice versa.
   - Correct behavior is either successful documented migration/compatibility or an explicit incompatibility/fail-closed error. A crash loop, silent enforcement loss, stranded DNS, or undeletable firewall state is a defect. If the maintainer did not supply a meaningful previous build, mark downgrade `inconclusive/no-comparator` rather than skipping silently.
3. Reboot with protection enabled: after reboot, service auto-starts, resolver/firewall state is restored coherently, and no duplicate WFP objects appear. Then disable protection and verify cleanup.
4. Uninstall while protection is enabled. Use the desktop GUI path first: open **Settings → Adblock lists**, verify that **Uninstall service** is enabled only because the service installation is detected, read the confirmation, confirm it, and approve UAC. A missing or disabled control while `sc.exe query SpaceNetMonDaemon` succeeds is a defect; on a machine without the service the control may remain visible only in disabled form with explanatory text, and an enabled control is a defect. Record the GUI result notice and screenshot as `W-11-uninstall-gui.*`. The GUI runner invokes the same daemon uninstall implementation; do not replace independent state evidence with that notice. As a CLI comparison or recovery fallback, the equivalent elevated command is:

   ```powershell
   & "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe" uninstall | Tee-Object W-11-uninstall-cli.txt
   ```

   Whether the GUI or CLI path was used, capture the independent post-uninstall state. Static-review watch item: the daemon uninstall implementation may be executing the same `%ProgramFiles%\SpaceNetMon\spacenetmond.exe` image it is expected to remove; a leftover binary or removal warning is therefore a defect requiring investigation, not evidence that cleanup can be ignored.

   ```powershell
   sc.exe query SpaceNetMonDaemon
   Test-Path "$env:ProgramFiles\SpaceNetMon\spacenetmond.exe"
   netsh wfp show state file=C:\snm-validation\W-11-wfp-after-uninstall.xml
   Get-DnsClientServerAddress |
     Select-Object InterfaceAlias,AddressFamily,ServerAddresses |
     ConvertTo-Json | Out-File W-11-dns-after-uninstall.json -Encoding utf8
   ```

   Expected: service stopped/deleted, installed daemon binary removed, DNS restored, no SpaceNetMon WFP objects remain, GUI subsequently reports the service unavailable. The daemon state directory and logs are not promised to be deleted; record what remains rather than inventing a requirement.

   **Static-review watch item:** Windows uninstall performs direct DNS/firewall recovery before issuing `sc.exe stop`, then attempts binary removal without an explicit service-process exit wait. A maintenance-tick race could reapply loopback DNS just before the service stops, and the binary can remain if the process was still exiting. Either residue is a real uninstall race defect, not tester error.
5. Reinstall once after uninstall and verify install/start still works. Then either clean up again or restore the VM snapshot.

## 6. macOS checklist

Use a local administrator account. Prefix commands with `sudo` only where needed. Do not disable System Integrity Protection, Gatekeeper, or pf-related OS protections for this validation.

### M-01 — Baseline and artifact inventory

1. Record artifact identity using section 3 into `M-01-system.txt`.
   - Before the first launch, follow the README's exact unsigned-build approval path rather than disabling Gatekeeper. Record whether the Open Anyway or older right-click/Open path was required, plus the `spctl -a -vv` result, in `M-01-gatekeeper.txt`.
   - Inspect the installed bundle with `plutil -p "Space Net Monitor.app/Contents/Info.plist"` and save the output as `M-01-info-plist.txt`. Expected metadata: `LSApplicationCategoryType` is exactly `public.app-category.utilities`; `NSHumanReadableCopyright` is exactly `Copyright (c) 2026 It-Space`, copied unchanged from the repository LICENSE copyright line; `CFBundleShortVersionString` and `CFBundleVersion` are present, semantic, and equal. The Windows NSIS fallback `VERSION` and `crates/snm-app/Cargo.toml` are source-side consistency inputs checked by the release workflow and MAC10 gate rather than something to inspect inside the DMG.
2. Hide the main window to the tray while the application remains running, then record whether the Dock icon remains in `M-01-dock.txt`. Static source/bundle review expects that it does remain: the bundle has no `LSUIElement` key, neither first-party code nor the locked Slint/winit initialization path sets an accessory/prohibited activation policy, and bundled winit applications otherwise leave activation policy to the bundle metadata, so this remains a regular running macOS application rather than an accessory agent. This is not runtime evidence by itself; write down the actual observed result. Owner decision 2026-12-28: the Dock icon staying visible while the window is hidden to the tray IS the intended 2.0.0 behavior; no LSUIElement and no activation-policy switching will be added. Two more required checks in `M-01-dock.txt`: with the window hidden to the tray, click the Dock icon and record whether the window comes back; and while the application is already running, launch it again (for example from Applications or Spotlight) and record whether the existing window comes to the front.
3. Record initial service/DNS/pf state:

   ```sh
   launchctl print system/com.spacenetmon.daemon 2>&1 || true
   ls -l /Library/PrivilegedHelperTools/com.spacenetmon.daemon /usr/local/libexec/spacenetmond /Library/LaunchDaemons/com.spacenetmon.daemon.plist 2>&1 || true
   sudo pfctl -s info 2>&1 || true
   sudo pfctl -a spacenetmon -s rules 2>&1 || true
   networksetup -listallnetworkservices
   networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | while IFS= read -r s; do
     echo "== $s =="; networksetup -getdnsservers "$s" 2>&1
   done
   scutil --dns
   ```

   Save all output as `M-01-before.txt`.

4. Record whether pf was initially enabled and whether `/var/db/spacenetmon-pf-enabled-by-us` already exists. This determines correct restoration later.
5. Verify controlled endpoint baseline with `nc` and save it.

**Expected:** no SpaceNetMon launch daemon/binary/anchor on a clean system; controlled endpoint reachable.

### M-02 — Service install and IPC authorization

1. Start the GUI as the desktop administrator user.
2. Open **Firewall** and choose **Install service**. Approve the macOS administrator prompt.
3. Independently verify:

   ```sh
   ls -l /Library/PrivilegedHelperTools/com.spacenetmon.daemon /usr/local/libexec/spacenetmond /Library/LaunchDaemons/com.spacenetmon.daemon.plist 2>&1 || true
   ls -ld / /Library /Library/PrivilegedHelperTools
   xattr -l /Library/PrivilegedHelperTools/com.spacenetmon.daemon 2>&1 || true
   plutil -p /Library/LaunchDaemons/com.spacenetmon.daemon.plist
   sudo launchctl print system/com.spacenetmon.daemon
   /Library/PrivilegedHelperTools/com.spacenetmon.daemon status
   ls -l /var/log/spacenetmond.out.log /var/log/spacenetmond.err.log 2>&1
   sudo tail -n 100 /var/log/spacenetmond.out.log /var/log/spacenetmond.err.log 2>&1
   ```

   Save as `M-02-install.txt`.

4. Expected plist facts: label `com.spacenetmon.daemon`, `ProgramArguments` exactly `/Library/PrivilegedHelperTools/com.spacenetmon.daemon` plus argument `run`, `RunAtLoad=true`, `KeepAlive=true`, logs at `/var/log/spacenetmond.out.log` and `/var/log/spacenetmond.err.log`. The helper and every ancestor (`/`, `/Library`, and `/Library/PrivilegedHelperTools`) must be root-owned with no group/other write bit; neither the helper nor an ancestor may be a symbolic link. The legacy `/usr/local/libexec/spacenetmond` copy should be absent after installation or upgrade migration; if deletion fails the installer must warn but may continue. `com.apple.quarantine` should be absent from the installed helper; `xattr -l` output is evidence for the WM02 quarantine check, and presence of the attribute must not by itself be treated as an install failure because removal is best-effort. If the path check cannot be satisfied, installation must refuse rather than install a root-executed binary in a user-writable location. If an already installed daemon later starts from an insecure path, it must keep protection running but log the warning and the GUI firewall diagnostic area must show exactly “The firewall service is installed in a folder that other users can change.”
5. GUI must report “Protection service: connected”. The CLI daemon status JSON must include `install_path_insecure`; it must be `false` for the approved root-owned install path. A deliberately insecure-path negative installation/start probe, if performed in a disposable VM, must keep the daemon running, log the warning, report `true`, and produce the exact GUI diagnostic sentence.
6. Verify policy-state hardening and save the output:

   ```sh
   sudo ls -ld /var/lib/spacenetmon /var/lib/spacenetmon/policy.redb
   ```

   Expected: the directory is root-owned mode `700` and the policy database is root-owned mode `600`. Desktop users must not read it directly; access is mediated by the authenticated IPC service.
7. Negative IPC test: from a second non-authorized non-admin user, run `/Library/PrivilegedHelperTools/com.spacenetmon.daemon status`; it must fail closed. Save exact output.

**Expected:** one administrator prompt, launch daemon bootstrapped and running, no network/DNS/firewall change merely from installation; the original desktop user can use IPC; unrelated non-admin users cannot; policy state is root-only.

**Static-review note:** installation additionally records non-root installer UIDs only from `SUDO_UID`/`PKEXEC_UID`, but the daemon independently authorizes members of the macOS `admin` group. Because this checklist uses an administrator desktop account, missing installer-UID capture must not be misdiagnosed as an authorization failure. The meaningful negative boundary is the second non-admin account. If that non-admin account can issue daemon commands, file a high-severity IPC-authorization defect. Do not “fix” the test by widening the socket permissions or running every GUI action as root.

### M-03 — Service stop/start and boot persistence

1. Stop/start through launchd:

   ```sh
   sudo launchctl bootout system/com.spacenetmon.daemon 2>&1 || true
   /Library/PrivilegedHelperTools/com.spacenetmon.daemon status 2>&1 || true
   sudo launchctl bootstrap system /Library/LaunchDaemons/com.spacenetmon.daemon.plist
   sudo launchctl print system/com.spacenetmon.daemon
   /Library/PrivilegedHelperTools/com.spacenetmon.daemon status
   ```

   Save as `M-03-service-cycle.txt`.

2. The GUI must report service unavailability while stopped and reconnect after bootstrap.
3. Restart macOS. Expected: launchd starts the daemon automatically, GUI reconnects, and logs show a clean start.

### M-04 — pf object installation and firewall enforcement

1. Enable the firewall in **Firewall -> Overview**, outbound **Silent allow**, inbound **Allow all**. Backend text must identify `macos-pf`.
2. Capture pf state:

   ```sh
   sudo pfctl -s info
   sudo pfctl -s rules
   sudo pfctl -a spacenetmon -s rules
   ls -l /etc/pf.anchors/spacenetmon.conf
   cat /etc/pf.anchors/spacenetmon.conf
   grep -n 'spacenetmon-anchor' /etc/pf.conf || true
   ls -l /var/db/spacenetmon-pf-enabled-by-us 2>&1 || true
   ```

   Save as `M-04a-pf-active.txt`.

   Expected: anchor name exactly `spacenetmon`; project rules confined to `/etc/pf.anchors/spacenetmon.conf`; `/etc/pf.conf` contains only the marked `# spacenetmon-anchor-begin/end` reference block; pf reference-token state matches the initial pf state.
3. Outbound exact rule: add Block/outbound/TCP/`<TARGET_HOST>`/`<TARGET_PORT>` with no program/user scope.
4. Test and capture:

   ```sh
   nc -vz -w 3 "$TARGET_HOST" "$TARGET_PORT" 2>&1 | tee M-04b-blocked-connect.txt
   sudo pfctl -a spacenetmon -s rules | tee M-04b-pf-rules.txt
   sudo pfctl -a spacenetmon -s labels | tee M-04b-pf-labels.txt
   ```

   Expected: connection fails while enabled; pf rule appears with a deterministic `snm-rule-v1-*` label; label counters may increment. Delete/disable the rule and verify connectivity returns.
5. Inbound exact rule using the controlled peer and an existing local listener:
   - List listeners with `sudo lsof -nP -iTCP -sTCP:LISTEN`.
   - Verify peer reachability to `<MACOS_IP>:<LOCAL_SERVICE_PORT>`.
   - Add Block/inbound/TCP with remote host `<PEER_HOST>`.
   - Expected: a newly initiated peer connection fails while enabled and a fresh connection succeeds again after deletion. Close the baseline connection before applying the rule so the test does not confuse an already-established stateful flow with new-flow enforcement. Capture peer output and pf labels.
6. Inbound/outbound **Reject** behavior: add a narrow outbound Reject rule and confirm `block return` appears in the anchor and the client receives a fast refusal rather than an indefinite silent drop. Repeat for a narrow inbound Reject rule if the peer test is available. Unlike Windows, macOS inbound Reject is architecturally supported by pf.
7. User/interface/destination/port scoping may be runtime-tested if useful, but program scope is covered as unsupported in M-05.

### macOS pf enforcement self-check

MAC04 adds an implemented daemon self-check for the owned pf anchor link. This manual kit validates behavior on the real Mac; Linux unit tests are parser/policy evidence only and are not runtime validation.

1. Start from the working M-04 firewall baseline with enforcement enabled. Wait at least 30 seconds with the Firewall page visible.
2. Baseline oracle: with no other diagnostic warning or error present, the existing Firewall diagnostic/status area contains exactly `Firewall rules are active.` when pf is enabled, the marked `/etc/pf.conf` anchor-reference block is present, and the loaded anchor has rules.
3. Controlled missing-link test, only on a disposable/controlled Mac: copy `/etc/pf.conf` to a backup first, then remove only the two marked SpaceNetMon anchor lines and their begin/end marker comments. Do not alter Apple's remaining pf configuration. Within the next 30-second daemon maintenance pass the daemon must reinstall the reference through the normal apply path. Confirm the marked block returned and the status settles back to `Firewall rules are active.`
4. If automatic apply cannot restore the link, the diagnostic must use exactly `The firewall rules are not active. macOS removed the link to them, and the app is restoring it.` while retry budget remains. It may retry at most once per minute and three times per hour in any rolling hour. Once the rolling budget is exhausted it must use exactly `The firewall rules are not active. The app could not restore the link to them.` and must not continue hidden retries. Successful repairs still count toward the three-per-hour budget. The budget is daemon-lifetime state, so restarting the daemon starts a fresh rolling budget.
5. Other state oracles when they can be reproduced safely: manually disabled pf must produce `The firewall rules are not active. The macOS packet filter is switched off.`; a linked but empty anchor must produce `The firewall rules are not active. The rule set loaded into macOS is empty.`; unreadable/failed probes must produce `The app could not check whether the firewall rules are active.` Never infer one of these states from another.
6. Resource oracle: the check must occur only inside the daemon's existing 30-second slow maintenance pass. Record the PF15/WM02 `powermetrics` evidence with firewall enabled; there must be no additional thread or polling timer, and any extra cost should be limited to the two read-only `pfctl` probes plus one small `/etc/pf.conf` read per pass unless a repair is actually needed.
7. Restore the original `/etc/pf.conf` from backup if the daemon cannot restore the owned block, then re-enable/apply firewall protection before continuing validation.

### M-05 — Unsupported macOS firewall choices and lifetime behavior

For negative tests that can still be submitted, capture exact GUI error text and verify no partial rule application. For editor controls disabled on macOS, capture the exact inline reason and verify the unsupported value cannot be selected or entered.

1. **Ask outbound mode:** selecting Ask/confirming the wizard must not activate Ask. Expected precise rejection explaining that Ask needs packet holding/event integration unsupported by the macOS pf backend (the current source text is of that form). Silence, activation, or a vague generic failure is a defect.
2. **Prompt rule action:** the **Prompt** item in the rule-action dropdown must be visibly disabled with the exact inline reason `Not available on macOS: the firewall cannot pause a connection to ask you.` Selecting it must not change the editor action or create a no-op rule.
3. **Program path scope:** the executable path field and **Browse** control must be visibly disabled with the exact inline reason `Not available on macOS: rules cannot match a single program.` A connection-derived editor prefill must remain destination-scoped. If a program-scoped rule is imported or supplied outside the editor, the backend must still reject it precisely rather than silently degrading to an unscoped pf rule.
4. **Script scope probe:** import/enable the macOS JSON probe from section 4.3. Expected same precise pf identity rejection. It must not degrade to plain executable or unscoped enforcement.
5. **SHA-256 pin scope:** **Pin SHA-256** must be visibly disabled with the exact inline reason `Not available on macOS: rules cannot check the contents of a program file.` If a pinned program-scoped rule is imported or supplied outside the editor, the pin must not be silently stripped and the rule must not become a plain unscoped pf rule. Capture the exact rejection text.
6. **Until app exits:** the **Until app exits** item in the lifetime dropdown must be visibly disabled with the exact inline reason `Not available on macOS: the firewall cannot tell when a program closes.` Selecting it must not change the editor lifetime. If that lifetime is imported or supplied outside the editor, expected edit-time/apply rejection remains because only Linux implements the required per-process tracking.
7. **Once lifetime:** intended design is support through pf per-label counters. Test it explicitly:
   - Add a narrow Block rule with lifetime **Once**.
   - Generate exactly one matching connection attempt, wait at least three seconds, and confirm through the GUI/pf anchor that the rule expired or was removed; then generate a second connection.
   - Correct behavior: the first verified hit expires/removes the rule after the bounded logging/accounting grace; the second connection is no longer blocked by it. Immediate retransmissions before the daemon's next counter poll do not count as a failure.

   **Static-review watch item:** source review currently finds inconsistent macOS handling: the edit-time validator/UI text says Once is supported through pf label counters, while the lower-level `rule_lines` renderer still rejects `Once` together with Until-app-exits. Therefore either acceptance followed by apply failure or rejection with the stale renderer text is a defect against the intended behavior. Capture the exact result.
8. **Until reboot lifetime:** same requirement as Windows W-05.9: either real boot invalidation must be demonstrated or the option must be rejected as unsupported. The Linux-only empty `current_boot_id()` implementation is a static-review defect candidate if the rule survives reboot. Record the post-reboot result, then remove any surviving probe rule before continuing.
9. **Timed lifetime:** add a narrow Block rule with lifetime **5 minutes** and verify it blocks immediately. Continue other checklist work while it ages. At the deadline, host-independent daemon pruning should remove it within roughly fifteen seconds after five minutes: the rule disappears from status, the labeled pf rule is removed, and the controlled connection succeeds again. Save exact creation/expiry times plus `pfctl` labels/rules before and after. Daemon crash or reboot during this interval makes only this sub-step inconclusive. Complete the connectivity check before enabling the M-08 threat fixture; otherwise threat blocking can mask the timed-rule result.
10. **Assistant blocking-card scope:** when a reproducible flagged finding such as PB-T01/PB-T06/PB-T09/PB-C04/PB-C05 is visible in the Assistant, expand it and capture the **If you block it** text. The line immediately after the approved card consequence must be exactly `On this computer, rules cannot target a single program, so blocking applies to the destination instead.` Choose its firewall adjustment. Expected: the rule editor opens without a program path; if the finding had a destination/IP fact, that destination (and any declared port/protocol context) is prefilled and the suggestion does not claim `Block application`; if no destination fact exists, the Firewall editor opens empty. It must never prefill a program rule or silently create an unscoped rule. If no flagged finding can be reproduced safely during the run, mark this sub-step inconclusive rather than treating Linux rendering tests as macOS runtime evidence.

### M-06 — Safe-apply, crash recovery, and `disable-all`

1. Start with firewall enabled, input policy **Allow all**, and no pending countdown. If a remote-access acknowledgement appears, use it only when the console/snapshot recovery path is real and capture it.
2. Select inbound **Block (drop)** and do not confirm. Expected: thirty-second pending state, automatic rollback after expiry, notification/rollback evidence, and connectivity preserved. Save times/screenshots.
3. Repeat and click the countdown-labeled **Apply (...)** confirmation button within thirty seconds. Expected: policy remains. Then restore **Allow all**.
4. macOS Reject policy test: select inbound **Reject**. Because this is restrictive it must use safe-apply. Confirm it. The anchor must contain `block return in all from any to self`. Restore **Allow all** afterward.
5. Crash recovery:
   - Select inbound **Block (drop)** and do not confirm.
   - Record the daemon PID, then before expiry kill the daemon process with `sudo kill <daemon-pid>`. Because launchd `KeepAlive` is true, document whether launchd restarts it automatically and record the replacement PID. If `bootout` is used instead as a controlled-stop variant, bootstrap the service again after capturing the stopped state; without a restarted daemon this crash-recovery subtest cannot exercise restart-time rollback and is inconclusive.
   - Expected after the original deadline: pending state rolls back or expires coherently, pf does not keep the unconfirmed restrictive ruleset, and the rollback count/reason is visible. Capture `sudo pfctl -a spacenetmon -s rules` before and after.
6. Online `disable-all`: start with the firewall enabled, plus adblock/encrypted DNS/TLS if already configured, and at least one firewall rule active. If earlier cleanup removed every rule, first add one narrow `<TARGET_HOST>`/`<TARGET_PORT>` validation rule so artifact removal is meaningful:

   ```sh
   /Library/PrivilegedHelperTools/com.spacenetmon.daemon disable-all | tee M-06d-disable-all.json
   sudo pfctl -s info | tee M-06d-pf-info-after.txt
   sudo pfctl -a spacenetmon -s rules 2>&1 | tee -a M-06d-pf-info-after.txt
   grep -n 'spacenetmon-anchor' /etc/pf.conf 2>&1 | tee -a M-06d-pf-info-after.txt || true
   ls -l /etc/pf.anchors/spacenetmon.conf /var/db/spacenetmon-pf-enabled-by-us 2>&1 | tee -a M-06d-pf-info-after.txt || true
   networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | while IFS= read -r s; do
     echo "== $s =="; networksetup -getdnsservers "$s" 2>&1
   done | tee M-06d-dns-after.txt
   ```

   Expected: protection persisted off, DNS restored, resolver/TLS state disabled, anchor rules/tables/states flushed, anchor file removed, owned `/etc/pf.conf` block removed, and pf enabled state restored using the reference-token/marker semantics. If pf was enabled before SpaceNetMon, it must remain enabled but without SpaceNetMon rules; if SpaceNetMon acquired the only reference, cleanup must release it. Run the same command a second time and save it as `M-06d-disable-all-repeat.json`; it must be idempotent and must not recreate objects.
7. Offline `disable-all`: bootout the daemon, run `sudo /Library/PrivilegedHelperTools/com.spacenetmon.daemon disable-all` (offline DNS/pf/state recovery is privileged), then bootstrap again. Expected explicit offline warning but persistent protection-off state and no recurring artifacts. Optionally repeat the offline command unprivileged as a robustness probe: it must not falsely report successful privileged cleanup.

### M-07 — DNS ownership, adblock, and encrypted DNS

1. Import the adblock fixture using the macOS command in section 4.1.
2. Enable adblock. Expected resolver binds loopback UDP/TCP port 53 and system DNS is pointed at loopback only after backup capture.
3. Verify:

   ```sh
   sudo lsof -nP -iUDP:53 -iTCP:53 2>&1 | tee M-07a-port53.txt
   networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | while IFS= read -r s; do
     echo "== $s =="; networksetup -getdnsservers "$s" 2>&1
   done | tee M-07a-dns-owned.txt
   scutil --dns | tee M-07a-scutil.txt
   sudo ls -l /var/lib/spacenetmon/system-dns-backup.json 2>&1 | tee M-07a-backup-ls.txt
   sudo cat /var/lib/spacenetmon/system-dns-backup.json | tee M-07a-backup.json
   ```

   Expected: captured enabled network services use `127.0.0.1` and `::1`; backup is root-owned and not world-readable.
4. Filtering:

   ```sh
   /Library/PrivilegedHelperTools/com.spacenetmon.daemon adblock-test snm-blocked.test | tee M-07b-adblock-test.json
   dig @127.0.0.1 snm-blocked.test +time=3 +tries=1 | tee M-07b-dig.txt
   ```

   Expected: decision JSON blocked; default zero-address answer for the fixture. Capture query-log UI evidence if query logging is enabled/defaulted to blocked-only.
5. Pause/resume interaction matches W-07.6: filtering pauses without dropping DNS ownership or resolver availability.
6. Ownership repair: manually change one service away from loopback:

   ```sh
   sudo networksetup -setdnsservers '<ACTIVE_SERVICE>' '<ORIGINAL_DNS_SERVER>'
   ```

   Within about 45 seconds, daemon maintenance should reapply `127.0.0.1`/`::1` without overwriting the original backup. Record before/after.
7. Encrypted DNS behavior matches W-07.8 using the macOS UI: Cloudflare DoT selection, explicit test result, status evidence, no undeclared plaintext fallback, and five-minute captive-portal countdown/reversion.
8. DNS-bypass protection platform boundary:
   - With the firewall enabled and the resolver owning system DNS, enable **DNS bypass protection** and **Block public DoH** in **Firewall -> Encrypted DNS** (or the equivalent Resolver-options controls).
   - Expected status on macOS is the explicit configured-but-unenforced form, naming the `macos-pf` backend; it must never say the protection is active. Capture a screenshot as `M-07h-dns-bypass-status.png`.
   - Capture `sudo pfctl -a spacenetmon -s rules` as `M-07h-pf-dns-bypass.txt`. There must be no owned generic block/drop rule for remote TCP/UDP ports 53/853 and no bounded public-DoH bypass table/rule set. Narrow upstream or user-configured pass rules are not evidence of bypass enforcement.
   - If internet policy permits, `dig @1.1.1.1 example.com +time=3 +tries=1` may be recorded as supporting evidence: success proves the port-53 bypass block is not enforced, while failure is inconclusive because the test network may independently block external DNS. Never use that traffic result alone as the oracle; UI/kernel state are primary.
   - Leave the setting enabled long enough to capture the evidence, then disable it before shutdown-order cleanup unless a later step explicitly needs it.
9. Adblock/encrypted-DNS interaction and shutdown order:
   - With encrypted DNS still enabled, disable adblock. Expected: filtering stops, but resolver and loopback DNS ownership remain for encrypted DNS. Capture as `M-07i-adblock-off-edns-on.*`.
   - Then select encrypted DNS **Off**. Expected: original DNS servers are restored per service; services that originally had no manual servers are cleared through `networksetup`'s `Empty` operation so DHCP/network discovery can supply DNS again; the backup is removed; and the resolver shuts down when no feature needs it. Capture and compare with M-01:

     ```sh
     networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | while IFS= read -r s; do
       echo "== $s =="; networksetup -getdnsservers "$s" 2>&1
     done | tee M-07j-dns-restored.txt
     sudo ls -l /var/lib/spacenetmon/system-dns-backup.json 2>&1 | tee M-07j-backup-present.txt || true
     sudo lsof -nP -iUDP:53 -iTCP:53 2>&1 | tee M-07j-port53.txt || true
     ```

### M-08 — Threat-intelligence enforcement and attribution

1. Import the threat fixture and enable **Firewall/DNS-enforce threat indicators** as in W-08.
2. Wait for status to report numeric firewall active with three numeric indicators and the explicit compile-checked/not-runtime-validated caveat.
3. Capture pf enforcement:

   ```sh
   sudo pfctl -a spacenetmon -s rules | tee M-08a-pf-threat-rules.txt
   sudo pfctl -a spacenetmon -s tables | tee M-08a-pf-threat-tables.txt
   sudo pfctl -a spacenetmon -s labels | tee M-08a-pf-threat-labels-before.txt
   ```

   Expected: `<snm_threat>` table for networks/exact IPs and bounded `<snm_tp_*>` per-port table(s) for IP:port indicators; threat drop lines carry `snm-threat-out`/`snm-threat-in` labels.
4. Wait at least five seconds after enforcement is applied so the daemon's first per-indicator pf sample becomes the zero/traffic-free baseline. Then capture raw per-entry accounting before traffic. Substitute the numeric port table name for `<TARGET_PORT>` (for example `snm_tp_445`):

   ```sh
   sudo pfctl -a spacenetmon -t snm_threat -T show -v 2>&1 | tee M-08b-table-before.txt
   sudo pfctl -a spacenetmon -t "snm_tp_<TARGET_PORT>" -T show -v 2>&1 | tee M-08b-port-table-before.txt
   ```

   If the “before” table already shows nonzero packets/bytes, either restart this attribution subtest from a clean state or treat GUI attribution of that pre-existing traffic as intentionally baselined rather than a defect.
5. Generate the controlled outbound connection and wait at least five seconds (the fixture uses only one IP:port table, so one normal two-second poll round should suffice; larger configurations use bounded round-robin slices):

   ```sh
   nc -vz -w 3 "$TARGET_HOST" "$TARGET_PORT" 2>&1 | tee M-08c-threat-connect.txt
   sleep 5
   sudo pfctl -a spacenetmon -s labels | tee M-08c-pf-threat-labels-after.txt
   sudo pfctl -a spacenetmon -t snm_threat -T show -v 2>&1 | tee M-08c-table-after.txt
   sudo pfctl -a spacenetmon -t "snm_tp_<TARGET_PORT>" -T show -v 2>&1 | tee M-08c-port-table-after.txt
   ```

   Expected: connection fails; relevant table-entry/label counters advance. In the GUI threat table, covering exact-IP/CIDR rows’ `Used`/`Last used` update within a poll cycle. Because the fixture also overlaps network and IP:port rows in separate pf table types, exact multiplicative covering semantics may be limited; any such limitation must be honestly visible and must not invalidate the enforcement result. Record both raw kernel counters and GUI attribution.
6. Inbound attribution: if the controlled endpoint can initiate a fresh connection to an existing listener on the macOS machine, initiate it on `<TARGET_HOST>` toward `<MACOS_IP>:<LOCAL_SERVICE_PORT>` so the source matches the imported threat indicator. A different peer makes this subtest invalid unless a corresponding additional indicator is deliberately imported and accounted for. Expected: inbound threat drop blocks it and attribution updates or reports a precise limitation. Otherwise mark `inconclusive` with the topology reason.
7. Restart/replay baseline:
   - `sudo launchctl bootout system/com.spacenetmon.daemon` so the daemon stays down; unlike Windows dynamic WFP objects, pf tables/counters persist.
   - While the daemon is down, generate another blocked connection to `<TARGET_HOST>:<TARGET_PORT>` and capture the incremented raw pf counters.
   - Bootstrap the daemon again. The first post-start/post-apply per-indicator sample is a baseline and must **not** be replayed as a new GUI usage hit.
   - After the daemon is running, generate a fresh connection, wait five seconds, and verify only the fresh post-restart hit is attributed. Save raw counters and GUI counts at every stage.
8. Routed/forwarded traffic (optional advanced topology): if the macOS machine is deliberately configured as a test router and forwarding is enabled in SpaceNetMon, send traffic from a routed client toward `<TARGET_HOST>:<TARGET_PORT>`. Expected: the unscoped outbound pf threat drop covers the routed egress leg while host-scoped user rules do not broaden to routed traffic. If this topology is unavailable, mark `not-run`.
9. Remove/disable the test enforcement after capture.

### M-09 — TLS inspection platform boundaries

1. Open **Firewall -> TLS inspection** and record the initial status. `implementation_available` may be true because the explicit CONNECT proxy implementation exists; this must not be interpreted as transparent redirection support.
2. Enable consent and inspection with proxy port `18080`; do not enable transparent redirection yet. If the build has TLS inspection compiled out, the controls must be disabled/honest and the remainder of this check is `blocked` rather than a pass.
3. Optional explicit-proxy validation (internet required):
   - Choose one controlled HTTPS test domain and enter it exactly in **Inspected domains**. An empty inspected-scope field is not a valid positive interception test.
   - Export the local CA using the GUI. Inspect the PEM before trust: it must contain certificate material only, never private-key material.
   - Trust the certificate only in the disposable macOS test system/user keychain scope chosen for the run. Record the exact keychain, trust setting, and removal step. Do not copy raw daemon state or private-key material into shared evidence.
   - Configure one browser or `curl` to use `127.0.0.1:18080` as an HTTPS proxy. A reproducible positive/negative pair is:

     ```sh
     curl --proxy http://127.0.0.1:18080 --cacert /tmp/snm-local-ca.pem -I "https://<IN_SCOPE_HTTPS_DOMAIN>/" 2>&1 | tee M-09-explicit-in-scope.txt
     curl --proxy http://127.0.0.1:18080 -I "https://<OUT_OF_SCOPE_HTTPS_DOMAIN>/" 2>&1 | tee M-09-explicit-out-of-scope.txt
     ```

     Use the actual exported PEM path and substitute real domains. The positive command deliberately trusts the exported local CA; the negative command uses normal system trust so pass-through can be distinguished from mistaken interception. If the platform curl build reports that its TLS backend cannot use the PEM file, use the already-configured browser/keychain trust path for interception evidence instead; never disable certificate verification.
   - Visit/open the controlled in-scope HTTPS site. Expected: proxy statistics/recent metadata advance or an explicit error is shown. Visit/use one out-of-scope HTTPS site and verify it is not represented as intercepted. Remove the test CA afterward.
4. Enable **Transparent IPv4+IPv6 redirection (Linux)** and **Gate QUIC/HTTP3 by TLS scope (Linux)**. Expected on macOS: settings may be stored, but status/error text must clearly identify transparent redirection as Linux-only/inactive and QUIC/HTTP3 gating as unavailable or stored-unenforced on this platform; depending on the current error path this may be an explicit “unavailable … explicit CONNECT proxying is still active” diagnostic rather than the exact stored-unenforced sentence. No active/enforced claim is acceptable.
5. Add a forwarded-device entry such as `<TARGET_CIDR>`. Expected status must include the macOS-specific stored-unenforced reason: pf cannot express `mac=` link-layer pins, and redirected routed TCP lacks a public bounded original-destination lookup because the pf NAT lookup ioctl is private kernel API while per-connection `pfctl` scraping is not acceptable enforcement infrastructure.
6. Add an application-scoped TLS entry for the canonical test browser/curl executable path. Expected status accurately limits it to permission-dependent explicit CONNECT proxy flows on macOS; unidentified/forwarded/transparent processes do not match. Script narrowing fails closed when argv/cwd cannot be inspected. Hash pins, if used, must be described as current on-disk file checks at connection time rather than Linux running-inode identity.
7. LAN explicit CONNECT proxy validation (two controlled test devices recommended):
   - Enable TLS inspection, then enable the LAN proxy with the exposure acknowledgement, port `18081`, one exact private `<macos-interface-name>=<MACOS_PRIVATE_IP>` binding, and a narrow ACL containing only the controlled client's exact IPv4/IPv6 address or small network. Also enable the UDP/443 fallback switch so its platform status can be inspected.
   - Record listeners, for example with `sudo lsof -nP -iTCP:18081 -sTCP:LISTEN`. Expected: only the selected exact private address/port is listening; there must be no wildcard `*:18081` listener. Removing the interface address should move status to inactive/rebinding rather than widening the bind; restore it afterward.
   - From the ACL-covered client, configure `http://<MACOS_PRIVATE_IP>:18081` as the HTTPS proxy and repeat a controlled in-scope/out-of-scope curl pair. Expected: the existing CONNECT pipeline statistics/decisions advance exactly as for loopback explicit proxying. A remote client must never match a host-local application-scoped entry; domain scope still applies.
   - From a second controlled client outside the ACL (or after removing the first client from the ACL in a separate run), attempt the same proxy connection. Expected: no CONNECT response or proxied traffic; the connection is closed before any useful oracle response, and only the aggregate unauthorized-rejection count advances. macOS has no extra platform input-filter defense in this implementation, so exact binding plus this daemon ACL is the enforcement boundary.
   - Expected UDP/443 fallback status on macOS is stored-but-unenforced with the exact reason that SpaceNetMon has no runtime-validated exact-source forwarded-packet firewall implementation there. Do not infer forwarded QUIC blocking from the switch state.
   - Disable the LAN proxy and remove test CA/trust/client proxy configuration afterward.
8. Record whether the build used for M-09 was actually produced from a tree containing the XP01 LAN-proxy implementation. Older validation builds legitimately lack these controls and must mark this subtest `not-run`, not failed. In the Linux development environment the macOS daemon cross-check is still toolchain-blocked before Rust type-checking by ring's Darwin C build, so treat this runtime section as mandatory evidence before any macOS LAN-proxy support claim.

### M-10 — Tray, update lists, and notifications

1. Tray/menu-bar presence: after GUI start, verify the status item appears. Hover and capture the tooltip where macOS exposes it. Expected traffic rates plus protection/TLS/pending state when applicable.
2. Left-click the status item. Expected: quick activity panel opens near the menu-bar item within the containing display, does not steal incorrect focus, and closes on outside click/Escape. Capture screenshots on the primary display and, if available, a multi-monitor/Retina setup.
3. Right-click the status item. Expected the native menu contains the same dynamic entries enumerated in W-10.3: protection state, open quick/main window, adblock and pause controls, update lists, firewall state/mode/input policy/pending, encrypted DNS, adblock/firewall tab shortcuts, quit, and quit-and-stop-protection. Capture the complete menu.
4. Dynamic labels: toggle adblock/firewall/encrypted DNS in the main GUI and confirm menu text updates within a few seconds. Capture before/after screenshots.
5. Firewall mode cycling: repeatedly choose the tray **Firewall mode** action. On macOS it must exclude Ask. Inbound policy cycling may include Reject because macOS pf supports `block return`; it must never silently substitute Drop when Reject was selected.
6. Pending connections: choosing the entry must not fabricate a Linux NFQUEUE prompt. It may open the relevant UI or report none/unsupported, but must be honest.
7. Update lists behavior:
   - Record enabled adblock list names/rule counts.
   - Choose **Update lists now** from the menu.
   - With internet, expected GUI/Events completion evidence (`Updated ...` or equivalent) and refreshed URL-backed lists without duplicates. A successful manual update is not currently required to raise an OS notification.
   - Then disable networking and repeat. Expected visible failure notice(s) and, when the list-update-failed notification preference is enabled, a macOS failure notification. Existing list contents/rules must remain in use; no list is replaced by an empty or partial download. Re-enable networking afterward. If the menu path shows only a GUI error but no OS notification while the automatic/update scheduler path does notify, file a tray-path notification defect.
   - The same HTTPS-only/50 MiB/non-empty/no-more-than-80%-shrink replacement invariants from W-10.7 apply. Validate with a safe local feed only if practical; otherwise mark those invariant rows `not-run`.
8. Notifications:
   - Trigger safe-apply rollback from M-06 or pause/resume adblock.
   - Expected notification appears once per distinct event key (subject to the intentional five-minute cooldown), uses macOS notification permissions/UI, and does not leak application/host names when **Hide application and host names** is enabled. If macOS prompts for notification permission, capture it. Test permission granted and denied states if feasible: denial must not break protection actions.
   - Toggle the relevant notification preference off and repeat with a distinct event; expected no notification. Restore settings afterward.
   - If sound is enabled, record whether the OS `afplay` path works. Failure to play sound must not break the notification/action.
9. Quit actions:
   - Choose **Quit (protection keeps running)**. Expected: only the GUI exits; the launch daemon remains running and active firewall/DNS enforcement artifacts remain. Verify independently with `sudo launchctl print system/com.spacenetmon.daemon`, IPC `status`, pf/DNS state, and a controlled traffic check, then relaunch the GUI.
   - Choose **Quit and stop protection**. Expected: the GUI exits and the daemon receives the same disable-all recovery semantics as M-06. Verify independently that protection is persisted off and artifacts/DNS ownership are removed. Capture any mismatch as a high-impact recovery defect. Re-enable only the protection needed for subsequent upgrade/uninstall tests.

### M-11 — Upgrade/downgrade, reboot, and uninstall recovery

1. Upgrade/downgrade:
   - Use the newest validation build plus the nearest previous macOS build supplied by the maintainer. Record signature verification, Gatekeeper/notarization state (`spctl -a -vv`), hashes, service logs, state migration outcome, and recovery behavior for both.
   - Configure the older daemon with firewall, adblock/encrypted DNS, and one narrow validation rule. Capture IPC `status`, DNS state, pf anchor/rules/tables, versions, and hashes as `M-11-upgrade-before.*`.
   - Replace the daemon in place and restart it. Record the running daemon PID from `sudo launchctl print system/com.spacenetmon.daemon` and substitute it for `<daemon-pid>` before bootout:

     ```sh
     sudo launchctl bootout system/com.spacenetmon.daemon 2>&1 || true
     while sudo kill -0 <daemon-pid> >/dev/null 2>&1; do sleep 1; done
     sudo cp ./spacenetmond-new /Library/PrivilegedHelperTools/com.spacenetmon.daemon
     sudo chown root:wheel /Library/PrivilegedHelperTools/com.spacenetmon.daemon
     sudo chmod 755 /Library/PrivilegedHelperTools/com.spacenetmon.daemon
     sudo xattr -d com.apple.quarantine /Library/PrivilegedHelperTools/com.spacenetmon.daemon 2>/dev/null || true
     sudo launchctl bootstrap system /Library/LaunchDaemons/com.spacenetmon.daemon.plist
     /Library/PrivilegedHelperTools/com.spacenetmon.daemon status
     ```

     Wait for the daemon process to exit before copying; `bootout` does not give the tester permission to ignore a still-running text image. Use the matching newer GUI after replacement. Expected: service starts; state is migrated or explicitly rejected; protection is correctly reapplied or visibly/recoverably failed; no silent inactive-but-“enabled” state; no duplicate pf anchors or `/etc/pf.conf` blocks. Capture as `M-11-upgrade-after.*`.
   - Prefer a snapshot revert and repeat in reverse for downgrade with the matching older GUI/daemon. Correct incompatibility behavior is explicit/fail-closed, never silent enforcement loss. If no meaningful previous build exists, mark downgrade `inconclusive/no-comparator`.
2. Reboot with protection enabled. Expected: launchd starts the daemon, DNS/firewall state is coherently restored, no duplicate pf anchors or stale main-config blocks appear, and shutdown/disable cleanup remains possible.
3. Uninstall while protection is enabled. Use the desktop GUI path first: open **Settings → Adblock lists**, verify that **Uninstall service** is enabled only while the launchd service installation is detected, read the confirmation, confirm it, and approve the macOS administrator prompt. Record the GUI result notice and screenshot as `M-11-uninstall-gui.*`. A missing or disabled control while the plist is installed is a defect; when it is absent the control may remain visible only in disabled form with explanatory text, and an enabled control is a defect. The GUI invokes the same daemon uninstall implementation; independent launchd/plist/DNS/pf evidence remains mandatory. As a CLI comparison or recovery fallback, the equivalent privileged command begins:

   ```sh
   sudo /Library/PrivilegedHelperTools/com.spacenetmon.daemon uninstall | tee M-11-uninstall-cli.txt
   ```

   Whether the GUI or CLI path was used, capture the independent post-uninstall state:

   ```sh
   sudo launchctl print system/com.spacenetmon.daemon 2>&1 | tee M-11-uninstall.txt || true
   ls -l /Library/PrivilegedHelperTools/com.spacenetmon.daemon /usr/local/libexec/spacenetmond /Library/LaunchDaemons/com.spacenetmon.daemon.plist 2>&1 | tee -a M-11-uninstall.txt || true
   sudo pfctl -s info | tee M-11-pf-after-uninstall.txt
   sudo pfctl -a spacenetmon -s rules 2>&1 | tee -a M-11-pf-after-uninstall.txt || true
   grep -n 'spacenetmon-anchor' /etc/pf.conf 2>&1 | tee -a M-11-pf-after-uninstall.txt || true
   networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | while IFS= read -r s; do
     echo "== $s =="; networksetup -getdnsservers "$s" 2>&1
   done | tee M-11-dns-after-uninstall.txt
   ```

   Expected: daemon booted out, plist and installed binary removed, DNS restored, SpaceNetMon pf artifacts removed, pf enabled state restored according to the initial ownership/reference state, and GUI reports service unavailable. Runtime logs/state not explicitly documented for deletion must be recorded as residue, not assumed away.

   **Static-review watch item:** macOS uninstall also performs direct DNS/pf recovery before `launchctl bootout`. A slow maintenance tick could therefore reapply loopback DNS or pf state in the narrow window before the daemon stops. Residue after uninstall is a real uninstall race defect, not tester error.
4. Reinstall once after uninstall and verify clean install/start. Then clean up or restore the snapshot.

### M-12 — Packet-capture startup and drop accounting

This section is a manual oracle, not runtime evidence. The owner-rescoped MAC11 change deliberately skips a before/after drop-rate comparison on a real Mac; do not use this checklist to claim that such a comparison was performed or that the 2 MiB buffer request has a measured benefit.

1. **Live-packet startup oracle:**
   - Select the active macOS network interface in **Settings → Network**. Start continuous controlled traffic before enabling capture, for example substitute the controlled endpoint and run:

     ```sh
     TARGET_HOST='<TARGET_HOST>'
     TARGET_PORT=<TARGET_PORT>
     while true; do
       nc -vz -w 1 "$TARGET_HOST" "$TARGET_PORT" >/dev/null 2>&1
       sleep 0.2
     done
     ```

     Keep that loop running in its own terminal and record its exact command as `M-12a-traffic-command.txt`.
   - Enable packet capture in Settings and approve the administrator prompt promptly. Record UTC timestamps for the toggle action, completion of the operating-system prompt, the first `Capture active` status, and the first nonzero packet count in `M-12a-live-capture-times.txt`. Capture a screenshot of the status/statistics line as `M-12a-live-capture.png`.
   - Expected: live packets appear within 5 seconds of capture start. When the operating system waits for interactive approval, use prompt-completion time as the capture-start time for the 5-second product oracle and report the human prompt duration separately; do not hide either interval. If approval is already cached or immediate, the 5-second interval starts at the toggle action. The status must become `Capture active` and the first packet count must be nonzero; a GUI success notice without the nonzero packet evidence is not a pass.
   - Stop the traffic loop after recording the result.
2. **Sixty-second download drop oracle:**
   - Turn capture off and back on so the libpcap counters belong to this capture activation. Before starting the download, confirm that the capture statistics line is visible and contains `0 dropped`; record it as `M-12b-before.png` or text copied exactly into `M-12b-before.txt`. If libpcap statistics are unavailable, mark this check `inconclusive`; Linux/unit-test evidence is not a substitute.
   - Choose a large download expected to sustain traffic for at least 60 seconds on the test network and record its source in the evidence index. Do not use a destination that the tester cannot legally or safely use. Run:

     ```sh
     LARGE_DOWNLOAD_URL='<large-download-url chosen and recorded by the tester>'
     curl -L --fail --max-time 75 -o /dev/null "$LARGE_DOWNLOAD_URL" 2>&1 | tee M-12b-download.txt
     ```

     The download must remain active for the full 60-second observation window. If it completes or stalls sooner, repeat with a more suitable source or mark the check `inconclusive`; do not treat a shorter download as a pass.
   - Observe the capture statistics at the start, approximately halfway through, and immediately at the end of the 60 seconds. Save screenshots or exact copied text as `M-12b-start.*`, `M-12b-mid.*`, and `M-12b-end.*`.
   - Expected MAC11 oracle: the `dropped` counter remains exactly `0` at every sample. Record `interface-dropped` whenever libpcap exposes it; a nonzero interface-drop value is capture-loss evidence requiring investigation, but it is not by itself proof that the userspace-requested buffer size was ineffective. Never infer either counter from throughput or from the absence of visible application problems.
   - After the evidence is captured, disable capture or leave it enabled only if a later step needs it. Record the final state.
3. **Boundary:** this check validates only the tested macOS capture activation, selected interface, traffic shape, and libpcap counter exposure. It does not validate Windows/Npcap, Linux, other macOS versions, virtual-network filtering behavior, or every application traffic pattern, and it is not a before/after measurement of the MAC11 buffer-size change.

## 7. Expected-results matrix

This matrix is the high-level acceptance oracle. Detailed command evidence remains mandatory in the platform sections.

| Area | Windows 11 expected result | macOS expected result |
|---|---|---|
| Service install | UAC install, `%ProgramFiles%\SpaceNetMon\spacenetmond.exe`, `SpaceNetMonDaemon` auto/running, no network change | administrator prompt, root-owned non-writable `/Library/PrivilegedHelperTools/com.spacenetmon.daemon`, launchd plist bootstrap/run-at-load, no network change |
| Service uninstall | Settings UI confirms and elevates the existing uninstall path; service stopped/deleted, binary removed, DNS/firewall artifacts recovered | Settings UI confirms and elevates the existing uninstall path; daemon booted out, plist/binary removed, DNS/pf artifacts recovered |
| IPC authorization | installing user/admin/system authorized; unrelated non-admin denied fail-closed | installing user, root, and macOS `admin`-group members authorized; unrelated non-admin denied fail-closed |
| Backend evidence | SpaceNetMon WFP provider/sublayer and exact filters in `netsh wfp show state` | `spacenetmon` pf anchor, owned anchor file, marked `/etc/pf.conf` block, deterministic labels |
| Basic traffic rules | exact outbound/inbound block rules observably enforce and reverse | exact outbound/inbound block rules observably enforce and reverse |
| Program scope | executable path scope enforceable through WFP ALE app identity; script scope rejected | editor controls disabled with exact inline reasons; imported/out-of-band program/script/hash scope still rejected explicitly |
| Ask/Prompt | rejected; no packet-hold prompt fabricated | Prompt editor item disabled with exact inline reason; Ask/out-of-band prompt still rejected, no packet-hold prompt fabricated |
| Inbound Reject | rejected explicitly | supported as `block return` with safe-apply |
| Outbound Reject | implemented as connect-time WFP Block, honestly documented | implemented as `block return` |
| Once lifetime | rejected unless full runtime hit expiry is implemented | intended pf-label-counter expiry; current source inconsistency makes this a mandatory watch item |
| Timed lifetime | five-minute rule pruned promptly after deadline and connectivity restored | same |
| Until app exits | rejected | editor item disabled with exact inline reason; imported/out-of-band use rejected |
| Until reboot | must expire after real reboot or be rejected if boot identity unavailable | same |
| Safe-apply | restrictive change rolls back after ~30 s unless confirmed; crash recovery coherent | same |
| `disable-all` | protection persisted off; DNS restored; WFP objects absent even while daemon runs; idempotent | protection persisted off; DNS restored; pf objects/anchor/main reference removed and pf enable ownership restored; idempotent |
| DNS ownership | active backed-up interfaces use loopback; backup ACL-restricted; ownership repaired; original DNS restored | enabled services use loopback; root-restricted backup; ownership repaired; original/DHCP DNS restored |
| Adblock | fixture blocked locally, pause keeps resolver path, no silent downgrade | same |
| Encrypted DNS | explicit provider/protocol/test status; no undeclared plaintext fallback; 5-minute captive mode reverts | same |
| DNS-bypass protection | configured state allowed but status explicitly says `windows-wfp` does not enforce it; no active claim or bypass artifacts | configured state allowed but status explicitly says `macos-pf` does not enforce it; no active claim or bypass artifacts |
| Threat numeric enforcement | bounded WFP local outbound/inbound/forward drops; hit attribution through net events or explicit warning | pf table drops; hit attribution through counters or explicit limitation/warning |
| TLS explicit proxy | available only as explicit CONNECT implementation; validate separately if CA trusted | same |
| TLS transparent/QUIC | stored/inactive/unavailable with explicit platform text; never claimed enforced | same |
| TLS forwarded devices | stored unenforced due missing kernel-mode WFP callout driver | stored unenforced due pf MAC/API original-destination limitations |
| Tray | left-click quick panel, right-click full dynamic native menu, unsupported actions not cycled | menu-bar icon, same actions; Retina/multi-monitor placement correct |
| Update lists | success/no duplicates online; failure preserves previous list offline; bounded safety rules not violated | same |
| Notifications | OS notification appears according to preferences/privacy; cooldown honored; action unaffected | same, including permission-denied behavior |
| Upgrade/downgrade | supported migration or explicit incompatibility; no silent enforcement loss or stranded recovery state | same |

## 8. Defect report template

File one defect per distinct root cause. Include this structure:

```text
Title: [Windows 11|macOS] <check id> <short failure summary>
Validation commit/build:
Binary SHA-256 (app/daemon):
OS version/build and hardware/VM:
Checklist row:
Exact action/command:
Expected result:
Actual result:
Security/recovery impact:
Evidence files:
Reproduction rate (always/intermittent):
Regression/upgrade context:
Notes on compile-time assumptions disproven:
```

Severity guidance:

- **Critical/high:** traffic still enforceable after `disable-all`/uninstall, DNS stranding/lockout, silent security downgrade, unsupported prompt/reject behavior silently ignored, privilege/IPC authorization bypass.
- **Medium:** enforcement works but attribution/recovery/status is wrong, update failure loses list data, upgrade/downgrade silent incompatibility.
- **Low:** cosmetic tray/notification/placement issue with no protection impact.

## 9. Final validation report requirements

A human validation report is not complete until it includes:

1. both evidence directories and completed `evidence-index.csv` files;
2. defect links for all failures;
3. explicit rows marked `not-run`/`inconclusive` with reasons;
4. a statement for each platform choosing exactly one outcome:
   - `runtime-validated`: all required rows pass or have accepted defect-linked exceptions;
   - `runtime-validation-failed`: one or more defects block approval;
   - `runtime-validation-incomplete`: required rows remain not-run/inconclusive;
5. no wording that turns compile-checked WFP/pf code into runtime support unless the corresponding runtime evidence actually exists.

Until those artifacts exist, project documentation, UI, release notes, and task status must continue to describe Windows/macOS firewall enforcement as compile-checked but not runtime-validated.
