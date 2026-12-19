# Published release verification: v1.0.2

- repository: `IT-Space-ltd/SpaceNetMon`
- release url: https://github.com/IT-Space-ltd/SpaceNetMon/releases/tag/v1.0.2
- release id: 489300567
- published at: 2026-12-19T17:38:04Z
- tag commit target: main

| Asset | Bytes | SHA-256 | Checksum validation |
|---|---:|---|---|
| `NetMoninstall.exe` | 28162381 | `11767769e4ee1007a31beca0fd04b74ba7012807986857e811adce50d4b89a77` | PASS |
| `spacenetmon-1.0.2-freebsd-x86_64.zip` | 31585317 | `098ace24bd85c6a2882278c18c20ee0d8b800aaa3e705b1931e9edcd0b4339f0` | PASS |
| `spacenetmon-1.0.2-linux-universal.zip` | 60833215 | `d4b146e0363263a48b317b49f767e921a10b7fe0a0c700106399a9bb3d98df4a` | PASS |
| `spacenetmon-1.0.2-macos-universal.dmg` | 61157141 | `94a2c0a906481a079130dd7244680cbd54640fdd9ed103cf903b106a0dfa1d8b` | PASS |
| `SHA256SUMS.txt` | 395 | `0065ccd2e5e2525663399147e1a4b543e7a428ea054deb5512947d93cd10b021` | self asset downloaded; checksum file cannot authenticate itself |

## Packaged catalog/license evidence

- `spacenetmon-1.0.2-linux-universal.zip`: PASS — catalog databases, catalog license texts, icon/OUI/adblock notices present in the published zip asset.
- `spacenetmon-1.0.2-freebsd-x86_64.zip`: PASS — catalog databases, catalog license texts, icon/OUI/adblock notices present in the published zip asset.
- `NetMoninstall.exe` and the macOS DMG catalog payload presence is established by the workflow packaging-step staging checks; this Linux-side post-release verifier does not claim to mount or disassemble those artifacts.

## Result

PASS — release exists, exact expected asset set is present, every non-checksum asset matches SHA256SUMS.txt, and zip catalog/license payload inspection passed.

## Workflow run evidence

- workflow run: `50516637410` — https://github.com/IT-Space-ltd/SpaceNetMon/actions/runs/50516637410
- event/branch: `push` on `v1.0.2`; run attempt 1; created `2026-12-19T17:21:01Z`; completed `2026-12-19T17:38:07Z`; conclusion `success`.
- run head commit: `62d26100a4f2675de21345c43d4cc24cfa5935daa61bbb156dd5c0ef509a2c0b` (`chore(release): prepare validated 1.0.2 release`).
- annotated tag object: `8333a5a9b4cb2b4a9fd7cc2a574371f9918a45a4cbcf5e0a6b9dc85b24c7b5d6`; peeled tag commit matches the run head commit above.
- no job rerun was needed: the macOS runner-queue cancellation from the prior release did not recur, and every job succeeded on attempt 1.

| Job ID | Job | Started | Completed | Result |
|---:|---|---|---|---|
| 155872510959 | prepare | 2026-12-19T17:21:08Z | 2026-12-19T17:21:15Z | success |
| 155872590045 | macos-build | 2026-12-19T17:21:19Z | 2026-12-19T17:36:52Z | success |
| 155872589973 | linux-build (aarch64, ubuntu-22.04-arm, aarch64-unknown-linux-gnu) | 2026-12-19T17:21:21Z | 2026-12-19T17:31:15Z | success |
| 155872590063 | linux-build (x86_64, ubuntu-22.04, x86_64-unknown-linux-gnu) | 2026-12-19T17:21:21Z | 2026-12-19T17:27:29Z | success |
| 155872590141 | windows-build | 2026-12-19T17:21:22Z | 2026-12-19T17:32:50Z | success |
| 155872589957 | freebsd-build | 2026-12-19T17:21:23Z | 2026-12-19T17:37:43Z | success |
| 155875814618 | package-linux | 2026-12-19T17:31:21Z | 2026-12-19T17:31:37Z | success |
| 155877934595 | publish | 2026-12-19T17:37:51Z | 2026-12-19T17:38:06Z | success |

## Additional publication checks

- Release is neither draft nor prerelease.
- Published release body marker check: PASS for the macOS notification fix, firewall protection-service-unavailable UX, 14,464-entry/64,144-identifier catalog, report-only threat-feed research, exact PF02-PF07 measurements, asset names, checksum instructions, and explicit no-Windows/macOS-runtime-validation caveats. Published body size: 10,367 bytes.
- The release API `target_commitish` field is `main` because the release creation workflow did not override the repository default target metadata. This is only release metadata; the annotated tag itself peels to the correct hotfix release commit `62d26100a4f2675de21345c43d4cc24cfa5935daa61bbb156dd5c0ef509a2c0b` as shown above.
- Windows installer catalog payloads were staged and checked by the successful `windows-build` workflow step; macOS catalog payloads were copied into the app bundle and checked before DMG creation by the successful `macos-build` workflow step. Direct byte-level inspection of the published Windows installer and macOS DMG was not performed on this Linux host.
