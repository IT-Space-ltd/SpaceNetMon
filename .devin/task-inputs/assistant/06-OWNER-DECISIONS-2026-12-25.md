# Owner decisions recorded 2026-12-25

These decisions supersede the ambiguous or earlier portions of `.devin/task-inputs/assistant/05-DT19-DT29-SX08-EXPANSION.md` where explicitly stated.

## DT24 canonical retirement direction

DT24 canonical: retire T08 (keep T16) and retire T11 (keep T23). The pointer in the coverage generator goes from the retired card to the kept card: T08 → T16, T11 → T23. Ignore “T23 → T11” in the earlier DT24 text.

## PF09 firewall panel status IPC

Decision: deferred. Keep the three separate local IPC calls.

Rationale supplied by the owner:

- The benefit is modest (fewer local socket round trips).
- It changes the daemon IPC interface, which is the riskiest place to change anything.
- The idle numbers are already within the limits (2.93% CPU against 8%, 33 wake-ups against 48).
- Revisit it only if the macOS measurements in PF15 show the daemon as a significant part of idle energy.

Required recordkeeping: leave `.devin/task-inputs/performance/PF09-FIREWALL-PANEL-STATUS-IPC-PROPOSAL.md` in the repository and mark it “not approved, revisit after PF15 results”. Do not implement the merged daemon IPC interface.

## DT25 scope correction

Correction: DT25 covers 19 new cards only: Y01–Y06, K01–K04, N26–N28 and H01–H06. The 16 deferred cards keep their approved, locked wording. The only open check is whether the approved T09 text says “is unencrypted”; Devin verifies that and reports it. New wording must not be written by Devin.

The owner subsequently supplied the final approved frozen wording for the 19 new cards. That wording is recorded verbatim in `.devin/task-inputs/assistant/dt25-batch3/batch3-approved-wording.txt`.

## DT26-DT28 split

Split DT26, DT27 and DT28 so implementation does not wait for card wiring:

- DT26a, DT27a, DT28a: detection logic only, as pure functions with unit tests (entropy, edit distance, window counts, device diffs, health checks). No card ids, no embedding, no evaluator registration that would trip the coverage lint.
- DT26b, DT27b, DT28b: wire the detectors to the approved cards. These rows wait for DT25.

The owner instructed that the a rows should proceed now.

## PF15 and WM02

PF15 and WM02 stay `blocked-manual` until the owner returns the required platform evidence.

## Merge instruction (2026-12-28)

Owner: "When you are done merge the 2.0.0 to the main." Recorded as queue row MERGE01 (blocked-manual until all other work completes and the owner confirms). Merge commit, no rebase/squash, full verification before pushing main. The release freeze still applies after the merge; releasing is a separate explicit owner decision.

## Post-merge cleanup instruction (2026-12-28)

Owner: "After the merge is done cleanup the repo. so if something left there but not needed delete it." Recorded as queue row CLEANUP01 (blocked-manual until MERGE01 completes). Inventory-then-classify procedure: obvious cruft deleted with reasons logged; branch deletions and judgment categories confirmed with the owner first; audit-trail inputs/evidence never deleted.
