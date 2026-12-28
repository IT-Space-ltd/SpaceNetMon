# Owner decision: skip measurement/validation rows, merge, release 2.0.0 (2026-12-28)

Verbatim owner messages:

> no, lets skip it. when the merege and cleanup is done, then lets do the
> 2.0.0 release on github. Update the release notes and tag, push, release.
> Then I will install the app and test it on macos

(Question asked: "Should PF15 and WM02 themselves also be skipped for 2.0.0?
I.e. merge without real-Mac energy numbers and without real Windows/macOS
runtime validation." — answered "no, lets skip it", meaning yes: skip them.)

## Decisions

1. PF15 (macOS energy measurement) and WM02 (platform validation on real
   Windows/macOS) are SKIPPED for 2.0.0. The merge does not wait for them.
   Accepted consequence: 2.0.0 ships with zero real-hardware Windows/macOS
   runtime validation before release; compile-level macOS CI and the Linux
   test suite are the only validation evidence. The owner will instead install
   the released app and test it on macOS informally, after release.
2. The 2026-12-26 release freeze is LIFTED for the 2.0.0 release specifically:
   after MERGE01 and CLEANUP01 complete, create the 2.0.0 GitHub release —
   update the release notes (changelog), create and push the tag, publish the
   release. This is a one-time lift for 2.0.0, not a general policy change.
3. Sequencing: MAC11 completion -> MERGE01 -> CLEANUP01 -> RELEASE01. No
   further owner confirmation is needed before the merge executes; this
   message IS the confirmation required by MERGE01's original definition.
