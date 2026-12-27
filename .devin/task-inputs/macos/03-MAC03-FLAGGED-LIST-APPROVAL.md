# MAC03: flagged list approved (2026-12-27) — owner decision recorded verbatim

Flagged list = exactly these 17: PB-T01, PB-T06, PB-T07, PB-T09, PB-C03, PB-C04, PB-C05, PB-B03, PB-B04, PB-U01, PB-Y01, PB-Y02, PB-Y03, PB-Y04, PB-Y06, PB-K03, PB-K04.

Commit the other 27 from macos-flagged-cards.txt, plus the retired T08 and T11, as macos-reviewed-not-flagged.txt.

Replace the text heuristic with the two committed lists. Add four lint checks: every listed id exists; no id is in both lists; no retired card is in the flagged list; every card whose if_blocked contains {app}, or whose steps contain "block", is in one of the two lists.

The rest of MAC03 is unchanged: the approved sentence verbatim, the Platform input on the renderer, the macOS golden file, the adjust filtering and the coverage column. Linux and Windows goldens must not change.

Release the row.

---

Recording-time verification note (2026-12-27, Devin): the generated macos-flagged-cards.txt has 44 rows. Of the owner-flagged 17, all except PB-Y03 appear in it. PB-Y03 does not match the heuristic (its if_blocked has no {app} and no step contains "block"), so it was never in the generated list — the owner flagged it by eye, which is exactly what the review gate exists for. Consequently the non-flagged remainder of the generated file is 28 rows, not 27: 44 minus the 16 owner-flagged rows present in it. The retired T08 and T11 are already inside those 28 rows (they were linted before retirement and carried step text with "block"). The operational instruction is therefore unambiguous despite the count slip: macos-reviewed-not-flagged.txt = every generated row not in the owner-flagged 17, which already includes T08 and T11 — 28 rows total. The owner's lint invariants confirm this reading: complete coverage partition, no overlap, no retired card in the flagged list.
