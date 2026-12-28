# Owner instruction: README update + branch closure (2026-12-28)

Verbatim:

> Update the readme as well. Close the branches if the merge is done

## Interpretation recorded

1. README.md is updated as part of RELEASE01, before tagging, so the tagged
   commit carries the final README: it must reflect the released 2.0.0 state
   (current feature set, install instructions for all platforms including the
   MAC08 macOS unsigned-install section, no stale 1.x or development-branch
   framing). Content stays honest — no runtime-validation claims for
   Windows/macOS.
2. "Close the branches if the merge is done" is the owner PRE-AUTHORIZATION
   that CLEANUP01's spec required for branch deletions. Scope: the merged
   hotfix branches hotfix/1.0.1, hotfix/1.0.2, firewall-message-1.0.2, plus
   feature/2.0.0 itself — all conditional on the merge into main being
   complete and each branch being verified fully merged (zero unique commits)
   first. Local and remote deletion. If the owner meant fewer branches than
   this list, the implementer still must not delete anything unmerged.
