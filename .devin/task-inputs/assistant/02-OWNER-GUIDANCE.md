# SpaceNetMon Assistant 2.0 — owner guidance for approval gates

This file records the owner's answers to the approval/decision checklist. The owner described them as recommendations rather than immutable decisions; implement them as the working policy unless a later explicit owner decision overrides them. Where they conflict with the base requirements, the stricter/honest interpretation below is the authoritative queue guidance.

1. **Initial playbook wording:** limited copyediting is allowed. The developer may fix awkward phrasing as well as typos/variable names, but every wording change must be reported precisely before AI05 closes, and the owner can reject the change. Do not silently rewrite cards.
2. **Missing facts:** prefer minimal local application-database storage additions. Do not add new daemon polling for a missing fact without explicit case-by-case owner approval.
3. **Schema changes:** additive local schema changes are allowed. Daemon schema/collection changes are not pre-approved; bounded daemon collection is case by case after the AI02 report.
4. **Thresholds:** the starting thresholds in the requirements are approved. Keep them centralized in `thresholds.rs` so later tuning is cheap.
5. **AI-GATE:** the owner decides only after using the deterministic assistant. Do not start AI10-AI14 before that explicit decision.
6. **Dependency licenses:** ask case by case. The report must identify the crate, license, why it is needed, and whether it is a runtime or build dependency. No blanket license pre-approval.
7. **Tokenizer C/C++ dependency:** ask with exact evidence before accepting one because it affects all platform builds.
8. **Helper network isolation:** implement the best available platform isolation, but where hard socket sandboxing is unavailable, the helper may ship only with dependency audit plus a build/check that fails if a network crate enters the helper dependency tree. Documentation/UI must not claim it is sandboxed there; say honestly that the helper contains no network code.
9. **Evaluation failure:** one bounded correction is allowed before stopping — either Q8_0 instead of Q6_K or one prompt-template correction — then report exact measurements and ask the owner. No open-ended tuning.
10. **Fallback model:** SmolLM2 is not pre-approved. It may be considered only after seeing FLAN-T5 failure evidence and receiving explicit owner approval.
11. **Meaning review:** the developer pre-reviews evaluation outputs and prepares a concise sample; the owner makes the final meaning-preservation call on that sample.
12. **Model hosting:** ask before changing the hosting design. No silent mirror or alternate host.
13. **Budget exceptions:** AI-92 evaluation criteria remain hard gates. Non-gate budget misses (for example installer-growth or documentary performance budgets outside the pass/fail evaluation) require an owner decision with exact measurements rather than silent acceptance.
14. **Future playbook batches:** the owner approves wording of each batch before it ships. If the batch becomes too large to review fully, the owner may later choose a sample-plus-diff review process, but full approval is the default.

General rule: deferred is better than guessed. Any missing fact, license surprise, sandbox limitation, model-quality failure, hosting change, or budget miss must be reported precisely instead of hidden.
