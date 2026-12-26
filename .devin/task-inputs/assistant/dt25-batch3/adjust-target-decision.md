# DT25: owner decision on adjust targets (2026-12-26)

Approved: add one new adjust target, assistant_settings, as part of DT25. This is infrastructure only. No card text, instruction or golden line changes.

Target and actions:

| Target | Action | What it does |
|---|---|---|
| assistant_settings | edit_sensitivity | Opens Settings > Assistant with the Sensitivity control focused. Changes nothing by itself. |
| assistant_settings | edit_assistant_group | Opens Settings > Assistant with the finding-group checkboxes focused. Prefill key group (one of Rules, Threats, DNS, Network, TLS, Catalog, Protocol, Baseline, Purpose, Hygiene). Changes nothing by itself. |
| assistant_settings | mute_application | Uses the existing app-mute path (mute::primary_app_mute_key and the app-mutes store). Shows the same confirmation step as other adjusts, and mutes only after the user confirms. |

Rules:

The adjust never changes a setting or a mute silently. The user confirms in the same way as every other adjust (draft, preview, confirm).
Add assistant_settings to the allowed-targets list in mod.rs and to the lint. Add the three actions to the allowed-actions lint.
Add the navigation wiring for Settings > Assistant, reusing the existing Settings navigation. The Settings tab index stays as it is.
Card text is unchanged. The existing instruction lines stay exactly as approved.
Add tests: the lint accepts the new target and actions; rejects an unknown action on this target; each action renders in the Assistant detail view; mute_application does not run without confirmation; the muted app is filtered from findings afterwards (use the existing mute tests as a pattern).

Mapping per card (use the group names from the card text):

| Card | adjust entry |
|---|---|
| Y01, Y02, Y04 | assistant_settings with actions mute_application and edit_sensitivity; prefill app and finding_group = DNS |
| Y03 | assistant_settings, action edit_sensitivity |
| Y05, K04 | assistant_settings, action edit_sensitivity |
| Y06, K01, K02 | assistant_settings, action mute_application; prefill app |
| K03, N26, N28 | assistant_settings, action edit_assistant_group; group = Network |
| H02, H03, H04 | assistant_settings, action edit_assistant_group; group = Hygiene |
| N27 | unchanged (rule editor target, already works) |
| H01, H05, H06 | no adjust, as approved |

For Y05 and K04 the instruction says "set the Sensitivity to Normal", so the action opens the Sensitivity control. It does not set it for the user.

Do not: use app_details or inspect_connections for any "Mute this application" line, and do not change the lint rules.

After this: re-run the full lint over all 19 cards, embed the cards, and report. If anything else fails, stop and report the card id, field and rule, as before.
