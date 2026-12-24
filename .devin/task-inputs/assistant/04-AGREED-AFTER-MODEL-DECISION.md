# SpaceNetMon: agreed requirements after the model decision

Owner decision date: 2026-12-22. This file is the normalized repository copy of
the owner-supplied requirements. Exact approved DT14 card prose is stored in
the JSON files referenced below; do not rewrite that prose during implementation.

## 1. Agreed decisions

1. No language model ships. The deterministic Assistant is the product.
2. The DT14 card wording, consequence labels, PB-C06-over-PB-C01 precedence and
   two short batches of five are approved as written in section 3.
3. PB-P02, PB-P05 and PB-S01 are deferred because facts are unavailable. PB-P03
   and PB-S03 stay removed as duplicates. DT17 closes as deferred.
4. No extra Scorecard scoring factors. Catalog facts appear only as zero-point
   context lines.
5. Graph work starts with NGX01 to NGX03, then NGX04. NGX05 to NGX09 wait.
6. The security-tool catalog rows CB01j to CB01l and CB07 are already done;
   nothing is queued for them.

## 2. Queue order

DT14 record approval → DT15 → DT16 → SX01 → SX02 → SX03 → SX04 → SX05 → SX06 →
SX07 → NGX01 → NGX02 → NGX03 → NGX04 → QL08.

DT17 is closed as deferred. DT14 can close only after the approved wording
exists as files in `.devin/task-inputs/assistant/dt14-review/`.

DT14 approval record, verbatim:

> Owner approved 2026-12-22 verbatim: PB-C01, C03, C04, C05, C06 and PB-B03,
> B04, U01, U02, U03; shared labels If you allow it / If you block it / If you
> ignore this for PB-C, PB-B, PB-U; PB-C06 suppresses PB-C01 for the same
> security-category row; two short batches of five accepted; PB-P03 and PB-S03
> stay removed; PB-P02, PB-P05, PB-S01 deferred (facts unavailable).

Approved batch files:

- `.devin/task-inputs/assistant/dt14-review/batch-01-catalog-approved.json`
- `.devin/task-inputs/assistant/dt14-review/batch-02-baseline-purpose-approved.json`

The shared labels for PB-C, PB-B and PB-U are exactly:

- `If you allow it`
- `If you block it`
- `If you ignore this`

The three deferred cards need no wording now.

## 3. DT14 approved card wording

Batch 1, catalog: PB-C01, PB-C03, PB-C04, PB-C05 and PB-C06.

Batch 2, baseline and purpose: PB-B03, PB-B04, PB-U01, PB-U02 and PB-U03.

The exact owner-approved field text is machine-readable in the two JSON files
listed above. Implementation must treat those strings as approved verbatim.
Where an `adjust_spec` value only names targets, implementation may use only
existing already-approved target/instruction strings or expose the target
without inventing additional owner-visible prose; any genuinely missing prose
must be reported instead of invented.

## 4. DT15 and DT16 evaluator contract

Catalog and baseline facts are copied onto `ScoredItem` or a sibling
display-only struct after scoring. Never put them in `ItemContext` or the
preference features.

Host matching uses one shared exact-or-dot-boundary function.

PB-C01 does not fire when the item's catalog category is security and the entry
has expected domains; PB-C06 owns that row.

PB-C04, PB-C05 and the PB-U cards are fixed Low and hidden when Sensitivity is
Low. DT18 already provides the setting.

PB-B03 and PB-B04 fire only when the app's baseline is ready and learning is
on.

Each card has positive, negative and not-when fixtures, and a render in a
separate new golden file. `cards.json` wording and `golden-renders.txt` for
the existing 150 cards stay byte-locked.

## 5. Common rules for SX, NGX and QL08

- New code goes in new modules under `scorecard/`, `network/` or `assistant/`.
  `main.rs` gets only thin glue.
- No daemon change, no new polling, no network access, no new timers.
- Storage is additive using new local tables with the existing migration
  pattern. Clear learned data and Reset remove any new learned table.
- All new user-visible strings are in one constants block per module, exactly
  as proposed below. No other new user-visible text.
- Sanitize device, app and host strings with the existing sanitizers.
- Do not touch `WEIGHTS`, the band thresholds 25 and 60, the preference model
  features, or firewall decisions.
- Gates per row: `cargo fmt`, `cargo check --workspace`, focused tests,
  `check-static.sh`. Heavy commands through `run-capped.sh`.

## 6. Scorecard rows

### SX01 Context lines, zero points; depends on DT15 and DT16

New `scorecard/context_lines.rs` with
`ContextLine { id, label, value }` and
`context_lines(item, facts) -> Vec<ContextLine>`. The facts struct is
display-only, filled after scoring from lookups added by DT15/DT16. It is not
part of `ItemContext`.

Lines, in order, each omitted when unknown:

1. Expected destinations: `On the expected list for {entry}` /
   `Not on the expected list for {entry}`; omit if the entry has no list.
2. Destination purpose mapping:
   - update → `Update service`
   - telemetry → `Telemetry service`
   - crash-report → `Crash-report service`
   - ads → `Advertising service`
   - cdn → `Content delivery network`
   - cloud-api → `Cloud service`
   - auth → `Sign-in service`
   - ocsp-crl → `Certificate-check service`
   - time-sync → `Time service`
   - captive-portal → `Network sign-in check`
   - push → `Push-notification service`
   - package-registry → `Software package service`
   - dns-resolver → `DNS resolver service`
3. Program type: `Dual-use tool`, `Remote access program`, `Security program`.
4. Install folder: `Usual folder for {entry}` / `Not a usual folder for {entry}`.
5. Program file: `Unchanged since last seen` / `Changed since last seen`.

Details panel section `Context (not scored)`, at most five lines, plus the note
`Information only. These lines do not change the score.` Hide when empty.

Tests: each line appears/disappears with its fact; `score_item` output is
identical with and without lines; source scan confirms `factors.rs`, `score.rs`
and `model.rs` do not reference the module; tag table covers every catalog tag
id.

### SX02 Score history, 30 days

Table `scorecard_history(item_key, day, score, band, PRIMARY KEY(item_key, day))`.
One write per item per day from the run-result handler using in-memory
`last_written_day` and `INSERT OR REPLACE`. Only when learning is on. Prune past
30 days in maintain. Clear learned empties it. Add `a daily attention score per
item` to `LEARNING_STORAGE_DISCLOSURE`; the owner approves that text.

Add `load_history(db, item_key)` and pure
`trend_summary(points) -> { first, last, band_since_day }`.

Details section `Last 30 days`: up to 30 small bars, height by score, colour by
band, band also in text, and `Score {first} to {last}. {Band} since {date}.`
With fewer than three points: `Not enough history yet.`

First check what PB-T12 already stores. Tests: one write per day, prune edge,
clear, band-since for rising/falling/flat series, learning off writes nothing.

### SX03 App roll-up, sorting, filters

First list what `PresentationMode::Applications` and `app_score_rows` already
show in the row notes. Add only what is missing.

New `scorecard/rollup.rs`:
`AppRollup { app_key, app_name, items, review_count, high_count, max_score, newest_first_seen, last_seen }`.
Applications mode shows highest band, `{n} to review`, and a `New` tag when
`newest_first_seen` is within `NEW_ITEM_DAYS = 7`.

Add `ScoreSort::Newest` by first seen newest-first, tie-break by item key, and
filter `New this week`.

Tests: counts, tag edge at exactly seven days, sort determinism, filter
combinations, 1000-row check.

### SX04 Scoped marks

Table `scorecard_marks(scope, key, decision, expires_at, created_at, PRIMARY KEY(scope, key))`;
scope is `app` with key `app_key` or `destination` with key `host_key`. Item
marks stay in the existing feedback table.

`resolve_feedback` in `store.rs`: item, then app, then destination, ignoring
expired. Compute per item when building `Prefetch.feedback`, so
`ItemContext.feedback` and factors R02/R03 stay unchanged.

An app or destination `looks fine` mark does not apply when factor S01 or S02
is active. The panel then says `Your mark is not applied because: {factor title}.`

Expiry choices: 30 days, 1 year, never. Prune in maintain. Preference-model
training stays item-level only. Catalog is not involved.

UI: `Looks fine` offers `This item`, `This app`, `This destination` and the
expiry choice. A `Marks` list shows scope, name, decision, expires, Remove.

Tests: precedence, expiry edge, S01/S02 exclusion, removal, clear learned,
training samples unchanged.

### SX05 Unusualness breakdown

In `model.rs`, extend `Unusualness` with components:
`Vec<{ id, label, surprise, share_percent }>`. Keep weights host 0.4, port
0.2, ASN 0.2, hour 0.2, the ASN-missing renormalization, value and bonus
exactly as they are. Shares use largest-remainder rounding and add to 100.

Labels: `Destination`, `Port`, `Network owner`, `Hour of day`. Details line:
`Mostly from: Destination {x}%, Hour of day {y}%, Port {z}%.` Show only
components above 10%.

Tests: shares sum to 100, ASN-missing case, value and bonus unchanged against
golden numbers.

### SX06 Cross-links with the Assistant

In `assistant/review.rs`, add read-only
`findings_for_item(item_key) -> { count, max_severity, first_case_id }` from
the latest completed review; return nothing when no review exists or Assistant
is off.

Scorecard row badge `{n} findings` with highest severity text, hidden at zero.
Details button `Open in Assistant` through a new
`assistant_open_case(case_id)` callback. The existing Adjust link back to
Scorecard stays.

Tests: counts/severity match, no badge when empty or disabled, button targets
the right case.

### SX07 CSV export

New `scorecard/export.rs`: `to_csv(items, learning) -> String`.

Columns: app, destination, remote_ip, ports, protocol, country, network_owner,
band, score, main_reason, first_seen_utc, last_seen_utc, decision, factor_ids,
catalog_entry.

RFC 4180 quoting. A cell starting with `=`, `+`, `-`, `@`, tab or CR gets a
leading `'`. ISO 8601 UTC times. Semicolon-separated factor ids. At most
`MAX_SCORECARD_ROWS`. Honours current filters and sort. Uses the app's existing
save-file dialog pattern. Cancel writes nothing. Button `Export CSV`.

Tests: quoting, guard, ISO times, empty list gives header only, cancel path.

## 7. Network graph rows

### NGX01 Hover cards, badges, edge styles, legend

New `network/graph_info.rs`:
`node_badges(device, ctx) -> { findings, severity, threat, is_new, unmanaged, services }`
and `hover_text(device, ctx)`.

Rules: findings/severity from open Assistant findings about the device, reusing
logic behind `network_graph_assistant_highlights`; threat from threat-indicator
hits for the device; `is_new` when first seen within `NEW_DEVICE_HOURS = 24` in
`thresholds.rs`; unmanaged when a forwarded device has no device rules;
services is open-port count.

Add to `NetworkGraphNodeRow`: `badge_findings`, `badge_severity` 0-3,
`badge_threat`, `badge_new`, `badge_unmanaged`, `badge_services`. Every badge
has a number or short word, not only a colour.

Hover: callback `node_hover_changed(string, bool)` and property
`hover_card_text`. Build text only in that callback, never in per-second row
rebuild. Maximum six lines/240 characters: name; IP and MAC; vendor/interface;
`First seen {date}, last seen {date}`; `{n} open services`;
`Traffic last hour: {up} up, {down} down` only when known.

Edges: add style 0 solid/1 dashed and `upload_dominant`. Dashed when
blocked-history or prompt rows reference that device. Ship only what existing
data supports.

Legend button/panel text:

- `New: first seen in the last 24 hours`
- `Unmanaged: forwarded device without rules`
- `Dashed line: some connections were blocked or are waiting for a decision`
- `Line thickness: amount of traffic`

Tests: badge rules, hover text full/sparse, text built only on callback, layout
signature unchanged, GUI smoke check.

### NGX02 Filters, search, list view

New `network/graph_filter.rs`:
`GraphFilter { kinds, online_only, has_findings, new_only, cluster, query }`
and `matches`. Query is case-insensitive substring over name, IPs, hostname,
vendor and MAC. MAC comparison ignores separators, so `aa:bb`, `AA-BB`, and
`aabb` match.

Non-matching nodes draw at 25% opacity and keep positions. No layout recompute
on filter change. Show `{m} of {n} devices match`. Controls: search box, type
dropdown, checkboxes `Online only`, `Has findings`, `New`, cluster dropdown,
`Clear filters`.

List view with header switch `Graph | List`. Columns: Name, IP, MAC, Vendor,
Type, Status, Last seen, Findings, Traffic (1 h). Header-click sort, ties by
device id, same filter, maximum 500 rows. Row/node selection syncs both ways.

Tests: each filter, MAC forms, sort determinism, selection sync,
`should_request_layout` false after filter change, 500-row check.

### NGX03 Details panel sections

New `network/device_sections.rs`, rendered by `show_network_device_details`
after the identity block and before actions.

Traffic 24 hours: top five applications and top five destinations for
connections between this computer and the device; forwarded devices use
forwarded talker rows. Note `Connections seen by this computer.` Empty:
`No connections seen in the last 24 hours.`

Services: open ports with names from port table, mDNS services, SSDP server and
type.

History: first seen, last seen, online or offline since. No address history;
that needs new storage.

Findings: open Assistant cases for this device with `Open in Assistant`.

Rules: keep the existing forwarded-device rules section.

Each list at most five lines with `Show more`. Tests: empty states, ordering,
truncation, sanitization.

### NGX04 Expandable Internet node

State `network_graph_internet_expanded` and `expanded_app`. Internet node
details get `Show applications`. Collapsing restores exact earlier layout.

Expanded: up to 12 application nodes prefixed `app:` around Internet, from live
connections by connection count or bytes, with app icon, name, and Scorecard
band colour only if a result already exists. Clicking an app shows up to 15
destination nodes prefixed `dest:` grouped by network owner and country, using
`unknown network` when geo data is missing. Clicking a destination opens the
Scorecard tab on that item.

Cap of 40 virtual nodes with a `+{n} more` node. Virtual nodes are never saved
as positions. Extend `GraphLayoutRequest` so the layout worker places them
deterministically. No Scorecard run is started for this.

Panel note: `Shows connections this computer made. It does not show other devices' traffic unless forwarding is on.`

Tests: layout determinism, caps, collapse restores layout, click mapping, no
work when tab hidden.

## 8. QL08 final gate

Run `cargo fmt --check`, `cargo check --workspace`,
`cargo test --workspace --no-fail-fast`, playbook-lint, `check-static.sh`,
`check-leaks.sh`, `check-cpu.sh`, `check-security.sh`, release build, and the
Scorecard and Network graph GUI smoke checks.

Report: Scorecard with 1000 rows (render time, memory), graph with 500 nodes
(time per update, memory), added database size.

Update `docs/`, `README.md`, `REQUIREMENTS.md`, help text, `CHANGELOG.md` and
the learning storage disclosure.

Confirm no card text, golden file, weight or band threshold changed outside the
DT15 and DT16 additions.

## 9. Verify first; nothing here is confirmed

- Whether PB-T12 already stores score history (SX02).
- What `PresentationMode::Applications` already shows (SX03).
- Whether the graph already has hover, legend, filter or search, and what data
  exists for dashed edges and threat badge (NGX01).
- What forwarded-device traffic rows contain (NGX03).
- How `save_decision` feeds the preference model (SX04).
- Which save-file dialog pattern the app already uses (SX07).

## 10. Post-completion quality/resource/optimization audit

Owner addition recorded 2026-12-22: after everything else is done, perform
another round of code-quality checking, security checking, memory-leak checking,
CPU-throttling/resource checking, and evaluate whether the code can be
optimized. This is queued as terminal row QL09 after QL08.

QL09 must use the existing quality/security/leak/CPU gates and must review hot
paths introduced by DT15/DT16, SX01-SX07 and NGX01-NGX04. Implement only
low-risk optimizations with measurable or clearly bounded benefit. Do not change
approved wording, scoring weights, band thresholds, firewall behavior, or add
polling/timers/network access. If no safe optimization is worthwhile, report
that honestly with measurements.
