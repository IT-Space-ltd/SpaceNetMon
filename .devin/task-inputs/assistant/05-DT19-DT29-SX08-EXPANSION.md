# Assistant expansion requirements after PF queue

Owner-supplied requirements, recorded 2026-12-24. The source text was supplied unverified by the owner; every name marked **VERIFY** must be checked before coding. If a fact turns out not to exist, mark only the affected card/task scope `blocked-manual` and do not guess.

**Decisions applied by the owner:**
- T08 and T11 are retired as duplicates of T16 and T23.
- The 3 local stores are approved.
- L02 stays deferred, along with D04, D05, D08, L01 and L03.
- There is no weekly summary.
- The Protection checklist is kept.
- No new scoring factors.
- New card wording needs owner approval first.

---

# Part 0: Rules for every task below

1. **Repo and queue:**
   - Work on `feature/2.0.0`, one task per run, in the queue order below.
   - Add rows with `.devin/taskfile.sh add` and put the detail text in `## Task details`.
   - Use `.devin/run-capped.sh` for heavy commands.
   - Pass all existing gates (`check-static`, `check-leaks`, `check-cpu`, `check-security`, `quality-gate`).
   - Add a verify block for each row in `verify-task.sh`.
2. **No wording by Devin.** Devin must not write or change card text. Only `DT25` (owner-approved wording) may add new cards. Approved cards stay byte-locked by the golden files, and new cards get their own golden file.
3. **No daemon or IPC changes.** No new threads or polling timers either. New work runs on the existing collector tick, the existing Assistant review, or the existing worker.
4. **Strings:**
   - All user-visible strings are keyed (Hungarian comes later).
   - Forbidden-words lint applies to new text only.
   - Never use the words "safe", "trusted", "malware" or "malicious" as a verdict.
5. **Thresholds:** every number goes into `assistant/thresholds.rs` at Normal. Sensitivity Low is ×2 and High is ×0.5, as today.
6. **Privacy:**
   - Nothing is uploaded and nothing is written outside the local SQLite.
   - All new tables count toward the existing 10 MiB Assistant bound.
   - "Clear learned data" empties every new table.
   - `docs/assistant.md` gets an updated "what is stored" section that lists each table, its fields, its retention and its cap.
7. **Gating:**
   - Store A (status history) records the app's own state only, so it is not tied to "Learn normal behaviour".
   - Stores B and C record application and domain behaviour, so they stop writing the moment "Learn normal behaviour" is switched off. Existing rows age out as today.
8. **Performance budget:**
   - The hot path (per connection or per DNS query) must add no more than 5 µs on average and no allocation per event beyond a bounded map insert.
   - Database writes are batched and flushed at most once every 60 seconds on the worker, with a transaction.
   - Re-run `check-cpu.sh` and `docs/assistant-budgets.md`, and record the idle CPU and wake-up counts.
   - If idle CPU rises by more than 0.3 percentage points or wake-ups by more than 2 per second, the task fails.
9. **Missing facts:** if a fact is unavailable on a platform, the evaluator returns "unavailable" and does not fire. It must never fire on a guess.
10. **Tests for each evaluator:**
    - fires, does not fire, boundary value, missing fact, sensitivity ×2 and ×0.5, group checkbox off, mute and dismiss honoured, golden render.
    - Every evaluator is also covered by the coverage report generator.
11. **Docs:** after each task, update `docs/assistant-fact-report.md`, `docs/assistant-coverage-report.md` and `docs/assistant.md`.

---

# Part 1: Final queue

| Row | Task | Depends on |
|---|---|---|
| DT19 | Store A, status history, plus R07, R08, R09, D02 | none |
| DT20 | Store B, network history, plus T05, T06 | none |
| DT21 | In-memory rolling windows, plus T04, T07 | none |
| DT22 | Store C, daily counters, plus D03, T02, T01, T10 | none |
| DT23 | Fact plumbing, plus R14, R16, T09, T12 | none |
| DT24 | Retire T08 and T11, regenerate reports | DT19 to DT23 |
| DT25 | Batch 3 card wording | owner approval, `blocked-manual` |
| DT26 | Evaluators Y01 to Y06 (DNS behaviour) | DT25 |
| DT27 | Evaluators K01 to K04, N26 to N28 | DT20, DT25 |
| DT28 | Evaluators H01 to H06 (app health) | DT19, DT25 |
| DT29 | Protection checklist section | none |
| SX08 | Scorecard context lines and "what would change this score" | none |

DT19 to DT23, DT29 and SX08 can start now. DT25 is the only row that waits for the owner.

---

# Part 2: Detailed specs

## DT19: Store A (status history) plus R07, R08, R09, D02

**Table `assistant_status_history`:**

| Column | Type | Meaning |
|---|---|---|
| `id` | INTEGER PK | |
| `ts_ms` | INTEGER | event time |
| `source` | TEXT | one of `firewall_enabled`, `daemon_reachable`, `rule_expiry`, `list_update`, `integrity_check` |
| `subject` | TEXT | rule id or list id, empty when not applicable |
| `state` | TEXT | `on`, `off`, `ok`, `fail`, `expired`, `unavailable` |
| `reason_code` | TEXT | fixed enum code, never free text, never a path or domain |
| `detail_int` | INTEGER | for example a consecutive-failure count |

Index on `(source, ts_ms)`.

**Writing rules:**
- Write only on a change of state, plus one row at app start (state at start).
- Retention is 90 days and the cap is 2,000 rows (oldest first).
- Reads are served from a small in-memory snapshot refreshed after each write.

**Sources (VERIFY each on the existing status structs):**
- Firewall enabled flag, from the existing `FirewallDaemonStatus` poll.
- Daemon reachable or error, from the existing IPC status poll.
- Rule expiry: compare the temporary rule ids from this tick with the previous tick; a rule that disappeared with lifetime "temporary" and `expires_at <= now` records `expired` (not `deleted`).
- List update: record the outcome of every list refresh with a reason code (`network`, `http_status`, `parse`, `timeout`, `other`), plus the consecutive-failure count per list.

**Facts exposed to the evaluator** (new `FactKey`s, VERIFY naming style in `facts.rs`):
- `status.firewall.off_since_ms`
- `status.firewall.pause_end_ms`: this exists only if the pause is already modelled; otherwise omit it and have R07 skip the "timed pause" suppression (VERIFY in the fact report; the deferred note says intent evidence is missing).
- `status.daemon.unreachable_since_ms`
- `status.rules.expired_recent`: list of rule ids with expiry time in the last 24 hours, max 20.
- `status.list.<id>.consecutive_failures`, `status.list.<id>.last_failure_ms`, `status.list.<id>.last_reason`.
- A startup-grace flag: the app has been running less than 60 seconds.

**Evaluators:**

| Card | Fires when | Does not fire when |
|---|---|---|
| R07 | firewall off for 10 minutes or more | startup grace; a deliberate timed pause is active (only if that fact exists) |
| R08 | daemon unreachable for 5 minutes or more | startup grace; the app is closing |
| R09 | one or more temporary rules expired in the last 24 hours | the user dismissed the finding for this expiry set |
| D02 | a list has 3 or more consecutive update failures | the machine had no network in that period (VERIFY whether an offline fact exists; otherwise count only failures with reason `http_status`, `parse` or `timeout`, not `network`) |

R09 evidence shows only the number of rules and their display names, which already exist in the card variables.

**Tests:**
- State-transition table tests for the writer.
- Retention and cap tests.
- Restart persistence test.
- "Learn normal behaviour off" does not stop Store A.
- "Clear learned data" empties it.

**Done when:** the four cards have evaluators, golden renders are unchanged, the reports show the four as implemented, and the budget numbers are recorded.

---

## DT20: Store B (network history) plus T05, T06

**Tables:**

| Table | Columns | Cap and retention |
|---|---|---|
| `assistant_app_seen` | `app_key` PK, `first_seen_ms`, `last_seen_ms`, `days_seen` INTEGER, `exe_mtime_ms` NULLABLE | 5,000 apps, 90 days after `last_seen_ms` |
| `assistant_app_port` | `app_key`, `proto`, `port`, `first_seen_ms`, `last_seen_ms`, `count`; PK is all three of `app_key`, `proto`, `port` | 50 ports per app (evict the one with the oldest `last_seen_ms`), 90 days |
| `assistant_country_seen` | `country` PK, `first_seen_ms`, `last_seen_ms` | 300 rows |
| `assistant_device_history` | `mac` PK, `first_ip`, `last_ip`, `last_ports` (compact text of numbers), `first_seen_ms`, `last_seen_ms` | 500 devices, 180 days |

**Rules:**
- `app_key` is the exact key the Scorecard and baseline already use (VERIFY: same normalised key as `baseline.rs`).
- Update an in-memory map on the collector tick and flush every 60 seconds.
- `exe_mtime_ms` is read once, when an app is first seen, from file metadata only. Never read the file contents. If the file is unreadable, store NULL.
- Stop writing when "Learn normal behaviour" is off.
- `first_seen_ms` here means "first time this app was ever observed with network use by this app", independent of the 7-day, 50-connection baseline window.
- There is no history before the feature ships. Therefore the facts carry `history_since_ms` (the first date Store B wrote anything).

**Facts:**
- `app.<key>.first_ever_seen_ms`
- `app.<key>.install_or_update_ms` (= `exe_mtime_ms`)
- `app.<key>.ports_seen` (set)
- `history_since_ms`

**Evaluators:**

| Card | Fires when | Does not fire when |
|---|---|---|
| T05 | the app's `first_ever_seen_ms` is within the last 24 hours and `history_since_ms` is at least 7 days old | the app's `exe_mtime_ms` is within 24 hours of first seen and the app is catalog-identified (this is the card's "just installed or updated" suppression) |
| T06 | the app connected out on a port that is not in `ports_seen` for the 30 days before, and the app has at least 14 days of history | the port is one of the app's catalog-expected or user-allowed ports (VERIFY: catalog schema 3 expected-ports column; if absent, use only the user's own firewall allow rules) |

Important: T05 and T06 must not fire in the first 7 days after the store was created. Without that rule, every app would look new after an upgrade.

**Tests:**
- All the standard evaluator tests.
- Upgrade scenario test: empty store, 1,000 apps seen, nothing fires in the first 7 days.
- Eviction tests.
- A test that `exe_mtime_ms` never reads file contents (a code review point in the PR notes).

---

## DT21: In-memory rolling windows plus T04, T07

**No new database table.** Both windows live in memory on the collector side, bounded:
- **T07 window:** per app, a ring of the most recent 600 `(timestamp_ms, destination_host_or_ip)` entries, with a count of distinct destinations over the last 10 minutes. Cap 300 apps tracked (least recently active evicted). Evaluate once per Assistant review, not per connection.
- **T04 window:** per `(app_key, destination)`, a count of blocked attempts per minute for the last 60 minutes (60 small counters). Cap 2,000 pairs. VERIFY where blocked attempts are produced (the blocked-history `count` is a throttled aggregate, so the new counter must be incremented where each blocked event is first seen, not from the throttled row).

**Honesty rule:**
- Every fact includes `window_covered_ms`, which is the time the app has actually been tracking.
- The evaluator fires only when `window_covered_ms >= window length`.
- After a restart nothing fires until the window is full again.

**Evaluators:**

| Card | Fires when | Does not fire when |
|---|---|---|
| T04 | 20 or more blocked attempts in 60 minutes for one app and destination | the block is a deliberate user rule that is marked "block silently" (VERIFY a flag exists; otherwise skip this clause and say so in the PR notes) |
| T07 | 40 or more distinct destinations in 10 minutes for one app | the app's catalog class is browser, mail client, sync client or updater (VERIFY the catalog background-class values) |

The numbers 20, 40, 60 minutes and 10 minutes go in `thresholds.rs`.

**Tests:** window arithmetic, eviction, restart behaviour, and a performance micro-benchmark of the hot-path counter (must meet the 5 µs budget).

---

## DT22: Store C (daily counters) plus D03, T02, T01, T10

**Tables:**

| Table | Columns | Cap and retention |
|---|---|---|
| `assistant_domain_daily` | `day` INTEGER (UTC yyyymmdd), `domain` TEXT (lowercase, max 253 chars), `total`, `blocked`, `listed` INTEGER; PK `(day, domain)` | 7 days, 20,000 rows per day (when full, evict the lowest `total`) |
| `assistant_threat_daily` | `day`, `direction` (`out` or `in`), `kind` (`ip` or `domain`), `list_name` TEXT, `subject` TEXT (the app key, or empty), `target` TEXT, `count` INTEGER; PK is all of them except `count` | 7 days, 5,000 rows per day |

**Rules:**
- Increment an in-memory map from the existing DNS resolver callback and the threat-hit callback (VERIFY where `BlacklistHit` and `QueryLogEntry` are created). Flush every 60 seconds in one transaction.
- `list_name` comes from the hit's `source` or from `list_id` mapped to the list name (VERIFY the mapping).
- Stop writing when "Learn normal behaviour" is off.
- "Clear learned data" empties both tables.

**Facts:**
- `dns.domain.<name>.blocked_24h`, `dns.domain.<name>.listed_7d` (exact, summed from the table).
- `threat.out.<app>.<target>.count_24h`, `.list_name`.
- `threat.in.<ip>.count_24h`, `.list_name`.
- `history_since_ms`: the same rule as DT20, nothing fires until at least the stated window has been recorded.

**Evaluators:**

| Card | Fires when |
|---|---|
| D03 | one domain has 500 or more blocked lookups in 24 hours |
| T02 | a listed domain is looked up and the 7-day count is available (the card shows the exact number of days seen) |
| T01 | an outbound connection matches a listed address and `list_name` is known; show the exact count for 24 hours |
| T10 | an inbound attempt matches a listed address and `list_name` is known; show the exact count for 24 hours |

**Allowlist and low-confidence context:** if the matching list is marked low confidence, or the target is on the user's allow list, the card does not fire (VERIFY list confidence field; if it does not exist, skip only the low-confidence part and say so in the notes).

**Tests:** count integrity (the counters equal the number of events), cap eviction, day rollover at UTC midnight, restart persistence, and the 5 µs hot-path budget.

---

## DT23: Fact plumbing plus R14, R16, T09, T12

**R16, service identity.** Use the existing catalog port table (`catalog.rs`, columns `port, protocols, purpose, cleartext, usually_internal`). Look up each opened port/protocol in the firewall rule. The fact is `rule.<id>.service_name` from `purpose`. Fire R16 only when a catalog row exists, the rule is inbound and open to all interfaces or sources, and the port is in the existing high-risk port list in `rules_policy.rs` (VERIFY that list). No catalog row means no firing.

**T09, plaintext connection.** Fire only when all of these hold:
- the destination port has `cleartext = true` in the catalog port table;
- the destination is not private, local or loopback (reuse the existing local-network classification used by S10 or the network module);
- the app is not in a catalog "updater" or signed-updater class (VERIFY the class values; if no class exists, skip this clause);
- the connection happened in the review window.

The port alone does not prove plaintext, so the card's variable text must say "usually unencrypted" and not "is unencrypted". That is a wording point for DT25.

**T12, score got worse.** Use the SX02 30-day score history (VERIFY the accessor in `scorecard/history.rs`). Facts: `score.<item>.previous`, `.previous_band`, `.previous_ts_ms`. Fires when the band went up (for example Low to Review, or Review to High attention) compared with the entry from 24 hours or more ago, and the item currently exists. It does not fire if the user marked the item looks fine after that entry.

**R14, program file missing.** At review time on the worker, not the UI thread:
- Check up to 200 rule program paths with a metadata call.
- The total budget is 2 seconds. If it runs out, the remaining paths are `unknown`.
- Do not fire when the path is on removable or network storage: macOS under `/Volumes`, Linux under `/media`, `/mnt` or `/run/media`, Windows when the drive type is not fixed or the path is a UNC path.
- Also do not fire when the path is unreadable because of permission, rather than missing.
- Fire only for a clean "not found" on a fixed local drive.

**Tests:** temporary files for R14, mock catalog rows for R16 and T09, history fixtures for T12.

---

## DT24: Retire T08 and T11, regenerate reports

- In the coverage generator mark T08 and T11 as `retired-duplicate` with pointers (T08 → T16, T23 → T11). Keep the card text in `cards.json` unchanged because of the golden lock, and mark them not-to-be-evaluated.
- Expected counts after DT19 to DT23: 152 implemented, 2 retired, 6 deferred, total 160. The 6 deferred are D04, D05, D08, L01, L02, L03, each with its exact missing facts.
- Regenerate both reports. Update the "24 deferred" statements in `docs/assistant.md`.

---

## DT25: Batch 3 card wording (blocked-manual)

Devin does not write this. The owner will send the wording for approval in a follow-up message, using the same format as DT14 (ten cards per batch, five per review round, with "If you allow it", "If you block it" and "If you ignore this" labels where they apply). The card ids, triggers and facts for this batch are in DT26 to DT28. Wording points already decided:
- T09 and K04 must say "usually" and "no name was recorded", never "is".
- Y05 (look-alike name) must say "similar to" and never "fake".

---

## DT26: DNS behaviour evaluators (group: DNS)

Source: the resolver `QueryLogEntry` (`name`, `query_type`, `result`, `list_id`, `client_process_name`, `client_exe`). VERIFY: the exact `result` strings (for example NXDOMAIN), the retained-log size, and per-platform attribution. `client_process_name` is documented as Linux-only today, so per-app cards require it. When it is absent, Y01, Y02, Y04 and Y06 return "unavailable", and Y03 may use the whole computer.

| Card | Trigger (Normal) | Exclusions |
|---|---|---|
| PB-Y01 Very long names | 20 or more distinct names that are 60 characters or longer from one app in 10 minutes | names under the app's catalog expected domains |
| PB-Y02 Unusual record types | 20 or more TXT, NULL or ANY lookups from one app in 10 minutes | expected domains; mail-related apps for TXT (catalog class) |
| PB-Y03 Many failing lookups | 30 or more distinct names with an NXDOMAIN result in 10 minutes (one app, or the whole computer when there is no attribution) | none |
| PB-Y04 Random-looking names | 10 or more distinct names whose main label is 12 characters or longer with Shannon entropy of 3.8 bits or more | names under catalog expected domains or the built-in CDN suffix list (a small fixed list, kept in a constant) |
| PB-Y05 Look-alike name | the registrable name is one edit away from a catalog domain (edit distance 1, label length 8 or more) and is not an exact or suffix match | known suffix match; implement edit distance inline, no new crate |
| PB-Y06 App mostly blocked | 50 or more lookups from one app and 80% or more blocked | none |

Severity hints: Y05 low, Y03 low, the others medium. Y05 has false positives, so it ships under the existing Sensitivity setting and fires only at High sensitivity (state this in the task; it does not fire at Normal).

**Tests:** hand-made log fixtures per card, entropy and edit-distance unit tests with fixed expected values, and a test that unattributed entries never fire the per-app cards.

---

## DT27: Connection and device evaluators (group: Network)

| Card | Trigger | Facts needed |
|---|---|---|
| PB-K01 Long open connection | one connection open for 24 hours or more from an app whose catalog class is not always-on (VERIFY: connection start time in the collector; if it does not exist, return "unavailable" and mark the task blocked-manual for K01 only) | connection start time |
| PB-K02 Many parallel connections | 100 or more open connections from one app to one destination and port | the connection table counts |
| PB-K03 First connection to a country | a country not in `assistant_country_seen` and the history is at least 7 days old (informational) | DT20 |
| PB-K04 No name recorded | a destination IP with no entry in the DNS cache, for an app with at least 5 such destinations (low, ships at High sensitivity only, same as Y05) | `dns_cache` |
| PB-N26 New open service on a known device | a device in `assistant_device_history` shows a port not in `last_ports` | DT20 device history |
| PB-N27 Rule points to an old address | a device's `last_ip` changed and an existing device-forwarding rule still names the old IP | DT20 plus the existing device rules |
| PB-N28 Device not seen for a long time | a listed device not seen for 30 days | DT20 |

`assistant_device_history` is refreshed from the existing network inventory on each inventory refresh, not from a new scan.

**Tests:** same standard set, plus a device fixture that changes IP, one that adds a port, and one that goes silent.

---

## DT28: App health evaluators (group: Hygiene)

| Card | Trigger | Source (VERIFY) |
|---|---|---|
| PB-H01 Capture problem | packet capture is unavailable or has dropped packets | `capture.rs` status; if it exposes no drop counter, implement only "unavailable" |
| PB-H02 Location data missing or old | the GeoIP database is missing, or older than 180 days by file time | GeoIP file metadata |
| PB-H03 Catalog is old | `catalog.sqlite` build date is older than 180 days | the catalog's version or built-at field |
| PB-H04 Local data near its limit | Assistant data is at 90% or more of the 10 MiB bound | the existing size accounting |
| PB-H05 Database check failed | `PRAGMA quick_check` returned an error | DT19 (`integrity_check` source) |
| PB-H06 Low disk space | free space in the data folder is under 500 MB | a free-space call (VERIFY the existing disk-space facility; if none, use `fs2`-style call only if the crate is already a dependency, otherwise no new crate: mark H06 blocked-manual) |

**Integrity check:** run `PRAGMA quick_check` once every 7 days, in the background on the worker, when the app is idle (no scan in progress), and record the result in Store A. It must not run at startup.

**Tests:** fixtures with old and new file times, and an injected failing check.

---

## DT29: Protection checklist (panel section, not cards)

A read-only section at the top of the Assistant panel with 6 rows. Each row shows a label, an On, Off or Not available state, and a button that opens the relevant Settings tab (reuse the existing navigation targets).

| Row | State from |
|---|---|
| Firewall | the firewall status fact |
| Default policy | inbound policy and outbound mode facts |
| Threat blocking | the threat-list enabled facts |
| Ad blocking | the adblock status fact |
| Encrypted DNS | the resolver setting fact |
| Connection inspection | the TLS inspection status fact |

Rules: no new facts, no scoring, no findings are created from this section, and no card wording is involved. The labels and states are keyed strings, and `docs/assistant.md` documents the section. Include a golden snapshot of the Slint property values.

---

## SX08: Scorecard additions (0 points, no new factors)

**Context lines (shown in the item detail, no score change):**

| Line | Source (VERIFY) |
|---|---|
| Also used by {n} other applications | other items with the same destination |
| Seen on {n} days | baseline or Store B `days_seen` |
| Connection open for {time} | the K01 fact, hidden when unavailable |
| Traffic in the last 24 hours | existing per-item traffic totals, hidden when unavailable |
| Network owner type (hosting, cloud, CDN, ISP) | only from an exact keyword match on the owner name; otherwise hidden |

**"What would change this score":** one fixed line per active factor, generated from `weight(id)` at runtime so it can never drift (for example, "Marking this looks fine lowers the score by 30"). Reducers R01 to R03 are included.

**App summary line** above the per-app roll-up: highest band, number of items to review, number of items that are new this week.

**Rules:** the numbers shown must come from the scoring code (never recomputed), and a test asserts that the sum of listed factor weights equals the item's score. Add an assertion that no existing score changes: run the SX01 to SX07 golden score tests unchanged.

---

# Part 3: Verify-first list for Devin (answer in the PR notes before coding)

1. Exact `FactKey` naming style and how facts are registered in `facts.rs`.
2. Whether the firewall pause is modelled (DT19 R07).
3. Where blocked events are first produced, and whether a "silent block" flag exists (DT21).
4. The mapping from `list_id` to list name, and whether list confidence exists (DT22).
5. The catalog columns for expected ports, class values (updater, browser, mail, sync, always-on), and the high-risk port list (DT20, DT21, DT23).
6. The `result` strings in `QueryLogEntry`, and which platforms fill `client_process_name` (DT26).
7. Whether the collector knows each connection's start time (K01).
8. What `capture.rs` and the GeoIP loader expose (H01, H02), and whether a free-disk-space facility exists (H06).
9. The SX02 history accessor (T12).

If any answer is "does not exist", mark only the affected card `blocked-manual` with the missing fact named, and continue with the rest of the task.

---

The owner will later send the DT25 card wording for approval. It covers 16 deferred-card refreshes where the T09 and K04 wording points apply, and the 19 new cards (Y01 to Y06, K01 to K04, N26 to N28, H01 to H06). It will be sent in rounds of five, as with DT14.
