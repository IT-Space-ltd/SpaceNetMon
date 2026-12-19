# SpaceNetMon autonomous task/quality automation

This directory contains a sequential command-line task queue modeled on the earlier Arktos/Abinova workflows, adapted to this Rust workspace and the user's constraints:

- one task at a time;
- no parallel builds, tests, agents, or quality checks;
- heavyweight commands run inside a user systemd scope with `MemoryMax=4G`;
- every completed task is committed and pushed;
- every task commit body must contain the complete description of what was done, including verification and caveats.

## Main files

- `SpaceNetMon-Task.md` — authoritative sequential task queue and detailed task specifications.
- `taskloop.sh` — picks the first pending/in-progress/verify/finalize row and drives its implementation, external verification, repair, and finalize phases strictly sequentially.
- `taskfile.sh` — flock-serialized row updater/reader. Agents must use it instead of editing table rows directly; it can also append new pending rows and detail sections when rebuilding the queue.
- `run-capped.sh` — fail-closed 4 GiB cgroup wrapper plus serializing build/test environment.
- `verify-task.sh` — external heavyweight verification runner. It starts only after implementation/repair agents exit, so rustc does not share a cgroup with agent memory; it logs exact commands/results under the ignored `verification/` directory. For QL06 it delegates to the unconditional project-final sequence rather than the ordinary change-dependent subset; for CB06/CB07 it uses the same generalized audit in the explicitly selected catalog-final mode because the release row remains legitimately pending; for RL102 it uses the release-final mode before any tag or publication exists.
- `final-quality-gate.sh` — final continuation audit machinery: strict QL06 project-final prerequisite validation by default, explicitly selected CB06/CB07 catalog-final validation, or explicitly selected RL102 release-final validation; full fmt/check/workspace tests, Windows cross-checks, TLS feature-on/feature-off checks, release build, all quality gates, explicit namespace tests, reduced-width Scorecard GUI smoke, benchmarks, artifact sizes, and row-specific `<ROW>-FINAL.md` evidence reports for finalize commits. The CB06/CB07/RL102 modes additionally run the catalog static consistency and process/metadata cache-miss budget gates. CB06/CB07 do not treat RL102 release validation as complete; CB07 is the security/network-batch closeout and still leaves tagging/release exclusively to RL102. RL102 mode requires every prerequisite row terminal (with only the documented PL03/WM02 terminal exceptions) and runs release readiness evidence, but still performs no tag, push, publication, asset download, workflow mutation, or merge.
- `test-daemon-netns.sh` — final-gate runner that executes every `netns_*` daemon integration test in its own user/network namespace; missing namespace support is a failure in this final context.
- `gui-smoke-scorecard.sh` — isolated Xvfb release-GUI smoke harness that forces the minimum 1280x720 window, clicks the Scorecard tab through XTEST, checks process/screenshot evidence, and retains PNG artifacts under the ignored verification directory for finalize review.
- `quality-gate.sh` — runs static, memory-leak, CPU/resource plus GUI scheduler-event, protection-enabled daemon wake-up, and security checks sequentially.
- `check-static.sh` — SonarLint-equivalent local Rust static analysis. SonarLint has no standalone local Rust CLI here, so clippy with warnings denied is enforced.
- `check-leaks.sh` — valgrind definite/indirect leak gate for support crates.
- `check-cpu.sh` — isolated Xvfb release-GUI steady-state idle CPU/RSS regression check with a bounded startup-quiescence boundary, plus Linux per-task schedstat steady-state wake-up budget and thread-name attribution.
- `measure-pf05-protection-idle.sh` — Linux user/network-namespace protection-enabled daemon wake-up measurement with NFQUEUE worker presence and no-client IPC shutdown oracles.
- `verify-pf05-wakeups.sh` — PF05 external-evidence generator that combines the post-build daemon/GUI gates with exact baselines and the loop-by-loop disposition report.
- `check-security.sh` — cargo audit, cargo deny, and committed-secret scan.
- `check-release-readiness.sh` — read-only RL102 pre-release oracle for version alignment, workflow YAML/shape, embedded release-note evidence, exact final catalog artifact identity, TI-R report-only boundaries, and installer/post-release-script shell syntax. It does not tag, push, publish, or mutate network state.
- `verify-published-release.sh` — read-only post-publication evidence helper for the finalize phase. It downloads the exact expected release assets to a temporary directory, verifies them against `SHA256SUMS.txt`, inspects Linux/FreeBSD zip catalog/license payload entries, and emits exact release/asset hash evidence without mutating git metadata or GitHub state.
- `WORKLOG.md` — one-line completion log maintained by task agents.

## Running the loop

```bash
./.devin/taskloop.sh --once       # one task, then stop
./.devin/taskloop.sh --all        # strictly sequential tasks until queue exhaustion
./.devin/taskloop.sh --dry-run    # show the selected task/prompt without changing state
```

Start the loop directly, not inside `run-capped.sh`: the loop itself creates one capped scope for each agent/verification phase. Wrapping the whole loop would make nested invocations share the outer scope and would defeat both phase memory separation and named-scope OOM detection.

The default agent command is:

```bash
devin --model swe-2-1-medium --process-model in-process --permission-mode dangerous --respect-workspace-trust=false --print --
```

Override it when needed:

```bash
SNM_AGENT_CMD="devin --process-model in-process --permission-mode smart --respect-workspace-trust=false --print --" ./.devin/taskloop.sh --once
```

`SNM_AGENT_CMD` is whitespace-split as a command prefix and the generated prompt is passed as one final argument. No shell evaluation is used.

Each agent systemd scope is named `snm-task-<ID>-<phase>-<pid>-<launch>`; verification scopes are named `snm-verify-<ID>-<pid>-<round>`. If the user journal records `oom-kill`/OOM-killer termination for that scope, the task loop automatically restarts the same row. It performs up to three memory restarts by default to avoid an unbounded failure loop; override with `SNM_MEMORY_RESTART_LIMIT`. Ordinary non-memory agent failures are not retried automatically.

If `devin` is not on PATH, the loop automatically uses the Devin CLI bundled with Devin Desktop at `/usr/share/devin-desktop/resources/app/extensions/windsurf/devin/bin/devin` when present. `--model swe-2-1-medium` pins the required SWE-2.1 Medium engine explicitly. `--process-model in-process` is mandatory in the default command so the agent does not delegate work to an uncapped background daemon. `--respect-workspace-trust=false` is scoped to each noninteractive invocation because print mode cannot answer the workspace-trust prompt; it does not change global CLI configuration.

## Terminal row states

`verify` means implementation is ready for the external verification phase. `finalize` means verification passed and the final review/commit phase is pending. A finalize review may honestly return the row to `in_progress` when it finds a substantive missing requirement; the loop then resumes implementation rather than treating that as a workflow failure. `done` means implementation and verification are complete. `blocked` means the task could not be completed in this environment. `blocked-manual` means the implementation artifacts (for example a validation checklist) are complete and committed, but a human must perform the remaining runtime validation on real Windows/macOS hardware. The loop treats `done`, `blocked`, and `blocked-manual` as terminal for the current row and continues with later rows.

## Quality gates

Run the component quality sequence only after requirement tasks:

```bash
./.devin/quality-gate.sh
```

QL06 must not be reduced to that component sequence: its external verification runs `./.devin/final-quality-gate.sh` in strict QL06 mode, which includes the component quality gates plus the full final continuation audit described above. CB06 uses `SNM_FINAL_GATE_ROW=CB06` and CB07 uses `SNM_FINAL_GATE_ROW=CB07` as catalog-scope adaptations of the same audit; they do not weaken the strict QL06 prerequisite mode or claim project completion, and CB07 leaves release/tagging exclusively to RL102. RL102 uses `SNM_FINAL_GATE_ROW=RL102` as the sole release-final validation mode. Passing that gate authorizes the finalize phase to perform the live tag/push/release-monitor/asset-verify/merge evidence workflow; it does not itself perform those operations.

Individual checks:

```bash
./.devin/check-static.sh
./.devin/check-leaks.sh
./.devin/check-cpu.sh
./.devin/check-security.sh
```

Reports are written to `STATIC.md`, `LEAKS.md`, `CPU.md`, and `SECURITY.md` in this directory.

Generated prompts, logs, lock files, leak logs, and local `.devin/task-inputs/` copies are ephemeral and intentionally ignored by git.

## Memory/parallelism contract

`run-capped.sh` uses `systemd-run --user --scope -p MemoryMax=4G` and fails closed if user scopes cannot enforce the limit. It also sets `CARGO_BUILD_JOBS=1`, `CARGO_NET_CONCURRENCY=1`, `MAKEFLAGS=-j1`, `RAYON_NUM_THREADS=1`, and `TOKIO_WORKER_THREADS=1`. Nested invocations detect the active cap and execute directly inside the same cgroup, preventing a child `systemd-run` sibling scope from escaping the total task budget. Do not bypass this wrapper for heavyweight work.

The workspace test profile sets `debug = 0`. Measurements during the SC03 investigation showed the monolithic Slint GUI test binary reaching about 3.8 GiB RSS with full debug info and approximately 3.3 GiB peak anonymous cgroup memory with test debug info disabled in a clean verification scope. Line-table debug info still put total cgroup peak immediately against the 4 GiB ceiling. Cargo builds ordinary library dependencies of test targets with the dev profile, so `profile.dev.package.snm-app-ui` and `profile.test.package.snm-app-ui` disable debug info and incremental compilation for the generated UI crate; incremental dep-graph/query-cache state for that crate had already grown to hundreds of MiB and contributed to cgroup-OOM test compilation. Do not restore UI debug/incremental state without a fresh anonymous-memory measurement. A future ME01 subtask explicitly evaluates reducing/splitting the monolithic Slint UI compile further. Until then, implementation/repair/finalize agents must not run any cargo command that compiles `snm-app` or `snm-app-ui`; IC03 showed even check-only Slint UI rustc processes reaching about 3.9 GiB anonymous memory, leaving no safe headroom for an agent in the same 4 GiB scope.
