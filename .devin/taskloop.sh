#!/usr/bin/env bash
# Sequential autonomous task-loop driver. It deliberately starts at most one
# agent invocation at a time and passes heavyweight work through the
# cgroup-enforced 4 GiB wrapper. Implementation and heavyweight verification
# are separate phases so rustc does not share a cgroup with an active agent.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TASKFILE="$ROOT/.devin/taskfile.sh"
TASKS="$ROOT/.devin/SpaceNetMon-Task.md"
WORKLOG="$ROOT/.devin/WORKLOG.md"
PROMPT_DIR="$ROOT/.devin/prompts"
VERIFY_DIR="$ROOT/.devin/verification"
mkdir -p "$PROMPT_DIR" "$VERIFY_DIR"

MODE=once
DRY_RUN=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --once) MODE=once ;;
        --all) MODE=all ;;
        --dry-run|--print-next) DRY_RUN=1 ;;
        -h|--help)
            cat <<'USAGE'
usage: .devin/taskloop.sh [--once|--all] [--dry-run]

Picks the first pending/in_progress/verify/finalize row in
.devin/SpaceNetMon-Task.md and processes exactly that row. Rows normally move
through these phases:

  pending/in_progress -> implementation agent -> verify
  verify              -> external capped verification
  verification PASS   -> finalize agent -> done
  verification FAIL   -> repair agent -> verify again

--all repeats strictly sequentially until no runnable task remains. Nothing is
run in parallel. Implementation agents may use cheap cargo check feedback, but
workspace tests, release builds, static-analysis gates and quality gates run
only in the external verification phase or in their dedicated final rows.

Agent command: set SNM_AGENT_CMD to a command prefix accepting the prompt as
its final argument. Default: "devin --model swe-2-1-medium --process-model in-process --permission-mode dangerous --respect-workspace-trust=false --print --".

Every agent/build/test command is wrapped by .devin/run-capped.sh, which
fails closed unless a user systemd scope can enforce SNM_MEMORY_LIMIT (4G).
USAGE
            exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 64 ;;
    esac
    shift
done

cd "$ROOT"
PUSH_BRANCH=$(git branch --show-current 2>/dev/null || true)
if [ -z "$PUSH_BRANCH" ]; then
    echo "taskloop: refusing to run without a checked-out branch for task pushes" >&2
    exit 65
fi
DEFAULT_AGENT_BIN=devin
if ! command -v devin >/dev/null 2>&1 && [ -x /usr/share/devin-desktop/resources/app/extensions/windsurf/devin/bin/devin ]; then
    DEFAULT_AGENT_BIN=/usr/share/devin-desktop/resources/app/extensions/windsurf/devin/bin/devin
fi
AGENT_PREFIX=${SNM_AGENT_CMD:-"$DEFAULT_AGENT_BIN --model swe-2-1-medium --process-model in-process --permission-mode dangerous --respect-workspace-trust=false --print --"}
# Prefixes are intentionally whitespace-split like a shell command line. Do
# not use shell evaluation; the prompt is always passed as one final argument.
# In-process mode is required so the agent and its children remain inside the
# memory-capped scope instead of delegating work to an uncapped daemon.
read -r -a AGENT_CMD <<<"$AGENT_PREFIX"

agent_available() {
    [ -n "${AGENT_CMD[0]:-}" ] && command -v "${AGENT_CMD[0]}" >/dev/null 2>&1
}

make_prompt() {
    local id=$1 out=$2 phase=$3 log=${4:-}
    case "$phase" in
        implement)
            cat >"$out" <<PROMPT
You are the implementation-phase autonomous coding agent processing exactly one row of the sequential SpaceNetMon task queue.

Repository: $ROOT
Task queue: .devin/SpaceNetMon-Task.md
Selected task ID: $id
Phase: implementation

Mandatory startup:
1. Read AGENTS.md, HANDOVER.md, REQUIREMENTS.md, and the complete task table row plus the detail section for $id.
2. Read all relevant source before editing. Do not rely on this prompt as a substitute for repository context.
3. Work only on $id. Do not start other task rows. Do not use subagents or run independent verification/build/test commands in parallel.

Hard resource/process constraints:
- Strictly sequential execution. Never use parallel shell jobs, parallel subagents, parallel cargo jobs, or parallel test executables.
- Use .devin/run-capped.sh for cargo check and any other nontrivial command. It enforces a 4 GiB cgroup memory ceiling and serializing environment variables.
- If a command genuinely cannot run inside the cap, stop and mark the task blocked with the exact resource failure instead of bypassing the cap.
- Do not use sudo and do not modify system-installed software.

Implementation feedback boundaries:
- You may run cargo fmt --check.
- You may run cargo check only for small non-UI support crates that do not compile snm-app or snm-app-ui.
- Do NOT run any cargo check/test/build/clippy command that compiles snm-app or snm-app-ui, including --lib, --tests, focused test targets, or catalog/icon utility targets linked to the app library. Even check-only rustc for the Slint UI crate has reached about 3.9 GiB anonymous memory; inside your agent cgroup that causes the repeated OOM kills this workflow is meant to prevent.
- Do NOT run cargo test -p snm-app, cargo test --workspace, cargo build --release, workspace clippy/static-analysis, leak/CPU gates, or quality-gate commands in this phase. Those heavyweight commands are executed by the task loop after this agent exits so rustc does not share memory with you.
- You may inspect existing test source and write focused tests, but test execution is deferred to external verification. If you need UI/app compile feedback, finish the smallest coherent edit and set status=verify instead of compiling it yourself.

Implementation rules:
- If this row was already in_progress or the working tree already contains relevant uncommitted changes, treat them as an interrupted prior attempt: inspect and continue that work rather than reverting or starting over. Do not discard any change until you understand whether it belongs to this task.
- Prefer a failing focused test before implementation where practical, even if the external phase will be the first to execute it.
- Implement the smallest coherent vertical slice that materially completes the task.
- Preserve platform honesty: do not claim runtime support that was not actually executed on that platform.
- Keep behavior explicit for unsupported platforms/configurations; never silently downgrade security or enforcement.
- Keep release binary size/runtime resource use in mind and avoid unnecessary dependencies.
- Update user-facing help/status text and HANDOVER.md when behavior or limitations change.
- Update the task row through .devin/taskfile.sh only; do not edit task-table rows directly.

Completion protocol for this phase:
- When implementation is ready for independent heavyweight verification, run exactly: .devin/taskfile.sh set $id status=verify
- Add concise notes about what was implemented, but do not claim verification results you did not run.
- Do not commit yet. The finalize phase commits after external verification passes.
- If the requirement is impossible or architecturally blocked, do not fake completion. Set status=blocked through .devin/taskfile.sh with the precise reason and commit only documentation/task-state updates that are independently correct.
- After setting verify or blocked, stop. Do not continue to another task.
PROMPT
            ;;
        repair)
            cat >"$out" <<PROMPT
You are the repair-phase autonomous coding agent processing exactly one row of the sequential SpaceNetMon task queue.

Repository: $ROOT
Task queue: .devin/SpaceNetMon-Task.md
Selected task ID: $id
Phase: repair
External verification log: $log

External heavyweight verification failed after the implementation agent exited. Read the complete verification log first, identify the exact failing command and root cause, then repair the implementation. Do not merely suppress symptoms.

Mandatory constraints are unchanged:
- Work only on $id, strictly sequentially, with no subagents or parallel jobs.
- Use .devin/run-capped.sh for cargo check or other nontrivial commands.
- You may run cargo fmt --check and cargo check only for small non-UI support crates that do not compile snm-app or snm-app-ui.
- Do NOT run any cargo check/test/build/clippy command that compiles snm-app or snm-app-ui. Even check-only rustc for the Slint UI crate has reached about 3.9 GiB anonymous memory and will OOM inside your agent scope.
- Do NOT rerun the failed heavyweight workspace test/release/static/quality verification yourself. The task loop will rerun it externally after you exit.
- Preserve and continue existing uncommitted work; do not revert changes you do not understand.
- Update the task row only through .devin/taskfile.sh.

When the repair is ready for another independent verification pass, run exactly: .devin/taskfile.sh set $id status=verify
Do not commit. If the failure proves the requirement impossible or architecturally blocked, set status=blocked with exact evidence instead. Then stop.
PROMPT
            ;;
        finalize)
            cat >"$out" <<PROMPT
You are the finalize-phase autonomous coding agent processing exactly one row of the sequential SpaceNetMon task queue.

Repository: $ROOT
Task queue: .devin/SpaceNetMon-Task.md
Selected task ID: $id
Phase: finalize
External verification log: $log

External heavyweight verification has passed. Read the verification log and inspect the implementation. Do not rerun the standard workspace test/release verification. Do not run any cargo check/test/build/clippy command that compiles snm-app or snm-app-ui: even check-only Slint UI rustc memory can fill this cgroup. Static-analysis, leak/CPU, security, and quality gates belong to the external verification phase and their dedicated ME/SL/QL rows, not to ordinary finalize review.

Finalize exactly this row:
1. Confirm the implementation satisfies the task detail section, including any row-specific evidence or platform-honesty requirements. If a small missing item remains, fix it now; if substantive code changes are needed, set status=in_progress instead and stop so implementation/verification can resume.
2. Update HANDOVER.md, help/status text, docs, and the row Notes where needed. Notes must state exact verification results and remaining platform caveats honestly.
3. Append a one-line outcome to .devin/WORKLOG.md.
4. Set the row status to done through .devin/taskfile.sh only when the final content is ready to commit.
5. Commit all relevant changes. Do not include unrelated generated reports, stale quality-gate artifacts, or changes belonging to other rows. The commit subject must be concise, and the commit body MUST describe everything done for this task: behavioral changes, important implementation details, files/areas changed, verification commands/results, platform limits, and remaining caveats. Vague one-line commit messages are forbidden because the user requires every task commit to contain the complete work description.
6. Push exactly with: git -c credential.helper=store push origin $PUSH_BRANCH
7. After the commit/push, stop. Do not continue to another task.

If final review shows a precise architectural/manual blocker, set blocked or blocked-manual with exact evidence and commit only appropriate documentation/task-state updates. Never fake completion.
PROMPT
            ;;
        *) echo "unknown prompt phase: $phase" >&2; return 64 ;;
    esac
}

unit_out_of_memory() {
    # systemd reliably records cgroup OOM kills in the user journal even after
    # --collect removes the inactive unit. Journal flushing can lag slightly,
    # so retry briefly before declaring this an ordinary failure.
    local unit=$1 try
    for try in 1 2 3; do
        if journalctl --user -u "$unit.scope" --no-pager -n 100 2>/dev/null \
            | grep -Eiq 'oom-kill|OOM killer|out of memory'; then
            return 0
        fi
        sleep 1
    done
    return 1
}

run_agent() {
    local id=$1 phase=$2 prompt=$3
    local memory_restart_limit=${SNM_MEMORY_RESTART_LIMIT:-3}
    local launch=0 rc unit
    while :; do
        launch=$((launch+1))
        "$TASKFILE" bump "$id"
        if [ "$phase" != finalize ]; then
            "$TASKFILE" set "$id" status=in_progress
        fi
        unit="snm-task-${id}-${phase}-$$-${launch}"
        echo "taskloop: starting $id $phase launch $launch under ${SNM_MEMORY_LIMIT:-4G} memory cap"
        rc=0
        SNM_RUN_CAPPED_UNIT="$unit" "$ROOT/.devin/run-capped.sh" "${AGENT_CMD[@]}" "$(cat "$prompt")" || rc=$?
        if [ "$rc" -ne 0 ] && unit_out_of_memory "$unit"; then
            if [ "$launch" -le "$memory_restart_limit" ]; then
                echo "taskloop: $id $phase launch $launch was killed by the cgroup memory limit; restarting automatically" >&2
                sleep 2
                continue
            fi
            echo "taskloop: $id $phase remains memory-limited after $memory_restart_limit automatic restarts" >&2
        fi
        return "$rc"
    done
}

run_verification() {
    local id=$1 round=$2 log=$3 unit rc
    unit="snm-verify-${id}-$$-${round}"
    echo "taskloop: running external verification for $id round $round; log: $log"
    rc=0
    SNM_RUN_CAPPED_UNIT="$unit" "$ROOT/.devin/run-capped.sh" "$ROOT/.devin/verify-task.sh" "$id" "$log" || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "taskloop: external verification PASS for $id"
    else
        echo "taskloop: external verification FAIL($rc) for $id; last log lines:" >&2
        tail -80 "$log" >&2 2>/dev/null || true
    fi
    return "$rc"
}

run_finalizer() {
    local id=$1 log=$2 prompt status
    prompt="$PROMPT_DIR/$id.finalize.prompt.md"
    make_prompt "$id" "$prompt" finalize "$log"
    if ! run_agent "$id" finalize "$prompt"; then
        echo "taskloop: finalize agent failed for $id" >&2
        return 1
    fi
    status=$("$TASKFILE" get "$id" status || echo unknown)
    case "$status" in
        done|blocked|blocked-manual)
            echo "taskloop: $id finished with status $status"
            return 0 ;;
        in_progress)
            echo "taskloop: finalize review returned $id to implementation; it will resume in the next sequential iteration"
            return 0 ;;
        *)
            echo "taskloop: finalize agent returned without completing status transition for $id (status=$status)" >&2
            return 3 ;;
    esac
}

run_one() {
    local id status prompt log verify_round verify_retry_limit
    id=$("$TASKFILE" next || true)
    if [ -z "$id" ]; then
        echo "taskloop: no runnable tasks"
        return 42
    fi
    status=$("$TASKFILE" get "$id" status || echo unknown)
    log="$VERIFY_DIR/$id.log"

    if [ "$DRY_RUN" = 1 ]; then
        prompt="$PROMPT_DIR/$id.prompt.md"
        make_prompt "$id" "$prompt" implement
        echo "taskloop: next task $id status=$status; implementation prompt written to $prompt"
        sed -n '1,28p' "$prompt"
        return 0
    fi
    if ! agent_available; then
        cat >&2 <<MSG
taskloop: agent command not found: ${AGENT_CMD[0]}
Install/provide the command-line agent or set SNM_AGENT_CMD.
No task state was changed.
MSG
        return 69
    fi

    case "$status" in
        pending|in_progress)
            prompt="$PROMPT_DIR/$id.implement.prompt.md"
            make_prompt "$id" "$prompt" implement
            if ! run_agent "$id" implement "$prompt"; then
                echo "taskloop: implementation agent failed for $id" >&2
                return 1
            fi
            status=$("$TASKFILE" get "$id" status || echo unknown)
            case "$status" in
                done|blocked|blocked-manual)
                    echo "taskloop: $id finished with status $status"
                    return 0 ;;
                verify) ;;
                *)
                    echo "taskloop: implementation agent returned without setting verify for $id (status=$status)" >&2
                    return 3 ;;
            esac
            ;;
        verify)
            ;;
        finalize)
            run_finalizer "$id" "$log"
            return $?
            ;;
        *)
            echo "taskloop: unsupported runnable status for $id: $status" >&2
            return 65 ;;
    esac

    verify_retry_limit=${SNM_VERIFY_RETRY_LIMIT:-10}
    verify_round=0
    : >"$log"
    while [ "$status" = verify ]; do
        verify_round=$((verify_round+1))
        if [ "$verify_round" -gt "$verify_retry_limit" ]; then
            echo "taskloop: $id still fails external verification after $verify_retry_limit repair rounds" >&2
            return 12
        fi
        if run_verification "$id" "$verify_round" "$log"; then
            "$TASKFILE" set "$id" status=finalize
            run_finalizer "$id" "$log"
            return $?
        fi

        prompt="$PROMPT_DIR/$id.repair.prompt.md"
        make_prompt "$id" "$prompt" repair "$log"
        if ! run_agent "$id" repair "$prompt"; then
            echo "taskloop: repair agent failed for $id" >&2
            return 1
        fi
        status=$("$TASKFILE" get "$id" status || echo unknown)
        case "$status" in
            done|blocked|blocked-manual)
                echo "taskloop: $id finished with status $status"
                return 0 ;;
            verify) ;;
            *)
                echo "taskloop: repair agent returned without setting verify for $id (status=$status)" >&2
                return 3 ;;
        esac
    done
}

while :; do
    run_one || exit $?
    [ "$MODE" = all ] || exit 0
    # The loop naturally stops when next returns no runnable row. It remains
    # strictly sequential: the next phase/task starts only after the previous one exits.
done
