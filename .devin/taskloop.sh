#!/usr/bin/env bash
# Sequential autonomous task-loop driver.  It deliberately starts at most one
# agent invocation at a time and passes all heavyweight work through the
# cgroup-enforced 4 GiB wrapper.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TASKFILE="$ROOT/.devin/taskfile.sh"
TASKS="$ROOT/.devin/SpaceNetMon-Task.md"
WORKLOG="$ROOT/.devin/WORKLOG.md"
PROMPT_DIR="$ROOT/.devin/prompts"
mkdir -p "$PROMPT_DIR"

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

Picks the first pending/in_progress row in .devin/SpaceNetMon-Task.md,
marks it in_progress, and invokes the configured command-line coding agent
with that single task. --all repeats strictly sequentially until no runnable
task remains. Nothing is run in parallel.

Agent command: set SNM_AGENT_CMD to a command prefix accepting the prompt as
its final argument. Default: "devin --model swe-2-1-medium --process-model in-process --permission-mode dangerous --respect-workspace-trust=false --print --".
Example override:
  SNM_AGENT_CMD="devin --process-model in-process --permission-mode smart --respect-workspace-trust=false --print --" .devin/taskloop.sh --once

Every agent/build/test command is wrapped by .devin/run-capped.sh, which
fails closed unless a user systemd scope can enforce SNM_MEMORY_LIMIT (4G).
USAGE
            exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 64 ;;
    esac
    shift
done

cd "$ROOT"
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
    local id=$1 out=$2
    cat >"$out" <<PROMPT
You are the autonomous coding agent processing exactly one row of the sequential SpaceNetMon task queue.

Repository: $ROOT
Task queue: .devin/SpaceNetMon-Task.md
Selected task ID: $id

Mandatory startup:
1. Read AGENTS.md, HANDOVER.md, REQUIREMENTS.md, and the complete task table row plus the detail section for $id.
2. Read all relevant source before editing. Do not rely on this prompt as a substitute for repository context.
3. Work only on $id. Do not start other task rows. Do not use subagents or run independent verification/build/test commands in parallel.

Hard resource/process constraints:
- Strictly sequential execution. Never use parallel shell jobs, parallel subagents, parallel cargo jobs, or parallel test executables.
- Use .devin/run-capped.sh for heavyweight commands (cargo check/test/clippy/build/release, audit/deny, valgrind, release GUI runs in quality tasks). It enforces a 4 GiB cgroup memory ceiling and serializing environment variables.
- If a command genuinely cannot run inside the cap, stop and mark the task blocked with the exact resource failure instead of bypassing the cap.
- Do not use sudo and do not modify system-installed software.

Implementation rules:
- If this row was already in_progress or the working tree already contains relevant uncommitted changes, treat them as an interrupted prior attempt: inspect and continue that work rather than reverting or starting over. Do not discard any change until you understand whether it belongs to this task.
- Prefer a failing focused test before implementation where practical.
- Implement the smallest coherent vertical slice that materially completes the task.
- Preserve platform honesty: do not claim runtime support that was not actually executed on that platform.
- Keep behavior explicit for unsupported platforms/configurations; never silently downgrade security or enforcement.
- Keep release binary size/runtime resource use in mind and avoid unnecessary dependencies.
- Update user-facing help/status text and HANDOVER.md when behavior or limitations change.
- Update the task row through .devin/taskfile.sh only; do not edit task-table rows directly.

Required verification before done:
1. cargo fmt --check (through run-capped if resource use is non-trivial)
2. cargo check --workspace through run-capped
3. Relevant focused tests, then cargo test --workspace --no-fail-fast through run-capped when the task is code-affecting
4. cargo check -p snm-fw --target x86_64-pc-windows-gnu through run-capped when firewall/core/platform code changes
5. cargo build --release through run-capped when shipping executable behavior changes
6. Restart the release GUI only if executable behavior changed, using a sequential command and recording the PID in the final notes
7. Any additional verification explicitly required by the task detail section

Completion protocol:
- Mark the task done only after implementation and verification are actually complete. Otherwise leave it in_progress for a recoverable interruption or mark it blocked with a precise reason.
- Append a one-line outcome to .devin/WORKLOG.md.
- Commit all relevant changes. The commit subject must be concise, and the commit body MUST describe everything done for this task: behavioral changes, important implementation details, files/areas changed, verification commands/results, platform limits, and any remaining caveats. Vague one-line commit messages are forbidden because the user requires every task commit to contain the complete work description.
- Push exactly with: git -c credential.helper=store push origin main
- After the commit/push, stop. Do not continue to another task.

If blocked:
- Do not fake completion.
- Put the precise blocker in the row Notes using .devin/taskfile.sh set $id status=blocked and notes=...
- Commit only task-state/documentation updates if useful; do not commit partial implementation unless it is independently correct and clearly described.
PROMPT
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

run_one() {
    local id status prompt rc
    id=$("$TASKFILE" next || true)
    if [ -z "$id" ]; then
        echo "taskloop: no pending or in_progress tasks"
        return 42
    fi
    prompt="$PROMPT_DIR/$id.prompt.md"
    make_prompt "$id" "$prompt"
    if [ "$DRY_RUN" = 1 ]; then
        echo "taskloop: next task $id; prompt written to $prompt"
        sed -n '1,28p' "$prompt"
        return 0
    fi
    if ! agent_available; then
        cat >&2 <<MSG
taskloop: agent command not found: ${AGENT_CMD[0]}
Install/provide the command-line agent or set SNM_AGENT_CMD.
The prepared prompt is at $prompt
No task state was changed.
MSG
        return 69
    fi

    # A memory-killed agent normally terminates only its systemd scope, not
    # this driver. Name each scope so journalctl can distinguish cgroup OOM
    # termination from an ordinary agent failure, then restart the same row
    # automatically. Retries are bounded to avoid an infinite memory-failure
    # loop; override with SNM_MEMORY_RESTART_LIMIT.
    local memory_restart_limit=${SNM_MEMORY_RESTART_LIMIT:-3}
    local launch=0 oom unit
    while :; do
        launch=$((launch+1))
        "$TASKFILE" bump "$id"
        "$TASKFILE" set "$id" status=in_progress
        unit="snm-task-${id}-$$-${launch}"
        echo "taskloop: starting $id launch $launch under ${SNM_MEMORY_LIMIT:-4G} memory cap"
        rc=0
        SNM_RUN_CAPPED_UNIT="$unit" "$ROOT/.devin/run-capped.sh" "${AGENT_CMD[@]}" "$(cat "$prompt")" || rc=$?
        status=$("$TASKFILE" get "$id" status || echo unknown)
        if [ "$rc" -ne 0 ]; then
            oom=1
            unit_out_of_memory "$unit" && oom=0
            if [ "$oom" -eq 0 ] && [ "$launch" -le "$memory_restart_limit" ]; then
                echo "taskloop: $id launch $launch was killed by the cgroup memory limit; restarting automatically" >&2
                sleep 2
                continue
            fi
            if [ "$oom" -eq 0 ]; then
                echo "taskloop: $id remains memory-limited after $memory_restart_limit automatic restarts" >&2
            fi
        fi
        break
    done
    if [ "$rc" -ne 0 ]; then
        echo "taskloop: agent exited $rc for $id; row status is $status" >&2
        return "$rc"
    fi
    case "$status" in
        done|blocked|blocked-manual)
            echo "taskloop: $id finished with status $status" ;;
        *)
            echo "taskloop: agent returned without completing status transition for $id (status=$status)" >&2
            return 3 ;;
    esac
}

while :; do
    run_one || exit $?
    [ "$MODE" = all ] || exit 0
    # The loop naturally stops when next returns no runnable row. It remains
    # strictly sequential: the next agent starts only after the previous one exits.
done
