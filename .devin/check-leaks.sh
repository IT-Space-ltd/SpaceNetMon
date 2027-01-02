#!/usr/bin/env bash
# Sequential valgrind memory-leak gate for the memory-safe Rust support
# libraries. The GUI binary is intentionally not included in the default gate:
# valgrind plus a GUI toolkit can exceed the 4 GiB budget. QL02 may expand the
# corpus if it can remain capped and sequential.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPORT="$ROOT/.devin/LEAKS.md"
LOGDIR="$ROOT/.devin/leaklogs"
mkdir -p "$LOGDIR"
cd "$ROOT" || exit 1

if ! command -v valgrind >/dev/null 2>&1; then
    echo "leaks: valgrind is required" >&2
    exit 97
fi

# Cargo splits the runner value on whitespace, which would lose valgrind's
# arguments. The tiny runner script preserves them exactly.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$ROOT/.devin/valgrind-runner.sh"
export CARGO_BUILD_JOBS=1
export RAYON_NUM_THREADS=1

packages=(snm-core snm-ipc snm-dns snm-fw)
rc=0
{
    echo "# Memory leak gate"
    echo
    echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "Valgrind Memcheck runs one package at a time through .devin/run-capped.sh with a single test thread: Memcheck serializes every guest thread onto one emulated CPU, so parallel test threads starve in-process loopback peers and turn fixed test timeouts into flakes. Definite and indirect leaks fail; still-reachable dependency/test-harness retention is reported but not automatically fatal. GUI coverage is excluded unless QL02 demonstrates it fits the memory cap."
    echo
} >"$REPORT"

for pkg in "${packages[@]}"; do
    log="$LOGDIR/$pkg.log"
    echo "leaks: cargo test -p $pkg --lib under valgrind"
    step_rc=0
    "$ROOT/.devin/run-capped.sh" cargo test -p "$pkg" --lib -- --test-threads=1 >"$log" 2>&1 || step_rc=$?
    [ "$step_rc" -eq 0 ] || rc=1
    {
        echo "## $pkg"
        echo
        echo "- result: $([ "$step_rc" -eq 0 ] && echo PASS || echo FAIL)"
        echo
        echo '```text'
        tail -100 "$log" | sed 's/[[:space:]]*$//'
        echo '```'
        echo
    } >>"$REPORT"
done

{
    echo "## Findings and triage"
    echo
    echo '- Fixed (SpaceNetMon-owned): `snm-dns` test `resolver::tests::answer_observer_fires_only_when_the_snapshot_changes` registered an observer `Arc` that strongly captured its own `FilterRuntime` while the runtime owns the observer slot — an Arc cycle that definitely leaked the whole runtime (~250 KB: observer Arc, DNS answer cache, compiled indexes, stats). The observer now reaches the answer cache through `Arc::downgrade`, mirroring the daemon (`crates/snm-daemon/src/server.rs` already uses a `Weak` on its state). `FilterRuntime::set_answer_observer` documents the no-strong-capture contract.'
    echo '- Test-harness/dependency retention, non-fatal: the common small residual pattern is 48 bytes "possibly lost" plus roughly 548-572 bytes "still reachable". The 48-byte possibly-lost allocation is the main thread `ArcInner<thread::Inner>` allocated lazily inside libtest `mpmc::Context` TLS init (interior-pointer classification); the still-reachable baseline includes the `std::sys::pal::unix::stack_overflow::thread_info` BTreeMap node and main-thread name registered during `lang_start`. Those common components are Rust std/libtest owned, outside the definite/indirect fail kinds, and require no suppressions; `.devin/valgrind.supp` stays empty. Individual package sections are authoritative for exact counts: package-specific or larger possible/still-reachable retention, currently visible in snm-dns, is unattributed interior-pointer/reachable retention rather than proven SpaceNetMon-owned leakage because detailed stacks are requested only for definite/indirect failure kinds. Do not describe such retention as third-party noise without ownership evidence.'
    echo '- Timing hardening: snm-dns loopback forwarding tests use generous client/upstream timeouts (5-10 s) because Memcheck serializes all guest threads onto one emulated CPU; the gate also runs each test binary single-threaded. These are test-harness tolerances only.'
    echo '- Memcheck process-spawn hardening: the snm-dns process-runner test exercises the synchronous spawn-error branch with an interior-NUL program name rather than relying on missing-executable posix_spawn behavior. Valgrind bug 481679 makes posix_spawn report success for a missing executable and then surface only the child exit status, which is an instrumentation artifact rather than a SpaceNetMon behavior change; the test still asserts the production cannot-execute error mapping in native and instrumented runs.'
    echo '- Coverage: `--lib` unit tests for snm-core, snm-ipc, snm-dns, and snm-fw under Memcheck full leak check. `snm-daemon` and the `snm-app` GUI binary stay excluded — pulling in the privileged-daemon/GUI stacks under Memcheck would not fit the 4 GiB cap; any expansion must remain sequential and capped.'
} >>"$REPORT"

cat "$REPORT"
exit "$rc"
