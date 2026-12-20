#!/usr/bin/env bash
# Static AI10 packaging/boundary checks. Runtime protocol/lifecycle behavior is
# covered by the snm-ai tests in the ordinary workspace test step; this script
# intentionally adds only cheap checks that workspace tests cannot prove.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() {
    echo "AI10 helper boundary check FAIL: $*" >&2
    exit 1
}

require_grep() {
    local needle=$1
    local file=$2
    grep -Fq "$needle" "$file" || fail "missing '$needle' in $file"
}

require_grep '"crates/snm-ai"' Cargo.toml
require_grep 'default-members = ["crates/snm-app", "crates/snm-daemon", "crates/snm-ai"]' Cargo.toml
require_grep 'assistant-engine' crates/snm-app/Cargo.toml
require_grep 'snm-ai = { path = "../snm-ai", optional = true, default-features = false }' crates/snm-app/Cargo.toml
require_grep 'name = "spacenetmon-ai"' crates/snm-ai/Cargo.toml
require_grep 'required-features = ["assistant-engine"]' crates/snm-ai/Cargo.toml
require_grep 'MAX_MESSAGE_BYTES: usize = 64 * 1024' crates/snm-ai/src/protocol.rs
require_grep 'linux-seccomp' crates/snm-ai/src/bin/spacenetmon-ai/isolation.rs
require_grep 'macos-seatbelt-nonet' crates/snm-ai/src/bin/spacenetmon-ai/isolation.rs
require_grep 'dependency-audit-only' crates/snm-ai/src/bin/spacenetmon-ai/isolation.rs
require_grep 'PR_SET_SECCOMP' crates/snm-ai/src/bin/spacenetmon-ai/isolation.rs
require_grep 'sandbox_init' crates/snm-ai/src/bin/spacenetmon-ai/isolation.rs

# AI-18 means the helper implementation must remain outside the library that
# the GUI links for protocol/client types. Shared missing/corrupt preflight and
# user-facing isolation explanations are intentional library code; process
# runtime and enforcement machinery are not.
for file in \
    crates/snm-ai/src/bin/spacenetmon-ai/runtime.rs \
    crates/snm-ai/src/bin/spacenetmon-ai/isolation.rs; do
    [ -f "$file" ] || fail "missing binary-only helper module $file"
done
if [ -e crates/snm-ai/src/runtime.rs ]; then
    fail 'helper runtime implementation must remain binary-only, not part of the app-linked library'
fi
if grep -Eq '^pub mod runtime;' crates/snm-ai/src/lib.rs; then
    fail 'snm-ai library re-exports the helper runtime to the GUI'
fi
if grep -niE 'apply_network_isolation|lower_process_priority|run_stdio_helper' crates/snm-ai/src/*.rs >/dev/null 2>&1; then
    fail 'helper runtime/isolation enforcement appears in the app-linked library source root'
fi

for needle in \
    'cargo build --release -p snm-ai --bin spacenetmon-ai' \
    'spacenetmon-ai'; do
    require_grep "$needle" .github/workflows/release.yml
done
require_grep 'AI_BIN="$ROOT/bin/$ARCH/spacenetmon-ai"' packaging/linux/install.sh
require_grep 'install -m 0755 "$AI_BIN" "$PREFIX/bin/spacenetmon-ai"' packaging/linux/install.sh
require_grep 'Copy-Item target/release/spacenetmon-ai.exe "$payload/spacenetmon-ai.exe"' .github/workflows/release.yml
require_grep 'for binary in spacenetmon spacenetmond spacenetmon-ai' .github/workflows/release.yml
require_grep 'spacenetmon-ai' docs/assistant.md
require_grep 'not claim sandboxing' docs/assistant.md

./tools/check-ai-no-network.sh

# The helper contains platform-specific isolation/priority code. Cross-check
# the small crate for every installed desktop target available in the local
# toolchain, but do not make verification depend on targets that are absent
# from a particular host. These are check-only invocations and remain inside
# the external verifier's serialized memory-capped environment.
check_installed_target() {
    local target=$1
    if command -v rustup >/dev/null 2>&1 \
        && rustup target list --installed 2>/dev/null | grep -qx "$target"; then
        cargo check -p snm-ai --target "$target" \
            || fail "cargo check failed for snm-ai target $target"
        echo "snm-ai target $target check: PASS"
    else
        echo "snm-ai target $target check: SKIP (target/rustup unavailable)"
    fi
}

check_installed_target x86_64-pc-windows-gnu
check_installed_target x86_64-apple-darwin
check_installed_target aarch64-apple-darwin
check_installed_target x86_64-unknown-freebsd
check_installed_target aarch64-unknown-linux-gnu

printf '%s\n' 'AI10 helper packaging/source checks: PASS'
