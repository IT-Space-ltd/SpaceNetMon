#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail=0
if ! grep -q 'text: "Assistant";' crates/snm-app/src/ui.rs; then
    echo 'DT03 text check: top-bar Assistant label is missing' >&2
    fail=1
fi
if grep -q 'text: "AI";' crates/snm-app/src/ui.rs; then
    echo 'DT03 text check: stale top-bar AI label remains' >&2
    fail=1
fi
if ! grep -q '"Network graph", "Assistant", "About"' crates/snm-app/src/ui.rs; then
    echo 'DT03 text check: Settings category is not named Assistant' >&2
    fail=1
fi

user_files=(
    README.md
    REQUIREMENTS.md
    docs/*.md
    crates/snm-app/src/ui.rs
    crates/snm-app/src/assistant_review_panel.slint
    crates/snm-app/src/main.rs
)
if grep -nE 'Enable AI summaries|AI-generated summary|text: "Download model"|text: "Remove model"|assistant_model_enabled|assistant_model_threads|assistant_idle_unload|assistant_model_quality|assistant_rewrite_quality|assistant_threads_changed|assistant_idle_unload_changed|on_assistant_download_model|on_assistant_remove_model|on_assistant_cancel_model_download' "${user_files[@]}"; then
    echo 'DT03 text check: stale model/AI user-visible control or label text remains' >&2
    fail=1
fi
if grep -nE '(^|[^[:alnum:]_])AI([^[:alnum:]_]|$)' "${user_files[@]}"; then
    echo 'DT03 text check: standalone AI wording remains in user-facing UI/help/docs' >&2
    fail=1
fi

if ! grep -qF 'assistant::cleanup::run_startup_cleanup(&db, &data_dir)' crates/snm-app/src/main.rs; then
    echo 'DT03 cleanup check: missing startup integration' >&2
    fail=1
fi
for needle in \
    'DELETE FROM assistant_cache' \
    'flan-t5-small-v1' \
    'remove_dir_all' \
    'symlink_metadata'; do
    if ! grep -qF "$needle" crates/snm-app/src/assistant/cleanup.rs; then
        echo "DT03 cleanup check: missing cleanup implementation evidence: $needle" >&2
        fail=1
    fi
done

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo 'DT03 assistant cleanup text/source evidence: PASS'
