#!/usr/bin/env bash
# Reproduce the pinned optional Assistant FLAN-T5-small quantized model package.
# This is a maintainer tool only: CI and normal application builds must not
# download the model.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR="$ROOT/models/build"
PACKAGE_DIR="$ROOT/models/package"
VALIDATE_ONLY=0

usage() {
    cat <<'USAGE'
usage: tools/quantize-model.sh [--validate-only] [--build-dir DIR] [--package-dir DIR]

Downloads the exact pinned google/flan-t5-small revision, verifies source
SHA-256 digests, builds/runs the pinned candle tensor-tools quantization when
needed, validates the expected Q6_K/Q8_0 digests, writes GGUF hash files, and
creates the distributable Q6_K package plus the root models.json download
contract. Existing files are reused only after exact size+hash validation.
USAGE
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --validate-only)
            VALIDATE_ONLY=1
            ;;
        --build-dir)
            shift
            [ "$#" -gt 0 ] || { echo '--build-dir requires a value' >&2; exit 64; }
            BUILD_DIR=$1
            ;;
        --package-dir)
            shift
            [ "$#" -gt 0 ] || { echo '--package-dir requires a value' >&2; exit 64; }
            PACKAGE_DIR=$1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 64
            ;;
    esac
    shift
done

MODEL_ID='google/flan-t5-small'
MODEL_REVISION='0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab'
UPSTREAM_URL="https://huggingface.co/$MODEL_ID/tree/$MODEL_REVISION"
RESOLVE_URL="https://huggingface.co/$MODEL_ID/resolve/$MODEL_REVISION"
CANDLE_VERSION='0.11.1'
CANDLE_REVISION='59f8e903ca80a32ea7f8514b39748fc979e69e82'
PROMPT_VERSION='plain-v1'
PACKAGE_VERSION='v1'
QUANTIZATION='q6k'
RELEASE_TAG='model-flan-t5-small-q6k-v1'
RELEASE_BASE="https://github.com/IT-Space-ltd/SpaceNetMon/releases/download/$RELEASE_TAG"
RELEASE_PAGE="https://github.com/IT-Space-ltd/SpaceNetMon/releases/tag/$RELEASE_TAG"

MODEL_SIZE=307867048
MODEL_SHA256='495fa51e204676f1a857a9fc13c4c89f3f5ba9f480b898cebca02add25e6d749'
TOKENIZER_SIZE=2424064
TOKENIZER_SHA256='fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a'
CONFIG_SIZE=1401
CONFIG_SHA256='439aa0fecf5a5546a1def68b1fc45e538e2c94528ce805378daf091e2bf6e4de'
Q6_SIZE=78221472
Q6_SHA256='736c9092ee98fc5c8e14c3b5c0fefe63dd3e319e638ec23a2bcd659a285c83e7'
Q8_SIZE=81851552
Q8_SHA256='103a1599f67e3a8669aa330ce3ff616c52b14fb760ba1b680972e661b515b317'

file_size() {
    wc -c <"$1" | tr -d '[:space:]'
}

file_sha256() {
    sha256sum "$1" | awk '{print $1}'
}

verify_exact_file() {
    local path=$1 expected_size=$2 expected_hash=$3 label=$4
    [ -f "$path" ] || return 1
    local actual_size actual_hash
    actual_size=$(file_size "$path")
    actual_hash=$(file_sha256 "$path")
    if [ "$actual_size" != "$expected_size" ] || [ "$actual_hash" != "$expected_hash" ]; then
        echo "$label size/hash mismatch: got $actual_size bytes sha256 $actual_hash" >&2
        return 1
    fi
}

download_exact() {
    local name=$1 expected_size=$2 expected_hash=$3 destination=$4
    if verify_exact_file "$destination" "$expected_size" "$expected_hash" "$name" 2>/dev/null; then
        echo "using verified existing $name"
        return 0
    fi
    rm -f "$destination" "$destination.part"
    echo "downloading $name from pinned upstream revision"
    curl -fL --retry 3 --connect-timeout 20 --output "$destination.part" \
        "$RESOLVE_URL/$name"
    if ! verify_exact_file "$destination.part" "$expected_size" "$expected_hash" "$name"; then
        echo "pinned $name download failed verification; refusing to use it" >&2
        exit 1
    fi
    mv "$destination.part" "$destination"
}

write_hash_file() {
    local artifact=$1 hash=$2
    printf '%s  %s\n' "$hash" "$(basename -- "$artifact")" >"$artifact.sha256"
}

need_command() {
    command -v "$1" >/dev/null 2>&1 || { echo "required command missing: $1" >&2; exit 69; }
}

need_command python3
need_command sha256sum
need_command curl
[ -f "$ROOT/tools/tensor-tools/Cargo.toml" ] || { echo 'missing tools/tensor-tools/Cargo.toml' >&2; exit 66; }
[ -f "$ROOT/tools/tensor-tools/src/main.rs" ] || { echo 'missing tools/tensor-tools/src/main.rs' >&2; exit 66; }
[ -f "$ROOT/tools/tensor-tools/LICENSE-APACHE" ] || { echo 'missing tools/tensor-tools/LICENSE-APACHE' >&2; exit 66; }
[ -f "$ROOT/tools/tensor-tools/NOTICE.md" ] || { echo 'missing tools/tensor-tools/NOTICE.md' >&2; exit 66; }
[ -f "$ROOT/models/APACHE-2.0.txt" ] || { echo 'missing models/APACHE-2.0.txt' >&2; exit 66; }

python3 - <<'PY' "$ROOT"
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
script = root / 'tools' / 'quantize-model.sh'
text = script.read_text(encoding='utf-8')
required = [
    '0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab',
    '495fa51e204676f1a857a9fc13c4c89f3f5ba9f480b898cebca02add25e6d749',
    'fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a',
    '439aa0fecf5a5546a1def68b1fc45e538e2c94528ce805378daf091e2bf6e4de',
    '736c9092ee98fc5c8e14c3b5c0fefe63dd3e319e638ec23a2bcd659a285c83e7',
    '103a1599f67e3a8669aa330ce3ff616c52b14fb760ba1b680972e661b515b317',
    'model-flan-t5-small-q6k-v1',
    'plain-v1',
]
missing = [value for value in required if value not in text]
if missing:
    raise SystemExit(f'quantize-model.sh metadata validation failed; missing {missing}')
print('quantize script pinned metadata validation passed')
PY

if [ "$VALIDATE_ONLY" -eq 1 ]; then
    echo 'validate-only: pinned metadata, tool layout, curl/sha256sum/python3 availability passed; no network or quantization run'
    exit 0
fi

mkdir -p "$BUILD_DIR/source" "$PACKAGE_DIR"
SOURCE_MODEL="$BUILD_DIR/source/model.safetensors"
SOURCE_TOKENIZER="$BUILD_DIR/source/tokenizer.json"
SOURCE_CONFIG="$BUILD_DIR/source/config.json"
Q6_ARTIFACT="$BUILD_DIR/model-q6k.gguf"
Q8_ARTIFACT="$BUILD_DIR/model-q8_0.gguf"

download_exact model.safetensors "$MODEL_SIZE" "$MODEL_SHA256" "$SOURCE_MODEL"
download_exact tokenizer.json "$TOKENIZER_SIZE" "$TOKENIZER_SHA256" "$SOURCE_TOKENIZER"
download_exact config.json "$CONFIG_SIZE" "$CONFIG_SHA256" "$SOURCE_CONFIG"

run_quantize() {
    local mode=$1 output=$2 expected_size=$3 expected_hash=$4 logfile=$5
    if verify_exact_file "$output" "$expected_size" "$expected_hash" "model $mode" 2>/dev/null; then
        echo "using verified existing $mode artifact"
    else
        rm -f "$output" "$output.part"
        need_command cargo
        echo "quantizing pinned source with candle tensor-tools $CANDLE_VERSION as $mode"
        cargo run --locked --release --manifest-path "$ROOT/tools/tensor-tools/Cargo.toml" -- \
            quantize "$SOURCE_MODEL" --out-file "$output.part" --quantization "$mode" --mode llama \
            >"$logfile" 2>&1
        if ! verify_exact_file "$output.part" "$expected_size" "$expected_hash" "model $mode"; then
            echo "$mode quantization did not reproduce the pinned artifact; see $logfile" >&2
            exit 1
        fi
        mv "$output.part" "$output"
    fi
    write_hash_file "$output" "$expected_hash"
}

run_quantize q6k "$Q6_ARTIFACT" "$Q6_SIZE" "$Q6_SHA256" "$BUILD_DIR/q6k-quantize.log"
run_quantize q8_0 "$Q8_ARTIFACT" "$Q8_SIZE" "$Q8_SHA256" "$BUILD_DIR/q8_0-quantize.log"

cp "$Q6_ARTIFACT" "$PACKAGE_DIR/model.gguf"
cp "$SOURCE_TOKENIZER" "$PACKAGE_DIR/tokenizer.json"
cp "$SOURCE_CONFIG" "$PACKAGE_DIR/config.json"

cat > "$PACKAGE_DIR/MODEL-NOTICE.txt" <<NOTICE
Space Net Monitor optional Assistant model package
==================================================

Model: FLAN-T5-small ($MODEL_ID)
Upstream: $UPSTREAM_URL
Pinned upstream revision: $MODEL_REVISION
Upstream copyright: Copyright 2022 The T5X Authors.
Upstream licence: Apache License, Version 2.0

The upstream model card declares the Apache-2.0 licence. The upstream model
repository did not ship a separate NOTICE file in the pinned revision. The
copyright attribution above follows the copyright-holder form used by the
upstream google-research T5X project and the 2022 FLAN-T5 publication.

Modification statement: model.gguf is a modified copy of the upstream
model.safetensors weights. Space Net Monitor quantized the pinned source
weights to GGUF using candle tensor-tools $CANDLE_VERSION (upstream candle
revision $CANDLE_REVISION) in llama mode with quantization type q6k.
tokenizer.json and config.json are unmodified files from the same pinned
upstream revision. No training data, user data, prompt text, or Space Net
Monitor finding text is included in this package.

Package version: $PACKAGE_VERSION
Prompt version supported by the application helper: $PROMPT_VERSION
Release asset page: $RELEASE_PAGE

The full Apache License, Version 2.0 text follows.

NOTICE
cat "$ROOT/models/APACHE-2.0.txt" >> "$PACKAGE_DIR/MODEL-NOTICE.txt"

python3 - <<'PY' "$ROOT" "$PACKAGE_DIR" "$MODEL_ID" "$MODEL_REVISION" "$UPSTREAM_URL" "$CANDLE_VERSION" "$CANDLE_REVISION" "$PROMPT_VERSION" "$PACKAGE_VERSION" "$QUANTIZATION" "$RELEASE_TAG" "$RELEASE_BASE" "$RELEASE_PAGE"
import hashlib
import json
import pathlib
import sys

(
    root, package_dir, model_id, revision, upstream_url, candle_version,
    candle_revision, prompt_version, package_version, quantization,
    release_tag, release_base, release_page,
) = sys.argv[1:]
root = pathlib.Path(root)
package_dir = pathlib.Path(package_dir)

def entry(path):
    data = path.read_bytes()
    return {
        'name': path.name,
        'size_bytes': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
    }

base_entries = [entry(package_dir / name) for name in [
    'model.gguf', 'tokenizer.json', 'config.json', 'MODEL-NOTICE.txt',
]]
manifest = {
    'schema_version': 1,
    'package_version': package_version,
    'model': {
        'id': model_id,
        'revision': revision,
        'upstream_url': upstream_url,
        'licence': 'Apache-2.0',
        'copyright': 'Copyright 2022 The T5X Authors.',
    },
    'quantization': {
        'type': quantization,
        'candle_version': candle_version,
        'candle_revision': candle_revision,
        'tool': 'tools/quantize-model.sh plus pinned tools/tensor-tools',
    },
    'prompt_version': prompt_version,
    'files': base_entries,
}
manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
manifest_path = package_dir / 'manifest.json'
manifest_path.write_bytes(manifest_bytes)

download_entries = []
for item in base_entries + [entry(manifest_path)]:
    download_entries.append({
        **item,
        'url': f'{release_base}/{item["name"]}',
    })
contract = {
    'schema_version': 1,
    'package_version': package_version,
    'directory_name': f'flan-t5-small-{package_version}',
    'model': manifest['model'],
    'quantization': manifest['quantization'],
    'prompt_version': prompt_version,
    'release_tag': release_tag,
    'source_url': release_page,
    'download_size_bytes': sum(item['size_bytes'] for item in download_entries),
    'files': download_entries,
}
(root / 'models.json').write_text(
    json.dumps(contract, indent=2, sort_keys=True) + '\n', encoding='utf-8'
)
print('wrote package manifest and root models.json')
PY

echo "package complete in $PACKAGE_DIR"
echo "Q6_K: $Q6_SIZE bytes sha256 $Q6_SHA256"
echo "Q8_0: $Q8_SIZE bytes sha256 $Q8_SHA256 (reproduced for evaluation, not selected for the v1 package)"
