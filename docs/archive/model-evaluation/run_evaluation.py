#!/usr/bin/env python3
"""Run the AI14 local FLAN-T5 evaluation without downloading anything.

This is maintainer evaluation tooling, not application runtime code. It uses
only Python's standard library, executes the already-built helper once per
quantization, and writes raw JSONL evidence plus aggregate metrics.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import re
import select
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROMPT_VERSION = "plain-v2"
EXPECTED_HASHES = {
    "q6k": "736c9092ee98fc5c8e14c3b5c0fefe63dd3e319e638ec23a2bcd659a285c83e7",
    "q8_0": "103a1599f67e3a8669aa330ce3ff616c52b14fb760ba1b680972e661b515b317",
}
EXPECTED_SIZES = {
    "q6k": 78221472,
    "q8_0": 81851552,
}
GROUPS = ["rules_policy", "threats_scorecard", "dns_adblock", "network", "tls_inspection"]
ORIGINAL_CARD_IDS = {
    *(f"PB-R{n:02d}" for n in range(1, 17)),
    *(f"PB-T{n:02d}" for n in range(1, 13)),
    *(f"PB-D{n:02d}" for n in range(1, 9)),
    *(f"PB-N{n:02d}" for n in range(1, 6)),
    *(f"PB-L{n:02d}" for n in range(1, 4)),
}


class EvaluationError(RuntimeError):
    pass


# The validation routines below are an exact Python transliteration of the
# AI13 production validator in crates/snm-app/src/assistant/rewrite.rs. They
# are duplicated here deliberately: the helper crate must not own masking or
# validation, and this maintainer-only harness must not compile/link snm-app.
def entity_token_byte(byte):
    return byte.isascii() and (byte.isalnum() or byte in "._:-@*/%")


def is_placeholder_token(token):
    return len(token) >= 2 and token[0] == "X" and token[1:].isdigit()


def is_domain_like(token):
    trimmed = token.strip(".:")
    if "." not in trimmed or not any(ch.isalpha() and ch.isascii() for ch in trimmed):
        return False
    labels = [label for label in trimmed.split(".") if label]
    if len(labels) < 2:
        return False
    valid_labels = all(
        all(ch.isascii() and (ch.isalnum() or ch in "-_*") for ch in label)
        for label in labels
    )
    final_label = labels[-1]
    return (
        valid_labels
        and len(final_label) >= 2
        and all(ch.isascii() and ch.isalpha() for ch in final_label)
    )


def is_entity_token(token):
    return (
        is_placeholder_token(token)
        or any(ch.isdigit() for ch in token)
        or is_domain_like(token)
        or "://" in token
        or token.lower().startswith("www.")
    )


def is_boundary_character(character):
    return character.isalnum() or character == "_"


def placeholder_token_end(text, start):
    if start >= len(text) or text[start] != "X":
        return None
    end = start + 1
    while end < len(text) and text[end].isdigit():
        end += 1
    if end == start + 1:
        return None
    before_ok = start == 0 or not is_boundary_character(text[start - 1])
    after_ok = end == len(text) or not is_boundary_character(text[end])
    return end if before_ok and after_ok else None


def placeholder_counts(text):
    counts = Counter()
    for start in range(len(text)):
        end = placeholder_token_end(text, start)
        if end is not None:
            counts[text[start:end]] += 1
    return counts


def malformed_placeholder_exists(text):
    def check(token):
        if len(token) >= 2 and token[0] == "X" and token[1].isdigit():
            digits = 0
            for ch in token[1:]:
                if not ch.isdigit():
                    break
                digits += 1
            return not is_placeholder_token(token) or digits + 1 != len(token)
        return False

    current = ""
    for character in text:
        if character.isascii() and character.isalnum():
            current += character
        else:
            if check(current):
                return True
            current = ""
    return check(current)


def entity_signatures(text, valid_placeholders):
    signatures = set()
    index = 0
    while index < len(text):
        if not entity_token_byte(text[index]):
            index += 1
            continue
        start = index
        while index < len(text) and entity_token_byte(text[index]):
            index += 1
        token = text[start:index]
        token = token.rstrip(".:-/")
        if not token or token in valid_placeholders:
            continue
        if is_entity_token(token):
            signatures.add(token.lower())
    return signatures


def words(text):
    return [part.lower() for part in re.split(r"[^A-Za-z0-9]+", text) if part]


def negation_count(text):
    count = 0
    for token in [part.lower() for part in re.split(r"[^A-Za-z']+", text) if part]:
        if token in {"not", "no", "never", "cannot", "without"} or token.endswith("n't"):
            count += 1
    return count


def repeated_sentence_exists(text):
    seen = set()
    for sentence in re.split(r"[.!?]", text):
        normalized = " ".join(words(sentence))
        if normalized:
            if normalized in seen:
                return True
            seen.add(normalized)
    return False


def copy_ratio_at_least(input_words, output_words, numerator=2, denominator=5):
    if not output_words:
        return False
    remaining = Counter(input_words)
    copied = 0
    for word in output_words:
        if remaining[word] > 0:
            remaining[word] -= 1
            copied += 1
    return copied * denominator >= len(output_words) * numerator


def contains_conversation_artifact(output):
    lowercase = output.lower()
    return (
        "?" in output
        or "you can ask" in lowercase
        or "as an ai" in lowercase
        or "i" in words(output)
    )


def contains_unsafe_non_plain_text(output):
    lowercase = output.lower()
    return (
        any(character in "{}<>[]`" for character in output)
        or "http://" in lowercase
        or "https://" in lowercase
        or "www." in lowercase
    )


def validate_masked_output(masked_input, output):
    output = output.strip()
    if any(not (0x20 <= ord(character) <= 0x7E) for character in output):
        return "UnsupportedCharacters"
    if contains_unsafe_non_plain_text(output):
        return "UnsafePlainText"
    if malformed_placeholder_exists(output):
        return "UnknownPlaceholder"
    input_counts = placeholder_counts(masked_input)
    output_counts = placeholder_counts(output)
    if any(placeholder not in input_counts for placeholder in output_counts):
        return "UnknownPlaceholder"
    if input_counts != output_counts:
        return "PlaceholderCountMismatch"
    valid_placeholders = set(input_counts)
    input_entities = entity_signatures(masked_input, valid_placeholders)
    output_entities = entity_signatures(output, valid_placeholders)
    if any(entity not in input_entities for entity in output_entities):
        return "NovelEntity"
    if negation_count(masked_input) != negation_count(output):
        return "NegationCountMismatch"
    input_words = words(masked_input)
    output_words = words(output)
    if (
        not output_words
        or len(output_words) * 2 < len(input_words)
        or len(output_words) * 2 > len(input_words) * 3
    ):
        return "LengthOutOfRange"
    if repeated_sentence_exists(output):
        return "RepeatedSentence"
    if contains_conversation_artifact(output):
        return "ConversationArtifact"
    if not copy_ratio_at_least(input_words, output_words):
        return "CopyRatioTooLow"
    return None


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_inputs(path):
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise EvaluationError(f"inputs line {line_number} is invalid JSON: {error}") from error
            rows.append(row)
    if len(rows) < 60:
        raise EvaluationError(f"evaluation requires at least 60 inputs, found {len(rows)}")
    ids = [row.get("id") for row in rows]
    if len(ids) != len(set(ids)):
        raise EvaluationError("evaluation input ids are not unique")
    groups = {row.get("group") for row in rows}
    missing_groups = set(GROUPS) - groups
    if missing_groups:
        raise EvaluationError(f"evaluation misses card groups: {sorted(missing_groups)}")
    batches = {row.get("batch") for row in rows}
    if batches != {"original", "batch2"}:
        raise EvaluationError(f"evaluation must cover original and batch2 cards, got {sorted(batches)}")
    platform_aspects = {row.get("platform_aspect", "") for row in rows}
    required_platform_markers = ("platform", "windows", "linux")
    if not any(any(marker in aspect for marker in required_platform_markers) for aspect in platform_aspects):
        raise EvaluationError("evaluation has no platform-sensitive input coverage")
    for row in rows:
        text = row.get("masked_input", "")
        card_id = row.get("card_id", "")
        if not text.strip() or any(ch in text for ch in "{}<>[]`") or "\n" in text:
            raise EvaluationError(f"{row.get('id')} masked input is not one plain text block")
        expected_batch = "original" if card_id in ORIGINAL_CARD_IDS else "batch2"
        if row.get("batch") != expected_batch:
            raise EvaluationError(f"{row.get('id')} batch metadata does not match {card_id}")
    return rows


def read_vminuse_hwm_bytes(pid):
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as status:
            for line in status:
                if line.startswith("VmHWM:"):
                    parts = line.split()
                    return int(parts[1]) * 1024
    except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
        return 0
    return 0


def read_line_with_timeout(process, timeout_seconds):
    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for helper output")
        ready, _, _ = select.select([process.stdout], [], [], remaining)
        if not ready:
            raise TimeoutError("timed out waiting for helper output")
        line = process.stdout.readline()
        if not line:
            raise EOFError("helper stdout ended")
        if line.endswith(b"\n"):
            return line


def link_or_copy_inside_package(source, destination):
    # The helper correctly rejects package files that resolve outside the
    # package directory, so symlinks to the maintainer build artifacts are not
    # acceptable here. Hard links keep the evaluation cheap on one filesystem;
    # a copy is the portable fallback and still involves no download.
    try:
        os.link(source, destination)
    except OSError:
        shutil.copyfile(source, destination)


def prepare_q8_package(temp_root, q8_gguf, tokenizer, config):
    package = Path(temp_root) / "q8_0-package"
    package.mkdir()
    link_or_copy_inside_package(os.path.abspath(q8_gguf), package / "model.gguf")
    link_or_copy_inside_package(os.path.abspath(tokenizer), package / "tokenizer.json")
    link_or_copy_inside_package(os.path.abspath(config), package / "config.json")
    return package


def run_model(model_name, model_dir, rows, helper, threads, timeout_seconds, out_path):
    model_path = Path(model_dir) / "model.gguf"
    if not model_path.is_file():
        raise EvaluationError(f"{model_name} model file is missing: {model_path}")
    model_size = model_path.stat().st_size
    model_hash = sha256_file(model_path)
    expected_hash = EXPECTED_HASHES[model_name]
    expected_size = EXPECTED_SIZES[model_name]
    if model_hash != expected_hash or model_size != expected_size:
        raise EvaluationError(
            f"{model_name} model hash/size mismatch: got {model_hash}/{model_size}, "
            f"expected {expected_hash}/{expected_size}"
        )

    command = [
        str(helper),
        "--model-dir",
        str(model_dir),
        "--threads",
        str(threads),
        "--idle-timeout-seconds",
        "300",
    ]
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    assert process.stdin is not None and process.stdout is not None
    started_utc = datetime.now(timezone.utc).isoformat()
    started = time.perf_counter()
    peak_rss = 0
    results = []
    hello = {}
    try:
        hello_line = read_line_with_timeout(process, timeout_seconds)
        hello = json.loads(hello_line)
        for row in rows:
            request = {
                "type": "rewrite",
                "id": len(results) + 1,
                "masked_text": row["masked_input"],
                "prompt_version": PROMPT_VERSION,
                "limits": {},
            }
            encoded = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")
            wall_started = time.perf_counter_ns()
            outcome = {
                **{key: row[key] for key in ("id", "card_id", "batch", "group", "consequence_labels", "platform_aspect")},
                "masked_input": row["masked_input"],
                "request_id": request["id"],
            }
            try:
                process.stdin.write(encoded)
                process.stdin.flush()
                response_line = read_line_with_timeout(process, timeout_seconds)
                wall_ms = (time.perf_counter_ns() - wall_started) // 1_000_000
                response = json.loads(response_line)
                outcome["wall_ms"] = wall_ms
                outcome["response_type"] = response.get("type")
                if response.get("type") == "result":
                    text = response.get("text", "")
                    validator_failure = validate_masked_output(row["masked_input"], text)
                    outcome.update(
                        {
                            "output": text,
                            "engine_ms": response.get("ms"),
                            "output_tokens": response.get("tokens"),
                            "validator_passed": validator_failure is None,
                            "validator_failure": validator_failure,
                        }
                    )
                elif response.get("type") == "error":
                    outcome.update(
                        {
                            "error_code": response.get("code", "unknown"),
                            "error_message": response.get("message", ""),
                            "validator_passed": False,
                            "validator_failure": "HelperError",
                        }
                    )
                else:
                    outcome.update(
                        {
                            "error_code": "protocol",
                            "error_message": "response was neither result nor error",
                            "validator_passed": False,
                            "validator_failure": "HelperError",
                        }
                    )
            except (TimeoutError, EOFError, BrokenPipeError, json.JSONDecodeError) as error:
                outcome.update(
                    {
                        "wall_ms": (time.perf_counter_ns() - wall_started) // 1_000_000,
                        "error_code": "harness",
                        "error_message": str(error),
                        "validator_passed": False,
                        "validator_failure": "HarnessError",
                    }
                )
            peak_rss = max(peak_rss, read_vminuse_hwm_bytes(process.pid))
            results.append(outcome)
            if process.poll() is not None:
                break
    finally:
        peak_rss = max(peak_rss, read_vminuse_hwm_bytes(process.pid))
        try:
            if process.stdin and process.poll() is None:
                process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        elapsed_seconds = time.perf_counter() - started
    stderr = b""
    if process.stderr is not None:
        try:
            stderr = process.stderr.read()
        except Exception:
            stderr = b""
    with open(out_path, "w", encoding="utf-8") as handle:
        for outcome in results:
            handle.write(json.dumps(outcome, ensure_ascii=True, separators=(",", ":")) + "\n")

    latencies = [row["wall_ms"] for row in results if "wall_ms" in row]
    engine_latencies = [row["engine_ms"] for row in results if row.get("engine_ms") is not None]
    passes = sum(1 for row in results if row.get("validator_passed"))
    failure_counts = Counter(
        row.get("validator_failure") or "HelperError" for row in results if not row.get("validator_passed")
    )
    error_counts = Counter(row.get("error_code", "none") for row in results if "error_code" in row)
    return {
        "model": model_name,
        "started_utc": started_utc,
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": elapsed_seconds,
        "command": command,
        "helper_hello": hello,
        "model_path": str(model_path),
        "model_size_bytes": model_size,
        "model_sha256": model_hash,
        "input_count": len(rows),
        "completed_count": len(results),
        "validator_pass_count": passes,
        "validator_pass_rate": passes / len(results) if results else 0.0,
        "validator_failure_counts": dict(sorted(failure_counts.items())),
        "helper_error_counts": dict(sorted(error_counts.items())),
        "wall_latency_ms": latency_metrics(latencies),
        "engine_latency_ms": latency_metrics(engine_latencies),
        "peak_rss_bytes": peak_rss,
        "process_exit_code": process.returncode,
        "stderr_tail": stderr.decode("utf-8", "replace")[-1000:],
        "results_file": str(out_path),
    }


def percentile_nearest_rank(values, percentile):
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(percentile * len(ordered) / 100.0) - 1)
    return ordered[index]


def latency_metrics(values):
    if not values:
        return {"count": 0, "median": None, "p95": None, "min": None, "max": None}
    return {
        "count": len(values),
        "median": statistics.median(values),
        "p95": percentile_nearest_rank(values, 95),
        "min": min(values),
        "max": max(values),
    }


def load_results(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def write_owner_sample(path, model, results):
    grouped = defaultdict(list)
    for row in results:
        if row.get("validator_passed"):
            grouped[row["group"]].append(row)
    selected = []
    for group in GROUPS:
        # Six rows per group are split as evenly as possible between the
        # original 44-card batch and batch 2. A simple first-six sample would
        # accidentally prefer original cards because inputs are grouped in
        # batch order.
        originals = [row for row in grouped[group] if row.get("batch") == "original"]
        batch2 = [row for row in grouped[group] if row.get("batch") == "batch2"]
        group_selected = []
        for index in range(6):
            if len(group_selected) >= 6:
                break
            if index < len(originals):
                group_selected.append(originals[index])
            if len(group_selected) >= 6:
                break
            if index < len(batch2):
                group_selected.append(batch2[index])
        if len(group_selected) < 6:
            chosen_ids = {row["id"] for row in group_selected}
            for row in grouped[group]:
                if row["id"] not in chosen_ids:
                    group_selected.append(row)
                    chosen_ids.add(row["id"])
                    if len(group_selected) >= 6:
                        break
        selected.extend(group_selected[:6])
    if len(selected) < 30:
        chosen = {row["id"] for row in selected}
        for row in results:
            if row.get("validator_passed") and row["id"] not in chosen:
                selected.append(row)
                chosen.add(row["id"])
                if len(selected) >= 30:
                    break
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(f"# AI14 owner meaning-review sample ({model})\n\n")
        handle.write(
            "Review validator-passing outputs only for meaning preservation. "
            "Placeholders are opaque entities; the required check is whether the output keeps the same relationships, polarity, counts, actors, and caveats as the input. "
            "Mark any meaning-wrong row exactly; do not judge style or whether the wording is a clever paraphrase.\n\n"
        )
        handle.write(f"Rows are stratified across all five card groups where passes exist. Selected rows: {len(selected)}.\n\n")
        for index, row in enumerate(selected[:30], 1):
            handle.write(f"## {index}. {row['id']} / {row['card_id']} / {row['group']}\n\n")
            handle.write(f"- meaning preserved? `[ ] yes  [ ] no`\n")
            handle.write(f"- input: {row['masked_input']}\n")
            handle.write(f"- output: {row.get('output', '')}\n\n")


def self_test():
    base = "The rule X1 has not matched traffic for X2 days. It does not apply."
    if validate_masked_output(base, base) is not None:
        raise AssertionError("exact masked output must pass")
    if validate_masked_output(base, "The rule has not matched traffic for X2 days. It does not apply.") != "PlaceholderCountMismatch":
        raise AssertionError("missing placeholder category")
    if validate_masked_output(base, "The rule X1 has not matched traffic for X2 days on 443. It does not apply.") != "NovelEntity":
        raise AssertionError("novel entity category")
    if validate_masked_output(base, base.replace("does not", "does")) != "NegationCountMismatch":
        raise AssertionError("negation category")
    if validate_masked_output(base, "completely different words") not in {"PlaceholderCountMismatch", "CopyRatioTooLow", "LengthOutOfRange"}:
        raise AssertionError("different output must fail")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", default="target/release/spacenetmon-ai")
    parser.add_argument("--inputs", default="eval/inputs.jsonl")
    parser.add_argument("--out-dir", default="eval/results")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--timeout-seconds", type=float, default=15.0)
    parser.add_argument("--q6k-model-dir", default="models/package")
    parser.add_argument("--q8-gguf", default="models/build/model-q8_0.gguf")
    parser.add_argument("--tokenizer", default="models/package/tokenizer.json")
    parser.add_argument("--config", default="models/package/config.json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        print("validator self-test PASS")
        return 0

    rows = load_inputs(args.inputs)
    helper = Path(args.helper)
    if not helper.is_file():
        raise EvaluationError(f"helper binary is missing: {helper}")
    out_dir = Path(args.out_dir) / PROMPT_VERSION
    out_dir.mkdir(parents=True, exist_ok=True)
    for required in (args.q8_gguf, args.tokenizer, args.config):
        if not Path(required).is_file():
            raise EvaluationError(f"required local model artifact is missing: {required}")

    summaries = {}
    with tempfile.TemporaryDirectory(prefix="snm-ai14-eval-") as temp_root:
        q8_dir = prepare_q8_package(temp_root, args.q8_gguf, args.tokenizer, args.config)
        for model_name, model_dir in (
            ("q6k", Path(args.q6k_model_dir)),
            ("q8_0", q8_dir),
        ):
            print(f"running {model_name} evaluation over {len(rows)} inputs")
            summaries[model_name] = run_model(
                model_name,
                model_dir,
                rows,
                helper,
                args.threads,
                args.timeout_seconds,
                out_dir / f"{model_name}-results.jsonl",
            )
            print(
                f"{model_name}: validator {summaries[model_name]['validator_pass_count']}/{len(rows)}, "
                f"p95 {summaries[model_name]['wall_latency_ms']['p95']} ms, "
                f"peak RSS {summaries[model_name]['peak_rss_bytes'] / 1024 / 1024:.1f} MiB"
            )

    q6_results = load_results(out_dir / "q6k-results.jsonl")
    q8_results = load_results(out_dir / "q8_0-results.jsonl")
    write_owner_sample(out_dir / "owner-review-sample-q6k.md", "q6k", q6_results)
    write_owner_sample(out_dir / "owner-review-sample-q8_0.md", "q8_0", q8_results)

    summary = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "purpose": "AI14 FLAN-T5-small plain-v2 masked rewrite evaluation",
        "network_access": "none; this harness only executes the local helper and never downloads model artifacts",
        "inputs_file": args.inputs,
        "input_count": len(rows),
        "input_coverage": {
            "groups": dict(sorted(Counter(row["group"] for row in rows).items())),
            "batches": dict(sorted(Counter(row["batch"] for row in rows).items())),
            "platform_aspects": dict(sorted(Counter(row["platform_aspect"] for row in rows).items())),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "threads_requested": args.threads,
            "timeout_seconds": args.timeout_seconds,
        },
        "prompt_version": PROMPT_VERSION,
        "model": {
            "id": "google/flan-t5-small",
            "revision": "0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab",
            "candle_version": "0.11.1",
            "quantizations": ["q6k", "q8_0"],
        },
        "latency_method": "wall milliseconds from rewrite request write to complete response, including lazy model load on the first request; p95 uses nearest-rank; engine_ms is the helper-reported generation-only time",
        "memory_method": "Linux /proc/<helper-pid>/status VmHWM high-water mark sampled after every response and before process shutdown",
        "models": summaries,
    }
    summary_path = out_dir / "summary.json"
    with open(summary_path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"wrote {summary_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvaluationError as error:
        print(f"evaluation error: {error}", file=sys.stderr)
        raise SystemExit(70)
