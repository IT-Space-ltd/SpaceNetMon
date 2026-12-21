#!/usr/bin/env python3
"""Validate committed AI14 evaluation evidence without network or model access."""

import json
import math
import sys
from collections import Counter
from pathlib import Path

import run_evaluation


ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
MODELS = ("q6k", "q8_0")
RUNS = {
    "plain-v1": RESULTS / "plain-v1",
    "plain-v2": RESULTS / "plain-v2",
}
FINAL_PROMPT_VERSION = "plain-v2"


def fail(message):
    raise AssertionError(message)


def load_jsonl(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def check_latency(reported, rows, key, label):
    actual = run_evaluation.latency_metrics([row[key] for row in rows if row.get(key) is not None])
    if reported != actual:
        fail(f"{label} latency aggregate mismatch for {key}: report {reported}, computed {actual}")


def check_run(prompt_version, run_dir, input_ids):
    if not run_dir.is_dir():
        fail(f"missing evidence directory {run_dir}")
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        fail(f"missing {summary_path}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if summary.get("input_count") != 60:
        fail(f"{prompt_version} summary input count is not 60")
    if summary.get("prompt_version") != prompt_version:
        fail(f"{prompt_version} summary prompt version mismatch")
    if "none" not in summary.get("network_access", ""):
        fail(f"{prompt_version} summary does not record no-network evaluation behavior")

    for model in MODELS:
        label = f"{prompt_version}/{model}"
        model_summary = summary.get("models", {}).get(model)
        if not model_summary:
            fail(f"missing summary for {label}")
        if model_summary.get("model_sha256") != run_evaluation.EXPECTED_HASHES[model]:
            fail(f"{label} model hash mismatch")
        if model_summary.get("model_size_bytes") != run_evaluation.EXPECTED_SIZES[model]:
            fail(f"{label} model size mismatch")
        result_path = run_dir / f"{model}-results.jsonl"
        if not result_path.is_file():
            fail(f"missing {result_path}")
        rows = load_jsonl(result_path)
        if [row["id"] for row in rows] != input_ids:
            fail(f"{label} results do not cover every input exactly once in input order")
        for row in rows:
            if row.get("response_type") == "result":
                expected = run_evaluation.validate_masked_output(row["masked_input"], row.get("output", ""))
                actual = row.get("validator_failure")
                if expected != actual:
                    fail(f"{label}/{row['id']} validator category mismatch: stored {actual}, recomputed {expected}")
                if row.get("validator_passed") != (expected is None):
                    fail(f"{label}/{row['id']} validator pass boolean mismatch")
        passes = sum(1 for row in rows if row.get("validator_passed"))
        if model_summary.get("validator_pass_count") != passes:
            fail(f"{label} pass count mismatch")
        if not math.isclose(model_summary.get("validator_pass_rate"), passes / len(rows), rel_tol=0, abs_tol=1e-12):
            fail(f"{label} pass rate mismatch")
        failures = Counter(row.get("validator_failure") or "HelperError" for row in rows if not row.get("validator_passed"))
        if model_summary.get("validator_failure_counts") != dict(sorted(failures.items())):
            fail(f"{label} failure category counts mismatch")
        check_latency(model_summary.get("wall_latency_ms"), rows, "wall_ms", label)
        check_latency(model_summary.get("engine_latency_ms"), rows, "engine_ms", label)
        sample = run_dir / f"owner-review-sample-{model}.md"
        if not sample.is_file():
            fail(f"missing {sample}")
        sample_text = sample.read_text(encoding="utf-8")
        if sample_text.count("\n## ") < 30:
            fail(f"{label} owner sample has fewer than 30 rows")
    return summary


def main():
    inputs = run_evaluation.load_inputs(ROOT / "inputs.jsonl")
    input_ids = [row["id"] for row in inputs]
    if len(inputs) != 60:
        fail(f"expected exactly the committed 60-row evaluation set, got {len(inputs)}")
    group_counts = Counter(row["group"] for row in inputs)
    if any(group_counts[group] != 12 for group in run_evaluation.GROUPS):
        fail(f"group coverage is not 12 rows per group: {dict(group_counts)}")
    batch_counts = Counter(row["batch"] for row in inputs)
    if batch_counts != {"original": 26, "batch2": 34}:
        fail(f"unexpected original/batch2 coverage counts: {dict(batch_counts)}")

    summaries = {
        prompt_version: check_run(prompt_version, run_dir, input_ids)
        for prompt_version, run_dir in RUNS.items()
    }

    report_path = ROOT / "REPORT.md"
    if not report_path.is_file():
        fail("missing archived REPORT.md")
    report = report_path.read_text(encoding="utf-8")
    for required in (
        run_evaluation.EXPECTED_HASHES["q6k"],
        run_evaluation.EXPECTED_HASHES["q8_0"],
        "plain-v1",
        "plain-v2",
        "Owner final meaning-preservation decision:",
        "validator pass rate",
        "p95",
        "peak memory",
        "Exact command",
        "corrected prompt",
    ):
        if required not in report:
            fail(f"report missing required evidence text/hash: {required}")
    if "PENDING_OWNER_DECISION" in report:
        fail("owner decision is still pending")

    decision_path = ROOT / "owner-decision.json"
    if not decision_path.is_file():
        fail("missing archived owner-decision.json")
    decision = json.loads(decision_path.read_text(encoding="utf-8"))
    if decision.get("schema_version") != 1:
        fail("owner decision schema is unsupported")
    if decision.get("corrected_prompt_version") != FINAL_PROMPT_VERSION:
        fail("owner decision does not identify the corrected plain-v2 prompt evaluation")
    if not decision.get("decision_utc"):
        fail("owner decision lacks decision_utc")
    reviews = decision.get("meaning_reviews")
    if not isinstance(reviews, dict) or set(reviews) != set(MODELS):
        fail("owner decision must cover q6k and q8_0 meaning reviews")
    final = decision.get("final_ai92_result")
    if final not in {"pass", "fail-close-model-path", "fail-owner-decision-required"}:
        fail(f"unsupported final AI92 result: {final}")
    for model in MODELS:
        review = reviews[model]
        if review.get("reviewed_passed_outputs", 0) < 30:
            fail(f"{model} owner review covers fewer than 30 passed outputs")
        wrong_count = review.get("meaning_wrong_count")
        if wrong_count is not None and (not isinstance(wrong_count, int) or wrong_count < 0):
            fail(f"{model} owner review has an invalid meaning-wrong count")
        if final != "fail-close-model-path" and wrong_count is None:
            fail(f"{model} owner review lacks a meaning-wrong count")
        if not isinstance(review.get("meaning_wrong_rows"), list):
            fail(f"{model} owner review lacks a meaning-wrong row list")
        if not review.get("owner_call"):
            fail(f"{model} owner review lacks an owner_call")
    selected = decision.get("selected_quantization")
    if selected is not None and selected not in MODELS:
        fail(f"unsupported selected quantization: {selected}")
    if final == "pass":
        if selected not in MODELS:
            fail("pass decision must select the approved q6k or q8_0 quantization")
        if reviews[selected].get("meaning_wrong_count") != 0:
            fail("pass decision conflicts with nonzero meaning-wrong count for the selected quantization")
        model_summary = summaries[FINAL_PROMPT_VERSION]["models"][selected]
        if model_summary["validator_pass_rate"] < 0.85 or model_summary["wall_latency_ms"]["p95"] >= 5000 or model_summary["peak_rss_bytes"] >= 400_000_000:
            fail(f"pass decision conflicts with measured {selected} plain-v2 hard-gate metrics")

    print("AI14 evaluation evidence consistency PASS")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, json.JSONDecodeError, KeyError, TypeError) as error:
        print(f"AI14 evaluation evidence check FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
