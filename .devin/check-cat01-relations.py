#!/usr/bin/env python3
"""Read-only CAT01 artifact gate for curated and automatic catalog relations."""

import csv
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "crates/snm-app/assets/catalog.sqlite"
RELATIONS_TSV = ROOT / "catalog-sources/core-related.tsv"


def relation_key(value: str) -> str:
    return "".join(ch.lower() for ch in value if ch.isalnum())


def first_word(value: str) -> str:
    output = []
    for ch in value:
        if ch.isalnum():
            output.append(ch.lower())
        elif output:
            break
    return "".join(output)


def homepage_host(value: str) -> str:
    text = value.strip().lower().rstrip(".")
    if not text:
        return ""
    without_scheme = text.rsplit("://", 1)[-1]
    without_auth = without_scheme.rsplit("@", 1)[-1]
    host_port = without_auth.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if host_port.startswith("["):
        return ""
    host = host_port.split(":", 1)[0].rstrip(".")
    if (
        len(host) <= 1
        or len(host) >= 254
        or "." not in host
        or "_" in host
        or " " in host
        or not all((ch.isascii() and ch.isalnum()) or ch in "-." for ch in host)
    ):
        return ""
    return host


def host_matches(host: str, suffix: str) -> bool:
    suffix = suffix.strip().rstrip(".").lower()
    return bool(suffix) and (host == suffix or host.endswith("." + suffix))


def same_logical_entry(matches) -> bool:
    names = {entry["name"].strip().lower() for entry in matches}
    return len(names) == 1


def main() -> int:
    failures = []
    if not CATALOG.is_file():
        print(f"missing generated catalog: {CATALOG}", file=sys.stderr)
        return 1
    if not RELATIONS_TSV.is_file():
        print(f"missing curated relation input: {RELATIONS_TSV}", file=sys.stderr)
        return 1

    conn = sqlite3.connect(f"file:{CATALOG}?mode=ro", uri=True)
    entries = [
        {"id": row[0], "kind": row[1], "name": row[2], "homepage": row[3] or ""}
        for row in conn.execute("SELECT id,kind,name,COALESCE(homepage_url,'') FROM entry ORDER BY id")
    ]
    by_id = {entry["id"]: entry for entry in entries}
    by_name = {}
    cloud_by_key = {}
    for entry in entries:
        by_name.setdefault(entry["name"].strip().lower(), []).append(entry)
        if entry["kind"] == "cloud_app":
            cloud_by_key.setdefault(relation_key(entry["name"]), []).append(entry)

    suffixes = {}
    for entry_id, value in conn.execute(
        "SELECT i.entry_id,i.value FROM identifier i JOIN entry e ON e.id=i.entry_id "
        "WHERE e.kind='cloud_app' AND i.id_type='domain_suffix'"
    ):
        suffixes.setdefault(entry_id, []).append(value)

    actual_uses = {
        (row[0], row[1])
        for row in conn.execute(
            "SELECT entry_id,related_entry_id FROM related WHERE relation='uses_domains'"
        )
    }
    hosted_rows = conn.execute(
        "SELECT COUNT(*) FROM related WHERE relation='hosted_by'"
    ).fetchone()[0]
    if hosted_rows != 3:
        failures.append(f"hosted_by row count is {hosted_rows}, expected the 3 legacy dnscache rows")

    for source_id, target_id in sorted(actual_uses):
        source = by_id.get(source_id)
        target = by_id.get(target_id)
        if source is None or target is None:
            failures.append(f"uses_domains row references missing entry id {source_id}->{target_id}")
            continue
        if source["kind"] != "process":
            failures.append(f"uses_domains source {source['name']} is {source['kind']}, not process")
        if target["kind"] != "cloud_app":
            failures.append(f"uses_domains target {target['name']} is {target['kind']}, not cloud_app")
        if source_id == target_id:
            failures.append(f"uses_domains self link for {source['name']}")
    duplicate_uses = conn.execute(
        "SELECT COUNT(*) FROM (SELECT entry_id,related_entry_id,relation,COUNT(*) c "
        "FROM related GROUP BY entry_id,related_entry_id,relation HAVING c>1)"
    ).fetchone()[0]
    if duplicate_uses:
        failures.append(f"{duplicate_uses} duplicate related-row keys")

    curated_rows = []
    with RELATIONS_TSV.open(newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle, delimiter="\t")
        header = next(reader, [])
        if header != ["entry_name", "relation", "related_entry_name"]:
            failures.append(f"core-related.tsv header is {header!r}")
        for line_number, row in enumerate(reader, 2):
            if len(row) != 3:
                failures.append(f"core-related.tsv line {line_number}: {len(row)} columns")
                continue
            curated_rows.append(tuple(value.strip().lower() for value in row))

    manual_uses = set()
    for source_name, relation, target_name in curated_rows:
        sources = by_name.get(source_name, [])
        targets = by_name.get(target_name, [])
        if not sources:
            failures.append(f"curated relation source missing in catalog: {source_name}")
        if not targets:
            failures.append(f"curated relation target missing in catalog: {target_name}")
        if relation == "uses_domains":
            for target in targets:
                if target["kind"] != "cloud_app":
                    failures.append(f"curated uses_domains target {target_name} is {target['kind']}")
            for source in sources:
                for target in targets:
                    manual_uses.add((source["id"], target["id"]))

    expected_automatic_rows = set()
    processes = sorted(
        (entry for entry in entries if entry["kind"] == "process"),
        key=lambda entry: (entry["name"].strip().lower(), entry["id"]),
    )
    for process in processes:
        exact_matches = cloud_by_key.get(relation_key(process["name"]), [])
        if len(exact_matches) > 1 and not same_logical_entry(exact_matches):
            continue
        if exact_matches:
            targets = exact_matches
        else:
            matches = cloud_by_key.get(first_word(process["name"]), [])
            if not matches or (len(matches) > 1 and not same_logical_entry(matches)):
                continue
            host = homepage_host(process["homepage"])
            if not host:
                continue
            candidate_suffixes = sorted(
                {suffix for target in matches for suffix in suffixes.get(target["id"], [])}
            )
            if not candidate_suffixes or not any(
                host_matches(host, suffix) for suffix in candidate_suffixes
            ):
                continue
            targets = matches
        for target in targets:
            expected_automatic_rows.add((process["id"], target["id"]))

    expected_automatic_rows -= manual_uses
    generated_actual = actual_uses - manual_uses
    missing_manual = manual_uses - actual_uses
    if missing_manual:
        failures.append(f"{len(missing_manual)} curated uses_pairs missing from catalog")
    if generated_actual != expected_automatic_rows:
        missing = expected_automatic_rows - generated_actual
        extra = generated_actual - expected_automatic_rows
        failures.append(
            "automatic uses_domains multiset differs from deterministic rule: "
            f"missing={len(missing)} extra={len(extra)}"
        )

    linked_process_names = {
        by_id[source_id]["name"]
        for source_id, _target_id in actual_uses
        if source_id in by_id
    }
    if len(linked_process_names) < 100:
        failures.append(f"only {len(linked_process_names)} process entries are linked, expected at least 100")

    conn.close()
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print(
        "CAT01 relations: "
        f"{len(actual_uses)} uses_domains rows across {len(linked_process_names)} process entries; "
        f"{len(expected_automatic_rows)} automatic rows expected; {hosted_rows} legacy hosted_by rows"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
