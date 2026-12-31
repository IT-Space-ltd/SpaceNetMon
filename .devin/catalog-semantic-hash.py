#!/usr/bin/env python3
"""Snapshot and compare order-independent semantic catalog content hashes.

The SQLite builder may assign numeric entry ids in a different order across runs.
This helper therefore keys entries by their complete owner-entry content and sorts
all child rows before hashing. Cell encoding preserves SQL NULL versus empty text
and the SQLite storage class. It intentionally excludes build_date, the embedded
sha256 row, the SQLite file bytes, and catalog_version because those are artifact
metadata rather than input catalog content. Schema version and all catalog rows are
part of the semantic fingerprint.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATABASES = (
    "crates/snm-app/assets/catalog.sqlite",
    "crates/snm-app/assets/catalog-ccbysa.sqlite",
)
ENTRY_COLUMNS = (
    "kind",
    "platform",
    "name",
    "display_name",
    "summary",
    "description",
    "publisher",
    "category",
    "homepage_url",
    "os_versions",
    "default_startup",
    "recommendation",
    "source_id",
    "source_url",
    "source_version",
    "licence",
    "attribution",
    "icon",
)
SNAPSHOT_FORMAT = 4


def canonical_cell(value):
    """Return a sortable JSON-compatible cell preserving NULL and storage type."""
    if value is None:
        return (0, "")
    if isinstance(value, int):
        return (1, str(value))
    if isinstance(value, float):
        return (2, repr(value))
    if isinstance(value, bytes):
        return (4, value.hex())
    return (3, str(value))


def rows_as_tuples(rows):
    return tuple(tuple(canonical_cell(value) for value in row) for row in rows)


def canonical_database(path: Path) -> dict:
    if not path.is_file():
        raise RuntimeError(f"{path} is missing")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        entry_rows = list(
            conn.execute(
                "SELECT id,"
                + ",".join(ENTRY_COLUMNS)
                + " FROM entry ORDER BY id"
            )
        )
        entries = {}
        for row in entry_rows:
            entry_id = row[0]
            entries[entry_id] = tuple(canonical_cell(value) for value in row[1:])

        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        children = defaultdict(lambda: defaultdict(list))
        for entry_id, id_type, value, protocol, platform in conn.execute(
            "SELECT entry_id,id_type,value,protocol,platform FROM identifier"
        ):
            children[entry_id]["identifiers"].append(
                (canonical_cell(id_type), canonical_cell(value), canonical_cell(protocol), canonical_cell(platform))
            )
        for entry_id, related_entry_id, relation in conn.execute(
            "SELECT entry_id,related_entry_id,relation FROM related"
        ):
            related_key = entries.get(related_entry_id)
            if related_key is None:
                raise RuntimeError(f"{path}: related row references missing entry {related_entry_id}")
            children[entry_id]["related"].append((related_key, canonical_cell(relation)))
        if 'entry_expected_domains' in tables:
            for entry_id, domain, purpose, source_type, source_ref in conn.execute(
                "SELECT entry_id,domain_suffix,purpose,source_type,source_ref FROM entry_expected_domains"
            ):
                children[entry_id]["expected_domains"].append(
                    (canonical_cell(domain), canonical_cell(purpose), canonical_cell(source_type), canonical_cell(source_ref))
                )
        if 'entry_location_hints' in tables:
            for entry_id, os_name, folder, source_type, source_ref in conn.execute(
                "SELECT entry_id,os,install_folder,source_type,source_ref FROM entry_location_hints"
            ):
                children[entry_id]["location_hints"].append(
                    (canonical_cell(os_name), canonical_cell(folder), canonical_cell(source_type), canonical_cell(source_ref))
                )
        if 'entry_profile' in tables:
            for row in conn.execute(
                "SELECT entry_id,if_blocked,if_blocked_source_type,if_blocked_source_ref,"
                "background_class,background_class_source_type,background_class_source_ref,"
                "dual_use,dual_use_source_type,dual_use_source_ref FROM entry_profile"
            ):
                entry_id = row[0]
                children[entry_id]["profile"].append(tuple(canonical_cell(value) for value in row[1:]))

        domain_tags = rows_as_tuples(
            conn.execute(
                "SELECT domain_suffix,purpose,source_type,source_ref FROM domain_purpose_tags"
            )
        ) if 'domain_purpose_tags' in tables else ()
        port_metadata = rows_as_tuples(
            conn.execute(
                "SELECT port,protocols,purpose,cleartext,usually_internal,note,source_type,source_ref "
                "FROM port_metadata ORDER BY port"
            )
        ) if 'port_metadata' in tables else ()
        publisher_profiles = rows_as_tuples(
            conn.execute(
                "SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref "
                "FROM publisher_profile ORDER BY publisher_key"
            )
        ) if 'publisher_profile' in tables else ()
        metadata = dict(conn.execute("SELECT key,value FROM meta"))

        records = []
        for entry_id, entry_key in entries.items():
            grouped = children[entry_id]
            identifiers = tuple(sorted(grouped["identifiers"]))
            related = tuple(sorted(grouped["related"]))
            expected_domains = tuple(sorted(grouped["expected_domains"]))
            location_hints = tuple(sorted(grouped["location_hints"]))
            profile_rows = tuple(sorted(grouped["profile"]))
            if len(profile_rows) > 1:
                raise RuntimeError(f"{path}: entry {entry_id} has multiple profile rows")
            records.append(
                (
                    entry_key,
                    identifiers,
                    related,
                    expected_domains,
                    location_hints,
                    profile_rows[0] if profile_rows else (),
                )
            )
        records.sort()

        semantic_payload = {
            "schema_version": metadata.get("schema_version", ""),
            "entries": records,
            "domain_purpose_tags": sorted(domain_tags),
        }
        if "port_metadata" in tables:
            semantic_payload["port_metadata"] = sorted(port_metadata)
        if "publisher_profile" in tables:
            semantic_payload["publisher_profile"] = sorted(publisher_profiles)
        encoded = json.dumps(
            semantic_payload,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        file_bytes = path.read_bytes()
        return {
            "path": str(path.relative_to(ROOT)),
            "schema_version": metadata.get("schema_version", ""),
            "catalog_version": metadata.get("catalog_version", ""),
            "embedded_sha256": metadata.get("sha256", ""),
            "semantic_sha256": hashlib.sha256(encoded).hexdigest(),
            "entry_count": len(entries),
            "identifier_count": sum(len(record[1]) for record in records),
            "related_count": sum(len(record[2]) for record in records),
            "expected_domain_count": sum(len(record[3]) for record in records),
            "location_hint_count": sum(len(record[4]) for record in records),
            "profile_count": sum(1 for record in records if record[5]),
            "domain_tag_count": len(domain_tags),
            "port_metadata_count": len(port_metadata),
            "publisher_profile_count": len(publisher_profiles),
            "file_size": len(file_bytes),
            "file_sha256": hashlib.sha256(file_bytes).hexdigest(),
        }
    finally:
        conn.close()


def inspect_catalogs() -> dict:
    return {
        "format": SNAPSHOT_FORMAT,
        "databases": [canonical_database(ROOT / relative) for relative in DATABASES],
    }


def print_summary(data: dict, prefix: str) -> None:
    for item in data["databases"]:
        print(
            f"{prefix}: {item['path']} semantic_sha256={item['semantic_sha256']} "
            f"entries={item['entry_count']} identifiers={item['identifier_count']} "
            f"related={item['related_count']} additive={item['expected_domain_count']}/"
            f"{item['location_hint_count']}/{item['profile_count']}/{item['domain_tag_count']}/"
            f"{item['port_metadata_count']}/{item['publisher_profile_count']} schema={item['schema_version']} catalog_version={item['catalog_version']} "
            f"file_size={item['file_size']} file_sha256={item['file_sha256']}"
        )


def snapshot(directory: Path) -> int:
    data = inspect_catalogs()
    directory.mkdir(parents=True, exist_ok=True)
    output = directory / "semantic-snapshot.json"
    output.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print_summary(data, "catalog-semantic snapshot")
    print(f"catalog-semantic snapshot written: {output}")
    return 0


def compare(directory: Path) -> int:
    input_path = directory / "semantic-snapshot.json"
    if not input_path.is_file():
        print(f"catalog-semantic compare: FAIL missing snapshot {input_path}", file=sys.stderr)
        return 1
    before = json.loads(input_path.read_text(encoding="utf-8"))
    after = inspect_catalogs()
    if before.get("format") != SNAPSHOT_FORMAT:
        print("catalog-semantic compare: FAIL unsupported snapshot format", file=sys.stderr)
        return 1

    failures = []
    before_by_path = {item["path"]: item for item in before.get("databases", [])}
    after_by_path = {item["path"]: item for item in after["databases"]}
    if set(before_by_path) != set(after_by_path):
        failures.append(f"database path set changed: {sorted(before_by_path)!r} vs {sorted(after_by_path)!r}")

    print_summary(after, "catalog-semantic after")
    for path in sorted(set(before_by_path) & set(after_by_path)):
        old = before_by_path[path]
        new = after_by_path[path]
        count_keys = (
            "schema_version",
            "entry_count",
            "identifier_count",
            "related_count",
            "expected_domain_count",
            "location_hint_count",
            "profile_count",
            "domain_tag_count",
            "port_metadata_count",
            "publisher_profile_count",
        )
        for key in count_keys:
            if old[key] != new[key]:
                failures.append(f"{path}: {key} changed from {old[key]!r} to {new[key]!r}")
        if old["semantic_sha256"] != new["semantic_sha256"]:
            failures.append(
                f"{path}: semantic content hash changed from {old['semantic_sha256']} to {new['semantic_sha256']}"
            )
        byte_state = "same" if old["file_sha256"] == new["file_sha256"] and old["file_size"] == new["file_size"] else "different"
        embedded_state = "same" if old["embedded_sha256"] == new["embedded_sha256"] else "different"
        semantic_state = "match" if old["semantic_sha256"] == new["semantic_sha256"] else "different"
        print(
            f"catalog-semantic compare: {path} semantic={semantic_state} file_bytes={byte_state} "
            f"embedded_checksum={embedded_state} size_before={old['file_size']} size_after={new['file_size']}"
        )

    if failures:
        for failure in failures:
            print(f"catalog-semantic compare: FAIL {failure}", file=sys.stderr)
        return 1
    print("catalog-semantic compare: PASS complete semantic row multisets are unchanged")
    print(
        "catalog-semantic compare: note byte-for-byte builder reproducibility is reported above but is not required because numeric row ids/insertion order are artifact layout details"
    )
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "print":
        print_summary(inspect_catalogs(), "catalog-semantic current")
        return 0
    if len(argv) == 3 and argv[1] == "snapshot":
        return snapshot(Path(argv[2]))
    if len(argv) == 3 and argv[1] == "compare":
        return compare(Path(argv[2]))
    print(
        "usage: catalog-semantic-hash.py print | snapshot <directory> | compare <directory>",
        file=sys.stderr,
    )
    return 64


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
