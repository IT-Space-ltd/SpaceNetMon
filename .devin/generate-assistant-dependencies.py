#!/usr/bin/env python3
"""Generate target-aware dependency/license documentation from cargo metadata.

This generator uses resolved normal dependencies only. It does not compile code
and does not treat development or build-only crates as shipped runtime closure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / "docs/assistant-dependencies.md"

TARGETS = {
    "linux-x86_64": {
        "triple": "x86_64-unknown-linux-gnu",
        "label": "Linux x86_64",
        "cfg": {
            "triple": "x86_64-unknown-linux-gnu",
            "target_os": "linux",
            "target_family": "unix",
            "target_arch": "x86_64",
            "target_env": "gnu",
            "target_vendor": "unknown",
            "target_endian": "little",
            "target_pointer_width": "64",
            "target_abi": "",
            "unix": True,
            "windows": False,
        },
    },
    "windows-x86_64": {
        "triple": "x86_64-pc-windows-msvc",
        "label": "Windows x86_64",
        "cfg": {
            "triple": "x86_64-pc-windows-msvc",
            "target_os": "windows",
            "target_family": "windows",
            "target_arch": "x86_64",
            "target_env": "msvc",
            "target_vendor": "pc",
            "target_endian": "little",
            "target_pointer_width": "64",
            "target_abi": "",
            "unix": False,
            "windows": True,
        },
    },
    "macos-x86_64": {
        "triple": "x86_64-apple-darwin",
        "label": "macOS Intel",
        "cfg": {
            "triple": "x86_64-apple-darwin",
            "target_os": "macos",
            "target_family": "unix",
            "target_arch": "x86_64",
            "target_env": "",
            "target_vendor": "apple",
            "target_endian": "little",
            "target_pointer_width": "64",
            "target_abi": "",
            "unix": True,
            "windows": False,
        },
    },
    "macos-aarch64": {
        "triple": "aarch64-apple-darwin",
        "label": "macOS Apple Silicon",
        "cfg": {
            "triple": "aarch64-apple-darwin",
            "target_os": "macos",
            "target_family": "unix",
            "target_arch": "aarch64",
            "target_env": "",
            "target_vendor": "apple",
            "target_endian": "little",
            "target_pointer_width": "64",
            "target_abi": "",
            "unix": True,
            "windows": False,
        },
    },
    "freebsd-x86_64": {
        "triple": "x86_64-unknown-freebsd",
        "label": "FreeBSD x86_64",
        "cfg": {
            "triple": "x86_64-unknown-freebsd",
            "target_os": "freebsd",
            "target_family": "unix",
            "target_arch": "x86_64",
            "target_env": "",
            "target_vendor": "unknown",
            "target_endian": "little",
            "target_pointer_width": "64",
            "target_abi": "",
            "unix": True,
            "windows": False,
        },
    },
}

TARGET_ORDER = list(TARGETS)
TARGET_KEY = {
    "linux-x86_64": "L",
    "windows-x86_64": "W",
    "macos-x86_64": "mac-x64",
    "macos-aarch64": "mac-arm",
    "freebsd-x86_64": "F",
}

PERMISSIVE = {
    "0BSD",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "MIT-0",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
}
SLINT_LICENSE = "GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0"
FORBIDDEN_MODEL_PACKAGES = (
    "candle",
    "tokenizers",
    "snm-ai",
    "assistant-engine",
    "hf-hub",
    "ort",
    "tch",
)


class CfgParser:
    def __init__(self, text: str, target: dict):
        self.tokens = re.findall(r'[A-Za-z0-9_]+|"(?:[^"\\]|\\.)*"|[(),=]', text)
        self.pos = 0
        self.target = target

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self, expected: str | None = None) -> str:
        if self.pos >= len(self.tokens):
            raise ValueError("unexpected end of cfg")
        token = self.tokens[self.pos]
        if expected is not None and token != expected:
            raise ValueError(f"expected {expected}, got {token}")
        self.pos += 1
        return token

    def parse(self):
        if self.take() != "cfg":
            raise ValueError("target does not start with cfg")
        self.take("(")
        value = self.expr()
        self.take(")")
        if self.pos != len(self.tokens):
            raise ValueError("trailing cfg tokens")
        return bool(value)

    def expr(self):
        token = self.take()
        if token in {"all", "any"}:
            self.take("(")
            values = []
            if self.peek() != ")":
                while True:
                    values.append(self.expr())
                    if self.peek() != ",":
                        break
                    self.take(",")
            self.take(")")
            return all(values) if token == "all" else any(values)
        if token == "not":
            self.take("(")
            value = self.expr()
            self.take(")")
            return not value
        if self.peek() == "=":
            self.take("=")
            raw = self.take()
            if not raw.startswith('"'):
                raise ValueError("cfg value is not a string")
            expected = bytes(raw[1:-1], "utf-8").decode("unicode_escape")
            if token == "target_feature":
                return False
            if token == "target_has_atomic":
                return expected in {"8", "16", "32", "64", "ptr"}
            return self.target.get(token) == expected
        return bool(self.target.get(token, False))


def cfg_matches(expression: str | None, target: dict) -> bool:
    if expression is None:
        return True
    if not expression.startswith("cfg("):
        return expression == target["triple"]
    return CfgParser(expression, target).parse()


def license_tokens(expression: str) -> set[str]:
    # Cargo metadata mostly uses SPDX operators, with a few historical '/'
    # separators. Treat separators as operators for documentation classification;
    # the exact expression remains visible in the table.
    cleaned = re.sub(r"\b(WITH|AND|OR)\b", " ", expression, flags=re.I)
    cleaned = cleaned.replace("/", " ").replace("(", " ").replace(")", " ")
    return {token for token in cleaned.split() if token and token != "LLVM-exception"}


def classify_license(package: dict) -> str:
    expression = package.get("license") or ""
    if expression == SLINT_LICENSE:
        return "Slint choice exception"
    if expression == "MPL-2.0" and package["name"] == "option-ext":
        return "MPL file-copyleft exception"
    tokens = license_tokens(expression)
    if tokens and tokens <= PERMISSIVE:
        return "permissive"
    if re.search(r"\bOR\b|/", expression, flags=re.I) and tokens & PERMISSIVE:
        return "permissive choice"
    if not expression:
        return "unknown"
    return "review required"


def source_label(package: dict) -> str:
    manifest_path = package.get("manifest_path", "")
    if package.get("source") is None:
        if "/vendor/" in manifest_path:
            return "vendored path"
        return "workspace path"
    if package["source"].startswith("registry+"):
        return "crates.io"
    return package["source"]


def load_metadata(path: Path) -> dict:
    metadata = json.loads(path.read_text(encoding="utf-8"))
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root_candidates = [p["id"] for p in metadata["packages"] if p["name"] == "snm-app"]
    if len(root_candidates) != 1:
        raise ValueError("expected exactly one snm-app package")
    return {"metadata": metadata, "packages": packages, "nodes": nodes, "root": root_candidates[0]}


def traverse(root: str, nodes: dict, target: dict) -> set[str]:
    seen = {root}
    stack = [root]
    while stack:
        current = stack.pop()
        for dep in nodes[current].get("deps", []):
            include = False
            for dep_kind in dep.get("dep_kinds", []):
                if dep_kind.get("kind") in (None, "normal") and cfg_matches(
                    dep_kind.get("target"), target
                ):
                    include = True
                    break
            if include and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                stack.append(dep["pkg"])
    return seen


def direct_dependencies(root: str, packages: dict, nodes: dict, target: dict) -> list[str]:
    package = packages[root]
    resolved_edges = nodes[root].get("deps", [])
    resolved_names = {
        dep["name"].replace("_", "-")
        for dep in resolved_edges
        if any(
            dep_kind.get("kind") in (None, "normal")
            and cfg_matches(dep_kind.get("target"), target)
            for dep_kind in dep.get("dep_kinds", [])
        )
    }
    names = []
    for dep in package.get("dependencies", []):
        if dep.get("kind") not in (None, "normal"):
            continue
        if not cfg_matches(dep.get("target"), target):
            continue
        name = dep["name"]
        if name.replace("_", "-") in resolved_names:
            names.append(name)
    return sorted(set(names), key=str.lower)


def generate(metadata_path: Path) -> str:
    state = load_metadata(metadata_path)
    packages = state["packages"]
    nodes = state["nodes"]
    root = state["root"]

    target_closures = {}
    target_direct = {}
    for target_id, target_info in TARGETS.items():
        closure = traverse(root, nodes, target_info["cfg"])
        target_closures[target_id] = closure
        target_direct[target_id] = direct_dependencies(root, packages, nodes, target_info["cfg"])

    union = set().union(*target_closures.values())
    forbidden = sorted(
        package_key(packages[pkg_id])
        for pkg_id in union
        if packages[pkg_id]["name"].lower().startswith(FORBIDDEN_MODEL_PACKAGES)
    )
    if forbidden:
        raise ValueError("forbidden model/runtime packages in closure: " + ", ".join(forbidden))

    lock_hash = hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest()
    workspace_hash = hashlib.sha256((ROOT / "Cargo.toml").read_bytes()).hexdigest()
    app_manifest_hash = hashlib.sha256((ROOT / "crates/snm-app/Cargo.toml").read_bytes()).hexdigest()

    lines = [
        "# Assistant dependency and license inventory",
        "",
        "<!-- Generated by `.devin/generate-assistant-dependencies.py`; do not edit manually. -->",
        "",
        "This document records the resolved Cargo dependency closure for the `snm-app` package that contains the deterministic Assistant. It is generated from `cargo metadata --locked --offline` and covers normal runtime/build-linked package dependencies activated for each listed target. Development-only test crates and Cargo build dependencies are not counted as shipped runtime closure. License metadata is reproduced as declared by upstream manifests; this is an engineering inventory, not legal advice.",
        "",
        "The closure is intentionally shared with the rest of the local desktop application because the Assistant is an in-process deterministic reviewer, not a separate helper or model runtime. There is no Assistant-specific network service, inference package, tokenizer crate, tensor-runtime crate, assistant-engine/model-helper package, model download artifact, or AI helper process. `sha2` remains only for deterministic local keys/digests and is not a machine-learning dependency.",
        "",
        "## Input digests",
        "",
        "| Input | SHA-256 |",
        "|---|---|",
        f"| `Cargo.lock` | `{lock_hash}` |",
        f"| workspace `Cargo.toml` | `{workspace_hash}` |",
        f"| `crates/snm-app/Cargo.toml` | `{app_manifest_hash}` |",
        "",
        "## Target closure summary",
        "",
        "| Target | Triple | Normal dependency packages (including workspace root) | Direct `snm-app` dependencies |",
        "|---|---|---:|---:|",
    ]
    for target_id in TARGET_ORDER:
        info = TARGETS[target_id]
        lines.append(
            f"| {info['label']} | `{info['triple']}` | {len(target_closures[target_id])} | {len(target_direct[target_id])} |"
        )

    lines.extend(
        [
            "",
            "Platform-specific entries are resolved from Cargo target cfg expressions. Counts are exact for the stated target triples and feature state in the current lockfile; they are not claims that the application was runtime-tested on every listed platform.",
            "",
            "## License posture",
            "",
            "- Workspace and vendored project packages are MIT-licensed unless their package metadata says otherwise.",
            "- Most registry dependencies are MIT, Apache-2.0, BSD, ISC, Zlib, CC0, Unlicense, Unicode-3.0, BSL-1.0, CDLA-Permissive-2.0, or a permissive choice among compatible options.",
            "- Thirteen Slint UI packages use the triple choice `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`. The repository currently records this as a deliberate cargo-deny exception. The owner requirement to choose and document either the GPL or royalty-free Slint distribution route remains unresolved in product documentation; this inventory must not be read as having made that legal choice.",
            "- `option-ext` 0.2.0 is the one MPL-2.0 file-level copyleft exception, transitive through `dirs`, and is used unmodified.",
            "- `cargo deny` remains the enforcement gate in `deny.toml`; this generated document is evidence and explanation, not a replacement for that gate.",
            "",
            "## Direct `snm-app` dependencies",
            "",
            "| Dependency | Linux x86_64 | Windows x86_64 | macOS Intel | macOS Apple Silicon | FreeBSD x86_64 |",
            "|---|:---:|:---:|:---:|:---:|:---:|",
        ]
    )
    all_direct = sorted(set().union(*(set(target_direct[t]) for t in TARGET_ORDER)), key=str.lower)
    for dep in all_direct:
        marks = ["yes" if dep in target_direct[t] else "—" for t in TARGET_ORDER]
        lines.append(f"| `{dep}` | " + " | ".join(marks) + " |")

    lines.extend(
        [
            "",
            "## Complete resolved normal-dependency inventory",
            "",
            "Target columns use L = Linux x86_64, W = Windows x86_64, mac-x64 = macOS Intel, mac-arm = macOS Apple Silicon, and F = FreeBSD x86_64.",
            "",
            "| Package | Version | License expression | Classification | Source | Targets |",
            "|---|---|---|---|---|---|",
        ]
    )

    rows = []
    for pkg_id in union:
        package = packages[pkg_id]
        targets = [
            TARGET_KEY[target_id]
            for target_id in TARGET_ORDER
            if pkg_id in target_closures[target_id]
        ]
        rows.append(
            (
                package["name"],
                package["version"],
                package.get("license") or package.get("license_file") or "—",
                classify_license(package),
                source_label(package),
                ", ".join(targets),
            )
        )
    rows.sort(key=lambda row: (row[0].lower(), row[1]))
    for name, version, license_expression, classification, source, targets in rows:
        lines.append(
            f"| `{name}` | `{version}` | `{license_expression}` | {classification} | {source} | {targets} |"
        )

    unexpected = sorted(
        f"{row[0]} {row[1]} ({row[2]})"
        for row in rows
        if row[3] in {"unknown", "review required"}
    )
    if unexpected:
        raise ValueError("unclassified dependency licenses: " + ", ".join(unexpected))

    lines.extend(
        [
            "",
            "## Assistant-specific exclusions",
            "",
            "The generated closure contains none of the removed model-path packages or artifacts: no tensor-runtime, tokenizer, assistant-engine/model-helper, Hugging Face hub client, ONNX-runtime, or PyTorch binding package. The only remaining uses of the words language model/FLAN/model download in current user-facing documentation are negative removal/history statements or clearly archived evaluation evidence under `docs/archive/`; they are not active runtime documentation.",
            "",
            "## Interpretation limits",
            "",
            "- This is static dependency evidence, not a statement that every dependency is linked into every final stripped binary or that every target was runtime-tested.",
            "- Feature unification is the workspace feature state represented by the locked metadata invocation used to generate this document.",
            "- Dependency licenses can impose notice/preservation obligations even when classified permissive. Upstream license texts and package notices must be retained where required.",
        ]
    )
    return "\n".join(lines) + "\n"


def package_key(package: dict) -> str:
    return f"{package['name']} {package['version']}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata-json", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=REPORT_PATH)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        content = generate(args.metadata_json)
    except Exception as error:
        print(f"assistant-dependencies: generation failed: {error}", file=sys.stderr)
        return 1
    if args.check:
        if not args.output.is_file():
            print(f"assistant-dependencies: missing {args.output}", file=sys.stderr)
            return 1
        if args.output.read_text(encoding="utf-8") != content:
            print(f"assistant-dependencies: {args.output} is stale; regenerate it", file=sys.stderr)
            return 1
        print("assistant-dependencies: report is current")
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8")
    print(f"assistant-dependencies: wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
