#!/usr/bin/env python3
"""Read-only PF14 mechanical-move auditor.

Every moved function must still reconstruct byte-for-byte from the pre-split
HEAD copy of main.rs after the same rustfmt pass. The root-file comparison
applies exactly one reviewed, non-behavioral post-move repair: factoring the
inherited scorecard publication thread-local type and making its initializer
const so the workspace clippy gate passes. That repair is exact and textual;
any other root or module drift fails. This script performs the reconstruction
in a temporary directory and never writes to the repository.
"""
import difflib
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_BASELINE_SHA256 = "0f6d11912cd654a8d69ee752fd1356da8557b8bd9e937c33fb290943eab5c19e"
MODULE_RANGES = [
    ("feed_config", 144, 1051),
    ("tray_status", 1053, 1508),
    ("adblock_ui", 1509, 2001),
    ("background_workers", 2059, 2194),
    ("assistant_panel", 2648, 3889),
    ("startup_workers", 3890, 3994),
    ("notifications_reports", 12137, 12498),
    ("scorecard_panel", 12499, 13536),
    ("connections_view", 13537, 14482),
    ("security_feeds", 14483, 14852),
    ("network_graph_view", 14853, 16393),
    ("firewall_catalog", 16394, 17181),
    ("tray_popover", 17182, 17678),
    ("rendering", 17679, 19032),
    ("help_format", 19033, 19681),
    ("details_panel", 19682, 22369),
]
MODULES = [name for name, _, _ in MODULE_RANGES]
COMPARE_FILES = ["main", *MODULES]
POST_MOVE_STATIC_REPAIR_BEFORE = '''thread_local! {
    static SCORECARD_PUBLICATION_CONTEXT: RefCell<
        Option<(slint::Weak<AppWindow>, std::rc::Weak<RefCell<AppState>>)>,
    > = RefCell::new(None);
}
'''
POST_MOVE_STATIC_REPAIR_AFTER = '''type ScorecardPublicationContext =
    Option<(slint::Weak<AppWindow>, std::rc::Weak<RefCell<AppState>>)>;

thread_local! {
    static SCORECARD_PUBLICATION_CONTEXT: RefCell<ScorecardPublicationContext> =
        const { RefCell::new(None) };
}
'''


def fail(message: str) -> None:
    print(f"PF14 split audit FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def module_for(line_no: int):
    for name, start, end in MODULE_RANGES:
        if start <= line_no <= end:
            return name
    return None


def scan_fn_end(lines, start_idx):
    depth = 0
    started = False
    state = "normal"
    block_depth = 0
    raw_end = None
    i_line = start_idx
    while i_line < len(lines):
        line = lines[i_line]
        i = 0
        while i < len(line):
            if state == "block_comment":
                if line.startswith("/*", i):
                    block_depth += 1
                    i += 2
                    continue
                if line.startswith("*/", i):
                    block_depth -= 1
                    i += 2
                    if block_depth == 0:
                        state = "normal"
                    continue
                i += 1
                continue
            if state == "string":
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == '"':
                    state = "normal"
                i += 1
                continue
            if state == "char":
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == "'":
                    state = "normal"
                i += 1
                continue
            if state == "rawstring":
                if line.startswith(raw_end, i):
                    i += len(raw_end)
                    state = "normal"
                    continue
                i += 1
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                state = "block_comment"
                block_depth = 1
                i += 2
                continue
            raw = re.match(r'(?:br|rb|r)(#{0,255})"', line[i:])
            if raw:
                raw_end = '"' + raw.group(1)
                state = "rawstring"
                i += len(raw.group(0))
                continue
            if line.startswith('b"', i):
                state = "string"
                i += 2
                continue
            c = line[i]
            if c == '"':
                state = "string"
                i += 1
                continue
            if c == "'":
                j = i + 1
                escaped = False
                close = -1
                while j < min(len(line), i + 8):
                    cc = line[j]
                    if escaped:
                        escaped = False
                    elif cc == "\\":
                        escaped = True
                    elif cc == "'":
                        close = j
                        break
                    j += 1
                if close >= 0:
                    state = "char"
                i += 1
                continue
            if c == "{":
                depth += 1
                started = True
            elif c == "}":
                depth -= 1
            i += 1
        if started and depth == 0:
            return i_line
        i_line += 1
    raise RuntimeError(f"no end for function at line {start_idx + 1}")


def reconstruct(baseline_text: str, destination: Path) -> None:
    src = destination / "crates/snm-app/src"
    src.mkdir(parents=True)
    lines = baseline_text.splitlines()
    items = []
    for idx, line in enumerate(lines):
        if not re.match(r"^fn\s+[A-Za-z0-9_]+", line):
            continue
        line_no = idx + 1
        if line_no == 3995:
            continue
        module = module_for(line_no)
        if module is None:
            continue
        start = idx
        while start > 0:
            prev = lines[start - 1].strip()
            if prev and (prev.startswith("//") or prev.startswith("#[")):
                start -= 1
            else:
                break
        end = scan_fn_end(lines, idx)
        items.append((start, end, idx, module))
    items.sort()
    if len(items) != 323:
        fail(f"baseline reconstruction found {len(items)} movable functions, expected 323")
    for pos, item in enumerate(items):
        if pos and item[0] <= items[pos - 1][1]:
            fail(f"baseline reconstruction has overlapping spans near line {item[0] + 1}")

    modules = {name: [] for name in MODULES}
    for start, end, fn_idx, module in items:
        chunk = lines[start : end + 1]
        fn_offset = fn_idx - start
        chunk[fn_offset] = "pub(crate) " + chunk[fn_offset]
        modules[module].append("\n".join(chunk))
    for name, chunks in modules.items():
        (src / f"{name}.rs").write_text("use crate::*;\n\n" + "\n\n".join(chunks) + "\n", encoding="utf-8")

    remove = [False] * len(lines)
    for start, end, _, _ in items:
        for idx in range(start, end + 1):
            remove[idx] = True
    remaining = [line for idx, line in enumerate(lines) if not remove[idx]]
    collapsed = []
    blank_run = 0
    for line in remaining:
        if line.strip():
            blank_run = 0
            collapsed.append(line)
        else:
            blank_run += 1
            if blank_run <= 1:
                collapsed.append(line)
    while collapsed and not collapsed[0].strip():
        collapsed.pop(0)
    while collapsed and not collapsed[-1].strip():
        collapsed.pop()
    text = "\n".join(collapsed) + "\n"
    mod_block = "".join(f"mod {name};\n" for name in MODULES)
    use_block = "".join(f"use {name}::*;\n" for name in MODULES)
    needle = '#[cfg(target_os = "linux")]\nmod tray_x11;\n'
    if needle not in text:
        fail("baseline reconstruction could not find the tray_x11 module declaration")
    text = text.replace(needle, needle + mod_block + use_block, 1)
    if text.count(POST_MOVE_STATIC_REPAIR_BEFORE) != 1:
        fail("baseline reconstruction does not contain exactly one scorecard publication thread-local")
    text = text.replace(POST_MOVE_STATIC_REPAIR_BEFORE, POST_MOVE_STATIC_REPAIR_AFTER, 1)
    (src / "main.rs").write_text(text, encoding="utf-8")

    for name in COMPARE_FILES:
        result = subprocess.run(
            ["rustfmt", "--edition", "2024", "--config", "skip_children=true", str(src / f"{name}.rs")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if result.returncode != 0:
            fail(f"rustfmt failed on reconstructed {name}.rs: {result.stderr.strip()}")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    baseline = subprocess.run(
        ["git", "show", "HEAD:crates/snm-app/src/main.rs"],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if baseline.returncode != 0:
        fail("git show HEAD:crates/snm-app/src/main.rs failed; the pre-split baseline is unavailable")
    baseline_bytes = baseline.stdout
    digest = hashlib.sha256(baseline_bytes).hexdigest()
    if digest != EXPECTED_BASELINE_SHA256:
        fail(
            "HEAD main.rs is not the exact PF14 pre-split baseline "
            f"(sha256 {digest}, expected {EXPECTED_BASELINE_SHA256}); this row-specific audit is not applicable"
        )
    baseline_text = baseline_bytes.decode("utf-8")
    with tempfile.TemporaryDirectory(prefix="pf14-split-audit-") as temp:
        temp_path = Path(temp)
        reconstruct(baseline_text, temp_path)
        mismatches = []
        for name in COMPARE_FILES:
            expected = (temp_path / f"crates/snm-app/src/{name}.rs").read_text(encoding="utf-8")
            actual_path = root / f"crates/snm-app/src/{name}.rs"
            if not actual_path.is_file():
                mismatches.append((name, "missing"))
                continue
            actual = actual_path.read_text(encoding="utf-8")
            if actual != expected:
                diff = "".join(
                    list(
                        difflib.unified_diff(
                            expected.splitlines(keepends=True),
                            actual.splitlines(keepends=True),
                            fromfile=f"reconstructed/{name}.rs",
                            tofile=f"current/{name}.rs",
                        )
                    )[:80]
                )
                mismatches.append((name, diff))
        if mismatches:
            for name, diff in mismatches[:3]:
                print(f"--- mismatch in {name}.rs ---", file=sys.stderr)
                print(diff, file=sys.stderr)
            fail(
                f"{len(mismatches)} reconstructed file(s) differ; the result is not the mechanical move "
                "plus exactly the approved static repair"
            )

    print("PF14 split audit PASS: all 16 modules reconstruct byte-for-byte from the pre-split baseline")
    print(
        "PF14 split audit PASS: main.rs matches the reconstruction plus exactly the reviewed "
        "SCORECARD_PUBLICATION_CONTEXT clippy repair"
    )
    print("PF14 split audit PASS: moved payload is 323 free functions; only module placement, rustfmt, and pub(crate) visibility differ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
