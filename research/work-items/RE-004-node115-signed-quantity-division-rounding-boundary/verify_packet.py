#!/usr/bin/env python3
"""Offline verifier for the RE-004 node #115 signed-quantity division packet."""

import argparse
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
WORK_ITEM = "RE-004-node115-signed-quantity-division-rounding-boundary"
PACKET_FILES = [
    "MANIFEST.sha256",
    "README.md",
    "cases.json",
    "census.json",
    "checks.txt",
    "plan.json",
    "records.json",
    "verify_packet.py",
]
HASHED_FILES = [p for p in PACKET_FILES if p != "MANIFEST.sha256"]
SOURCE_REL_PATHS = [
    "AGENTS.md",
    "CONTRIBUTING.md",
    "docs/COMPONENTS.md",
    "docs/PROGRESS.md",
    "docs/SCOPE.md",
    "docs/TASKS.md",
    "research/STATUS.md",
]
KEYWORD_TOKENS = [
    "boundary",
    "decimal",
    "divide",
    "division",
    "error",
    "fixed",
    "i128",
    "i64",
    "minimal",
    "overflow",
    "qty",
    "qtys",
    "quotient",
    "remainder",
    "round",
    "rounding",
    "scale",
    "signed",
    "truncated",
    "u64",
    "width",
]
GAP_TOKENS = [
    "boundary",
    "divide",
    "division",
    "fixed",
    "i128",
    "overflow",
    "quotient",
    "remainder",
    "rounding",
    "truncated",
    "width",
]
ANCHOR_IDS = [
    "RE-004-i3908-qtys-finite-clamp-scale",
    "RE-004-node115-qty-aggregate-ratio",
    "RE-004-node115-wire-qty-decimal-string",
    "RE-004-node115-u128-binary64",
    "RE-004-node115-book-ratio-size",
    "RE-004-node115-five-digit-floor",
]
REQUIRED_CASE_CATEGORIES = [
    "boundary",
    "division",
    "overflow",
    "rounding",
    "scale",
    "sign",
    "width",
    "zero",
]


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(path.read_bytes())


def sha256_text(text):
    return sha256_bytes(text.encode("utf-8"))


def read_lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def build_census(repo_root):
    repo = Path(repo_root).resolve()
    source_hashes = {}
    digest_files = []
    for rel in SOURCE_REL_PATHS:
        p = repo / rel
        text = p.read_text(encoding="utf-8")
        source_hashes[rel] = {
            "sha256": sha256_file(p),
            "size": p.stat().st_size,
            "lines": len(text.splitlines()),
        }
        if TARGET_SHA256 in text:
            digest_files.append(rel)

    question_digest_files = []
    qdir = repo / "research" / "questions"
    if qdir.is_dir():
        for p in sorted(qdir.glob("*.json")):
            if TARGET_SHA256 in p.read_text(encoding="utf-8"):
                rel = str(p.relative_to(repo))
                question_digest_files.append(
                    {"path": rel, "sha256": sha256_file(p)}
                )

    tasks = read_lines(repo / "docs" / "TASKS.md")
    tasks_rows = []
    for i, line in enumerate(tasks, 1):
        if "| RE-004 |" in line:
            tasks_rows.append(
                {"line": i, "line_sha256": sha256_text(line), "text": line}
            )

    components = read_lines(repo / "docs" / "COMPONENTS.md")
    comp_start = None
    comp_end = None
    for i, line in enumerate(components, 1):
        if line == '<a id="assets"></a>':
            comp_start = i
        elif comp_start is not None and i > comp_start and line.startswith('<a id="'):
            comp_end = i - 1
            break
    if comp_start is None or comp_end is None:
        raise ValueError("assets component section not found")
    comp_lines = components[comp_start - 1 : comp_end]
    comp_paths = []
    observed_diag = None
    first_task = None
    for line in comp_lines:
        if line.startswith("- Implementation paths:"):
            comp_paths = re.findall(r"`([^`]+)`", line)
        if line.startswith("- Observed diagnostic paths:"):
            m = re.search(r"(\d+)", line)
            if m:
                observed_diag = int(m.group(1))
        if line.startswith("- First task:"):
            first_task = line[len("- First task:") :].strip()
    comp_section_text = "\n".join(comp_lines)

    progress = read_lines(repo / "docs" / "PROGRESS.md")
    id_counts = collections.Counter()
    re4_lines = []
    for i, line in enumerate(progress, 1):
        m = re.search(r"\.\./research/work-items/(RE-004[^/)]+)/", line)
        if m:
            id_counts[m.group(1)] += 1
            re4_lines.append((i, line))

    keyword_line_counts = {}
    for tok in KEYWORD_TOKENS:
        keyword_line_counts[tok] = sum(
            1 for _, line in re4_lines if tok in line.lower()
        )

    gap_id_counts = {}
    for tok in GAP_TOKENS:
        gap_id_counts[tok] = sorted(
            item_id for item_id in id_counts if tok in item_id.lower()
        )

    anchors = {}
    for item_id in ANCHOR_IDS:
        rows = []
        needle = "work-items/%s/" % item_id
        for i, line in enumerate(progress, 1):
            if needle in line:
                rows.append(
                    {
                        "line": i,
                        "line_sha256": sha256_text(line),
                        "text": line,
                    }
                )
        anchors[item_id] = {"row_count": len(rows), "rows": rows}

    return {
        "schema": "cairn-hyperliquid-re004-census-v1",
        "work_item": WORK_ITEM,
        "target": {
            "release": 115,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
            "platform": "linux-x86-64",
        },
        "source_files": source_hashes,
        "files_containing_target_sha256": sorted(digest_files),
        "question_files_containing_target_sha256": question_digest_files,
        "tasks_re004_rows": tasks_rows,
        "components_assets": {
            "start_line": comp_start,
            "end_line": comp_end,
            "section_sha256": sha256_text(comp_section_text),
            "implementation_paths": comp_paths,
            "implementation_paths_count": len(comp_paths),
            "observed_diagnostic_paths": observed_diag,
            "first_task": first_task,
        },
        "progress_re004": {
            "row_count": len(re4_lines),
            "unique_work_item_ids": len(id_counts),
            "unique_work_item_ids_sorted": sorted(id_counts),
            "keyword_line_counts": keyword_line_counts,
            "zero_keyword_tokens": sorted(
                tok for tok, count in keyword_line_counts.items() if count == 0
            ),
            "gap_token_work_item_ids": gap_id_counts,
            "selected_existing_anchors": anchors,
        },
    }


def check_manifest(packet_dir, failures):
    manifest = packet_dir / "MANIFEST.sha256"
    if not manifest.is_file():
        failures.append("missing MANIFEST.sha256")
        return []
    entries = []
    seen = set()
    for lineno, line in enumerate(read_lines(manifest), 1):
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not m:
            failures.append("malformed manifest line %d" % lineno)
            continue
        digest, name = m.groups()
        if name in seen:
            failures.append("duplicate manifest entry: %s" % name)
        seen.add(name)
        p = packet_dir / name
        if not p.is_file():
            failures.append("manifest file missing: %s" % name)
        elif sha256_file(p) != digest:
            failures.append("manifest digest mismatch: %s" % name)
        entries.append(name)
    if sorted(seen) != sorted(HASHED_FILES):
        failures.append(
            "manifest file set mismatch: expected %s got %s"
            % (sorted(HASHED_FILES), sorted(seen))
        )
    return entries


def check_payload(packet_dir, failures):
    try:
        plan = json.loads((packet_dir / "plan.json").read_text(encoding="utf-8"))
        records = json.loads((packet_dir / "records.json").read_text(encoding="utf-8"))
        census = json.loads((packet_dir / "census.json").read_text(encoding="utf-8"))
        cases = json.loads((packet_dir / "cases.json").read_text(encoding="utf-8"))
    except Exception as exc:
        failures.append("invalid JSON payload: %r" % (exc,))
        return
    target = plan.get("target", {})
    if target.get("sha256") != TARGET_SHA256 or target.get("size") != TARGET_SIZE:
        failures.append("plan target identity mismatch")
    if plan.get("work_item") != WORK_ITEM:
        failures.append("plan work_item mismatch")
    if plan.get("task") != "RE-004":
        failures.append("plan task mismatch")
    if plan.get("no_production_keys") is not True:
        failures.append("plan must forbid production keys")
    phases = plan.get("phases", [])
    if not phases:
        failures.append("plan has no phases")
    phase_status = {}
    for phase in phases:
        status = phase.get("status")
        phase_status[phase.get("id")] = status
        if status not in ("complete", "blocked", "not-run"):
            failures.append("unexpected phase status: %r" % (status,))
        if status == "complete" and phase.get("requires_target_bytes"):
            failures.append("target-byte phase marked complete without bytes")
    if phase_status.get("phase0") != "complete":
        failures.append("phase0 must be complete")
    if phase_status.get("phase0-target-availability") != "blocked":
        failures.append("phase0-target-availability must be blocked")
    if phase_status.get("phase1") != "not-run":
        failures.append("phase1 must be not-run")
    if phase_status.get("phase2") != "not-run":
        failures.append("phase2 must be not-run")
    if plan.get("target_execution") != "not-run":
        failures.append("target_execution must be not-run")
    if plan.get("target_bytes_read") is not False:
        failures.append("plan target_bytes_read must be false")
    if plan.get("network") != "not-run":
        failures.append("network must be not-run")
    auth = plan.get("authorization", {})
    for key in (
        "captured_target_execution",
        "live_network",
        "signing_chain_money",
    ):
        if not str(auth.get(key, "")).startswith(("not-run", "none")):
            failures.append("authorization %s must be not-run/none" % key)
    if not str(auth.get("issue_pr_comments_reviews_merge_deploy", "")).startswith("none"):
        failures.append("authorization issue/comment/merge boundary must be none")
    for key in (
        "target_executed",
        "target_bytes_read",
        "network_used",
        "signing_or_chain_action",
        "issue_pr_comment_review_merge_deploy",
    ):
        if records.get(key) is not False:
            failures.append("records %s must be false" % key)
    if records.get("work_item") != WORK_ITEM:
        failures.append("records work_item mismatch")
    if records.get("artifact_availability", {}).get("status") != "blocked":
        failures.append("records artifact availability must be blocked")
    if census.get("work_item") != WORK_ITEM:
        failures.append("census work_item mismatch")
    ctarget = census.get("target", {})
    if ctarget.get("sha256") != TARGET_SHA256 or ctarget.get("size") != TARGET_SIZE:
        failures.append("census target identity mismatch")
    if TARGET_SHA256 not in (packet_dir / "README.md").read_text(encoding="utf-8"):
        failures.append("README missing target sha256")
    if TARGET_SHA256 not in (packet_dir / "checks.txt").read_text(encoding="utf-8"):
        failures.append("checks.txt missing target sha256")

    if cases.get("work_item") != WORK_ITEM:
        failures.append("cases work_item mismatch")
    if cases.get("no_production_keys") is not True:
        failures.append("cases must forbid production keys")
    case_rows = cases.get("cases", [])
    if len(case_rows) < 15:
        failures.append("cases must freeze at least 15 boundary cases")
    seen_ids = set()
    seen_categories = set()
    for case in case_rows:
        cid = case.get("id")
        if not cid or cid in seen_ids:
            failures.append("duplicate or missing case id: %r" % (cid,))
        seen_ids.add(cid)
        if case.get("expected") != "not-run":
            failures.append("case %s expected must be not-run" % cid)
        if case.get("width") != "pending-phase1":
            failures.append("case %s width must be pending-phase1" % cid)
        if case.get("rounding_mode") != "pending-phase1":
            failures.append("case %s rounding_mode must be pending-phase1" % cid)
        seen_categories.add(case.get("category"))
    for cat in REQUIRED_CASE_CATEGORIES:
        if cat not in seen_categories:
            failures.append("cases missing category: %s" % cat)
    if cases.get("production_keys_used") is not False:
        failures.append("cases production_keys_used must be false")

    for p in sorted(packet_dir.iterdir()):
        if not p.is_file():
            continue
        data = p.read_bytes()
        if b"\x00" in data:
            failures.append("NUL byte in text packet file: %s" % p.name)
        if b"\x7fELF" in data:
            failures.append("ELF-like bytes in packet file: %s" % p.name)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--packet-dir", default=str(Path(__file__).resolve().parent))
    ap.add_argument("--repo", help="repository root for census reproduction")
    ap.add_argument(
        "--emit-census",
        help="write census JSON for --repo to this path and exit",
    )
    args = ap.parse_args(argv)
    packet_dir = Path(args.packet_dir).resolve()
    if args.emit_census:
        if not args.repo:
            print("--emit-census requires --repo", file=sys.stderr)
            return 2
        census = build_census(args.repo)
        Path(args.emit_census).write_text(
            json.dumps(census, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(
            "wrote %s sha256=%s"
            % (args.emit_census, sha256_file(Path(args.emit_census)))
        )
        return 0

    failures = []
    manifest_entries = check_manifest(packet_dir, failures)
    check_payload(packet_dir, failures)
    if args.repo:
        try:
            expected = build_census(args.repo)
            actual = json.loads(
                (packet_dir / "census.json").read_text(encoding="utf-8")
            )
            if expected != actual:
                failures.append("census.json does not match docs in --repo")
        except Exception as exc:
            failures.append("census reproduction error: %r" % (exc,))
    summary = {
        "ok": not failures,
        "packet_dir": str(packet_dir),
        "manifest_entries": len(manifest_entries),
        "repo_census_checked": bool(args.repo),
        "failures": failures,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
