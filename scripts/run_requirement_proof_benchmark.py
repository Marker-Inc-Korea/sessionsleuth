#!/usr/bin/env python3
"""Run the public deterministic Requirement-to-Proof smoke cohort."""

from __future__ import annotations

import argparse
import json
import tempfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from sessionsleuth.requirement_proof import build_proof_plan, verify_proof_plan

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SUITE = ROOT / "benchmarks" / "requirement_proof_v1.json"


def _load_suite(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(value, dict)
        or value.get("schema") != "sessionsleuth.requirement-proof-benchmark.v1"
        or not isinstance(value.get("cases"), list)
        or not value["cases"]
    ):
        raise ValueError("benchmark suite is invalid")
    return value


def _write_files(workspace: Path, files: Any) -> None:
    if not isinstance(files, Mapping) or len(files) > 128:
        raise ValueError("benchmark files are invalid")
    for raw_path, content in files.items():
        if not isinstance(raw_path, str) or not isinstance(content, str):
            raise ValueError("benchmark file entry is invalid")
        path = PurePosixPath(raw_path)
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise ValueError("benchmark file path is unsafe")
        target = workspace.joinpath(*path.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def run_suite(path: Path = DEFAULT_SUITE) -> dict[str, Any]:
    suite = _load_suite(path)
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="sessionsleuth-benchmark-") as temporary:
        root = Path(temporary)
        for index, case in enumerate(suite["cases"], start=1):
            if not isinstance(case, Mapping):
                raise ValueError("benchmark case is invalid")
            workspace = root / f"case-{index}"
            workspace.mkdir()
            _write_files(workspace, case.get("files"))
            requirements = case.get("requirements")
            if not isinstance(requirements, list):
                raise ValueError("benchmark requirements are invalid")
            plan = build_proof_plan(requirements, workspace=workspace)
            receipt = verify_proof_plan(plan, workspace=workspace)
            expected = case.get("expected_verdict")
            actual = receipt["verdict"]
            results.append(
                {
                    "id": case.get("id"),
                    "expected": expected,
                    "actual": actual,
                    "matched": actual == expected,
                }
            )
    matched = sum(1 for item in results if item["matched"])
    return {
        "schema": "sessionsleuth.requirement-proof-benchmark-result.v1",
        "suite_id": suite.get("suite_id"),
        "scope": suite.get("scope"),
        "results": results,
        "summary": {
            "matched": matched,
            "total": len(results),
            "passed": matched == len(results),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", type=Path, default=DEFAULT_SUITE)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = run_suite(args.suite)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print("Requirement Proof benchmark (deterministic smoke cohort)")
        for item in result["results"]:
            state = "PASS" if item["matched"] else "MISMATCH"
            print(f"[{state}] {item['id']}: expected={item['expected']} actual={item['actual']}")
        summary = result["summary"]
        print(f"Matched: {summary['matched']}/{summary['total']}")
        print("Scope: deterministic proof regression, not LLM accuracy")
    return 0 if result["summary"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
