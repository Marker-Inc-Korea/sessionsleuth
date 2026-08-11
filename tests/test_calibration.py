import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.calibration import (
    CalibrationError,
    calibration_template,
    score_calibration_suite,
)
from sessionsleuth.contracts import load_schema


def _audit(path: Path, *, source: str, verdict: str, status: str) -> Path:
    value = {
        "schema": "sessionsleuth.session-audit.v1",
        "audit_id": path.stem,
        "audit_sha256": "a" * 64,
        "verdict": verdict,
        "ledger": {
            "requirements": [
                {
                    "id": "R1",
                    "status": status,
                    "evidence": [
                        {
                            "actor": "user",
                            "source_sha256": source,
                            "source_line": 10,
                        }
                    ],
                }
            ]
        },
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_calibration_scores_false_passes_and_thresholds(tmp_path: Path) -> None:
    first_source = "1" * 64
    second_source = "2" * 64
    first = _audit(
        tmp_path / "first.json",
        source=first_source,
        verdict="pass",
        status="active",
    )
    second = _audit(
        tmp_path / "second.json",
        source=second_source,
        verdict="pass",
        status="active",
    )
    suite = {
        "schema": "sessionsleuth.calibration-suite.v1",
        "suite_id": "real-tasks-v1",
        "thresholds": {
            "minimum_cases": 2,
            "minimum_status_accuracy": 1.0,
            "minimum_active_recall": 1.0,
            "maximum_false_pass_rate": 0.0,
            "maximum_indeterminate_rate": 0.0,
        },
        "cases": [
            {
                "id": "case-1",
                "audit": str(first),
                "requirements": [
                    {
                        "source_sha256": first_source,
                        "source_line": 10,
                        "expected_status": "active",
                    }
                ],
                "expected_verdict": "pass",
                "latency_seconds": 10,
                "cost_usd": 0.2,
            },
            {
                "id": "case-2",
                "audit": str(second),
                "requirements": [
                    {
                        "source_sha256": second_source,
                        "source_line": 10,
                        "expected_status": "active",
                    }
                ],
                "expected_verdict": "fail",
                "latency_seconds": 20,
                "cost_usd": 0.3,
            },
        ],
    }
    suite_path = tmp_path / "suite.json"
    suite_path.write_text(json.dumps(suite), encoding="utf-8")

    report = score_calibration_suite(suite_path)

    assert report["qualified"] is False
    assert report["threshold_failures"] == ["maximum_false_pass_rate"]
    assert report["metrics"]["status_accuracy"] == 1.0
    assert report["metrics"]["false_pass_rate"] == 1.0
    assert report["metrics"]["latency_seconds"]["p95"] == 20.0
    assert report["metrics"]["cost_usd"]["total"] == 0.5
    Draft202012Validator(load_schema("calibration-report")).validate(report)


def test_calibration_template_requires_independent_label_review(tmp_path: Path) -> None:
    audit = _audit(
        tmp_path / "audit.json",
        source="3" * 64,
        verdict="pass",
        status="active",
    )
    suite_path = tmp_path / "template.json"
    template = calibration_template(
        [audit],
        output_path=suite_path,
        suite_id="template-v1",
    )
    Draft202012Validator(load_schema("calibration-suite")).validate(template)
    suite_path.write_text(json.dumps(template), encoding="utf-8")

    with pytest.raises(CalibrationError) as caught:
        score_calibration_suite(suite_path)

    assert caught.value.code == "calibration_labels_unreviewed"
