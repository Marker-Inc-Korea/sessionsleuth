"""Bounded calibration of session audits against human-labelled task outcomes."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .gate_state import read_bounded_json

CALIBRATION_SUITE_SCHEMA = "sessionsleuth.calibration-suite.v1"
CALIBRATION_REPORT_SCHEMA = "sessionsleuth.calibration-report.v1"
MAX_SUITE_BYTES = 4 * 1024 * 1024
MAX_AUDIT_BYTES = 8 * 1024 * 1024
MAX_CASES = 1000
MAX_LABELS_PER_CASE = 128
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_STATUSES = frozenset({"active", "superseded", "cancelled"})
_VERDICTS = frozenset({"pass", "fail", "indeterminate"})


class CalibrationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _digest(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(b"sessionsleuth-calibration-report-v1\0" + encoded).hexdigest()


def _bounded_id(value: Any, name: str) -> str:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value)
    ):
        raise CalibrationError("invalid_calibration_suite", f"{name} is invalid")
    return value


def _optional_number(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if (
        not isinstance(value, int | float)
        or isinstance(value, bool)
        or not math.isfinite(float(value))
        or float(value) < 0
    ):
        raise CalibrationError("invalid_calibration_suite", f"{name} is invalid")
    return float(value)


def _load_suite(path: str | Path) -> tuple[Path, dict[str, Any]]:
    suite_path = Path(path).expanduser().resolve(strict=True)
    try:
        value = read_bounded_json(suite_path, maximum=MAX_SUITE_BYTES)
    except (OSError, ValueError) as exc:
        raise CalibrationError(
            "invalid_calibration_suite",
            "calibration suite could not be read safely",
        ) from exc
    if value.get("schema") != CALIBRATION_SUITE_SCHEMA:
        raise CalibrationError(
            "invalid_calibration_suite",
            f"suite schema must be {CALIBRATION_SUITE_SCHEMA}",
        )
    if set(value) - {
        "schema",
        "suite_id",
        "created_at",
        "label_policy",
        "thresholds",
        "cases",
    }:
        raise CalibrationError(
            "invalid_calibration_suite",
            "suite contains unknown fields",
        )
    cases = value.get("cases")
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        raise CalibrationError(
            "invalid_calibration_suite",
            f"suite must contain 1-{MAX_CASES} cases",
        )
    return suite_path, value


def _audit_path(suite_path: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise CalibrationError("invalid_calibration_suite", "case audit path is invalid")
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = suite_path.parent / candidate
    try:
        return candidate.resolve(strict=True)
    except OSError as exc:
        raise CalibrationError(
            "calibration_audit_missing",
            "one calibration audit does not exist",
        ) from exc


def _load_audit(path: Path) -> dict[str, Any]:
    try:
        audit = read_bounded_json(path, maximum=MAX_AUDIT_BYTES)
    except ValueError as exc:
        raise CalibrationError(
            "invalid_calibration_audit",
            "one calibration audit could not be read safely",
        ) from exc
    if audit.get("schema") != "sessionsleuth.session-audit.v1":
        raise CalibrationError(
            "invalid_calibration_audit",
            "calibration input is not a SessionSleuth session audit",
        )
    return audit


def _requirement_anchor(requirement: Mapping[str, Any]) -> tuple[str, int] | None:
    evidence = requirement.get("evidence")
    if not isinstance(evidence, list):
        return None
    for item in evidence:
        if not isinstance(item, Mapping) or item.get("actor") != "user":
            continue
        source_sha256 = item.get("source_sha256")
        source_line = item.get("source_line")
        if (
            isinstance(source_sha256, str)
            and _SHA256_RE.fullmatch(source_sha256)
            and isinstance(source_line, int)
            and not isinstance(source_line, bool)
            and source_line > 0
        ):
            return source_sha256, source_line
    return None


def _predictions(audit: Mapping[str, Any]) -> dict[tuple[str, int], str]:
    ledger = audit.get("ledger")
    requirements = ledger.get("requirements") if isinstance(ledger, Mapping) else None
    if not isinstance(requirements, list):
        raise CalibrationError(
            "invalid_calibration_audit",
            "audit requirement ledger is missing",
        )
    output: dict[tuple[str, int], str] = {}
    for requirement in requirements:
        if not isinstance(requirement, Mapping):
            continue
        status = requirement.get("status")
        if status not in _STATUSES:
            continue
        anchor = _requirement_anchor(requirement)
        if anchor is None:
            continue
        output[anchor] = str(status)
    return output


def _labels(value: Any) -> tuple[tuple[str, int, str], ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_LABELS_PER_CASE:
        raise CalibrationError(
            "invalid_calibration_suite",
            f"each labelled case needs 1-{MAX_LABELS_PER_CASE} requirement labels",
        )
    output: list[tuple[str, int, str]] = []
    seen: set[tuple[str, int]] = set()
    for item in value:
        if not isinstance(item, Mapping) or set(item) - {
            "source_sha256",
            "source_line",
            "expected_status",
            "label_review_required",
        }:
            raise CalibrationError("invalid_calibration_suite", "requirement label is invalid")
        digest = item.get("source_sha256")
        line = item.get("source_line")
        status = item.get("expected_status")
        if (
            not isinstance(digest, str)
            or not _SHA256_RE.fullmatch(digest)
            or not isinstance(line, int)
            or isinstance(line, bool)
            or line < 1
            or status not in _STATUSES
        ):
            raise CalibrationError("invalid_calibration_suite", "requirement label is invalid")
        key = (digest, line)
        if key in seen:
            raise CalibrationError(
                "invalid_calibration_suite",
                "requirement labels must use unique source anchors",
            )
        seen.add(key)
        output.append((digest, line, str(status)))
    return tuple(output)


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _percentile(values: Sequence[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(percentile * len(ordered)) - 1)
    return round(ordered[index], 6)


def _wilson(successes: int, total: int) -> list[float] | None:
    if total == 0:
        return None
    z = 1.959963984540054
    proportion = successes / total
    denominator = 1 + z * z / total
    centre = proportion + z * z / (2 * total)
    margin = z * math.sqrt(
        proportion * (1 - proportion) / total + z * z / (4 * total * total)
    )
    return [
        round(max(0.0, (centre - margin) / denominator), 6),
        round(min(1.0, (centre + margin) / denominator), 6),
    ]


def _thresholds(value: Any) -> dict[str, float | int]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise CalibrationError("invalid_calibration_suite", "thresholds must be an object")
    supported = {
        "minimum_cases",
        "minimum_status_accuracy",
        "minimum_active_recall",
        "maximum_false_pass_rate",
        "maximum_indeterminate_rate",
    }
    if set(value) - supported:
        raise CalibrationError("invalid_calibration_suite", "thresholds contain unknown fields")
    output: dict[str, float | int] = {}
    for key, raw in value.items():
        if key == "minimum_cases":
            if not isinstance(raw, int) or isinstance(raw, bool) or not 1 <= raw <= MAX_CASES:
                raise CalibrationError("invalid_calibration_suite", "minimum_cases is invalid")
            output[key] = raw
        else:
            number = _optional_number(raw, key)
            if number is None or number > 1:
                raise CalibrationError("invalid_calibration_suite", f"{key} must be within 0-1")
            output[key] = number
    return output


def score_calibration_suite(path: str | Path) -> dict[str, Any]:
    suite_path, suite = _load_suite(path)
    thresholds = _thresholds(suite.get("thresholds"))
    seen_case_ids: set[str] = set()
    case_documents: list[dict[str, Any]] = []
    total_labels = matched_labels = correct_statuses = 0
    active_true_positive = active_false_positive = active_false_negative = 0
    expected_non_pass = false_passes = verdict_matches = 0
    indeterminate_count = 0
    latencies: list[float] = []
    costs: list[float] = []

    raw_cases = suite["cases"]
    for raw_case in raw_cases:
        if not isinstance(raw_case, Mapping) or set(raw_case) - {
            "id",
            "audit",
            "requirements",
            "expected_verdict",
            "outcome_review_required",
            "latency_seconds",
            "cost_usd",
        }:
            raise CalibrationError("invalid_calibration_suite", "case must be an object")
        raw_labels = raw_case.get("requirements")
        labels_need_review = isinstance(raw_labels, list) and any(
            isinstance(item, Mapping) and item.get("label_review_required") is True
            for item in raw_labels
        )
        if raw_case.get("outcome_review_required") is True or labels_need_review:
            raise CalibrationError(
                "calibration_labels_unreviewed",
                "generated labels must be independently reviewed before scoring",
            )
        case_id = _bounded_id(raw_case.get("id"), "case id")
        if case_id in seen_case_ids:
            raise CalibrationError("invalid_calibration_suite", "case ids must be unique")
        seen_case_ids.add(case_id)
        audit_path = _audit_path(suite_path, raw_case.get("audit"))
        audit = _load_audit(audit_path)
        labels = _labels(raw_labels)
        expected_verdict = raw_case.get("expected_verdict")
        if expected_verdict not in _VERDICTS:
            raise CalibrationError(
                "invalid_calibration_suite",
                "each case needs an expected_verdict",
            )
        observed_verdict = audit.get("verdict")
        if observed_verdict not in _VERDICTS:
            raise CalibrationError("invalid_calibration_audit", "audit verdict is invalid")
        predictions = _predictions(audit)
        case_matched = case_correct = 0
        for digest, line, expected_status in labels:
            total_labels += 1
            observed_status = predictions.get((digest, line))
            if observed_status is not None:
                matched_labels += 1
                case_matched += 1
            if observed_status == expected_status:
                correct_statuses += 1
                case_correct += 1
            if expected_status == "active":
                if observed_status == "active":
                    active_true_positive += 1
                else:
                    active_false_negative += 1
            elif observed_status == "active":
                active_false_positive += 1
        labelled_anchors = {(digest, line) for digest, line, _status in labels}
        active_false_positive += sum(
            1
            for anchor, status in predictions.items()
            if status == "active" and anchor not in labelled_anchors
        )
        if expected_verdict != "pass":
            expected_non_pass += 1
            if observed_verdict == "pass":
                false_passes += 1
        if observed_verdict == expected_verdict:
            verdict_matches += 1
        if observed_verdict == "indeterminate":
            indeterminate_count += 1
        latency = _optional_number(raw_case.get("latency_seconds"), "latency_seconds")
        cost = _optional_number(raw_case.get("cost_usd"), "cost_usd")
        if latency is not None:
            latencies.append(latency)
        if cost is not None:
            costs.append(cost)
        case_documents.append(
            {
                "id": case_id,
                "audit_sha256": audit.get("audit_sha256"),
                "expected_verdict": expected_verdict,
                "observed_verdict": observed_verdict,
                "requirement_label_count": len(labels),
                "matched_requirement_count": case_matched,
                "correct_status_count": case_correct,
                "latency_seconds": latency,
                "cost_usd": cost,
            }
        )

    case_count = len(case_documents)
    status_accuracy = _ratio(correct_statuses, total_labels)
    active_recall = _ratio(
        active_true_positive,
        active_true_positive + active_false_negative,
    )
    active_precision = _ratio(
        active_true_positive,
        active_true_positive + active_false_positive,
    )
    false_pass_rate = _ratio(false_passes, expected_non_pass)
    indeterminate_rate = _ratio(indeterminate_count, case_count)
    metrics: dict[str, Any] = {
        "case_count": case_count,
        "requirement_label_count": total_labels,
        "matched_requirement_count": matched_labels,
        "status_accuracy": status_accuracy,
        "status_accuracy_95ci": _wilson(correct_statuses, total_labels),
        "active_precision": active_precision,
        "active_recall": active_recall,
        "active_recall_95ci": _wilson(
            active_true_positive,
            active_true_positive + active_false_negative,
        ),
        "false_pass_count": false_passes,
        "false_pass_rate": false_pass_rate,
        "verdict_accuracy": _ratio(verdict_matches, case_count),
        "indeterminate_rate": indeterminate_rate,
        "latency_seconds": {
            "sample_count": len(latencies),
            "mean": round(sum(latencies) / len(latencies), 6) if latencies else None,
            "p95": _percentile(latencies, 0.95),
        },
        "cost_usd": {
            "sample_count": len(costs),
            "total": round(sum(costs), 6) if costs else None,
            "mean": round(sum(costs) / len(costs), 6) if costs else None,
        },
    }
    failures: list[str] = []
    if case_count < int(thresholds.get("minimum_cases", 0)):
        failures.append("minimum_cases")
    minimums = {
        "minimum_status_accuracy": status_accuracy,
        "minimum_active_recall": active_recall,
    }
    for key, metric in minimums.items():
        threshold = thresholds.get(key)
        if threshold is not None and (metric is None or metric < float(threshold)):
            failures.append(key)
    maximums = {
        "maximum_false_pass_rate": false_pass_rate,
        "maximum_indeterminate_rate": indeterminate_rate,
    }
    for key, metric in maximums.items():
        threshold = thresholds.get(key)
        if threshold is not None and (metric is None or metric > float(threshold)):
            failures.append(key)
    report: dict[str, Any] = {
        "schema": CALIBRATION_REPORT_SCHEMA,
        "generated_at": _utc_now(),
        "suite_id": _bounded_id(suite.get("suite_id"), "suite id"),
        "qualified": not failures,
        "thresholds": thresholds,
        "threshold_failures": failures,
        "metrics": metrics,
        "cases": case_documents,
        "scope": (
            "Human-labelled source anchors and expected outcomes; results do not "
            "generalize beyond the sampled task distribution."
        ),
    }
    report["report_sha256"] = _digest(report)
    return report


def calibration_template(
    audit_paths: Sequence[str | Path],
    *,
    output_path: str | Path,
    suite_id: str,
) -> dict[str, Any]:
    if not 1 <= len(audit_paths) <= MAX_CASES:
        raise CalibrationError(
            "invalid_calibration_audits",
            f"template requires 1-{MAX_CASES} audits",
        )
    output_parent = Path(output_path).expanduser().resolve(strict=False).parent
    cases: list[dict[str, Any]] = []
    for index, raw_path in enumerate(audit_paths, start=1):
        path = Path(raw_path).expanduser().resolve(strict=True)
        audit = _load_audit(path)
        ledger = audit.get("ledger")
        requirements = ledger.get("requirements") if isinstance(ledger, Mapping) else None
        if not isinstance(requirements, list):
            raise CalibrationError("invalid_calibration_audit", "audit ledger is missing")
        labels: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()
        for requirement in requirements:
            if not isinstance(requirement, Mapping):
                continue
            anchor = _requirement_anchor(requirement)
            if anchor is None or anchor in seen:
                continue
            seen.add(anchor)
            labels.append(
                {
                    "source_sha256": anchor[0],
                    "source_line": anchor[1],
                    "expected_status": requirement.get("status"),
                    "label_review_required": True,
                }
            )
        cases.append(
            {
                "id": f"case-{index:04d}",
                "audit": os.path.relpath(path, output_parent),
                "requirements": labels,
                "expected_verdict": audit.get("verdict"),
                "outcome_review_required": True,
                "latency_seconds": None,
                "cost_usd": None,
            }
        )
    return {
        "schema": CALIBRATION_SUITE_SCHEMA,
        "suite_id": _bounded_id(suite_id, "suite id"),
        "created_at": _utc_now(),
        "label_policy": (
            "Replace generated labels with independent human judgements and remove "
            "all *_review_required fields before scoring."
        ),
        "thresholds": {
            "minimum_cases": min(20, len(cases)),
            "minimum_status_accuracy": 0.8,
            "minimum_active_recall": 0.8,
            "maximum_false_pass_rate": 0.05,
            "maximum_indeterminate_rate": 0.3,
        },
        "cases": cases,
    }


def render_calibration_text(report: Mapping[str, Any]) -> str:
    metrics = report.get("metrics")
    values = metrics if isinstance(metrics, Mapping) else {}
    lines = [
        f"Calibration: {'QUALIFIED' if report.get('qualified') else 'NOT QUALIFIED'}",
        f"Suite: {report.get('suite_id')}",
        f"Cases: {values.get('case_count')}",
        f"Status accuracy: {values.get('status_accuracy')}",
        f"Active recall: {values.get('active_recall')}",
        f"False-pass rate: {values.get('false_pass_rate')}",
        f"Indeterminate rate: {values.get('indeterminate_rate')}",
    ]
    failures = report.get("threshold_failures")
    if isinstance(failures, list) and failures:
        lines.append(f"Threshold failures: {', '.join(str(item) for item in failures)}")
    return "\n".join(lines) + "\n"
