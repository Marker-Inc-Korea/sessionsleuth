"""Evidence-preserving comparison without a misleading composite score."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from .integrity import verify_report
from .models import COMPARE_SCHEMA, JsonValue
from .parsers import parse_session
from .reporting import build_report
from .storage import StorageError, load_report, looks_like_report


class ComparisonError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def load_or_analyze(path: str | Path, *, key: bytes | None = None) -> dict[str, Any]:
    if looks_like_report(path):
        report = load_report(path)
        valid, issues = verify_report(report, key=key)
        if not valid:
            raise ComparisonError(
                "invalid_report_integrity",
                f"report integrity failed: {', '.join(issues)}",
            )
        return report
    try:
        return build_report(parse_session(path)).to_dict()
    except StorageError:
        raise


def _metrics(report: Mapping[str, Any]) -> Mapping[str, Any]:
    analysis = report.get("analysis")
    if not isinstance(analysis, Mapping):
        return {}
    metrics = analysis.get("metrics")
    return metrics if isinstance(metrics, Mapping) else {}


def _rules(report: Mapping[str, Any]) -> Counter[str]:
    match_counts = _metrics(report).get("rule_match_counts")
    if isinstance(match_counts, Mapping):
        return Counter(
            {
                str(rule_id): count
                for rule_id, count in match_counts.items()
                if isinstance(count, int)
                and not isinstance(count, bool)
                and count > 0
            }
        )
    findings = report.get("findings")
    if not isinstance(findings, list):
        return Counter()
    return Counter(
        str(item.get("rule_id"))
        for item in findings
        if isinstance(item, Mapping) and item.get("rule_id")
    )


def compare_reports(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    left_key: bytes | None = None,
    right_key: bytes | None = None,
) -> dict[str, JsonValue]:
    left_valid, left_issues = verify_report(left, key=left_key)
    right_valid, right_issues = verify_report(right, key=right_key)
    if not left_valid or not right_valid:
        issues = (*left_issues, *right_issues)
        raise ComparisonError("invalid_report_integrity", ", ".join(issues))
    left_metrics = _metrics(left)
    right_metrics = _metrics(right)
    metric_names = sorted(
        key
        for key in set(left_metrics) | set(right_metrics)
        if isinstance(left_metrics.get(key, 0), int)
        and not isinstance(left_metrics.get(key, 0), bool)
        and isinstance(right_metrics.get(key, 0), int)
        and not isinstance(right_metrics.get(key, 0), bool)
    )
    metric_delta = {
        key: int(right_metrics.get(key, 0)) - int(left_metrics.get(key, 0))
        for key in metric_names
    }
    left_rules = _rules(left)
    right_rules = _rules(right)
    left_integrity_value = left.get("integrity")
    right_integrity_value = right.get("integrity")
    left_integrity: Mapping[str, Any] = (
        left_integrity_value if isinstance(left_integrity_value, Mapping) else {}
    )
    right_integrity: Mapping[str, Any] = (
        right_integrity_value if isinstance(right_integrity_value, Mapping) else {}
    )
    return {
        "schema": COMPARE_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "left_report_sha256": left_integrity.get("report_body_sha256"),
        "right_report_sha256": right_integrity.get("report_body_sha256"),
        "metric_delta_right_minus_left": cast(JsonValue, metric_delta),
        "rules_added": cast(JsonValue, sorted(set(right_rules) - set(left_rules))),
        "rules_removed": cast(JsonValue, sorted(set(left_rules) - set(right_rules))),
        "rule_count_delta": cast(
            JsonValue,
            {
                key: right_rules[key] - left_rules[key]
                for key in sorted(set(left_rules) | set(right_rules))
            },
        ),
        "interpretation": "Deltas describe recorded evidence only; they are not a quality score or causal attribution.",
    }


def render_comparison_text(value: Mapping[str, Any]) -> str:
    lines = ["SessionSleuth comparison (right - left)", ""]
    delta = value.get("metric_delta_right_minus_left")
    if isinstance(delta, Mapping):
        for key, item in delta.items():
            number = int(item) if isinstance(item, int) else 0
            lines.append(f"{key}: {number:+d}")
    lines.append("")
    lines.append(f"Rules added: {', '.join(value.get('rules_added', [])) or 'none'}")
    lines.append(f"Rules removed: {', '.join(value.get('rules_removed', [])) or 'none'}")
    lines.append("")
    lines.append(str(value.get("interpretation", "")))
    return "\n".join(lines).rstrip() + "\n"
