"""Bounded compatibility sampling for evolving agent JSONL formats."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Literal, cast

from .acquisition import AcquisitionError
from .discovery import discover_sessions
from .parsers import ParserError, parse_session
from .privacy import safe_preview

COMPATIBILITY_SCHEMA = "sessionsleuth.compatibility.v1"


class CompatibilityError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def assess_compatibility(
    *,
    agent: Literal["auto", "claude-code", "codex"] = "auto",
    sample_count: int = 5,
    minimum_coverage: float = 0.8,
    fail_on_partial: bool = False,
) -> dict[str, Any]:
    if not 1 <= sample_count <= 20:
        raise CompatibilityError("invalid_sample_count", "sample_count must be within 1-20")
    if not 0 <= minimum_coverage <= 1:
        raise CompatibilityError(
            "invalid_minimum_coverage",
            "minimum_coverage must be within 0-1",
        )
    candidates = discover_sessions(agent=agent)
    agents = (
        ("claude-code", "codex")
        if agent == "auto"
        else (agent,)
    )
    sections: list[dict[str, Any]] = []
    overall_fail = False
    for agent_name in agents:
        selected = [item for item in candidates if item.agent == agent_name][
            :sample_count
        ]
        samples: list[dict[str, Any]] = []
        unsupported: Counter[str] = Counter()
        coverages: list[float] = []
        parse_failures = 0
        partial_count = 0
        for candidate in selected:
            try:
                trace = parse_session(
                    candidate.path,
                    agent=cast(Literal["claude-code", "codex"], agent_name),
                    purpose="requirements",
                )
                coverage = (
                    trace.recognized_records / trace.valid_source_records
                    if trace.valid_source_records
                    else 1.0
                )
                coverages.append(coverage)
                unsupported.update(trace.unsupported_record_types)
                if trace.completeness == "partial":
                    partial_count += 1
                samples.append(
                    {
                        "source_name": safe_preview(candidate.path.name, limit=160),
                        "source_sha256": trace.source_sha256,
                        "coverage": round(coverage, 6),
                        "completeness": trace.completeness,
                        "unsupported_record_count": sum(
                            trace.unsupported_record_types.values()
                        ),
                        "warning_count": len(trace.warnings),
                        "error_code": None,
                    }
                )
            except (AcquisitionError, ParserError, OSError) as exc:
                parse_failures += 1
                samples.append(
                    {
                        "source_name": safe_preview(candidate.path.name, limit=160),
                        "source_sha256": None,
                        "coverage": None,
                        "completeness": "unavailable",
                        "unsupported_record_count": None,
                        "warning_count": None,
                        "error_code": getattr(exc, "code", type(exc).__name__),
                    }
                )
        minimum_observed = min(coverages) if coverages else None
        status = (
            "fail"
            if not selected
            or parse_failures
            or minimum_observed is None
            or minimum_observed < minimum_coverage
            or (fail_on_partial and partial_count)
            else "pass"
        )
        overall_fail = overall_fail or status == "fail"
        sections.append(
            {
                "agent": agent_name,
                "status": status,
                "sample_count": len(selected),
                "parsed_count": len(coverages),
                "parse_failure_count": parse_failures,
                "partial_count": partial_count,
                "coverage": {
                    "minimum": round(minimum_observed, 6)
                    if minimum_observed is not None
                    else None,
                    "mean": round(sum(coverages) / len(coverages), 6)
                    if coverages
                    else None,
                },
                "unsupported_record_types": dict(sorted(unsupported.items())),
                "samples": samples,
            }
        )
    return {
        "schema": COMPATIBILITY_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "fail" if overall_fail else "pass",
        "minimum_coverage": minimum_coverage,
        "fail_on_partial": fail_on_partial,
        "agents": sections,
    }


def render_compatibility_text(value: Mapping[str, Any]) -> str:
    lines = [
        f"Session format compatibility: {str(value.get('status', 'unknown')).upper()}",
        f"Minimum coverage: {value.get('minimum_coverage')}",
    ]
    agents = value.get("agents")
    if isinstance(agents, list):
        for item in agents:
            if not isinstance(item, Mapping):
                continue
            coverage = item.get("coverage")
            values = coverage if isinstance(coverage, Mapping) else {}
            lines.append(
                "[{status}] {agent}: parsed={parsed}/{samples}, min={minimum}, "
                "mean={mean}, partial={partial}, failures={failures}".format(
                    status=str(item.get("status", "unknown")).upper(),
                    agent=item.get("agent"),
                    parsed=item.get("parsed_count"),
                    samples=item.get("sample_count"),
                    minimum=values.get("minimum"),
                    mean=values.get("mean"),
                    partial=item.get("partial_count"),
                    failures=item.get("parse_failure_count"),
                )
            )
    return "\n".join(lines) + "\n"
