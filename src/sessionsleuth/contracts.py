"""Access to versioned JSON Schema contracts bundled with the package."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

_SCHEMA_FILES = {
    "agent-forensics-ontology": "agent-forensics-ontology-v1.schema.json",
    "agent-forensics-query": "agent-forensics-query-v1.schema.json",
    "calibration-report": "calibration-report-v1.schema.json",
    "calibration-suite": "calibration-suite-v1.schema.json",
    "ci-evidence": "ci-evidence-v1.schema.json",
    "ci-status": "ci-status-v1.schema.json",
    "ci-trust-policy": "ci-trust-policy-v1.schema.json",
    "ci-verification-receipt": "ci-verification-receipt-v1.schema.json",
    "comparison": "comparison-v1.schema.json",
    "compatibility": "compatibility-v1.schema.json",
    "completion-evidence-case": "completion-evidence-case-v1.schema.json",
    "completion-evidence-verification": "completion-evidence-verification-v1.schema.json",
    "dashboard": "dashboard-v1.schema.json",
    "delegation-goal": "delegation-goal-v1.schema.json",
    "delegation-inbox": "delegation-inbox-v1.schema.json",
    "delegation-review": "delegation-review-v1.schema.json",
    "doctor": "doctor-v1.schema.json",
    "event": "event-v1.schema.json",
    "gate-policy": "gate-policy-v1.schema.json",
    "gate-policy-audit": "gate-policy-audit-v1.schema.json",
    "gate-policy-replay": "gate-policy-replay-v1.schema.json",
    "gate-receipt": "gate-receipt-v1.schema.json",
    "permission-evidence": "permission-evidence-v1.schema.json",
    "report": "report-v1.schema.json",
    "requirement-proof-plan": "requirement-proof-plan-v1.schema.json",
    "requirement-proof-receipt": "requirement-proof-receipt-v1.schema.json",
    "requirement-proof-verification": "requirement-proof-verification-v1.schema.json",
    "session-audit": "session-audit-v1.schema.json",
    "verify-current": "verify-current-v1.schema.json",
}


def schema_names() -> tuple[str, ...]:
    return tuple(sorted(_SCHEMA_FILES))


def load_schema(name: str) -> dict[str, Any]:
    try:
        filename = _SCHEMA_FILES[name]
    except KeyError as exc:
        raise ValueError(f"unknown schema: {name}") from exc
    content = resources.files("sessionsleuth.schemas").joinpath(filename).read_text(encoding="utf-8")
    value = json.loads(content)
    if not isinstance(value, dict):
        raise ValueError(f"invalid bundled schema: {name}")
    return value


def render_schema(name: str) -> str:
    return json.dumps(load_schema(name), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
