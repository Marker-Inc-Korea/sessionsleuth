from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator

from sessionsleuth.comparison import compare_reports
from sessionsleuth.contracts import load_schema, schema_names
from sessionsleuth.parsers import parse_session
from sessionsleuth.reporting import build_report


def test_bundled_schemas_have_stable_names() -> None:
    assert schema_names() == (
        "agent-forensics-ontology",
        "agent-forensics-query",
        "calibration-report",
        "calibration-suite",
        "ci-evidence",
        "ci-status",
        "ci-trust-policy",
        "ci-verification-receipt",
        "comparison",
        "compatibility",
        "completion-evidence-case",
        "completion-evidence-verification",
        "dashboard",
        "delegation-goal",
        "delegation-inbox",
        "delegation-review",
        "doctor",
        "event",
        "gate-policy",
        "gate-policy-audit",
        "gate-policy-replay",
        "gate-receipt",
        "permission-evidence",
        "report",
        "requirement-proof-plan",
        "requirement-proof-receipt",
        "requirement-proof-verification",
        "session-audit",
        "verify-current",
    )
    for name in schema_names():
        schema = load_schema(name)
        Draft202012Validator.check_schema(schema)
        assert schema["$id"].startswith("urn:sessionsleuth:schema:")


def test_report_and_events_match_bundled_contract(
    claude_fixture: Path,
) -> None:
    report = build_report(parse_session(claude_fixture)).to_dict()
    event_schema = load_schema("event")
    for event in report["session"]["events"]:
        Draft202012Validator(event_schema).validate(event)

    report_schema = deepcopy(load_schema("report"))
    report_schema["properties"]["session"]["properties"]["events"]["items"] = event_schema
    Draft202012Validator(report_schema).validate(report)


def test_comparison_matches_bundled_contract(
    claude_fixture: Path, codex_fixture: Path
) -> None:
    left = build_report(parse_session(claude_fixture)).to_dict()
    right = build_report(parse_session(codex_fixture)).to_dict()
    comparison = compare_reports(left, right)

    Draft202012Validator(load_schema("comparison")).validate(comparison)
