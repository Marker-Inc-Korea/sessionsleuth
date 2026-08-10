import json
from pathlib import Path

from sessionsleuth.parsers import parse_session
from sessionsleuth.reporting import (
    build_report,
    render_html,
    render_json,
    render_markdown,
)


def test_report_contract_is_raw_free_and_self_describing(claude_fixture: Path) -> None:
    report = build_report(parse_session(claude_fixture))
    value = report.to_dict()
    serialized = render_json(report)

    assert value["schema"] == "sessionsleuth.forensic-report.v1"
    assert value["analysis"]["model_used"] is False
    assert value["analysis"]["raw_content_stored"] is False
    assert "Implementation complete" not in serialized
    assert "/work/demo" not in serialized
    assert json.loads(serialized)["integrity"]["report_body_sha256"]


def test_derivative_reports_are_standalone_and_escaped(claude_fixture: Path) -> None:
    report = build_report(parse_session(claude_fixture))
    html = render_html(report)
    markdown = render_markdown(report)

    assert "Content-Security-Policy" in html
    assert "https://" not in html
    assert "<script" not in html
    assert "Evidence timeline" in html
    assert "# SessionSleuth Forensic Report" in markdown
    assert "## Evidence Timeline" in markdown
