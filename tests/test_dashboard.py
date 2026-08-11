import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator

from sessionsleuth.contracts import load_schema
from sessionsleuth.dashboard import build_dashboard, render_dashboard_html
from sessionsleuth.delegation import create_goal


def test_dashboard_aggregates_multiple_workspace_inboxes(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    state = tmp_path / "state"
    first.mkdir()
    second.mkdir()
    create_goal(first, objective="first task", state_root=state)
    create_goal(second, objective="second task", state_root=state)

    dashboard = build_dashboard([first, second], state_root=state)

    assert dashboard["workspace_count"] == 2
    assert dashboard["counts"]["pending"] == 2
    assert all("path" not in project for project in dashboard["projects"])
    Draft202012Validator(load_schema("dashboard")).validate(dashboard)
    html = render_dashboard_html(dashboard)
    assert "SessionSleuth dashboard" in html
    assert "2 projects" in html
    payload = re.search(
        r'<script type="application/json" id="sessionsleuth-data">(.*?)</script>',
        html,
    )
    assert payload is not None
    assert json.loads(payload.group(1))["workspace_count"] == 2
