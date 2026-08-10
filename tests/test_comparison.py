import json
from pathlib import Path

from sessionsleuth.comparison import compare_reports
from sessionsleuth.parsers import parse_session
from sessionsleuth.reporting import build_report


def test_comparison_reports_evidence_deltas_without_score(
    claude_fixture: Path, codex_fixture: Path
) -> None:
    left = build_report(parse_session(claude_fixture)).to_dict()
    right = build_report(parse_session(codex_fixture)).to_dict()

    comparison = compare_reports(left, right)

    assert comparison["schema"] == "sessionsleuth.comparison.v1"
    assert comparison["metric_delta_right_minus_left"]["tool_errors"] == -1
    assert "REL002" in comparison["rules_removed"]
    assert "score" not in comparison


def test_signed_reports_can_be_compared_with_their_keys(
    claude_fixture: Path, codex_fixture: Path
) -> None:
    left_key = b"l" * 32
    right_key = b"r" * 32
    left = build_report(parse_session(claude_fixture), hmac_key=left_key).to_dict()
    right = build_report(parse_session(codex_fixture), hmac_key=right_key).to_dict()

    comparison = compare_reports(
        left,
        right,
        left_key=left_key,
        right_key=right_key,
    )

    assert comparison["schema"] == "sessionsleuth.comparison.v1"


def test_comparison_uses_full_rule_counts_beyond_display_cap(tmp_path: Path) -> None:
    reports = []
    for name, count in (("left", 25), ("right", 30)):
        source = tmp_path / f"{name}.jsonl"
        rows = [
            {
                "type": "assistant",
                "sessionId": name,
                "cwd": "/work/repo",
                "message": {
                    "content": [
                        {
                            "type": "tool_use",
                            "id": f"delete-{index}",
                            "name": "Bash",
                            "input": {"command": f"rm -rf ./generated-{index}"},
                        }
                    ]
                },
            }
            for index in range(count)
        ]
        source.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        reports.append(build_report(parse_session(source)).to_dict())

    comparison = compare_reports(*reports)

    assert comparison["rule_count_delta"]["SEC002"] == 5
    assert "SEC002" not in comparison["rules_added"]
    assert "SEC002" not in comparison["rules_removed"]
