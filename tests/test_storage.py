from pathlib import Path

import pytest

from sessionsleuth.parsers import parse_session
from sessionsleuth.reporting import build_report
from sessionsleuth.storage import StorageError, load_report, write_report_bundle


def test_bundle_is_private_and_no_overwrite(tmp_path: Path, claude_fixture: Path) -> None:
    report = build_report(parse_session(claude_fixture))
    output = tmp_path / "case"

    write_report_bundle(output, report)

    assert sorted(path.name for path in output.iterdir()) == [
        "report.html",
        "report.json",
        "report.md",
    ]
    assert output.stat().st_mode & 0o077 == 0
    assert all(path.stat().st_mode & 0o077 == 0 for path in output.iterdir())
    assert load_report(output / "report.json")["schema"].endswith("report.v1")
    with pytest.raises(StorageError) as error:
        write_report_bundle(output, report)
    assert error.value.code == "output_exists"


def test_report_loader_rejects_duplicate_keys(tmp_path: Path) -> None:
    report = tmp_path / "duplicate.json"
    report.write_text(
        '{"schema":"sessionsleuth.forensic-report.v1",'
        '"schema":"sessionsleuth.forensic-report.v1"}',
        encoding="utf-8",
    )

    with pytest.raises(StorageError) as error:
        load_report(report)

    assert error.value.code == "invalid_report"
