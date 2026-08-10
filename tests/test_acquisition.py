import json
from pathlib import Path

import pytest

from sessionsleuth.acquisition import AcquisitionError, acquire_jsonl


def test_acquisition_hashes_without_retaining_raw_lines(claude_fixture: Path) -> None:
    acquired = acquire_jsonl(claude_fixture)

    assert acquired.complete
    assert len(acquired.records) == 6
    assert len(acquired.source_sha256) == 64
    assert not hasattr(acquired.records[0], "raw")


def test_malformed_line_marks_partial(tmp_path: Path) -> None:
    source = tmp_path / "partial.jsonl"
    source.write_text('{"type":"ok"}\nnot-json\n', encoding="utf-8")

    acquired = acquire_jsonl(source)

    assert not acquired.complete
    assert [warning.code for warning in acquired.warnings] == ["invalid_json"]
    assert len(acquired.records) == 1


def test_symlink_input_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target.jsonl"
    target.write_text(json.dumps({"type": "event"}) + "\n", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)

    with pytest.raises(AcquisitionError, match="symlink") as error:
        acquire_jsonl(link)

    assert error.value.code == "source_symlink"


def test_file_and_record_limits_are_enforced(tmp_path: Path) -> None:
    source = tmp_path / "large.jsonl"
    source.write_text('{"value":"abcdefgh"}\n', encoding="utf-8")

    with pytest.raises(AcquisitionError) as error:
        acquire_jsonl(source, max_file_bytes=4)
    assert error.value.code == "source_too_large"

    acquired = acquire_jsonl(source, max_line_bytes=4)
    assert acquired.warnings[0].code == "line_too_large"


def test_oversized_line_is_streamed_and_next_record_survives(tmp_path: Path) -> None:
    source = tmp_path / "bounded.jsonl"
    source.write_bytes(b'{"large":"' + b"x" * 128 + b'"}\n{"type":"ok"}\n')

    acquired = acquire_jsonl(source, max_line_bytes=32)

    assert [warning.code for warning in acquired.warnings] == ["line_too_large"]
    assert len(acquired.records) == 1
    assert acquired.records[0].line_number == 2
    assert acquired.records[0].value == {"type": "ok"}


def test_duplicate_keys_and_nonstandard_constants_are_rejected(tmp_path: Path) -> None:
    source = tmp_path / "strict.jsonl"
    source.write_text(
        '{"type":"first","type":"second"}\n'
        '{"value":NaN}\n'
        '{"type":"valid"}\n',
        encoding="utf-8",
    )

    acquired = acquire_jsonl(source)

    assert [warning.code for warning in acquired.warnings] == [
        "duplicate_json_key",
        "non_standard_json_constant",
    ]
    assert [record.value for record in acquired.records] == [{"type": "valid"}]


def test_filtered_acquisition_hashes_and_counts_every_valid_record(
    tmp_path: Path,
) -> None:
    source = tmp_path / "filtered.jsonl"
    source.write_text(
        '{"type":"keep"}\n'
        '{"type":"drop"}\n'
        '{"type":"event_msg","payload":{"type":"user_message"}}\n',
        encoding="utf-8",
    )

    acquired = acquire_jsonl(
        source,
        selector=lambda value: value.get("type") == "keep",
        max_retained_records=1,
    )

    assert acquired.valid_record_count == 3
    assert len(acquired.records) == 1
    assert acquired.record_type_counts == {
        "keep": 1,
        "drop": 1,
        "event_msg:user_message": 1,
    }
