from copy import deepcopy
from pathlib import Path

import pytest

from sessionsleuth.acquisition import AcquisitionError
from sessionsleuth.integrity import (
    IntegrityError,
    load_hmac_key,
    source_matches,
    verify_report,
)
from sessionsleuth.parsers import parse_session
from sessionsleuth.reporting import build_report


def test_report_and_source_integrity_verify(claude_fixture: Path) -> None:
    report = build_report(parse_session(claude_fixture)).to_dict()

    valid, issues = verify_report(report)

    assert valid
    assert issues == ()
    assert source_matches(claude_fixture, report["integrity"]["source_sha256"])


def test_report_mutation_breaks_body_and_event_chain(claude_fixture: Path) -> None:
    report = build_report(parse_session(claude_fixture)).to_dict()
    tampered = deepcopy(report)
    tampered["session"]["events"][0]["summary"] = "tampered"

    valid, issues = verify_report(tampered)

    assert not valid
    assert "report_body_digest_mismatch" in issues
    assert "event_1_digest_mismatch" in issues


def test_hmac_seal_requires_matching_key(claude_fixture: Path) -> None:
    key = b"a" * 32
    report = build_report(parse_session(claude_fixture), hmac_key=key).to_dict()

    assert verify_report(report, key=key) == (True, ())
    assert "hmac_key_required" in verify_report(report)[1]
    assert "hmac_mismatch" in verify_report(report, key=b"b" * 32)[1]


def test_hmac_removal_and_digest_downgrade_are_detected_with_policy(
    claude_fixture: Path,
) -> None:
    key = b"a" * 32
    report = build_report(parse_session(claude_fixture), hmac_key=key).to_dict()
    removed = deepcopy(report)
    removed["integrity"]["hmac_sha256"] = None
    removed["integrity"]["hmac_key_id"] = None

    assert "missing_hmac_seal" in verify_report(removed, key=key)[1]

    unsigned = build_report(parse_session(claude_fixture)).to_dict()
    assert "hmac_seal_required" in verify_report(unsigned, key=key)[1]


def test_source_metadata_disagreement_is_detected(claude_fixture: Path) -> None:
    report = build_report(parse_session(claude_fixture)).to_dict()
    report["integrity"]["source_sha256"] = "0" * 64

    assert "source_digest_metadata_mismatch" in verify_report(report)[1]


def test_source_verification_rejects_symlink(
    tmp_path: Path, claude_fixture: Path
) -> None:
    link = tmp_path / "source.jsonl"
    link.symlink_to(claude_fixture)

    with pytest.raises(AcquisitionError) as error:
        source_matches(link, "0" * 64)

    assert error.value.code == "source_symlink"


def test_hmac_key_loader_enforces_private_regular_file(tmp_path: Path) -> None:
    key_file = tmp_path / "case.key"
    key_file.write_bytes(b"k" * 32)
    key_file.chmod(0o644)

    with pytest.raises(IntegrityError) as insecure:
        load_hmac_key(key_file)
    assert insecure.value.code == "insecure_key_permissions"

    key_file.chmod(0o600)
    assert load_hmac_key(key_file) == b"k" * 32

    link = tmp_path / "linked.key"
    link.symlink_to(key_file)
    with pytest.raises(IntegrityError) as unsafe:
        load_hmac_key(link)
    assert unsafe.value.code == "unsafe_key_file"
