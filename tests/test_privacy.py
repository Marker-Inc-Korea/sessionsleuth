from pathlib import Path

from sessionsleuth.parsers import parse_session
from sessionsleuth.privacy import (
    detect_sensitive_types,
    redact_path,
    redact_text,
    safe_preview,
    sha256_text,
)


def test_secret_values_are_redacted_with_stable_type_markers() -> None:
    token = "sk" + "-" + "A" * 24
    text = f"authorization=Bearer {token} email=person@example.test"

    redacted = redact_text(text)

    assert token not in redacted
    assert "person@example.test" not in redacted
    assert "REDACTED" in redacted
    assert "REDACTED:" in redacted
    assert not any(len(part) == 10 for part in redacted.split(":"))
    assert {"bearer-token", "api-token"} <= set(detect_sensitive_types(text))


def test_korean_pii_is_redacted() -> None:
    rrn = "900101" + "-" + "1" + "234567"
    phone = "010" + "-" + "1234" + "-" + "5678"

    redacted = redact_text(f"{rrn} {phone}")

    assert rrn not in redacted
    assert phone not in redacted
    assert set(detect_sensitive_types(f"{rrn} {phone}")) == {"kr-rrn", "kr-phone"}


def test_workspace_and_home_paths_are_pseudonymized(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    target = workspace / "src" / "app.py"

    assert redact_path(target, workspace=workspace) == "$WORKSPACE/src/app.py"
    assert str(Path.home()) not in redact_path(Path.home() / "secret.txt")


def test_enterprise_home_mount_is_pseudonymized() -> None:
    prefix = "/" + "TEAMHOME/WORKSPACE/project/user"
    redacted = redact_text(f"inspect {prefix}/repo/result.json")

    assert prefix not in redacted
    assert "$HOME/repo/result.json" in redacted


def test_preview_is_bounded_and_removes_control_characters() -> None:
    value = safe_preview("a\x00b " * 100, limit=32)
    assert len(value) <= 32
    assert "\x00" not in value
    assert len(safe_preview("abcdef", limit=2)) <= 2


def test_message_fingerprint_does_not_hash_low_entropy_pii_directly(
    tmp_path: Path,
) -> None:
    phone = "010-1234-5678"
    source = tmp_path / "message.jsonl"
    source.write_text(
        '{"type":"user","sessionId":"privacy","message":{"content":"'
        + phone
        + '"}}\n',
        encoding="utf-8",
    )

    event = parse_session(source).events[0]

    assert event.content_sha256 != sha256_text(phone)
