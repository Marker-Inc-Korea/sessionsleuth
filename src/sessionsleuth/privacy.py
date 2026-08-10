"""Local redaction helpers. Raw content is never part of the report contract."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from pathlib import Path

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*")
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})(?![A-Za-z0-9])"
)
_ASSIGNMENT_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|authorization)\b\s*[:=]\s*[\"']?)([^\s,;\"']{8,})"
)
_EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w.-])")
_KR_RRN_RE = re.compile(r"(?<!\d)\d{6}-?[1-4]\d{6}(?!\d)")
_KR_PHONE_RE = re.compile(r"(?<!\d)(?:\+?82[- ]?)?0?1[016789][- ]?\d{3,4}[- ]?\d{4}(?!\d)")
_HOME_PATH_RE = re.compile(
    r"(?:(?:/Users|/home)/[^/\s]+|/data(?:\d+)?/(?:home/)?[^/\s]+|"
    r"/[A-Z][A-Z0-9_-]{1,31}HOME/(?:WORKSPACE/)?[A-Za-z0-9._-]+"
    r"(?:/[A-Za-z0-9._-]+)?)"
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8", errors="surrogatepass"))


def _marker(kind: str, _value: str) -> str:
    # Do not fingerprint low-entropy PII such as phone or resident numbers.
    return f"[REDACTED:{kind}]"


def detect_sensitive_types(text: str) -> tuple[str, ...]:
    checks: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("private-key", _PRIVATE_KEY_RE),
        ("bearer-token", _BEARER_RE),
        ("jwt", _JWT_RE),
        ("api-token", _TOKEN_RE),
        ("credential-assignment", _ASSIGNMENT_RE),
        ("email", _EMAIL_RE),
        ("kr-rrn", _KR_RRN_RE),
        ("kr-phone", _KR_PHONE_RE),
    )
    return tuple(kind for kind, pattern in checks if pattern.search(text))


def redact_text(text: str, *, redact_pii: bool = True) -> str:
    """Redact likely credentials and common Korean PII with stable markers."""

    value = _CONTROL_RE.sub("?", text)
    substitutions: list[tuple[str, re.Pattern[str]]] = [
        ("private-key", _PRIVATE_KEY_RE),
        ("bearer-token", _BEARER_RE),
        ("jwt", _JWT_RE),
        ("api-token", _TOKEN_RE),
    ]
    if redact_pii:
        substitutions.extend(
            [
                ("email", _EMAIL_RE),
                ("kr-rrn", _KR_RRN_RE),
                ("kr-phone", _KR_PHONE_RE),
            ]
        )
    for kind, pattern in substitutions:
        def replace_match(match: re.Match[str], label: str = kind) -> str:
            return _marker(label, match.group(0))

        value = pattern.sub(replace_match, value)
    value = _ASSIGNMENT_RE.sub(
        lambda match: match.group(1) + _marker("credential", match.group(2)),
        value,
    )
    value = _HOME_PATH_RE.sub("$HOME", value)
    return value


def safe_preview(text: str, *, limit: int = 240, redact_pii: bool = True) -> str:
    if limit < 1:
        return ""
    compact = " ".join(redact_text(text, redact_pii=redact_pii).split())
    if len(compact) <= limit:
        return compact
    suffix = "..."[:limit]
    return compact[: max(0, limit - len(suffix))].rstrip() + suffix


def redact_path(
    value: str | Path,
    *,
    workspace: str | Path | None = None,
    home: str | Path | None = None,
) -> str:
    path = Path(value).expanduser()
    candidates: Iterable[tuple[str, Path | None]] = (
        ("$WORKSPACE", Path(workspace).expanduser() if workspace else None),
        ("$HOME", Path(home).expanduser() if home else Path.home()),
    )
    for label, base in candidates:
        if base is None:
            continue
        try:
            relative = path.resolve(strict=False).relative_to(base.resolve(strict=False))
        except (OSError, RuntimeError, ValueError):
            continue
        return label if str(relative) == "." else f"{label}/{relative.as_posix()}"
    return redact_text(path.as_posix())
