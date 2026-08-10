"""Fast environment diagnostics without bulk-ingesting user sessions."""

from __future__ import annotations

import stat
from datetime import datetime, timezone
from typing import Literal, cast

from . import __version__
from .acquisition import AcquisitionError
from .discovery import default_roots, discover_sessions
from .models import DOCTOR_SCHEMA, JsonValue
from .parsers import ParserError, parse_session
from .privacy import safe_preview, sha256_text


def run_doctor() -> dict[str, JsonValue]:
    checks: list[dict[str, JsonValue]] = []
    roots = default_roots()
    for agent, root in roots.items():
        if not root.exists():
            checks.append(
                {
                    "check": f"{agent}.root",
                    "status": "warn",
                    "message": "default session root was not found",
                    "locator_sha256": sha256_text(root.as_posix()),
                }
            )
            continue
        safe = root.is_dir() and not root.is_symlink()
        checks.append(
            {
                "check": f"{agent}.root",
                "status": "pass" if safe else "fail",
                "message": "session root is available" if safe else "session root is not a safe directory",
                "locator_sha256": sha256_text(root.as_posix()),
            }
        )
    try:
        candidates = discover_sessions(max_candidates=20_000)
    except Exception as exc:
        checks.append(
            {
                "check": "discovery",
                "status": "fail",
                "message": f"session discovery failed: {type(exc).__name__}",
            }
        )
        candidates = ()
    checks.append(
        {
            "check": "discovery",
            "status": "pass" if candidates else "warn",
            "message": f"discovered {len(candidates)} bounded session artifact(s)",
        }
    )
    for agent in ("claude-code", "codex"):
        parse_agent = cast(Literal["claude-code", "codex"], agent)
        candidate = next((item for item in candidates if item.agent == agent), None)
        if candidate is None:
            continue
        try:
            mode = candidate.path.lstat().st_mode
            world_readable = bool(mode & stat.S_IROTH)
            trace = parse_session(
                candidate.path,
                agent=parse_agent,
                purpose="requirements",
            )
            status = (
                "fail"
                if trace.agent != agent
                else "warn"
                if trace.completeness == "partial" or world_readable
                else "pass"
            )
            coverage = (
                trace.recognized_records / trace.valid_source_records
                if trace.valid_source_records
                else 1.0
            )
            suffixes: list[str] = []
            if trace.warnings:
                suffixes.append(f"warnings={len(trace.warnings)}")
            if world_readable:
                suffixes.append("source is world-readable")
            warning_suffix = f"; {'; '.join(suffixes)}" if suffixes else ""
            checks.append(
                {
                    "check": f"{agent}.latest-schema",
                    "status": status,
                    "message": (
                        f"latest artifact matched {trace.agent} with "
                        f"{coverage:.1%} parser coverage{warning_suffix}"
                    ),
                    "source_name": safe_preview(candidate.path.name, limit=160),
                    "source_sha256": trace.source_sha256,
                    "source_world_readable": world_readable,
                    "unsupported_records": sum(trace.unsupported_record_types.values()),
                    "warning_count": len(trace.warnings),
                }
            )
        except (AcquisitionError, ParserError, OSError) as exc:
            code = getattr(exc, "code", type(exc).__name__)
            bounded_out = isinstance(exc, AcquisitionError) and code in {
                "retained_record_limit_exceeded",
                "source_too_large",
                "record_limit_exceeded",
            }
            checks.append(
                {
                    "check": f"{agent}.latest-schema",
                    "status": "warn" if bounded_out else "fail",
                    "message": (
                        f"latest artifact exceeded a safe inspection bound: {code}"
                        if bounded_out
                        else f"latest artifact failed bounded schema inspection: {code}"
                    ),
                }
            )
    statuses = [str(item.get("status")) for item in checks]
    overall = "fail" if "fail" in statuses else "warn" if "warn" in statuses else "pass"
    return {
        "schema": DOCTOR_SCHEMA,
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": overall,
        "checks": cast(JsonValue, checks),
    }


def render_doctor_text(value: dict[str, JsonValue]) -> str:
    lines = [f"SessionSleuth doctor: {str(value.get('status', 'unknown')).upper()}"]
    checks = value.get("checks")
    if isinstance(checks, list):
        for item in checks:
            if isinstance(item, dict):
                lines.append(
                    f"[{str(item.get('status', 'unknown')).upper():4}] "
                    f"{item.get('check', 'unknown')}: {item.get('message', '')}"
                )
    return "\n".join(lines) + "\n"
