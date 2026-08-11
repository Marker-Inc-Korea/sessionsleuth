"""Aggregate follow-up state across explicitly selected workspaces."""

from __future__ import annotations

import html
import json
import stat
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .delegation import delegation_inbox
from .gate_state import (
    latest_receipt,
    read_bounded_json,
    resolve_workspace,
    state_home,
    workspace_locator_sha256,
)

DASHBOARD_SCHEMA = "sessionsleuth.dashboard.v1"
MAX_DASHBOARD_WORKSPACES = 100
MAX_AUDIT_BYTES = 8 * 1024 * 1024


class DashboardError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _latest_audit(
    workspace: Path,
    *,
    state_root: str | Path | None,
) -> dict[str, Any] | None:
    directory = (
        state_home(state_root)
        / workspace_locator_sha256(workspace)
        / "session-audits"
    )
    try:
        metadata = directory.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise DashboardError(
            "unsafe_dashboard_state",
            "session audit state is not a safe directory",
        )
    candidates: list[tuple[int, Path]] = []
    for path in directory.glob("*.json"):
        try:
            item = path.lstat()
        except OSError:
            continue
        if stat.S_ISREG(item.st_mode) and not stat.S_ISLNK(item.st_mode):
            candidates.append((item.st_mtime_ns, path))
        if len(candidates) > 1000:
            raise DashboardError(
                "dashboard_state_limit_exceeded",
                "session audit state exceeds its bound",
            )
    if not candidates:
        return None
    path = max(candidates, key=lambda item: item[0])[1]
    try:
        value = read_bounded_json(path, maximum=MAX_AUDIT_BYTES)
    except ValueError as exc:
        raise DashboardError(
            "invalid_dashboard_state",
            "latest session audit could not be read safely",
        ) from exc
    if value.get("schema") != "sessionsleuth.session-audit.v1":
        raise DashboardError(
            "invalid_dashboard_state",
            "latest session audit schema is unsupported",
        )
    return {
        "audit_id": value.get("audit_id"),
        "created_at": value.get("created_at"),
        "verdict": value.get("verdict"),
        "reason_codes": value.get("reason_codes", []),
    }


def build_dashboard(
    workspaces: Sequence[str | Path],
    *,
    state_root: str | Path | None = None,
    show_paths: bool = False,
) -> dict[str, Any]:
    if not 1 <= len(workspaces) <= MAX_DASHBOARD_WORKSPACES:
        raise DashboardError(
            "invalid_dashboard_workspaces",
            f"dashboard requires 1-{MAX_DASHBOARD_WORKSPACES} workspaces",
        )
    roots: list[Path] = []
    seen: set[Path] = set()
    for value in workspaces:
        root = resolve_workspace(value)
        if root not in seen:
            roots.append(root)
            seen.add(root)
    projects: list[dict[str, Any]] = []
    totals = {key: 0 for key in ("verified", "failed", "needs_review", "pending")}
    gate_totals = {key: 0 for key in ("pass", "block", "advisory", "needs_review", "none")}
    for root in roots:
        inbox = delegation_inbox(root, state_root=state_root)
        counts_value = inbox.get("counts")
        counts = dict(counts_value) if isinstance(counts_value, Mapping) else {}
        for key in totals:
            totals[key] += int(counts.get(key, 0))
        receipt = latest_receipt(root, root=state_root)
        gate_verdict = str(receipt.get("verdict")) if isinstance(receipt, Mapping) else "none"
        gate_totals[gate_verdict if gate_verdict in gate_totals else "none"] += 1
        project: dict[str, Any] = {
            "name": root.name or "workspace",
            "workspace_locator_sha256": workspace_locator_sha256(root),
            "counts": counts,
            "items": inbox.get("items", []),
            "latest_gate": (
                {
                    "verdict": receipt.get("verdict"),
                    "created_at": receipt.get("created_at"),
                    "reason_codes": receipt.get("reason_codes", []),
                    "receipt_sha256": receipt.get("receipt_sha256"),
                }
                if isinstance(receipt, Mapping)
                else None
            ),
            "latest_session_audit": _latest_audit(root, state_root=state_root),
        }
        if show_paths:
            project["path"] = str(root)
        projects.append(project)
    projects.sort(
        key=lambda item: (
            -int(item["counts"].get("failed", 0)),
            -int(item["counts"].get("needs_review", 0)),
            str(item["name"]),
        )
    )
    return {
        "schema": DASHBOARD_SCHEMA,
        "generated_at": _utc_now(),
        "workspace_count": len(projects),
        "counts": totals,
        "gate_counts": gate_totals,
        "projects": projects,
        "path_disclosure": show_paths,
    }


def render_dashboard_text(value: Mapping[str, Any]) -> str:
    counts = value.get("counts")
    totals = counts if isinstance(counts, Mapping) else {}
    lines = [
        "SessionSleuth dashboard",
        (
            "Projects: {projects} | Verified: {verified} | Failed: {failed} | "
            "Needs review: {needs_review} | Pending: {pending}"
        ).format(
            projects=value.get("workspace_count", 0),
            verified=totals.get("verified", 0),
            failed=totals.get("failed", 0),
            needs_review=totals.get("needs_review", 0),
            pending=totals.get("pending", 0),
        ),
    ]
    projects = value.get("projects")
    if isinstance(projects, list):
        for project in projects:
            if not isinstance(project, Mapping):
                continue
            project_counts = project.get("counts")
            current = project_counts if isinstance(project_counts, Mapping) else {}
            gate = project.get("latest_gate")
            gate_verdict = gate.get("verdict") if isinstance(gate, Mapping) else "none"
            lines.append(
                "[{name}] failed={failed} needs_review={needs_review} "
                "pending={pending} gate={gate}".format(
                    name=project.get("name"),
                    failed=current.get("failed", 0),
                    needs_review=current.get("needs_review", 0),
                    pending=current.get("pending", 0),
                    gate=gate_verdict,
                )
            )
            if project.get("path"):
                lines.append(f"  {project.get('path')}")
    return "\n".join(lines) + "\n"


def render_dashboard_html(value: Mapping[str, Any]) -> str:
    projects = value.get("projects")
    cards: list[str] = []
    if isinstance(projects, list):
        for project in projects:
            if not isinstance(project, Mapping):
                continue
            counts = project.get("counts")
            current = counts if isinstance(counts, Mapping) else {}
            gate = project.get("latest_gate")
            gate_verdict = gate.get("verdict") if isinstance(gate, Mapping) else "none"
            cards.append(
                "<article><p class='eyebrow'>{locator}</p><h2>{name}</h2>"
                "<dl><div><dt>Failed</dt><dd>{failed}</dd></div>"
                "<div><dt>Needs review</dt><dd>{needs}</dd></div>"
                "<div><dt>Pending</dt><dd>{pending}</dd></div>"
                "<div><dt>Gate</dt><dd>{gate}</dd></div></dl>{path}</article>".format(
                    locator=html.escape(str(project.get("workspace_locator_sha256", ""))[:12]),
                    name=html.escape(str(project.get("name", "workspace"))),
                    failed=current.get("failed", 0),
                    needs=current.get("needs_review", 0),
                    pending=current.get("pending", 0),
                    gate=html.escape(str(gate_verdict)),
                    path=(
                        f"<p class='path'>{html.escape(str(project.get('path')))}</p>"
                        if project.get("path")
                        else ""
                    ),
                )
            )
    counts = value.get("counts")
    totals = counts if isinstance(counts, Mapping) else {}
    payload = (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SessionSleuth dashboard</title><style>
:root{{--ink:#18201d;--paper:#f4f0e7;--accent:#d45b2c;--line:#b8b09f}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 80% 0,#f7c66f55,transparent 32%),var(--paper);color:var(--ink);font-family:Georgia,serif}}
main{{max-width:1100px;margin:auto;padding:56px 24px}}h1{{font-size:clamp(2.4rem,7vw,5.8rem);line-height:.9;margin:0 0 18px;letter-spacing:-.055em}}
.summary{{font:600 1rem ui-monospace,monospace;border-top:2px solid var(--ink);padding:16px 0 30px}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}}
article{{background:#fff9;border:1px solid var(--line);padding:22px;box-shadow:5px 5px 0 #18201d18}}h2{{margin:4px 0 22px;font-size:1.6rem}}.eyebrow,.path{{font:12px ui-monospace,monospace;overflow-wrap:anywhere}}
dl{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:0}}dl div{{border-top:1px solid var(--line);padding-top:8px}}dt{{font:11px ui-monospace,monospace;text-transform:uppercase}}dd{{margin:3px 0;font-size:1.5rem;color:var(--accent)}}
</style></head><body><main><p class="eyebrow">AI AGENT COMPLETION STATE</p><h1>Session<br>Sleuth</h1>
<p class="summary">{value.get('workspace_count', 0)} projects · {totals.get('failed', 0)} failed · {totals.get('needs_review', 0)} needs review · generated {html.escape(str(value.get('generated_at', '')))}</p>
<section class="grid">{''.join(cards)}</section></main><script type="application/json" id="sessionsleuth-data">{payload}</script></body></html>
"""
