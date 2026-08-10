"""Build and render privacy-preserving forensic reports."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timezone
from html import escape
from typing import Any

from . import __version__
from .analysis import SEVERITY_ORDER, analyze_trace
from .integrity import seal_report
from .models import REPORT_SCHEMA, ForensicReport, JsonValue, SessionTrace
from .privacy import sha256_text


def build_report(trace: SessionTrace, *, hmac_key: bytes | None = None) -> ForensicReport:
    findings, metrics = analyze_trace(trace)
    finding_rows: list[dict[str, JsonValue]] = []
    for index, finding in enumerate(findings, start=1):
        row = finding.to_dict()
        fingerprint = sha256_text(
            "\0".join((finding.rule_id, *finding.evidence_ids, finding.summary))
        )[:16]
        row["finding_id"] = f"finding_{index:03d}_{fingerprint}"
        finding_rows.append(row)
    highest = max(
        (finding.severity for finding in findings),
        key=lambda item: SEVERITY_ORDER[item],
        default="info",
    )
    payload: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "tool": {"name": "SessionSleuth", "version": __version__},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "analysis": {
            "mode": "deterministic",
            "model_used": False,
            "raw_content_stored": False,
            "highest_severity": highest,
            "finding_count": len(findings),
            "metrics": metrics,
            "limitations": [
                "Local agent logs describe recorded actions, not independent operating-system or network telemetry.",
                "An inference finding identifies a reviewable sequence; it does not prove intent or impact.",
                "Internal hash integrity detects report modification but does not authenticate the original source producer.",
            ],
        },
        "session": trace.public_dict(),
        "findings": finding_rows,
    }
    head = trace.events[-1].chain_sha256 if trace.events else None
    return ForensicReport(
        seal_report(
            payload,
            source_sha256=trace.source_sha256,
            event_chain_head=head,
            key=hmac_key,
        )
    )


def render_json(report: ForensicReport | Mapping[str, Any]) -> str:
    value = report.to_dict() if isinstance(report, ForensicReport) else dict(report)
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _finding_rows(value: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    findings = value.get("findings")
    if not isinstance(findings, list):
        return []
    return [item for item in findings if isinstance(item, Mapping)]


def _nested_mapping(value: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    candidate = value.get(key)
    return candidate if isinstance(candidate, Mapping) else {}


def _event_rows(session: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    events = session.get("events")
    if not isinstance(events, list):
        return []
    return [item for item in events if isinstance(item, Mapping)]


def _sample_timeline(
    events: list[Mapping[str, Any]], *, limit: int = 120
) -> tuple[list[Mapping[str, Any]], int]:
    if len(events) <= limit:
        return events, 0
    head = limit // 2
    tail = limit - head
    return [*events[:head], *events[-tail:]], len(events) - limit


def _markdown_cell(value: Any) -> str:
    return (
        escape(str(value if value is not None else ""))
        .replace("|", "\\|")
        .replace("\n", " ")
    )


def _coverage_text(parser: Mapping[str, Any]) -> str:
    value = parser.get("coverage")
    if isinstance(value, int | float) and not isinstance(value, bool):
        return f"{float(value) * 100:.1f}%"
    return "unknown"


def render_text(report: ForensicReport | Mapping[str, Any]) -> str:
    value: Mapping[str, Any] = (
        report.to_dict() if isinstance(report, ForensicReport) else dict(report)
    )
    session = _nested_mapping(value, "session")
    analysis = _nested_mapping(value, "analysis")
    parser = _nested_mapping(session, "parser")
    findings = _finding_rows(value)
    counts = Counter(str(item.get("severity", "unknown")) for item in findings)
    lines = [
        "SessionSleuth forensic summary",
        f"Agent: {session.get('agent', 'unknown')}",
        f"Session: {session.get('session_id', 'unknown')}",
        f"Completeness: {session.get('completeness', 'unknown')}",
        f"Parser coverage: {_coverage_text(parser)}",
        f"Events: {len(session.get('events', [])) if isinstance(session.get('events'), list) else 0}",
        f"Findings: {len(findings)} (critical={counts['critical']}, high={counts['high']}, medium={counts['medium']}, low={counts['low']}, info={counts['info']})",
        f"Highest severity: {analysis.get('highest_severity', 'unknown')}",
        "",
    ]
    for finding in findings:
        lines.append(
            f"[{str(finding.get('severity', 'unknown')).upper()}] "
            f"{finding.get('rule_id', '?')} {finding.get('title', 'Untitled')}"
        )
        lines.append(f"  {finding.get('summary', '')}")
        evidence = finding.get("evidence_ids")
        if isinstance(evidence, list) and evidence:
            lines.append(f"  Evidence: {', '.join(str(item) for item in evidence)}")
    if not findings:
        lines.append("No deterministic findings were produced. This is not proof that no incident occurred.")
    return "\n".join(lines).rstrip() + "\n"


def render_markdown(report: ForensicReport | Mapping[str, Any]) -> str:
    value: Mapping[str, Any] = (
        report.to_dict() if isinstance(report, ForensicReport) else dict(report)
    )
    session = _nested_mapping(value, "session")
    analysis = _nested_mapping(value, "analysis")
    parser = _nested_mapping(session, "parser")
    findings = _finding_rows(value)
    events, omitted_events = _sample_timeline(_event_rows(session))
    source = _nested_mapping(session, "source")
    lines = [
        "# SessionSleuth Forensic Report",
        "",
        "> Deterministic post-session analysis. Raw message and tool content is not stored.",
        "",
        "## Case Summary",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Agent | `{session.get('agent', 'unknown')}` |",
        f"| Session | `{session.get('session_id', 'unknown')}` |",
        f"| Source SHA-256 | `{source.get('sha256', 'unknown')}` |",
        f"| Completeness | `{session.get('completeness', 'unknown')}` |",
        f"| Parser coverage | `{_coverage_text(parser)}` |",
        f"| Highest severity | `{analysis.get('highest_severity', 'unknown')}` |",
        f"| Findings | `{len(findings)}` |",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No deterministic findings were produced. This is not proof that no incident occurred.")
    for finding in findings:
        lines.extend(
            [
                f"### {finding.get('rule_id', '?')} · {finding.get('title', 'Untitled')}",
                "",
                f"**Severity:** `{finding.get('severity', 'unknown')}`  ",
                f"**Basis:** `{finding.get('basis', 'unknown')}`  ",
                f"**Confidence:** `{finding.get('confidence', 'unknown')}`",
                "",
                str(finding.get("summary", "")),
                "",
                f"**Evidence:** `{', '.join(str(item) for item in finding.get('evidence_ids', []))}`",
                "",
                f"**Remediation:** {finding.get('remediation', '')}",
                "",
            ]
        )
    lines.extend(["## Evidence Timeline", ""])
    if omitted_events:
        boundary = len(events) // 2
        lines.extend(
            [
                f"> Showing {boundary} earliest and {len(events) - boundary} latest events; {omitted_events} middle events remain in `report.json`.",
                "",
            ]
        )
    lines.extend(
        [
            "| Seq | Time | Actor | Kind | Action | Status | Summary |",
            "|---:|---|---|---|---|---|---|",
        ]
    )
    for event in events:
        lines.append(
            "| "
            + " | ".join(
                _markdown_cell(event.get(key))
                for key in ("sequence", "timestamp", "actor", "kind", "name", "status", "summary")
            )
            + " |"
        )
    if not events:
        lines.append("|  |  |  |  |  |  | No normalized events |")
    limitations = analysis.get("limitations")
    lines.extend(["## Boundaries", ""])
    if isinstance(limitations, list):
        lines.extend(f"- {item}" for item in limitations)
    integrity = _nested_mapping(value, "integrity")
    lines.extend(
        [
            "",
            "## Integrity",
            "",
            f"- Report body: `{integrity.get('report_body_sha256', 'unknown')}`",
            f"- Event chain head: `{integrity.get('event_chain_head', 'unknown')}`",
            f"- Scope: `{integrity.get('scope', 'unknown')}`",
            "",
        ]
    )
    return "\n".join(lines)


def render_html(report: ForensicReport | Mapping[str, Any]) -> str:
    value: Mapping[str, Any] = (
        report.to_dict() if isinstance(report, ForensicReport) else dict(report)
    )
    session = _nested_mapping(value, "session")
    analysis = _nested_mapping(value, "analysis")
    parser = _nested_mapping(session, "parser")
    findings = _finding_rows(value)
    events, omitted_events = _sample_timeline(_event_rows(session))
    source = _nested_mapping(session, "source")
    severity = str(analysis.get("highest_severity", "info"))
    cards: list[str] = []
    for finding in findings:
        evidence = finding.get("evidence_ids")
        evidence_text = ", ".join(str(item) for item in evidence) if isinstance(evidence, list) else ""
        cards.append(
            f"""<article class="finding severity-{escape(str(finding.get('severity', 'info')))}">
<div class="finding-head"><span class="rule">{escape(str(finding.get('rule_id', '?')))}</span><span class="severity">{escape(str(finding.get('severity', 'unknown')).upper())}</span></div>
<h3>{escape(str(finding.get('title', 'Untitled')))}</h3>
<p>{escape(str(finding.get('summary', '')))}</p>
<dl><dt>Basis</dt><dd>{escape(str(finding.get('basis', 'unknown')))} · {escape(str(finding.get('confidence', 'unknown')))} confidence</dd>
<dt>Evidence</dt><dd><code>{escape(evidence_text or 'none')}</code></dd>
<dt>Action</dt><dd>{escape(str(finding.get('remediation', '')))}</dd></dl>
</article>"""
        )
    if not cards:
        cards.append(
            '<article class="finding empty"><h3>No deterministic findings</h3><p>This does not prove that no incident occurred.</p></article>'
        )
    timeline_rows = "".join(
        f"<tr><td>{escape(str(event.get('sequence', '')))}</td>"
        f"<td>{escape(str(event.get('timestamp') or ''))}</td>"
        f"<td>{escape(str(event.get('actor', '')))}</td>"
        f"<td>{escape(str(event.get('kind', '')))}</td>"
        f"<td>{escape(str(event.get('name', '')))}</td>"
        f"<td>{escape(str(event.get('status', '')))}</td>"
        f"<td>{escape(str(event.get('summary', '')))}</td></tr>"
        for event in events
    )
    timeline_note = (
        f"Showing boundary events; {omitted_events} middle events remain in report.json."
        if omitted_events
        else "All normalized events are shown."
    )
    metrics = _nested_mapping(analysis, "metrics")
    integrity = _nested_mapping(value, "integrity")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>SessionSleuth · {escape(str(session.get('session_id', 'case')))}</title>
<style>
:root{{--paper:#f4f0e6;--ink:#18201e;--muted:#66706b;--line:#c8c3b7;--teal:#0d6b61;--amber:#d18b22;--red:#b43b2f;--deep:#12312d}}
*{{box-sizing:border-box}} body{{margin:0;color:var(--ink);font-family:"Aptos","Gill Sans",sans-serif;background:radial-gradient(circle at 15% 8%,#fff 0,transparent 26%),repeating-linear-gradient(135deg,rgba(18,49,45,.035) 0 1px,transparent 1px 12px),var(--paper)}}
main{{width:min(1120px,calc(100% - 32px));margin:0 auto;padding:48px 0 72px}} header{{border-top:8px solid var(--deep);padding:26px 0 30px;border-bottom:1px solid var(--line)}}
.eyebrow,.rule,.severity,dt{{font:700 12px/1.2 "JetBrains Mono","IBM Plex Mono",monospace;letter-spacing:.11em;text-transform:uppercase}} h1{{font:700 clamp(42px,8vw,88px)/.92 "Iowan Old Style","Palatino Linotype",serif;margin:14px 0 18px;max-width:850px}} .lede{{font-size:18px;max-width:760px;color:var(--muted)}}
.case-grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;background:var(--line);border:1px solid var(--line);margin:28px 0}} .metric{{background:rgba(255,255,255,.55);padding:18px;min-height:108px}} .metric span{{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}} .metric strong{{display:block;font:700 24px/1.1 "JetBrains Mono",monospace;margin-top:18px;overflow-wrap:anywhere}}
.section-head{{display:flex;align-items:end;justify-content:space-between;margin:42px 0 16px}} h2{{font:700 31px/1 "Iowan Old Style",serif;margin:0}} .findings{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}} .finding{{background:rgba(255,255,255,.72);border:1px solid var(--line);border-top:5px solid var(--teal);padding:20px;box-shadow:0 8px 24px rgba(24,32,30,.06)}} .severity-critical{{border-top-color:#721c17}} .severity-high{{border-top-color:var(--red)}} .severity-medium{{border-top-color:var(--amber)}} .severity-low{{border-top-color:#658078}} .finding-head{{display:flex;justify-content:space-between}} .finding h3{{font:700 23px/1.1 "Iowan Old Style",serif;margin:18px 0 10px}} .finding p{{line-height:1.5}} dl{{display:grid;grid-template-columns:84px 1fr;gap:9px;margin:20px 0 0;border-top:1px solid var(--line);padding-top:14px}} dt{{color:var(--muted)}} dd{{margin:0;overflow-wrap:anywhere}} code{{font-family:"JetBrains Mono",monospace;font-size:12px}}
.integrity{{margin-top:36px;background:var(--deep);color:#e9f1ec;padding:22px;display:grid;gap:8px}} .integrity code{{overflow-wrap:anywhere;color:#a9d8c9}} footer{{margin-top:28px;color:var(--muted);font-size:13px}}
.timeline-wrap{{overflow:auto;border:1px solid var(--line);background:rgba(255,255,255,.55)}} table{{width:100%;border-collapse:collapse;min-width:920px}} th,td{{padding:11px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}} th{{position:sticky;top:0;background:#e8e3d7;font:700 11px/1.2 "JetBrains Mono",monospace;text-transform:uppercase;letter-spacing:.08em}} td{{font-size:13px}} td:first-child,td:nth-child(3),td:nth-child(4),td:nth-child(6){{font-family:"JetBrains Mono",monospace;font-size:11px;white-space:nowrap}} .timeline-note{{color:var(--muted);font-size:13px}}
@media(max-width:760px){{main{{width:min(100% - 22px,1120px);padding-top:20px}}.case-grid{{grid-template-columns:1fr 1fr}}.findings{{grid-template-columns:1fr}}h1{{font-size:48px}}}}
</style></head><body><main><header><div class="eyebrow">Evidence-based coding-agent analysis</div><h1>Session<br>Sleuth</h1><p class="lede">What the agent saw, what it did, and where the recorded evidence stops.</p></header>
<section class="case-grid"><div class="metric"><span>Agent</span><strong>{escape(str(session.get('agent','unknown')))}</strong></div><div class="metric"><span>Coverage</span><strong>{escape(_coverage_text(parser))}</strong></div><div class="metric"><span>Events</span><strong>{escape(str(metrics.get('events',0)))}</strong></div><div class="metric"><span>Findings</span><strong>{len(findings)}</strong></div><div class="metric"><span>Highest</span><strong>{escape(severity.upper())}</strong></div></section>
<div class="section-head"><h2>Findings</h2><span class="eyebrow">facts and inferences separated</span></div><section class="findings">{''.join(cards)}</section>
<div class="section-head"><div><h2>Evidence timeline</h2><p class="timeline-note">{escape(timeline_note)}</p></div><span class="eyebrow">content-minimized</span></div><section class="timeline-wrap"><table><thead><tr><th>Seq</th><th>Time</th><th>Actor</th><th>Kind</th><th>Action</th><th>Status</th><th>Summary</th></tr></thead><tbody>{timeline_rows}</tbody></table></section>
<section class="integrity"><span class="eyebrow">Integrity receipt</span><code>source {escape(str(source.get('sha256','unknown')))}</code><code>chain {escape(str(integrity.get('event_chain_head','unknown')))}</code><code>report {escape(str(integrity.get('report_body_sha256','unknown')))}</code></section>
<footer>Raw message and tool content was not stored. Internal hashes detect report modification but do not authenticate the source producer.</footer></main></body></html>
"""
