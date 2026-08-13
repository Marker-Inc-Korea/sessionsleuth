"""Fast, deterministic product demonstration with no agent or network call."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from .requirement_proof import build_proof_plan, verify_proof_plan


def run_demo() -> dict[str, Any]:
    """Run a synthetic missed-requirement case in an isolated workspace."""

    with tempfile.TemporaryDirectory(prefix="sessionsleuth-demo-") as temporary:
        workspace = Path(temporary) / "workspace"
        workspace.mkdir()
        (workspace / "README.md").write_text(
            "# Demo project\n\nRun `sessionsleuth proof verify` before completion.\n",
            encoding="utf-8",
        )
        plan = build_proof_plan(
            [
                {
                    "id": "R1",
                    "text": "Add the deployment runbook requested early in the session",
                    "acceptance_criteria": ["docs/runbook.md exists"],
                    "proofs": [
                        {"id": "P1", "kind": "file_exists", "path": "docs/runbook.md"}
                    ],
                },
                {
                    "id": "R2",
                    "text": "Document the independent verification command",
                    "acceptance_criteria": ["README contains the proof verification command"],
                    "proofs": [
                        {
                            "id": "P2",
                            "kind": "file_contains",
                            "path": "README.md",
                            "literal": "sessionsleuth proof verify",
                        }
                    ],
                },
                {
                    "id": "R3",
                    "text": "Confirm the release owner approved deployment",
                    "acceptance_criteria": ["approval evidence is available"],
                    "proofs": [],
                },
            ],
            workspace=workspace,
        )
        receipt = verify_proof_plan(plan, workspace=workspace)
    return {
        "scenario": {
            "active_requirements": 3,
            "superseded_requirements_excluded": 1,
            "agent_claim": "done",
            "model_or_network_called": False,
        },
        "receipt": receipt,
    }


def render_demo_text(value: dict[str, Any]) -> str:
    receipt = value["receipt"]
    lines = [
        "SessionSleuth demo (synthetic; no model or network call)",
        "",
        "Scenario: a coding agent claimed Done after a long session.",
        "Recovered ledger: 3 active requirements; 1 superseded request excluded.",
        "",
    ]
    labels = {
        "R1": "early deployment runbook",
        "R2": "verification documentation",
        "R3": "release approval evidence",
    }
    for requirement_id, requirement in receipt["requirements"].items():
        lines.append(
            f"[{str(requirement['verdict']).upper()}] {requirement_id} "
            f"{labels[str(requirement_id)]}"
        )
    lines.extend(
        [
            "",
            f"Expected result: {str(receipt['verdict']).upper()}",
            "The buried runbook request is missing; approval has no machine-checkable proof.",
            "SessionSleuth does not turn missing evidence into a pass.",
        ]
    )
    return "\n".join(lines) + "\n"
