from pathlib import Path


def test_audit_agent_session_skill_is_publishable() -> None:
    root = Path(__file__).parents[1] / "skills" / "audit-agent-session"
    skill = (root / "SKILL.md").read_text(encoding="utf-8")
    interface = (root / "agents" / "openai.yaml").read_text(encoding="utf-8")

    assert skill.startswith("---\nname: audit-agent-session\n")
    assert "description:" in skill
    assert "TODO" not in skill
    assert "sessionsleuth audit-session" in skill
    assert "$audit-agent-session" in interface
    assert "TODO" not in interface
