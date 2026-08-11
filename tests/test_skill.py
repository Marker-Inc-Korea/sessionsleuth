from pathlib import Path


def test_audit_agent_session_skill_is_publishable() -> None:
    root = Path(__file__).parents[1] / "skills" / "audit-agent-session"
    skill = (root / "SKILL.md").read_text(encoding="utf-8")
    interface = (root / "agents" / "openai.yaml").read_text(encoding="utf-8")

    assert skill.startswith("---\nname: audit-agent-session\n")
    assert "description:" in skill
    assert "TODO" not in skill
    assert "sessionsleuth verify-current" in skill
    assert "$audit-agent-session" in interface
    assert "TODO" not in interface


def test_assure_agent_completion_skill_is_publishable() -> None:
    root = Path(__file__).parents[1] / "skills" / "assure-agent-completion"
    skill = (root / "SKILL.md").read_text(encoding="utf-8")
    interface = (root / "agents" / "openai.yaml").read_text(encoding="utf-8")

    assert skill.startswith("---\nname: assure-agent-completion\n")
    assert "description:" in skill
    assert "sessionsleuth setup" in skill
    assert "sessionsleuth verify-current" in skill
    assert "TODO" not in skill
    assert "$assure-agent-completion" in interface
    assert "TODO" not in interface
