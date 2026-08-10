import json
from pathlib import Path

from sessionsleuth.installer import hook_status, install_hooks, uninstall_hooks


def test_claude_install_is_idempotent_and_preserves_existing_hooks(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    config = workspace / ".claude" / "settings.json"
    config.parent.mkdir(parents=True)
    existing = {
        "permissions": {"allow": ["Bash(git status)"]},
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [{"type": "command", "command": "existing-check"}],
                }
            ]
        },
    }
    config.write_text(json.dumps(existing), encoding="utf-8")

    first = install_hooks("claude-code", scope="project", workspace=workspace)
    second = install_hooks("claude-code", scope="project", workspace=workspace)

    assert first.changed is True
    assert first.backup_path is not None and first.backup_path.is_file()
    assert second.changed is False
    assert hook_status("claude-code", scope="project", workspace=workspace)["installed"] is True
    installed = json.loads(config.read_text(encoding="utf-8"))
    assert installed["permissions"] == existing["permissions"]
    handlers = installed["hooks"]["PostToolUse"][0]["hooks"]
    assert handlers == [{"type": "command", "command": "existing-check"}]

    removed = uninstall_hooks("claude-code", scope="project", workspace=workspace)
    restored = json.loads(config.read_text(encoding="utf-8"))
    assert removed.changed is True
    assert restored == existing


def test_codex_install_adds_completion_and_agent_team_events(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    workspace.mkdir()

    result = install_hooks("codex", scope="project", workspace=workspace)
    config = json.loads(result.config_path.read_text(encoding="utf-8"))

    assert set(config["hooks"]) == {
        "SessionStart",
        "UserPromptSubmit",
        "SubagentStart",
        "SubagentStop",
        "PostToolUse",
        "Stop",
    }
    assert "PostToolUseFailure" not in config["hooks"]
    assert config["hooks"]["Stop"][0]["hooks"][0]["timeout"] == 1900
    assert hook_status("codex", scope="project", workspace=workspace)["installed"] is True


def test_install_dry_run_does_not_create_config(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    workspace.mkdir()

    result = install_hooks(
        "codex",
        scope="project",
        workspace=workspace,
        dry_run=True,
    )

    assert result.changed is True
    assert not result.config_path.exists()


def test_uninstall_retains_policy_and_unrelated_groups(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    policy = workspace / ".sessionsleuth" / "policy.json"
    policy.parent.mkdir()
    policy.write_text("{}", encoding="utf-8")
    install_hooks("codex", scope="project", workspace=workspace)
    config_path = workspace / ".codex" / "hooks.json"
    value = json.loads(config_path.read_text(encoding="utf-8"))
    value["hooks"]["UserPromptSubmit"] = [
        {"hooks": [{"type": "command", "command": "other-hook"}]}
    ]
    config_path.write_text(json.dumps(value), encoding="utf-8")

    uninstall_hooks("codex", scope="project", workspace=workspace)
    remaining = json.loads(config_path.read_text(encoding="utf-8"))

    assert remaining["hooks"] == {
        "UserPromptSubmit": value["hooks"]["UserPromptSubmit"]
    }
    assert policy.is_file()
