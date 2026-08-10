from pathlib import Path

import pytest


@pytest.fixture
def fixture_dir() -> Path:
    return Path(__file__).parent / "fixtures"


@pytest.fixture
def claude_fixture(fixture_dir: Path) -> Path:
    return fixture_dir / "claude_session.jsonl"


@pytest.fixture
def codex_fixture(fixture_dir: Path) -> Path:
    return fixture_dir / "codex_session.jsonl"
