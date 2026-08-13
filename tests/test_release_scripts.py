import json
from pathlib import Path

from scripts.build_release_manifest import main as manifest_main
from scripts.build_sbom import build_sbom
from scripts.check_public_hygiene import scan
from scripts.check_version import main as version_main
from scripts.check_wheel import REQUIRED as REQUIRED_WHEEL_FILES


def test_wheel_contract_includes_current_release_features() -> None:
    assert {
        "sessionsleuth/ontology.py",
        "sessionsleuth/schemas/agent-forensics-ontology-v1.schema.json",
        "sessionsleuth/schemas/agent-forensics-query-v1.schema.json",
        "sessionsleuth/calibration.py",
        "sessionsleuth/compatibility.py",
        "sessionsleuth/current_workflow.py",
        "sessionsleuth/dashboard.py",
        "sessionsleuth/requirement_proof.py",
        "sessionsleuth/schemas/calibration-report-v1.schema.json",
        "sessionsleuth/schemas/calibration-suite-v1.schema.json",
        "sessionsleuth/schemas/compatibility-v1.schema.json",
        "sessionsleuth/schemas/dashboard-v1.schema.json",
        "sessionsleuth/schemas/requirement-proof-plan-v1.schema.json",
        "sessionsleuth/schemas/requirement-proof-receipt-v1.schema.json",
        "sessionsleuth/schemas/requirement-proof-verification-v1.schema.json",
        "sessionsleuth/schemas/verify-current-v1.schema.json",
    } <= REQUIRED_WHEEL_FILES


def test_sdist_manifest_includes_public_requirement_proof_cohort() -> None:
    manifest = Path("MANIFEST.in").read_text(encoding="utf-8")

    assert "recursive-include benchmarks *.json *.md" in manifest


def test_public_hygiene_detects_private_paths_and_misplaced_logs(tmp_path: Path) -> None:
    private_path = "/" + "home" + "/private-user/work/repo"
    (tmp_path / "source.txt").write_text(f"path={private_path}", encoding="utf-8")
    (tmp_path / "session.jsonl").write_text("{}\n", encoding="utf-8")

    issues = scan(tmp_path)

    assert any(issue.startswith("local-user-path:") for issue in issues)
    assert any(issue.startswith("session-artifact-outside-fixtures:") for issue in issues)


def test_public_hygiene_detects_directory_symlinks(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / "linked").symlink_to(target, target_is_directory=True)

    assert "symlink:linked" in scan(tmp_path)


def test_sbom_declares_zero_runtime_dependencies() -> None:
    sbom = build_sbom()

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.6"
    assert sbom["components"] == []
    assert sbom["dependencies"][0]["dependsOn"] == []


def test_release_manifest_hashes_artifacts(
    tmp_path: Path, monkeypatch
) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"synthetic-wheel")
    output = tmp_path / "release-manifest.json"
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
    monkeypatch.setattr(
        "sys.argv",
        [
            "build_release_manifest.py",
            "--directory",
            str(tmp_path),
            "--output",
            str(output),
        ],
    )

    assert manifest_main() == 0
    value = json.loads(output.read_text(encoding="utf-8"))
    assert value["generated_at"] == "1970-01-01T00:00:00+00:00"
    assert value["artifacts"][0]["name"] == "artifact.whl"
    assert len(value["artifacts"][0]["sha256"]) == 64
    assert (tmp_path / "SHA256SUMS").is_file()


def test_release_manifest_rejects_symlink_artifact(tmp_path: Path, monkeypatch) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"synthetic-wheel")
    (tmp_path / "linked.whl").symlink_to(artifact)
    monkeypatch.setattr(
        "sys.argv",
        [
            "build_release_manifest.py",
            "--directory",
            str(tmp_path),
            "--output",
            str(tmp_path / "release-manifest.json"),
        ],
    )

    assert manifest_main() == 1


def test_release_version_matches_tag_and_package_metadata(monkeypatch) -> None:
    monkeypatch.setattr("sys.argv", ["check_version.py", "v0.12.0"])

    assert version_main() == 0
