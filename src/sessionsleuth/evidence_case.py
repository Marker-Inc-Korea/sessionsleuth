"""Portable, integrity-checked completion evidence case bundles."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ci_evidence import discover_ci_receipts
from .delegation import delegation_inbox, discover_goal_reviews, load_goal
from .gate_state import (
    discover_evidence_ledgers,
    discover_gate_receipts,
    gate_receipt_integrity,
    load_evidence_ledger,
    read_bounded_json,
    resolve_workspace,
    workspace_locator_sha256,
    workspace_snapshot,
)
from .ontology import (
    OntologyError,
    build_forensics_ontology,
    query_forensics_ontology,
    validate_forensics_ontology,
)
from .session_goals import discover_session_audits

CASE_SCHEMA = "sessionsleuth.completion-evidence-case.v1"
VERIFICATION_SCHEMA = "sessionsleuth.completion-evidence-verification.v1"
MAX_CASE_BYTES = 64 * 1024 * 1024
MAX_CASE_RECORDS = 10_000
MAX_ARTIFACTS = 64
MAX_REVIEW_EVIDENCE_ITEMS = 64
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024
_CASE_DOMAIN = b"sessionsleuth-completion-evidence-case-v1\0"
_RECORD_DOMAIN = b"sessionsleuth-completion-evidence-record-v1\0"
_SEAL_DOMAIN = b"sessionsleuth-completion-evidence-seal-v1\0"
_KEY_ID_DOMAIN = b"sessionsleuth-completion-evidence-key-id-v1\0"
_ROLE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


class EvidenceCaseError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _sha256(domain: bytes, value: Any) -> str:
    return hashlib.sha256(domain + _canonical(value)).hexdigest()


def _case_sha256(value: Mapping[str, Any]) -> str:
    body = dict(value)
    body.pop("integrity", None)
    return _sha256(_CASE_DOMAIN, body)


def _record(kind: str, record_id: str, document: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "kind": kind,
        "record_id": record_id,
        "schema": str(document.get("schema", "unknown")),
        "record_sha256": _sha256(
            _RECORD_DOMAIN + kind.encode("ascii") + b"\0",
            document,
        ),
        "document": dict(document),
    }


def _record_digest_valid(record: Mapping[str, Any]) -> bool:
    kind = record.get("kind")
    document = record.get("document")
    if not isinstance(kind, str) or not isinstance(document, Mapping):
        return False
    expected = _sha256(
        _RECORD_DOMAIN + kind.encode("ascii", errors="replace") + b"\0",
        document,
    )
    return hmac.compare_digest(str(record.get("record_sha256")), expected)


def _declared_document_digest_valid(record: Mapping[str, Any]) -> bool:
    kind = str(record.get("kind"))
    document = record.get("document")
    if not isinstance(document, Mapping):
        return False
    if kind == "gate_receipt":
        return gate_receipt_integrity(document) == "verified"
    fields = {
        "session_audit": ("audit_sha256", b"sessionsleuth-session-audit-v1\0"),
        "goal": ("goal_sha256", b"sessionsleuth-delegation-goal-v1\0"),
        "review": ("receipt_sha256", b"sessionsleuth-delegation-review-v1\0"),
        "ci_receipt": (
            "receipt_sha256",
            b"sessionsleuth-ci-verification-receipt-v1\0",
        ),
        "gate_event": ("entry_sha256", b"sessionsleuth-gate-event-v1\0"),
    }
    definition = fields.get(kind)
    if definition is None:
        return False
    field, domain = definition
    supplied = document.get(field)
    if not isinstance(supplied, str) or _HEX64_RE.fullmatch(supplied) is None:
        return False
    body = dict(document)
    body.pop(field, None)
    expected = hashlib.sha256(domain + _canonical(body)).hexdigest()
    return hmac.compare_digest(supplied, expected)


def _collect_records(
    workspace: Path,
    *,
    state_root: str | Path | None,
) -> tuple[list[dict[str, Any]], int]:
    records: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, record_id: object, document: Mapping[str, Any]) -> None:
        key = (kind, str(record_id))
        records[key] = _record(kind, key[1], document)
        if len(records) > MAX_CASE_RECORDS:
            raise EvidenceCaseError("case_record_limit_exceeded", "case record bound exceeded")

    inbox = delegation_inbox(workspace, state_root=state_root)
    items = inbox.get("items")
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, Mapping) or not isinstance(item.get("goal_id"), str):
                continue
            goal_id = str(item["goal_id"])
            goal = load_goal(workspace, goal_id, state_root=state_root)
            add("goal", goal_id, goal)
            for review in discover_goal_reviews(workspace, goal_id, state_root=state_root):
                add("review", review.get("review_id"), review)
    for audit in discover_session_audits(workspace, state_root=state_root):
        add("session_audit", audit.get("audit_id"), audit)
    omitted_legacy_receipts = 0
    for receipt in discover_gate_receipts(workspace, root=state_root):
        if gate_receipt_integrity(receipt) != "verified":
            omitted_legacy_receipts += 1
            continue
        add("gate_receipt", receipt.get("receipt_sha256"), receipt)
    for ledger in discover_evidence_ledgers(workspace, root=state_root, maximum=1000):
        events, _ledger_sha256 = load_evidence_ledger(ledger)
        for event in events:
            add("gate_event", event.get("entry_sha256"), event)
    for receipt in discover_ci_receipts(workspace, state_root=state_root):
        add("ci_receipt", receipt.get("receipt_sha256"), receipt)
    return [records[key] for key in sorted(records)], omitted_legacy_receipts


def _create_directory(path: Path) -> None:
    if path.exists() or path.is_symlink():
        raise EvidenceCaseError("case_output_exists", "case output directory already exists")
    if not path.parent.exists():
        raise EvidenceCaseError("case_output_parent_missing", "case output parent does not exist")
    try:
        path.mkdir(mode=0o700, exist_ok=False)
    except OSError as exc:
        raise EvidenceCaseError("case_output_create_failed", "case output could not be created") from exc


def _write_exclusive(path: Path, content: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
        try:
            offset = 0
            while offset < len(content):
                written = os.write(descriptor, content[offset:])
                if written <= 0:
                    raise OSError("short case write")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise EvidenceCaseError("case_output_write_failed", "case output could not be written") from exc


def _copy_artifact(
    source: Path,
    destination_directory: Path,
    *,
    index: int,
    role: str,
) -> dict[str, Any]:
    try:
        metadata = source.lstat()
    except OSError as exc:
        raise EvidenceCaseError("artifact_missing", "case artifact was not found") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise EvidenceCaseError("unsafe_artifact", "case artifact must be a regular file")
    if metadata.st_size > MAX_ARTIFACT_BYTES:
        raise EvidenceCaseError("artifact_too_large", "case artifact exceeds 512 MiB")
    temporary = destination_directory / f".{index:03d}.part"
    source_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    target_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    copied = 0
    source_descriptor: int | None = None
    target_descriptor: int | None = None
    try:
        source_descriptor = os.open(source, source_flags)
        opened = os.fstat(source_descriptor)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            metadata.st_dev,
            metadata.st_ino,
        ):
            raise EvidenceCaseError("artifact_changed", "case artifact changed before reading")
        target_descriptor = os.open(temporary, target_flags, 0o600)
        while True:
            chunk = os.read(source_descriptor, 1024 * 1024)
            if not chunk:
                break
            copied += len(chunk)
            if copied > MAX_ARTIFACT_BYTES:
                raise EvidenceCaseError("artifact_too_large", "case artifact exceeds 512 MiB")
            digest.update(chunk)
            offset = 0
            while offset < len(chunk):
                written = os.write(target_descriptor, chunk[offset:])
                if written <= 0:
                    raise OSError("short artifact write")
                offset += written
        os.fsync(target_descriptor)
        after = os.fstat(source_descriptor)
        if (
            opened.st_size != copied
            or opened.st_size != after.st_size
            or opened.st_mtime_ns != after.st_mtime_ns
            or opened.st_ctime_ns != after.st_ctime_ns
        ):
            raise EvidenceCaseError("artifact_changed", "case artifact changed while reading")
    except EvidenceCaseError:
        raise
    except OSError as exc:
        raise EvidenceCaseError("artifact_copy_failed", "case artifact could not be copied") from exc
    finally:
        if source_descriptor is not None:
            os.close(source_descriptor)
        if target_descriptor is not None:
            os.close(target_descriptor)
    sha256 = digest.hexdigest()
    suffix = source.suffix if re.fullmatch(r"\.[A-Za-z0-9]{1,12}", source.suffix) else ""
    stored_as = f"artifacts/{index:03d}-{sha256}{suffix}"
    final_path = destination_directory.parent / stored_as
    try:
        temporary.rename(final_path)
    except OSError as exc:
        raise EvidenceCaseError("artifact_copy_failed", "case artifact could not be finalized") from exc
    return {
        "role": role,
        "sha256": sha256,
        "size_bytes": copied,
        "stored_as": stored_as,
    }


def build_evidence_case(
    workspace: str | Path,
    output: str | Path,
    *,
    state_root: str | Path | None = None,
    artifacts: Sequence[tuple[str, str | Path]] = (),
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Build a private portable case bound to current workspace and retained evidence."""

    root = resolve_workspace(workspace)
    output_directory = Path(output).expanduser().resolve(strict=False)
    try:
        output_directory.relative_to(root)
    except ValueError:
        pass
    else:
        raise EvidenceCaseError(
            "unsafe_case_output",
            "case output must be outside the captured workspace",
        )
    if len(artifacts) > MAX_ARTIFACTS:
        raise EvidenceCaseError("artifact_limit_exceeded", "at most 64 artifacts are allowed")
    for role, _path in artifacts:
        if _ROLE_RE.fullmatch(role) is None:
            raise EvidenceCaseError("invalid_artifact_role", "artifact role is invalid")
    snapshot = workspace_snapshot(
        root,
        command_timeout_seconds=180,
        allow_filesystem=True,
    )
    if not snapshot.complete or snapshot.sha256 is None:
        raise EvidenceCaseError(
            "incomplete_workspace_snapshot",
            "case build requires a complete bounded workspace snapshot",
        )
    graph = build_forensics_ontology([root], state_root=state_root)
    records, omitted_legacy_receipts = _collect_records(root, state_root=state_root)
    _create_directory(output_directory)
    artifact_documents: list[dict[str, Any]] = []
    total_artifact_bytes = 0
    if artifacts:
        artifact_directory = output_directory / "artifacts"
        artifact_directory.mkdir(mode=0o700, exist_ok=False)
        for index, (role, raw_path) in enumerate(artifacts, start=1):
            source = Path(raw_path).expanduser()
            if not source.is_absolute():
                source = Path.cwd() / source
            document = _copy_artifact(
                source,
                artifact_directory,
                index=index,
                role=role,
            )
            total_artifact_bytes += int(document["size_bytes"])
            if total_artifact_bytes > MAX_TOTAL_ARTIFACT_BYTES:
                raise EvidenceCaseError(
                    "artifact_total_too_large",
                    "case artifacts exceed the 2 GiB total bound",
                )
            artifact_documents.append(document)
    endpoint_snapshot = workspace_snapshot(
        root,
        command_timeout_seconds=180,
        allow_filesystem=True,
    )
    if (
        not endpoint_snapshot.complete
        or endpoint_snapshot.sha256 is None
        or endpoint_snapshot.sha256 != snapshot.sha256
    ):
        raise EvidenceCaseError(
            "workspace_changed_during_case_build",
            "workspace changed while completion evidence was collected",
        )
    manifest: dict[str, Any] = {
        "schema": CASE_SCHEMA,
        "case_id": hashlib.sha256(
            b"sessionsleuth-case-id-v1\0"
            + workspace_locator_sha256(root).encode("ascii")
            + b"\0"
            + snapshot.sha256.encode("ascii")
        ).hexdigest(),
        "created_at": _utc_now(),
        "workspace": {
            "locator_sha256": workspace_locator_sha256(root),
            "snapshot": snapshot.to_dict(),
        },
        "ontology": graph,
        "records": records,
        "artifacts": artifact_documents,
        "counts": {
            "records": len(records),
            "artifacts": len(artifact_documents),
            "artifact_bytes": total_artifact_bytes,
            "omitted_legacy_gate_receipts": omitted_legacy_receipts,
        },
        "privacy": {
            "private_bundle": True,
            "raw_session_logs_included": False,
            "retained_redacted_requirement_text_included": any(
                record["kind"] == "session_audit" for record in records
            ),
            "workspace_files_included_only_as_explicit_artifacts": True,
        },
    }
    case_sha256 = _case_sha256(manifest)
    integrity: dict[str, Any] = {
        "case_sha256": case_sha256,
        "hmac_key_id": None,
        "hmac_sha256": None,
    }
    if hmac_key is not None:
        integrity["hmac_key_id"] = hashlib.sha256(_KEY_ID_DOMAIN + hmac_key).hexdigest()
        integrity["hmac_sha256"] = hmac.new(
            hmac_key,
            _SEAL_DOMAIN + bytes.fromhex(case_sha256),
            hashlib.sha256,
        ).hexdigest()
    manifest["integrity"] = integrity
    encoded = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    if len(encoded) > MAX_CASE_BYTES:
        raise EvidenceCaseError("case_too_large", "case manifest exceeds 64 MiB")
    _write_exclusive(output_directory / "case.json", encoded)
    return manifest


def _load_case(path: str | Path) -> tuple[Path, dict[str, Any]]:
    candidate = Path(path).expanduser()
    if candidate.is_dir() and not candidate.is_symlink():
        directory = candidate
        candidate = directory / "case.json"
    else:
        directory = candidate.parent
    try:
        metadata = candidate.lstat()
    except OSError as exc:
        raise EvidenceCaseError("case_not_found", "case manifest was not found") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise EvidenceCaseError("unsafe_case", "case manifest must be a regular file")
    try:
        value = read_bounded_json(candidate, maximum=MAX_CASE_BYTES)
    except ValueError as exc:
        raise EvidenceCaseError("invalid_case", "case manifest could not be read safely") from exc
    if value.get("schema") != CASE_SCHEMA:
        raise EvidenceCaseError("invalid_case", "case manifest schema is unsupported")
    return directory, value


def _artifact_valid(directory: Path, artifact: Mapping[str, Any]) -> bool:
    stored_as = artifact.get("stored_as")
    if not isinstance(stored_as, str) or not re.fullmatch(
        r"artifacts/[0-9]{3}-[0-9a-f]{64}(?:\.[A-Za-z0-9]{1,12})?",
        stored_as,
    ):
        return False
    path = directory / stored_as
    try:
        metadata = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        return False
    if metadata.st_size != artifact.get("size_bytes") or metadata.st_size > MAX_ARTIFACT_BYTES:
        return False
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    digest = hashlib.sha256()
    size = 0
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            metadata.st_dev,
            metadata.st_ino,
        ):
            return False
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_ARTIFACT_BYTES:
                return False
            digest.update(chunk)
        after = os.fstat(descriptor)
        if (
            size != opened.st_size
            or opened.st_size != after.st_size
            or opened.st_mtime_ns != after.st_mtime_ns
            or opened.st_ctime_ns != after.st_ctime_ns
        ):
            return False
    except OSError:
        return False
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return hmac.compare_digest(str(artifact.get("sha256")), digest.hexdigest())


def _artifact_inventory_valid(
    directory: Path,
    artifacts: Sequence[Mapping[str, Any]],
) -> bool:
    expected = {str(artifact.get("stored_as")) for artifact in artifacts}
    try:
        root_entries = list(directory.iterdir())
    except OSError:
        return False
    allowed_root = {"case.json"} | ({"artifacts"} if expected else set())
    if {entry.name for entry in root_entries} != allowed_root:
        return False
    for entry in root_entries:
        try:
            metadata = entry.lstat()
        except OSError:
            return False
        if stat.S_ISLNK(metadata.st_mode):
            return False
        if entry.name == "case.json" and not stat.S_ISREG(metadata.st_mode):
            return False
        if entry.name == "artifacts" and not stat.S_ISDIR(metadata.st_mode):
            return False
    if not expected:
        return True
    artifact_directory = directory / "artifacts"
    try:
        entries = list(artifact_directory.iterdir())
    except OSError:
        return False
    actual: set[str] = set()
    for entry in entries:
        try:
            metadata = entry.lstat()
        except OSError:
            return False
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            return False
        actual.add(f"artifacts/{entry.name}")
    return actual == expected


def verify_evidence_case(
    path: str | Path,
    *,
    workspace: str | Path | None = None,
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Verify internal case integrity, copied artifacts, and optional live workspace."""

    directory, manifest = _load_case(path)
    checks: list[dict[str, Any]] = []

    def check(identifier: str, passed: bool, detail: str) -> None:
        checks.append(
            {
                "id": identifier,
                "status": "pass" if passed else "fail",
                "detail": detail,
            }
        )

    integrity = manifest.get("integrity")
    integrity = integrity if isinstance(integrity, Mapping) else {}
    expected_case_sha256 = _case_sha256(manifest)
    case_digest_valid = hmac.compare_digest(
        str(integrity.get("case_sha256")),
        expected_case_sha256,
    )
    check("case_digest", case_digest_valid, "canonical case manifest digest")
    try:
        ontology = manifest.get("ontology")
        if not isinstance(ontology, Mapping):
            raise OntologyError("invalid_ontology", "case ontology is missing")
        validate_forensics_ontology(ontology)
        ontology_valid = True
    except OntologyError:
        ontology_valid = False
    check("ontology_digest", ontology_valid, "embedded ontology graph digest")
    records = manifest.get("records")
    counts = manifest.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    artifacts = manifest.get("artifacts")
    structure_valid = (
        isinstance(records, list)
        and isinstance(artifacts, list)
        and counts.get("records") == len(records)
        and counts.get("artifacts") == len(artifacts)
        and counts.get("artifact_bytes")
        == sum(
            int(artifact.get("size_bytes", -1))
            for artifact in artifacts
            if isinstance(artifact, Mapping)
        )
    )
    check("case_structure", structure_valid, "manifest counts and collection structure")
    records_valid = (
        isinstance(records, list)
        and len(records) <= MAX_CASE_RECORDS
        and all(
            isinstance(record, Mapping)
            and record.get("schema")
            == (
                record.get("document", {}).get("schema")
                if isinstance(record.get("document"), Mapping)
                else None
            )
            and _record_digest_valid(record)
            and _declared_document_digest_valid(record)
            for record in records
        )
    )
    check("evidence_records", records_valid, "embedded evidence document digests")
    gate_events: list[Mapping[str, Any]] = []
    if isinstance(records, list):
        for record in records:
            if not isinstance(record, Mapping) or record.get("kind") != "gate_event":
                continue
            document = record.get("document")
            if isinstance(document, Mapping):
                gate_events.append(document)
    gate_chain_valid = True
    by_session: dict[str, list[Mapping[str, Any]]] = {}
    for event in gate_events:
        by_session.setdefault(str(event.get("session_sha256")), []).append(event)
    for events in by_session.values():
        events.sort(key=lambda item: int(item.get("sequence", -1)))
        previous: str | None = None
        for index, event in enumerate(events, start=1):
            if event.get("sequence") != index or event.get("previous_entry_sha256") != previous:
                gate_chain_valid = False
                break
            previous = str(event.get("entry_sha256"))
    check("gate_event_chains", gate_chain_valid, "complete retained gate ledger chains")
    artifacts_valid = (
        isinstance(artifacts, list)
        and len(artifacts) <= MAX_ARTIFACTS
        and all(
            isinstance(artifact, Mapping) and _artifact_valid(directory, artifact)
            for artifact in artifacts
        )
    )
    check("artifacts", artifacts_valid, "copied release artifact content digests")
    artifact_mappings = (
        [artifact for artifact in artifacts if isinstance(artifact, Mapping)]
        if isinstance(artifacts, list)
        else []
    )
    inventory_valid = (
        isinstance(artifacts, list)
        and len(artifact_mappings) == len(artifacts)
        and _artifact_inventory_valid(directory, artifact_mappings)
    )
    check("artifact_inventory", inventory_valid, "no unregistered case files or artifacts")
    seal_status = "absent"
    seal_valid: bool | None = None
    supplied_hmac = integrity.get("hmac_sha256")
    if supplied_hmac is not None:
        if hmac_key is None:
            seal_status = "not_checked"
            check("hmac_seal", False, "HMAC key is required for this sealed case")
        else:
            expected_hmac = hmac.new(
                hmac_key,
                _SEAL_DOMAIN + bytes.fromhex(expected_case_sha256),
                hashlib.sha256,
            ).hexdigest()
            key_id = hashlib.sha256(_KEY_ID_DOMAIN + hmac_key).hexdigest()
            seal_valid = hmac.compare_digest(str(supplied_hmac), expected_hmac) and hmac.compare_digest(
                str(integrity.get("hmac_key_id")),
                key_id,
            )
            seal_status = "verified" if seal_valid else "failed"
            check("hmac_seal", seal_valid, "optional external-key authenticity seal")
    elif hmac_key is not None:
        seal_status = "failed"
        seal_valid = False
        check("hmac_seal", False, "provided key requires a sealed case")
    workspace_valid: bool | None = None
    if workspace is not None:
        root = resolve_workspace(workspace)
        current = workspace_snapshot(
            root,
            command_timeout_seconds=180,
            allow_filesystem=True,
        )
        bound = manifest.get("workspace")
        bound = bound if isinstance(bound, Mapping) else {}
        bound_snapshot = bound.get("snapshot")
        bound_snapshot = bound_snapshot if isinstance(bound_snapshot, Mapping) else {}
        workspace_valid = (
            current.complete
            and current.sha256 is not None
            and bound.get("locator_sha256") == workspace_locator_sha256(root)
            and bound_snapshot.get("sha256") == current.sha256
        )
        check("workspace_binding", workspace_valid, "current bounded workspace snapshot")
    required = [
        case_digest_valid,
        ontology_valid,
        structure_valid,
        records_valid,
        gate_chain_valid,
        artifacts_valid,
        inventory_valid,
    ]
    if supplied_hmac is not None or hmac_key is not None:
        required.append(seal_valid is True)
    if workspace_valid is not None:
        required.append(workspace_valid)
    return {
        "schema": VERIFICATION_SCHEMA,
        "verified_at": _utc_now(),
        "case_id": manifest.get("case_id"),
        "case_sha256": integrity.get("case_sha256"),
        "verified": all(required),
        "authenticated": seal_valid,
        "seal_status": seal_status,
        "workspace_bound": workspace_valid,
        "checks": checks,
    }


def evidence_case_review_summary(
    path: str | Path,
    *,
    workspace: str | Path,
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Return a content-minimized reviewer input after deterministic verification."""

    _directory, manifest = _load_case(path)
    verification = verify_evidence_case(
        path,
        workspace=workspace,
        hmac_key=hmac_key,
    )
    if verification.get("verified") is not True:
        raise EvidenceCaseError(
            "evidence_case_verification_failed",
            "completion evidence case did not verify for the current workspace",
        )
    records = manifest.get("records")
    record_counts: dict[str, int] = {}
    if isinstance(records, list):
        for record in records:
            if isinstance(record, Mapping):
                kind = str(record.get("kind", "unknown"))
                record_counts[kind] = record_counts.get(kind, 0) + 1
    artifacts = manifest.get("artifacts")
    artifact_summary = []
    if isinstance(artifacts, list):
        artifact_summary = [
            {
                "role": artifact.get("role"),
                "sha256": artifact.get("sha256"),
                "size_bytes": artifact.get("size_bytes"),
            }
            for artifact in artifacts
            if isinstance(artifact, Mapping)
        ]
    ontology = manifest.get("ontology")
    ontology = ontology if isinstance(ontology, Mapping) else {}
    current_gate_receipts: list[dict[str, Any]] = []
    current_ci_receipts: list[dict[str, Any]] = []
    stale_evidence_count = 0
    nodes = ontology.get("nodes")
    if isinstance(nodes, list):
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            node_type = node.get("type")
            status = str(node.get("status", "unknown"))
            if status == "stale" and node_type in {
                "review",
                "gate_receipt",
                "gate_event",
                "ci_receipt",
            }:
                stale_evidence_count += 1
            properties = node.get("properties")
            properties = properties if isinstance(properties, Mapping) else {}
            if node_type == "gate_receipt" and status != "stale":
                current_gate_receipts.append(
                    {
                        "status": status,
                        "successful_check_ids": list(
                            properties.get("successful_check_ids", [])
                        ),
                        "missing_check_ids": list(
                            properties.get("missing_check_ids", [])
                        ),
                        "reason_codes": list(properties.get("reason_codes", [])),
                    }
                )
            if node_type == "ci_receipt" and status != "stale":
                current_ci_receipts.append(
                    {
                        "status": status,
                        "successful_check_ids": list(
                            properties.get("successful_check_ids", [])
                        ),
                        "verification_kind": properties.get("verification_kind"),
                        "provider": properties.get("provider"),
                        "expires_at": properties.get("expires_at"),
                    }
                )
    current_gate_receipts = current_gate_receipts[:MAX_REVIEW_EVIDENCE_ITEMS]
    current_ci_receipts = current_ci_receipts[:MAX_REVIEW_EVIDENCE_ITEMS]
    reverification_result = query_forensics_ontology(
        ontology,
        reverification_plan=True,
    )
    reverification = reverification_result.get("reverification")
    reverification = reverification if isinstance(reverification, Mapping) else {}
    return {
        "available": True,
        "deterministically_verified": True,
        "case_id": manifest.get("case_id"),
        "case_sha256": verification.get("case_sha256"),
        "workspace_bound": verification.get("workspace_bound"),
        "seal_status": verification.get("seal_status"),
        "authenticated": verification.get("authenticated"),
        "ontology_graph_sha256": ontology.get("graph_sha256"),
        "record_counts": dict(sorted(record_counts.items())),
        "verification_checks": [
            {"id": item.get("id"), "status": item.get("status")}
            for item in verification.get("checks", [])
            if isinstance(item, Mapping)
        ],
        "current_gate_receipts": current_gate_receipts,
        "current_ci_receipts": current_ci_receipts,
        "stale_evidence_count": stale_evidence_count,
        "reverification_required": reverification.get("required"),
        "actionable_stale_evidence_count": sum(
            len(reverification.get(field, []))
            for field in ("requirement_ids", "review_ids", "gate_evidence_ids")
            if isinstance(reverification.get(field), list)
        ),
        "artifacts": artifact_summary,
    }


def render_case_text(value: Mapping[str, Any]) -> str:
    counts = value.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    integrity = value.get("integrity")
    integrity = integrity if isinstance(integrity, Mapping) else {}
    return (
        "SessionSleuth completion evidence case\n"
        f"Case ID: {value.get('case_id')}\n"
        f"Case SHA-256: {integrity.get('case_sha256')}\n"
        f"Evidence records: {counts.get('records', 0)}\n"
        f"Artifacts: {counts.get('artifacts', 0)}\n"
    )


def render_case_verification_text(value: Mapping[str, Any]) -> str:
    lines = [
        "SessionSleuth completion evidence verification",
        f"Status: {'VERIFIED' if value.get('verified') else 'FAILED'}",
        f"Case SHA-256: {value.get('case_sha256')}",
        f"Seal: {value.get('seal_status')}",
    ]
    checks = value.get("checks")
    if isinstance(checks, list):
        for item in checks:
            if isinstance(item, Mapping):
                lines.append(
                    f"[{str(item.get('status', 'fail')).upper()}] "
                    f"{item.get('id')}: {item.get('detail')}"
                )
    return "\n".join(lines) + "\n"
