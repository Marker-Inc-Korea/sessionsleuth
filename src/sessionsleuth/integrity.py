"""Domain-separated event chains and optional local HMAC report seals."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any

from .acquisition import hash_regular_file
from .models import NormalizedEvent

INTEGRITY_ALGORITHM = "sha256-chain-v1"
_EVENT_DOMAIN = b"sessionsleuth-normalized-event-v1\0"
_CHAIN_DOMAIN = b"sessionsleuth-event-chain-v1\0"
_REPORT_HMAC_DOMAIN = b"sessionsleuth-report-hmac-v1\0"
_ASSURANCE_SCOPE = "internal-integrity-not-source-authenticity"


class IntegrityError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def canonical_json_bytes(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise IntegrityError("non_canonical_value", "value is not canonical JSON") from exc


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _event_body(value: Mapping[str, Any]) -> dict[str, Any]:
    output = dict(value)
    evidence = value.get("evidence")
    if isinstance(evidence, Mapping):
        excluded = {
            "normalized_event_sha256",
            "previous_event_sha256",
            "chain_sha256",
        }
        output["evidence"] = {
            str(key): item for key, item in evidence.items() if key not in excluded
        }
    return output


def event_digest(value: Mapping[str, Any]) -> str:
    return sha256_bytes(_EVENT_DOMAIN + canonical_json_bytes(_event_body(value)))


def chain_digest(previous: str | None, normalized_event_sha256: str) -> str:
    previous_bytes = bytes.fromhex(previous) if previous is not None else bytes(32)
    return sha256_bytes(
        _CHAIN_DOMAIN + previous_bytes + bytes.fromhex(normalized_event_sha256)
    )


def chain_events(events: Sequence[NormalizedEvent]) -> tuple[NormalizedEvent, ...]:
    output: list[NormalizedEvent] = []
    previous: str | None = None
    for event in events:
        public = event.public_dict()
        normalized = event_digest(public)
        chained = chain_digest(previous, normalized)
        output.append(
            event.with_integrity(
                normalized_event_sha256=normalized,
                previous_event_sha256=previous,
                chain_sha256=chained,
            )
        )
        previous = chained
    return tuple(output)


def _report_body(value: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key): item for key, item in value.items() if key != "integrity"}


def _hmac_payload(
    *,
    body_sha256: str,
    source_sha256: str,
    event_chain_head: str | None,
    key_id: str,
) -> bytes:
    envelope = {
        "algorithm": INTEGRITY_ALGORITHM,
        "event_chain_head": event_chain_head,
        "hmac_key_id": key_id,
        "report_body_sha256": body_sha256,
        "source_sha256": source_sha256,
    }
    return _REPORT_HMAC_DOMAIN + canonical_json_bytes(envelope)


def load_hmac_key(path: str | Path) -> bytes:
    key_path = Path(path).expanduser()
    try:
        metadata = key_path.lstat()
    except FileNotFoundError as exc:
        raise IntegrityError("key_missing", "HMAC key file does not exist") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise IntegrityError("unsafe_key_file", "HMAC key must be a regular non-symlink file")
    if metadata.st_mode & 0o077:
        raise IntegrityError("insecure_key_permissions", "HMAC key file must use mode 0600 or stricter")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(key_path, flags)
        opened_metadata = os.fstat(descriptor)
        if not stat.S_ISREG(opened_metadata.st_mode) or (
            opened_metadata.st_dev,
            opened_metadata.st_ino,
        ) != (metadata.st_dev, metadata.st_ino):
            raise IntegrityError("key_changed", "HMAC key file changed while it was opened")
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            key = handle.read(4097)
            after = os.fstat(handle.fileno())
            if (
                (after.st_dev, after.st_ino)
                != (opened_metadata.st_dev, opened_metadata.st_ino)
                or after.st_size != opened_metadata.st_size
                or after.st_mtime_ns != opened_metadata.st_mtime_ns
                or len(key) != opened_metadata.st_size
            ):
                raise IntegrityError("key_changed", "HMAC key file changed while it was read")
    except IntegrityError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise IntegrityError("key_read_failed", "HMAC key file could not be read") from exc
    key = key.rstrip(b"\r\n")
    if len(key) < 32 or len(key) > 4096:
        raise IntegrityError("invalid_key_length", "HMAC key must contain 32 to 4096 bytes")
    return key


def seal_report(
    payload: Mapping[str, Any],
    *,
    source_sha256: str,
    event_chain_head: str | None,
    key: bytes | None = None,
) -> dict[str, Any]:
    output = deepcopy(dict(payload))
    seal_mode = "hmac-sha256" if key is not None else "digest-only"
    output["assurance"] = {
        "report_seal": seal_mode,
        "scope": _ASSURANCE_SCOPE,
        "source_producer_authenticated": False,
    }
    body_sha256 = sha256_bytes(canonical_json_bytes(_report_body(output)))
    integrity: dict[str, Any] = {
        "algorithm": INTEGRITY_ALGORITHM,
        "source_sha256": source_sha256,
        "event_chain_head": event_chain_head,
        "report_body_sha256": body_sha256,
        "hmac_key_id": None,
        "hmac_sha256": None,
        "scope": _ASSURANCE_SCOPE,
    }
    if key is not None:
        if len(key) < 32:
            raise IntegrityError("weak_key", "HMAC key must contain at least 32 bytes")
        key_id = sha256_bytes(key)[:16]
        integrity["hmac_key_id"] = key_id
        integrity["hmac_sha256"] = hmac.new(
            key,
            _hmac_payload(
                body_sha256=body_sha256,
                source_sha256=source_sha256,
                event_chain_head=event_chain_head,
                key_id=key_id,
            ),
            hashlib.sha256,
        ).hexdigest()
    output["integrity"] = integrity
    return output


def verify_report(
    report: Mapping[str, Any],
    *,
    key: bytes | None = None,
) -> tuple[bool, tuple[str, ...]]:
    issues: list[str] = []
    integrity = report.get("integrity")
    if not isinstance(integrity, Mapping):
        return False, ("missing_integrity",)
    if integrity.get("algorithm") != INTEGRITY_ALGORITHM:
        issues.append("unsupported_integrity_algorithm")
    assurance = report.get("assurance")
    if not isinstance(assurance, Mapping):
        issues.append("missing_assurance")
        assurance = {}
    seal_mode = assurance.get("report_seal")
    if seal_mode not in {"digest-only", "hmac-sha256"}:
        issues.append("unsupported_report_seal")
    if assurance.get("scope") != _ASSURANCE_SCOPE or integrity.get("scope") != _ASSURANCE_SCOPE:
        issues.append("assurance_scope_mismatch")
    if assurance.get("source_producer_authenticated") is not False:
        issues.append("invalid_source_authentication_claim")
    try:
        expected_body = sha256_bytes(canonical_json_bytes(_report_body(report)))
    except IntegrityError:
        return False, tuple((*issues, "non_canonical_report"))
    if not hmac.compare_digest(str(integrity.get("report_body_sha256", "")), expected_body):
        issues.append("report_body_digest_mismatch")

    session = report.get("session")
    source = session.get("source") if isinstance(session, Mapping) else None
    source_sha256 = source.get("sha256") if isinstance(source, Mapping) else None
    if not isinstance(source_sha256, str) or integrity.get("source_sha256") != source_sha256:
        issues.append("source_digest_metadata_mismatch")
    events: Any = session.get("events") if isinstance(session, Mapping) else None
    previous: str | None = None
    if not isinstance(events, list):
        issues.append("missing_events")
    else:
        for index, event in enumerate(events, start=1):
            if not isinstance(event, Mapping):
                issues.append(f"event_{index}_invalid")
                continue
            evidence = event.get("evidence")
            if not isinstance(evidence, Mapping):
                issues.append(f"event_{index}_missing_evidence")
                continue
            try:
                expected_event = event_digest(event)
            except IntegrityError:
                issues.append(f"event_{index}_non_canonical")
                continue
            actual_event = str(evidence.get("normalized_event_sha256", ""))
            if not hmac.compare_digest(actual_event, expected_event):
                issues.append(f"event_{index}_digest_mismatch")
            actual_previous = evidence.get("previous_event_sha256")
            if actual_previous != previous:
                issues.append(f"event_{index}_previous_mismatch")
            expected_chain = chain_digest(previous, expected_event)
            actual_chain = str(evidence.get("chain_sha256", ""))
            if not hmac.compare_digest(actual_chain, expected_chain):
                issues.append(f"event_{index}_chain_mismatch")
            previous = expected_chain
    if integrity.get("event_chain_head") != previous:
        issues.append("event_chain_head_mismatch")

    stored_hmac = integrity.get("hmac_sha256")
    stored_key_id = integrity.get("hmac_key_id")
    if seal_mode == "hmac-sha256":
        if not isinstance(stored_hmac, str) or not isinstance(stored_key_id, str):
            issues.append("missing_hmac_seal")
        if key is None:
            issues.append("hmac_key_required")
        elif isinstance(stored_hmac, str) and isinstance(stored_key_id, str):
            expected_key_id = sha256_bytes(key)[:16]
            expected_hmac = hmac.new(
                key,
                _hmac_payload(
                    body_sha256=expected_body,
                    source_sha256=str(source_sha256 or ""),
                    event_chain_head=previous,
                    key_id=expected_key_id,
                ),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(str(stored_hmac), expected_hmac):
                issues.append("hmac_mismatch")
            if stored_key_id != expected_key_id:
                issues.append("hmac_key_id_mismatch")
    else:
        if key is not None:
            issues.append("hmac_seal_required")
        if stored_hmac is not None or stored_key_id is not None:
            issues.append("unexpected_hmac_metadata")
    return not issues, tuple(issues)


def source_matches(path: str | Path, expected_sha256: str) -> bool:
    if len(expected_sha256) != 64:
        return False
    return hmac.compare_digest(hash_regular_file(path), expected_sha256)
