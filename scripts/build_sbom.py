#!/usr/bin/env python3
"""Generate a minimal CycloneDX SBOM for the zero-dependency runtime."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sessionsleuth import __version__  # noqa: E402


def _timestamp() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    value = int(epoch) if epoch is not None else int(datetime.now(timezone.utc).timestamp())
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def build_sbom() -> dict[str, object]:
    bom_ref = f"pkg:pypi/sessionsleuth@{__version__}"
    serial = uuid.uuid5(uuid.NAMESPACE_URL, bom_ref)
    component = {
        "type": "application",
        "bom-ref": bom_ref,
        "name": "sessionsleuth",
        "version": __version__,
        "purl": bom_ref,
        "licenses": [{"license": {"id": "MIT"}}],
        "supplier": {"name": "Marker Inc Korea"},
    }
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(),
            "component": component,
            "properties": [
                {"name": "sessionsleuth:runtime-dependency-count", "value": "0"},
                {"name": "sessionsleuth:analysis-network-calls", "value": "false"},
            ],
        },
        "components": [],
        "dependencies": [{"ref": bom_ref, "dependsOn": []}],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(build_sbom(), ensure_ascii=True, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
