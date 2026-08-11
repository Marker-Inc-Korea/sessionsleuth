# Release Process

The standalone repository's `tests.yml` workflow qualifies source and
distribution artifacts. A tagged package release and PyPI trusted publisher are
not enabled. The runtime package contains no third-party dependencies.

The repository is canonical for source development. The remaining process is
the package-publication contract to activate only after maintainers approve a
public distribution channel.

## Versioning

SessionSleuth follows semantic versioning for the CLI and Python API.

- Patch: bug fix or compatible rule precision improvement.
- Minor: new adapter, rule, output, or compatible schema field.
- Major: incompatible CLI, rule meaning, or report-schema change.

Versioned schema constants remain stable. A breaking report shape receives a
new schema ID instead of mutating `v1` silently.

## Maintainer Checklist

1. Update `CHANGELOG.md` and `src/sessionsleuth/__init__.py`.
2. Run the complete commands in `docs/VALIDATION.md`.
3. Confirm `sessionsleuth doctor` against supported local adapters.
4. Generate fixture reports and run the public-hygiene scanner.
5. Build wheel and sdist; install the wheel into a clean virtual environment.
6. Generate CycloneDX SBOM, release manifest, and SHA-256 checksums.
7. Review artifact contents for source logs, keys, caches, internal paths, and
   unrelated repositories.
8. Confirm the public package release has been approved.
9. Tag `vX.Y.Z` from the approved release commit and push the tag.
10. Let a protected release environment publish through PyPI trusted publishing;
    do not store a long-lived PyPI token.
11. Verify the PyPI metadata, `pipx run sessionsleuth --version`, release
    checksums, and provenance attestations.

## Build Commands

```bash
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
python -m build
python scripts/build_sbom.py --output dist/sessionsleuth-sbom.cdx.json
python scripts/build_release_manifest.py --directory dist \
  --output dist/release-manifest.json
sha256sum dist/*

sessionsleuth case build --workspace . --output ../release-case \
  --artifact wheel=dist/sessionsleuth-0.11.0-py3-none-any.whl \
  --artifact sdist=dist/sessionsleuth-0.11.0.tar.gz \
  --artifact sbom=dist/sessionsleuth-sbom.cdx.json \
  --artifact manifest=dist/release-manifest.json
sessionsleuth case verify ../release-case --workspace .
```

Name every artifact explicitly. Keep the case outside the repository so its
creation does not change the captured workspace.

Build isolation can download the pinned build-system range. The runtime wheel
must show `Requires-Dist` only for explicitly selected extras.

## Future PyPI Setup

No PyPI project or publisher is assumed by the current Research Preview. If
public package distribution is approved, create the project and bind trusted
publishing to the canonical repository and active release workflow:

| Field | Value |
|---|---|
| Owner | `Marker-Inc-Korea` |
| Repository | `Marker-Inc-Korea/sessionsleuth` |
| Workflow | active protected release workflow |
| Environment | `pypi` |

Protect the `pypi` GitHub environment and require maintainer approval. The
future release workflow must request only `id-token: write` and the
repository-content access needed for artifacts and attestations.

## Rollback

If PyPI publishing is later enabled, releases are immutable. For a defective
release:

1. mark the release as yanked on PyPI;
2. document impact in GitHub and the changelog;
3. publish a corrected patch version;
4. never replace artifacts under an existing version or Git tag.
