# Commit-Bound CI Evidence

SessionSleuth can accept successful CI checks as completion-gate evidence, but
only after an operator verifies an explicit artifact against a repository-owned
trust policy. A CI JSON file is never trusted merely because it exists.

```mermaid
flowchart LR
    A[Repository policy and clean commit] --> B[CI checks]
    B --> C[Raw-free CI evidence JSON]
    C --> D[GitHub attestation or external HMAC]
    D --> E[Local trust-policy verification]
    E --> F[Private verification receipt]
    F --> G[Stop gate for the same clean commit]
```

This integration is opt-in. Without `.sessionsleuth/ci-trust.json`, external CI
evidence cannot satisfy a gate check.

## Trust Policy

Each issuer allowlists all of the following:

- verification kind and CI provider;
- exact repository and check IDs;
- maximum artifact age;
- exact source ref and protected-ref requirement when configured;
- exact GitHub signer workflow and self-hosted-runner policy, or an external
  HMAC key ID.

The trust file is strict JSON, rejects unknown fields and duplicate issuer IDs,
and is included in the local receipt by digest. `trust-init` never overwrites an
existing trust file.

## GitHub Artifact Attestations

Initialize trust for one workflow. GitHub verification denies self-hosted
runners by default; omit that restriction only with the explicit
`--allow-self-hosted-runners` option.

```bash
sessionsleuth ci trust-init \
  --issuer github-main \
  --kind github-attestation \
  --provider github-actions \
  --repository Marker-Inc-Korea/sessionsleuth \
  --check-id python-tests \
  --signer-workflow Marker-Inc-Korea/sessionsleuth/.github/workflows/tests.yml \
  --source-ref refs/heads/main \
  --require-protected-ref
```

After the configured check succeeds, emit the content-minimized artifact and
attest that exact file in the trusted workflow:

```yaml
permissions:
  contents: read
  id-token: write
  attestations: write

steps:
  - uses: actions/checkout@v4
  - run: python -m pip install ./sessionsleuth
  - run: python -m pytest
  - run: >-
      sessionsleuth ci emit
      --check python-tests=passed
      --output ci-evidence.json
  - uses: actions/attest@v4
    with:
      subject-path: ci-evidence.json
  - uses: actions/upload-artifact@v4
    with:
      name: sessionsleuth-ci-evidence
      path: ci-evidence.json
```

Download the artifact, then verify and import it from the target worktree:

```bash
sessionsleuth ci verify ci-evidence.json --issuer github-main
sessionsleuth ci status
```

Verification invokes `gh attestation verify` with fixed, shell-free arguments
for the trusted repository, signer workflow, source commit, optional source ref,
and self-hosted-runner restriction. `gh` can use GitHub's API; an operator can
instead provide a previously obtained bundle with `--bundle` for offline
verification. See GitHub's [artifact attestation guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations),
[security-level guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/increase-security-rating),
and [`gh attestation verify` reference](https://cli.github.com/manual/gh_attestation_verify).

## GitLab And Generic HMAC

GitLab and generic CI can use a shared HMAC key kept outside the repository. The
key file must contain at least 32 bytes and have mode `0600` or stricter.

```bash
sessionsleuth ci trust-init \
  --issuer gitlab-main \
  --kind hmac-sha256 \
  --provider gitlab-ci \
  --repository group/project \
  --check-id python-tests \
  --source-ref main \
  --require-protected-ref \
  --hmac-key-file /secure/session-ci.key

sessionsleuth ci emit \
  --check python-tests=passed \
  --hmac-key-file "$SESSION_SLEUTH_CI_KEY_FILE" \
  --output ci-evidence.json

sessionsleuth ci verify ci-evidence.json \
  --issuer gitlab-main \
  --hmac-key-file /secure/session-ci.key
```

Use a protected, masked file variable and do not expose the key to untrusted
fork or merge-request jobs. The protected-ref field is CI metadata authenticated
by the HMAC, not an independent platform attestation. Anyone holding the shared
key can forge evidence; HMAC provides integrity and shared-secret authentication,
not a digital signature or non-repudiation. GitLab's provenance facilities are
described in its [SLSA documentation](https://docs.gitlab.com/ci/pipeline_security/slsa/)
and [predefined variable reference](https://docs.gitlab.com/ci/variables/predefined_variables/).

## Gate Eligibility

A verified receipt satisfies only explicit required checks when all conditions
remain true:

1. The evidence matches the trusted provider, repository, issuer, ref policy,
   and allowed check IDs.
2. Its policy digest equals the current `.sessionsleuth/policy.json`, and every
   check ID still exists in that policy.
3. Its commit equals the current Git `HEAD`, it has not expired, and its
   cryptographic verifier succeeds.
4. The current worktree snapshot is complete and has no tracked or untracked
   changes.
5. The stored receipt still matches the current trust-policy digest.

CI evidence does not satisfy the generic fallback validator because a fallback
has no stable check identity to attest. A later local change, policy change,
trust-policy change, commit change, or expiry makes the receipt ineligible.
`sessionsleuth ci status --format json` distinguishes structurally valid
receipts from `gate_eligible` receipts for the current worktree.

## Stored Data And Limits

The CI artifact contains repository and run locators, commit and policy digests,
check IDs/statuses, ref metadata, and integrity fields. It contains no command,
log, prompt, tool result, or source content. Review it before publishing because
repository, workflow, ref, run, and check names can still be confidential.

The imported private receipt omits repository, ref, and run locators. It stores
only verification and binding digests, issuer/provider, commit, successful check
IDs, verifier kind, timestamps, and expiry. Reads, verifier output, process time,
artifact size, receipt count, and bundle size are bounded. Private receipt files
use mode `0600` under the existing workspace-hashed state directory.

Machine-readable contracts are available with:

```bash
sessionsleuth schema ci-trust-policy
sessionsleuth schema ci-evidence
sessionsleuth schema ci-verification-receipt
sessionsleuth schema ci-status
```
