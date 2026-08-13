# Requirement-to-Proof

Requirement-to-Proof complements SessionSleuth's semantic session audit with a
deterministic evidence layer. It does not replace the fresh Codex or Claude Code
reviewer.

## Trust Model

The session audit determines requirement meaning and lifecycle. A proof plan
copies the exact active requirement IDs, text, and acceptance criteria from that
integrity-checked audit. Verification reloads the source audit and rejects a plan
that deleted, reordered, or rewrote any active requirement.

The proof engine then evaluates only four declarative proof kinds:

- `file_exists`: a bounded regular non-symlink file exists;
- `file_absent`: the workspace-relative path does not exist;
- `file_contains`: a bounded UTF-8 regular file contains an exact literal; and
- `policy_check`: an ID resolved from the validated project gate policy.

Plans cannot contain shell commands, absolute paths, `..` traversal, symlink
targets, or unknown fields. Every parent path component is held through a
descriptor-relative non-symlink directory handle while the leaf is read, so a
checked parent cannot be replaced to redirect the read outside the workspace.
Policy commands run without a shell, with bounded stdout and timeout, only when
`--run-trusted-policy-checks` is explicit. The receipt hashes observed content
rather than copying it and binds results to the workspace snapshots before and
after verification. If sticky mutation observation is unavailable, no proof
plan can pass even when the endpoint snapshots match.

## Workflow

Run a semantic audit first:

```bash
sessionsleuth verify-current --workspace /path/to/project
```

Create a plan from the latest retained audit. `--proof` is repeatable:

```bash
sessionsleuth proof init --workspace /path/to/project \
  --output /path/to/proof-plan.json \
  --proof R1=file_exists:docs/runbook.md \
  --proof 'R2=file_contains:README.md::proof verify' \
  --proof R3=policy_check:python-tests
```

An explicit audit copy can be selected with `--audit`. Verify file evidence
without executing project commands:

```bash
sessionsleuth proof verify /path/to/proof-plan.json \
  --workspace /path/to/project
```

Run registered project checks only after inspecting the policy:

```bash
sessionsleuth policy validate
sessionsleuth proof verify /path/to/proof-plan.json \
  --workspace /path/to/project --run-trusted-policy-checks \
  --format json --output /path/outside-project/proof-receipt.json
```

Verify the strict-JSON receipt digest and, optionally, bind it back to the exact
plan and current workspace state:

```bash
sessionsleuth proof receipt-verify /path/outside-project/proof-receipt.json \
  --plan /path/to/proof-plan.json --workspace /path/to/project
```

Receipt requirement and proof IDs are object keys, so duplicate identifiers are
not representable after strict JSON parsing. A changed workspace makes the live
binding check fail even when the original receipt digest remains intact.
Receipt output must be outside the verified workspace so writing it cannot make
its own just-created workspace binding stale.

A stable receipt stores one shared `snapshot`; a non-stable receipt stores the
separate `before` and `after` endpoints. This makes a contradictory
`stable=true` receipt with different endpoint hashes structurally invalid under
the public JSON Schema rather than relying on a comparison unavailable to JSON
Schema consumers.

The receipt digest detects accidental or uncoordinated modification; it is not a
signature and does not identify who created the receipt. An attacker who can
rewrite the receipt can also recompute this unkeyed digest. Use the optional
plan and live-workspace checks, trusted storage, and an external signing or
attestation system when provenance against a malicious writer is required.

The verifier exits `0` only for an overall `pass`, `1` for `fail` or
`indeterminate`, and `2` for invalid input or an unavailable source audit.
`receipt-verify` exits `3` for invalid integrity or stale binding.

## Interpretation

- `pass`: every declared proof for the requirement passed.
- `fail`: at least one declared proof failed.
- `indeterminate`: the requirement has no proof, execution was not enabled, or
  bounded evidence could not be established safely.

A passing proof receipt demonstrates only that the declared evidence predicates
held at the recorded workspace state. It does not prove that those predicates
are sufficient for the natural-language requirement. A user or organization
must review the mapping, and the separate semantic reviewer remains responsible
for meaning and implementation completeness.

## Public Smoke Cohort

The repository includes four deterministic regression cases:

```bash
PYTHONPATH=src python scripts/run_requirement_proof_benchmark.py
```

They cover explicit evidence, a buried missing artifact, absent approval
evidence, and a literal mismatch. This is a proof-engine smoke cohort, not an
LLM accuracy benchmark or a production reliability claim.
