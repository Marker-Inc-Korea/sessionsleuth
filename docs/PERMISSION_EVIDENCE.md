# Permission Regression Evidence

SessionSleuth can independently verify the content-minimized policy regression
artifacts produced by Agent Permission Profiler. This connects session-derived
capability drift to a completion evidence case without importing either
package's internal code.

## Workflow

Create and replay a proposal with Agent Permission Profiler first:

```bash
agent-perm cohort \
  --train session-old-1.jsonl session-old-2.jsonl \
  --holdout session-new.jsonl \
  --workspace /path/to/project \
  --output-dir permission-profile

agent-perm regression create \
  --policy permission-profile/policy.json \
  --simulation permission-profile/holdout-simulation.json \
  --output permission-profile/regression-case.json
```

Verify those three public contracts against the same explicit workspace:

```bash
sessionsleuth permission-evidence verify \
  --case permission-profile/regression-case.json \
  --policy permission-profile/policy.json \
  --simulation permission-profile/holdout-simulation.json \
  --workspace /path/to/project \
  --output permission-evidence.json
```

The output path must not already exist. A failed regression still produces an
integrity-valid receipt and exits with SessionSleuth's integrity status so a CI
or completion gate can distinguish it from malformed input.

## Verified Properties

- the case, policy, and simulation use supported public schema IDs and exact
  top-level field sets
- the case declares that its source artifacts were content-minimized
- the policy digest matches both case and simulation
- the explicit workspace matches the proposal binding
- blocked and indeterminate occurrences do not exceed the case baseline
- deterministic coverage does not fall below the baseline
- the proposal identifies itself as an observed lower bound

The receipt itself has a domain-separated SHA-256 integrity field and can be
copied into a completion case as an explicit artifact.

## Non-Authorization Boundary

`status=verified` means the external artifacts are mutually consistent and the
current replay did not regress beyond its recorded baseline. It does not mean
that every grant is necessary, that missing permissions are safe to deny, or
that a runtime should enforce the proposal.

The `content_minimized_declaration` check verifies the producer's declaration;
it is not an independent semantic scan of every nested external field. Keep the
source artifacts access-controlled even when the receipt itself contains only
digests and aggregate measurements.

For that reason every receipt has `authorization_ready=false`, including a
fully verified one. Permission approval remains an administrator decision and
runtime enforcement remains the responsibility of a sandbox or authorization
layer.
