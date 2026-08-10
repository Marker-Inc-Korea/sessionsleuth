# Gate Policy Replay

Policy replay estimates how a candidate completion-gate policy would have
changed prior Stop decisions. It reads existing private, hash-chained ledgers
and never executes a policy command, test, hook, or model.

## Workflow

Keep an immutable copy of the deployed policy, prepare a candidate, and replay
the current workspace's private ledger cohort:

```bash
cp .sessionsleuth/policy.json baseline-policy.json
cp baseline-policy.json candidate-policy.json
# Edit candidate-policy.json.

sessionsleuth policy replay \
  --baseline baseline-policy.json \
  --candidate candidate-policy.json
```

By default, SessionSleuth discovers up to 64 `events.jsonl` files under the
current workspace's hashed private state directory. Select exported or specific
ledgers explicitly by repeating `--ledger`, or choose another private state root
with `--state-dir`:

```bash
sessionsleuth policy replay \
  --baseline baseline-policy.json \
  --candidate candidate-policy.json \
  --ledger case-a/events.jsonl \
  --ledger case-b/events.jsonl \
  --format json \
  --fail-on-change \
  --fail-on-indeterminate
```

`--fail-on-change` returns exit 1 when at least one exact candidate decision
changes. `--fail-on-indeterminate` returns exit 1 when a decision cannot be
replayed exactly or the selected cohort contains no gate decisions.

## What Is Exact

The private ledger deliberately stores path-set and command hashes rather than
raw paths or commands. It does retain the structural classification produced at
event time: policy digest, required and matched check IDs, exemption/generic
flags, mutation/validation status, ordered workspace digest, and every prior
gate decision.

A replay is exact for the stored contract when the baseline and candidate have
the same:

- required check IDs and path-pattern mapping;
- unverified-path exemptions;
- normalized required-check command argv.

Within that boundary, changing `mode` between `enforce` and `advisory`, changing
`max_retries`, reordering equivalent entries, or changing non-required checks
can be recalculated. For every historical Stop, SessionSleuth first reproduces
the observed baseline verdict, reasons, missing checks, evidence cycle, and
retry count. Only a reproducible baseline is used for a candidate verdict.

## Indeterminate Results

SessionSleuth returns no candidate verdict when exact replay would require data
the privacy contract omitted:

| Reason code | Meaning |
|---|---|
| `path_mapping_not_replayable` | Candidate path requirements or exemptions differ, but raw paths are unavailable |
| `command_mapping_not_replayable` | Candidate required command matching differs, but raw commands are unavailable |
| `baseline_policy_mismatch` | The observed decision was issued under another policy digest |
| `baseline_decision_not_reproducible` | The stored local events do not reproduce the observed decision |
| `prior_decision_not_replayable` | Earlier uncertainty makes the candidate retry history ambiguous |

Verified external CI receipts are separate private state and are not copied into
the event ledger. A baseline decision that depended on one therefore becomes
`baseline_decision_not_reproducible`, rather than being incorrectly ranked as a
candidate regression. Re-run validation or use a live advisory shadow period
for path/command changes and external-evidence scenarios.

## Output And Privacy

The report includes policy contract digests, aggregate verdict counts, hashed
ledger/workspace/session locators, and per-decision observed/candidate outcomes.
It omits input ledger paths, raw file paths, and raw commands. A changed result
means the deterministic gate outcome changes for stored structural evidence; it
does not measure test adequacy, code correctness, developer productivity, or
incident risk.

Each ledger remains subject to the 16 MiB and 100,000-event bounds. A cohort is
limited to 64 ledgers, and replay stops before more than 2,000,000 cumulative
estimated event-decision evaluation units. The estimate conservatively reserves
both baseline and candidate passes. Unsafe files, symlinks, broken hash chains,
identity changes, concurrent changes, and exceeded limits fail explicitly.

The machine-readable contract is available with:

```bash
sessionsleuth schema gate-policy-replay
```
