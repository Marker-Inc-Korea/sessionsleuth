# Requirement Proof Smoke Cohort

This directory contains a small, public, deterministic regression cohort for
SessionSleuth's Requirement-to-Proof evaluator.

It is **not** an LLM accuracy benchmark and must not be cited as evidence that
session requirement recovery is universally accurate. The cases only verify
the executable contract that:

- explicit matching evidence can pass;
- a missing required artifact fails;
- an active requirement with no proof remains indeterminate; and
- a mismatched literal fails rather than being guessed as complete.

Run it from a source checkout:

```bash
python scripts/run_requirement_proof_benchmark.py
```

The runner creates isolated temporary workspaces, evaluates every case through
the same public proof engine used by the CLI, and exits non-zero on any expected
verdict mismatch.
