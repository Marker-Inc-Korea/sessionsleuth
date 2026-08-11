# Real-Task Calibration

SessionSleuth calibration measures a fixed set of session-audit outputs against
independently reviewed labels. It does not ask the same model to create the gold
labels and then score itself.

## Workflow

Create normal session-audit receipts first. Record wall time and provider cost
outside the audit when those measurements are available.

```bash
sessionsleuth calibrate template audit-*.json \
  --suite-id team-real-tasks-v1 \
  --output cohort.json
```

The template copies no raw conversation text. Each requirement is identified by
the source-artifact SHA-256 and the source line of its first cited user message.
The generated status and verdict are predictions, not labels. A person who did
not produce the original audit must review them, replace incorrect values, and
remove `label_review_required` and `outcome_review_required`. SessionSleuth
refuses to score a template while either marker remains.

Then score the reviewed suite:

```bash
sessionsleuth calibrate score cohort.json --output calibration-report.json
```

Exit status is `0` when every configured threshold is met, `1` when a measured
threshold fails, and `2` when the suite or an audit is invalid.

## Suite Contract

```json
{
  "schema": "sessionsleuth.calibration-suite.v1",
  "suite_id": "team-real-tasks-v1",
  "thresholds": {
    "minimum_cases": 20,
    "minimum_status_accuracy": 0.8,
    "minimum_active_recall": 0.8,
    "maximum_false_pass_rate": 0.05,
    "maximum_indeterminate_rate": 0.3
  },
  "cases": [
    {
      "id": "task-001",
      "audit": "audits/task-001.json",
      "requirements": [
        {
          "source_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "source_line": 41,
          "expected_status": "active"
        }
      ],
      "expected_verdict": "fail",
      "latency_seconds": 83.2,
      "cost_usd": 0.31
    }
  ]
}
```

Audit paths are resolved relative to the suite file. Inputs must be regular,
non-symlink JSON files within bounded sizes. One suite accepts at most 1,000
cases and 128 labelled requirements per case.

## Metrics

| Metric | Meaning |
|---|---|
| Status accuracy | Correct active, superseded, or cancelled labels divided by all gold labels; a missing prediction is incorrect |
| Active precision | Correctly active anchors divided by all predicted-active anchors |
| Active recall | Correctly active anchors divided by all gold-active anchors |
| False-pass rate | Expected non-pass cases that SessionSleuth passed |
| Verdict accuracy | Exact pass, fail, or indeterminate agreement |
| Indeterminate rate | Fraction of audits that remained indeterminate |
| Latency and cost | Mean and p95 wall time, and total and mean supplied provider cost |

Status accuracy and active recall include Wilson 95% intervals. A metric with no
eligible denominator remains `null`; a configured threshold on that metric
fails rather than treating missing evidence as success.

## Cohort Policy

Use real delegated tasks from the intended environment and define the sampling
window before examining results. Include successful work, known omissions,
superseded instructions, cancellations, non-Git output folders, and ambiguous
sessions. Do not publish raw session logs or reversible workspace paths with the
report.

A passing cohort supports only that sampled distribution, reviewer versions,
policy, and time window. It does not establish universal semantic accuracy or
authorize autonomous release, compliance, or security decisions.
