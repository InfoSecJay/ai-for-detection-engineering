# TF-18: Last Validated per Rule

| | |
|---|---|
| Builds | `lookup-rule-validation` (lookup index, keyed `rule_id`) |
| Kind | Continuous pivot |
| Source | `.alerts-security.alerts-default`, alerts produced by validation runs (workflow tag `emulation-run`) |
| Grain | One row per rule |
| Feeds | [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) regression scheduling, [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) coverage confidence (validated versus claimed), [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) |

**Why it exists.** "We have a rule for T1003.001" and "that rule fired on a test in the last 30 days" are different claims. Coverage confidence (UC-06) should only count the second. UC-26 needs to know which rules have gone longest without a passing test so the scheduled regression picks them first.

## What you do

**Prerequisite.** UC-26's runner tags every alert produced during a validation run with the workflow tag `emulation-run` and writes the run marker into `labels.validation_run_id` (see the [catalog conventions](../correlation-rules/correlation-rule-catalog.md#3-alerts-closed-by-a-triage-agent) for the tag mechanism). Without the tag, test alerts are indistinguishable from real ones.

**1. Create the lookup index** (`"index.mode": "lookup"`; `rule_id` keyword; `last_validated`, `first_validated` date; `validation_runs_90d` long; `last_run_id` keyword; `last_updated` date).

**2. Destination pipeline:**

```json
PUT _ingest/pipeline/tf-18-validation
{ "processors": [
  { "dot_expander": { "field": "*", "path": "latest" } },
  { "rename": { "field": "latest.labels.validation_run_id", "target_field": "last_run_id", "ignore_missing": true } },
  { "remove": { "field": "latest", "ignore_missing": true } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**3. Transform.**

```json
PUT _transform/tf-18-rule-validation
{
  "description": "Most recent validation-run alert per rule. Feeds UC-26 and UC-06.",
  "source": {
    "index": [".alerts-security.alerts-default"],
    "query": { "term": { "kibana.alert.workflow_tags": "emulation-run" } }
  },
  "dest": { "index": "lookup-rule-validation", "pipeline": "tf-18-validation" },
  "frequency": "15m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "rule_id": { "terms": { "field": "kibana.alert.rule.rule_id" } } },
    "aggregations": {
      "last_validated":  { "max": { "field": "@timestamp" } },
      "first_validated": { "min": { "field": "@timestamp" } },
      "validation_runs_90d": { "filter": { "range": { "@timestamp": { "gte": "now-90d" } } },
                               "aggs": { "runs": { "cardinality": { "field": "labels.validation_run_id" } } } },
      "latest": { "top_metrics": { "metrics": [ { "field": "labels.validation_run_id" } ], "sort": { "@timestamp": "desc" } } }
    }
  }
}
```

The `validation_runs_90d` count is only refreshed when a rule gets a new validation alert. Treat it as "runs in the 90 days before the last validation", or drop it and count runs at query time from TF-16's `emulation_count`.

## What you get

```json
{ "rule_id": "a1b2c3d4-0001", "last_validated": "2027-01-12T03:14:00Z", "first_validated": "2026-06-01T02:00:00Z",
  "last_run_id": "dv-2027-0112-0007" }
```

**Check it worked:** run one validation test for one rule; within 15 minutes its `last_validated` equals the run time.

## How consumers read it

Rules not validated in 30 days, highest severity first (UC-26 regression queue, UC-06 "claimed only" coverage):

```esql
FROM lookup-rule-inventory
| WHERE enabled == true AND rule_class == "detection"
| LOOKUP JOIN lookup-rule-validation ON rule_id
| EVAL Esql.days_since_validated = DATE_DIFF("day", last_validated, NOW())
| WHERE last_validated IS NULL OR Esql.days_since_validated > 30
| SORT severity_rank DESC, Esql.days_since_validated DESC
```

`lookup-rule-inventory` is the managed inventory loaded from the rule repository (see the [README](README.md#managed-lookups-not-transforms)). Reading a lookup index with `FROM` is allowed.

## Running it in production

| When | What | Who |
|---|---|---|
| Every 15 minutes | Transform | Platform |
| Nightly | UC-26 scheduled regression picks the 50 rules with the oldest `last_validated` | Validation runner |
| Monthly | UC-06 coverage report shows "validated in 30 days" next to "claimed" per technique | DE lead |

## Gotchas

- A validation alert proves the rule fired, not that it fired for the right reason. UC-26's assertion step (expected entities, no unexpected rules) is what makes the run a pass; record failures in the runner, not here.
- Validation alerts must not feed tuning or correlation as real activity. CORR-7A labels them; TF-16 subtracts them.

## Other SIEMs

A per-rule table of the most recent alert produced by a tagged test run.
