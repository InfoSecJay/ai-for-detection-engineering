# TF-16: Rule Health by Day

| | |
|---|---|
| Builds | `rule-alert-daily` (rollup index) |
| Kind | Continuous pivot, reset nightly |
| Source | `.alerts-security.alerts-default` (all workflow states, all rule types) |
| Grain | One row per rule x day |
| Feeds | [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) (volume, silence, surge, latency), [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) (FP rate per rule), [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) (time to close, agent share), [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) |
| Replaces | UC-01's "scheduled ES|QL jobs write to a metrics index" (ES|QL cannot write) and its per-rule baseline lookup (computed at query time from these rows instead) |

**Why it exists.** Every program metric about rules starts with "per rule, per day: how many alerts, on how many entities, how fast, closed how". Computing it once means the tuning loop, the health review, and the monthly report use the same numbers.

## What you do

**1. Create the destination index** (`keyword` rule_id and rule_name; `date` day and last_updated; `long` counts; `float` latency and time-to-close fields).

**2. Transform.**

```json
PUT _transform/tf-16-rule-alert-daily
{
  "description": "Per rule per day volume, entity spread, latency, and dispositions. Feeds UC-01, UC-03, UC-20, UC-22.",
  "source": {
    "index": [".alerts-security.alerts-default"],
    "query": { "range": { "@timestamp": { "gte": "now-400d/d" } } },
    "runtime_mappings": {
      "latency_s": { "type": "double", "script": {
        "source": "if (doc['kibana.alert.original_time'].size() > 0) { emit((doc['@timestamp'].value.toInstant().toEpochMilli() - doc['kibana.alert.original_time'].value.toInstant().toEpochMilli()) / 1000.0); }" } },
      "close_s": { "type": "double", "script": {
        "source": "if (doc.containsKey('kibana.alert.workflow_status_updated_at') && doc['kibana.alert.workflow_status_updated_at'].size() > 0 && doc['kibana.alert.workflow_status'].value == 'closed') { emit((doc['kibana.alert.workflow_status_updated_at'].value.toInstant().toEpochMilli() - doc['@timestamp'].value.toInstant().toEpochMilli()) / 1000.0); }" } }
    }
  },
  "dest": { "index": "rule-alert-daily", "pipeline": "tf-set-last-updated" },
  "frequency": "10m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "day", "max_age": "400d" } },
  "pivot": {
    "group_by": {
      "rule_id": { "terms": { "field": "kibana.alert.rule.rule_id" } },
      "day": { "date_histogram": { "field": "@timestamp", "calendar_interval": "1d" } } },
    "aggregations": {
      "alert_count":    { "value_count": { "field": "kibana.alert.uuid" } },
      "distinct_hosts": { "cardinality": { "field": "host.name" } },
      "distinct_users": { "cardinality": { "field": "user.name" } },
      "closed_count":   { "filter": { "term": { "kibana.alert.workflow_status": "closed" } } },
      "closed_fp_count": { "filter": { "term": { "kibana.alert.workflow_reason": "false_positive" } } },
      "ai_closed_count": { "filter": { "bool": { "filter": [
                           { "term": { "kibana.alert.workflow_status": "closed" } },
                           { "term": { "kibana.alert.workflow_tags": "ai-triage" } } ] } } },
      "emulation_count": { "filter": { "term": { "kibana.alert.workflow_tags": "emulation-run" } } },
      "latency_pct_s":  { "percentiles": { "field": "latency_s", "percents": [50, 95] } },
      "close_pct_s":    { "percentiles": { "field": "close_s", "percents": [50, 90] } },
      "rule_name":      { "top_metrics": { "metrics": [ { "field": "kibana.alert.rule.name" } ], "sort": { "@timestamp": "desc" } } }
    }
  }
}
```

The `close_s` field depends on a workflow-status update timestamp on alerts; if your version does not have one, drop it and take time-to-close from your case system instead (verify against release notes).

**3. Add to the nightly job** (reset and start) so closures, close times, and tags added after alert creation (`ai-triage`, `emulation-run`) are current.

Every field read here is a mapped `kibana.alert.*` or ECS field ([alert field reference](integrations.md#9-alerts-which-fields-and-which-are-mapped)). `kibana.alert.rule.rule_id` is the key because it survives rule renames and reinstalls; `kibana.alert.rule.name` is carried for display only.

## What you get

```json
{ "rule_id": "a1b2c3d4-0001", "day": "2027-01-13T00:00:00Z", "rule_name": { "kibana.alert.rule.name": "Suspicious PowerShell Download Cradle" },
  "alert_count": 23, "distinct_hosts": 9, "distinct_users": 7, "closed_count": 21, "closed_fp_count": 15,
  "ai_closed_count": 12, "emulation_count": 1, "latency_pct_s": { "50.0": 41, "95.0": 188 }, "close_pct_s": { "50.0": 540, "90.0": 7200 } }
```

**Check it worked:** for one rule and yesterday, count alerts and closed-as-FP directly in ES|QL; numbers must match after the nightly reset.

## How consumers read it

**Silence (UC-01 H1).** Active rules with a 30-day baseline that have fired zero times in 7 days. Rules with no rows at all are found by joining the rule inventory:

```esql
FROM rule-alert-daily
| WHERE day >= NOW() - 37 days
| EVAL recent = day >= NOW() - 7 days
| STATS Esql.last_fire = MAX(day),
        Esql.base_total = SUM(CASE(recent, 0, alert_count)),
        Esql.recent_total = SUM(CASE(recent, alert_count, 0))
  BY rule_id
| EVAL Esql.base_daily_avg = ROUND(Esql.base_total / 30.0, 2)
| WHERE Esql.recent_total == 0 AND Esql.base_daily_avg >= 1
| SORT Esql.base_daily_avg DESC
```

**Surge (UC-01 H2).** Yesterday versus the 30-day mean and standard deviation, with zero days counted (divide by 30, not by rows):

```esql
FROM rule-alert-daily
| WHERE day >= NOW() - 31 days AND day < DATE_TRUNC(1 day, NOW())
| EVAL yday = day >= DATE_TRUNC(1 day, NOW() - 1 day),
       base = CASE(yday, 0, alert_count), base_sq = CASE(yday, 0, alert_count * alert_count)
| STATS Esql.yday = SUM(CASE(yday, alert_count, 0)), s = SUM(base), ss = SUM(base_sq) BY rule_id
| EVAL mean = s / 30.0, sd = SQRT(GREATEST(ss / 30.0 - mean * mean, 0))
| EVAL Esql.z = ROUND((Esql.yday - mean) / GREATEST(sd, 1.0), 1)
| WHERE Esql.yday >= 20 AND Esql.z >= 3
```

**FP rate for the tuning queue (UC-03).** 30-day `closed_fp_count / closed_count` per rule, with agent closures shown separately so a tuning proposal never rests on agent dispositions alone.

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Every 10 minutes | Platform |
| Nightly | Reset and start | CI schedule |
| Daily | Silence and surge queries feed the UC-01 morning review ([Playbook 02](../playbooks/02-daily-detection-operations.md)) | DE on duty |
| Weekly | FP-rate list feeds the tuning loop ([Playbook 03](../playbooks/03-weekly-tuning-loop.md)) | DE |
| Monthly | UC-22 report reads the month's rows | DE lead |

## Gotchas

- Silence needs the rule inventory: a rule that has never fired has no rows. Join `lookup-rule-inventory` (managed from the rule repository) to list enabled rules with no rows at all.
- Emulation alerts inflate volume on test days; subtract `emulation_count` in health metrics.
- `distinct_users` here is raw `user.name`. For concentration analysis per canonical identity use [TF-01](tf-01-entity-alert-daily.md).

## Other SIEMs

A daily summary per rule of alert volume, distinct entities, alert latency, and dispositions, re-run nightly to capture closures.
