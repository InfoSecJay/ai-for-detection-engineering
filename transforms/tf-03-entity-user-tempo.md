# TF-03: Principal Tempo by Minute, and Daily Peaks

| | |
|---|---|
| Builds | `entity-user-tempo-minute` (48-hour rollup), `entity-user-tempo-peaks-daily` (rollup) |
| Kind | Two continuous pivots; the second reads the first |
| Source | AWS integration CloudTrail logs (`logs-aws.cloudtrail-*`), where `event.action` is the API name; add `logs-azure.activitylogs-*` and `logs-gcp.audit-*` the same way. `canonical_user_id` is stamped by the `@custom` pipeline ([integration map](integrations.md#4-cloud-control-plane)) |
| Grain | Principal x minute; then principal x day |
| Feeds | [Entity behavior profile](../concepts/entity-behavior-profile.md) Layer 2b, threshold tuning for [CORR-7C](../correlation-rules/tier7-agentic-tempo/corr_7c_cloud_api_burst_by_principal.md) |

**Why it exists.** AI-driven operators act at machine speed (56 API calls in 141 ms in one documented case; OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). A daily row hides that. This pair answers "is this principal's peak speed today far above its own history" without keeping 14 days of minute rows. Sub-second bursts are still detected by CORR-7C over raw events; this is context and tuning data, not the detection.

## What you do

**1. Create both destination indexes** (`keyword` principal, `date` minute or day, `long` and `float` metrics, `last_updated`).

**2. Minute transform.**

```json
PUT _transform/tf-03a-entity-user-tempo-minute
{
  "description": "Calls per principal per minute. 48h retention.",
  "source": {
    "index": ["logs-aws.cloudtrail-*"],
    "query": { "bool": { "filter": [
      { "exists": { "field": "canonical_user_id" } },
      { "range": { "@timestamp": { "gte": "now-2d" } } }
    ] } }
  },
  "dest": { "index": "entity-user-tempo-minute", "pipeline": "tf-set-last-updated" },
  "frequency": "1m",
  "sync": { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "minute", "max_age": "48h" } },
  "pivot": {
    "group_by": {
      "canonical_user_id": { "terms": { "field": "canonical_user_id" } },
      "minute": { "date_histogram": { "field": "@timestamp", "fixed_interval": "1m" } }
    },
    "aggregations": {
      "calls":              { "value_count": { "field": "event.action" } },
      "distinct_actions":   { "cardinality": { "field": "event.action" } },
      "distinct_accounts":  { "cardinality": { "field": "cloud.account.id" } },
      "sensitive_calls":    { "filter": { "terms": { "event.action": [
                               "GetCallerIdentity", "ListUsers", "ListAccessKeys", "CreateAccessKey",
                               "GetSecretValue", "DescribeInstanceAttribute", "AssumeRole" ] } } }
    }
  }
}
```

The sensitive-action list is an example. Maintain yours as a reviewed list; the same list should drive CORR-7C.

**3. Daily peaks transform** (reads the minute index; sync on its `last_updated`).

```json
PUT _transform/tf-03b-entity-user-tempo-peaks-daily
{
  "description": "Daily peak and p95 of per-minute tempo per principal.",
  "source": { "index": ["entity-user-tempo-minute"] },
  "dest": { "index": "entity-user-tempo-peaks-daily", "pipeline": "tf-set-last-updated" },
  "frequency": "15m",
  "sync": { "time": { "field": "last_updated", "delay": "60s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "day", "max_age": "45d" } },
  "pivot": {
    "group_by": {
      "canonical_user_id": { "terms": { "field": "canonical_user_id" } },
      "day": { "date_histogram": { "field": "minute", "calendar_interval": "1d" } }
    },
    "aggregations": {
      "peak_calls_per_min":     { "max": { "field": "calls" } },
      "p95_calls_per_min":      { "percentiles": { "field": "calls", "percents": [95] } },
      "peak_sensitive_per_min": { "max": { "field": "sensitive_calls" } },
      "peak_accounts_per_min":  { "max": { "field": "distinct_accounts" } },
      "active_minutes":         { "value_count": { "field": "calls" } }
    }
  }
}
```

Start 3a, wait for its first checkpoint, then start 3b.

## What you get

```json
{ "canonical_user_id": "svc-deploy-01", "day": "2027-01-14T00:00:00Z",
  "peak_calls_per_min": 212, "p95_calls_per_min": { "95.0": 38 }, "peak_sensitive_per_min": 3,
  "peak_accounts_per_min": 1, "active_minutes": 288 }
```

**Check it worked:** pick the busiest minute for one principal from raw logs (ES|QL `STATS COUNT(*) BY DATE_TRUNC(1 minute, @timestamp)`), and confirm it equals today's `peak_calls_per_min`.

## How consumers read it

```esql
FROM entity-user-tempo-peaks-daily
| WHERE canonical_user_id == ?user AND day >= NOW() - 15 days
| EVAL is_today = day >= DATE_TRUNC(1 day, NOW())
| STATS Esql.peak_today = MAX(CASE(is_today, peak_calls_per_min, 0)),
        Esql.peak_14d_max = MAX(CASE(is_today, 0, peak_calls_per_min)),
        Esql.sensitive_today = MAX(CASE(is_today, peak_sensitive_per_min, 0)),
        Esql.sensitive_14d_max = MAX(CASE(is_today, 0, peak_sensitive_per_min))
| EVAL Esql.tempo_ratio = ROUND(Esql.peak_today * 1.0 / GREATEST(Esql.peak_14d_max, 1), 1)
```

For CORR-7C tuning: once a month, list principals whose `peak_14d_max` already exceeds the rule threshold. Those are your automation principals; class them in [TF-12](tf-12-identity-alias.md) instead of raising the threshold for everyone.

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | 3a every minute, 3b every 15 minutes | Platform |
| Daily | Both healthy; minute index under 48 hours deep | DE on duty |
| Monthly | CORR-7C threshold review against `peak_14d_max` | DE |

## Gotchas

- A 1-minute frequency over high-volume audit logs is real load. Start with the principals that matter (humans and NHIs with `is_privileged`) by adding a filter, then widen.
- No public tuned thresholds exist for machine-speed features. `tempo_ratio` is context for the triage agent, not an alert.

## Other SIEMs

Minute-grain summary table with 2-day retention, plus a daily summary of its maximum and 95th percentile.
