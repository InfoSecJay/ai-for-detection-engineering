# TF-01: Entity Alert History by Day

| | |
|---|---|
| Builds | `entity-alert-daily` (rollup index) |
| Kind | Continuous pivot, reset nightly |
| Source | `.alerts-security.alerts-default` (all workflow states) |
| Grain | One row per `canonical_user_id` x rule x day |
| Feeds | [Entity behavior profile](../concepts/entity-behavior-profile.md) Layer 3, [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) triage context, [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) entity concentration per rule |
| Replaces | The "prior alerts for this user" query each triage call used to run, and UC-03 scans of 30 days of alerts |

**Why it exists.** The triage agent needs "has this user had this rule before, and how was it closed" in one cheap read. UC-03 needs "how concentrated is this rule on a few users". Both come from the same row.

## What you do

**1. Create the destination index.**

```json
PUT entity-alert-daily
{
  "mappings": {
    "properties": {
      "canonical_user_id": { "type": "keyword" },
      "rule_id":           { "type": "keyword" },
      "day":               { "type": "date" },
      "alert_count":       { "type": "long" },
      "critical_high_count": { "type": "long" },
      "risk_score_max":    { "type": "float" },
      "risk_score_sum":    { "type": "float" },
      "closed_count":      { "type": "long" },
      "closed_fp_count":   { "type": "long" },
      "ai_closed_count":   { "type": "long" },
      "building_block_count": { "type": "long" },
      "technique_ids":     { "type": "flattened" },
      "last_updated":      { "type": "date" }
    }
  }
}
```

**2. Create the destination pipeline** (shared by every transform in this folder):

```json
PUT _ingest/pipeline/tf-set-last-updated
{
  "processors": [
    { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } }
  ]
}
```

**3. Create and start the transform.**

```json
PUT _transform/tf-01-entity-alert-daily
{
  "description": "Per user, per rule, per day alert counts with dispositions. Feeds the entity profile and UC-03.",
  "source": {
    "index": [".alerts-security.alerts-default"],
    "query": { "bool": { "filter": [
      { "exists": { "field": "user.name" } },
      { "range": { "@timestamp": { "gte": "now-100d/d" } } }
    ] } },
    "runtime_mappings": {
      "entity_user": { "type": "keyword", "script": {
        "source": "def c = params._source.canonical_user_id; if (c != null) { emit(c.toString()); } else if (doc['user.name'].size() > 0) { emit(doc['user.name'].value.toLowerCase()); }" } }
    }
  },
  "dest": { "index": "entity-alert-daily", "pipeline": "tf-set-last-updated" },
  "frequency": "5m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "day", "max_age": "100d" } },
  "pivot": {
    "group_by": {
      "canonical_user_id": { "terms": { "field": "entity_user" } },
      "rule_id":           { "terms": { "field": "kibana.alert.rule.rule_id" } },
      "day":               { "date_histogram": { "field": "@timestamp", "calendar_interval": "1d" } }
    },
    "aggregations": {
      "alert_count":         { "value_count": { "field": "kibana.alert.uuid" } },
      "critical_high_count": { "filter": { "terms": { "kibana.alert.severity": ["critical", "high"] } } },
      "risk_score_max":      { "max": { "field": "kibana.alert.risk_score" } },
      "risk_score_sum":      { "sum": { "field": "kibana.alert.risk_score" } },
      "closed_count":        { "filter": { "term": { "kibana.alert.workflow_status": "closed" } } },
      "closed_fp_count":     { "filter": { "term": { "kibana.alert.workflow_reason": "false_positive" } } },
      "ai_closed_count":     { "filter": { "bool": { "filter": [
                                 { "term": { "kibana.alert.workflow_status": "closed" } },
                                 { "term": { "kibana.alert.workflow_tags": "ai-triage" } } ] } } },
      "building_block_count": { "filter": { "term": { "kibana.alert.rule.building_block_type": "default" } } },
      "technique_ids":       { "terms": { "field": "kibana.alert.rule.threat.technique.id", "size": 20 } }
    }
  }
}

POST _transform/tf-01-entity-alert-daily/_start
```

`canonical_user_id` is a custom field, so it is not mapped on the alerts index; the runtime field reads it from `_source` (it rides along from the source event when the [ingest stamp](integrations.md#10-stamping-canonical_user_id-at-ingest-the-custom-pipeline) is in place) and falls back to lowercase `user.name`. Every other field here is a mapped `kibana.alert.*` or ECS field ([alert field reference](integrations.md#9-alerts-which-fields-and-which-are-mapped)).

Notes: the term query on `kibana.alert.workflow_tags` is safe in query DSL even though the field is multivalued (the multivalue trap is specific to ES|QL comparisons). Closing-reason values for `kibana.alert.workflow_reason` differ by version; check yours and adjust `false_positive` (verify against release notes).

**4. Add it to the nightly job** (reset and start; see [the nightly job](README.md#the-nightly-job)). The reset re-reads the source so alerts closed since yesterday are counted as closed. Do not run the delete step for this transform; retention handles old rows.

## What you get

```json
{
  "canonical_user_id": "u-10442",
  "rule_id": "a1b2c3d4-0001",
  "day": "2027-01-13T00:00:00Z",
  "alert_count": 3,
  "critical_high_count": 0,
  "risk_score_max": 47,
  "risk_score_sum": 141,
  "closed_count": 3,
  "closed_fp_count": 2,
  "ai_closed_count": 1,
  "building_block_count": 0,
  "technique_ids": { "T1078": 3 },
  "last_updated": "2027-01-14T02:05:11Z"
}
```

**Check it worked:** pick one user and one day, count their alerts with a direct ES|QL query on the alerts index, and compare with the row. They must match exactly (after the nightly reset for closed counts).

## How consumers read it

Triage context for one user and the rule that just fired (14-day history, zero days counted):

```esql
FROM entity-alert-daily
| WHERE canonical_user_id == ?user AND day >= NOW() - 14 days
| STATS Esql.alerts_14d = SUM(alert_count),
        Esql.fp_closed_14d = SUM(closed_fp_count),
        Esql.ai_closed_14d = SUM(ai_closed_count),
        Esql.same_rule_alerts_14d = SUM(CASE(rule_id == ?rule, alert_count, 0)),
        Esql.active_days_14d = COUNT_DISTINCT(day),
        Esql.newest_row = MAX(last_updated)
```

UC-03 concentration per rule (share of a rule's alerts on its top user over 30 days):

```esql
FROM entity-alert-daily
| WHERE day >= NOW() - 30 days
| STATS user_alerts = SUM(alert_count) BY rule_id, canonical_user_id
| STATS Esql.total = SUM(user_alerts), Esql.top_user = MAX(user_alerts),
        Esql.distinct_users = COUNT(*) BY rule_id
| EVAL Esql.top_user_share = ROUND(Esql.top_user * 1.0 / Esql.total, 2)
| SORT Esql.top_user_share DESC
```

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Transform runs every 5 minutes | Platform |
| Nightly 02:00 | Reset and start (dispositions refresh) | CI schedule |
| Daily | Transform health rule green; `newest_row` under 15 minutes old | DE on duty |
| On failure | Triage profile sets `data_stale`; fix within one business day | DE on duty |
| On schema change | New metric: create v2, backfill, switch the profile tool, delete v1 | DE, through a PR |

## Gotchas

- Alerts whose source event had no stamped `canonical_user_id` (ES|QL and threshold rule alerts, unresolved users) fall back to lowercase `user.name`, which is also an alias in [TF-12](tf-12-identity-alias.md). Consumers that need one row set per person resolve the key through `lookup-identity-alias` at read time. Raising stamp coverage ([UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)) shrinks the fallback.
- Agent closures are dispositions, not ground truth. Keep `ai_closed_count` separate from `closed_fp_count` so a poisoned feedback loop is visible.
- Host-centric profiles need a second transform with `host.name` in place of `canonical_user_id`. Same body otherwise.

## Other SIEMs

A scheduled search every 5 minutes that counts alerts by user, rule, and day and writes to a summary table, plus a nightly re-run over the last 30 days to pick up closures.
