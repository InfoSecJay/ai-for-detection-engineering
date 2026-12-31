# TF-06: Entity Risk by 4-Hour Bucket, and the Risk Baseline Lookup

| | |
|---|---|
| Builds | `entity-risk-4h` (rollup), `lookup-risk-scores` (lookup index, keyed `entity_value`) |
| Kind | 6a continuous pivot (reset nightly); 6b batch rebuilt nightly from 6a |
| Source | `.alerts-security.alerts-default` (all workflow states, correlation output excluded) |
| Grain | Entity x 4 hours; then one row per entity |
| Feeds | [CORR-3C](../correlation-rules/tier3-risk-accumulation/corr_3c_risk_velocity_spike.md) (baseline lookup, required), [CORR-3B](../correlation-rules/tier3-risk-accumulation/corr_3b_7_day_entity_risk_accumulation.md) (stage 1 rollup when the 30-day scan exceeds the rule timeout) |
| Replaces | The "daily job" CORR-3C names but never defined; CORR-3B's 30-day raw alert scan |

**Why it exists.** CORR-3C asks "is this entity's risk in the last 4 hours far above its normal 4-hour risk". Normal has to be precomputed and joined. CORR-3B needs 30 days of per-day risk and is the most expensive query in Tier 3.

## What you do

**1. Create `entity-risk-4h`** (`keyword` entity_type and entity_value, `date` bucket and last_updated, `float` risk_sum, `long` alert_count and count_sq).

**2. Transform 6a: risk per entity per 4 hours,** using the catalog's weights (severity x building-block factor x closed factor).

```json
PUT _transform/tf-06a-entity-risk-4h
{
  "description": "Weighted alert risk per entity per 4h. Catalog weights. Reset nightly for closures.",
  "source": {
    "index": [".alerts-security.alerts-default"],
    "query": { "bool": {
      "filter": [ { "range": { "@timestamp": { "gte": "now-35d/d" } } } ],
      "must_not": [ { "term": { "kibana.alert.rule.tags": "Rule Type: Correlation" } } ] } },
    "runtime_mappings": {
      "entity_value": { "type": "keyword", "script": {
        "source": "def c = params._source.canonical_user_id; if (c != null) { emit(c.toString()); } else if (doc['user.name'].size() > 0) { emit(doc['user.name'].value.toLowerCase()); } else if (doc['host.name'].size() > 0) { emit(doc['host.name'].value.toLowerCase()); }" } },
      "entity_type": { "type": "keyword", "script": {
        "source": "if (params._source.canonical_user_id != null || doc['user.name'].size() > 0) { emit('user'); } else if (doc['host.name'].size() > 0) { emit('host'); }" } },
      "alert_risk": { "type": "double", "script": {
        "source": "String s = doc['kibana.alert.severity'].size() > 0 ? doc['kibana.alert.severity'].value : ''; double w = s == 'critical' ? 25 : s == 'high' ? 15 : s == 'medium' ? 8 : s == 'low' ? 3 : 1; if (doc['kibana.alert.rule.building_block_type'].size() > 0 && doc['kibana.alert.rule.building_block_type'].value == 'default') { w = w * 0.3; } if (doc['kibana.alert.workflow_status'].size() > 0 && doc['kibana.alert.workflow_status'].value == 'closed') { w = w * 0.5; } emit(w);" } }
    }
  },
  "dest": { "index": "entity-risk-4h", "pipeline": "tf-set-last-updated" },
  "frequency": "5m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "bucket", "max_age": "35d" } },
  "pivot": {
    "group_by": {
      "entity_type":  { "terms": { "field": "entity_type" } },
      "entity_value": { "terms": { "field": "entity_value" } },
      "bucket":       { "date_histogram": { "field": "@timestamp", "fixed_interval": "4h" } }
    },
    "aggregations": {
      "risk_sum":    { "sum": { "field": "alert_risk" } },
      "alert_count": { "value_count": { "field": "kibana.alert.uuid" } },
      "count_sq":    { "bucket_script": { "buckets_path": { "c": "alert_count" }, "script": "params.c * params.c" } }
    }
  }
}
```

In query DSL a `term` on the multivalued `kibana.alert.rule.tags` matches if any tag equals the value, which is the behavior the catalog's ES|QL convention emulates. The entity key is the stamped `canonical_user_id` read from `_source` (custom fields are not mapped on the alerts index), else lowercase `user.name`, else lowercase `host.name`; CORR-3C builds the same user key (`canonical_user_id` from the alias lookup, else `TO_LOWER(user.name)`); for its host variant, use `TO_LOWER(host.name)` or lowercase `host.name` at ingest. Severity and status come from the mapped `kibana.alert.severity`, `kibana.alert.rule.building_block_type`, and `kibana.alert.workflow_status` ([alert field reference](integrations.md#9-alerts-which-fields-and-which-are-mapped)).

**3. Create `lookup-risk-scores`** with `"index.mode": "lookup"` and the fields CORR-3C reads: `entity_value` (keyword), `baseline_avg_4h_risk`, `baseline_avg_4h_count`, `baseline_stddev_4h_count` (float), `baseline_first_seen` (date), `last_updated` (date).

**4. Transform 6b: the 28-day baseline,** batch, excluding today.

```json
PUT _transform/tf-06b-lookup-risk-scores
{
  "description": "28-day per-entity baseline of 4h risk and count. Rebuilt nightly. Zero buckets counted.",
  "source": {
    "index": ["entity-risk-4h"],
    "query": { "range": { "bucket": { "gte": "now-28d/d", "lt": "now/d" } } }
  },
  "dest": { "index": "lookup-risk-scores", "pipeline": "tf-set-last-updated" },
  "pivot": {
    "group_by": { "entity_value": { "terms": { "field": "entity_value" } } },
    "aggregations": {
      "risk_total":  { "sum": { "field": "risk_sum" } },
      "count_total": { "sum": { "field": "alert_count" } },
      "sq_total":    { "sum": { "field": "count_sq" } },
      "baseline_first_seen": { "min": { "field": "bucket" } },
      "baseline_avg_4h_risk":  { "bucket_script": { "buckets_path": { "t": "risk_total" }, "script": "params.t / 168.0" } },
      "baseline_avg_4h_count": { "bucket_script": { "buckets_path": { "t": "count_total" }, "script": "params.t / 168.0" } },
      "baseline_stddev_4h_count": { "bucket_script": {
          "buckets_path": { "t": "count_total", "s": "sq_total" },
          "script": "def m = params.t / 168.0; return Math.sqrt(Math.max(params.s / 168.0 - m * m, 0));" } }
    }
  }
}
```

168 = 28 days x 6 buckets. Dividing by 168 rather than by the number of rows counts quiet buckets as zero, which is what "normal" means. `baseline_first_seen` is the entity's first bucket in the window; CORR-3C computes `baseline_days` from it at query time (`DATE_DIFF("day", baseline_first_seen, NOW())`, capped at 28), so a new entity reports a short baseline and the `has_baseline` gate holds it back. Computing it in the rule avoids clock calls in transform scripts.

**5. Nightly job, in order:** reset and start 6a (closures), wait until it has caught up, then reset and start 6b, then delete rows of `lookup-risk-scores` older than 26 hours.

## What you get

```json
{ "entity_value": "u-10442", "baseline_avg_4h_risk": 2.1, "baseline_avg_4h_count": 0.4,
  "baseline_stddev_4h_count": 1.3, "baseline_first_seen": "2026-12-17T00:00:00Z", "last_updated": "2027-01-14T02:41:00Z" }
```

**Check it worked:** for one entity, sum 28 days of risk from the alerts index with ES|QL using the catalog weights, divide by 168, and compare with `baseline_avg_4h_risk`.

## How consumers read it

CORR-3C already joins `lookup-risk-scores ON entity_value`; its only change is reading `baseline_first_seen` instead of a stored `baseline_days`. CORR-3B can replace its stage 1 with:

```esql
FROM entity-risk-4h
| WHERE bucket >= NOW() - 30 days
| EVAL day = DATE_TRUNC(1 day, bucket)
| STATS day_risk = SUM(risk_sum), day_alerts = SUM(alert_count) BY entity_type, entity_value, day
// ...continue with CORR-3B stage 2 unchanged
```

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | 6a every 5 minutes | Platform |
| Nightly 03:00 | 6a reset, then 6b rebuild, then stale-row delete | CI schedule |
| Daily | `lookup-risk-scores` max `last_updated` under 26 hours; CORR-3C has an alert on this too | DE on duty |
| Quarterly | Re-check the catalog weights against dispositions | DE |

## Gotchas

- Runtime fields in `group_by` work but cost more per checkpoint than indexed fields. If alert volume makes 6a slow, stamp `entity_value` on alerts upstream instead.
- If you use the platform's native entity risk scores for CORR-3C instead, skip 6b and point the rule at the native index. Keep 6a for CORR-3B.

## Other SIEMs

A 4-hour summary of weighted alert risk per entity, plus a nightly lookup of each entity's 28-day mean and standard deviation, counting empty buckets as zero.
