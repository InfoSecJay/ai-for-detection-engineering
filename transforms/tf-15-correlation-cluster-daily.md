# TF-15: Correlation Alerts Clustered by Entity and Day

| | |
|---|---|
| Builds | `correlation-cluster-daily` (rollup index) |
| Kind | Continuous pivot, reset nightly |
| Source | `.alerts-security.alerts-default`, correlation alerts only (tag `Rule Type: Correlation`) |
| Grain | `entity_type` x `entity_value` x day |
| Feeds | [Cross-rule deduplication](../correlation-rules/cross-rule-deduplication.md) Layer 1, [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) cluster input, UC-22 correlation volume |
| Replaces | The "scheduled query that writes cluster records" in the dedup doc (ES|QL cannot write) |

**Why it exists.** Several correlation rules can fire on the same entity on the same day (CORR-1A, 2B, 3A on one user). Analysts and the UC-12 narrative step should see one cluster with all contributing rules, not five tickets.

## What you do

**Prerequisite.** Correlation rules emit `entity_type` and `entity_value` per the [output contract](../correlation-rules/correlation-rule-catalog.md#7-output-contract). ES|QL rule output columns are stored in the alert's `_source` but are not mapped on the alerts index, so the transform reads them with runtime fields. Confirm on one correlation alert that `_source` contains both columns.

**1. Create the destination index** (`keyword` entity fields; `date` day, first and last seen, last_updated; `long` counts; `flattened` rule_ids; `keyword` max_severity).

**2. Transform.**

```json
PUT _transform/tf-15-correlation-cluster-daily
{
  "description": "Correlation alerts per entity per day. One cluster row for dedup and UC-12.",
  "source": {
    "index": [".alerts-security.alerts-default"],
    "query": { "bool": { "filter": [
      { "term": { "kibana.alert.rule.tags": "Rule Type: Correlation" } },
      { "range": { "@timestamp": { "gte": "now-60d/d" } } } ] } },
    "runtime_mappings": {
      "corr_entity_type":  { "type": "keyword", "script": { "source": "def v = params._source.entity_type; if (v != null) { emit(v.toString()); }" } },
      "corr_entity_value": { "type": "keyword", "script": { "source": "def v = params._source.entity_value; if (v != null) { emit(v.toString()); }" } }
    }
  },
  "dest": { "index": "correlation-cluster-daily", "pipeline": "tf-set-last-updated" },
  "frequency": "5m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "day", "max_age": "60d" } },
  "pivot": {
    "group_by": {
      "entity_type":  { "terms": { "field": "corr_entity_type" } },
      "entity_value": { "terms": { "field": "corr_entity_value" } },
      "day": { "date_histogram": { "field": "@timestamp", "calendar_interval": "1d" } } },
    "aggregations": {
      "correlation_alerts": { "value_count": { "field": "kibana.alert.uuid" } },
      "rule_ids":     { "terms": { "field": "kibana.alert.rule.rule_id", "size": 20 } },
      "distinct_rules": { "cardinality": { "field": "kibana.alert.rule.rule_id" } },
      "critical_count": { "filter": { "term": { "kibana.alert.severity": "critical" } } },
      "high_count":   { "filter": { "term": { "kibana.alert.severity": "high" } } },
      "open_count":   { "filter": { "term": { "kibana.alert.workflow_status": "open" } } },
      "first_seen":   { "min": { "field": "@timestamp" } },
      "last_seen":    { "max": { "field": "@timestamp" } } }
  }
}
```

Add to the nightly job (reset and start) so `open_count` reflects closures.

## What you get

```json
{ "entity_type": "user", "entity_value": "EMP-104872", "day": "2027-01-14T00:00:00Z",
  "correlation_alerts": 4, "distinct_rules": 3, "rule_ids": { "corr-1a": 1, "corr-2b": 1, "corr-3a": 2 },
  "critical_count": 0, "high_count": 3, "open_count": 4,
  "first_seen": "2027-01-14T08:02:00Z", "last_seen": "2027-01-14T10:40:00Z" }
```

## How consumers read it

Today's clusters with two or more distinct correlation rules, highest first, for the queue view and UC-12:

```esql
FROM correlation-cluster-daily
| WHERE day >= DATE_TRUNC(1 day, NOW())
| WHERE distinct_rules >= 2
| SORT critical_count DESC, high_count DESC, distinct_rules DESC
| LIMIT 50
```

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Every 5 minutes | Platform |
| Nightly | Reset and start | CI schedule |
| Each shift | Queue view sorted from this index; one case per cluster | SOC lead |
| Weekly | False-merge sample: 10 clusters reviewed for "were these really one incident" (feeds the correlation golden set) | DE |

## Gotchas

- Day boundaries split an incident that spans midnight into two rows. The queue view should also show yesterday's open clusters for the same entity.
- Entities are only as good as identity resolution. Raw `user.name` values that should resolve to one principal appear as separate clusters; fix [TF-12](tf-12-identity-alias.md) coverage.

## Other SIEMs

A daily summary of correlation alerts per entity, used as the case-creation unit.
