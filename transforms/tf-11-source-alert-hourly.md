# TF-11: External Source Alerts by Hour

| | |
|---|---|
| Builds | `source-alert-hourly` (rollup index) |
| Kind | Continuous pivot |
| Source | `.alerts-security.alerts-default`, external `source.ip` only, correlation output excluded |
| Grain | `source.ip` x hour |
| Feeds | [CORR-7F](../correlation-rules/tier7-agentic-tempo/corr_7f_dormant_source_return.md) materialized variant (history beyond 30 days, lower cost) |

**Why it exists.** CORR-7F detects a source that alerted, went quiet for days, and is alerting again (the documented AI-assisted intrusion returned after 14 days). The rule file scans 30 days of alerts every run. This rollup lets the rule read months of history cheaply.

**Why hourly rows, not a "last seen" lookup.** A last-seen lookup is updated by the very alerts that mark the return, so by the time the rule runs the gap reads as zero. Keeping hourly rows lets the rule split "history before the last hour" from "the last hour" itself, exactly as the raw-alert version does.

## What you do

**1. Create the destination index** (`ip` type for `source_ip`; `date` for `hour`, `last_updated`; `long` counts; `flattened` for `rule_ids`).

**2. Transform.**

```json
PUT _transform/tf-11-source-alert-hourly
{
  "description": "Alerts per external source IP per hour. Feeds CORR-7F.",
  "source": {
    "index": [".alerts-security.alerts-default"],
    "query": { "bool": {
      "filter": [ { "exists": { "field": "source.ip" } } ],
      "must_not": [
        { "term": { "kibana.alert.rule.tags": "Rule Type: Correlation" } },
        { "terms": { "source.ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"] } } ] } }
  },
  "dest": { "index": "source-alert-hourly", "pipeline": "tf-set-last-updated" },
  "frequency": "5m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "hour", "max_age": "120d" } },
  "pivot": {
    "group_by": {
      "source_ip": { "terms": { "field": "source.ip" } },
      "hour": { "date_histogram": { "field": "@timestamp", "fixed_interval": "1h" } } },
    "aggregations": {
      "alert_count":    { "value_count": { "field": "kibana.alert.uuid" } },
      "rule_ids":       { "terms": { "field": "kibana.alert.rule.rule_id", "size": 20 } },
      "distinct_users": { "cardinality": { "field": "user.name" } },
      "distinct_hosts": { "cardinality": { "field": "host.name" } } }
  }
}
```

A `terms` query with CIDR values on an `ip` field matches ranges, so the private ranges are excluded in the transform.

## What you get

```json
{ "source_ip": "203.0.113.45", "hour": "2027-01-14T09:00:00Z", "alert_count": 6,
  "rule_ids": { "a1b2c3d4-0101": 4, "a1b2c3d4-0144": 2 }, "distinct_users": 1, "distinct_hosts": 2 }
```

## How consumers read it

Materialized CORR-7F (history from the rollup, the last hour from the rollup's current bucket; thresholds as in the rule file):

```esql
FROM source-alert-hourly
| WHERE hour >= NOW() - 90 days
| RENAME source_ip AS source.ip
| LOOKUP JOIN lookup-ip-exclusions ON source.ip
| WHERE exclusion_reason IS NULL
| EVAL cut = DATE_TRUNC(1 hour, NOW() - 1 hour),
       prior_hour = CASE(hour < cut, hour, NULL),
       recent_alerts = CASE(hour >= cut, alert_count, 0)
| STATS Esql.prior_last = MAX(prior_hour), Esql.prior_first = MIN(prior_hour),
        Esql.prior_active_days = COUNT_DISTINCT(DATE_TRUNC(1 day, prior_hour)),
        Esql.recent_alerts = SUM(recent_alerts)
  BY source.ip
| WHERE Esql.recent_alerts > 0 AND Esql.prior_last IS NOT NULL
| EVAL Esql.gap_days = DATE_DIFF("day", Esql.prior_last, NOW())
| WHERE Esql.gap_days >= 3
```

`LOOKUP JOIN` needs the same field name on both sides, hence the rename to `source.ip`. Pull contributing alert IDs for the output contract with a second query on the alerts index for the returned IPs only.

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Every 5 minutes | Platform |
| On adopting the materialized variant | Run both versions of CORR-7F side by side for two weeks; they must fire on the same sources for gaps under 30 days | DE |

## Gotchas

- The last-hour bucket can be partially written when the rule runs. The 60-second delay and a rule schedule offset of a few minutes past the hour avoid most misses.
- IPv6 sources aggregate per address. If attackers rotate within a /64, aggregate on a prefix in a runtime field.

## Other SIEMs

An hourly summary of alerts per external source address, kept for months.
