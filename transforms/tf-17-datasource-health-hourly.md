# TF-17: Data Source and Field Health by Hour

| | |
|---|---|
| Builds | `datasource-health-hourly` (rollup index) |
| Kind | Continuous pivot |
| Source | Every integration data stream the detections read (`logs-*`: Okta, Azure, AWS, System, ServiceNow, the EDR, and the rest of the [integration map](integrations.md)), excluding alerts and the indexes this folder writes |
| Grain | `event.dataset` x hour |
| Feeds | [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) field population, [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) silence diagnosis, [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) failure diagnosis, [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md), `data_stale` flags for AI consumers |

**Why it exists.** Most "the rule stopped firing" incidents are "the data stopped arriving" or "a field went empty after a parser change". This row tells you, per source and hour: how many events, how late, and whether the fields detections depend on are populated. Build it first; every other diagnosis starts here.

## What you do

**1. Choose the fields to watch.** Start with the fields the correlation catalog and the top 50 rules use: `user.name`, `host.name`, `source.ip`, `destination.ip`, `process.name`, `process.command_line`, `process.parent.name`, `process.hash.sha256`, `event.outcome`, `canonical_user_id`, `source.geo.country_iso_code`. Generate the list from the rule repository in CI (UC-27 owns this), not by hand.

**2. Create the destination index** (`keyword` dataset; `date` hour and last_updated; `long` counts; `float` lag).

**3. Transform** (one `filter` + `exists` aggregation per watched field):

```json
PUT _transform/tf-17-datasource-health-hourly
{
  "description": "Events, ingest lag, and field population per dataset per hour.",
  "source": {
    "index": ["logs-*"],
    "query": { "range": { "@timestamp": { "gte": "now-3d" } } },
    "runtime_mappings": { "lag_s": { "type": "double", "script": {
      "source": "if (doc['event.ingested'].size() > 0) { emit((doc['event.ingested'].value.toInstant().toEpochMilli() - doc['@timestamp'].value.toInstant().toEpochMilli()) / 1000.0); }" } } }
  },
  "dest": { "index": "datasource-health-hourly", "pipeline": "tf-set-last-updated" },
  "frequency": "15m",
  "sync": { "time": { "field": "event.ingested", "delay": "300s" } },
  "settings": { "unattended": true, "max_page_search_size": 1000 },
  "retention_policy": { "time": { "field": "hour", "max_age": "90d" } },
  "pivot": {
    "group_by": {
      "dataset": { "terms": { "field": "event.dataset" } },
      "hour": { "date_histogram": { "field": "@timestamp", "fixed_interval": "1h" } } },
    "aggregations": {
      "events":          { "value_count": { "field": "@timestamp" } },
      "last_event":      { "max": { "field": "@timestamp" } },
      "lag_pct_s":       { "percentiles": { "field": "lag_s", "percents": [50, 95] } },
      "has_user_name":   { "filter": { "exists": { "field": "user.name" } } },
      "has_host_name":   { "filter": { "exists": { "field": "host.name" } } },
      "has_source_ip":   { "filter": { "exists": { "field": "source.ip" } } },
      "has_process_name": { "filter": { "exists": { "field": "process.name" } } },
      "has_command_line": { "filter": { "exists": { "field": "process.command_line" } } },
      "has_canonical_user_id": { "filter": { "exists": { "field": "canonical_user_id" } } }
    }
  }
}
```

Exclude the precompute indexes if they match `logs-*` in your naming (they do not with the names used in this folder).

## What you get

```json
{ "dataset": "edr.process", "hour": "2027-01-14T09:00:00Z", "events": 1840221,
  "last_event": "2027-01-14T09:59:58Z", "lag_pct_s": { "50.0": 12, "95.0": 95 },
  "has_user_name": 1838004, "has_process_name": 1840221, "has_command_line": 1792112,
  "has_canonical_user_id": 1650300 }
```

`has_x / events` is the field's population rate for that hour.

## How consumers read it

**Sources gone quiet** (no events in the last 2 hours from a source that averaged more than 100 per hour last week):

```esql
FROM datasource-health-hourly
| WHERE hour >= NOW() - 8 days
| EVAL recent = hour >= NOW() - 2 hours
| STATS Esql.recent_events = SUM(CASE(recent, events, 0)),
        Esql.week_avg_per_hour = SUM(CASE(recent, 0, events)) / 166.0,
        Esql.last_event = MAX(last_event)
  BY dataset
| WHERE Esql.recent_events == 0 AND Esql.week_avg_per_hour > 100
```

Run this as a scheduled rule routed to detection engineering. It is the single most valuable health alert in this repository.

**Field population drop** (today's rate versus last week's, for fields rules depend on):

```esql
FROM datasource-health-hourly
| WHERE hour >= NOW() - 8 days
| EVAL today = hour >= DATE_TRUNC(1 day, NOW())
| STATS ev_t = SUM(CASE(today, events, 0)), cl_t = SUM(CASE(today, has_command_line, 0)),
        ev_w = SUM(CASE(today, 0, events)), cl_w = SUM(CASE(today, 0, has_command_line)) BY dataset
| EVAL Esql.rate_today = ROUND(cl_t * 1.0 / GREATEST(ev_t, 1), 3), Esql.rate_week = ROUND(cl_w * 1.0 / GREATEST(ev_w, 1), 3)
| WHERE Esql.rate_week > 0.9 AND Esql.rate_today < 0.5
```

## Running it in production

| When | What | Who |
|---|---|---|
| Every 15 minutes | Transform | Platform |
| Every 15 minutes | "Sources gone quiet" rule | Automatic, to DE queue |
| Daily | Field population drops reviewed in the morning check ([Playbook 02](../playbooks/02-daily-detection-operations.md)) | DE on duty |
| On onboarding | New dataset appears here within an hour; add its key fields to the watch list ([UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)) | DE |

## Gotchas

- **This is the most expensive transform by input volume** (it reads everything). The aggregations are cheap counts; keep the field list short and the frequency at 15 minutes or more. If it falls behind, split it into one transform per data stream family.
- Datasets that legitimately go quiet (weekend-only batch feeds) need an expected-silence flag in the managed `lookup-domain-map` or a separate list, or the quiet-source rule will page every weekend.

## Other SIEMs

An hourly summary per data source of event count, ingest lag, and non-null counts for key fields. Most platforms have a built-in "data source health" view for the first two; field population is usually what you have to build.
