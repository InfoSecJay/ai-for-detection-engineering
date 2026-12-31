# TF-02: User Behavior by Day

| | |
|---|---|
| Builds | `entity-user-behavior-daily` (rollup index) |
| Kind | Continuous pivot |
| Source | Okta integration (`logs-okta.system-*`) and Entra ID sign-in logs from the Azure Logs integration (`logs-azure.signinlogs-*`), with `canonical_user_id` stamped by the `@custom` pipeline ([integration map](integrations.md#1-identity-and-sign-in-activity)) |
| Grain | One row per `canonical_user_id` x day |
| Feeds | [Entity behavior profile](../concepts/entity-behavior-profile.md) Layer 2, [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) |
| Replaces | Ad hoc "is this normal for this user" queries over raw sign-in logs |

**Why it exists.** The risk engine scores alerts; it has no idea what normal behavior looks like. This row gives the triage agent today's numbers versus the user's own last 14 days.

## What you do

**1. Create the destination index** with `keyword` for `canonical_user_id`, `date` for `day` and `last_updated`, and `long` for every metric below.

**2. Create and start the transform.** This is the Layer 2 transform from the entity behavior profile, with the conventions of this folder applied.

```json
PUT _transform/tf-02-entity-user-behavior-daily
{
  "description": "Per user per day sign-in behavior. Window applied at query time.",
  "source": {
    "index": ["logs-okta.system-*", "logs-azure.signinlogs-*"],
    "query": { "bool": { "filter": [
      { "exists": { "field": "canonical_user_id" } },
      { "bool": { "should": [
          { "term": { "event.dataset": "azure.signinlogs" } },
          { "bool": { "filter": [ { "term": { "event.dataset": "okta.system" } },
              { "terms": { "event.action": ["user.session.start", "user.authentication.sso", "user.authentication.auth_via_mfa"] } } ] } }
        ], "minimum_should_match": 1 } },
      { "range": { "@timestamp": { "gte": "now-60d/d" } } }
    ] } }
  },
  "dest": { "index": "entity-user-behavior-daily", "pipeline": "tf-set-last-updated" },
  "frequency": "10m",
  "sync": { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "unattended": true, "align_checkpoints": true },
  "retention_policy": { "time": { "field": "day", "max_age": "45d" } },
  "pivot": {
    "group_by": {
      "canonical_user_id": { "terms": { "field": "canonical_user_id" } },
      "day": { "date_histogram": { "field": "@timestamp", "calendar_interval": "1d" } }
    },
    "aggregations": {
      "auth_success_count": { "filter": { "term": { "event.outcome": "success" } } },
      "auth_fail_count":    { "filter": { "term": { "event.outcome": "failure" } } },
      "source_ip_dc":       { "cardinality": { "field": "source.ip" } },
      "country_dc":         { "cardinality": { "field": "source.geo.country_iso_code" } },
      "asn_dc":             { "cardinality": { "field": "source.as.number" } },
      "entra_app_dc":       { "cardinality": { "field": "azure.signinlogs.properties.app_display_name" } },
      "okta_sso_count":     { "filter": { "term": { "event.action": "user.authentication.sso" } } },
      "user_agent_dc":      { "cardinality": { "field": "user_agent.original" } },
      "off_hours_count":    { "filter": { "script": { "script": {
                              "source": "def h = doc['@timestamp'].value.getHour(); return h < 6 || h > 20;" } } } }
    }
  }
}

POST _transform/tf-02-entity-user-behavior-daily/_start
```

Application spread comes from `azure.signinlogs.properties.app_display_name` for Entra ID. Okta records the target application inside `okta.target`, a list of objects; count SSO events instead, or add a runtime field that extracts the application target if you need distinct Okta apps. Off-hours uses UTC; if your workforce is in one time zone, shift the hour in the script, and if it spans many, drop this metric rather than encode a wrong one.

## What you get

```json
{ "canonical_user_id": "u-10442", "day": "2027-01-14T00:00:00Z",
  "auth_success_count": 41, "auth_fail_count": 2, "source_ip_dc": 3, "country_dc": 1,
  "asn_dc": 2, "entra_app_dc": 9, "okta_sso_count": 14, "user_agent_dc": 2, "off_hours_count": 0, "last_updated": "2027-01-14T10:12:40Z" }
```

**Check it worked:** for one user and yesterday, count successful sign-ins in raw logs with ES|QL and compare with `auth_success_count`.

## How consumers read it

Today versus the trailing 14-day average, with missing days counted as zero:

```esql
FROM entity-user-behavior-daily
| WHERE canonical_user_id == ?user AND day >= NOW() - 15 days
| EVAL is_today = day >= DATE_TRUNC(1 day, NOW())
| STATS Esql.fail_today = SUM(CASE(is_today, auth_fail_count, 0)),
        Esql.fail_14d_total = SUM(CASE(is_today, 0, auth_fail_count)),
        Esql.asn_today = MAX(CASE(is_today, asn_dc, 0)),
        Esql.asn_14d_max = MAX(CASE(is_today, 0, asn_dc)),
        Esql.baseline_days_seen = COUNT_DISTINCT(CASE(is_today, NULL, day))
| EVAL Esql.fail_14d_avg = ROUND(Esql.fail_14d_total / 14.0, 1)
```

`Esql.baseline_days_seen` under 7 sets the profile flag `baseline_insufficient`.

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Runs every 10 minutes | Platform |
| Daily | Health rule green; row count roughly equals active users | DE on duty |
| On new identity source | Add the index to `source.index` with a v2 transform, backfill | DE, through a PR |
| On failure | Profile sets `data_stale`; the agent lowers confidence | Automatic |

## Gotchas

- Cardinality aggregations are approximate above a few thousand values. For per-user daily counts that is irrelevant; do not reuse this pattern for organization-wide counts.
- Service, shared, and agent principals skew any baseline. Read `identity_class` from [TF-12](tf-12-identity-alias.md) and baseline them separately, or not at all.

## Other SIEMs

A summary table of sign-in counts and distinct values per user per day, written every 10 minutes.
