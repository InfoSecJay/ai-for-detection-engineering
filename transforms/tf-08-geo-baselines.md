# TF-08: Identity-Country First Seen

| | |
|---|---|
| Builds | `lookup-geo-baselines` (lookup index, keyed `geo_key` = `<identity>|<ISO country>`) |
| Kind | Continuous pivot |
| Source | Okta integration (`logs-okta.system-*`) and Entra ID sign-in logs (`logs-azure.signinlogs-*`). Both integrations populate `source.geo.country_iso_code` and `source.as.number`; `canonical_user_id` is stamped by the `@custom` pipeline ([integration map](integrations.md#1-identity-and-sign-in-activity)) |
| Feeds | [CORR-6B](../correlation-rules/tier6-novelty-anomaly/corr_6b_new_source_country_alert_cluster.md) (required) |

**Why it exists.** CORR-6B flags alerts for an identity from a country it has never signed in from. "Never" has to come from sign-in history, not from alerts: a baseline built from alerts only knows countries that already alerted.

## What you do

**1. Create the lookup index** (`"index.mode": "lookup"`; `geo_key` keyword; `geo.first_seen` and `geo.last_seen` date; `last_updated` date).

**2. Destination pipeline:**

```json
PUT _ingest/pipeline/tf-08-geo-key
{ "processors": [
  { "set": { "field": "geo_key", "value": "{{{identity}}}|{{{country}}}" } },
  { "rename": { "field": "first_seen", "target_field": "geo.first_seen" } },
  { "rename": { "field": "last_seen", "target_field": "geo.last_seen" } },
  { "remove": { "field": ["identity", "country"] } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**3. Transform** (successful sign-ins only; failed attempts from a new country are an attack signal, not a baseline).

```json
PUT _transform/tf-08-geo-baselines
{
  "description": "First and last successful sign-in per identity and country. Feeds CORR-6B.",
  "source": {
    "index": ["logs-okta.system-*", "logs-azure.signinlogs-*"],
    "query": { "bool": { "filter": [
      { "terms": { "event.dataset": ["okta.system", "azure.signinlogs"] } },
      { "term": { "event.outcome": "success" } },
      { "exists": { "field": "canonical_user_id" } },
      { "exists": { "field": "source.geo.country_iso_code" } } ] } }
  },
  "dest": { "index": "lookup-geo-baselines", "pipeline": "tf-08-geo-key" },
  "frequency": "15m",
  "sync": { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": {
      "identity": { "terms": { "field": "canonical_user_id" } },
      "country":  { "terms": { "field": "source.geo.country_iso_code" } } },
    "aggregations": {
      "first_seen": { "min": { "field": "@timestamp" } },
      "last_seen":  { "max": { "field": "@timestamp" } } }
  }
}
```

**4. Seed before enabling CORR-6B.** The transform reads whatever sign-in history exists when it starts. Do not enable CORR-6B until the index holds at least 30 days of history for active users.

## What you get

```json
{ "geo_key": "u-10442|XX", "geo": { "first_seen": "2025-11-02T13:40:00Z", "last_seen": "2027-01-14T08:01:12Z" } }
```

(`XX` stands in for any ISO 3166 alpha-2 code.)

**Check it worked:** for one user, ES|QL `STATS MIN(@timestamp) BY source.geo.country_iso_code` over successful sign-ins; the rows must match.

## How consumers read it

CORR-6B joins on `geo_key` built from `COALESCE(canonical_user_id, user.name)` and the alert's country. Treat a pair first seen inside the rule's lookback as new: `CASE(geo.first_seen IS NULL OR geo.first_seen >= NOW() - 24 HOURS, 1, 0)`.

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Every 15 minutes | Platform |
| Weekly | Review identities with more than 5 countries in 30 days (travel, VPN egress not yet in `lookup-egress-asn`) | DE |
| On a new VPN or gateway region | Add the ASN to `lookup-egress-asn` the same day | Network change owner |

## Gotchas

- Sign-in retention must exceed the history you rely on. A country last used 400 days ago is "new" if sign-in logs are kept 365 days. That is usually acceptable; document it.
- Corporate VPN and cloud egress make geography meaningless. CORR-6B drops them by ASN before the join; keep that list current.

## Other SIEMs

A first-seen and last-seen table per identity and country from successful sign-ins.
