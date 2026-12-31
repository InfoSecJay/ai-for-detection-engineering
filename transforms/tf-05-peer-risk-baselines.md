# TF-05: Peer-Group Risk Baselines

| | |
|---|---|
| Builds | `lookup-peer-baselines` (lookup index, keyed `peer_group`) |
| Kind | Batch, rebuilt nightly |
| Source | `entity-alert-daily` from [TF-01](tf-01-entity-alert-daily.md), with `peer_group` added by an enrich processor |
| Grain | One row per peer group |
| Feeds | [Entity behavior profile](../concepts/entity-behavior-profile.md) Layer 4 (peer comparison; replaces retired CORR-3D) |

**Why it exists.** A daily risk of 60 is normal for an IT administrator and alarming for someone whose role rarely triggers anything. The profile compares a user with their peer group. The group's mean and standard deviation over 30 days is a rolling statistic, so it is rebuilt nightly rather than maintained continuously.

**Design change from the concept doc.** The concept doc sketched this lookup keyed per user. A transform cannot write "group statistics on every member's row" in one pass, so the lookup is keyed by `peer_group`, and the profile query joins twice: identity first (to get `peer_group`), then this lookup. The concept doc's ES|QL is updated to match.

## What you do

**1. Give TF-01 rows a peer group.** The peer group is the directory department: [TF-12](tf-12-identity-alias.md) reads it from Active Directory Entity Analytics (`activedirectory.user.department`), or the Entra ID and Okta equivalents, into `lookup-identity-resolution`. Create an enrich policy over that index matching on `canonical_user_id` and returning `peer_group` and `identity_class`. Execute it nightly. Then add an enrich processor to a pipeline used by this transform's source copy:

```json
PUT _enrich/policy/identity-peer-group
{ "match": { "indices": "lookup-identity-resolution", "match_field": "canonical_user_id",
             "enrich_fields": ["peer_group", "identity_class"] } }

POST _enrich/policy/identity-peer-group/_execute
```

Because enrich runs at write time, the simplest place to apply it is TF-01's destination pipeline: add an `enrich` processor (`policy_name: identity-peer-group`, `field: canonical_user_id`, `target_field: identity`) before the `last_updated` step. TF-01 rows then carry `identity.peer_group` and `identity.identity_class`.

**2. Create the lookup index.**

```json
PUT lookup-peer-baselines
{
  "settings": { "index.mode": "lookup" },
  "mappings": { "properties": {
    "peer_group": { "type": "keyword" }, "peer_group_size": { "type": "long" },
    "peer_risk_mean": { "type": "float" }, "peer_risk_stddev": { "type": "float" },
    "last_updated": { "type": "date" } } }
}
```

**3. Create the batch transform** (no `sync` block: it runs once per start).

```json
PUT _transform/tf-05-peer-risk-baselines
{
  "description": "Peer-group mean and stddev of daily user risk over 30 days. Rebuilt nightly.",
  "source": {
    "index": ["entity-alert-daily"],
    "query": { "bool": {
      "filter": [
        { "range": { "day": { "gte": "now-30d/d", "lt": "now/d" } } },
        { "term": { "identity.identity_class": "human" } },
        { "exists": { "field": "identity.peer_group" } } ] } }
  },
  "dest": { "index": "lookup-peer-baselines", "pipeline": "tf-set-last-updated" },
  "pivot": {
    "group_by": { "peer_group": { "terms": { "field": "identity.peer_group" } } },
    "aggregations": {
      "peer_group_size": { "cardinality": { "field": "canonical_user_id" } },
      "risk_total":      { "sum": { "field": "risk_score_sum" } },
      "risk_sq_total":   { "sum": { "script": { "source": "def r = doc['risk_score_sum'].value; return r * r;" } } },
      "peer_risk_mean":  { "bucket_script": {
          "buckets_path": { "t": "risk_total", "n": "peer_group_size" },
          "script": "params.t / (params.n * 30.0)" } },
      "peer_risk_stddev": { "bucket_script": {
          "buckets_path": { "t": "risk_total", "s": "risk_sq_total", "n": "peer_group_size" },
          "script": "def d = params.n * 30.0; def m = params.t / d; return Math.sqrt(Math.max(params.s / d - m * m, 0));" } }
    }
  }
}
```

The divisor is members x 30 days, so a member with no alerts on a day counts as a zero day. The sum of squares uses per-user-per-rule-per-day rows, which slightly understates variance for users who hit several rules a day; acceptable for a 3-sigma context field, and documented here so nobody tunes against it as if it were exact.

**4. Add it to the nightly job** with the delete step (groups that disappeared are removed).

## What you get

```json
{ "peer_group": "finance-analysts", "peer_group_size": 42, "peer_risk_mean": 6.4,
  "peer_risk_stddev": 11.9, "last_updated": "2027-01-14T02:20:03Z" }
```

**Check it worked:** for one small group, compute the same mean by hand in ES|QL over `entity-alert-daily` (sum of `risk_score_sum` divided by members x 30) and compare.

## How consumers read it

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 24 hours AND canonical_user_id == ?user
| STATS Esql.entity_risk_24h = SUM(kibana.alert.risk_score) BY canonical_user_id
| RENAME canonical_user_id AS identity_alias
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| LOOKUP JOIN lookup-peer-baselines ON peer_group
| EVAL Esql.risk_z = CASE(peer_group_size >= 10 AND Esql.entity_risk_24h >= 30,
        ROUND((Esql.entity_risk_24h - peer_risk_mean) / GREATEST(peer_risk_stddev, 1.0), 1), NULL)
```

This assumes `lookup-identity-alias` carries `peer_group` and has a row whose alias is the canonical ID itself ([TF-12](tf-12-identity-alias.md) writes one).

## Running it in production

| When | What | Who |
|---|---|---|
| Daily 01:30 | Enrich policy `identity-peer-group` executed (after the Entity Analytics full sync) | CI schedule |
| Daily 02:30 | Nightly job: stop, reset, start, delete stale | CI schedule |
| Weekly | Groups under 10 members listed; merge them or mark `peer_insufficient` | DE |

## Gotchas

- Enrich data is a snapshot from the last policy execution. A user who changed team yesterday sits in the old group until the next execute.
- Groups smaller than 10 produce misleading statistics; the consumer query ignores them.

## Other SIEMs

A nightly scheduled search that computes per-group mean and standard deviation of per-user daily risk over 30 days and overwrites a lookup table.
