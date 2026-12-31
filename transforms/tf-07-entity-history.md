# TF-07: Entity History (First Seen per Rule, Domain, and Entity)

| | |
|---|---|
| Builds | `lookup-entity-history` (lookup index, keyed `history_key`), via an intermediate `entity-dataset-first-seen` |
| Kind | Three continuous pivots into the lookup, one of them chained through the intermediate index |
| Source | `.alerts-security.alerts-default`, correlation output excluded |
| Grain | One row per key: `rule|<type>:<value>|<rule_id>`, `domain|<type>:<value>|<domain>`, `entity|<type>:<value>` |
| Feeds | [CORR-6A](../correlation-rules/tier6-novelty-anomaly/corr_6a_first_time_rule_trigger_for_entity.md) (required), [CORR-7F](../correlation-rules/tier7-agentic-tempo/corr_7f_dormant_source_return.md) (optional) |

**Why it exists.** CORR-6A asks three questions about every alert: has this entity triggered this rule before, has it ever appeared in this detection domain, and how old is the entity. All three are "first seen" values, which only move forward in time, so continuous transforms maintain them exactly.

## What you do

**1. Shared pieces.**

```json
PUT lookup-entity-history
{ "settings": { "index.mode": "lookup" },
  "mappings": { "properties": {
    "history_key": { "type": "keyword" }, "history": { "properties": { "first_seen": { "type": "date" } } },
    "last_updated": { "type": "date" } } } }
```

All three transforms use the same runtime field for the entity reference, matching CORR-6A (user if present, else host):

```json
"runtime_mappings": {
  "entity_ref": { "type": "keyword", "script": {
    "source": "if (doc['user.name'].size() > 0) { emit('user:' + doc['user.name'].value); } else if (doc['host.name'].size() > 0) { emit('host:' + doc['host.name'].value); }" } }
}
```

and the same source query (no time filter, see Gotchas):

```json
"query": { "bool": { "must_not": [ { "term": { "kibana.alert.rule.tags": "Rule Type: Correlation" } } ] } }
```

**2. Destination pipelines that build the key.** One per key shape:

```json
PUT _ingest/pipeline/tf-07-key-rule
{ "processors": [
  { "set": { "field": "history_key", "value": "rule|{{{entity_ref}}}|{{{rule_id}}}" } },
  { "rename": { "field": "first_seen", "target_field": "history.first_seen" } },
  { "remove": { "field": ["entity_ref", "rule_id"] } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }

PUT _ingest/pipeline/tf-07-key-entity
{ "processors": [
  { "set": { "field": "history_key", "value": "entity|{{{entity_ref}}}" } },
  { "rename": { "field": "first_seen", "target_field": "history.first_seen" } },
  { "remove": { "field": ["entity_ref"] } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }

PUT _ingest/pipeline/tf-07-key-domain
{ "processors": [
  { "set": { "field": "history_key", "value": "domain|{{{entity_ref}}}|{{{domain_category}}}" } },
  { "rename": { "field": "first_seen", "target_field": "history.first_seen" } },
  { "remove": { "field": ["entity_ref", "domain_category"] } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**3. Rule and entity shapes** (07a and 07b, straight into the lookup).

```json
PUT _transform/tf-07a-history-rule
{
  "description": "First time each entity triggered each rule ID.",
  "source": { "index": [".alerts-security.alerts-default"],
              "query": { "bool": { "must_not": [ { "term": { "kibana.alert.rule.tags": "Rule Type: Correlation" } } ] } },
              "runtime_mappings": { "entity_ref": { "type": "keyword", "script": { "source": "if (doc['user.name'].size() > 0) { emit('user:' + doc['user.name'].value); } else if (doc['host.name'].size() > 0) { emit('host:' + doc['host.name'].value); }" } } } },
  "dest": { "index": "lookup-entity-history", "pipeline": "tf-07-key-rule" },
  "frequency": "5m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": {
      "entity_ref": { "terms": { "field": "entity_ref" } },
      "rule_id":    { "terms": { "field": "kibana.alert.rule.rule_id" } } },
    "aggregations": { "first_seen": { "min": { "field": "@timestamp" } } }
  }
}
```

`tf-07b-history-entity` is identical except: group by `entity_ref` only, destination pipeline `tf-07-key-entity`.

**4. Domain shape** (07c into an intermediate index, 07d into the lookup). The domain comes from `lookup-domain-map`, which ES|QL joins at query time; a transform cannot join, so the domain is attached by an enrich processor on the intermediate rows.

```json
PUT _enrich/policy/domain-map
{ "match": { "indices": "lookup-domain-map", "match_field": "event.dataset", "enrich_fields": ["domain_category"] } }
POST _enrich/policy/domain-map/_execute

PUT _ingest/pipeline/tf-07c-add-domain
{ "processors": [
  { "enrich": { "policy_name": "domain-map", "field": "dataset", "target_field": "dm", "ignore_missing": true } },
  { "set": { "field": "domain_category", "copy_from": "dm.domain_category", "ignore_empty_value": true } },
  { "set": { "field": "domain_category", "value": "unmapped", "override": false } },
  { "remove": { "field": "dm", "ignore_missing": true } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

`tf-07c-entity-dataset-first-seen`: same source as 07a, group by `entity_ref` and `dataset` (`terms` on `event.dataset`), `min(@timestamp)` as `first_seen`, destination `entity-dataset-first-seen` (a normal index) with pipeline `tf-07c-add-domain`.

`tf-07d-history-domain`: source `entity-dataset-first-seen`, sync on `last_updated`, group by `entity_ref` and `domain_category`, `min(first_seen)` as `first_seen`, destination `lookup-entity-history` with pipeline `tf-07-key-domain`.

**5. Start in order:** 07a, 07b, 07c, then 07d after 07c has its first checkpoint.

## What you get

```json
{ "history_key": "rule|host:WS-FINANCE-04|a1b2c3d4-0001", "history": { "first_seen": "2026-10-02T14:11:09Z" } }
{ "history_key": "entity|host:WS-FINANCE-04", "history": { "first_seen": "2026-03-19T08:00:41Z" } }
{ "history_key": "domain|host:WS-FINANCE-04|identity", "history": { "first_seen": "2026-05-07T11:23:55Z" } }
```

**Check it worked:** for one host, ES|QL `FROM .alerts-security.alerts-default | WHERE host.name == "WS-FINANCE-04" | STATS MIN(@timestamp) BY kibana.alert.rule.rule_id`, and compare a few rows with the `rule|` keys.

## How consumers read it

CORR-6A joins this index three times. Because the transform catches up within minutes, the alert that is being evaluated is usually already in the history. The rule therefore treats "first seen inside the rule's own lookback" as new, not only "no row":

```esql
| EVAL is_novel_rule = CASE(rule_first_seen IS NULL OR rule_first_seen >= NOW() - 24 HOURS, 1, 0)
```

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | All four every 5 minutes | Platform |
| On `lookup-domain-map` change | Execute the enrich policy; reset and start 07c and 07d so old rows get the new domain | CI job that loads the domain map |
| Daily | Health green; `entity|` key count roughly equals distinct alerting users and hosts | DE on duty |

## Gotchas

- **No time filter, and alert retention matters.** First seen is `min(@timestamp)` over what the alerts index still holds. Keep alert retention longer than CORR-6A's history assumption (90 days in the rule file). A time filter in the source query would move `first_seen` forward for active keys and make known pairs look new.
- **Renamed entities.** A host rename starts a new history. Prefer stable IDs (`host.id`) if your EDR provides them consistently, and change CORR-6A to match.
- **Enrich is a snapshot.** Datasets added to the domain map later stay `unmapped` in old intermediate rows until the 07c/07d reset.

## Other SIEMs

A first-seen table keyed by "entity plus rule", "entity plus domain", and "entity", updated incrementally from alerts with `min(time)`.
