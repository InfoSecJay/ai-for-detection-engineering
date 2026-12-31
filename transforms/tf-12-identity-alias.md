# TF-12: Identity Alias Lookup

| | |
|---|---|
| Builds | `lookup-identity-alias` (lookup index, keyed `identity_alias`) |
| Kind | Continuous pivot with `top_metrics` |
| Source | `lookup-identity-resolution` (one row per principal, written by the UC-33 reconciliation job) |
| Grain | One row per observed alias |
| Feeds | Every identity-aware correlation rule (17 rules; see the [catalog lookup table](../correlation-rules/correlation-rule-catalog.md#lookup-indexes)), [TF-05](tf-05-peer-risk-baselines.md), [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) |
| Replaces | The reconciliation job writing two indexes. With this transform it writes one (the record), and the alias view can never drift from it |

**Why it exists.** Rules see `CORP\jsmith`, `jsmith@corp.example`, and an ARN; they need one `canonical_user_id`. The [identity resolution pattern](../correlation-rules/identity-resolution-pattern.md) keeps one record per principal with all its aliases. `LOOKUP JOIN` needs one row per alias. A terms group-by over a multivalued field puts the record into one bucket per alias, which is exactly that fan-out.

## What you do

**1. Make sure the record carries its aliases.** The record index needs a multivalued keyword field `aliases` with every observed form, already lowercased if you lowercase in rules, and including `canonical_user_id` itself (so consumers that already hold the canonical ID can join too). This is the reconciliation job's responsibility.

**2. Create the lookup index** using the mapping in the identity resolution pattern, plus `peer_group` (keyword) and `alias_ambiguous` (boolean).

**3. Destination pipeline** (flattens `top_metrics` output, flags ambiguous aliases):

```json
PUT _ingest/pipeline/tf-12-alias
{ "processors": [
  { "dot_expander": { "field": "*", "path": "rec" } },
  { "script": { "source": "def r = ctx.rec; for (def k : ['canonical_user_id','identity_class','is_privileged','is_active','expected_domains','nhi_owner','resolution_confidence','peer_group']) { if (r.containsKey(k)) { ctx[k] = r[k]; } } ctx.remove('rec'); ctx.alias_ambiguous = ctx.principal_count != null && ctx.principal_count > 1; ctx.remove('principal_count');" } },
  { "set": { "field": "alias_source", "value": "record" } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**4. Transform.**

```json
PUT _transform/tf-12-identity-alias
{
  "description": "One row per identity alias, derived from the identity record. Feeds every identity rule.",
  "source": {
    "index": ["lookup-identity-resolution"],
    "query": { "exists": { "field": "aliases" } }
  },
  "dest": { "index": "lookup-identity-alias", "pipeline": "tf-12-alias" },
  "frequency": "5m",
  "sync": { "time": { "field": "last_updated", "delay": "30s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "identity_alias": { "terms": { "field": "aliases" } } },
    "aggregations": {
      "principal_count": { "cardinality": { "field": "canonical_user_id" } },
      "rec": { "top_metrics": {
        "metrics": [
          { "field": "canonical_user_id" }, { "field": "identity_class" }, { "field": "is_privileged" },
          { "field": "is_active" }, { "field": "expected_domains" }, { "field": "nhi_owner" },
          { "field": "resolution_confidence" }, { "field": "peer_group" } ],
        "sort": { "last_updated": "desc" } } }
    }
  }
}
```

`top_metrics` returns single values. `expected_domains` must therefore be stored in the record as one pipe-delimited string (`|cloud|identity|`), which is how the rules already read it.

## What you get

```json
{ "identity_alias": "corp\\jsmith", "canonical_user_id": "EMP-104872", "identity_class": "human",
  "is_privileged": false, "is_active": true, "expected_domains": "|endpoint|identity|saas|",
  "peer_group": "finance-analysts", "alias_ambiguous": false, "alias_source": "record" }
```

**Check it worked:** pick one principal with five aliases in the record; `FROM lookup-identity-alias | WHERE canonical_user_id == "EMP-104872"` returns five rows plus the canonical one. Then count `alias_ambiguous == true` rows: it should be zero, and every one that is not zero is a UC-33 adjudication item.

## How consumers read it

Unchanged from the catalog convention:

```esql
| EVAL identity_alias = user.name
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL principal = CASE(alias_ambiguous == true, identity_alias, COALESCE(canonical_user_id, identity_alias))
```

Rules that merge across domains should ignore ambiguous aliases, as above, rather than merge two people into one entity.

## Running it in production

| When | What | Who |
|---|---|---|
| On every reconciliation run | The transform picks up changed records within 5 minutes | Automatic |
| Daily | Coverage: share of alerting `user.name` values with a row (target 98% for humans, 90% for NHIs, per the pattern doc) | DE on duty |
| Daily | Ambiguous aliases count; each one goes to the UC-33 queue | Identity owner |
| On failure | Rules fall back to raw names (fail open); correlation quality drops silently. Treat as priority | DE on duty |

## Gotchas

- **Removed aliases linger.** If an alias is removed from a record, its row stays in the lookup (the bucket no longer exists, so nothing rewrites or deletes it). Run a weekly delete of rows with `last_updated` older than the newest record update minus 7 days, or rebuild with a reset.
- **Case.** Lowercase in the record and in every rule, or in neither. Mixed is the most common silent miss.
- **Elastic entity store.** If you use the platform's entity store (9.4 moved its pipelines to ES|QL; VENDOR-CLAIM, 2026-08-24, [Elastic Security Labs](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security)), you can source this transform from its entity index instead, provided it exposes aliases per entity (verify against release notes).

## Other SIEMs

An alias-to-principal lookup table regenerated from the identity record whenever it changes; one row per alias, flagged when an alias maps to more than one principal.
