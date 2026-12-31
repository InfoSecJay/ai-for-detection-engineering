# TF-09: Process and Host First Seen

| | |
|---|---|
| Builds | `lookup-process-baselines` (lookup index, keyed `baseline_key`) |
| Kind | Three continuous pivots into one index |
| Source | Process-start events from your EDR integration. The EDR is deliberately not named in this repository: `logs-edr.process-*` is a placeholder for your EDR integration's process data stream, and every field used is ECS ([integration map](integrations.md#7-endpoint-generic-edr)) |
| Grain | `proc|<host>|<lowercase name>|<signer>`, `hash|<host>|<sha256>`, `host|<host>` |
| Feeds | [CORR-6E](../correlation-rules/tier6-novelty-anomaly/corr_6e_new_process_host_combination.md) (required) |

**Why it exists.** CORR-6E asks whether an alerting process is new on that host. The answer has to come from raw process telemetry: a baseline built from alerts only knows processes that already alerted, so nearly everything looks new. Raw process volume is the largest in most SIEMs, which is exactly why this is a transform and not a 30-day scan in the rule.

## What you do

**1. Create the lookup index** (`"index.mode": "lookup"`; `baseline_key` keyword; `baseline.first_seen` date; `last_updated` date).

**2. Destination pipelines** (one per key shape; they lowercase the name the same way the rule does):

```json
PUT _ingest/pipeline/tf-09-key-proc
{ "processors": [
  { "lowercase": { "field": "pname" } },
  { "set": { "field": "baseline_key", "value": "proc|{{{host}}}|{{{pname}}}|{{{signer}}}" } },
  { "rename": { "field": "first_seen", "target_field": "baseline.first_seen" } },
  { "remove": { "field": ["host", "pname", "signer"] } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

`tf-09-key-hash` sets `hash|{{{host}}}|{{{sha256}}}`; `tf-09-key-host` sets `host|{{{host}}}`. Same rename, remove, and timestamp steps.

**3. Transforms.** The signer runtime field mirrors the rule (`unsigned` when absent).

```json
PUT _transform/tf-09a-process-baselines-proc
{
  "description": "First seen per host, lowercase process name, signer. Feeds CORR-6E.",
  "source": {
    "index": ["logs-edr.process-*"],
    "query": { "bool": { "filter": [ { "term": { "event.type": "start" } } ] } },
    "runtime_mappings": { "signer": { "type": "keyword", "script": {
      "source": "if (doc['process.code_signature.subject_name'].size() > 0) { emit(doc['process.code_signature.subject_name'].value); } else { emit('unsigned'); }" } } }
  },
  "dest": { "index": "lookup-process-baselines", "pipeline": "tf-09-key-proc" },
  "frequency": "15m",
  "sync": { "time": { "field": "event.ingested", "delay": "180s" } },
  "settings": { "unattended": true, "max_page_search_size": 5000 },
  "pivot": {
    "group_by": {
      "host":   { "terms": { "field": "host.name" } },
      "pname":  { "terms": { "field": "process.name" } },
      "signer": { "terms": { "field": "signer" } } },
    "aggregations": { "first_seen": { "min": { "field": "@timestamp" } } }
  }
}
```

`tf-09b-process-baselines-hash`: group by `host` (`host.name`) and `sha256` (`process.hash.sha256`), pipeline `tf-09-key-hash`. `tf-09c-process-baselines-host`: group by `host` only, pipeline `tf-09-key-host`.

**4. Seed for 30 days before enabling CORR-6E.** The rule skips hosts with less than 30 days of baseline; the `host|` key provides that age.

## What you get

```json
{ "baseline_key": "proc|WS-FINANCE-04|powershell.exe|Microsoft Windows", "baseline": { "first_seen": "2026-04-02T09:14:00Z" } }
{ "baseline_key": "host|WS-FINANCE-04", "baseline": { "first_seen": "2026-03-19T08:00:41Z" } }
```

**Check it worked:** run a new, harmless binary on a test host; within two transform frequencies a `proc|` row for it appears with `first_seen` equal to its start time.

## How consumers read it

CORR-6E joins three times on `baseline_key`. Treat a key first seen inside the rule's lookback as new: `CASE(proc_first_seen IS NULL OR proc_first_seen >= NOW() - 24 HOURS, 1, 0)`, and the same for the hash key.

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Every 15 minutes | Platform |
| Weekly | Checkpoint duration trend; if it grows past the frequency, add hosts in batches or raise frequency | Platform |
| On EDR agent upgrade | Expect a wave of new `hash|` keys for updated binaries; CORR-6E's hash-only path is lower severity for this reason | DE on duty |

## Gotchas

- **Raw retention must exceed 30 days plus margin.** First seen is recomputed over what the process data stream still holds. If process events are deleted at 30 days, every active key's `first_seen` drifts to "30 days ago" and the rule's 30-day test breaks. Keep at least 45 days, or lower the rule's threshold to match retention.
- **Cost.** This is the heaviest transform in the folder: process-start volume times three. Exclude known high-churn paths (build agents, package caches) in the source query rather than in the rule.
- **Host names.** If your EDR reports both short and fully qualified names, normalize in ingest first; otherwise one host has two histories.

## Other SIEMs

A first-seen table per host and process identity, per host and hash, and per host, computed incrementally from process-start events.
