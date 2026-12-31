# TF-14: Current Vulnerability Exposure per Host

| | |
|---|---|
| Builds | `vuln-findings-latest` (current state per host and vulnerability), `lookup-exposure` (lookup index, keyed `entity_name`) |
| Kind | 14a latest transform with retention; 14b continuous pivot over 14a |
| Source | Vulnerability scanner or exposure-management findings (example: `logs-vuln.findings-*` with `host.name`, `vulnerability.id`, `vulnerability.kev`) |
| Feeds | [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md), [CORR-5O](../correlation-rules/tier5-domain-specific/corr_5o_web_server_attack_chain.md) (required), [CORR-2F](../correlation-rules/tier2-kill-chain-behavioral/corr_2f_initial_access_to_execution_pipeline.md) (optional), [Playbook 06](../playbooks/06-kev-drop-to-compensating-detection.md) |

**Why it exists.** When a KEV-listed vulnerability is open on an internet-facing host, alerts on that host matter more and UC-37 compensating detections apply. Rules need "how many open KEV vulnerabilities does this host have right now" as a joinable number.

## What you do

**1. Upstream, mark KEV at ingest.** Load the CISA KEV catalog daily into a managed index `kev-catalog` (one document per CVE). Create an enrich policy on it and an enrich processor in the findings ingest pipeline that sets `vulnerability.kev: true` when the CVE matches. Asset exposure (`internet_facing`) comes from the asset inventory export `asset-inventory` (managed index keyed `host.name`).

**2. Transform 14a: latest finding per host and vulnerability.** A finding that has not been reported for 7 days is treated as remediated and removed.

```json
PUT _transform/tf-14a-vuln-findings-latest
{
  "description": "Current state of each host x vulnerability finding. Not seen for 7 days = gone.",
  "source": { "index": ["logs-vuln.findings-*"],
              "query": { "range": { "@timestamp": { "gte": "now-14d" } } } },
  "dest": { "index": "vuln-findings-latest" },
  "frequency": "30m",
  "sync": { "time": { "field": "event.ingested", "delay": "300s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "@timestamp", "max_age": "7d" } },
  "latest": { "unique_key": ["host.name", "vulnerability.id"], "sort": "@timestamp" }
}
```

**3. Create `lookup-exposure`** (`"index.mode": "lookup"`; `entity_name` keyword; `exposure.open_kev_count` and `exposure.open_count` long; `exposure.internet_facing` boolean; `exposure.cves` keyword; `last_updated` date).

**4. Destination pipeline for 14b:**

```json
PUT _enrich/policy/asset-exposure
{ "match": { "indices": "asset-inventory", "match_field": "host.name", "enrich_fields": ["internet_facing"] } }

PUT _ingest/pipeline/tf-14b-exposure
{ "processors": [
  { "enrich": { "policy_name": "asset-exposure", "field": "entity_name", "target_field": "asset", "ignore_missing": true } },
  { "script": { "source": "ctx.exposure = ['open_kev_count': ctx.kev_count, 'open_count': ctx.open_count, 'internet_facing': ctx.asset != null && ctx.asset.internet_facing == true, 'cves': ctx.kev_cves == null ? [] : new ArrayList(ctx.kev_cves.keySet())]; ctx.remove('kev_count'); ctx.remove('open_count'); ctx.remove('kev_cves'); ctx.remove('asset');" } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**5. Transform 14b: per-host exposure.**

```json
PUT _transform/tf-14b-lookup-exposure
{
  "description": "Open and open-KEV vulnerability counts per host. Feeds UC-37, CORR-5O, CORR-2F.",
  "source": { "index": ["vuln-findings-latest"] },
  "dest": { "index": "lookup-exposure", "pipeline": "tf-14b-exposure" },
  "frequency": "30m",
  "sync": { "time": { "field": "@timestamp", "delay": "60s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "entity_name": { "terms": { "field": "host.name" } } },
    "aggregations": {
      "open_count": { "cardinality": { "field": "vulnerability.id" } },
      "kev_count":  { "filter": { "term": { "vulnerability.kev": true } } },
      "kev_cves":   { "filter": { "term": { "vulnerability.kev": true } },
                      "aggs": { "ids": { "terms": { "field": "vulnerability.id", "size": 50 } } } }
    }
  }
}
```

If your version does not accept a sub-aggregation under `filter` in a pivot, replace `kev_cves` with a `terms` aggregation over a runtime field that emits the CVE only when `vulnerability.kev` is true (verify against release notes). Adjust the pipeline script to read whichever shape you use.

## What you get

```json
{ "entity_name": "WEB-EDGE-02", "exposure": { "open_kev_count": 1, "open_count": 14,
  "internet_facing": true, "cves": ["CVE-2026-00000"] }, "last_updated": "2027-01-14T09:30:00Z" }
```

**Check it worked:** pick a host with a known open KEV finding from the scanner console; the row must show it. Mark it remediated in a rescan; after 7 days without a report it must drop out.

## How consumers read it

```esql
| EVAL entity_name = host.name
| LOOKUP JOIN lookup-exposure ON entity_name
| EVAL exposed_kev = COALESCE(exposure.open_kev_count, 0) > 0 AND exposure.internet_facing == true
```

## Running it in production

| When | What | Who |
|---|---|---|
| Daily, before 06:00 | KEV catalog loaded; enrich policies executed | Vulnerability management job |
| Every 30 minutes | Both transforms | Platform |
| On a new KEV entry | [Playbook 06](../playbooks/06-kev-drop-to-compensating-detection.md) | DE on duty |
| Weekly | Hosts with `open_kev_count > 0` for more than 14 days go to the exposure owner | Vulnerability management |

## Gotchas

- **Scan cadence sets the truth.** If a host is scanned monthly, a 7-day retention drops its findings between scans. Set the retention to your longest scan interval plus a margin.
- **Host naming must match the SIEM.** Scanners often report FQDNs or IPs. Normalize to the same `host.name` your EDR uses, at ingest.

## Other SIEMs

A current-state table of open findings per host and vulnerability, plus a per-host summary of open and open-KEV counts joined by detections.
