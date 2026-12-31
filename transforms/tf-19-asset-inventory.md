# TF-19: Asset Inventory and Critical Assets (from the ServiceNow CMDB)

| | |
|---|---|
| Builds | `asset-inventory` (one row per CI), `lookup-critical-assets` (lookup index, keyed `entity_name`) |
| Kind | Continuous pivot with `top_metrics`, plus a chained pivot |
| Source | ServiceNow integration, `logs-servicenow.event-*`, CMDB tables `cmdb_ci_server` and `cmdb_ci_computer` |
| Feeds | [CORR-3E](../correlation-rules/tier3-risk-accumulation/corr_3e_critical_asset_risk_threshold.md) (required) and the other rules that join `lookup-critical-assets`; [TF-13](tf-13-ip-host.md) (server addresses), [TF-14](tf-14-exposure.md) (`internet_facing`), [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) (asset class for the response policy) |
| Replaces | The hand-exported `lookup-critical-assets` file |

**Why it exists.** "Is this host a crown jewel, who owns it, is it production, is it internet-facing" lives in the CMDB. The ServiceNow integration already pulls CMDB tables into Elasticsearch as change events. This transform keeps the current state of each CI and derives the criticality lookup the rules join.

## What you do

**1. Configure the ServiceNow integration** to collect `cmdb_ci_server` and `cmdb_ci_computer` (and `cmdb_ci_service` if you derive criticality from business services). Confirm: `FROM logs-servicenow.event-* | STATS COUNT(*) BY servicenow.event.table_name`.

**2. Normalize in the `@custom` pipeline.** CMDB columns arrive as `servicenow.event.<column>.value` and `.display_value`. This pipeline writes a small `asset.*` block and applies your criticality policy in one reviewed place:

```json
PUT _ingest/pipeline/logs-servicenow.event@custom
{ "processors": [ { "script": {
  "if": "ctx.servicenow?.event?.table_name != null && ctx.servicenow.event.table_name.startsWith('cmdb_ci')",
  "source": """
    def e = ctx.servicenow.event;
    // Read each column once: prefer display_value, fall back to value.
    def g = [:];
    for (def f : ['name', 'fqdn', 'ip_address', 'sys_class_name', 'used_for', 'owned_by', 'support_group',
                  'operational_status', 'busines_criticality', 'u_internet_facing']) {
      def x = e[f];
      g[f] = x == null ? null : (x.display_value != null ? x.display_value : x.value);
    }
    if (g.name == null) { return; }
    def a = [:];
    // Match the host.name form your EDR and agents report (short, lowercase here).
    a.name = g.name.toLowerCase().splitOnToken('.')[0];
    a.fqdn = g.fqdn; a.ip = g.ip_address; a.ci_class = g.sys_class_name;
    a.environment = g.used_for; a.owner = g.owned_by; a.support_group = g.support_group;
    a.operational = g.operational_status; a.sys_id = e.sys_id?.value;
    a.internet_facing = 'true'.equals(g.u_internet_facing);
    // Criticality policy. Values match the SIEM's asset criticality levels.
    def bc = g.busines_criticality;
    if (bc != null && bc.startsWith('1')) { a.criticality = 'extreme_impact'; }
    else if ((bc != null && bc.startsWith('2')) || 'Production'.equals(a.environment)) { a.criticality = 'high_impact'; }
    else { a.criticality = 'medium_impact'; }
    ctx.asset_inv = a;
  """ } } ] }
```

Two columns here are yours to decide. `busines_criticality` (ServiceNow spells it this way) is native on business services; many CMDBs copy it onto the CI or you can derive it from the CI's parent service. `u_internet_facing` is a custom column placeholder: use whatever your CMDB or exposure tool records for internet exposure. Map `asset_inv.*` in the data stream's `@custom` component template (`keyword`, `ip` for `ip`, `boolean` for `internet_facing`).

**3. Transform 19a: current state per CI.**

```json
PUT _transform/tf-19a-asset-inventory
{
  "description": "Current CMDB state per CI from the ServiceNow integration.",
  "source": {
    "index": ["logs-servicenow.event-*"],
    "query": { "exists": { "field": "asset_inv.name" } }
  },
  "dest": { "index": "asset-inventory", "pipeline": "tf-19a-flatten" },
  "frequency": "30m",
  "sync": { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "host.name": { "terms": { "field": "asset_inv.name" } } },
    "aggregations": {
      "cmdb_updated": { "max": { "field": "@timestamp" } },
      "rec": { "top_metrics": {
        "metrics": [ { "field": "asset_inv.criticality" }, { "field": "asset_inv.environment" },
                     { "field": "asset_inv.owner" }, { "field": "asset_inv.support_group" },
                     { "field": "asset_inv.ci_class" }, { "field": "asset_inv.ip" },
                     { "field": "asset_inv.internet_facing" }, { "field": "asset_inv.operational" } ],
        "sort": { "@timestamp": "desc" } } }
    }
  }
}

PUT _ingest/pipeline/tf-19a-flatten
{ "processors": [
  { "script": { "source": "def r = ctx.remove('rec'); if (r != null) { for (def e : r.entrySet()) { ctx[e.getKey().replace('asset_inv.', '')] = e.getValue(); } }" } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

`asset-inventory` is a normal index keyed by `host.name`, so enrich policies ([TF-14](tf-14-exposure.md) `asset-exposure`) can match on it.

**4. Transform 19b: the criticality lookup.** Create `lookup-critical-assets` with `"index.mode": "lookup"` (`entity_name` keyword; `asset.criticality`, `asset.environment`, `asset.owner` keyword; `last_updated` date). Then:

```json
PUT _transform/tf-19b-lookup-critical-assets
{
  "description": "Criticality lookup for correlation rules, derived from asset-inventory.",
  "source": { "index": ["asset-inventory"],
              "query": { "bool": { "must_not": [ { "term": { "operational": "Retired" } } ] } } },
  "dest": { "index": "lookup-critical-assets", "pipeline": "tf-19b-shape" },
  "frequency": "30m",
  "sync": { "time": { "field": "last_updated", "delay": "60s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "entity_name": { "terms": { "field": "host.name" } } },
    "aggregations": { "rec": { "top_metrics": {
      "metrics": [ { "field": "criticality" }, { "field": "environment" }, { "field": "owner" } ],
      "sort": { "last_updated": "desc" } } } }
  }
}

PUT _ingest/pipeline/tf-19b-shape
{ "processors": [
  { "script": { "source": "def r = ctx.remove('rec'); def c = r.criticality; ctx.asset = ['criticality': ('extreme_impact'.equals(c) ? 'critical' : ('high_impact'.equals(c) ? 'high' : 'standard')), 'environment': r.environment, 'owner': r.owner];" } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

The catalog rules read `asset.criticality` as `critical`, `high`, or standard, so 19b maps the levels.

**5. Push criticality into the SIEM's native asset criticality (recommended).** Add a nightly CI step that reads `asset-inventory` and bulk-uploads `host.name` plus `criticality` to the asset criticality API. Entity risk scoring then weights by it, and new alerts carry `host.asset.criticality` without any join. Users get criticality the same way from [TF-12](tf-12-identity-alias.md) (`is_privileged` to `high_impact`).

## What you get

```json
{ "host.name": "db-core-01", "criticality": "extreme_impact", "environment": "Production", "owner": "jdoe",
  "support_group": "Database Operations", "ci_class": "Linux Server", "ip": "10.20.8.11",
  "internet_facing": false, "operational": "Operational", "cmdb_updated": "2027-01-12T03:00:00Z" }
{ "entity_name": "db-core-01", "asset": { "criticality": "critical", "environment": "Production", "owner": "jdoe" } }
```

**Check it worked:**

1. Row count of `asset-inventory` is close to the CMDB's count of operational servers and computers.
2. Coverage both ways: hosts alerting in the last 30 days that have no CMDB row (shadow assets, or a naming mismatch), and CMDB servers with no agent data (coverage gap):
   ```esql
   FROM .alerts-security.alerts-default
   | WHERE @timestamp > NOW() - 30 days AND host.name IS NOT NULL
   | EVAL entity_name = TO_LOWER(host.name)
   | STATS alerts = COUNT(*) BY entity_name
   | LOOKUP JOIN lookup-critical-assets ON entity_name
   | WHERE asset.criticality IS NULL
   | SORT alerts DESC
   ```

## How consumers read it

```esql
| EVAL entity_name = TO_LOWER(host.name)
| LOOKUP JOIN lookup-critical-assets ON entity_name
| EVAL is_critical = asset.criticality IN ("critical", "high")
```

Or, with native asset criticality enabled, read `host.asset.criticality` straight off the alert and skip the join.

## Running it in production

| When | What | Who |
|---|---|---|
| Per the integration interval | CMDB changes arrive | Integration |
| Every 30 minutes | Both transforms | Platform |
| Nightly | Push criticality to the native asset criticality feature; execute the `asset-exposure` enrich policy | CI schedule |
| Weekly | The two coverage lists above go to the CMDB owner and the endpoint team | DE on duty |
| On policy change | Criticality rules change in the `@custom` pipeline through a PR; reset 19a to re-derive | DE plus asset owner |

## Gotchas

- **Host name form.** The join only works if the CMDB name and the SIEM `host.name` have the same form. The pipeline lowercases and strips the domain; do the same in rules (`TO_LOWER(host.name)`), or normalize `host.name` at ingest instead.
- **The CMDB is only as current as its discovery.** A CI not updated in 90 days (`cmdb_updated`) should be treated as unverified, not as trusted context.
- **Retired CIs** stay in the data stream. 19b filters them; confirm your operational-status values.
- Confirm column availability first: [fields to confirm](integrations.md#fields-to-confirm-on-your-version).

## Other SIEMs

A CMDB sync into the SIEM, a current-state asset table, and a criticality lookup derived from it by one reviewed policy.
