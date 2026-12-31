# TF-13: IP-to-Host Lookup

| | |
|---|---|
| Builds | `lookup-ip-host` (lookup index, keyed `host_ip`) |
| Kind | Continuous pivot with `top_metrics` |
| Source | Microsoft DHCP integration (`logs-microsoft_dhcp.log-*`) for leased addresses, and the System integration that ships with every Elastic Agent (`metrics-system.uptime-*`) for agent-managed hosts ([integration map](integrations.md#6-network-address-and-host-presence)) |
| Grain | One row per internal IP: the host that most recently held it |
| Feeds | [CORR-1B](../correlation-rules/tier1-entity-centric/corr_1b_multi_domain_alert_correlation_by_host.md), [CORR-5O](../correlation-rules/tier5-domain-specific/corr_5o_web_server_attack_chain.md) |

**Why it exists.** Network alerts often name only an internal IP. Host-centric correlation needs the host name. DHCP changes the mapping over time, so it has to be maintained from lease events.

## What you do

**1. Create the lookup index** (`"index.mode": "lookup"`; `host_ip` type `ip`; `resolved_host` keyword; `lease_seen` date; `last_updated` date).

**2. Destination pipeline:**

```json
PUT _ingest/pipeline/tf-13-ip-host
{ "processors": [
  { "dot_expander": { "field": "*", "path": "latest" } },
  { "rename": { "field": "latest.host.name", "target_field": "resolved_host", "ignore_missing": true } },
  { "remove": { "field": "latest", "ignore_missing": true } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**3. Transform.**

```json
PUT _transform/tf-13-ip-host
{
  "description": "Most recent host per internal IP from DHCP leases and Elastic Agent host data.",
  "source": {
    "index": ["logs-microsoft_dhcp.log-*", "metrics-system.uptime-*"],
    "query": { "bool": { "filter": [
      { "exists": { "field": "host.ip" } }, { "exists": { "field": "host.name" } },
      { "terms": { "host.ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] } },
      { "range": { "@timestamp": { "gte": "now-14d" } } } ] } }
  },
  "dest": { "index": "lookup-ip-host", "pipeline": "tf-13-ip-host" },
  "frequency": "5m",
  "sync": { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "host_ip": { "terms": { "field": "host.ip" } } },
    "aggregations": {
      "lease_seen": { "max": { "field": "@timestamp" } },
      "latest": { "top_metrics": { "metrics": [ { "field": "host.name" } ], "sort": { "@timestamp": "desc" } } }
    }
  }
}
```

## What you get

```json
{ "host_ip": "10.20.4.17", "resolved_host": "WS-FINANCE-04", "lease_seen": "2027-01-14T07:58:00Z" }
```

**Check it worked:** release and renew a test machine's lease to a new IP; within two frequencies the new IP maps to it.

## How consumers read it

```esql
| EVAL host_ip = destination.ip
| LOOKUP JOIN lookup-ip-host ON host_ip
| EVAL target_host = COALESCE(host.name, resolved_host)
```

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Every 5 minutes | Platform |
| Daily | Rows with `lease_seen` older than 7 days are suspect (address may be reused); rules should not trust them | DE on duty |

## Gotchas

- **This is the current mapping, not history.** An alert from last week resolves to whoever holds the IP now. For older alerts, query lease history directly, or add an hourly histogram to the group-by and join on IP plus hour.
- **Static and server ranges** rarely appear in DHCP. Servers running Elastic Agent are covered by the System data stream. For the rest, the CMDB address is in `asset-inventory` ([TF-19](tf-19-asset-inventory.md)); rules that need it join that index's lookup as a fallback.
- **DHCP host name field.** If the DHCP integration writes the client name to `host.hostname` only, copy it to `host.name` in `logs-microsoft_dhcp.log@custom` (a one-line `set` processor with `copy_from`), lowercased to match your agents.
- `host.ip` is multivalued on multi-homed hosts; each address gets its own row, which is correct.

## Other SIEMs

A lookup of internal IP to most recent host, refreshed from DHCP leases every few minutes.
