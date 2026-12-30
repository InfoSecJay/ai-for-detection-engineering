# Multi-Domain Alert Correlation by Host

---

## Metadata

- **Rule ID:** `CORR-1B`
- **Tier:** 1 -- Entity-Centric Correlation (family F1; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect hosts generating alerts across two or more detection domains within a 4-hour window, with explicit domain-pair boosters for the combinations that used to be separate rules: endpoint plus network with command-and-control, endpoint plus DNS, endpoint plus NDR, and a firewall-deny surge from the host plus any endpoint alert.
- **Join Key(s):** `host_key` = `COALESCE(host.name, resolved_host)` where `resolved_host` comes from IP-to-host resolution for network alerts that carry only an internal `source.ip`
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F1`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** `CORR-2J` (Network Beaconing with Endpoint Activity), `CORR-5F` (DNS Tunneling with Endpoint Beacon), `CORR-5M` (NDR Alert with Endpoint Corroboration), `CORR-5N` (Firewall Deny Surge with Internal Alert). Each was CORR-1B with a domain filter; they are now boosters inside one query, so one host produces one correlation alert instead of up to five.
- **Changelog: 2026-12-30** -- 2027 rebuild: reads closed alerts at half weight; excludes correlation output; `lookup-domain-map` replaces the EDR-naming CASE block; C2 detection by tactic ID TA0011 instead of rule-name LIKEs; IP-to-host resolution so firewall and NDR alerts join the host; four rules absorbed as boosters; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Network alerts often carry only an internal source IP; resolve it to a host (Layer 2 of the
// identity resolution pattern). Endpoint alerts already have host.name and skip the join.
| EVAL host_ip = CASE(host.name IS NULL
        AND CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), source.ip, NULL)
| LOOKUP JOIN lookup-ip-host ON host_ip
| EVAL host_key = COALESCE(host.name, resolved_host)
| WHERE host_key IS NOT NULL AND host_key != ""
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3, 1
    ),
    bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    alert_risk = severity_weight * bbr_factor * CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0),
    is_high_plus = CASE(kibana.alert.severity IN ("critical", "high")
        AND kibana.alert.rule.building_block_type IS NULL, 1, 0),
    is_critical = CASE(kibana.alert.severity == "critical"
        AND kibana.alert.rule.building_block_type IS NULL, 1, 0),
    // Domain-pair flags (absorbed rules)
    is_endpoint = CASE(domain_category == "endpoint", 1, 0),
    is_network = CASE(domain_category IN ("network_fw", "network_ndr", "proxy", "dns"), 1, 0),
    is_dns = CASE(domain_category == "dns", 1, 0),
    is_ndr = CASE(domain_category == "network_ndr", 1, 0),
    is_fw = CASE(domain_category == "network_fw", 1, 0),
    // Exact tactic-ID tokens: TA0011 Command and Control, TA0002 Execution
    is_c2 = CASE(tactics LIKE "*|TA0011|*", 1, 0),
    is_exec = CASE(domain_category == "endpoint" AND tactics LIKE "*|TA0002|*", 1, 0),
    ndr_high = CASE(domain_category == "network_ndr" AND is_high_plus == 1, 1, 0),
    endpoint_high = CASE(domain_category == "endpoint" AND is_high_plus == 1, 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.critical_count = SUM(is_critical),
    Esql.high_count = SUM(is_high_plus),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.endpoint_count = SUM(is_endpoint),
    Esql.network_count = SUM(is_network),
    Esql.dns_count = SUM(is_dns),
    Esql.ndr_count = SUM(is_ndr),
    Esql.fw_count = SUM(is_fw),
    Esql.c2_count = SUM(is_c2),
    Esql.exec_count = SUM(is_exec),
    Esql.ndr_high = MAX(ndr_high),
    Esql.endpoint_high = MAX(endpoint_high),
    Esql.destination_count = COUNT_DISTINCT(destination.ip),
    Esql.user_count = COUNT_DISTINCT(user.name),
    Esql.user_values = VALUES(user.name),
    Esql.destination_ips = VALUES(destination.ip),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY host_key
// --- Optional: asset criticality. If the lookup does not exist, replace this block with
// | EVAL criticality_multiplier = 1.0, Esql.asset_criticality = "standard"
| RENAME host_key AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS host_key
| EVAL
    criticality_multiplier = CASE(asset.criticality == "critical", 1.5, asset.criticality == "high", 1.2, 1.0),
    Esql.asset_criticality = COALESCE(asset.criticality, "standard")
// --- End optional block ---
| EVAL
    // Booster pairs. Each is a former standalone rule; values are hypotheses to tune.
    pair_c2 = CASE(Esql.endpoint_count >= 1 AND Esql.network_count >= 1 AND Esql.c2_count >= 1, 1, 0), // CORR-2J
    pair_dns = CASE(Esql.endpoint_count >= 1 AND Esql.dns_count >= 1, 1, 0),                            // CORR-5F
    pair_ndr = CASE(Esql.endpoint_count >= 1 AND Esql.ndr_count >= 1, 1, 0),                            // CORR-5M
    pair_fw_surge = CASE(Esql.endpoint_count >= 1 AND Esql.fw_count >= 5, 1, 0),                         // CORR-5N
    booster = CASE(
        Esql.ndr_high == 1 AND Esql.endpoint_high == 1, 2.0,
        pair_c2 == 1 OR pair_ndr == 1, 1.5,
        pair_dns == 1 OR pair_fw_surge == 1, 1.3,
        1.0
    ),
    Esql.total_risk_score = ROUND(Esql.total_risk_score * booster * criticality_multiplier),
    Esql.domain_pairs = CONCAT(
        CASE(pair_c2 == 1, "endpoint+network_c2 ", ""),
        CASE(pair_dns == 1, "endpoint+dns ", ""),
        CASE(pair_ndr == 1, "endpoint+ndr ", ""),
        CASE(pair_fw_surge == 1, "endpoint+fw_deny_surge", "")
    )
| WHERE Esql.domain_count >= 2 AND Esql.unique_rules >= 2
    AND (
        Esql.total_risk_score >= 80
        OR (Esql.critical_count > 0 AND Esql.tactic_count >= 2)
        OR (Esql.high_count >= 2)
        OR (Esql.tactic_count >= 3 AND Esql.unique_rules >= 3)
        OR pair_c2 == 1 OR pair_ndr == 1 OR pair_fw_surge == 1
    )
| EVAL
    entity_type = "host",
    entity_value = host_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.total_risk_score >= 150 OR (Esql.critical_count > 0 AND Esql.tactic_count >= 4), "critical",
        pair_c2 == 1 AND Esql.exec_count >= 1, "critical",
        Esql.ndr_high == 1 AND Esql.endpoint_high == 1, "critical",
        pair_fw_surge == 1 AND Esql.fw_count >= 20, "critical",
        Esql.total_risk_score >= 80 OR pair_c2 == 1 OR pair_ndr == 1 OR pair_dns == 1, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Host ", host_key,
        " | Risk Score: ", TO_STRING(Esql.total_risk_score),
        " | ", TO_STRING(Esql.unique_rules), " rules across ", TO_STRING(Esql.domain_count), " domains",
        " | Pairs: ", Esql.domain_pairs,
        " | ", TO_STRING(Esql.user_count), " users",
        " | ", TO_STRING(Esql.alert_count), " alerts (",
        TO_STRING(Esql.ai_closed_count), " closed by triage agent)"
    )
| SORT Esql.total_risk_score DESC
| LIMIT 50
```

## Strategy

Aggregates every alert in the window by host. Network alerts that carry only an internal `source.ip` are resolved to a host through `lookup-ip-host` so firewall, NDR, and DNS alerts can join endpoint alerts on the same machine; without that step, the absorbed network-plus-endpoint pairs silently never match.

The base logic is unchanged: two or more domains with enough risk. On top of it, four domain pairs that used to be separate rules act as boosters and as independent firing conditions:

| Pair | Former rule | Booster | Why it matters |
|---|---|---|---|
| Endpoint + network alert carrying TA0011 | CORR-2J | 1.5x | C2 channel with payload activity on the same host |
| Endpoint + DNS | CORR-5F | 1.3x | DNS tunneling or DGA plus a host-side process |
| Endpoint + NDR | CORR-5M | 1.5x (2.0x if both high or critical) | Two independent sensors agree |
| Endpoint + 5 or more firewall alerts | CORR-5N | 1.3x | Blocked propagation from a host the EDR already flagged |

Agentic intrusions make host correlation more important, not less. Elastic Security Labs recorded more than 15,000 endpoint behavior alerts from four suspected agentic sessions on eight hosts, with a peak of 33 alerts per minute on one host; per-action blocking did not stop the sessions, and correlation over the alerts plus automated isolation did (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). A 4-hour, 10-minute-schedule rule is too slow for that tempo; the minute-scale burst variant lives in Tier 7 (agentic operator tempo) in the [catalog](../correlation-rule-catalog.md), and CORR-1B stays the cross-domain view.

### 2027 conventions applied

- **Closed alerts count** at half weight; `Esql.ai_closed_count` shows triage-agent closures.
- **No self-counting**: `Rule Type: Correlation` alerts are excluded.
- **IDs, not names**: C2 and execution are tactic-ID tokens (`|TA0011|`, `|TA0002|`), matched on a delimited string so `TA0011` cannot match `TA00110`. The eleven `rule.name LIKE` patterns of CORR-2J (`*beacon*`, `*C2*`, `*cobalt*strike*`) are gone.
- **Generic EDR**: `lookup-domain-map` decides what is endpoint.
- **Output contract**: `entity_type`, `entity_value`, rule IDs, technique IDs, first and last seen, capped alert IDs.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| risk >= 150, OR critical alert + 4+ tactics, OR C2 pair + endpoint execution, OR NDR high + endpoint high, OR 20+ firewall alerts + endpoint | Critical |
| risk >= 80, OR any C2, NDR, or DNS pair | High |
| Everything else crossing threshold | Medium |

## Notes

- **Blind Spots:**
  - IP-to-host resolution is only as good as `lookup-ip-host`; a lookup holding current DHCP leases mis-attributes alerts older than the lease. Prefer resolution at ingest (enrich processor with event-time lease data) where available.
  - Encrypted C2 that triggers no network alert, DNS over HTTPS, and C2 through sanctioned SaaS leave only endpoint alerts.
  - Containers with ephemeral host names: correlate on pod or workload identity (CORR-1F) instead.
  - Flat networks without internal segmentation generate no firewall denies, so the CORR-5N pair never fires.
- **False Positives:**
  - **Jump boxes and bastions**: tag in `lookup-critical-assets` and raise the domain threshold for that asset class.
  - **Build servers and developer hosts running coding agents**: benign agents trip adversary behavior rules (credential-access blocking rules were 56.2% of blocking hits in one vendor's telemetry; OBSERVED, mid-2026, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Tune the known-good agent signature in the source rule; do not exclude the host here, and never auto-close because a trusted agent is in the process tree ([Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection), OBSERVED, 2026-08-07). Agent-ancestry correlation lives in Tier 8.
  - **Update services and monitoring agents** beaconing on a schedule: fix in the network rule (destination allowlist), not here.
  - **Vulnerability scanners** triggering NDR signatures and endpoint alerts on targets: scanner host exclusion with an owner.
- **Tuning:**
  1. Booster values and the 5-alert firewall surge are starting hypotheses; measure precision per pair for 2 weeks and adjust independently.
  2. For a tighter C2 pair, require the network and endpoint alerts within 30 minutes of each other (add MIN/MAX timestamps per flag).
  3. Lookback (default 4h); do not shorten it to chase tempo, use Tier 7.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `host.name`, `source.ip`, `destination.ip`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`, `user.name`
- **Minimum data sources**: endpoint telemetry with process ancestry and command lines from the EDR, plus at least one of firewall, NDR, proxy, or DNS for the pair boosters
- **Minimum volume**: 2+ alerts from 2+ domains for the same host in 4h

## Dependencies

- **Required**: `lookup-domain-map` (`event.dataset` -> `domain_category`).
- **Required for the network pairs**: `lookup-ip-host` with `host_ip` (ip) -> `resolved_host` (keyword), refreshed at least hourly. Without it, network alerts lacking `host.name` drop out and only endpoint-side pairs work.
- **Optional**: `lookup-critical-assets`.

## Validation

Unvalidated design -- test before production. Parse the query on your stack first.

1. Base case: payload execution on `WS-FINANCE-04` (endpoint), DGA resolution (DNS), C2 connection (firewall or NDR, tagged TA0011). Expect `Esql.domain_count >= 3`, pairs `endpoint+network_c2 endpoint+dns`, severity critical if the endpoint alert is tagged TA0002.
2. CORR-5N pair: from the same host, 6 connection attempts to blocked internal segments (firewall alerts on `source.ip` only) plus one endpoint alert. Confirm the firewall alerts resolve through `lookup-ip-host` and the pair fires.
3. Closed-alert case: close the endpoint alert with the `ai-triage` tag; the correlation must still fire.
4. Negative: a firewall-only surge with no endpoint alert must not fire.

## Elastic Comparison

Elastic ships "Multiple Alerts on a Single Host", which counts volume without domain diversity. Elastic's agentic-attack research uses an ES|QL rule over endpoint alerts plus a Workflow that isolates the host; CORR-1B is the cross-domain complement to that endpoint-only burst rule, not a substitute. Attack Discovery groups alerts with an LLM; CORR-1B's deterministic grouping is the baseline that overlay should be measured against ([dedup spec](../cross-rule-deduplication.md)).
