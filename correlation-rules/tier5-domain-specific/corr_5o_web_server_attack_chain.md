# Internet-Facing Asset Exploit-to-Post-Exploit Chain

---

## Metadata

- **Rule ID:** `CORR-5O`
- **Tier:** 5 -- Domain-Specific Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect post-exploitation on an internet-facing asset (web server, application server, edge appliance with telemetry, database host reachable from the internet), with or without a preceding exploit or scan alert against that asset. Post-exploit means the server software spawning shells, webshell writes, credential access, staging and decoding, scheduled tasks, or discovery on the asset. An exploit attempt (WAF, IDS, NDR, or edge alert) against the same asset raises confidence; a prior scan from the same source raises it further; an open known-exploited vulnerability on the asset raises severity. The rule does not require the exploit alert, because exploitation now often precedes the patch, the signature, and any reputation for the source.
- **Join Key(s):** `asset_key` (endpoint `host.name`; network alerts resolved from `destination.ip` via the host-IP lookup)
- **Lookback:** 24 hours
- **Schedule:** Every 5 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 2 (kill-chain correlation), feeding the Tier 3 exposure-window lane in [UC-37](../../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md). Deterministic. A critical firing on an ordinary (non-crown-jewel) server is a candidate for pre-authorized, reversible host isolation under [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md).
- **Alert suppression:** per `asset_key` for 1 hour.
- **Latency SLO:** event to correlation alert under 5 minutes.
- **Absorbed:** CORR-5D (network scan to exploit sequence). Its scan stage is now an optional confidence booster; the rule file is deleted and the ID is never reused.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
// Closed alerts are NOT filtered out. WAF alerts are routinely bulk-closed; they must still count.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    is_network_side = CASE(domain_category IN ("web", "network_fw", "network_ndr", "proxy"), 1, 0),
    // Network alerts name the target by destination IP; host.name there is often the sensor.
    // lookup-ip-host must map host_ip as type ip to match destination.ip.
    host_ip = CASE(is_network_side == 1, destination.ip, NULL)
| LOOKUP JOIN lookup-ip-host ON host_ip
| EVAL
    asset_key = CASE(is_network_side == 1, COALESCE(resolved_host, TO_STRING(destination.ip)), host.name)
| WHERE asset_key IS NOT NULL
// Exposure context: internet-facing flag and open KEV count, from the asset and exposure inventory.
| RENAME asset_key AS entity_name
| LOOKUP JOIN lookup-exposure ON entity_name
| RENAME entity_name AS asset_key
| WHERE exposure.internet_facing == true
| EVAL
    techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
    subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|"),
    // Pre-stage (from CORR-5D): T1595 active scanning, T1046 network service discovery, from the network side.
    is_scan = CASE(is_network_side == 1 AND (techniques LIKE "*|T1595|*" OR techniques LIKE "*|T1046|*"), 1, 0),
    // Exploit attempt: T1190 exploit public-facing application, T1133 external remote services, T1210.
    is_exploit = CASE(is_network_side == 1 AND (techniques LIKE "*|T1190|*" OR techniques LIKE "*|T1133|*" OR techniques LIKE "*|T1210|*"), 1, 0),
    is_endpoint = CASE(domain_category == "endpoint", 1, 0),
    // Post-exploit on the asset: T1505 server software component (webshell), T1059 interpreter,
    // T1003 credential dumping, T1552 unsecured credentials, T1105 ingress tool transfer,
    // T1140 deobfuscate/decode (certutil -decode, base64 staging), T1053 scheduled task,
    // T1082/T1083/T1087 discovery, T1190 when the endpoint rule maps server-child processes to it.
    is_post = CASE(is_endpoint == 1
        AND (techniques LIKE "*|T1505|*" OR techniques LIKE "*|T1059|*" OR techniques LIKE "*|T1003|*"
            OR techniques LIKE "*|T1552|*" OR techniques LIKE "*|T1105|*" OR techniques LIKE "*|T1140|*"
            OR techniques LIKE "*|T1053|*" OR techniques LIKE "*|T1082|*" OR techniques LIKE "*|T1083|*"
            OR techniques LIKE "*|T1087|*" OR techniques LIKE "*|T1190|*"), 1, 0),
    is_webshell = CASE(is_endpoint == 1 AND subtechniques LIKE "*|T1505.003|*", 1, 0),
    is_cred = CASE(is_endpoint == 1 AND (techniques LIKE "*|T1003|*" OR techniques LIKE "*|T1552|*"), 1, 0),
    scan_src = CASE(is_scan == 1, TO_STRING(source.ip), NULL),
    exploit_src = CASE(is_exploit == 1, TO_STRING(source.ip), NULL),
    exploit_ts = CASE(is_exploit == 1, @timestamp, NULL),
    post_ts = CASE(is_post == 1, @timestamp, NULL),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3,
        1
    ),
    bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    status_factor = CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0),
    alert_risk = severity_weight * bbr_factor * status_factor
| STATS
    Esql.alert_count = COUNT(*),
    Esql.scan_count = SUM(is_scan),
    Esql.exploit_count = SUM(is_exploit),
    Esql.post_count = SUM(is_post),
    Esql.has_webshell = MAX(is_webshell),
    Esql.has_cred = MAX(is_cred),
    Esql.scan_sources = VALUES(scan_src),
    Esql.exploit_sources = VALUES(exploit_src),
    Esql.first_exploit = MIN(exploit_ts),
    Esql.first_post = MIN(post_ts),
    Esql.open_kev_count = MAX(exposure.open_kev_count),
    Esql.exposure_cves = VALUES(exposure.cves),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.process_names = VALUES(process.name),
    Esql.parent_names = VALUES(process.parent.name),
    Esql.user_values = VALUES(user.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY asset_key
| WHERE Esql.post_count >= 1
| EVAL
    entity_type = "host",
    entity_value = asset_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.exploit_before_post = CASE(Esql.first_exploit IS NOT NULL AND Esql.first_post >= Esql.first_exploit, 1, 0),
    // Scan and exploit alerts both seen against this asset: the absorbed CORR-5D booster.
    // Compare Esql.scan_sources with Esql.exploit_sources at triage; a shared source is stronger
    // but not required (operators split scanning and exploitation infrastructure).
    Esql.scan_then_exploit = CASE(MV_COUNT(Esql.scan_sources) >= 1 AND MV_COUNT(Esql.exploit_sources) >= 1, 1, 0),
    Esql.minutes_exploit_to_post = DATE_DIFF("minute", Esql.first_exploit, Esql.first_post),
    Esql.correlation_severity = CASE(
        Esql.exploit_before_post == 1 AND (Esql.has_webshell == 1 OR Esql.has_cred == 1), "critical",
        Esql.has_webshell == 1 AND Esql.has_cred == 1, "critical",
        Esql.exploit_before_post == 1, "high",
        Esql.open_kev_count >= 1, "high",
        Esql.post_count >= 3, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Post-exploitation on internet-facing asset ", asset_key,
        " | Post-exploit alerts: ", TO_STRING(Esql.post_count),
        " | Webshell: ", TO_STRING(Esql.has_webshell), " | Credential access: ", TO_STRING(Esql.has_cred),
        " | Prior exploit alert: ", TO_STRING(Esql.exploit_before_post),
        " | Scan booster: ", TO_STRING(Esql.scan_then_exploit),
        " | Open KEV: ", TO_STRING(Esql.open_kev_count),
        " | Risk: ", TO_STRING(Esql.risk_score)
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

The old rule required three or more web-attack alerts (matched by rule-name substrings like `"*SQLi*"`) plus any endpoint alert. That design assumed the network layer sees the exploit first. In 2026 it often does not:

- Exploits were the top initial access vector at 32%, and Mandiant estimated mean time-to-exploit at about -7 days, meaning exploitation before a patch is available (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). There is no signature for the network sensor to match.
- GTIG observed `exploit_agent`, which continuously diffs pre- and post-patch code of popular web applications, drafts and runs exploits, installs webshells, and removes rival webshells, with no human in the loop (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
- Source reputation does not help: 52% of RCE attempts came from IPs with no reputation history, per GreyNoise as relayed by CSA (VENDOR-CLAIM, secondary, verify against the primary, 2026-06-04, [CSA whitepaper](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_whitepaper_AI_Vulnpocalypse_Defense_Crisis_20260604-csa-styled.pdf)). This is why the absorbed scan-to-exploit logic from CORR-5D is only a booster.

So the anchor is post-exploitation on an asset the inventory marks internet-facing. Elastic's study of suspected agentic intrusion sessions on IIS, PHP/WordPress, SQL Server, and database-container hosts found exactly these behaviors: PHP-FPM spawning shells, PowerShell `-EncodedCommand` parents on SQL hosts, base64 staging to `/var/tmp`, `certutil -decode`, numbered scheduled-task names, SAM and SECURITY hive saves, and LSASS dumps via comsvcs.dll -- and behavior alerts outnumbered file alerts about 50 to 1 (OBSERVED, vendor telemetry, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). The technique set covers those behaviors by ATT&CK ID rather than by rule name, so it works with any EDR whose rules carry mappings.

Network alerts are joined to the asset through `lookup-ip-host` on `destination.ip`, because the `host.name` on a WAF or IDS alert is usually the sensor. `lookup-exposure` supplies the internet-facing flag and open known-exploited vulnerabilities; that inventory is the same one [UC-37](../../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) uses to decide where compensating detections are needed. Rich Mogull's point applies: the real exposure is the deployment gap -- inventory, patch velocity, segmentation (PRACTITIONER-OPINION, 2026-04-08, [CSA](https://cloudsecurityalliance.org/articles/anthropic-s-mythos-is-here-defending-from-the-vulnpocalypse)). Without the inventory this rule cannot scope itself.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Exploit alert before post-exploit, plus webshell or credential access | Critical |
| Webshell plus credential access on the asset (no exploit alert seen) | Critical |
| Exploit alert before any post-exploit alert | High |
| Post-exploit on an asset with an open known-exploited vulnerability | High |
| 3+ post-exploit alerts on the asset | High |
| Any post-exploit alert on an internet-facing asset | Medium |

## Notes

- **Blind Spots:**
  - **Inventory gaps.** An internet-facing server missing from `lookup-exposure` (or marked internal) is invisible to this rule. Track inventory coverage as a metric.
  - **Edge appliances without endpoint telemetry.** Firewalls, VPN concentrators, and load balancers rarely run an EDR; post-exploitation there needs appliance logs and their own rules.
  - **Load balancers and NAT.** If `destination.ip` is a virtual IP, the host-IP lookup resolves to the balancer, not the backend. Map virtual IPs to backend pools in the lookup.
  - **In-memory webshells.** No file write, so T1505.003 may never fire; child-process and credential stages still can.
  - **Stealthier frameworks.** GTIG expects current frameworks' noisy traces to fade (PREDICTED, 2026-11-16, above). The rule keys on behavior, not framework fingerprints, for that reason.

- **False Positives:**
  - **Application deployment and maintenance.** Deploy scripts run interpreters under the web server account. Mitigation: exception on the deploy tool's signed binary and service account, scoped to the change window.
  - **CMS plugin updates.** PHP-based CMS updates write PHP files. Mitigation: tune the webshell base rule for the update process; keep the correlation.
  - **Authorized testing.** Pen tests and DAST scanners produce scan and exploit alerts and sometimes shells. Mitigation: time-bounded exception on the tester's source IPs and test accounts.
  - **Database jobs.** SQL agent jobs that call PowerShell legitimately. Mitigation: allow by job name and signed script, not by parent process.

- **Tuning:**
  1. **Post-exploit technique set** -- the contract; align with your endpoint rule pack. Removing discovery techniques (T1082, T1083, T1087) reduces noise at the cost of early detection.
  2. **Medium tier** -- if single post-exploit alerts on servers are too noisy, require `Esql.post_count >= 2` for medium.
  3. **Lookback** (default: 24 hours) -- long enough for exploit-then-return; the 5-minute schedule keeps the fast path fast.
  4. **Response** -- only the critical tier should drive automated isolation, and only for assets the response policy classes as reversible to isolate.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `host.name`, `destination.ip`, `source.ip`, `process.name`, `process.parent.name`, `user.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`, `@timestamp`
- **Minimum data sources**: endpoint telemetry with process ancestry and command lines on internet-facing servers; a WAF, IDS, NDR, or edge integration for the exploit booster
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1)
- **Minimum volume**: 1+ post-exploit alert on an internet-facing asset within 24 hours

## Dependencies

- **Required**: `lookup-domain-map` with a `web` value for WAF and web-attack sources (schema in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag.
- **Required**: `lookup-exposure` keyed on `entity_name` (hostname), with `exposure.internet_facing` (boolean), `exposure.open_kev_count` (integer), `exposure.cves` (keyword array). Populated from the asset inventory, attack-surface scans, and the KEV feed; shared with UC-37.
- **Required for the network booster**: `lookup-ip-host` keyed on `host_ip` (type ip), returning `resolved_host` (from DHCP, EDR agent inventory, cloud metadata, and load-balancer pool maps).

## Validation

Against a test web server `WEB-DMZ-01` marked internet-facing:
1. From one test IP, run a port scan, then an exploit attempt that triggers a WAF T1190 alert.
2. Through a test webshell, run `whoami` and dump a canary credential file (webshell write, interpreter child of the web server, T1552).

Expected: one row for `WEB-DMZ-01`, `Esql.exploit_before_post == 1`, `Esql.scan_then_exploit == 1`, severity critical.

3. On a second test server, skip the network steps and only perform step 2. Expect severity critical (webshell plus credential access) with `Esql.exploit_before_post == 0`.
4. Bulk-close the WAF alerts from step 1 by the triage agent (workflow tag `ai-triage`), rerun, and expect the same result with `Esql.ai_closed_count >= 1`.

## Elastic Comparison

Elastic ships endpoint rules for web server child processes and webshells, network rules for exploit signatures, and entity risk scoring per host. It does not ship a deterministic rule that scopes post-exploitation to the internet-facing inventory, joins network exploit alerts to the backend host, and weighs open known-exploited vulnerabilities. CORR-5O provides that chain.

## Changelog

Changelog: 2026-12-30 -- Rewritten from "Web Server Attack Chain" to an internet-facing asset exploit-to-post-exploit chain anchored on post-exploitation; absorbed CORR-5D as an optional scan booster; exposure and KEV lookup added; network alerts resolved to backend hosts; rule-name LIKE classification replaced by technique-ID sets; closed alerts counted with `Esql.ai_closed_count`; vendor dataset lists replaced by the generic domain lookup; `kibana.alert.severity` replaces `signal.rule.severity`; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
