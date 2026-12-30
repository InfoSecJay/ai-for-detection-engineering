# Initial Access to Execution Pipeline

---

## Metadata

- **Rule ID:** `CORR-2F`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect hosts where an Initial Access alert (TA0001; vector classified by technique ID: T1190 exploit of a public-facing application, T1566 phishing, T1189 drive-by, T1133 external remote services, T1195 supply chain) is followed by an Execution alert (TA0002) within 2 hours. Hosts that are internet-facing or carry an open known-exploited vulnerability are escalated through an exposure lookup.
- **Join Key(s):** `host.name`
- **Lookback:** 2 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for 2 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- 2027 rebuild: tactic display names replaced by tactic-ID tokens; vector classification (phishing, web exploit) by technique ID instead of eight `rule.name LIKE` patterns (`"*exploit*"`, `"*CVE-*"`, `"*macro*"`); exposure and KEV lookup added so exploitation of a known-exposed asset is critical; reads closed alerts at half weight; excludes correlation output; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 2 HOURS
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
    AND (tactics LIKE "*|TA0001|*" OR tactics LIKE "*|TA0002|*")
| EVAL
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
    is_initial_access = CASE(tactics LIKE "*|TA0001|*", 1, 0),
    is_execution = CASE(tactics LIKE "*|TA0002|*", 1, 0),
    initial_access_ts = CASE(tactics LIKE "*|TA0001|*", @timestamp, NULL),
    execution_ts = CASE(tactics LIKE "*|TA0002|*", @timestamp, NULL),
    is_exploit = CASE(techniques LIKE "*|T1190|*" OR techniques LIKE "*|T1189|*", 1, 0),
    is_phishing = CASE(techniques LIKE "*|T1566|*", 1, 0),
    is_remote_service = CASE(techniques LIKE "*|T1133|*", 1, 0),
    is_supply_chain = CASE(techniques LIKE "*|T1195|*", 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.initial_access_count = SUM(is_initial_access),
    Esql.execution_count = SUM(is_execution),
    Esql.earliest_initial_access = MIN(initial_access_ts),
    Esql.latest_execution = MAX(execution_ts),
    Esql.has_exploit = MAX(is_exploit),
    Esql.has_phishing = MAX(is_phishing),
    Esql.has_remote_service = MAX(is_remote_service),
    Esql.has_supply_chain = MAX(is_supply_chain),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.vulnerability_ids = VALUES(vulnerability.id),
    Esql.user_values = VALUES(user.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY host.name
| WHERE Esql.initial_access_count >= 1
    AND Esql.execution_count >= 1
    AND Esql.latest_execution > Esql.earliest_initial_access
// --- Optional: exposure context (UC-37 feed). If absent, replace with
// | EVAL exposure.internet_facing = false, exposure.open_kev_count = 0
| RENAME host.name AS entity_name
| LOOKUP JOIN lookup-exposure ON entity_name
| RENAME entity_name AS host.name
// --- End optional block ---
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.internet_facing = COALESCE(exposure.internet_facing, false),
    Esql.kev_open = CASE(COALESCE(exposure.open_kev_count, 0) > 0, true, false),
    Esql.vector = CASE(
        Esql.has_exploit == 1, "exploit",
        Esql.has_phishing == 1, "phishing",
        Esql.has_remote_service == 1, "external_remote_service",
        Esql.has_supply_chain == 1, "supply_chain",
        "unclassified"
    ),
    Esql.risk_score = ROUND(Esql.total_risk_score * 1.5),
    Esql.access_to_execution_minutes = DATE_DIFF("minute", Esql.earliest_initial_access, Esql.latest_execution),
    Esql.correlation_severity = CASE(
        Esql.has_exploit == 1 AND (Esql.kev_open == true OR Esql.internet_facing == true), "critical",
        Esql.has_phishing == 1, "critical",
        Esql.has_supply_chain == 1, "critical",
        "high"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | Initial access (", Esql.vector, ") to execution",
        " | Gap: ", TO_STRING(Esql.access_to_execution_minutes), " min",
        " | Internet-facing: ", TO_STRING(Esql.internet_facing),
        " | Open KEV: ", TO_STRING(Esql.kev_open),
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Keeps only alerts tagged TA0001 or TA0002, flags the vector from technique IDs, and fires when an execution alert follows the first initial-access alert on the same host. The exposure lookup adds what the alert cannot know: whether the host is internet-facing and whether it carries an open known-exploited vulnerability.

Exploitation is the vector to optimize for. Mandiant measured exploits as the most common initial access vector at 32% and a mean time-to-exploit of about -7 days, meaning exploitation before a patch was available (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). GTIG observed an agent that diffs pre- and post-patch code of popular web applications, drafts and runs exploits, and installs webshells with no human in the loop (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Per-CVE signatures arrive after that window; this chain fires on the post-exploit behavior regardless of which CVE was used. The exposure-window compensating detections that feed `lookup-exposure` are owned by [UC-37](../../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md); the deeper exploit-to-post-exploit chain on internet-facing assets is CORR-5O.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; tactic and technique IDs as exact tokens; no `rule.name LIKE`; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Exploit vector on an internet-facing or open-KEV host; phishing; supply chain | Critical |
| Any other initial access followed by execution | High |

## Notes

- **Blind Spots:**
  - Delayed execution beyond 2 hours: CORR-2A (4h) and CORR-3A (24h).
  - Edge appliances that cannot run an endpoint sensor produce no execution alert; their logs must feed CORR-5O instead.
  - Exploit alerts logged against an IP or virtual host rather than `host.name`: resolve at ingest.
- **False Positives:**
  - Benign attachments tripping broad phishing rules followed by normal application launches: tune the source rule.
  - Vendor software downloads: tune the drive-by rule's domain logic.
- **Tuning:**
  1. Keep the 2-hour window; it is the time-critical transition.
  2. Exposure lookup freshness matters more than thresholds; refresh at least daily, hourly during an active exposure window.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `host.name`, `user.name`, `vulnerability.id`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`

## Dependencies

- **Optional, recommended**: `lookup-exposure` (`entity_name`, `exposure.internet_facing` boolean, `exposure.open_kev_count` integer, `exposure.cves`; same schema as CORR-5O and UC-37), populated from asset inventory and the vulnerability scanner joined to the CISA KEV catalog.

## Validation

Unvalidated design -- test before production.

1. On a test web server registered as internet-facing: trigger a T1190 web exploit alert, then a web-server-spawned shell alert tagged TA0002. Expect vector `exploit`, critical.
2. Phishing: macro document (T1566) then a script interpreter alert (TA0002) on `WS-FINANCE-04`. Expect critical.
3. Over-match regression: a rule named "CVE-2024 Scanner Detected" mapped only to TA0043 must not count as initial access.

## Elastic Comparison

Elastic ships phishing and execution rules separately and no access-to-execution sequence. Elastic Defend observations of web servers spawning shells (PHP-FPM, IIS, SQL Server) in suspected agentic sessions show the execution side this rule needs (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
