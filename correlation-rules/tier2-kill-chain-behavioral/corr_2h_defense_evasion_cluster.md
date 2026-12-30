# Defense Impairment and Stealth Cluster

---

## Metadata

- **Rule ID:** `CORR-2H`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect hosts where three or more distinct evasion technique classes fire within 1 hour, with a separate fast path when defense impairment (disabling or tampering with security tooling, clearing logs, killing the EDR) co-occurs with any stealth technique. Matching uses technique IDs, which are stable across ATT&CK v18 and v19, never tactic display names.
- **Join Key(s):** `host.name`
- **Lookback:** 1 hour
- **Schedule:** Every 5 minutes
- **Latency SLO:** event to correlation alert under 5 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for 1 hour (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none. Title changed from "Defense Evasion Cluster"; rule ID and file name kept for stable links.
- **Changelog: 2026-12-30** -- Rewrite for ATT&CK v19: removed `tactic.name == "Defense Evasion"`, which silently dropped every alert re-tagged to Stealth (TA0005) or Defense Impairment (TA0112); removed 37 `rule.name LIKE` patterns (`"*base64*"`, `"*hidden*file*"`, `"*suspicious*path*"` matched large numbers of unrelated rules). Classes now come from technique IDs, including both T1562 (v18) and T1685 (v19) for impair-defenses. Added the impairment-plus-stealth fast path; reads closed alerts at half weight; excludes correlation output; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 1 HOURS
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
       subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| EVAL
    // Defense impairment: impair defenses (T1562 in v18, T1685 in v19), indicator removal (T1070)
    impair_class = CASE(
        subtechniques LIKE "*|T1070.001|*", "log_clearing",
        techniques LIKE "*|T1562|*" OR techniques LIKE "*|T1685|*", "security_tool_impairment",
        techniques LIKE "*|T1070|*", "indicator_removal",
        NULL
    ),
    // Stealth: injection, masquerading, obfuscation, rootkit, signed binary proxy, hide artifacts, timestomp
    stealth_class = CASE(
        techniques LIKE "*|T1055|*", "process_injection",
        techniques LIKE "*|T1036|*", "masquerading",
        techniques LIKE "*|T1027|*" OR techniques LIKE "*|T1140|*", "obfuscation",
        techniques LIKE "*|T1014|*", "rootkit",
        techniques LIKE "*|T1218|*", "system_binary_proxy",
        techniques LIKE "*|T1564|*", "hide_artifacts",
        subtechniques LIKE "*|T1070.006|*", "timestomp",
        techniques LIKE "*|T1112|*", "registry_modification",
        NULL
    ),
    evasion_class = COALESCE(impair_class, stealth_class)
| WHERE evasion_class IS NOT NULL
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
    is_impair = CASE(impair_class IS NOT NULL, 1, 0),
    is_stealth = CASE(impair_class IS NULL AND stealth_class IS NOT NULL, 1, 0),
    is_tool_kill = CASE(impair_class == "security_tool_impairment", 1, 0),
    is_log_clear = CASE(impair_class == "log_clearing", 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.class_count = COUNT_DISTINCT(evasion_class),
    Esql.classes = VALUES(evasion_class),
    Esql.impair_count = SUM(is_impair),
    Esql.stealth_count = SUM(is_stealth),
    Esql.tool_kill = MAX(is_tool_kill),
    Esql.log_clear = MAX(is_log_clear),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.user_values = VALUES(user.name),
    Esql.process_names = VALUES(process.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY host.name
| WHERE Esql.class_count >= 3
    OR (Esql.impair_count >= 1 AND Esql.stealth_count >= 1 AND Esql.unique_rules >= 2)
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.risk_score = ROUND(Esql.total_risk_score * Esql.class_count),
    Esql.correlation_severity = CASE(
        Esql.tool_kill == 1 AND Esql.log_clear == 1, "critical",
        Esql.class_count >= 5, "critical",
        Esql.class_count >= 4 OR Esql.tool_kill == 1, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | ", TO_STRING(Esql.class_count), " evasion classes in 1h: ", MV_CONCAT(Esql.classes, ","),
        " | Impairment alerts: ", TO_STRING(Esql.impair_count),
        " | Stealth alerts: ", TO_STRING(Esql.stealth_count),
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) (STANDARD, 2026-04-28, [MITRE](https://attack.mitre.org/resources/updates/updates-april-2026/)), and Elastic's remapping notes record that T1562 was merged into T1685 in the process (repo text, [UC-36](../../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md); Elastic remaps prebuilt rules from 9.5 and leaves custom rules to the operator, [Elastic docs](https://www.elastic.co/docs/solutions/security/detect-and-alert/remap-mitre-attack)). A rule keyed on the tactic display name "Defense Evasion" goes quiet with no error once rules are re-tagged. This version ignores tactics entirely and classifies by technique ID, listing both T1562 and T1685 so a mixed v18/v19 corpus works.

Two halves, one rule. Impairment classes (log clearing, security-tool impairment, indicator removal) are evaluated before stealth classes, so an alert mapped to both counts once as impairment. The rule fires on breadth (3+ classes) or on the dangerous pair: any impairment plus any stealth on the same host within the hour. EDR-killer and BYOVD activity lands in `security_tool_impairment` and drives severity.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; technique and sub-technique IDs as exact tokens; no tactic display names; no `rule.name LIKE`; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Security-tool impairment and log clearing together, OR 5+ classes | Critical |
| 4 classes, OR any security-tool impairment in a firing cluster | High |
| 3 classes, OR impairment plus stealth | Medium |

## Notes

- **Blind Spots:**
  - Evasion that works produces no alert. A host whose EDR goes silent is itself a signal: monitor sensor heartbeat as a separate health rule and treat silence after an impairment alert as a confirmation.
  - Slower teardown beyond 1 hour: CORR-2A.
  - Source rules with no technique ID are invisible here by design; fix the mapping rather than adding name patterns.
- **False Positives:**
  - Configuration management pushing firewall and security-agent settings: change-window lookup keyed on the deployment identity.
  - Security-agent upgrades that briefly stop the service: tune the source rule for the signed upgrader.
  - Software packers and installers tripping obfuscation and masquerading together: tune at the source.
- **Tuning:**
  1. Class threshold (default 3).
  2. Add classes to either CASE as your corpus maps new techniques; keep impairment first.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `host.name`, `user.name`, `process.name`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`

## Dependencies

None required.

## Validation

Unvalidated design -- test before production.

1. On a test host within 30 minutes: clear the Security event log (T1070.001), stop the security agent service (T1562 or T1685), inject into a system process (T1055). Security-tool impairment plus log clearing is critical by rule: expect critical with 3 classes.
2. v19 regression: the same three alerts with tactics re-tagged to TA0005 and TA0112 must produce the same result.
3. Mixed-version check: one alert tagged T1562 and one tagged T1685 both map to `security_tool_impairment` (count once).

## Elastic Comparison

Elastic ships individual impairment and stealth rules but no per-host cluster rule. Kibana 9.5 remaps prebuilt rule tactics automatically; custom correlation rules like this one must be made version-safe by the operator, which is what the technique-ID design does.
