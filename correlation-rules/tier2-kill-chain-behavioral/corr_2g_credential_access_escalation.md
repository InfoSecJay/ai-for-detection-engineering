# Credential Access Escalation

---

## Metadata

- **Rule ID:** `CORR-2G`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect hosts where two or more distinct credential-access techniques fire within 4 hours -- LSASS memory, SAM or SECURITY hive, NTDS, DCSync, Kerberoasting, AS-REP roasting, Group Policy preferences passwords, credential stores, input capture, brute force. Each technique class is identified by ATT&CK technique or sub-technique ID.
- **Join Key(s):** `host.name`
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- 2027 rebuild: replaced 30 `rule.name LIKE` patterns (`"*SAM*"` matched "SAML", `"*SPN*"` matched unrelated names, `"*DRS*"` and `"*replication*"` matched storage replication rules) with sub-technique ID tokens; filter on TA0006 by ID; priority raised to P1 and schedule to 10 minutes because the class matches observed agentic operator behavior; reads closed alerts at half weight; excludes correlation output; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
       subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
    AND tactics LIKE "*|TA0006|*"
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
    // One class per alert; sub-techniques first, parent technique as fallback
    cred_class = CASE(
        subtechniques LIKE "*|T1003.001|*", "lsass_memory",
        subtechniques LIKE "*|T1003.002|*" OR subtechniques LIKE "*|T1003.004|*", "sam_lsa_secrets",
        subtechniques LIKE "*|T1003.003|*", "ntds",
        subtechniques LIKE "*|T1003.006|*", "dcsync",
        subtechniques LIKE "*|T1558.003|*", "kerberoasting",
        subtechniques LIKE "*|T1558.004|*", "asrep_roasting",
        subtechniques LIKE "*|T1552.006|*", "gpp_passwords",
        techniques LIKE "*|T1555|*", "credential_stores",
        techniques LIKE "*|T1552|*", "unsecured_credentials",
        techniques LIKE "*|T1056|*", "input_capture",
        techniques LIKE "*|T1110|*", "brute_force",
        techniques LIKE "*|T1558|*", "kerberos_tickets_other",
        techniques LIKE "*|T1003|*", "os_credential_dumping_other",
        "unmapped_credential_access"
    ),
    is_mapped = CASE(cred_class != "unmapped_credential_access", 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.class_count = COUNT_DISTINCT(cred_class),
    Esql.classes = VALUES(cred_class),
    Esql.mapped_alerts = SUM(is_mapped),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.subtechnique_ids = VALUES(kibana.alert.rule.threat.technique.subtechnique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.user_count = COUNT_DISTINCT(user.name),
    Esql.user_values = VALUES(user.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY host.name
// --- Optional: asset criticality. If the lookup does not exist, replace this block with
// | EVAL criticality_multiplier = 1.0, Esql.asset_criticality = "standard"
| RENAME host.name AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS host.name
| EVAL
    criticality_multiplier = CASE(asset.criticality == "critical", 1.5, asset.criticality == "high", 1.2, 1.0),
    Esql.asset_criticality = COALESCE(asset.criticality, "standard")
// --- End optional block ---
// Count only positively identified classes: unmapped alerts never make the threshold on their own
| EVAL Esql.distinct_classes = Esql.class_count - CASE(Esql.mapped_alerts < Esql.alert_count, 1, 0)
| WHERE Esql.distinct_classes >= 2
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.risk_score = ROUND(Esql.total_risk_score * criticality_multiplier * Esql.distinct_classes),
    Esql.correlation_severity = CASE(
        Esql.distinct_classes >= 4, "critical",
        Esql.distinct_classes >= 3, "high",
        Esql.asset_criticality == "critical", "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | ", TO_STRING(Esql.distinct_classes), " credential-access classes: ", MV_CONCAT(Esql.classes, ","),
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | ", TO_STRING(Esql.user_count), " users",
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Filters to alerts tagged TA0006, assigns each alert one credential-access class from its sub-technique or technique ID, and counts distinct classes per host. Alerts that carry TA0006 but no recognized technique fall into `unmapped_credential_access`, which is subtracted from the count so mapping gaps cannot create a fire on their own.

This class is the closest match in the catalog to observed agentic operators. Elastic's study of suspected agentic sessions recorded `reg save` of the SAM, SECURITY, and SYSTEM hives, LSASS dumps via comsvcs.dll MiniDump, DCSync-style replication, and SYSVOL `cpassword` searches (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Those map to `sam_lsa_secrets`, `lsass_memory`, `dcsync`, and `gpp_passwords` -- four classes, a critical fire.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; sub-technique and technique IDs as exact tokens; no `rule.name LIKE`; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| 4+ distinct classes | Critical |
| 3 classes, or 2 on a critical asset | High |
| 2 classes | Medium |

## Notes

- **Blind Spots:**
  - Cloud credential theft (instance metadata, secrets managers, OAuth tokens) happens in a different entity context: CORR-2I.
  - Source rules mapped to TA0006 without sub-techniques collapse into parent classes and may under-count.
- **False Positives:**
  - Benign coding agents: one vendor found credential-access blocking rules were 56.2% of blocking hits on legitimate coding agents, for example `cmdkey /list` and DPAPI browser-data decryption (OBSERVED, mid-2026, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Tune the known-good agent signature in the source rule; keep alerting on LSASS, hive, and DCSync behavior regardless of who initiated it.
  - Directory health tools and authorized assessments: run with an emulation marker and exclude by marker.
- **Tuning:**
  1. Class threshold (default 2).
  2. Review the class map when ATT&CK revises TA0006 sub-techniques.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `host.name`, `user.name`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`

## Dependencies

- **Optional**: `lookup-critical-assets`.

## Validation

Unvalidated design -- test before production.

1. On a test host within 1 hour: SAM hive save (T1003.002), LSASS MiniDump via comsvcs.dll (T1003.001), SYSVOL cpassword search (T1552.006). Expect 3 classes, high.
2. Over-match regression: a rule named "SAML Token Anomaly" mapped to T1606 must not produce `sam_lsa_secrets`.

## Elastic Comparison

Elastic ships each technique-level rule; it does not count distinct credential-access classes per host.
