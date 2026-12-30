# Kill Chain Progression by Host

---

## Metadata

- **Rule ID:** `CORR-2A`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect hosts whose alerts span two or more kill chain stages -- early (Reconnaissance, Resource Development, Initial Access), mid (Execution through Lateral Movement, including both v19 halves of the old Defense Evasion), late (Collection, Command and Control, Exfiltration, Impact) -- within 4 hours. Two absorbed variants run the same logic with different windows: tactic breadth over 24 hours for any entity, and endpoint technique breadth over 2 hours.
- **Join Key(s):** `host.name` (main and Variant C); typed `entity_type` + `entity_value` (Variant B)
- **Lookback:** 4 hours (main); 24 hours (Variant B); 2 hours (Variant C)
- **Schedule:** Every 15 minutes (main); hourly (B); every 10 minutes (C)
- **Latency SLO:** event to correlation alert under 15 minutes (main); under 1 hour (Variant B); under 10 minutes (Variant C)
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for the lookback (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** `CORR-4G` (TTP Diversity Score: 4+ tactics per entity in 24h) as Variant B; `CORR-5A` (Endpoint Multi-Technique Attack: 3+ endpoint techniques per host in 2h) as Variant C. Both asked the same question as CORR-2A with a different window or threshold.
- **Changelog: 2026-12-30** -- 2027 rebuild: stages keyed to tactic IDs (v19-safe: TA0005 Stealth and TA0112 Defense Impairment both map to mid); exact-token matching instead of tactic display names; reads closed alerts at half weight; excludes correlation output; CORR-4G and CORR-5A absorbed as variants; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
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
    // Stage flags from exact tactic-ID tokens. An alert tagged with several tactics can set several flags.
    is_early = CASE(tactics LIKE "*|TA0043|*" OR tactics LIKE "*|TA0042|*" OR tactics LIKE "*|TA0001|*", 1, 0),
    is_mid = CASE(tactics LIKE "*|TA0002|*" OR tactics LIKE "*|TA0003|*" OR tactics LIKE "*|TA0004|*"
        OR tactics LIKE "*|TA0005|*" OR tactics LIKE "*|TA0112|*" OR tactics LIKE "*|TA0006|*"
        OR tactics LIKE "*|TA0007|*" OR tactics LIKE "*|TA0008|*", 1, 0),
    is_late = CASE(tactics LIKE "*|TA0009|*" OR tactics LIKE "*|TA0011|*" OR tactics LIKE "*|TA0010|*"
        OR tactics LIKE "*|TA0040|*", 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.has_early = MAX(is_early),
    Esql.has_mid = MAX(is_mid),
    Esql.has_late = MAX(is_late),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_count = COUNT_DISTINCT(kibana.alert.rule.threat.technique.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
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
| EVAL Esql.stage_count = Esql.has_early + Esql.has_mid + Esql.has_late
| WHERE Esql.stage_count >= 2 AND Esql.unique_rules >= 2
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.risk_score = ROUND(Esql.total_risk_score * criticality_multiplier * Esql.stage_count),
    Esql.correlation_severity = CASE(
        Esql.stage_count >= 3, "critical",
        Esql.stage_count >= 2, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | Kill chain stages: ", TO_STRING(Esql.stage_count), "/3",
        " (early=", TO_STRING(Esql.has_early), " mid=", TO_STRING(Esql.has_mid),
        " late=", TO_STRING(Esql.has_late), ")",
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | ", TO_STRING(Esql.tactic_count), " tactics, ", TO_STRING(Esql.technique_count), " techniques",
        " | ", TO_STRING(Esql.alert_count), " alerts (", TO_STRING(Esql.ai_closed_count), " closed by triage agent)"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

### Variant B: 24-hour tactic breadth (absorbs CORR-4G)

Same prelude with `NOW() - 24 HOURS`, grouped by a typed entity instead of host, and thresholded on distinct tactics:

```esql
// ... prelude as above with NOW() - 24 HOURS, without the host.name filter ...
| EVAL
    entity_type = CASE(user.name IS NOT NULL, "user", host.name IS NOT NULL, "host", NULL),
    entity_value = COALESCE(user.name, host.name)
| WHERE entity_value IS NOT NULL
| STATS
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_count = COUNT_DISTINCT(kibana.alert.rule.threat.technique.id),
    Esql.alert_count = COUNT(*),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY entity_type, entity_value
| WHERE Esql.tactic_count >= 4 AND Esql.unique_rules >= 3
| EVAL Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(Esql.tactic_count >= 6, "critical", Esql.tactic_count >= 5, "high", "medium")
```

The typed key keeps `user:jsmith` and `host:jsmith` apart. Because v19 split Defense Evasion into two tactics, the same behavior can now count one extra tactic; re-baseline the 4/5/6 thresholds after re-tagging (see Notes).

### Variant C: 2-hour endpoint technique breadth (absorbs CORR-5A)

Same prelude with `NOW() - 2 HOURS`, then keep only endpoint alerts and count distinct techniques:

```esql
// ... prelude as above with NOW() - 2 HOURS ...
| LOOKUP JOIN lookup-domain-map ON event.dataset
| WHERE domain_category == "endpoint"
| STATS
    Esql.technique_count = COUNT_DISTINCT(kibana.alert.rule.threat.technique.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.alert_count = COUNT(*),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY host.name
| WHERE Esql.technique_count >= 3
| EVAL entity_type = "host", entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(Esql.technique_count >= 5, "critical", Esql.technique_count >= 4, "high", "medium")
```

Variant C is the one closest to an agentic host session, which strings ordinary techniques together at machine tempo. For minute-scale bursts use the Tier 7 host alert burst rule in the [catalog](../correlation-rule-catalog.md) rather than shortening this window further.

## Strategy

Each alert sets stage flags from exact tactic-ID tokens on a delimited string, so `TA0001` cannot match `TA00010` and an alert tagged with several tactics contributes to each stage it touches (the 2026 CASE on a multi-valued tactic name silently returned null for multi-tactic rules). A host with 2 or more stages fires; risk is multiplied by the stage count.

Tactic IDs rather than display names keep the rule stable across ATT&CK versions. ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) (STANDARD, 2026-04-28, [MITRE](https://attack.mitre.org/resources/updates/updates-april-2026/)); both are mid-stage here, so the stage logic is unaffected while tactic counts in Variant B shift.

Agentic operators do not change the stages; they compress them. Elastic's study of suspected agentic sessions found ordinary post-exploitation (SAM hive saves, LSASS dumps via comsvcs.dll, DCSync-style replication, base64 staging) arriving at up to 33 alerts per minute (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). CORR-2A catches those sessions as multi-stage within one run; Tier 7 catches the tempo itself.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; tactic, technique, and rule IDs only; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| All 3 stages | Critical |
| 2 stages | High |

Variants B and C use the bands shown with their queries.

## Notes

- **Blind Spots:**
  - Rules without ATT&CK tactic mappings are invisible. Measure the unmapped share of alerts monthly and fix it in the source rules ([UC-36](../../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md)).
  - Progressions slower than the window: CORR-3B accumulates over 30 days.
  - Multi-host chains: CORR-2C tracks spread by principal.
- **False Positives:**
  - Admin deployments touching execution, persistence, and privilege tactics: change-window lookup.
  - Purple-team exercises: tag emulation runs with a run marker and exclude by marker, not by host.
  - Developer hosts running coding agents that trip adversary rules: tune the source rules for the known-good agent signature; never exclude risky behavior because an agent is the parent.
- **Tuning:**
  1. Main: stage threshold 2; risk multiplier `stage_count`.
  2. Variant B: re-baseline the tactic thresholds after v19 re-tagging (Elastic remaps prebuilt rules; custom rules are the operator's job, see [Elastic docs](https://www.elastic.co/docs/solutions/security/detect-and-alert/remap-mitre-attack)).
  3. Variant C: if building block rules inflate technique counts, add `kibana.alert.rule.building_block_type IS NULL`.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `host.name`, `user.name`, `event.dataset` (Variant C), `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Critical dependency**: detection rules must carry ATT&CK tactic and technique IDs.

## Dependencies

- **Optional**: `lookup-critical-assets`.
- **Variant C**: `lookup-domain-map`.

## Validation

Unvalidated design -- test before production.

1. Main: on `WS-FINANCE-04` within 2 hours, trigger a phishing-payload alert (TA0001), an LSASS access alert (TA0006), and a C2 alert (TA0011). Expect `Esql.stage_count = 3`, critical.
2. v19 check: a rule tagged only TA0112 plus an Initial Access alert must produce `stage_count = 2`.
3. Variant C: three endpoint alerts with distinct technique IDs in 1 hour on one host.
4. Closed-alert check: close one constituent with the `ai-triage` tag; the correlation must still fire.

## Elastic Comparison

Elastic ships "Alerts Involving Multiple MITRE Techniques" style rules that count technique diversity without stage grouping, and entity risk scoring that accumulates without stage logic. Attack Discovery narrates multi-stage attacks with an LLM; CORR-2A is the deterministic stage check that narrative should agree with.
