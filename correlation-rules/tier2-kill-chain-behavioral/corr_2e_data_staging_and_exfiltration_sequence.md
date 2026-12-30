# Data Staging and Exfiltration Sequence

---

## Metadata

- **Rule ID:** `CORR-2E`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect hosts with alerts covering at least two of three data-theft stages within 6 hours: collection (TA0009 and collection techniques), staging (T1560 Archive Collected Data, T1074 Data Staged), and exfiltration (TA0010 and exfiltration techniques). Stages come from technique and tactic IDs, not rule names.
- **Join Key(s):** `host.name`
- **Lookback:** 6 hours
- **Schedule:** Every 15 minutes
- **Latency SLO:** event to correlation alert under 15 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for 6 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- 2027 rebuild: replaced 14 `rule.name LIKE` patterns (including `"*rar *"`, `"*zip *"`, `"*tar *"`, `"*outbound*"`, which matched names like "Start Menu Shortcut", "Ostar Loader", or any rule mentioning outbound traffic) with technique and tactic ID tokens; reads closed alerts at half weight; excludes correlation output; ordered-stage flag added; output contract fields added. Cloud storage exfiltration is handled by CORR-2I, not here. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 6 HOURS
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|")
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
    // Staging is checked first: T1560/T1074 sit under the Collection tactic and must not be read as plain collection
    is_staging = CASE(techniques LIKE "*|T1560|*" OR techniques LIKE "*|T1074|*", 1, 0),
    is_collection = CASE(is_staging == 0 AND (tactics LIKE "*|TA0009|*"
        OR techniques LIKE "*|T1005|*" OR techniques LIKE "*|T1039|*" OR techniques LIKE "*|T1213|*"
        OR techniques LIKE "*|T1114|*" OR techniques LIKE "*|T1119|*"), 1, 0),
    is_exfiltration = CASE(tactics LIKE "*|TA0010|*"
        OR techniques LIKE "*|T1041|*" OR techniques LIKE "*|T1048|*" OR techniques LIKE "*|T1567|*"
        OR techniques LIKE "*|T1052|*", 1, 0),
    collection_ts = CASE(is_collection == 1, @timestamp, NULL),
    staging_ts = CASE(is_staging == 1, @timestamp, NULL),
    exfil_ts = CASE(is_exfiltration == 1, @timestamp, NULL)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.has_collection = MAX(is_collection),
    Esql.has_staging = MAX(is_staging),
    Esql.has_exfiltration = MAX(is_exfiltration),
    Esql.first_collection = MIN(collection_ts),
    Esql.first_staging = MIN(staging_ts),
    Esql.last_exfil = MAX(exfil_ts),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.user_values = VALUES(user.name),
    Esql.destination_ips = VALUES(destination.ip),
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
| EVAL Esql.stages_present = Esql.has_collection + Esql.has_staging + Esql.has_exfiltration
| WHERE Esql.stages_present >= 2
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    // Exfiltration observed after collection or staging began
    Esql.ordered = CASE(Esql.last_exfil > COALESCE(Esql.first_staging, Esql.first_collection), 1, 0),
    Esql.risk_score = ROUND(Esql.total_risk_score * criticality_multiplier * Esql.stages_present),
    Esql.correlation_severity = CASE(
        Esql.stages_present >= 3, "critical",
        Esql.has_exfiltration == 1 AND Esql.ordered == 1, "critical",
        "high"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | Data theft stages: ", TO_STRING(Esql.stages_present), "/3",
        " (collection=", TO_STRING(Esql.has_collection),
        " staging=", TO_STRING(Esql.has_staging),
        " exfiltration=", TO_STRING(Esql.has_exfiltration),
        " ordered=", TO_STRING(Esql.ordered), ")",
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Each alert is classified into staging, collection, or exfiltration from technique and tactic ID tokens. Staging is evaluated first because T1560 and T1074 sit under the Collection tactic; without that ordering every staging alert would also count as collection and inflate the stage count. Hosts with 2 or more stages fire; `Esql.ordered` marks whether exfiltration followed the earlier stages, which raises severity.

Agentic operators stage data the same way human operators do, just faster; Elastic's study observed base64 staging to temp paths in suspected agentic sessions (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Exfiltration to cloud storage from a cloud principal is the CORR-2I storage stage.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; technique and tactic IDs as exact tokens; no `rule.name LIKE`; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| All 3 stages, OR exfiltration after collection or staging | Critical |
| Any 2 stages | High |

## Notes

- **Blind Spots:**
  - Physical-media exfiltration without an alert; in-memory staging with no archive alert.
  - Trickle exfiltration slower than 6 hours: CORR-3B.
  - Source rules for archive tools that lack a T1560 mapping: fix the mapping, do not reintroduce name patterns.
- **False Positives:**
  - Backup agents archiving and uploading: tune the source exfiltration rule for the backup destination and process.
  - ETL and export jobs: identity-record expected behavior for the job's account.
- **Tuning:**
  1. Lookback (default 6h); extend to 12h for insider-style cases.
  2. Require `Esql.ordered == 1` to fire if the 2-stage volume is high.
  3. For a user-keyed variant, group by canonical principal (see CORR-2C prelude).

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `host.name`, `user.name`, `destination.ip`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Critical dependency**: archive, collection, and exfiltration rules must carry technique IDs.

## Dependencies

- **Optional**: `lookup-critical-assets`.

## Validation

Unvalidated design -- test before production.

1. On a test host: access a test share (T1039), archive files with a command-line tool (T1560), upload to an external test endpoint (TA0010). Expect stages 3, critical.
2. Over-match regression: a rule named "Suspicious Start Menu Shortcut" with no T1560 mapping must not count as staging.

## Elastic Comparison

Elastic ships technique-level archive and exfiltration rules; it does not ship a cross-stage sequence rule.
