# Privilege Escalation Chain

---

## Metadata

- **Rule ID:** `CORR-2D`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a principal whose alerts show an elevation step -- an alert mapped to a privilege-escalation technique -- after earlier non-elevation alerts, optionally followed by alerts for techniques that need elevated rights (credential dumping, service creation, defense impairment), within 4 hours. Elevation is identified by ATT&CK technique ID, never by rule-name text.
- **Join Key(s):** `principal` = `COALESCE(canonical_user_id, user.name)`
- **Lookback:** 4 hours
- **Schedule:** Every 15 minutes
- **Latency SLO:** event to correlation alert under 15 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- Rewrite: removed `rule.name LIKE "*admin*"`, `"*root*"`, `"*SYSTEM*"`, `"*sudo*"` and the process-name list, which matched any rule whose name merely contained those strings (for example "Administrator Account Created" counted as an escalation by an admin, "Root Certificate Installed" as root context). Elevation now comes from technique IDs (T1068, T1548, T1134, T1484, T1098, and valid-account sub-techniques T1078.002/.003/.004) and pre-existing privilege from the identity record. Reads closed alerts at half weight; excludes correlation output; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND user.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
       subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    principal = COALESCE(canonical_user_id, identity_alias),
    already_privileged = CASE(is_privileged == true, 1, 0)
| WHERE principal NOT IN ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")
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
    // Elevation step: exploitation for privesc, elevation-control abuse, token manipulation,
    // domain or tenant policy change, account manipulation, privileged valid accounts
    is_elevation = CASE(
        techniques LIKE "*|T1068|*" OR techniques LIKE "*|T1548|*" OR techniques LIKE "*|T1134|*"
        OR techniques LIKE "*|T1484|*" OR techniques LIKE "*|T1098|*"
        OR subtechniques LIKE "*|T1078.002|*" OR subtechniques LIKE "*|T1078.003|*"
        OR subtechniques LIKE "*|T1078.004|*", 1, 0),
    // Techniques that usually need elevated rights; T1562 and T1685 both listed for v18/v19 tagging
    is_post_elevation = CASE(
        techniques LIKE "*|T1003|*" OR techniques LIKE "*|T1543|*" OR techniques LIKE "*|T1569|*"
        OR techniques LIKE "*|T1562|*" OR techniques LIKE "*|T1685|*" OR techniques LIKE "*|T1136|*", 1, 0),
    pre_ts = CASE(is_elevation == 0 AND is_post_elevation == 0, @timestamp, NULL),
    elevation_ts = CASE(is_elevation == 1, @timestamp, NULL),
    post_ts = CASE(is_post_elevation == 1, @timestamp, NULL),
    is_critical = CASE(kibana.alert.severity == "critical" AND kibana.alert.rule.building_block_type IS NULL, 1, 0),
    is_high = CASE(kibana.alert.severity == "high" AND kibana.alert.rule.building_block_type IS NULL, 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.elevation_count = SUM(is_elevation),
    Esql.post_elevation_count = SUM(is_post_elevation),
    Esql.earliest_pre = MIN(pre_ts),
    Esql.earliest_elevation = MIN(elevation_ts),
    Esql.latest_post = MAX(post_ts),
    Esql.already_privileged = MAX(already_privileged),
    Esql.critical_count = SUM(is_critical),
    Esql.high_count = SUM(is_high),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.host_count = COUNT_DISTINCT(host.name),
    Esql.host_values = VALUES(host.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
| WHERE Esql.elevation_count >= 1
    AND (
        // Non-privileged principal: something before the elevation step
        (Esql.already_privileged == 0 AND Esql.earliest_pre < Esql.earliest_elevation)
        // Already-privileged principal: pre/post context is meaningless, require the follow-on
        OR (Esql.already_privileged == 1 AND Esql.latest_post > Esql.earliest_elevation)
    )
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    has_follow_on = CASE(Esql.latest_post > Esql.earliest_elevation, 1, 0),
    Esql.risk_score = ROUND(Esql.total_risk_score * 2.0),
    Esql.escalation_gap_minutes = DATE_DIFF("minute", COALESCE(Esql.earliest_pre, Esql.earliest_elevation), Esql.earliest_elevation),
    Esql.correlation_severity = CASE(
        Esql.critical_count >= 1, "critical",
        has_follow_on == 1 AND Esql.high_count >= 1, "critical",
        Esql.high_count >= 1 OR has_follow_on == 1, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Principal ", principal,
        " | Privilege escalation chain",
        " | Elevation alerts: ", TO_STRING(Esql.elevation_count),
        " | Post-elevation alerts: ", TO_STRING(Esql.post_elevation_count),
        " | Already privileged: ", TO_STRING(Esql.already_privileged),
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

The chain has three positions: context (any earlier alert without an elevation technique), the elevation step (an alert mapped to a privilege-escalation technique), and follow-on (an alert for a technique that normally needs elevated rights). All three are classified from ATT&CK technique IDs matched as exact tokens on a delimited string, so `T1134` cannot match `T11340`, and rule names play no part.

Pre-existing privilege comes from the identity record (`is_privileged` on the UC-33 alias table), not from guessing at names. For principals already privileged, "before and after" means nothing, so the rule requires an elevation step followed by follow-on activity. That closes the 2026 blind spot where domain admins never showed a transition.

ATT&CK v19 merged T1562 (Impair Defenses) into T1685 during the Defense Evasion split, per Elastic's remapping notes recorded in [UC-36](../../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) (STANDARD, 2026-04-28, [MITRE](https://attack.mitre.org/resources/updates/updates-april-2026/)). Both IDs are listed until every rule in the corpus is on one version.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; technique IDs only, no `rule.name LIKE`; output contract fields. Service accounts are no longer excluded by name; their privilege comes from the identity record.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Any critical alert in the chain, OR follow-on with a high alert | Critical |
| A high alert, OR follow-on present | High |
| Chain present, lower severities | Medium |

## Notes

- **Blind Spots:**
  - Silent elevation (kernel exploit with no alert) leaves only follow-on alerts; CORR-2A and CORR-2G still see them.
  - Source rules mapped only to the Privilege Escalation tactic without a technique ID: fix the mapping ([UC-36](../../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md)).
  - Technique lists are a judgment call; T1098 in particular includes benign group changes. Review the list against your corpus.
- **False Positives:**
  - Approved just-in-time elevation (PIM or PAM): join a `lookup-approved-elevation` keyed on principal and time window, populated from the PAM system, and drop matched elevation alerts.
  - Developers elevating to install packages: tune the source T1548 rule for the package-manager parent, not this correlation.
- **Tuning:**
  1. Add `AND Esql.escalation_gap_minutes <= 120` for fast escalation only.
  2. Risk multiplier (default 2.0).

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name`, `host.name`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`

## Dependencies

- **Strongly recommended**: `lookup-identity-alias` with `is_privileged` ([identity resolution pattern](../identity-resolution-pattern.md)). Without it every principal is treated as non-privileged.
- **Optional**: `lookup-approved-elevation` for PAM suppression.

## Validation

Unvalidated design -- test before production.

1. Standard user on a test host: a discovery alert (context), a UAC-bypass alert (T1548), then an LSASS access alert (T1003). Expect critical if the T1003 alert is high.
2. Privileged test admin: a T1134 alert followed by a T1543 alert. Expect a fire; a T1134 alert alone must not fire.
3. Over-match regression: a rule named "Administrator Account Created" mapped to T1136 only, by a standard user with no elevation technique, must not fire.

## Elastic Comparison

Elastic ships technique-level privilege escalation rules but no cross-alert chain. CORR-2D confirms the escalation succeeded by its context and consequences.
