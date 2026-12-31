# Lateral Movement Spread

---

## Metadata

- **Rule ID:** `CORR-2C`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a single canonical principal generating alerts on three or more distinct hosts within 4 hours, weighted up when alerts carry the Lateral Movement tactic (TA0008). A 7-day low-and-slow variant catches spread of one new host per day.
- **Join Key(s):** `principal` = `COALESCE(canonical_user_id, user.name)`
- **Lookback:** 4 hours (main); 7 days (Variant B)
- **Schedule:** Every 15 minutes (main); every 2 hours (Variant B)
- **Latency SLO:** event to correlation alert under 15 minutes (main); under 2 hours (Variant B)
- **Priority:** P2
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for the lookback (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- 2027 rebuild: Lateral Movement by tactic ID token; canonical principal via identity resolution; name-pattern service-account exclusion replaced by identity-class-aware thresholds; 7-day low-and-slow variant added; reads closed alerts at half weight; excludes correlation output; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND user.name IS NOT NULL
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    principal = COALESCE(canonical_user_id, identity_alias),
    identity_class = COALESCE(identity_class,
        CASE(identity_alias IN ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"), "machine", "unknown"))
// Built-in machine identities appear on every host by design; they are host-scoped, not spread
| WHERE identity_class != "machine"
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
    is_latmove = CASE(tactics LIKE "*|TA0008|*", 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.host_count = COUNT_DISTINCT(host.name),
    Esql.host_values = VALUES(host.name),
    Esql.latmove_alert_count = SUM(is_latmove),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.identity_class = VALUES(identity_class),
    Esql.aliases = VALUES(identity_alias),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
| WHERE Esql.host_count >= 3
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.risk_score = ROUND(Esql.total_risk_score * TO_DOUBLE(Esql.host_count) / 2.0),
    Esql.correlation_severity = CASE(
        Esql.host_count >= 5 AND Esql.latmove_alert_count >= 1, "critical",
        Esql.host_count >= 5, "high",
        Esql.latmove_alert_count >= 1, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Principal ", principal, " [", MV_CONCAT(Esql.identity_class, ","), "]",
        " | ", TO_STRING(Esql.host_count), " hosts",
        " | Lateral Movement alerts: ", TO_STRING(Esql.latmove_alert_count),
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

### Variant B: 7-day low-and-slow spread

Same prelude with `NOW() - 7 DAYS`, plus a day bucket, to catch one new host per day:

```esql
// ... prelude as above with NOW() - 7 DAYS ...
| EVAL alert_day = DATE_TRUNC(1 day, @timestamp)
| STATS
    Esql.host_count = COUNT_DISTINCT(host.name),
    Esql.active_days = COUNT_DISTINCT(alert_day),
    Esql.latmove_alert_count = SUM(is_latmove),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
| WHERE Esql.host_count >= 4 AND Esql.active_days >= 3 AND Esql.latmove_alert_count >= 1
| EVAL entity_type = "user", entity_value = principal, Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49)
```

Requiring a Lateral Movement alert keeps the 7-day variant from firing on every busy administrator.

## Strategy

Counts distinct hosts per canonical principal. Identity resolution matters here: a hop that logs `jsmith` on one host and `CORP\jsmith` on the next was two principals in 2026. Built-in machine identities are dropped because they exist on every host; service and workload accounts are kept, since credential reuse across hosts through a service account is a classic path, and their class is shown so the analyst can judge.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; TA0008 as an exact tactic-ID token; rule IDs for diversity; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| 5+ hosts with a Lateral Movement alert | Critical |
| 5+ hosts, or 3+ hosts with a Lateral Movement alert | High |
| 3+ hosts | Medium |

## Notes

- **Blind Spots:**
  - A different account per hop (pass-the-hash to a different local admin each time): use host-centric CORR-1B and Tier 7 burst rules.
  - Hosts without `host.name` on network-only alerts.
- **False Positives:**
  - Deployment and patching accounts touching many hosts: give them `expected_host_scope` on the identity record and raise the host threshold for that class, rather than excluding them.
  - Helpdesk remote support: group membership on the identity record; raise the threshold, do not exclude.
- **Tuning:**
  1. `host_count` (default 3 main, 4 Variant B).
  2. Variant B `active_days` (default 3).

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name`, `host.name`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Performance**: Variant B reads 7 days of alerts; run it every 2 hours, not every 15 minutes.

## Dependencies

- **Strongly recommended**: `lookup-identity-alias` ([identity resolution pattern](../identity-resolution-pattern.md)).

## Validation

Unvalidated design -- test before production.

1. With one test credential, run a remote-execution tool against 4 hosts in 2 hours so each host raises an alert, at least one tagged TA0008. Expect host_count 4, severity high.
2. Variant B: one host per day for 4 days with one TA0008 alert. Expect a Variant B alert.
3. Negative: `SYSTEM` alerts on 10 hosts must not fire.

## Elastic Comparison

Elastic ships technique-level lateral movement rules (remote services, remote execution) but no cross-host spread aggregation per principal.
