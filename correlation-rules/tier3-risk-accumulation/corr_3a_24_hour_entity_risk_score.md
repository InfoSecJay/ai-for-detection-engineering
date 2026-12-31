# 24-Hour Entity Risk Score

---

## Metadata

- **Rule ID:** `CORR-3A`
- **Tier:** 3 -- Risk Accumulation (family F4; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Compute a rolling 24-hour risk score per entity from all alerts in the window (closed alerts at reduced weight), enriched with asset criticality and privilege, and fire on severity-tiered thresholds or on a cluster of individually low and medium alerts from diverse rules. Deploy as two rules: Variant A by canonical principal, Variant B by host. In Elastic, this is the transparent, portable counterpart to native entity risk scoring, or a consumer of it (see Strategy).
- **Join Key(s):** `principal` (Variant A); `host.name` (Variant B)
- **Lookback:** 24 hours
- **Schedule:** Every 30 minutes
- **Latency SLO:** event to correlation alert under 30 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F4`
- **Alert suppression:** on `entity_value` for 24 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** `CORR-4C` (Repeated Low-Severity Cluster). Low-severity accumulation was already CORR-3A's building block factor; the 4C condition (10+ low or medium alerts from 3+ rules across 2+ domains) is now a second firing path here.
- **Changelog: 2026-12-30** -- 2027 rebuild: reads closed alerts at half weight (the 2026 note admitted that early closure deflated scores); excludes correlation output; canonical principal and identity class instead of name-pattern service-account exclusion; `lookup-domain-map` replaces the CASE block; CORR-4C absorbed; honest positioning against Elastic native entity risk scoring; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

### Variant A: Principal risk

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
    AND user.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    principal = COALESCE(canonical_user_id, identity_alias),
    identity_class = COALESCE(identity_class,
        CASE(identity_alias IN ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"), "machine", "unknown"))
// Machine identities score on the host track (Variant B), not here
| WHERE identity_class != "machine"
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
    is_low_med = CASE(kibana.alert.severity IN ("low", "medium"), 1, 0),
    is_privileged_alert = CASE(is_privileged == true, 1, 0)
| STATS
    Esql.risk_score_24h = SUM(alert_risk),
    Esql.alert_count = COUNT(*),
    Esql.low_med_count = SUM(is_low_med),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.max_severity = MAX(severity_weight),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.identity_class = VALUES(identity_class),
    Esql.privileged = MAX(is_privileged_alert),
    Esql.host_values = VALUES(host.name),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
// --- Optional: asset criticality. If the lookup does not exist, replace this block with
// | EVAL asset.criticality = TO_STRING(NULL)
| RENAME principal AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS principal
// --- End optional block ---
| EVAL
    criticality_multiplier = CASE(
        asset.criticality == "critical" OR Esql.privileged == 1, 1.5,
        asset.criticality == "high", 1.2,
        1.0
    ),
    Esql.asset_criticality = COALESCE(asset.criticality, "standard"),
    Esql.risk_score = ROUND(Esql.risk_score_24h * criticality_multiplier),
    // CORR-4C path: many individually insignificant alerts from diverse rules
    low_cluster = CASE(Esql.low_med_count >= 10 AND Esql.unique_rules >= 3 AND Esql.domain_count >= 2, 1, 0)
| WHERE Esql.risk_score >= 50 OR low_cluster == 1
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.risk_score >= 200, "critical",
        Esql.risk_score >= 100, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "24h risk for ", principal, " [", MV_CONCAT(Esql.identity_class, ","), "]",
        " | Risk: ", TO_STRING(Esql.risk_score), " (x", TO_STRING(criticality_multiplier), ")",
        " | ", TO_STRING(Esql.alert_count), " alerts, ", TO_STRING(Esql.low_med_count), " low/medium",
        " | ", TO_STRING(Esql.unique_rules), " rules across ", TO_STRING(Esql.domain_count), " domains",
        " | Low-severity cluster: ", TO_STRING(low_cluster),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 100
```

### Variant B: Host risk

Same query with these changes: filter `host.name IS NOT NULL AND host.name != ""` instead of `user.name`; drop the identity lookup and the `identity_class` filter; `BY host.name`; `entity_type = "host"`; collect `VALUES(user.name)` instead of `VALUES(host.name)`; criticality from `lookup-critical-assets` only. Start the host threshold at 75, because hosts accumulate more endpoint noise than principals.

## Strategy

Every alert in the last 24 hours contributes `severity_weight * bbr_factor`, halved if the alert is closed. Scores are multiplied for critical assets and privileged principals and fire at 50, 100, and 200. The absorbed CORR-4C path fires on 10 or more low and medium alerts from at least 3 rules across 2 domains even when the score stays under 50, which is the slow-burn reconnaissance case.

**Positioning against Elastic native entity risk scoring.** Elastic ships an entity risk engine that produces a 0-100 score from alert inputs, asset criticality, and privileged-user status, and 9.4 moves scoring from name-based to ID-based keys on the entity store (history not migrated) and adds watchlists (STANDARD, Elastic docs, 9.4 era, date not confirmed, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)). If you run it, do not run CORR-3A as a second, competing score. Choose one of two roles:

1. **Consumer.** Read the native score from the risk-score indices (or the entity store) and use CORR-3A only for what the engine does not do: the low-severity cluster path, the closed-alert weighting decision, explicit domain and rule diversity, and the output contract the dedup layer needs.
2. **Portable variant.** Where the native engine is not licensed or not trusted yet, CORR-3A is a fully visible scoring rule you can read, test, and port. The trade-off is that you own the weights and their calibration.

Either way, check whether the native engine counts closed alerts; if it does not, an auto-closing triage agent deflates it the same way the 2026 CORR-3A was deflated.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded (otherwise every CORR-1A alert would re-enter the score); tactic, technique, and rule IDs; `identity_class` routing instead of name patterns; `lookup-domain-map`; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| risk >= 200 | Critical |
| risk >= 100 | High |
| risk >= 50, or the low-severity cluster path | Medium |

## Notes

- **Tier integration:** Tier 1 rules (CORR-1A, CORR-1B) answer "is this entity active across domains right now"; CORR-3A answers "how much risk has it accumulated today". CORR-3B extends to 30 days with return-after-dormancy features; CORR-3C measures velocity against baseline.
- **Blind Spots:**
  - Sub-threshold attackers below 50 per day and below the cluster path: CORR-3B.
  - Unresolved identity aliases split the score; track the resolution rate.
  - No decay inside 24 hours: an alert 23 hours old weighs the same as one from 5 minutes ago.
- **False Positives:**
  - One noisy rule firing 20 times: monitor `Esql.rule_ids` contribution and convert noisy rules to building blocks ([UC-03](../../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)).
  - Admin mass operations: change-window lookup; keep admins in scope.
- **Tuning:**
  1. Thresholds 50/100/200 (principal), 75 start for hosts. Reading closed alerts raises input volume; re-baseline over 2 weeks.
  2. Closed weight 0.5; BBR factor 0.3.
  3. Cluster path: 10 alerts / 3 rules / 2 domains.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name` or `host.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`

## Dependencies

- **Required**: `lookup-domain-map`.
- **Strongly recommended**: `lookup-identity-alias` (Variant A), `lookup-critical-assets`.
- **Feeds**: `lookup-risk-scores` (rolling baselines consumed by CORR-3C) can be populated by a scheduled job running this logic, or from the native risk-score indices.

## Validation

Unvalidated design -- test before production.

1. Score path: 2 medium endpoint (16), 1 high identity (15), 3 low cloud building blocks (about 3), 2 medium network (16) for one principal in 12 hours: about 50, fires medium. Close two of them with the `ai-triage` tag and confirm the score drops by half their weight but the entity is still listed.
2. Cluster path: 12 low alerts from 3 rules across 2 domains (score about 36): fires via the cluster path.
3. Self-count check: a CORR-1A alert on the same principal must not change the score.

## Elastic Comparison

See the positioning paragraph in Strategy. Elastic's native engine is the default for teams on a licensed tier; CORR-3A is the explicit, testable variant and the place for the closed-alert and low-severity-cluster logic.
