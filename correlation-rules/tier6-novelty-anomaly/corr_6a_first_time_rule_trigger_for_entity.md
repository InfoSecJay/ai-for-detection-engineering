# First-Time Rule Trigger or Domain for Entity

---

## Metadata

- **Rule ID:** `CORR-6A`
- **Tier:** 6 -- Novelty and Anomaly Detection (family F5 Novelty; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect established entities (users or hosts) that, within 24 hours, trigger a detection rule they have never triggered before, or appear in a detection domain they have never appeared in before (for example, a user who has only ever produced identity-provider alerts now producing endpoint alerts). Novelty is weighted by severity and asset criticality, and entities too new to have a history are held back so they do not flood the queue.
- **Join Key(s):** `entity_type` + `entity_value`, with `kibana.alert.rule.rule_id` (rule novelty) and `domain_category` (domain novelty)
- **Lookback:** 24 hours (history: 90 days, precomputed)
- **Schedule:** Every 30 minutes
- **Priority:** P2
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F5`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 3 (advanced coverage; depends on Tier 2 history precompute). Deterministic. AI layer: triage consumes the novelty fields as context ([UC-11](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [entity behavior profile](../../concepts/entity-behavior-profile.md)).
- **Alert suppression:** per `entity_value` for 24 hours.
- **Latency SLO:** event to correlation alert under 30 minutes.
- **Absorbed:** CORR-6H (first-time cross-domain link). The rule file is deleted; its ID is never reused.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
    AND (user.name IS NOT NULL OR host.name IS NOT NULL)
// Closed alerts are NOT filtered out. A novel alert closed by a triage agent is still novel.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    entity_type = CASE(user.name IS NOT NULL, "user", "host"),
    entity_value = CASE(user.name IS NOT NULL, user.name, host.name),
    entity_ref = CONCAT(entity_type, ":", entity_value)
// One history index, three key shapes. Each join is followed by a rename so the next join can add its own value.
// Rule IDs, not names: a renamed rule keeps its history.
| EVAL history_key = CONCAT("rule|", entity_ref, "|", kibana.alert.rule.rule_id)
| LOOKUP JOIN lookup-entity-history ON history_key
| RENAME history.first_seen AS rule_first_seen
| EVAL history_key = CONCAT("domain|", entity_ref, "|", domain_category)
| LOOKUP JOIN lookup-entity-history ON history_key
| RENAME history.first_seen AS domain_first_seen
| EVAL history_key = CONCAT("entity|", entity_ref)
| LOOKUP JOIN lookup-entity-history ON history_key
| RENAME history.first_seen AS entity_first_seen
// Hold back entities younger than 14 days: every rule is "new" for them.
| WHERE entity_first_seen IS NOT NULL AND entity_first_seen < NOW() - 14 DAYS
// "New" = no history row, or first seen inside this rule's 24-hour lookback. The history
// transform (TF-07) catches up within minutes, so the alert being evaluated is usually already in it.
| EVAL
    rule_is_new = rule_first_seen IS NULL OR rule_first_seen >= NOW() - 24 HOURS,
    domain_is_new = (domain_first_seen IS NULL OR domain_first_seen >= NOW() - 24 HOURS) AND domain_category != "unmapped",
    is_novel_rule = CASE(rule_is_new, 1, 0),
    is_novel_domain = CASE(domain_is_new, 1, 0),
    novel_rule_id = CASE(rule_is_new, kibana.alert.rule.rule_id, NULL),
    novel_domain = CASE(domain_is_new, domain_category, NULL),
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
| WHERE is_novel_rule == 1 OR is_novel_domain == 1
| STATS
    Esql.novel_rules = COUNT_DISTINCT(novel_rule_id),
    Esql.novel_rule_ids = VALUES(novel_rule_id),
    Esql.novel_domains = VALUES(novel_domain),
    Esql.novel_domain_count = COUNT_DISTINCT(novel_domain),
    Esql.alert_count = COUNT(*),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.max_severity = MAX(severity_weight),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.host_values = VALUES(host.name),
    Esql.entity_first_seen = MIN(entity_first_seen),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY entity_type, entity_value
// Asset criticality weighting (hosts and privileged users listed by name).
| RENAME entity_value AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS entity_value
| EVAL
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.asset_criticality = COALESCE(asset.criticality, "standard"),
    Esql.novelty_score = ROUND(Esql.risk_score
        * CASE(Esql.novel_domain_count >= 1, 1.5, 1.0)
        * CASE(asset.criticality == "critical", 1.5, asset.criticality == "high", 1.2, 1.0)),
    Esql.correlation_severity = CASE(
        Esql.novel_rules >= 3 AND Esql.max_severity >= 15, "critical",
        Esql.novel_domain_count >= 1 AND Esql.max_severity >= 15 AND asset.criticality IN ("critical", "high"), "critical",
        Esql.novel_rules >= 2 OR Esql.novel_domain_count >= 2, "high",
        Esql.max_severity >= 15, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Entity ", entity_type, ":", entity_value,
        " | ", TO_STRING(Esql.novel_rules), " first-time rules",
        " | New domains: ", COALESCE(MV_CONCAT(Esql.novel_domains, ","), "none"),
        " | Criticality: ", Esql.asset_criticality,
        " | ", TO_STRING(Esql.alert_count), " novel alerts (", TO_STRING(Esql.ai_closed_count), " closed by triage agent)",
        " | Score: ", TO_STRING(Esql.novelty_score)
    )
| SORT Esql.novelty_score DESC
| LIMIT 50
```

## Strategy

Each alert is checked against one precomputed history index under three key shapes: has this entity triggered this rule ID before, has it appeared in this domain before, and how old is the entity. The single-index, three-key pattern uses one-field LOOKUP JOINs, so it runs on Elastic 9.1 without the multi-field join (multi-field LOOKUP JOIN arrived in 9.2; verify against release notes before relying on it). Keying on `kibana.alert.rule.rule_id` instead of the rule name removes the old "renamed rule looks novel everywhere" blind spot.

The old CORR-6H (first-time cross-domain link) is the domain branch. Its multivalued `IN (known_domains)` comparison was not reliable ES|QL; one history row per entity-domain pair replaces it.

**When you do not need this rule.** Elastic's `new_terms` rule type detects a never-before-seen value combination over a history window natively. A `new_terms` rule over the alerts index with fields `host.name` and `kibana.alert.rule.rule_id` covers the simple single-pair case with no history index to maintain. Keep CORR-6A for what `new_terms` does not do here: combine rule and domain novelty, hold back young entities, and weight by asset criticality. Verify on your version that a rule may query the alerts index and how long its history window can be.

Novelty is a weak signal on its own and gets weaker against agentic operators, whose post-exploitation is ordinary technique at machine tempo (OBSERVED, vendor telemetry, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Its value is as context: a first-ever credential-access rule on a long-lived server is worth a look, and it gives triage something an LLM cannot infer from a single alert.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| 3+ first-time rules with at least one high or critical alert | Critical |
| First-time domain with a high or critical alert on a critical or high asset | Critical |
| 2+ first-time rules, or 2+ first-time domains | High |
| Any novelty with a high or critical alert | High |
| Any other novelty | Medium |

## Notes

- **Blind Spots:**
  - **Young entities.** Entities first seen in the last 14 days are deliberately excluded. An attacker-created account is young by definition; CORR-1H (non-human identity correlation) and the Tier 7 short-lived account churn rule in the [catalog](../correlation-rule-catalog.md) cover that case.
  - **History staleness.** If the history index is not refreshed daily, recently seen pairs look novel.
  - **Rules that fire everywhere.** A broad rule with long history for every entity can never be novel; that is correct behavior, not a gap.

- **False Positives:**
  - **Newly deployed rules.** A new rule ID has no history for anyone. Mitigation: exclude rule IDs deployed in the last 7 days via the rule registry, or seed history from the rule's test run.
  - **New data source onboarding.** A new integration makes every entity appear in a "new" domain. Mitigation: refresh the domain history immediately after onboarding ([UC-27](../../use-cases/rule-content-engineering/27-log-source-onboarding.md)).
  - **Role changes.** A user moved to a cloud team appears in the cloud domain. Mitigation: refresh history from the identity lifecycle feed on role change.
  - **Coding agents on developer hosts.** A new agent version trips rules the host never triggered. Mitigation: tune known-good agent signatures in the base rules ([UC-25](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)); do not exempt hosts by parent process here.

- **Tuning:**
  1. **Entity age gate** (default: 14 days).
  2. **novel_rules threshold** for critical (default: 3).
  3. **Domain transitions** -- weight identity-to-endpoint and endpoint-to-cloud higher than cloud-to-identity if your history supports it; record the matrix in the rule description.
  4. **History window** (default: 90 days) -- longer windows reduce noise and increase storage.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `user.name`, `host.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.uuid`, `@timestamp`
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1)
- **Minimum volume**: 30+ days of history before enabling; 90 days recommended

## Dependencies

- **Required**: `lookup-domain-map`, `lookup-critical-assets` (schemas in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag (catalog Conventions).
- **Required**: `lookup-entity-history` (index mode `lookup`) with `history_key` (keyword) and `history.first_seen` (date). Rows have three key shapes: `rule|<type>:<value>|<rule_id>`, `domain|<type>:<value>|<domain>`, `entity|<type>:<value>`. Built by transform [TF-07](../../transforms/tf-07-entity-history.md): continuous pivots over the alerts index (`min(@timestamp)` per key shape) with a destination ingest pipeline that builds `history_key`. No scripted metrics are needed. Alert retention must exceed the 90-day history this rule assumes.

## Validation

1. Pick host `WS-FINANCE-04`, first seen more than 14 days ago, that has never triggered a given PowerShell download-cradle rule. Trigger it. Expect a row with `Esql.novel_rules >= 1`.
2. Trigger the same rule on a host that has triggered it before. Expect no row for that host.
3. Produce an endpoint alert for user `CORP\jsmith`, whose history is identity-only. Expect `Esql.novel_domains` to contain `endpoint`.
4. Produce an alert for an entity first seen 3 days ago. Expect no row.
5. Close the step 1 alert by the triage agent (workflow tag `ai-triage`) before the run. Expect the row to still appear with `Esql.ai_closed_count == 1`.

## Elastic Comparison

Elastic's `new_terms` rule type covers single-pair novelty natively (see Strategy), and Elastic ML jobs cover statistical rarity in raw events. CORR-6A adds the combined rule-and-domain view over alerts, with an entity age gate and criticality weighting, deterministically.

## Changelog

Changelog: 2026-12-30 -- Absorbed CORR-6H as the domain-novelty branch; rule identity moved from name to `rule_id`; single-index three-key history replaces the multi-field join and the multivalued `IN` comparison; entity age gate and criticality weighting added; native `new_terms` alternative documented; closed alerts counted with `Esql.ai_closed_count`; generic domain lookup; `kibana.alert.severity` replaces `signal.rule.severity`; tactic IDs replace display names; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
