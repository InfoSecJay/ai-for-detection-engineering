# Rare Tactic Combination

---

## Metadata

- **Rule ID:** `CORR-6I`
- **Tier:** 6 -- Novelty and Anomaly Detection (family F5 Novelty; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect entities whose set of ATT&CK tactics in the current day has not been produced by any entity-day in the environment over the previous 60 days. Most entity-days repeat familiar combinations (Execution with Persistence, for example). A set such as Discovery plus Impact, or Collection plus Stealth plus Exfiltration, stands out because the combination is new for the environment, even when every individual alert is medium or low.
- **Join Key(s):** `entity_type` + `entity_value`; rarity keyed on the sorted tactic-ID set
- **Lookback:** 62 days (current and previous day evaluated; 60 days of history)
- **Schedule:** Every 4 hours
- **Priority:** P3
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F5`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]` (single query; the transform and scripted-metric design is retired)
- **Maturity:** DEBMM Tier 3 (novelty). Deterministic. Intended as a building block feeding risk accumulation (CORR-3A) and kill-chain progression (CORR-2A); triage context for [UC-11](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md).
- **Alert suppression:** per `entity_value` for 24 hours.
- **Latency SLO:** event to correlation alert under 4 hours (context signal, not a page).
- **Absorbed:** none.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses. See the cost note in Strategy before scheduling.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 62 DAYS
    AND kibana.alert.rule.threat.tactic.id IS NOT NULL
    AND (user.name IS NOT NULL OR host.name IS NOT NULL)
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| EVAL
    entity_type = CASE(user.name IS NOT NULL, "user", "host"),
    entity_value = CASE(user.name IS NOT NULL, user.name, host.name),
    entity_ref = CONCAT(entity_type, ":", entity_value),
    day = DATE_TRUNC(1 day, @timestamp),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3,
        1
    ),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0)
// Pass 1: one row per entity-day with its tactic set (tactic IDs, v19-safe).
| STATS
    tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    day_alerts = COUNT(*),
    day_closed = SUM(is_closed),
    day_ai_closed = SUM(is_ai_closed),
    day_technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    day_first = MIN(@timestamp),
    day_last = MAX(@timestamp),
    day_max_sev = MAX(severity_weight),
    day_rule_ids = VALUES(kibana.alert.rule.rule_id),
    day_alert_ids = VALUES(kibana.alert.uuid)
  BY entity_ref, day
| EVAL
    tactic_count = MV_COUNT(tactic_ids),
    combo_key = MV_CONCAT(MV_SORT(tactic_ids), "|"),
    // Current = today and yesterday; history = the 60 days before that.
    is_current = CASE(day >= DATE_TRUNC(1 day, NOW()) - 1 day, 1, 0),
    current_entity = CASE(day >= DATE_TRUNC(1 day, NOW()) - 1 day AND day_alerts >= 3, entity_ref, NULL)
| EVAL
    is_history = 1 - is_current,
    cur_sev = CASE(is_current == 1, day_max_sev, 0),
    cur_alerts = CASE(is_current == 1, day_alerts, 0),
    cur_closed = CASE(is_current == 1, day_closed, 0),
    cur_ai_closed = CASE(is_current == 1, day_ai_closed, 0),
    cur_technique_ids = CASE(is_current == 1, day_technique_ids, NULL),
    cur_first = CASE(is_current == 1, day_first, NULL),
    cur_last = CASE(is_current == 1, day_last, NULL),
    cur_rule_ids = CASE(is_current == 1, day_rule_ids, NULL),
    cur_alert_ids = CASE(is_current == 1, day_alert_ids, NULL)
| WHERE tactic_count >= 2
// Pass 2: per tactic set, how often did history produce it, and who produced it now.
| STATS
    Esql.history_entity_days = SUM(is_history),
    Esql.current_entities = VALUES(current_entity),
    Esql.current_entity_count = COUNT_DISTINCT(current_entity),
    Esql.tactic_count = MAX(tactic_count),
    Esql.max_severity = MAX(cur_sev),
    Esql.alert_count = SUM(cur_alerts),
    Esql.closed_count = SUM(cur_closed),
    Esql.ai_closed_count = SUM(cur_ai_closed),
    Esql.rule_ids = VALUES(cur_rule_ids),
    Esql.technique_ids = VALUES(cur_technique_ids),
    Esql.first_seen = MIN(cur_first),
    Esql.last_seen = MAX(cur_last),
    Esql.alert_ids = VALUES(cur_alert_ids)
  BY combo_key
| WHERE Esql.current_entity_count >= 1 AND Esql.history_entity_days == 0
| EVAL
    entity_type = "tactic_set",
    entity_value = combo_key,
    Esql.tactic_ids = SPLIT(combo_key, "|"),
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.tactic_count >= 3 AND Esql.max_severity >= 15, "high",
        Esql.tactic_count >= 3, "medium",
        "low"
    ),
    Esql.description = CONCAT(
        "Tactic set never seen in 60 days: ", combo_key,
        " | Entities: ", MV_CONCAT(Esql.current_entities, ", "),
        " | ", TO_STRING(Esql.alert_count), " alerts (", TO_STRING(Esql.closed_count), " closed, ",
        TO_STRING(Esql.ai_closed_count), " by triage agent)"
    )
| SORT Esql.tactic_count DESC, Esql.max_severity DESC
| LIMIT 50
```

## Strategy

**What changed and why.** The previous design used a continuous transform with a Painless `scripted_metric` to build tactic-combination strings, an open TODO about entity typing in that script, and a `new_terms` rule over the transform output. It was the most complex artifact in the catalog. It existed because the author believed ES|QL could not compare a post-aggregation value against history. Two-pass STATS removes that need: pass 1 builds one tactic set per entity-day, pass 2 groups by the set and counts how many historical entity-days produced it. Sets with zero history and at least one current entity fire. There is no transform, no script, no lookup index, and no TODO.

**Keyed on tactic IDs.** `MV_SORT` makes the set key deterministic regardless of alert order. Tactic IDs survive renames, but ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) (STANDARD, 2026-04-28, [MITRE ATT&CK updates](https://attack.mitre.org/resources/updates/updates-april-2026/)). After your rules are re-tagged, sets containing TA0112 will look new for 60 days. Either suppress TA0112-containing sets for 60 days after the re-tag, or accept a burst of low-severity firings and close them in bulk ([UC-36](../../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md)).

**Cost.** This scans 62 days of the alerts index every run. The alerts index is orders of magnitude smaller than raw telemetry, and the query aggregates early, but it is still the most expensive query in Tier 6. Schedule it every 4 hours, not hourly. If 62 days is too large in your environment, either shorten history to 30 days (more false novelty) or precompute pass 1 daily into the entity behavior profile ([concept](../../concepts/entity-behavior-profile.md)) and run pass 2 against it.

**Honest value.** This is a weak, explainable context signal. Agentic operators use ordinary techniques in familiar combinations (OBSERVED, vendor telemetry, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)), so a well-run intrusion may never produce a rare set. The rule earns its place as a building block that raises CORR-3A risk and gives triage a reason to look, not as a page.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| New tactic set with 3+ tactics and a high or critical alert | High |
| New tactic set with 3+ tactics | Medium |
| New tactic set with 2 tactics | Low |

## Notes

- **Blind Spots:**
  - **Unmapped rules.** Alerts with no tactic ID are excluded.
  - **Day boundaries.** Sets are built per calendar day (UTC). A chain that spans midnight splits into two smaller sets; the current window covers today and yesterday, but not the union across them.
  - **Multi-tactic rules.** A single rule mapped to several tactics creates a set on its own. Pass 1 requires 3+ alerts per entity-day for the current side to reduce this; audit multi-tactic mappings.
  - **Small or young environments.** With little history, everything is rare. Do not enable before 60 days of mapped alerts exist.

- **False Positives:**
  - **Purple-team and emulation runs.** Mitigation: emulation alerts carry run markers ([validation-harness.md](../../concepts/validation-harness.md)); exclude them by marker, not by account.
  - **New rule packs and re-tagging.** New mappings create new sets. Mitigation: suppress for 60 days after a bulk mapping change, as for v19 above.
  - **Detection engineers testing rules.** Mitigation: exclude lab hosts by asset tag.

- **Tuning:**
  1. **History window** (default: 60 days) -- 90 days for seasonal environments, with the cost note above.
  2. **Rarity threshold** -- `history_entity_days == 0` is strict novelty; `<= 2` gives "rare" at higher volume.
  3. **Current-side minimum** (default: 3 alerts per entity-day).
  4. **Schedule** -- every 4 hours; do not go below 1 hour.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `user.name`, `host.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.rule.rule_id`, `kibana.alert.uuid`, `@timestamp`
- **Platform**: Elastic 9.x. Uses only long-standing ES|QL commands (STATS, EVAL, MV_SORT, MV_CONCAT, DATE_TRUNC) plus one LOOKUP JOIN (GA in 8.19/9.1). CASE over multivalued columns (`day_rule_ids`, `day_alert_ids`) should pass the values through; verify on your version.
- **Retention**: 62 days of alerts in the alerts index
- **Minimum volume**: 60+ days of alerts with tactic mappings

## Dependencies

- **Required**: none. Correlation output is excluded by the `Rule Type: Correlation` tag and triage-agent closures by the `ai-triage` workflow tag ([catalog](../correlation-rule-catalog.md) Conventions).
- **Downstream**: CORR-3A (risk accumulation) and CORR-2A (kill-chain progression, which absorbed the former CORR-4G TTP diversity score) consume this rule's output as a building block.

## Validation

1. In a lab environment with 60 days of history, generate alerts mapped to Discovery (TA0007) and Impact (TA0040) for test host `WS-FINANCE-04` today, at least 3 alerts in total. Expect a row with `combo_key` `TA0007|TA0040` and the host in `Esql.current_entities`.
2. Generate alerts for a set that exists in history (for example Execution TA0002 with Persistence TA0003). Expect no row for that set.
3. Generate only 2 alerts for a new set. Expect no row (current-side minimum).

## Elastic Comparison

Elastic's `new_terms` rule type detects new values or value pairs of indexed fields, but a tactic set per entity is computed across many alerts and is not an indexed field, which is why the old design needed a transform. Elastic's ATT&CK coverage views show distribution, not novelty. CORR-6I computes set rarity in one ES|QL query.

## Changelog

Changelog: 2026-12-30 -- Replaced the transform, Painless scripted metric (and its open TODO), and `new_terms` design with a single two-pass ES|QL query; keyed on tactic IDs with a v19 re-baseline note; closed alerts counted; schedule moved to 4 hours with a cost note; priority set to P3 as a building block; downstream reference moved from deleted CORR-4G to CORR-2A; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
