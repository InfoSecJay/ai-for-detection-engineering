# Risk Velocity and Volume Anomaly

---

## Metadata

- **Rule ID:** `CORR-3C`
- **Tier:** 3 -- Risk Accumulation (family F4; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect entities whose current 4-hour risk or alert volume departs sharply from their own baseline. Two firing paths: a velocity ratio (current risk divided by baseline average) and a z-score on alert count (current count against baseline mean and standard deviation). Catches the quiet-to-active transition before absolute thresholds are reached. Deploy as two rules: Variant A by canonical principal, Variant B by host.
- **Join Key(s):** `principal` (Variant A); `host.name` (Variant B)
- **Lookback:** 4 hours (current window); baseline from `lookup-risk-scores`
- **Schedule:** Every 15 minutes
- **Latency SLO:** event to correlation alert under 15 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F4`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** `CORR-6J` (Anomalous Alert Volume by Entity). Its z-score on per-entity alert count is now the second firing path; both paths share one baseline lookup and one 4-hour scan.
- **Changelog: 2026-12-30** -- 2027 rebuild: CORR-6J absorbed as the z-score path; baseline contract extended (`baseline_avg_4h_risk`, `baseline_avg_4h_count`, `baseline_stddev_4h_count`, `baseline_days`); new-entity handling via `baseline_days`; reads closed alerts at half weight; excludes correlation output; canonical principal replaces name-pattern exclusion; `lookup-domain-map`; technique IDs; output contract; Splunk comparison removed. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

### Variant A: Principal

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND user.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    principal = COALESCE(canonical_user_id, identity_alias),
    identity_class = COALESCE(identity_class, "unknown")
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
    alert_risk = severity_weight * bbr_factor * CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0)
| STATS
    Esql.current_risk = SUM(alert_risk),
    Esql.alert_count = COUNT(*),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.rule_count = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.host_values = VALUES(host.name),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
// --- Required: baseline lookup ---
// lookup-risk-scores: entity_value (join key), baseline_avg_4h_risk, baseline_avg_4h_count,
// baseline_stddev_4h_count, baseline_first_seen. Built nightly by transform TF-06 (see Dependencies).
| RENAME principal AS entity_value
| LOOKUP JOIN lookup-risk-scores ON entity_value
| RENAME entity_value AS principal
| EVAL baseline_days = LEAST(DATE_DIFF("day", baseline_first_seen, NOW()), 28)
// --- End baseline lookup ---
| EVAL
    base_risk = COALESCE(baseline_avg_4h_risk, 0.0),
    base_count = COALESCE(baseline_avg_4h_count, 0.0),
    base_sd = COALESCE(baseline_stddev_4h_count, 0.0),
    Esql.baseline_days = COALESCE(baseline_days, 0),
    Esql.risk_velocity = ROUND(TO_DOUBLE(Esql.current_risk) / GREATEST(base_risk, 1.0), 1),
    // Floor the stddev at 1 so near-constant baselines do not explode the score
    Esql.volume_zscore = ROUND((TO_DOUBLE(Esql.alert_count) - base_count) / GREATEST(base_sd, 1.0), 1),
    has_baseline = CASE(COALESCE(baseline_days, 0) >= 7, 1, 0),
    path_velocity = CASE(Esql.current_risk >= 20 AND Esql.risk_velocity >= 5.0, 1, 0),
    // CORR-6J path: only meaningful with 7+ days of baseline
    path_volume = CASE(COALESCE(baseline_days, 0) >= 7 AND Esql.alert_count >= 10 AND Esql.volume_zscore >= 3.0, 1, 0)
| WHERE path_velocity == 1 OR path_volume == 1
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        has_baseline == 1 AND (Esql.risk_velocity >= 20 OR Esql.volume_zscore >= 6.0), "critical",
        Esql.risk_velocity >= 10 OR Esql.volume_zscore >= 4.5, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Risk velocity/volume anomaly for ", principal,
        " | 4h risk: ", TO_STRING(ROUND(Esql.current_risk)), " vs baseline ", TO_STRING(ROUND(base_risk, 1)),
        " (", TO_STRING(Esql.risk_velocity), "x)",
        " | 4h alerts: ", TO_STRING(Esql.alert_count), " (z=", TO_STRING(Esql.volume_zscore), ")",
        " | Baseline days: ", TO_STRING(Esql.baseline_days),
        " | ", TO_STRING(Esql.rule_count), " rules, ", TO_STRING(Esql.domain_count), " domains",
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_velocity DESC
| LIMIT 50
```

### Variant B: Host

Same query with these changes: filter `host.name IS NOT NULL AND host.name != ""`; drop the identity lookup and class filter; `EVAL host_key = TO_LOWER(host.name)` and `BY host_key`; `RENAME host_key AS entity_value` around the baseline lookup (TF-06 writes lowercase host keys); `entity_type = "host"`; collect `VALUES(user.name)`. Start host thresholds higher (velocity 8x, z-score 3.5) because host baselines vary more.

## Strategy

**Velocity path.** Current 4-hour risk over the entity's average 4-hour risk, with an absolute floor of 20 so 1-to-5 jumps do not fire.

**Volume path (from CORR-6J).** A z-score on alert count catches a burst of many low-weight alerts whose risk sum stays modest, which is the shape of tool-driven activity: Elastic reported 15,000+ alerts across 8 hosts from four agentic sessions, about 33 alerts per minute at peak (OBSERVED, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Tempo at that scale is handled first by [CORR-7A](../tier7-agentic-tempo/corr_7a_host_alert_burst.md) on a 5-minute window; CORR-3C is the 4-hour, baseline-relative view that still fires when the burst is spread out or throttled.

The volume path requires 7 days of baseline. New entities fall back to the velocity path, where the floor of 20 risk and the `has_baseline` gate on critical severity stop onboarding noise from paging as critical.

**Baseline maintenance.** `lookup-risk-scores` is rebuilt nightly by transform [TF-06](../../transforms/tf-06-risk-baselines.md) over the last 28 days of alerts: per entity, the mean risk and mean count per 4-hour bucket and the standard deviation of the count, with empty buckets counted as zero. ES|QL cannot write an index, so a scheduled query alone cannot maintain it. `CHANGE_POINT` (technical preview since 9.1; verify against release notes, [Elastic](https://www.elastic.co/docs/reference/query-languages/esql/commands/change-point)) can find shifts in a single series but does not replace a per-entity baseline lookup in a scheduled rule.

### 2027 conventions applied

Closed alerts at half weight and counted in volume (an agent auto-closing a burst does not hide the burst); correlation output excluded; canonical principal; rule and technique IDs; output contract.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| 7+ baseline days and (velocity >= 20x or z >= 6) | Critical |
| velocity >= 10x or z >= 4.5 | High |
| Either path otherwise | Medium |

## Notes

- **Tier integration:** CORR-3A and CORR-3B are absolute thresholds; CORR-3C is baseline-relative. CORR-7A is the minute-scale burst detector.
- **Blind Spots:**
  - Slow ramps that raise the baseline before the spike.
  - Stale baselines if the daily job fails: alert on `last_updated` age in the lookup.
  - Entities with no baseline cannot reach critical by design.
- **False Positives:**
  - Hosts returning from maintenance or reimaging: change-window lookup.
  - New users in their first week: velocity path only, capped at high.
  - A single noisy rule: z-score fires on count alone. Check `Esql.rule_count`; consider requiring `Esql.rule_count >= 2` for the volume path if one rule dominates.
- **Tuning:**
  1. Velocity 5x and floor 20; z-score 3.0 with count >= 10.
  2. Baseline history 7 days minimum, 28 days computed.
  3. Re-baseline after enabling closed-alert reads, since counts rise.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name` or `host.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Lookup index**: `lookup-risk-scores` in lookup index mode, keyed `entity_value`, with `baseline_avg_4h_risk`, `baseline_avg_4h_count`, `baseline_stddev_4h_count`, `baseline_first_seen` (the rule derives `baseline_days` from it), `last_updated`, built by [TF-06](../../transforms/tf-06-risk-baselines.md). Users and hosts share the index; keys must not collide (prefix host keys if needed and mirror the prefix in Variant B).

## Dependencies

- **Required**: `lookup-risk-scores` with the fields above; `lookup-domain-map`.
- **Recommended**: `lookup-identity-alias` (Variant A); CORR-3A logic as the source of the baseline job.

## Validation

Unvalidated design -- test before production.

1. Velocity: baseline 1.0 risk per 4h, 10 baseline days; 3 high and 1 medium alert in 4 hours (53): 53x, critical.
2. Volume: baseline 2 alerts per 4h, stddev 1.5, 14 days; 15 low building-block alerts (risk about 14, under the velocity floor): z = 8.7, critical via the volume path.
3. New entity: no baseline row, 40 risk: velocity path fires, severity capped at high.

## Elastic Comparison

Elastic ML anomaly detection jobs model raw event behavior per entity; native entity risk scoring gives a current score (STANDARD, Elastic docs, 9.4 era, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)). Neither fires on change in accumulated alert risk against the entity's own baseline. If you run the native engine, the baseline job can read native score history instead of recomputing risk; note 9.4 moves scoring to ID-based keys and does not migrate history, so plan a baseline gap after upgrading.
