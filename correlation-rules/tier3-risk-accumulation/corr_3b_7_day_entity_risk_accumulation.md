# Multi-Day Entity Risk Accumulation (7 to 30 Days)

---

## Metadata

- **Rule ID:** `CORR-3B`
- **Tier:** 3 -- Risk Accumulation (family F4; DEBMM Tier 1 behavior for the 7-day path and Tier 3 for the 30-day return path, per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect entities accumulating sustained risk over days, and entities that return after a quiet gap. The rule scans 30 days, rolls alerts up to one row per entity per day, then scores three paths: sustained 7-day risk, slow 30-day risk, and a dormant-return path that fires when an entity with earlier risk reappears after 7 or more silent days. The adaptive window exists because an observed AI-assisted cloud intrusion paused for 14 days between phases, which a fixed 7-day window splits into two unrelated low scores. Deploy as two rules: Variant A by canonical principal, Variant B by host.
- **Join Key(s):** `principal` (Variant A); `host.name` (Variant B)
- **Lookback:** 30 days (7-day sustained path inside it)
- **Schedule:** Every 2 hours
- **Latency SLO:** event to correlation alert under 2 hours
- **Priority:** P2
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F4`
- **Alert suppression:** on `entity_value` for 24 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none. Source-IP dormant return is owned by [CORR-7F](../tier7-agentic-tempo/corr_7f_dormant_source_return.md); this rule covers principals and hosts.
- **Changelog: 2026-12-30** -- 2027 rebuild: lookback extended from 7 to 30 days with a two-stage daily rollup and gap features; dormant-return path added; reads closed alerts at half weight; excludes correlation output; canonical principal and identity class replace name-pattern service-account exclusion; `lookup-domain-map` replaces the CASE block; `kibana.alert.severity` replaces the legacy `signal.rule.severity`; Splunk comparison removed; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

### Variant A: Principal

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 30 DAYS
    AND user.name IS NOT NULL
    // Cost control for a 30-day scan: informational alerts contribute 1 point and dominate volume
    AND kibana.alert.severity IN ("low", "medium", "high", "critical")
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
        3
    ),
    bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    alert_risk = severity_weight * bbr_factor * CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0),
    alert_day = DATE_TRUNC(1 day, @timestamp)
// Stage 1: one row per principal per day
| STATS
    day_risk = SUM(alert_risk),
    day_alerts = COUNT(*),
    day_closed = SUM(is_closed),
    day_ai_closed = SUM(is_ai_closed),
    day_rule_ids = VALUES(kibana.alert.rule.rule_id),
    day_domains = VALUES(domain_category),
    day_techniques = VALUES(kibana.alert.rule.threat.technique.id),
    day_hosts = VALUES(host.name),
    day_alert_ids = VALUES(kibana.alert.uuid),
    day_first = MIN(@timestamp),
    day_last = MAX(@timestamp)
  BY principal, alert_day
| EVAL
    in_7d = CASE(alert_day >= DATE_TRUNC(1 day, NOW()) - 6 DAYS, 1, 0),
    risk_7d_part = CASE(alert_day >= DATE_TRUNC(1 day, NOW()) - 6 DAYS, day_risk, 0),
    // "Recent" = today and yesterday, matching the 2-hour schedule plus suppression
    recent_day = CASE(alert_day >= DATE_TRUNC(1 day, NOW()) - 1 DAY, alert_day, NULL),
    recent_risk_part = CASE(alert_day >= DATE_TRUNC(1 day, NOW()) - 1 DAY, day_risk, 0),
    prior_day = CASE(alert_day < DATE_TRUNC(1 day, NOW()) - 1 DAY, alert_day, NULL),
    prior_risk_part = CASE(alert_day < DATE_TRUNC(1 day, NOW()) - 1 DAY, day_risk, 0)
// Stage 2: one row per principal with day-level features
| STATS
    Esql.risk_score_30d = SUM(day_risk),
    Esql.risk_score_7d = SUM(risk_7d_part),
    Esql.recent_risk = SUM(recent_risk_part),
    Esql.prior_risk = SUM(prior_risk_part),
    Esql.active_days_30d = COUNT(*),
    Esql.active_days_7d = SUM(in_7d),
    Esql.alert_count = SUM(day_alerts),
    Esql.closed_count = SUM(day_closed),
    Esql.ai_closed_count = SUM(day_ai_closed),
    Esql.last_prior_day = MAX(prior_day),
    Esql.first_recent_day = MIN(recent_day),
    Esql.rule_ids = VALUES(day_rule_ids),
    Esql.domain_values = VALUES(day_domains),
    Esql.technique_ids = VALUES(day_techniques),
    Esql.host_values = VALUES(day_hosts),
    Esql.alert_ids = VALUES(day_alert_ids),
    Esql.first_seen = MIN(day_first),
    Esql.last_seen = MAX(day_last)
  BY principal
| EVAL
    Esql.gap_days = DATE_DIFF("day", Esql.last_prior_day, Esql.first_recent_day),
    path_sustained = CASE(Esql.risk_score_7d >= 150 AND Esql.active_days_7d >= 2, 1, 0),
    path_slow = CASE(Esql.risk_score_30d >= 300 AND Esql.active_days_30d >= 5, 1, 0),
    // Dormant return: earlier risk, a silent gap of 7+ days, and fresh risk now
    path_return = CASE(Esql.gap_days >= 7 AND Esql.prior_risk >= 30 AND Esql.recent_risk >= 15, 1, 0)
| WHERE path_sustained == 1 OR path_slow == 1 OR path_return == 1
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.risk_score_7d >= 500 AND Esql.active_days_7d >= 5, "critical",
        path_return == 1 AND Esql.risk_score_30d >= 150, "high",
        Esql.risk_score_7d >= 300 OR Esql.risk_score_30d >= 600, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Multi-day risk for ", principal,
        " | 7d: ", TO_STRING(ROUND(Esql.risk_score_7d)), " over ", TO_STRING(Esql.active_days_7d), " days",
        " | 30d: ", TO_STRING(ROUND(Esql.risk_score_30d)), " over ", TO_STRING(Esql.active_days_30d), " days",
        " | Gap before return: ", COALESCE(TO_STRING(Esql.gap_days), "none"), " days",
        " | Paths: sustained=", TO_STRING(path_sustained), " slow=", TO_STRING(path_slow),
        " return=", TO_STRING(path_return),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score_30d DESC
| LIMIT 100
```

### Variant B: Host

Same query with these changes: filter `host.name IS NOT NULL AND host.name != ""`; drop the identity lookup and class filter; stage 1 `BY host.name, alert_day` collecting `VALUES(user.name)` instead of hosts; stage 2 `BY host.name`; `entity_type = "host"`. Start the host thresholds 30 percent higher (for example 200 / 400) because hosts accumulate more endpoint noise over long windows.

## Strategy

**Why 30 days and a daily rollup.** The CyberStrikeAI intrusion spanned 16 days with a 14-day gap between phases; its 78 alerts were all medium or low severity (OBSERVED, AI role inferred, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). A 7-day window sees each phase alone and below threshold. Stage 1 compresses up to 30 days of alerts into at most 30 rows per entity, which keeps stage 2 cheap and makes day-level features (active days, last prior day, first recent day, gap) simple aggregates.

**Three paths.**

| Path | Condition | What it catches |
|------|-----------|-----------------|
| Sustained | 7-day risk >= 150 on 2+ days | Patient activity CORR-3A misses day by day |
| Slow | 30-day risk >= 300 on 5+ days | Low-and-slow below the 7-day threshold |
| Dormant return | gap >= 7 days, prior risk >= 30, recent risk >= 15 | Phase-separated campaigns and resumed access |

The dormant-return path only works if closed alerts still count. A triage agent that closes the first phase as benign, then a second phase two weeks later, must still produce a gap feature; that is why closed alerts are read at half weight rather than filtered out.

### 2027 conventions applied

Closed alerts at half weight with `Esql.ai_closed_count`; correlation output excluded; canonical principal through `lookup-identity-alias` (an NHI that returns after a gap is still scored here unless its class is `machine`; the NHI-specific view is [CORR-1H](../tier1-entity-centric/corr_1h_service_account_anomaly_correlation.md)); rule and technique IDs; output contract.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| 7-day risk >= 500 on 5+ days | Critical |
| Dormant return with 30-day risk >= 150, or 7-day risk >= 300, or 30-day risk >= 600 | High |
| Any path otherwise | Medium |

## Notes

- **Tier integration:** CORR-3A covers 24 hours; CORR-3B covers 7 to 30 days for principals and hosts; [CORR-7F](../tier7-agentic-tempo/corr_7f_dormant_source_return.md) covers source IPs and ASNs returning after a gap, which was the only pivot available in the CyberStrikeAI case; [cross-rule-deduplication.md](../cross-rule-deduplication.md) describes how a long-horizon parent cluster links the two phases in the queue.
- **Blind Spots:**
  - Phases that rotate identity and host between them (burn-and-rotate service accounts were reported by GTIG, OBSERVED, 2026-11-16, [Google Cloud](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)): no entity overlap, so no gap. CORR-7F and the parent cluster cover this, partially.
  - Gaps longer than 30 days.
  - No time decay: a day-25 alert weighs the same as today's.
- **False Positives:**
  - Users returning from leave who trip new-device and new-location rules: the return path fires. Mitigation: an HR or leave lookup as a narrow exception, and require `Esql.recent_risk >= 15` (already present).
  - Chronically noisy hosts: tune contributing rules or convert them to building blocks ([UC-03](../../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)).
  - Multi-day change windows and authorized testing: change-window lookup.
- **Tuning:**
  1. Path thresholds: 150 / 300 / (30, 15, 7 days). Re-baseline after enabling closed-alert reads.
  2. Recent definition: today and yesterday. Shorten to "last 24 hours" if the schedule tightens.
  3. Cost: the 30-day scan is the most expensive query in Tier 3. If it exceeds the rule timeout, read stage 1 from the `entity-risk-4h` rollup built by transform [TF-06](../../transforms/tf-06-risk-baselines.md) and keep stage 2 unchanged.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name` or `host.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Retention**: alerts must be kept at least 30 days in a searchable tier.

## Dependencies

- **Required**: `lookup-domain-map`.
- **Recommended**: `lookup-identity-alias` (Variant A); `lookup-critical-assets` appended after stage 2 with the RENAME pattern from CORR-3A.

## Validation

Unvalidated design -- test before production. `DATE_DIFF`, `DATE_TRUNC`, and two consecutive `STATS` are standard ES|QL; confirm date arithmetic on `DATE_TRUNC(1 day, NOW()) - 6 DAYS` in your version.

1. Sustained: 2 high alerts per day for 5 days on one principal (150 risk, 5 days): fires sustained, medium.
2. Dormant return: day -20 to -18, 4 medium alerts per day (96 prior risk), all closed by a triage agent (48 after weighting); silence; today 2 medium alerts (16). Expect `Esql.gap_days` = 17 or 18 and the return path to fire.
3. Negative: same principal with daily low-severity noise every day (no gap): the return path must not fire.

## Elastic Comparison

Elastic native entity risk scoring produces a current score per entity (STANDARD, Elastic docs, 9.4 era, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)); it does not expose active-day counts or a gap-before-return feature. If you use the native score, keep CORR-3B for the gap and active-day logic and read the native score as context.
