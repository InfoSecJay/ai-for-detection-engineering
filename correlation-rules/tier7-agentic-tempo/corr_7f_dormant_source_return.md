# Dormant Source Return (Adaptive Window)

---

## Metadata

- **Rule ID:** `CORR-7F`
- **Tier:** 7 -- Agentic Operator Tempo (family F7; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect an external source IP (or an identity) that was already the subject of alerts, went quiet for days, and is generating alerts again. The window adapts to the entity's own history over 30 days instead of a fixed clock, so a return after a 14-day gap is caught and linked to the earlier activity.
- **Join Key(s):** `source.ip` (primary); identity variant on `canonical_user_id`
- **Lookback:** 30 days (history) / 1 hour (return)
- **Schedule:** Every 1 hour
- **Latency SLO:** event to correlation alert under 1 hour
- **Priority:** P2 (P1 with escalators)
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F7`
- **Alert suppression:** on `entity_value` for 24 hours
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

Fixed correlation windows fail at both ends against agentic operators: too slow for the burst
(handled by [CORR-7A](corr_7a_host_alert_burst.md)) and too short for the return. An operator that
comes back after two weeks starts with a clean slate in every 4-hour, 24-hour, and 7-day rule; the
earlier medium alerts that would explain the return have aged out. CORR-7F keeps the memory: when
a previously alerted source reappears after a gap, the new alerts are linked to the old ones and
the combined story is raised.

## Threat Evidence

- In the CyberStrikeAI intrusion the operator worked for days, paused for 14 days, and returned.
  Elastic's lesson: fixed correlation windows miss slow or irregular returns, and all 78 alerts
  were medium or low, tied together only by source IP (OBSERVED, AI role inferred, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
- One Cairn actor cluster averaged about 23 hours per successful project, and a CyberStrikeAI
  server spent 16 days across four accounts while six rules each caught only part of it
  (VENDOR-CLAIM and OBSERVED per Elastic, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
- Elastic's public "Agentic Attack Framework Source IP Observed in Another Detection Alert" rule
  uses the same primitive -- a source that tripped one rule appearing later in any other alert
  (OBSERVED, public rule corpus snapshot 2026-12-30, per the security-detections index).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 30 DAYS
    AND source.ip IS NOT NULL
    AND NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                       "127.0.0.0/8", "169.254.0.0/16")
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-ip-exclusions ON source.ip
| WHERE exclusion_reason IS NULL
// Split each source's history into "before the last hour" and "the last hour".
| EVAL
    is_recent = CASE(@timestamp >= NOW() - 1 HOUR, 1, 0),
    prior_ts = CASE(@timestamp < NOW() - 1 HOUR, @timestamp, NULL),
    recent_ts = CASE(@timestamp >= NOW() - 1 HOUR, @timestamp, NULL),
    prior_day = CASE(@timestamp < NOW() - 1 HOUR, DATE_TRUNC(1 day, @timestamp), NULL),
    recent_rule = CASE(@timestamp >= NOW() - 1 HOUR, kibana.alert.rule.rule_id, NULL),
    prior_rule = CASE(@timestamp < NOW() - 1 HOUR, kibana.alert.rule.rule_id, NULL),
    recent_alert = CASE(@timestamp >= NOW() - 1 HOUR, kibana.alert.uuid, NULL),
    // Closed alerts still count: the first phase is usually closed by the time the source returns.
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3, 1)
| STATS
    Esql.recent_count = SUM(is_recent),
    Esql.prior_count = COUNT(*) - SUM(is_recent),
    Esql.prior_first_seen = MIN(prior_ts),
    Esql.prior_last_seen = MAX(prior_ts),
    Esql.recent_first_seen = MIN(recent_ts),
    Esql.prior_active_days = COUNT_DISTINCT(prior_day),
    Esql.recent_rule_ids = VALUES(recent_rule),
    Esql.prior_rule_ids = VALUES(prior_rule),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.users = VALUES(user.name),
    Esql.hosts = VALUES(host.name),
    Esql.accounts = VALUES(cloud.account.id),
    Esql.alert_ids = VALUES(recent_alert),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.total_risk = SUM(severity_weight)
  BY source.ip, source.as.number
| WHERE Esql.recent_count >= 1 AND Esql.prior_count >= 1
| EVAL
    Esql.gap_hours = DATE_DIFF("hours", Esql.prior_last_seen, Esql.recent_first_seen),
    Esql.prior_span_hours = DATE_DIFF("hours", Esql.prior_first_seen, Esql.prior_last_seen),
    // Adaptive threshold: a gap counts as "dormant" when it is at least 72 hours AND longer than
    // the source's own earlier activity span. Both numbers are hypotheses.
    Esql.dormant_threshold_hours = CASE(Esql.prior_span_hours > 72, Esql.prior_span_hours, 72)
| WHERE Esql.gap_hours >= Esql.dormant_threshold_hours
| EVAL
    entity_type = "source_ip",
    entity_value = TO_STRING(source.ip),
    Esql.first_seen = Esql.prior_first_seen,
    Esql.last_seen = Esql.recent_first_seen,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.users = MV_SLICE(Esql.users, 0, 19),
    Esql.correlation_severity = CASE(
        Esql.total_risk >= 100 AND MV_COUNT(Esql.accounts) >= 2, "critical",
        Esql.prior_active_days >= 2 AND Esql.total_risk >= 60, "high",
        MV_COUNT(Esql.users) >= 2, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Source ", TO_STRING(source.ip),
        " returned after ", TO_STRING(Esql.gap_hours), "h",
        " | prior: ", TO_STRING(Esql.prior_count), " alerts on ",
        TO_STRING(Esql.prior_active_days), " days",
        " | now: ", TO_STRING(Esql.recent_count), " alerts",
        " | ", TO_STRING(MV_COUNT(Esql.users)), " identities"
    )
| SORT Esql.total_risk DESC
| LIMIT 50
```

## Strategy

For every external source with alerts in the last hour, the query looks back 30 days, splits its
history at "one hour ago", and computes the gap between the last earlier alert and the first new
one. The gap threshold adapts to the entity: at least 72 hours, and longer than the source's own
earlier activity span, so a source that was active for five days and silent for three does not
count as a return while a source active for two days and silent for fourteen does.

The output links the return to the history -- prior rule IDs, prior active days, identities and
accounts touched -- which is exactly the context a 4-hour rule cannot provide and that
[UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) needs to
reconstruct the session.

### Identity variant

Replace `source.ip` with `identity_key` (after the identity resolution join used in
[CORR-7D](corr_7d_multi_identity_single_source.md)), drop the CIDR filter, and keep
`identity_class` in the output. Dormant-account activation in [CORR-6D](../tier6-novelty-anomaly/corr_6d_dormant_account_activation.md)
covers accounts that were quiet; this variant covers identities that were *alerted on*, went
quiet, and came back.

### Performance

A 30-day scan of the alerts index every hour is affordable in most estates because alerts are
orders of magnitude fewer than events, and the CIDR and exclusion filters run before aggregation.
If it is not affordable, read history from the hourly rollup built by transform
[TF-11](../../transforms/tf-11-source-alert-hourly.md), which also extends history past 30 days.
Do not use a last-seen lookup for this: the returning alerts update it before the rule runs and
the gap reads as zero.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Combined risk 100+ and two or more cloud accounts touched | Critical |
| Prior activity on 2+ days and combined risk 60+ | High |
| Two or more identities across history and return | High |
| Otherwise | Medium |

## Data Requirements

- **Index:** `.alerts-security.alerts-*` with at least 30 days of alert retention (alerts are
  small; check your alert index lifecycle).
- **Required fields:** `source.ip`, `source.as.number`, `kibana.alert.rule.rule_id`,
  `kibana.alert.rule.tags`, `kibana.alert.severity`, `kibana.alert.uuid`,
  `kibana.alert.rule.threat.technique.id`, `user.name`, `host.name`, `cloud.account.id`
- **Lookup:** `lookup-ip-exclusions` (scanners, CDNs, sanctioned egress, with owner and expiry).
- **Optional:** the `source-alert-hourly` rollup from transform [TF-11](../../transforms/tf-11-source-alert-hourly.md) for the materialized variant (hourly rows, not a last-seen lookup, so the return does not erase its own gap).

## Notes

- **Blind Spots:**
  - Operators that return from a new source IP. The ASN and identity variants partly cover this;
    shared user agent or shared target set are other pivots for UC-12.
  - Gaps longer than 30 days. Extend the lookback only with the materialized variant.
  - Sources whose first visit produced no alerts.
- **False Positives:**
  - **Internet scanners and research crawlers** that revisit periodically. They trip perimeter
    rules on every visit; keep them in `lookup-ip-exclusions` with an expiry, and note that a
    scanner IP that later appears in an identity or cloud alert should *not* be excluded -- scope
    the exclusion to perimeter rule IDs if possible.
  - **Travelling users and home IPs** that triggered an identity alert, then return after a holiday.
    Medium severity; resolves fast with the identity variant's owner context.
  - **Penetration testers** returning for a second engagement window. Tag their sources.
- **Tuning:**
  1. 72-hour floor and "longer than the earlier span" rule are hypotheses. The single observed case
     had a 14-day gap; validate with your own incident history.
  2. Raise the floor to 7 days if returning scanners dominate.
  3. Restrict the recent window to non-perimeter alerts (identity, cloud, endpoint) to focus on
     returns that got further than the edge.

## Response Guidance

A return is rarely high fidelity on its own; its value is the linkage. Route to
[UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) with both
the earlier and the new alert IDs so the narrative covers the whole campaign. For high and
critical, review every identity in `Esql.users` for credential revocation: the CyberStrikeAI
operator returned with credentials, and IP blocking does not stop stolen credentials (Elastic,
above). Containment decisions go through [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md).

## Mapping

- **ATT&CK:** meta-correlation; T1078 Valid Accounts is the usual return path.
- **ATLAS / OWASP Agentic Top 10:** not applicable.

## Validation

Seed the correlation golden set with one long-gap intrusion: replay alerts for a test source on
day 1 and day 2, nothing for 14 days, then new alerts. Expected: CORR-7F fires on the return with
`gap_hours` near 336 and lists the day-1 and day-2 rule IDs. Negative: a source with alerts every
day for a week must not fire.

## Related

- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [CORR-1C: Multi-Domain Alert Correlation by Source IP](../tier1-entity-centric/corr_1c_multi_domain_alert_correlation_by_source_ip.md)
- [CORR-3B: 7-Day Entity Risk Accumulation](../tier3-risk-accumulation/corr_3b_7_day_entity_risk_accumulation.md)
- [Cross-Rule Deduplication](../cross-rule-deduplication.md) -- long-horizon parent clusters
- [Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md) -- adaptive windows
