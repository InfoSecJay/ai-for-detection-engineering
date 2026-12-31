# Multi-Domain Alert Correlation by User

---

## Metadata

- **Rule ID:** `CORR-1A`
- **Tier:** 1 -- Entity-Centric Correlation (family F1 Entity correlation; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a human principal (or an unresolved identity) generating alerts across two or more distinct detection domains within a 4-hour window. The principal is the canonical identity from [UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md), so `CORP\jsmith` on an endpoint, `jsmith@corp.example` in the IdP, and the same address as an email recipient count as one person.
- **Join Key(s):** `principal` = `COALESCE(canonical_user_id, user.name, user.email, email.to.address)`
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F1`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** `CORR-1G` (Multi-Domain Alert Correlation by Email Address). An email address is an identity alias; once aliases resolve to a canonical principal, a separate email-keyed rule only double-counts the same person.
- **Changelog: 2026-12-30** -- 2027 rebuild: reads closed alerts at half weight; excludes the catalog's own output; vendor CASE block replaced by `lookup-domain-map`; name-pattern service-account exclusion replaced by `identity_class` routing (NHIs go to CORR-1H); CORR-1G absorbed; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
// CORR-1G absorbed: an email-only alert resolves through its recipient address.
// Expand recipients only when no user field exists, so user-bearing alerts are not duplicated.
| EVAL email_rcpt = CASE(user.name IS NULL AND user.email IS NULL, email.to.address, NULL)
| MV_EXPAND email_rcpt
| EVAL identity_alias = TO_LOWER(COALESCE(user.name, user.email, email_rcpt))
| WHERE identity_alias IS NOT NULL
// Never re-count correlation output (the catalog's own alerts carry user.name too)
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Canonical principal and identity class (UC-33 alias table)
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    principal = COALESCE(canonical_user_id, identity_alias),
    identity_class = COALESCE(identity_class,
        CASE(identity_alias IN ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"), "machine", "unknown"))
// Route, do not exclude: service, machine, workload, and agent identities are CORR-1H's job.
// Unresolved principals stay here (fail open).
| WHERE identity_class IN ("human", "shared", "unknown")
// Domain mapping lives in one lookup keyed on event.dataset (generic EDR by construction)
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
    // Closed alerts still count: a single-alert closure was made without this cluster's context
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    alert_risk = severity_weight * bbr_factor * CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0),
    is_critical = CASE(kibana.alert.severity == "critical"
        AND kibana.alert.rule.building_block_type IS NULL, 1, 0),
    is_high = CASE(kibana.alert.severity == "high"
        AND kibana.alert.rule.building_block_type IS NULL, 1, 0),
    is_privileged_alert = CASE(is_privileged == true, 1, 0)
| STATS
    Esql.alert_count = COUNT_DISTINCT(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.critical_count = SUM(is_critical),
    Esql.high_count = SUM(is_high),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.identity_aliases = VALUES(identity_alias),
    Esql.identity_class = VALUES(identity_class),
    Esql.privileged = MAX(is_privileged_alert),
    Esql.host_count = COUNT_DISTINCT(host.name),
    Esql.host_values = VALUES(host.name),
    Esql.source_ip_count = COUNT_DISTINCT(source.ip),
    Esql.source_ips = VALUES(source.ip),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
// --- Optional: asset criticality (remove this block if the lookup does not exist) ---
| RENAME principal AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS principal
| EVAL
    criticality_multiplier = CASE(
        asset.criticality == "critical" OR Esql.privileged == 1, 1.5,
        asset.criticality == "high", 1.2,
        1.0
    ),
    Esql.total_risk_score = ROUND(Esql.total_risk_score * criticality_multiplier),
    Esql.asset_criticality = COALESCE(asset.criticality, "standard")
// --- End optional block ---
| WHERE Esql.domain_count >= 2 AND Esql.unique_rules >= 2
    AND (
        Esql.total_risk_score >= 100
        OR (Esql.critical_count > 0 AND Esql.tactic_count >= 3)
        OR (Esql.high_count >= 2 AND Esql.domain_count >= 3)
        OR (Esql.tactic_count >= 4 AND Esql.unique_rules >= 3)
    )
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.total_risk_score >= 150 OR (Esql.critical_count > 0 AND Esql.tactic_count >= 4), "critical",
        Esql.total_risk_score >= 100 OR (Esql.critical_count > 0 AND Esql.tactic_count >= 3)
            OR (Esql.high_count >= 3 AND Esql.domain_count >= 3), "high",
        Esql.total_risk_score >= 60 OR (Esql.high_count >= 2 AND Esql.tactic_count >= 3), "medium",
        "low"
    ),
    Esql.description = CONCAT(
        "User ", principal,
        " | Risk Score: ", TO_STRING(Esql.total_risk_score),
        " | ", TO_STRING(Esql.unique_rules), " rules across ",
        TO_STRING(Esql.domain_count), " domains",
        " | ", TO_STRING(Esql.tactic_count), " tactics",
        " | ", TO_STRING(Esql.host_count), " hosts",
        " | ", TO_STRING(Esql.alert_count), " alerts (",
        TO_STRING(Esql.ai_closed_count), " closed by triage agent)"
    )
| SORT Esql.total_risk_score DESC
| LIMIT 50
```

## Strategy

Aggregates every alert in the window by canonical principal, regardless of triage status. Identity aliases (`user.name`, `user.email`, and the recipient address of email-only alerts) are resolved through the UC-33 alias table, so the rule correlates one person across sources that log different identifiers. That resolution is what made CORR-1G redundant.

Each alert is mapped to a detection domain through `lookup-domain-map`. Severity weights and the building block factor produce a risk score; closed alerts contribute at half weight rather than vanishing. The rule fires when the principal has alerts in 2 or more domains with enough risk signal, using the same tiered thresholds as before so existing baselines carry over.

Non-human identities are routed, not excluded. The 2026 name-pattern exclusion (`svc-*`, `sa-*`, `*$`, and so on) hid exactly the identities attackers now favor: GTIG reported "burn and rotate" short-lived service accounts (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)) and the CyberStrikeAI operator used 8 identities including 3 EC2 roles (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). Those principals now land in CORR-1H with thresholds built for them.

### 2027 conventions applied

- **Closed alerts count.** No `workflow_status == "open"` filter. Once a triage agent ([UC-11](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)) closes low-severity alerts, an open-only filter would starve correlation of the very medium and low alerts that exposed the late-2026 agentic intrusions. `Esql.ai_closed_count` counts closures that carry the triage agent's workflow tag (this catalog assumes `ai-triage`; use whatever tag your agent writes).
- **No self-counting.** Alerts from rules tagged `Rule Type: Correlation` are excluded, so a CORR-1A alert (which carries the principal in its fields) is not re-counted by the next run.
- **IDs, not names.** Tactic diversity counts `tactic.id`; rule diversity counts `rule_id`. No `rule.name LIKE` anywhere.
- **Generic EDR.** Domains come from `lookup-domain-map`, not a CASE block naming EDR products.
- **Output contract.** `entity_type`, `entity_value`, `Esql.rule_ids`, `Esql.technique_ids`, `Esql.first_seen`, `Esql.last_seen`, and up to 50 `Esql.alert_ids` for the dedup layer, AI consumers, and false-merge grading.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| risk_score >= 150 OR (critical + 4+ tactics) | Critical |
| risk_score >= 100 OR (critical + 3+ tactics) OR (3+ high + 3+ domains) | High |
| risk_score >= 60 OR (2+ high + 3+ tactics) | Medium |
| Everything else crossing threshold | Low |

Thresholds are carried over from the 2026 rule and remain hypotheses. Reading closed alerts raises the input volume, so re-baseline on 2 weeks of data before relying on the bands.

## Notes

- **Blind Spots:**
  - Alerts with no identity field at all (network-only detections keyed by IP); CORR-1C and CORR-1B cover those.
  - Principals missing from the alias table resolve to the raw alias, so fragmented identities still split risk. Track the unresolved rate as a data-quality metric (see [identity resolution pattern](../identity-resolution-pattern.md)).
  - Phishing where the sender is external: the sender address is not the victim and is deliberately not used as a key (the CORR-1G blind spot, now explicit).
  - ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) (STANDARD, 2026-04-28, [MITRE](https://attack.mitre.org/resources/updates/updates-april-2026/)); re-tagged rules raise `tactic_count` by one for the same behavior. Re-baseline the tactic thresholds as part of [UC-36](../../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md).
- **False Positives:**
  - **IT administrators** patching or provisioning across endpoint, identity, and cloud. Mitigation: change-window lookup; do not exclude the admin population, it is the target population.
  - **Penetration testing**: temporary exclusion by principal with an expiry date.
  - **Shared mailboxes resolved as `shared`**: kept in scope; if noisy, raise the domain threshold for `identity_class == "shared"` rather than dropping them.
- **Tuning:**
  1. `domain_count` threshold (default 2); raise to 3 for high cross-domain environments.
  2. Closed-alert weight (default 0.5); lower to 0.25 if human closures are reliable and AI closures are rare.
  3. Lookback (default 4h); long-gap returns are handled by CORR-3B and Tier 7, not by stretching this window.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x; LOOKUP JOIN is GA from 8.19/9.1)
- **Required fields**: `@timestamp`, `user.name`, `user.email`, `email.to.address`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`, `host.name`, `source.ip`
- **Minimum volume**: 2+ alerts from 2+ domains for the same principal in 4h
- **Performance**: two LOOKUP JOINs run before STATS on every alert in the window. At typical alert volumes this is cheap; if the window holds millions of alerts, filter out informational severity first.

## Dependencies

- **Required**: `lookup-domain-map` -- one row per `event.dataset` with `domain_category`. Unmapped datasets collapse into one `unmapped` domain so they cannot inflate `domain_count`.
- **Strongly recommended**: `lookup-identity-alias` -- one row per observed alias (`identity_alias`) with `canonical_user_id`, `identity_class`, `is_privileged` (see [identity resolution pattern](../identity-resolution-pattern.md) and UC-33). Without it every alias is its own principal and NHIs stay in this rule as `unknown`.
- **Optional**: `lookup-critical-assets` -- criticality multiplier.

## Validation

Unvalidated design -- test before production. The query has not been executed against a live 9.x stack; check that it parses and that the CASE-to-MV_EXPAND step behaves as described on your version.

Positive test: phishing email to `jsmith@corp.example` (email alert, no `user.name`), sign-in as `jsmith` from a new device (identity alert), then a credential-dumping alert on `WS-FINANCE-04` as `CORP\jsmith` (endpoint alert). All three aliases resolve to one canonical ID; expect one CORR-1A alert with `Esql.domain_count = 3`. Close the email alert with the `ai-triage` tag before the next run and confirm the correlation still fires with `Esql.ai_closed_count = 1`.

Negative test: the same three alerts on three unrelated users produce no CORR-1A alert.

## Elastic Comparison

Elastic ships "Multiple Alerts Involving a User", which counts alert volume, not domain diversity. Elastic entity risk scoring and Attack Discovery cover overlapping ground natively (see CORR-3A and the [dedup spec](../cross-rule-deduplication.md)). CORR-1A remains the transparent, portable cross-domain join with explicit identity resolution and closed-alert handling.
