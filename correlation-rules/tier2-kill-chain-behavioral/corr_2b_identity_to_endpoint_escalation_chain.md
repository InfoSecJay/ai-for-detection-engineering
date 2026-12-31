# Identity-to-Endpoint Escalation Chain

---

## Metadata

- **Rule ID:** `CORR-2B`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F2 Identity and NHI; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a principal whose identity-stage alert (IdP, SSO, or remote-access gateway: anomalous sign-in, MFA fatigue, token or session replay, VPN anomaly) is followed within 4 hours by endpoint alerts or by network lateral-movement alerts for the same canonical principal. "Attackers log in": this is the stolen-credential-to-action chain.
- **Join Key(s):** `principal` = `COALESCE(canonical_user_id, user.name)` via the UC-33 alias table
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F2`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** `CORR-5H` (VPN Anomaly Chain). A VPN anomaly followed by internal network lateral movement is the same identity-to-action chain with a remote-access stage and a network follow-on, now a second firing path in this rule.
- **Changelog: 2026-12-30** -- 2027 rebuild: identity stage defined by domain (`identity`, `remote_access`) and technique IDs (T1078, T1133, T1110, T1621, T1556, T1550, T1539, T1528) instead of rule-name LIKEs; canonical principal via identity resolution; name-pattern service-account exclusion removed; CORR-5H absorbed; reads closed alerts at half weight; excludes correlation output; schedule tightened to 10 minutes; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND user.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL principal = COALESCE(canonical_user_id, identity_alias)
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
    // Identity stage: identity or remote-access domain, or a credential-use technique anywhere
    is_identity = CASE(
        domain_category IN ("identity", "remote_access")
        OR techniques LIKE "*|T1078|*" OR techniques LIKE "*|T1133|*" OR techniques LIKE "*|T1110|*"
        OR techniques LIKE "*|T1621|*" OR techniques LIKE "*|T1556|*" OR techniques LIKE "*|T1550|*"
        OR techniques LIKE "*|T1539|*" OR techniques LIKE "*|T1528|*", 1, 0),
    is_remote_access = CASE(domain_category == "remote_access" OR techniques LIKE "*|T1133|*", 1, 0),
    is_endpoint = CASE(domain_category == "endpoint", 1, 0),
    // CORR-5H follow-on: network-domain alert tagged Lateral Movement (TA0008)
    is_net_lateral = CASE(domain_category IN ("network_fw", "network_ndr")
        AND tactics LIKE "*|TA0008|*", 1, 0),
    identity_ts = CASE(is_identity == 1, @timestamp, NULL),
    action_ts = CASE(is_endpoint == 1 OR is_net_lateral == 1, @timestamp, NULL),
    identity_high = CASE(is_identity == 1 AND kibana.alert.severity IN ("critical", "high"), 1, 0),
    action_high = CASE((is_endpoint == 1 OR is_net_lateral == 1)
        AND kibana.alert.severity IN ("critical", "high"), 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.identity_count = SUM(is_identity),
    Esql.remote_access_count = SUM(is_remote_access),
    Esql.endpoint_count = SUM(is_endpoint),
    Esql.net_lateral_count = SUM(is_net_lateral),
    Esql.earliest_identity = MIN(identity_ts),
    Esql.latest_action = MAX(action_ts),
    Esql.identity_high = MAX(identity_high),
    Esql.action_high = MAX(action_high),
    Esql.source_countries = COUNT_DISTINCT(source.geo.country_iso_code),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.identity_class = VALUES(identity_class),
    Esql.aliases = VALUES(identity_alias),
    Esql.host_values = VALUES(host.name),
    Esql.source_ips = VALUES(source.ip),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
| WHERE Esql.identity_count >= 1
    AND (Esql.endpoint_count >= 1 OR Esql.net_lateral_count >= 1)
    // At least one action alert after the first identity alert
    AND Esql.latest_action >= Esql.earliest_identity
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.risk_score = ROUND(Esql.total_risk_score * 1.5),
    Esql.gap_minutes = DATE_DIFF("minute", Esql.earliest_identity, Esql.latest_action),
    Esql.chain = CASE(
        Esql.remote_access_count >= 1 AND Esql.net_lateral_count >= 1, "remote_access_to_lateral",
        Esql.endpoint_count >= 1, "identity_to_endpoint",
        "identity_to_network_lateral"
    ),
    Esql.correlation_severity = CASE(
        Esql.identity_high == 1 AND Esql.action_high == 1, "critical",
        Esql.remote_access_count >= 1 AND Esql.net_lateral_count >= 1, "critical",
        Esql.identity_high == 1 OR Esql.action_high == 1, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Principal ", principal, " | ", Esql.chain,
        " | Risk: ", TO_STRING(Esql.risk_score),
        " | Identity alerts: ", TO_STRING(Esql.identity_count),
        " | Endpoint: ", TO_STRING(Esql.endpoint_count),
        " | Network lateral: ", TO_STRING(Esql.net_lateral_count),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Alerts are resolved to a canonical principal, so the IdP's `jsmith@corp.example` and the endpoint's `CORP\jsmith` are one person (the 2026 rule's main blind spot). The identity stage is defined by domain and by credential-use technique IDs; the action stage is any endpoint alert or a network alert tagged Lateral Movement. The rule fires when an action alert exists at or after the first identity alert. Ordering compares the first identity alert with the latest action alert, so an attacker already on the endpoint before the identity anomaly is still caught if they act again afterward.

The window is short on purpose. Elastic's quarterly threat report saw infostealer-to-login in about 8 minutes in some cases and AiTM and legacy-auth gaps defeating MFA (OBSERVED, vendor quarterly report, 2026-11-04, [Elastic](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust)). Token replay and session theft (T1550, T1539) are part of the identity stage because brute force (CORR-5B) is now the smaller path.

Non-human identities are no longer excluded by name. A stolen workload key used from a new location and then on a host is the same chain; `Esql.identity_class` tells the analyst which kind of principal it is.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; technique and tactic IDs as exact tokens, no `rule.name LIKE` (the six VPN-name patterns of CORR-5H are gone); `lookup-domain-map` with a `remote_access` category for VPN and gateway datasets; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Identity high+ and action high+, OR remote-access anomaly followed by network lateral movement | Critical |
| Either side high+ | High |
| Both stages present, neither high+ | Medium |

## Notes

- **Blind Spots:**
  - Unresolved aliases split the chain; track the identity resolution rate.
  - Identity alerts that carry no `user.name` (some gateway logs log only a session ID): resolve the session to a user at ingest.
  - Chains longer than 4 hours fall to CORR-3A and CORR-3B.
- **False Positives:**
  - Helpdesk password resets followed by remote-support tooling: tune the source identity rule for the helpdesk workflow, keyed on the ticketing integration.
  - New-hire MFA enrollment followed by software installs: onboarding-date field on the identity record.
  - Travel with corporate VPN: geo-based identity rules should already account for corporate egress; fix there.
- **Tuning:**
  1. Add `AND Esql.gap_minutes <= 120` to focus on fast chains.
  2. The cross-domain multiplier (1.5) can be raised for privileged principals (`is_privileged` on the identity record).

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name`, `event.dataset`, `source.ip`, `source.geo.country_iso_code`, `host.name`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Minimum volume**: 1 identity-stage alert and 1 later action alert for one principal in 4h

## Dependencies

- **Required**: `lookup-domain-map` including `identity` and `remote_access` categories.
- **Strongly recommended**: `lookup-identity-alias` ([identity resolution pattern](../identity-resolution-pattern.md), [UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)). Without it the rule joins on raw `user.name` and misses cross-format chains.

## Validation

Unvalidated design -- test before production.

1. Sign-in risk or MFA-fatigue alert for `jsmith@corp.example`, then within 1 hour a credential-access alert on `WS-FINANCE-04` as `CORR\jsmith`. Expect one alert, chain `identity_to_endpoint`.
2. CORR-5H path: VPN anomaly alert for the test user, then an NDR alert tagged TA0008 from the VPN-assigned address resolved to the user. Expect `remote_access_to_lateral`, critical.
3. Negative: endpoint alert only, no identity stage.

## Elastic Comparison

Elastic does not ship an identity-to-endpoint sequencing rule; entity risk scoring accumulates across domains without ordering. Identity providers increasingly ship ITDR detections of their own; treat those as identity-stage inputs to this join, which only the SIEM can make across domains.
