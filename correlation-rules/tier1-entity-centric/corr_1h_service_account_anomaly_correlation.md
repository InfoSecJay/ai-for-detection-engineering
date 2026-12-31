# Non-Human Identity and Agent Correlation

---

## Metadata

- **Rule ID:** `CORR-1H`
- **Tier:** 1 -- Entity-Centric Correlation (family F2 Identity and NHI; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a non-human identity -- service account, machine account, workload identity, or AI agent identity -- generating alerts in a detection domain it is not expected to use, or across three or more domains, within a 4-hour window. Identities are selected by `identity_class` from identity resolution ([UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)), never by naming convention.
- **Join Key(s):** `principal` = `COALESCE(canonical_user_id, user.name)` where `identity_class IN ("service", "machine", "workload", "agent")`
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P2 (P1 for `identity_class == "agent"`)
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F2`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none. Title changed from "Service Account Anomaly Correlation"; the rule ID and file name are kept for stable links.
- **Changelog: 2026-12-30** -- Rewrite: dropped the 30-line `user.name LIKE` inclusion list (`svc-*`, `*$`, `bot-*`, and so on) in favor of `identity_class` from the UC-33 alias table; added expected-domain comparison per identity, agent identities, interactive-use and new-ASN signals; reads closed alerts at half weight; excludes correlation output; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND user.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Identity resolution decides what is non-human; no name patterns
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| WHERE identity_class IN ("service", "machine", "workload", "agent")
| EVAL principal = COALESCE(canonical_user_id, identity_alias)
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    // expected_domains is a delimited string on the identity record, for example "|cloud|identity|".
    // NULL means the identity has no profile yet: every domain counts as unexpected.
    is_unexpected_domain = CASE(
        expected_domains IS NULL, 1,
        LOCATE(expected_domains, CONCAT("|", domain_category, "|")) > 0, 0,
        1
    ),
    // Interactive logon by an NHI (logon type tagged at ingest by the identity pipeline)
    is_interactive = CASE(user.session_type == "interactive" OR event.category == "session", 1, 0),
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
    is_agent_alert = CASE(identity_class == "agent", 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.unexpected_domain_alerts = SUM(is_unexpected_domain),
    Esql.interactive_alerts = SUM(is_interactive),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.expected_domains = VALUES(expected_domains),
    Esql.identity_class = VALUES(identity_class),
    Esql.owner = VALUES(nhi_owner),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.aliases = VALUES(identity_alias),
    Esql.host_count = COUNT_DISTINCT(host.name),
    Esql.source_ip_count = COUNT_DISTINCT(source.ip),
    Esql.asn_count = COUNT_DISTINCT(source.as.number),
    Esql.asn_values = VALUES(source.as.number),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    is_agent = MAX(is_agent_alert)
  BY principal
| EVAL
    Esql.total_risk_score = ROUND(Esql.total_risk_score)
| WHERE Esql.unique_rules >= 2
    AND (
        Esql.domain_count >= 3
        OR (Esql.unexpected_domain_alerts >= 1 AND Esql.domain_count >= 2)
        OR Esql.interactive_alerts >= 1
        OR (is_agent == 1 AND Esql.unexpected_domain_alerts >= 1)
    )
| EVAL
    entity_type = "nhi",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.total_risk_score >= 150 OR Esql.domain_count >= 5, "critical",
        is_agent == 1 AND Esql.unexpected_domain_alerts >= 1 AND Esql.total_risk_score >= 40, "critical",
        Esql.interactive_alerts >= 1 AND Esql.unexpected_domain_alerts >= 1, "high",
        Esql.total_risk_score >= 75 OR Esql.domain_count >= 4, "high",
        Esql.total_risk_score >= 40 OR Esql.unexpected_domain_alerts >= 1, "medium",
        "low"
    ),
    Esql.description = CONCAT(
        "NHI ", principal, " [", MV_CONCAT(Esql.identity_class, ","), "]",
        " | Risk: ", TO_STRING(Esql.total_risk_score),
        " | ", TO_STRING(Esql.domain_count), " domains, ",
        TO_STRING(Esql.unexpected_domain_alerts), " alerts outside expected domains",
        " | Interactive: ", TO_STRING(Esql.interactive_alerts),
        " | ASNs: ", TO_STRING(Esql.asn_count),
        " | Owner: ", COALESCE(MV_CONCAT(Esql.owner, ","), "none")
    )
| SORT Esql.total_risk_score DESC
| LIMIT 50
```

## Strategy

The 2026 rule selected service accounts by name (`svc-*`, `sa-*`, `app-*`, `*$`, `MSOL_*`, and two dozen more). That is inclusion by guesswork: every NHI not following a convention -- IAM roles, Kubernetes service accounts, managed identities, OAuth clients, agent identities -- was invisible, and every human named `sam-*` risked a false match. The rewrite asks identity resolution which principals are non-human and what each one is supposed to do:

1. `lookup-identity-alias` returns `identity_class`, `canonical_user_id`, `expected_domains`, and `nhi_owner` for each alias. UC-33 owns the classification; this rule only consumes it.
2. Each alert is compared to the identity's expected domains. A deployment role that only ever raises cloud alerts and suddenly raises an endpoint alert is out of profile.
3. The rule fires on breadth (3+ domains), on out-of-profile activity (any unexpected domain plus a second domain), on interactive use of an NHI, or on any out-of-profile alert for an AI agent identity.

Why this matters in 2027:

- GTIG reported "burn and rotate" short-lived service accounts and LLMjacking with single-day fraud above $100k (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Short-lived account churn itself is a Tier 7 rule; CORR-1H catches what the churned identities do.
- The CyberStrikeAI operator worked through 3 EC2 roles among 8 identities (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)); multiple identities from one source is CORR-1C and Tier 7, while per-role out-of-profile behavior is here.
- Agent identities (for example, an agent's cloud role, an MCP OAuth client, an Entra Agent ID) are now production principals. Anthropic's threat report notes that AI API keys are production credentials and AI sandboxes and proxies are attack surface (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). Agent-plane behavior correlation is Tier 8; CORR-1H covers the identity view.

Interactive use relies on the identity pipeline tagging logon type at ingest (`user.session_type` is an assumed field name; map it to whatever your pipeline writes). If that field is absent the condition simply never fires.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; tactic and rule IDs only; no name patterns; `lookup-domain-map`; output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| risk >= 150, OR 5+ domains, OR agent identity out of profile with risk >= 40 | Critical |
| Interactive use plus out-of-profile domain, OR risk >= 75, OR 4+ domains | High |
| risk >= 40, OR any out-of-profile domain | Medium |
| Everything else crossing threshold | Low |

## Notes

- **Blind Spots:**
  - NHIs missing from the alias table are not selected at all. Track the `unknown` class rate (UC-33 data quality metric); `unknown` principals stay in CORR-1A, so they are not lost, only scored with human thresholds.
  - Identities without an `expected_domains` profile treat every domain as unexpected, which is noisy at first; build profiles from 30 days of behavior (UC-33 classification step, human-confirmed).
  - LLM API key abuse that raises no SIEM alert (provider-side billing only); bring provider audit and billing anomalies in as alerts first.
- **False Positives:**
  - Orchestration, backup, and CI/CD identities whose profile is incomplete. Mitigation: complete the profile; do not exclude the identity.
  - A new AI agent rollout before its profile exists. Mitigation: register the agent with owner, purpose, and tool allow-list at onboarding (prerequisite [06 Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md)).
- **Tuning:**
  1. Domain breadth threshold (default 3).
  2. Agent escalation risk floor (default 40).
  3. Keep `expected_domains` reviewed quarterly by each NHI owner; an NHI with no owner is itself a finding.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name`, `user.session_type` (assumed, see Strategy), `event.category`, `event.dataset`, `host.name`, `source.ip`, `source.as.number`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Minimum volume**: 2+ rules for one NHI in 4h meeting a firing condition

## Dependencies

- **Required**: `lookup-identity-alias` with `identity_alias`, `canonical_user_id`, `identity_class`, `expected_domains` (delimited string), `nhi_owner` -- see [identity resolution pattern](../identity-resolution-pattern.md). Without it this rule selects nothing; that is intended, because name patterns are not an acceptable fallback.
- **Required**: `lookup-domain-map`.
- **Related**: CORR-1C (many identities from one source), CORR-6D (dormant NHI credentials), Tier 7 (short-lived account churn), Tier 8 (agent plane).

## Validation

Unvalidated design -- test before production. Confirm `LOCATE` argument order on your version (string first, substring second).

1. Register test role `deploy-role-test` as `identity_class: workload`, `expected_domains: "|cloud|"`. Generate a cloud alert and an endpoint alert attributed to it. Expect a CORR-1H alert, severity medium or higher, `Esql.unexpected_domain_alerts = 1`.
2. Register `triage-agent-test` as `identity_class: agent`, `expected_domains: "|cloud|"`, and raise one identity-domain and one cloud alert with risk >= 40. Expect critical.
3. Negative: a human user named `svc-reports` (classified `human`) must not appear here.

## Elastic Comparison

No Elastic built-in rule correlates non-human identities against an expected-domain profile. Elastic entity analytics and watchlists (9.4 era) can mark privileged and watched entities; CORR-1H consumes the same identity context in a transparent, portable rule.
