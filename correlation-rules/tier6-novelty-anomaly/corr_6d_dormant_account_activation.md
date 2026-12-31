# Dormant Account and Credential Activation

---

## Metadata

- **Rule ID:** `CORR-6D`
- **Tier:** 6 -- Novelty and Anomaly Detection (family F2 Identity and NHI; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect alerts involving an account, or a long-lived credential such as a cloud access key or API key, that had been inactive for 90 days or more. Dormant identities keep privileges from old roles, are often outside MFA enforcement, and their activity is rarely watched. Non-human identities are the priority: a service account or access key that has not been used in months and suddenly appears in an alert is one of the clearest abuse signals available, and it is the opposite end of the short-lived account churn that the Tier 7 rules cover.
- **Join Key(s):** `canonical_user_id` (accounts) and `credential_id` (access keys, API keys)
- **Lookback:** 24 hours
- **Schedule:** Every 1 hour
- **Priority:** P2
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F2`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 3 (novelty over a maintained baseline; depends on the Tier 1 identity and non-human identity inventory). Deterministic. Key deactivation or session revocation for a dormant credential is a reversible response candidate under [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md).
- **Alert suppression:** per `dormancy_key` for 24 hours.
- **Latency SLO:** event to correlation alert under 1 hour.
- **Absorbed:** none.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. The credential field shown is the Elastic AWS CloudTrail integration's; map your other cloud and API-key fields into `credential_id`. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
    AND (user.name IS NOT NULL OR aws.cloudtrail.user_identity.access_key_id IS NOT NULL)
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL identity_alias = TO_LOWER(user.name)
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    identity_key = COALESCE(canonical_user_id, user.name),
    credential_id = aws.cloudtrail.user_identity.access_key_id
// Account dormancy (human and non-human accounts).
| RENAME identity_key AS account_key
| LOOKUP JOIN lookup-dormant-accounts ON account_key
| RENAME account_key AS identity_key
// Credential dormancy (access keys, API keys, including AI provider keys).
| LOOKUP JOIN lookup-dormant-credentials ON credential_id
| EVAL
    account_days = CASE(last_activity_date IS NOT NULL, DATE_DIFF("day", last_activity_date, @timestamp), 0),
    credential_days = CASE(credential.last_used IS NOT NULL, DATE_DIFF("day", credential.last_used, @timestamp), 0),
    dormant_days = GREATEST(account_days, credential_days),
    dormancy_kind = CASE(credential_days >= 90, "credential", account_days >= 90, "account", NULL),
    dormancy_key = CASE(credential_days >= 90, credential_id, identity_key),
    identity_class = COALESCE(identity_class, credential.identity_class, "unknown")
| WHERE dormant_days >= 90
| EVAL
    is_nhi = CASE(identity_class IN ("service", "workload", "agent"), 1, 0),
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
| STATS
    Esql.alert_count = COUNT(*),
    Esql.days_dormant = MAX(dormant_days),
    Esql.dormancy_kind = VALUES(dormancy_kind),
    Esql.identity_class = VALUES(identity_class),
    Esql.is_nhi = MAX(is_nhi),
    Esql.identities = VALUES(identity_key),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.max_severity = MAX(severity_weight),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.cloud_accounts = VALUES(cloud.account.id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.host_values = VALUES(host.name),
    Esql.source_ips = VALUES(source.ip),
    Esql.source_asns = VALUES(source.as.number),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY dormancy_key
| EVAL
    entity_type = CASE(MV_COUNT(Esql.dormancy_kind) >= 1 AND MV_FIRST(Esql.dormancy_kind) == "credential", "credential", "user"),
    entity_value = dormancy_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.is_nhi == 1 AND (Esql.days_dormant >= 180 OR Esql.max_severity >= 15), "critical",
        Esql.days_dormant >= 365, "critical",
        Esql.is_nhi == 1 OR Esql.days_dormant >= 180, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Dormant ", COALESCE(MV_CONCAT(Esql.dormancy_kind, ","), "identity"), " ", dormancy_key,
        " active after ", TO_STRING(Esql.days_dormant), " days",
        " | Class: ", COALESCE(MV_CONCAT(Esql.identity_class, ","), "unknown"),
        " | ", TO_STRING(Esql.alert_count), " alerts from ", TO_STRING(MV_COUNT(Esql.rule_ids)), " rules",
        " | ", TO_STRING(Esql.domain_count), " domains",
        " | Risk: ", TO_STRING(Esql.risk_score)
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Two dormancy lookups run side by side. Accounts are checked by canonical identity; credentials are checked by key ID, because a dormant key on an otherwise active account is invisible to account-level dormancy. Dormant days are measured to the alert time, not to `NOW()`, so a re-run does not inflate them. The longer of the two dormancy periods drives severity, and non-human identities (service, workload, agent) are escalated rather than excluded.

Why non-human credentials lead in 2027: in the CyberStrikeAI intrusion one operator used eight identities -- five IAM users and three EC2 roles -- across four AWS accounts (OBSERVED, AI role inferred, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)); Elastic notes that revoking a role session does not affect IAM long-term keys (VENDOR-CLAIM, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). GTIG recommends vaulting and rotating LLM API keys after LLMjacking cases with single-day fraud above $100k (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)), and CSA's non-human identity guidance calls for an NHI registry, zero standing privilege, and rapid revocation (VENDOR-CLAIM, 2026-05, [CSA](https://labs.cloudsecurityalliance.org/research/csa-whitepaper-nonhuman-identity-agentic-ai-governance-v1-cs/)). A key nobody has used in six months is standing privilege by definition; its reappearance in an alert is worth a page.

The service-account exclusion pattern from the old catalog is not used. Dormant service accounts were exactly what it hid.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Non-human identity or credential dormant 180+ days, or with a high or critical alert | Critical |
| Any identity dormant 365+ days | Critical |
| Any non-human identity dormant 90+ days, or any identity dormant 180+ days | High |
| Human account dormant 90-179 days | Medium |

## Notes

- **Blind Spots:**
  - **Inventory gaps.** Accounts and keys missing from the dormancy lookups are invisible. Coverage of the non-human identity inventory is a Tier 1 prerequisite ([UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md), [Prerequisite 06](../../prerequisites/06-agent-infrastructure.md)).
  - **Partial activity data.** If last-activity tracks only interactive sign-ins, automated use looks like dormancy (false positives) or the reverse. Source last-used dates from the provider (for example, cloud access-key last-used metadata) rather than SIEM sign-in events alone.
  - **Credential fields.** Only alerts that carry a key ID join the credential lookup. Map each provider's key field into `credential_id`.
  - **Fresh accounts.** An attacker-created account is never dormant; the Tier 7 short-lived account churn rule and CORR-1H cover that.

- **False Positives:**
  - **Seasonal workers and contractors.** Mitigation: tag expected return windows in the account lookup.
  - **Quarterly or annual jobs.** A key used once a quarter by a reporting job. Mitigation: record the expected cadence in the credential lookup and suppress inside it; better, move the job to short-lived credentials.
  - **Approved reactivations.** Mitigation: the reactivation ticket updates `last_activity_date` before the user returns.

- **Tuning:**
  1. **Dormancy thresholds** (90 / 180 / 365 days) -- align with your account lifecycle policy.
  2. **NHI escalation** -- keep it; if it is noisy, the inventory is wrong, not the rule.
  3. **Response pairing** -- for a dormant key, deactivating the key and revoking derived sessions together is the reversible action; blocking the source IP alone does not stop the credential.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `user.name`, `aws.cloudtrail.user_identity.access_key_id` (or your provider's key ID field), `cloud.account.id`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`, `host.name`, `source.ip`, `source.as.number`, `@timestamp`
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1)
- **Minimum volume**: dormancy lookups populated from the identity provider, directory, and cloud provider key metadata

## Dependencies

- **Required**: `lookup-domain-map` (schema in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag (catalog Conventions).
- **Required**: `lookup-dormant-accounts` keyed on `account_key` (canonical identity), with `last_activity_date` and `is_active`. Built by transform [TF-10](../../transforms/tf-10-dormancy.md) with a 24-hour sync delay, so the login that revives an account does not erase its own dormancy gap.
- **New**: `lookup-dormant-credentials` keyed on `credential_id`, with `credential.last_used` (date), `credential.identity_class`, `credential.owner`. Built by [TF-10](../../transforms/tf-10-dormancy.md) from cloud audit activity, with owner and class enriched from the credential inventory export (cloud key metadata, the secrets vault, AI provider admin APIs).
- **Required**: `lookup-identity-alias` keyed on `identity_alias`, returning `canonical_user_id` and `identity_class` ([identity-resolution-pattern.md](../identity-resolution-pattern.md)).

## Validation

1. Mark test service account `svc-report-01` in `lookup-dormant-accounts` with last activity 200 days ago and `identity_class: service`. Trigger any alert for it. Expect severity critical.
2. Mark a test access key in `lookup-dormant-credentials` as last used 120 days ago, owned by an active human account. Trigger a cloud alert using that key. Expect a `credential` row, severity high.
3. Trigger an alert for an account active yesterday. Expect no row.
4. Close the step 1 alert by the triage agent (workflow tag `ai-triage`) before the run. Expect the row to still appear with `Esql.ai_closed_count == 1`.

## Elastic Comparison

Elastic entity risk scoring weights privileged users and asset criticality, and directory-health content reports inactive accounts from raw directory data. Neither joins credential-level dormancy to alerts. CORR-6D provides account and credential dormancy over alerts, with non-human identities escalated.

## Changelog

Changelog: 2026-12-30 -- Extended from accounts to long-lived credentials (access keys, API keys including AI provider keys); non-human identities escalated instead of excluded; dormancy measured to alert time; canonical identity join; closed alerts counted with `Esql.ai_closed_count`; generic domain lookup replaces the vendor CASE block; `kibana.alert.severity` replaces `signal.rule.severity`; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
