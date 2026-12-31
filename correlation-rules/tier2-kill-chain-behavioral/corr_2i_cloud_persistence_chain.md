# Cloud Control-Plane Attack Chain

---

## Metadata

- **Rule ID:** `CORR-2I`
- **Tier:** 2 -- Kill Chain and Behavioral Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a cloud principal whose cloud-domain alerts cover two or more control-plane stages within 6 hours: access (valid cloud accounts, token theft, MFA abuse), discovery, IAM privilege change, secret access and remote execution, persistence and resource change, and storage exposure or exfiltration. Stages come from technique IDs. A tempo booster fires when a secret read is followed by remote execution within 60 seconds.
- **Join Key(s):** `principal` = `COALESCE(canonical_user_id, user.name)`; `cloud.account.id` counted
- **Lookback:** 6 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Alert suppression:** on `entity_value` for 6 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** `CORR-5C` (Cloud IAM Abuse Chain) as the `iam` stage; `CORR-5I` (Cloud Storage Exfiltration) as the `storage` stage. Both were sub-chains of the same control-plane sequence on the same principal. Title changed from "Cloud Persistence Chain"; rule ID and file name kept.
- **Changelog: 2026-12-30** -- 2027 rebuild: 29 `rule.name LIKE` patterns (plus 16 more in CORR-5C and CORR-5I) replaced by technique-ID stages; six stages instead of three; secret-to-execution tempo booster and multi-account count added (CyberStrikeAI evidence); canonical principal via identity resolution; reads closed alerts at half weight; excludes correlation output; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 6 HOURS
    AND user.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
       subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| WHERE domain_category == "cloud"
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL principal = COALESCE(canonical_user_id, identity_alias)
| EVAL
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
    // Stage flags (an alert can set more than one)
    is_access = CASE(subtechniques LIKE "*|T1078.004|*" OR techniques LIKE "*|T1528|*"
        OR techniques LIKE "*|T1550|*" OR techniques LIKE "*|T1621|*" OR techniques LIKE "*|T1110|*", 1, 0),
    is_discovery = CASE(techniques LIKE "*|T1580|*" OR techniques LIKE "*|T1526|*"
        OR techniques LIKE "*|T1619|*" OR subtechniques LIKE "*|T1087.004|*", 1, 0),
    // CORR-5C: role creation, policy attachment, key creation, trust changes, temporary elevation
    is_iam = CASE(techniques LIKE "*|T1098|*" OR subtechniques LIKE "*|T1136.003|*"
        OR subtechniques LIKE "*|T1484.002|*" OR subtechniques LIKE "*|T1548.005|*", 1, 0),
    is_secret = CASE(subtechniques LIKE "*|T1555.006|*" OR subtechniques LIKE "*|T1552.005|*", 1, 0),
    is_exec = CASE(techniques LIKE "*|T1651|*", 1, 0),
    is_persist = CASE(techniques LIKE "*|T1578|*" OR techniques LIKE "*|T1525|*"
        OR subtechniques LIKE "*|T1098.001|*", 1, 0),
    // CORR-5I: data from cloud storage, transfer to another cloud account, exfil to cloud storage
    is_storage = CASE(techniques LIKE "*|T1530|*" OR techniques LIKE "*|T1537|*"
        OR subtechniques LIKE "*|T1567.002|*", 1, 0),
    is_secret_exec = CASE(is_secret == 1 OR is_exec == 1, 1, 0),
    secret_ts = CASE(is_secret == 1, @timestamp, NULL),
    exec_ts = CASE(is_exec == 1, @timestamp, NULL)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.has_access = MAX(is_access),
    Esql.has_discovery = MAX(is_discovery),
    Esql.has_iam = MAX(is_iam),
    Esql.has_secret_exec = MAX(is_secret_exec),
    Esql.has_persist = MAX(is_persist),
    Esql.has_storage = MAX(is_storage),
    Esql.first_secret = MIN(secret_ts),
    Esql.first_exec = MIN(exec_ts),
    Esql.cloud_account_count = COUNT_DISTINCT(cloud.account.id),
    Esql.cloud_accounts = VALUES(cloud.account.id),
    Esql.cloud_providers = VALUES(cloud.provider),
    Esql.source_ips = VALUES(source.ip),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.identity_class = VALUES(identity_class),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
| EVAL
    Esql.stages_present = Esql.has_access + Esql.has_discovery + Esql.has_iam
        + Esql.has_secret_exec + Esql.has_persist + Esql.has_storage,
    // Tempo booster: remote execution within 60 s of a secret read (CyberStrikeAI: 29 s)
    Esql.secret_to_exec_seconds = DATE_DIFF("second", Esql.first_secret, Esql.first_exec),
    tempo = CASE(Esql.secret_to_exec_seconds >= 0 AND Esql.secret_to_exec_seconds <= 60, 1, 0)
| WHERE Esql.stages_present >= 2 AND Esql.unique_rules >= 2
| EVAL
    entity_type = "cloud_principal",
    entity_value = principal,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.risk_score = ROUND(Esql.total_risk_score * Esql.stages_present * CASE(tempo == 1, 1.5, 1.0)),
    Esql.correlation_severity = CASE(
        Esql.stages_present >= 4, "critical",
        tempo == 1, "critical",
        Esql.has_iam == 1 AND Esql.has_storage == 1, "critical",
        Esql.has_iam == 1 AND (Esql.has_access == 1 OR Esql.has_persist == 1), "high",
        Esql.cloud_account_count >= 2, "high",
        Esql.stages_present >= 3, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Cloud principal ", principal,
        " | Stages: ", TO_STRING(Esql.stages_present), "/6",
        " (access=", TO_STRING(Esql.has_access), " discovery=", TO_STRING(Esql.has_discovery),
        " iam=", TO_STRING(Esql.has_iam), " secret_exec=", TO_STRING(Esql.has_secret_exec),
        " persist=", TO_STRING(Esql.has_persist), " storage=", TO_STRING(Esql.has_storage), ")",
        " | Secret-to-exec: ", COALESCE(TO_STRING(Esql.secret_to_exec_seconds), "n/a"), " s",
        " | Accounts: ", TO_STRING(Esql.cloud_account_count),
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Keeps cloud-domain alerts, resolves the principal, and sets stage flags from technique and sub-technique ID tokens. Two or more stages fire. The six stages replace the old three-stage auth/IAM/resource split and fold in the IAM abuse chain (CORR-5C) and the storage exfiltration chain (CORR-5I).

The tempo booster and account count come from the CyberStrikeAI case: one server, 8 identities across 4 AWS accounts over 16 days; 56 DescribeInstanceAttribute calls in 141 ms; SSM SendCommand 29 seconds after a SecureString read; all 78 alerts medium or low (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). A secret read (T1555.006) followed by a cloud administration command (T1651) within a minute is the shape of an automated operator. Because the identities rotated, the principal-level chain here pairs with CORR-1C (same source, many identities) and with the Tier 7 cloud API burst rules in the [catalog](../correlation-rule-catalog.md), which run on raw CloudTrail at sub-minute scale.

Containment note: IP blocks do not stop stolen credentials. Elastic's proof of concept deactivated access keys and applied a token-issue-time deny policy; a CORR-2I fire should drive a key and session revocation recommendation, gated by the response policy ([UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)).

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count`; `Rule Type: Correlation` alerts excluded; technique IDs as exact tokens; no `rule.name LIKE`; IaC identities no longer excluded by name (their class is shown); output contract fields.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| 4+ stages, OR secret read then remote execution within 60 s, OR IAM change plus storage exposure | Critical |
| IAM change plus access or persistence, OR 2+ accounts, OR 3 stages | High |
| 2 stages | Medium |

## Notes

- **Blind Spots:**
  - Role chaining that changes the principal between stages: CORR-1C and Tier 7 multi-identity rules cover the source view.
  - Gaps in cloud audit logging (data events off for storage): the storage stage never fires.
  - The 14-day return in the CyberStrikeAI case is outside this window by design; see CORR-3B and Tier 7.
- **False Positives:**
  - IaC pipelines creating roles, attaching policies, and launching resources: their identities are workload class with expected domains; tune by raising the stage threshold for registered pipeline identities, not by excluding them.
  - Key rotation automation: secret access plus IAM change on a schedule; register the rotation identity.
  - Static website buckets made public: tune the source storage rule on bucket tags.
- **Tuning:**
  1. Stage threshold (default 2).
  2. Tempo window (default 60 s) is a hypothesis from one case.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `user.name`, `cloud.account.id`, `cloud.provider`, `source.ip`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`
- **Minimum data sources**: cloud audit logs (CloudTrail or equivalent) including storage data events, with detection rules that carry technique IDs

## Dependencies

- **Required**: `lookup-domain-map` with a `cloud` category.
- **Strongly recommended**: `lookup-identity-alias` ([identity resolution pattern](../identity-resolution-pattern.md)).

## Validation

Unvalidated design -- test before production.

1. In a test account: create an IAM role and attach an admin policy (T1098), read a secret (T1555.006), and within 30 s send a remote command to an instance (T1651). Expect critical via tempo.
2. CORR-5I path: change a bucket policy (T1098 or equivalent mapping) then bulk-read objects (T1530). Expect critical (IAM plus storage).
3. Negative: a single discovery alert must not fire.

## Elastic Comparison

Elastic ships many technique-level cloud rules (IAM key creation, policy attachment, bucket policy changes) and, after the CyberStrikeAI research, raw-CloudTrail ES|QL rules for bulk user-data reads and multi-identity caller checks. None chains control-plane stages per principal; CORR-2I does.
