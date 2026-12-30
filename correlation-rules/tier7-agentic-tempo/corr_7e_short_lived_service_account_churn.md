# Short-Lived Service Account Churn (Burn and Rotate)

---

## Metadata

- **Rule ID:** `CORR-7E`
- **Tier:** 7 -- Agentic Operator Tempo (family F7; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a principal that repeatedly creates cloud service accounts, IAM users, or access keys and deletes them again within hours. Burn-and-rotate identities keep any single credential's life short enough to escape key-age and dormant-account controls, and are associated with LLMjacking.
- **Join Key(s):** creator principal (`user.name` / `user.id`), `cloud.account.id`
- **Lookback:** 7 days
- **Schedule:** Every 1 hour
- **Latency SLO:** event to correlation alert under 1 hour
- **Priority:** P2 (P1 with escalators)
- **Rule tags:** `Correlation Family: F7`, `Domain: Cloud`, `Domain: Identity` (base detection over audit logs)
- **Alert suppression:** on creator principal for 24 hours
- **Integration:** for example, Elastic AWS CloudTrail, GCP audit, and Entra ID audit integrations
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

Most identity controls assume a credential lives long enough to be noticed: key-age policies,
dormant-account reviews (see [CORR-6D](../tier6-novelty-anomaly/corr_6d_dormant_account_activation.md)),
and owner attestation. An identity created, used, and deleted inside a day defeats all three. This
rule measures each created identity's lifetime and alerts on the creator that keeps producing
short-lived ones.

## Threat Evidence

- GTIG reported "burn and rotate" short-lived service accounts alongside LLMjacking (single-day
  fraud above $100k, worst case $1M) and recommended hunting short-lived service accounts and
  setting billing and GPU anomaly alerts (OBSERVED, 2026-11-16,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
- Anthropic's September 2026 report states that AI API keys are production credentials and that
  one actor attacked about 30 AI vendors in about 4 days through evaluation sandboxes to steal API
  keys (OBSERVED, vendor-reported, 2026-09,
  [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)).

## Query

```esql
FROM logs-aws.cloudtrail-*, logs-gcp.audit-*, logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 7 DAYS
    AND event.outcome == "success"
// Exact action names; verify against your integration version (Entra activity names especially).
    AND event.action IN (
        "CreateUser", "DeleteUser", "CreateAccessKey", "DeleteAccessKey",
        "google.iam.admin.v1.CreateServiceAccount", "google.iam.admin.v1.DeleteServiceAccount",
        "google.iam.admin.v1.CreateServiceAccountKey", "google.iam.admin.v1.DeleteServiceAccountKey",
        "Add service principal", "Remove service principal",
        "Add service principal credentials", "Remove service principal credentials"
    )
| EVAL
    op = CASE(
        event.action IN ("CreateUser", "CreateAccessKey",
            "google.iam.admin.v1.CreateServiceAccount", "google.iam.admin.v1.CreateServiceAccountKey",
            "Add service principal", "Add service principal credentials"), "create",
        "delete"),
    obj_kind = CASE(
        event.action IN ("CreateAccessKey", "DeleteAccessKey",
            "google.iam.admin.v1.CreateServiceAccountKey", "google.iam.admin.v1.DeleteServiceAccountKey",
            "Add service principal credentials", "Remove service principal credentials"), "credential",
        "identity"),
    // The created or deleted object. Normalize it at ingest: most integrations bury it in request
    // parameters or target resources. See Data Requirements.
    target = COALESCE(user.target.id, user.target.name),
    create_ts = CASE(op == "create", @timestamp, NULL),
    delete_ts = CASE(op == "delete", @timestamp, NULL),
    creator = CASE(op == "create", COALESCE(user.id, user.name), NULL),
    create_ip = CASE(op == "create", source.ip, NULL),
    deleter = CASE(op == "delete", COALESCE(user.id, user.name), NULL)
| WHERE target IS NOT NULL AND target != ""
// Stage 1: lifecycle per created object
| STATS
    created_at = MIN(create_ts),
    deleted_at = MAX(delete_ts),
    creators = VALUES(creator),
    create_ips = VALUES(create_ip),
    deleters = VALUES(deleter)
  BY target, obj_kind, cloud.account.id
| WHERE created_at IS NOT NULL AND deleted_at IS NOT NULL AND deleted_at > created_at
| EVAL lifetime_minutes = DATE_DIFF("minutes", created_at, deleted_at)
// Hypothesis: a production identity or key living under 24 hours is unusual.
| WHERE lifetime_minutes <= 1440
// Stage 2: per creator (a multivalue creators field groups once per value)
| STATS
    Esql.short_lived_count = COUNT(*),
    Esql.targets = VALUES(target),
    Esql.kinds = VALUES(obj_kind),
    Esql.median_lifetime_minutes = MEDIAN(lifetime_minutes),
    Esql.min_lifetime_minutes = MIN(lifetime_minutes),
    Esql.accounts = VALUES(cloud.account.id),
    Esql.create_ips = VALUES(create_ips),
    Esql.first_seen = MIN(created_at),
    Esql.last_seen = MAX(deleted_at)
  BY creators
| RENAME creators AS identity_alias
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| RENAME identity_alias AS creator
| EVAL identity_class = COALESCE(identity_class, "unknown")
| WHERE Esql.short_lived_count >= 2
| EVAL
    entity_type = "cloud_principal",
    entity_value = creator,
    Esql.targets = MV_SLICE(Esql.targets, 0, 19),
    Esql.severity = CASE(
        Esql.short_lived_count >= 5 AND identity_class IN ("human", "unknown"), "high",
        MV_COUNT(Esql.accounts) >= 2, "high",
        Esql.median_lifetime_minutes <= 60, "high",
        "medium"
    )
| SORT Esql.short_lived_count DESC
| LIMIT 50
```

## Strategy

Stage 1 pairs each create with its delete per object and computes the lifetime; stage 2 counts
short-lived objects per creator. Objects created before the lookback and deleted inside it are
ignored (no `created_at`), and objects still alive are ignored (no `deleted_at`) -- the rule is
about churn, not creation volume. A creator with two or more short-lived identities or keys in a
week alerts; median lifetime under an hour, several accounts, or a human-class creator producing
many raises severity.

The rule is deliberately the creator view. The short-lived identities themselves are what the
operator uses; correlate their activity (for example model invocation in [CORR-8D](../tier8-agent-plane/corr_8d_ai_credential_theft_to_model_abuse.md))
by pivoting on `Esql.targets`.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| 5+ short-lived objects by a human-class or unclassified creator | High |
| Short-lived objects in 2+ accounts | High |
| Median lifetime 60 minutes or less | High |
| 2+ short-lived objects otherwise | Medium |

## Data Requirements

- **Indices:** cloud audit and directory audit logs, for example `logs-aws.cloudtrail-*`,
  `logs-gcp.audit-*`, `logs-azure.auditlogs-*` in Elastic.
- **Required fields:** `event.action`, `event.outcome`, `user.id`, `user.name`, `source.ip`,
  `cloud.account.id`, and a normalized target: `user.target.id` or `user.target.name`.
- **Normalization prerequisite:** the created object's name must land in a stable field. For
  example, in Elastic, an ingest pipeline step that extracts the user name or service account email
  from request parameters (AWS), the resource name (GCP), or target resources (Entra) into
  `user.target.name`. Without it, the rule silently returns nothing. Test that a create and a delete
  of the same object produce the same `target` value.
- **Retention:** 7 days hot for the query; 30 days for investigation.
- **Lookup:** `lookup-identity-alias` (keyed on `identity_alias`) with `identity_class` ([UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)).

## Notes

- **Blind Spots:**
  - Identities that are created and never deleted (abandoned). Cover with NHI inventory hygiene in
    UC-33 and with [CORR-1H](../tier1-entity-centric/corr_1h_service_account_anomaly_correlation.md).
  - Churn spread across many creators.
  - Short-lived credentials issued by design (role sessions, workload identity federation tokens)
    are not create/delete events and are out of scope.
- **False Positives:**
  - **Integration-test pipelines** that create and destroy test users or service accounts on every
    run. These run as known workload principals; classify them in `lookup-identity-alias` and
    expect medium severity. Prefer moving such tests to a dedicated sandbox account and scoping the
    rule to production accounts.
  - **Key rotation automation** that creates a new key and deletes the old one. The old key was not
    created inside the window, so it does not pair -- unless rotation runs more than daily.
  - **SCIM deprovisioning of contractors** with very short engagements. Rare; human creators, low count.
- **Tuning:**
  1. `lifetime_minutes <= 1440` and `short_lived_count >= 2` are hypotheses. Measure the lifetime
     distribution for production accounts over 30 days and set the bound below its first percentile.
  2. Split by `obj_kind` if access-key churn is common in your estate but identity churn is not.

## Response Guidance

Medium alerts feed correlation and the NHI review in UC-33. High alerts go to a human with a
pre-built pivot: what did each short-lived identity do while it existed (model invocations, data
reads, compute launches)? Disabling the creator principal is a production change that can break
pipelines; route it through [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md).
Billing and GPU anomaly alerts, which GTIG recommends, are a useful corroborator to ingest as alerts.

## Mapping

- **ATT&CK:** T1136.003 Create Account: Cloud Account; T1098.001 Account Manipulation: Additional
  Cloud Credentials; T1078.004 Valid Accounts: Cloud Accounts; T1496 Resource Hijacking when the
  identities are used for compute or model abuse.
- **ATLAS:** Cost Harvesting (AML.T0034) when the identities drive model usage -- verify the ID
  against the ATLAS release you use; ATLAS counts and versions conflict across sources.
- **OWASP Agentic Top 10:** ASI03 Identity and Privilege Abuse when the identities are agent credentials.

## Validation

In a sandbox account, create and delete three IAM users (or GCP service accounts) within an hour
from one test principal. Expected: one alert, high (median lifetime under 60 minutes). Negative:
rotate one access key once and confirm no alert.

## Related

- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [CORR-8D: AI Credential Theft to Model Abuse](../tier8-agent-plane/corr_8d_ai_credential_theft_to_model_abuse.md)
- [CORR-6D: Dormant Account Activation](../tier6-novelty-anomaly/corr_6d_dormant_account_activation.md)
