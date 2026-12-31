# Multiple Identities From a Single Source

---

## Metadata

- **Rule ID:** `CORR-7D`
- **Tier:** 7 -- Agentic Operator Tempo (family F7; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect three or more non-role identities checking who they are (`GetCallerIdentity`) or authenticating successfully from one source IP or one ASN within 10 minutes. An operator holding a bag of stolen credentials tests them from one machine; legitimate users rarely share a source with several unrelated long-term identities.
- **Join Key(s):** `source.ip`; `source.as.number` (ASN variant)
- **Lookback:** 10 minutes
- **Schedule:** Every 5 minutes
- **Latency SLO:** event to correlation alert under 5 minutes
- **Priority:** P1
- **Rule tags:** `Correlation Family: F7`, `Domain: Identity` (base detection; consumed by CORR-1C and CORR-7F)
- **Alert suppression:** on `source.ip` for 1 hour
- **Integration:** for example, Elastic AWS CloudTrail and identity provider sign-in integrations
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

A credential-validation sweep is the first thing an operator does with harvested keys, and the
identity-introspection call is the cheapest way to do it. One call is noise; several distinct
long-term identities from one source in minutes is a pattern few legitimate workflows produce.
Variant B generalizes the idea from one cloud API to any identity source with successful
authentication events.

## Threat Evidence

- In the CyberStrikeAI intrusion, three `GetCallerIdentity` calls hit three accounts in the same
  second; the operator used eight identities (five IAM users, three EC2 roles) across four
  accounts. Elastic published an ES|QL rule for three or more non-role identities calling
  `GetCallerIdentity` from the same IP or ASN in 10 minutes, and noted that only source-IP
  correlation exposed the intrusion (OBSERVED, AI role inferred, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
- Anthropic reported an actor that obtained more than 2,100 Azure AD token sets across 40+
  tenants in about 34 hours (OBSERVED, vendor-reported, 2026-09,
  [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)) -- the same
  many-identities pattern at the identity provider.

## Query

### Variant A -- identity introspection (AWS, from the Elastic-published logic)

```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 10 MINUTES
    AND event.provider == "sts.amazonaws.com"
    AND event.action == "GetCallerIdentity"
// Non-role identities: long-term users. Assumed roles from one NAT are normal.
    AND aws.cloudtrail.user_identity.type IN ("IAMUser", "Root")
    AND source.ip IS NOT NULL
// Sanctioned egress (CI runners, NAT gateways, VPN concentrators) with owner and expiry.
| LOOKUP JOIN lookup-ip-exclusions ON source.ip
| WHERE exclusion_reason IS NULL
| STATS
    Esql.identity_count = COUNT_DISTINCT(aws.cloudtrail.user_identity.arn),
    Esql.identities = VALUES(aws.cloudtrail.user_identity.arn),
    Esql.account_count = COUNT_DISTINCT(cloud.account.id),
    Esql.accounts = VALUES(cloud.account.id),
    Esql.user_agents = VALUES(user_agent.original),
    Esql.call_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY source.ip, source.as.number
| WHERE Esql.identity_count >= 3
| EVAL
    entity_type = "source_ip",
    entity_value = TO_STRING(source.ip),
    Esql.span_seconds = DATE_DIFF("seconds", Esql.first_seen, Esql.last_seen),
    Esql.severity = CASE(
        Esql.account_count >= 2, "high",
        Esql.span_seconds <= 5, "high",
        "medium"
    )
| SORT Esql.identity_count DESC
| LIMIT 50
```

ASN sub-variant: replace `BY source.ip, source.as.number` with `BY source.as.number`, add
`Esql.ip_count = COUNT_DISTINCT(source.ip)`, and require `Esql.identity_count >= 4 AND
Esql.ip_count >= 2`. Operators rotate IPs inside one hosting provider; the ASN view catches that,
at higher FP cost on large shared clouds -- restrict it to ASNs not in your sanctioned-egress list.

### Variant B -- generalized across identity sources

```esql
FROM logs-*
| WHERE @timestamp > NOW() - 10 MINUTES
    AND event.category == "authentication"
    AND event.outcome == "success"
    AND source.ip IS NOT NULL
// Keep only external sources; internal sources belong to CORR-1C and CORR-2C.
    AND NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| LOOKUP JOIN lookup-ip-exclusions ON source.ip
| WHERE exclusion_reason IS NULL
| EVAL identity_alias = TO_LOWER(COALESCE(user.email, user.name))
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL identity_key = COALESCE(canonical_user_id, identity_alias),
       identity_class = COALESCE(identity_class, "unknown")
// Non-role identities: people, shared accounts, and long-term service credentials.
// Workloads and agents authenticating from a shared egress are expected.
| WHERE identity_class IN ("human", "shared", "service", "unknown")
| STATS
    Esql.identity_count = COUNT_DISTINCT(identity_key),
    Esql.identities = VALUES(identity_key),
    Esql.classes = VALUES(identity_class),
    Esql.datasets = VALUES(event.dataset),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY source.ip, source.as.number
| WHERE Esql.identity_count >= 3
| EVAL
    entity_type = "source_ip",
    entity_value = TO_STRING(source.ip),
    Esql.identities = MV_SLICE(Esql.identities, 0, 19),
    Esql.severity = CASE(MV_COUNT(Esql.datasets) >= 2, "high", "medium")
| SORT Esql.identity_count DESC
| LIMIT 50
```

## Strategy

Both variants count distinct identities per external source. Variant A uses the introspection call
because it is what tooling calls first and it carries little legitimate volume from long-term user
keys. Variant B uses successful authentication across every identity source mapped to the ECS
`authentication` category, resolved to canonical identities so `jsmith` and `jsmith@corp.example`
count once. Several identities appearing from one source across two identity systems (for example
the IdP and a cloud console) raises severity.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Variant A, identities span 2+ accounts, or all calls within 5 seconds | High |
| Variant A otherwise | Medium |
| Variant B, identities seen in 2+ identity sources | High |
| Variant B otherwise | Medium |

## Data Requirements

- **Indices:** cloud audit (`logs-aws.cloudtrail-*`), IdP sign-in logs, and any source mapped to
  `event.category: authentication`.
- **Required fields:** `source.ip`, `source.as.number` (GeoIP/ASN enrichment at ingest),
  `aws.cloudtrail.user_identity.type`, `aws.cloudtrail.user_identity.arn`, `cloud.account.id`,
  `user.name`, `user.email`, `event.dataset`, `event.outcome`, `user_agent.original`
- **Lookups:** `lookup-ip-exclusions` (keyed on `source.ip`, field `exclusion_reason`, with owner
  and expiry); `lookup-identity-alias` keyed on `identity_alias` with `canonical_user_id` and
  `identity_class` ([UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)).

## Notes

- **Blind Spots:**
  - Operators that use one identity per source IP (residential proxies). Pivot instead on shared
    user agent or on the account set in [CORR-7F](corr_7f_dormant_source_return.md).
  - Assumed-role activity is excluded from Variant A by design; role chaining from a stolen user
    key appears as the user key's `GetCallerIdentity`, which is still counted.
  - IPv6 privacy addresses spread one machine across many IPs; use the ASN variant.
- **False Positives:**
  - **Shared corporate egress** (NAT, VPN, secure web gateway). Many humans share one IP. The
    internal-range filter does not help once traffic egresses; list your egress ranges in
    `lookup-ip-exclusions`. This is the dominant FP for Variant B.
  - **CI runners and deployment tooling** that test several long-term keys (a bad practice in
    itself -- a finding for the IAM team).
  - **Credential rotation scripts** validating new keys for several users. Schedule-bound and
    owner-known; add the runner IP with an expiry.
- **Tuning:**
  1. `identity_count >= 3` is Elastic's published starting point (hypothesis for your estate).
  2. Window 10 minutes; extend to 60 minutes for low-volume environments with good egress hygiene.
  3. If Variant B is noisy, restrict it to authentication events with `identity_class` in
     ("service", "unknown") first -- long-term service credentials from a new source are the
     highest-value subset.

## Response Guidance

High alerts are strong evidence that a credential set is in an operator's hands. Response is per
identity, not per IP: deactivate keys, revoke sessions, and force re-authentication for every
identity in `Esql.identities`, through [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
for anything automated. Blocking the IP alone does not stop stolen credentials; Entra tokens can
live 60-90 minutes without continuous access evaluation, and AWS role-session revocation does not
affect long-term keys (VENDOR-CLAIM, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
Medium alerts feed CORR-1C and [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md).

## Mapping

- **ATT&CK:** T1078.004 Valid Accounts: Cloud Accounts; T1033 System Owner/User Discovery;
  T1087.004 Account Discovery: Cloud Account.
- **OWASP Agentic Top 10:** ASI03 Identity and Privilege Abuse applies only when the identities are
  agent credentials.

## Validation

In a test account, call `GetCallerIdentity` with three test IAM user keys from one host within a
minute. Expected: Variant A fires, high if two accounts are involved. Negative: call it with three
assumed-role sessions from one host; expect no alert.

## Related

- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [CORR-1C: Multi-Domain Alert Correlation by Source IP](../tier1-entity-centric/corr_1c_multi_domain_alert_correlation_by_source_ip.md)
- [CORR-1H: Service Account Anomaly Correlation](../tier1-entity-centric/corr_1h_service_account_anomaly_correlation.md)
