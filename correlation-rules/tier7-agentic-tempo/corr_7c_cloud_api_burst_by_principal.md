# Cloud API Burst and Bulk Read by Principal

---

## Metadata

- **Rule ID:** `CORR-7C`
- **Tier:** 7 -- Agentic Operator Tempo (family F7; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect one cloud principal reading sensitive configuration across many resources in minutes (Variant A: EC2 user data read for more than 20 instances in 10 minutes), or issuing a sub-minute burst of distinct read and enumeration API calls (Variant B). Base detections over cloud audit logs; their alerts feed CORR-7F, CORR-2I, and CORR-1C.
- **Join Key(s):** principal (`aws.cloudtrail.user_identity.arn`, or `user.id` for other providers), `source.ip`
- **Lookback:** 10 minutes
- **Schedule:** Every 2 minutes
- **Latency SLO:** event to correlation alert under 2 minutes
- **Priority:** P2 (P1 when the principal is human-class or the source is new)
- **Rule tags:** `Correlation Family: F7`, `Domain: Cloud` (base detection; not tagged `Rule Type: Correlation`, so Tier 1-3 correlations consume it)
- **Alert suppression:** on principal for 1 hour
- **Integration:** for example, the Elastic AWS CloudTrail integration (`logs-aws.cloudtrail-*`)
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

Humans do not read 56 instance attributes in a fraction of a second; scripts and agents do. Cloud
discovery by an agentic operator is ordinary API usage at a tempo and breadth that per-call rules
rate medium or low. This rule makes the tempo and breadth the signal, scoped to read operations
that expose secrets (user data often holds bootstrap credentials) or map the estate.

## Threat Evidence

- In an intrusion using the open-source CyberStrikeAI platform, one server used eight identities
  (five IAM users, three EC2 roles) across four AWS accounts over 16 days, made 56
  `DescribeInstanceAttribute` calls in 141 ms (about 2.5 ms each), issued an SSM `SendCommand`
  29 seconds after a SecureString read, and returned after a 14-day gap. All 78 alerts were medium
  or low; only source-IP correlation exposed it. Elastic published new ES|QL rules including
  "more than 20 instances' user data read by one principal in 10 minutes". The AI role is
  inferred from tooling and machine speed, not proven (OBSERVED, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
- Elastic recommends per-identity tempo -- distinct sensitive actions in short windows -- over
  framework fingerprints (VENDOR-CLAIM, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
- Anthropic advises watching for high-tempo activity, "hundreds of parallel actions" (OBSERVED,
  vendor-reported, 2026-09,
  [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)).

## Query

### Variant A -- bulk user-data read (adapted from the Elastic-published logic)

```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 10 MINUTES
    AND event.provider == "ec2.amazonaws.com"
    AND event.action == "DescribeInstanceAttribute"
    AND event.outcome == "success"
// Request parameters arrive serialized; match the attribute as a key=value token, not a substring
// of some other value. Verify the serialization format of your integration version.
| WHERE aws.cloudtrail.request_parameters RLIKE """.*attribute=userData[,}].*"""
| GROK aws.cloudtrail.request_parameters """instanceId=(?<instance_id>i-[0-9a-f]{8,17})"""
| EVAL principal = aws.cloudtrail.user_identity.arn,
       identity_type = aws.cloudtrail.user_identity.type
| STATS
    Esql.instance_count = COUNT_DISTINCT(instance_id),
    Esql.call_count = COUNT(*),
    Esql.accounts = VALUES(cloud.account.id),
    Esql.regions = VALUES(cloud.region),
    Esql.source_ips = VALUES(source.ip),
    Esql.source_asns = VALUES(source.as.number),
    Esql.user_agents = VALUES(user_agent.original),
    Esql.identity_types = VALUES(identity_type),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY principal
// Threshold from Elastic's published rule; still a hypothesis for your estate.
| WHERE Esql.instance_count > 20
| EVAL
    entity_type = "cloud_principal",
    entity_value = principal,
    Esql.span_seconds = DATE_DIFF("seconds", Esql.first_seen, Esql.last_seen),
    Esql.severity = CASE(Esql.span_seconds <= 5, "high", "medium")
| SORT Esql.instance_count DESC
| LIMIT 50
```

### Variant B -- sub-minute read and enumeration burst (generic, any cloud audit source)

```esql
FROM logs-aws.cloudtrail-*, logs-gcp.audit-*, logs-azure.activitylogs-*
| WHERE @timestamp > NOW() - 10 MINUTES
    AND event.outcome == "success"
// Read and enumeration verbs only. RLIKE is anchored to the whole value: AWS verbs must start the
// action name; GCP verbs follow the last dot; Azure operations end in /read or /listkeys/action.
// Note S3 GetObject data events also match; bulk object reads are in scope on purpose.
| EVAL action_lc = TO_LOWER(event.action)
| WHERE action_lc RLIKE """(describe|list|get|batchget)[a-z]+"""
    OR action_lc RLIKE """.*\.(get|list)[a-z]*"""
    OR action_lc RLIKE """.*/(read|listkeys/action)"""
| EVAL principal = COALESCE(aws.cloudtrail.user_identity.arn, user.id, user.name),
       second_bucket = DATE_TRUNC(1 second, @timestamp)
| WHERE principal IS NOT NULL
// Stage 1: per principal per second
| STATS
    sec_calls = COUNT(*),
    sec_actions = VALUES(event.action),
    sec_ips = VALUES(source.ip)
  BY principal, second_bucket, event.dataset
// Stage 2: per principal over the window
| STATS
    Esql.peak_calls_per_second = MAX(sec_calls),
    Esql.burst_seconds = COUNT(*),
    Esql.total_calls = SUM(sec_calls),
    Esql.actions = VALUES(sec_actions),
    Esql.source_ips = VALUES(sec_ips),
    Esql.first_seen = MIN(second_bucket),
    Esql.last_seen = MAX(second_bucket)
  BY principal, event.dataset
| EVAL Esql.distinct_actions = MV_COUNT(Esql.actions)
// Identity class from UC-33: tempo means something different for a workload than for a human.
| RENAME principal AS identity_alias
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| RENAME identity_alias AS principal
| EVAL identity_class = COALESCE(identity_class, "unknown")
// Hypotheses: humans rarely exceed a few calls per second across 10+ distinct read actions.
| WHERE Esql.peak_calls_per_second >= 20 AND Esql.distinct_actions >= 10
| EVAL
    entity_type = "cloud_principal",
    entity_value = principal,
    Esql.severity = CASE(
        identity_class IN ("human", "shared"), "high",
        identity_class == "unknown", "high",
        "medium"
    )
| SORT Esql.peak_calls_per_second DESC
| LIMIT 50
```

## Strategy

Variant A is narrow and high precision: one sensitive attribute, a count of distinct resources,
one principal. Variant B is broad: any principal whose read and list calls peak at 20 or more per
second across 10 or more distinct actions. Variant B relies on `identity_class` to interpret the
result -- a human-class principal bursting like an agent is the strongest case (stolen keys driven
by tooling), while a workload bursting is often normal.

Second-resolution buckets are the practical floor. Many cloud audit records carry second-level
event times, so the millisecond deltas in published analyses may not be reproducible from your
audit source; the rule does not depend on them.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Variant A, all reads within 5 seconds | High |
| Variant A otherwise | Medium |
| Variant B, human-class or unclassified principal | High |
| Variant B, service, workload, or agent principal | Medium |

## Data Requirements

- **Indices:** cloud audit logs, for example `logs-aws.cloudtrail-*`, `logs-gcp.audit-*`,
  `logs-azure.activitylogs-*` in Elastic. Data stream names vary by integration version.
- **Required fields:** `@timestamp`, `event.provider`, `event.action`, `event.outcome`,
  `aws.cloudtrail.user_identity.arn`, `aws.cloudtrail.user_identity.type`,
  `aws.cloudtrail.request_parameters`, `user.id`, `source.ip`, `source.as.number`,
  `cloud.account.id`, `cloud.region`, `user_agent.original`
- **Data events:** read-only management events must be logged. Some estates log only write events
  to save cost; that blinds both variants.
- **Retention:** at least 30 days hot or searchable, so [CORR-7F](corr_7f_dormant_source_return.md)
  can see a return after a long gap.
- **Lookup:** `lookup-identity-alias` (keyed on `identity_alias`) with `identity_class` ([UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)).

## Notes

- **Blind Spots:**
  - Operators that throttle. GTIG expects frameworks to gain stealth (PREDICTED, 2026-11-16,
    [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
  - Discovery spread across many principals, each below threshold -- see [CORR-7D](corr_7d_multi_identity_single_source.md).
  - Reads through services that do not emit per-call audit events.
- **False Positives:**
  - **Cloud security posture and inventory tools** that sweep every resource on a schedule. They
    run as known workload principals from known sources; scope them in `lookup-identity-alias`
    as `workload` with an owner. Do not exclude by name pattern.
  - **Infrastructure-as-code plans** (for example a large plan refresh) read many attributes in
    seconds. These run from CI runners; the medium severity for workload principals reflects that.
  - **Incident responders and cloud admins running scripted inventory.** Human-class principal,
    high severity -- correct to alert, and quick to close with the change record.
- **Tuning:**
  1. Variant A: `instance_count > 20` is Elastic's published starting point; Elastic describes its
     thresholds as starting points. Measure per account.
  2. Variant B: `peak_calls_per_second >= 20` and `distinct_actions >= 10` are hypotheses; baseline
     the 99.9th percentile per `identity_class`.
  3. Add other secret-bearing reads to Variant A as their own branches (for example parameter store
     and secret manager reads) rather than widening the regex.

## Response Guidance

These are base detections. Medium alerts feed correlation (CORR-1C by source IP, CORR-2I cloud
chain, CORR-7F long-gap return) and [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md).
A high alert on a human-class principal is a candidate for key deactivation through
[UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md). Elastic's
containment proof of concept deactivated access keys and applied a token-issue-time deny policy;
blocking the source IP alone does not stop stolen credentials, and role-session revocation does not
affect long-term IAM user keys (OBSERVED and VENDOR-CLAIM, 2026-11-13, Elastic above).

## Mapping

- **ATT&CK:** T1580 Cloud Infrastructure Discovery; T1552 Unsecured Credentials (secrets in user
  data); T1078.004 Valid Accounts: Cloud Accounts.
- **ATLAS / OWASP Agentic Top 10:** not applicable.

## Validation

In an isolated test account (for example with Stratus Red Team or a short script), read user data
for 25 instances in under 10 seconds with a test IAM user. Expected: Variant A fires. Run a
throttled version (one call every 30 seconds) and confirm Variant A still fires on count while
Variant B does not. Negative: run your posture tool's scheduled sweep and confirm medium severity
only.

## Related

- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [CORR-2I: Cloud Persistence Chain](../tier2-kill-chain-behavioral/corr_2i_cloud_persistence_chain.md)
- [Domain-Aware Entity Framework](../../concepts/domain-aware-entity-framework.md) -- cloud principal tempo
