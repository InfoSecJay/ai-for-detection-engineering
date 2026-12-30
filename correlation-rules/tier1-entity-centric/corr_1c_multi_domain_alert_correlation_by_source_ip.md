# Multi-Domain Alert Correlation by Source IP

---

## Metadata

- **Rule ID:** `CORR-1C`
- **Tier:** 1 -- Entity-Centric Correlation (family F1; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect an external source IP that appears in alerts across two or more detection domains, or in alerts for three or more distinct identities or two or more cloud accounts, within a 4-hour window. The identity and account paths exist because the clearest 2026 agentic cloud intrusion stayed inside one domain: every alert was a cloud alert, and source IP was the only pivot that tied them together.
- **Join Key(s):** `source.ip` (external only); `source.as.number` emitted for ASN pivots
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P2
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F1`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- 2027 rebuild: added the single-domain multi-identity and multi-account paths (CyberStrikeAI evidence); ASN and identity counts emitted; reads closed alerts at half weight; excludes correlation output; `lookup-domain-map` replaces the CASE block; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND source.ip IS NOT NULL
    AND NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10")
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL domain_category = COALESCE(domain_category, "unmapped")
// In email alerts source.ip is the sending mail server, not the operator
| WHERE domain_category != "email"
// Known scanners, CDNs, and sanctioned egress (owner and expiry required in the lookup)
| LOOKUP JOIN lookup-ip-exclusions ON source.ip
| WHERE exclusion_reason IS NULL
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
    is_high_plus = CASE(kibana.alert.severity IN ("critical", "high"), 1, 0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.high_count = SUM(is_high_plus),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.identity_count = COUNT_DISTINCT(user.name),
    Esql.identities = VALUES(user.name),
    Esql.cloud_account_count = COUNT_DISTINCT(cloud.account.id),
    Esql.cloud_accounts = VALUES(cloud.account.id),
    Esql.asn = VALUES(source.as.number),
    Esql.as_org = VALUES(source.as.organization.name),
    Esql.hosts = VALUES(host.name),
    Esql.destination_ports = VALUES(destination.port),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY source.ip
| WHERE Esql.unique_rules >= 2
    AND (
        Esql.domain_count >= 2
        // Single-domain paths: one source driving many identities or accounts
        OR Esql.identity_count >= 3
        OR Esql.cloud_account_count >= 2
    )
| EVAL
    entity_type = "source_ip",
    entity_value = TO_STRING(source.ip),
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.total_risk_score = ROUND(Esql.total_risk_score),
    Esql.correlation_severity = CASE(
        Esql.total_risk_score >= 100 OR Esql.domain_count >= 4, "critical",
        Esql.identity_count >= 3 AND Esql.cloud_account_count >= 2, "critical",
        Esql.total_risk_score >= 50 OR Esql.domain_count >= 3 OR Esql.identity_count >= 3, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "External IP ", TO_STRING(source.ip),
        " | Risk: ", TO_STRING(Esql.total_risk_score),
        " | ", TO_STRING(Esql.unique_rules), " rules across ", TO_STRING(Esql.domain_count), " domains",
        " | ", TO_STRING(Esql.identity_count), " identities",
        " | ", TO_STRING(Esql.cloud_account_count), " cloud accounts",
        " | ", TO_STRING(Esql.alert_count), " alerts (",
        TO_STRING(Esql.ai_closed_count), " closed by triage agent)"
    )
| SORT Esql.total_risk_score DESC
| LIMIT 50
```

## Strategy

Filters to external source IPs (RFC 1918, loopback, link-local, and carrier-grade NAT removed) and excludes email-domain alerts, where `source.ip` is the sending mail server. Known scanners, CDN ranges, and sanctioned egress points are removed through `lookup-ip-exclusions`, which must record an owner and an expiry for every entry.

The 2026 version required two domains. That would have missed the case that most clearly shows why this rule matters. In the CyberStrikeAI intrusion analyzed by Elastic Security Labs, one server used 8 identities (5 IAM users, 3 EC2 roles) across 4 AWS accounts over 16 days; it made 56 DescribeInstanceAttribute calls in 141 ms; all 78 resulting alerts were medium or low severity, and only source-IP correlation exposed the intrusion (OBSERVED, AI role inferred from tooling and machine-speed timing, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). Every one of those alerts was a cloud alert. The rule now also fires when one source drives three or more identities or two or more cloud accounts, regardless of domain count.

Two related patterns are deliberately not here:

- **The long-gap return.** The same operator came back after 14 days, outside any fixed window. The adaptive dormant-return rule for a previously alerted source lives in Tier 7 (agentic operator tempo) in the [catalog](../correlation-rule-catalog.md); CORR-1C's 4-hour window does not pretend to cover it.
- **Framework fingerprints.** Public content now includes a higher-order rule that flags a source IP which tripped an agentic-framework rule and later appears in any other alert (OBSERVED in the public rule corpus, snapshot 2026-12-30; Elastic research on five frameworks, VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). Fingerprints decay with each framework release, so treat that rule as a short-lived booster with an expiry date, not as the foundation.

**IP blocking is not containment for this pattern.** Stolen credentials keep working from the next IP; Elastic's own lesson from the case is that IP blocks must be paired with key deactivation and session revocation. A CORR-1C alert should feed a response recommendation that names the identities in `Esql.identities`, not just the address.

### 2027 conventions applied

- **Closed alerts count** at half weight; `Esql.ai_closed_count` exposes agent closures. In the CyberStrikeAI case every alert was low or medium, exactly the class an auto-closing triage agent would remove.
- **No self-counting**: `Rule Type: Correlation` alerts excluded.
- **IDs, not names**: tactic IDs and rule IDs for diversity.
- **Output contract**: `entity_type = "source_ip"`, `entity_value`, rule IDs, technique IDs, first and last seen, capped alert IDs.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| risk >= 100, OR 4+ domains, OR 3+ identities across 2+ cloud accounts | Critical |
| risk >= 50, OR 3+ domains, OR 3+ identities | High |
| Everything else crossing threshold | Medium |

The identity and account thresholds are hypotheses derived from one published case; no tuned public thresholds exist for machine-speed windows.

## Notes

- **Blind Spots:**
  - Operators rotating IPs per action or per identity; pivot on `Esql.asn` and run an ASN-keyed variant (`BY source.as.number`) when residential proxy or cloud egress rotation is suspected.
  - CDN and shared egress mask the true source.
  - Cloud alerts that log an AWS service principal instead of the caller IP.
  - Long-gap returns (Tier 7) and slow accumulation (CORR-3B).
- **False Positives:**
  - Authorized external scanners and attack-surface monitoring: exclusion entries with an owner and expiry.
  - Corporate egress or VPN concentrators that appear as an external IP for many identities: list them in `lookup-ip-exclusions` with reason `corporate_egress`, or the identity path fires on every busy morning.
  - CI/CD runners on public cloud IPs calling cloud APIs as several deployment roles: register their egress, and route the roles to CORR-1H.
- **Tuning:**
  1. `identity_count >= 3` and `cloud_account_count >= 2`; raise for environments with heavy multi-account automation from shared egress.
  2. Add an ASN variant for rotation-heavy threats.
  3. Keep the exclusion list short and expiring; stale exclusions are a blind spot.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `source.ip`, `source.as.number`, `source.as.organization.name`, `user.name`, `cloud.account.id`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`, `host.name`, `destination.port`
- **Minimum volume**: 2+ rules for the same external IP in 4h, plus 2+ domains or 3+ identities or 2+ cloud accounts
- **Telemetry note**: cloud audit logs (CloudTrail and equivalents) must populate `source.ip` and `source.as.*` via GeoIP and ASN enrichment at ingest.

## Dependencies

- **Required**: `lookup-domain-map`.
- **Recommended**: `lookup-ip-exclusions` (`source.ip` -> `exclusion_reason`, `owner`, `expires`). Remove the join and its WHERE if absent.
- **Related**: Tier 7 dormant-return and multi-identity-from-one-source rules; CORR-2I for the cloud chain on a single principal.

## Validation

Unvalidated design -- test before production.

1. Cloud single-domain case: from one test IP, call an identity-discovery API with three different test IAM users in two test accounts so that cloud rules fire for each identity. Expect a CORR-1C alert with `Esql.identity_count = 3`, `Esql.cloud_account_count = 2`, `Esql.domain_count = 1`, severity critical.
2. Classic cross-domain case: external scan (firewall), credential stuffing (identity), web exploit attempt (WAF or proxy) from one IP. Expect `Esql.domain_count >= 3`.
3. Negative: a corporate egress IP listed in `lookup-ip-exclusions` with many identities must not fire.

## Elastic Comparison

No Elastic built-in rule aggregates an external IP across domains and identities. Elastic's CyberStrikeAI research added ES|QL rules on raw CloudTrail (more than 20 instances' user data read by one principal in 10 minutes; 3 or more non-role identities calling GetCallerIdentity from one IP or ASN in 10 minutes); those are raw-event rules that feed this alert-level correlation, and the alert-level versions of them belong to Tier 7.
