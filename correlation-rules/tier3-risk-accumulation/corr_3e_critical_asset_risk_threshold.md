# Critical Asset Risk Threshold

---

## Metadata

- **Rule ID:** `CORR-3E`
- **Tier:** 3 -- Risk Accumulation (family F4; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Apply lower risk thresholds to critical and high-criticality entities: Tier 0 hosts (domain controllers, certificate authorities, key management, CI/CD runners, AI agent gateways and MCP servers) and critical identities (Tier 0 admins, break-glass accounts, privileged non-human identities). A single high-severity alert on a crown-jewel host surfaces for review. Deploy as two rules: Variant A by canonical principal, Variant B by host (the primary use).
- **Join Key(s):** `principal` (Variant A); `host.name` (Variant B)
- **Lookback:** 24 hours
- **Schedule:** Every 15 minutes
- **Latency SLO:** event to correlation alert under 15 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F4`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- 2027 rebuild: reads closed alerts at half weight; excludes correlation output; Variant A keys on canonical principal and admits privileged identities from `lookup-identity-alias` (including NHIs) instead of excluding service accounts by name; agent infrastructure added to the crown-jewel examples; business-unit and compliance-scope fields dropped from the contract; `lookup-domain-map`; technique IDs; output contract; Splunk comparison removed. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

### Variant A: Critical principals

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
    AND user.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       identity_alias = TO_LOWER(user.name)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL principal = COALESCE(canonical_user_id, identity_alias)
// Required: crown-jewel inventory, keyed on the canonical principal
| RENAME principal AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS principal
// Scope: inventoried critical identities, plus any identity the resolver marks privileged
| WHERE asset.criticality IN ("critical", "high") OR is_privileged == true
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    tier = COALESCE(asset.criticality, "high"),
    is_crit = CASE(asset.criticality == "critical", 1, 0),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3, 1
    ),
    bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    alert_risk = severity_weight * bbr_factor * CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0)
| STATS
    Esql.risk_score = SUM(alert_risk),
    Esql.alert_count = COUNT(*),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.is_critical = MAX(is_crit),
    Esql.identity_class = VALUES(identity_class),
    Esql.host_values = VALUES(host.name),
    Esql.source_ip_count = COUNT_DISTINCT(source.ip),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.rule_count = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY principal
| WHERE Esql.risk_score >= 25
| EVAL
    entity_type = "user",
    entity_value = principal,
    Esql.asset_criticality = CASE(Esql.is_critical == 1, "critical", "high"),
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.is_critical == 1 AND Esql.risk_score >= 100, "critical",
        Esql.is_critical == 1, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Critical identity risk for ", principal,
        " [", MV_CONCAT(Esql.identity_class, ","), ", ", Esql.asset_criticality, "]",
        " | Risk: ", TO_STRING(ROUND(Esql.risk_score)),
        " | ", TO_STRING(Esql.alert_count), " alerts from ", TO_STRING(Esql.rule_count), " rules",
        " across ", TO_STRING(Esql.domain_count), " domains",
        " | ", TO_STRING(Esql.source_ip_count), " source IPs",
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 100
```

### Variant B: Critical hosts

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Required: crown-jewel inventory. Without it the rule returns nothing.
| RENAME host.name AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS host.name
| WHERE asset.criticality IN ("critical", "high")
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    is_crit = CASE(asset.criticality == "critical", 1, 0),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3, 1
    ),
    bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    alert_risk = severity_weight * bbr_factor * CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0)
| STATS
    Esql.risk_score = SUM(alert_risk),
    Esql.alert_count = COUNT(*),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.is_critical = MAX(is_crit),
    Esql.asset_environment = VALUES(asset.environment),
    Esql.user_count = COUNT_DISTINCT(user.name),
    Esql.user_values = VALUES(user.name),
    Esql.source_ip_count = COUNT_DISTINCT(source.ip),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.rule_count = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY host.name
| WHERE Esql.risk_score >= 15
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.asset_criticality = CASE(Esql.is_critical == 1, "critical", "high"),
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.is_critical == 1 AND Esql.risk_score >= 75, "critical",
        Esql.is_critical == 1, "high",
        "medium"
    ),
    multi_user_flag = CASE(Esql.user_count >= 3, " [MULTI-USER]", ""),
    Esql.description = CONCAT(
        "Critical asset risk for host ", host.name, " (", Esql.asset_criticality, ")",
        " | Risk: ", TO_STRING(ROUND(Esql.risk_score)),
        " | ", TO_STRING(Esql.alert_count), " alerts from ", TO_STRING(Esql.rule_count), " rules",
        " across ", TO_STRING(Esql.domain_count), " domains",
        " | ", TO_STRING(Esql.user_count), " users, ", TO_STRING(Esql.source_ip_count), " source IPs",
        multi_user_flag,
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.risk_score DESC
| LIMIT 100
```

## Strategy

CORR-3A enriches every entity with criticality; CORR-3E starts from the crown-jewel list and applies thresholds of 25 (principals) and 15 (hosts), so one high-severity alert on a critical host is enough. Severity combines tier and score rather than score alone.

**What counts as a crown jewel in 2027.** Beyond domain controllers and certificate authorities, register the systems whose compromise hands an attacker automation: CI/CD runners, secrets managers, model gateways, and MCP servers that broker agent tool access ([prerequisites/06-agent-infrastructure.md](../../prerequisites/06-agent-infrastructure.md)). On the identity side, Variant A admits any identity the resolver marks `is_privileged`, which brings privileged NHIs and agent identities into scope without a name list ([identity-resolution-pattern.md](../identity-resolution-pattern.md)). GTIG reported attackers stealing and rotating cloud service accounts to sustain access (OBSERVED, 2026-11-16, [Google Cloud](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)); the 2026 version excluded exactly those accounts by name.

**Why closed alerts still count.** On a crown-jewel host, an alert auto-closed by a triage agent at 02:00 followed by an open one at 03:00 is a pattern a reviewer must see. Closed alerts contribute half weight and are counted in `Esql.ai_closed_count`.

### 2027 conventions applied

Closed alerts at half weight; correlation output excluded; canonical principal and `is_privileged`; rule and technique IDs; output contract.

## Severity Logic

| Variant | Condition | Severity |
|---------|-----------|----------|
| A | critical principal, risk >= 100 | Critical |
| A | critical principal, risk >= 25 | High |
| A | high-criticality or privileged principal, risk >= 25 | Medium |
| B | critical host, risk >= 75 | Critical |
| B | critical host, risk >= 15 | High |
| B | high-criticality host, risk >= 15 | Medium |

## Notes

- **Tier integration:** Entities missing from the inventory still reach CORR-3A at the standard threshold. A CORR-3E alert and a CORR-2x chain alert on the same host are merged by [cross-rule-deduplication.md](../cross-rule-deduplication.md).
- **Blind Spots:**
  - Inventory gaps are the main limitation; the rule is only as good as `lookup-critical-assets`.
  - Cloud-native crown jewels (buckets, databases, key services) without `host.name`: cover them through [CORR-1F](../tier1-entity-centric/corr_1f_multi_domain_alert_correlation_by_cloud_resource.md) or add resource keys to the inventory.
  - Shared admin accounts collapse attribution; `Esql.user_count` undercounts humans.
- **False Positives:**
  - Patching and maintenance on critical hosts: change-window lookup; keep the exception narrow (host plus window), not rule-wide.
  - Monitoring and backup identities touching critical hosts daily: set `identity_class` and tune their contributing rules, rather than excluding by name.
- **Tuning:**
  1. Thresholds 25 (A) and 15 (B). Raise B to 25 on very busy servers.
  2. Quarterly inventory review is the most important tuning action.
  3. `asset.environment` can split production and staging thresholds.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `host.name` or `user.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`, `source.ip`
- **Lookup index**: `lookup-critical-assets` keyed `entity_name`, with `asset.criticality` and optional `asset.environment`.

## Dependencies

- **Required**: `lookup-critical-assets`; `lookup-domain-map`.
- **Recommended**: `lookup-identity-alias` (Variant A, provides `is_privileged` and `identity_class`); CORR-3A for everything outside the inventory.

## Validation

Unvalidated design -- test before production.

1. Variant B: `DC01.corp.example` registered critical. One medium endpoint alert (8): no fire. One high alert (15): fires high. Five high plus one critical (100): critical.
2. Variant A: privileged NHI `svc-deploy@corp.example` with `is_privileged = true` but not in the inventory; two high cloud alerts (30): fires medium.
3. Closed-alert check: close the Variant B high alert with the `ai-triage` tag; risk becomes 7.5 and the rule no longer fires on that alert alone, but `Esql.ai_closed_count` is visible once a second alert arrives.

## Elastic Comparison

Elastic asset criticality raises entity risk scores through a multiplier (STANDARD, Elastic docs, 9.4 era, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)). It does not change the alerting threshold. If you run native scoring, CORR-3E remains the lower-threshold alerting rule; the native asset criticality store can be the source for `lookup-critical-assets` so the inventory is kept in one place.
