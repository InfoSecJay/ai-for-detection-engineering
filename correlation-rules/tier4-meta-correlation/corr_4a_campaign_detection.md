# Campaign Detection (Shared Indicator Across Entities and Tenants)

---

## Metadata

- **Rule ID:** `CORR-4A`
- **Tier:** 4 -- Meta-Correlation (family F6 Campaign; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect campaigns where the same indicator -- file hash, destination IP, external source IP, DNS name, or URL domain -- appears in alerts involving three or more distinct entities, or in two or more cloud accounts or tenants, within 24 hours. An indicator touching one entity is an incident. The same indicator touching many users, hosts, or accounts is a campaign: lateral movement, a supply chain compromise, a commodity wave, or one operator server working several identities at once. The shared indicator is the campaign pivot.
- **Join Key(s):** `shared_ioc` (typed: `sha256:`, `dst:`, `src:`, `dns:`, `url:`), with `cloud.account.id` / `organization.id` as the tenant dimension
- **Lookback:** 24 hours
- **Schedule:** Every 30 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F6`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 3 (advanced TTP coverage). The rule is deterministic; the AI layer is downstream (campaign narrative in [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)), capped at A2.
- **Alert suppression:** per `shared_ioc` for 6 hours (Elastic rule-level alert suppression), so a 30-minute schedule over a 24-hour window does not re-fire the same campaign 48 times.
- **Latency SLO:** event to correlation alert under 30 minutes (accumulation family).
- **Absorbed:** CORR-1D (destination IP across hosts), CORR-1E (process hash across hosts), CORR-4F (cross-tenant indicator). Those rule files are deleted; their IDs are never reused.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
// Drop this catalog's own correlation output so it is not re-counted.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Generic domain map: one row per event.dataset value. No vendor names in rule logic.
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    tenant_id = COALESCE(cloud.account.id, organization.id),
    entity_type = CASE(user.name IS NOT NULL, "user", host.name IS NOT NULL, "host", "unknown"),
    entity_value = CASE(user.name IS NOT NULL, user.name, host.name IS NOT NULL, host.name, "unknown"),
    // Typed indicator candidates. Empty string when absent so CONCAT does not null the whole list.
    ioc_hash = COALESCE(CONCAT("sha256:", process.hash.sha256), ""),
    ioc_dst = CASE(
        destination.ip IS NOT NULL
            AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                               "127.0.0.0/8", "169.254.0.0/16"),
        CONCAT("dst:", TO_STRING(destination.ip)), ""),
    ioc_src = CASE(
        source.ip IS NOT NULL
            AND NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                               "127.0.0.0/8", "169.254.0.0/16"),
        CONCAT("src:", TO_STRING(source.ip)), ""),
    ioc_dns = COALESCE(CONCAT("dns:", dns.question.name), ""),
    ioc_url = COALESCE(CONCAT("url:", url.domain), ""),
    // One alert can carry several indicators; it joins every indicator group (multivalued BY key).
    shared_ioc = SPLIT(CONCAT(ioc_hash, ",", ioc_dst, ",", ioc_src, ",", ioc_dns, ",", ioc_url), ","),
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
| WHERE entity_value != "unknown" OR tenant_id IS NOT NULL
| STATS
    Esql.entity_count = COUNT_DISTINCT(entity_value),
    Esql.host_count = COUNT_DISTINCT(host.name),
    Esql.user_count = COUNT_DISTINCT(user.name),
    Esql.tenant_count = COUNT_DISTINCT(tenant_id),
    Esql.tenant_values = VALUES(tenant_id),
    Esql.alert_count = COUNT(*),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.max_severity_weight = MAX(severity_weight),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.entity_values = VALUES(entity_value),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY shared_ioc
| WHERE shared_ioc != ""
// Post-aggregation context: allowlisted benign indicators, and dated framework fingerprints.
| LOOKUP JOIN lookup-ioc-context ON shared_ioc
| WHERE ioc.allowlisted IS NULL OR ioc.allowlisted == false
| EVAL
    Esql.ioc_type = SUBSTRING(shared_ioc, 1, LOCATE(shared_ioc, ":") - 1),
    Esql.intel_active = CASE(ioc.intel_label IS NOT NULL AND ioc.expires > NOW(), 1, 0)
| WHERE Esql.entity_count >= 3 OR Esql.tenant_count >= 2
| EVAL
    entity_type = "ioc",
    entity_value = shared_ioc,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.campaign_score = ROUND(Esql.risk_score
        * CASE(Esql.entity_count >= 10, 2.0, Esql.entity_count >= 5, 1.5, 1.0)
        * CASE(Esql.tenant_count >= 3, 2.0, Esql.tenant_count >= 2, 1.5, 1.0)
        * CASE(Esql.domain_count >= 3, 1.5, Esql.domain_count >= 2, 1.25, 1.0)
        * CASE(Esql.intel_active == 1, 1.5, 1.0)
        // Hash indicators decay fastest against agents that rebuild payloads; weight them down.
        * CASE(Esql.ioc_type == "sha256", 0.75, 1.0)),
    Esql.correlation_severity = CASE(
        Esql.entity_count >= 10 OR Esql.tenant_count >= 3, "critical",
        Esql.entity_count >= 5 OR (Esql.tenant_count >= 2 AND Esql.max_severity_weight >= 15), "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Campaign indicator ", shared_ioc,
        " | ", TO_STRING(Esql.entity_count), " entities, ",
        TO_STRING(Esql.tenant_count), " tenants",
        " | ", TO_STRING(Esql.alert_count), " alerts (", TO_STRING(Esql.ai_closed_count), " closed by triage agent)",
        " | ", TO_STRING(Esql.unique_rules), " rules, ", TO_STRING(Esql.domain_count), " domains",
        " | Score: ", TO_STRING(Esql.campaign_score),
        " | Window: ", TO_STRING(Esql.first_seen), " to ", TO_STRING(Esql.last_seen)
    )
| SORT Esql.campaign_score DESC
| LIMIT 50
```

## Strategy

Each alert contributes every indicator it carries, not just the first one. The query builds a comma-delimited list of typed indicators (`sha256:`, `dst:`, `src:`, `dns:`, `url:`), splits it into a multivalued `shared_ioc`, and groups by it; ES|QL places a row in every group of a multivalued key. This removes the old COALESCE-priority blind spot where an alert with both a hash and an IP only clustered by hash.

The rule fires on either of two spreads: three or more distinct entities (the old CORR-4A, CORR-1D, and CORR-1E shapes), or two or more tenants (the old CORR-4F shape). The `src:` type is new and matters for 2027: in the CyberStrikeAI intrusion one operator server used eight identities across four AWS accounts over 16 days, all 78 resulting alerts were medium or low, and only source-IP correlation exposed it (OBSERVED, AI role inferred, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). An external source IP touching three identities, or two accounts, is that pattern.

After aggregation, `lookup-ioc-context` removes allowlisted benign indicators (CDN ranges, update services, deployment hashes) and boosts indicators that match a framework fingerprint or intel label whose expiry date has not passed. Fingerprints carry an expiry date because they vanish with the next tool release; Elastic recommends behavior detections over framework fingerprints for that reason (VENDOR-CLAIM, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).

Hash indicators are weighted down (x0.75). Agents rebuild malware until it evades static detection, so a hash shared across hosts is rarer and shorter-lived than it was (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). The hash type stays because a shared hash is still the cheapest accurate campaign signal when it does appear.

Alerts closed by a triage agent or an analyst still count, at half weight, and the output reports `Esql.ai_closed_count`. A campaign whose member alerts were each closed individually as low-value is exactly the case this rule exists for.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| entity_count >= 10 OR tenant_count >= 3 | Critical |
| entity_count >= 5 OR (tenant_count >= 2 AND any underlying alert high or critical) | High |
| entity_count >= 3 OR tenant_count >= 2 | Medium |

Campaign score multipliers: entity_count >= 10 = 2.0x, >= 5 = 1.5x; tenant_count >= 3 = 2.0x, >= 2 = 1.5x; domain_count >= 3 = 1.5x, >= 2 = 1.25x; active intel match = 1.5x; hash indicator = 0.75x.

## Notes

- **Blind Spots:**
  - **Per-victim infrastructure and polymorphism.** An operator that rotates IPs or rebuilds payloads per target produces no shared indicator. Behavior-chain rules (CORR-2A, CORR-2G) and the Tier 7 agentic tempo family in the [catalog](../correlation-rule-catalog.md) cover that case; this rule does not.
  - **Long gaps.** The CyberStrikeAI operator returned after a 14-day gap, outside a 24-hour window (OBSERVED, 2026-11-13, Elastic, above). Run a weekly-schedule variant of this query with a 30-day lookback and `Esql.entity_count >= 2` on `src:` indicators only, and budget its scan cost; or rely on the long-horizon parent clusters in [cross-rule-deduplication.md](../cross-rule-deduplication.md).
  - **Tenant ID not populated.** Alerts with neither `cloud.account.id` nor `organization.id` contribute to the entity spread but not the tenant spread.
  - **IP blocking is not containment.** A shared source IP identifies the operator; it does not revoke the stolen credentials it is using (Elastic, above). Pair any IP-based response with session and key revocation.

- **False Positives:**
  - **Common software hashes and deployment waves.** Widely deployed binaries and management-tool pushes put one hash on many hosts. Mitigation: allowlist deployment hashes in `lookup-ioc-context` from the software inventory, not by hand.
  - **CDN, SaaS, and cloud-provider IPs and domains.** Mitigation: allowlist provider ranges and registered domains in `lookup-ioc-context`; refresh from provider-published range lists.
  - **Shared security tooling across tenants.** Scanners and collectors reach the same destinations from every account. Mitigation: allowlist by indicator, scoped to the tooling, not by tenant.
  - **Corporate egress and NAT.** Many users behind one egress IP produce a `src:` indicator spanning many entities. Mitigation: the private-range filter handles internal NAT; allowlist your own public egress IPs.

- **Tuning:**
  1. **entity_count threshold** (default: 3) -- raise to 5 in large environments.
  2. **tenant_count threshold** (default: 2) -- raise to 3 where 10+ accounts share infrastructure.
  3. **lookup-ioc-context** -- the most important tuning lever. Every allowlist row needs an owner and a review date.
  4. **Indicator types** -- drop a type (for example `url:`) from the CONCAT if your telemetry populates it poorly; that is cheaper than allowlisting its noise.
  5. **Hash weight** -- if your shared-hash true-positive rate stays high after tuning, raise the 0.75 back to 1.0 and document why.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `process.hash.sha256`, `destination.ip`, `source.ip`, `dns.question.name`, `url.domain`, `cloud.account.id`, `organization.id`, `user.name`, `host.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.uuid`, `@timestamp`
- **Platform**: Elastic 9.x (LOOKUP JOIN is GA in 8.19/9.1). Triage-agent closures are identified by the `ai-triage` workflow tag, which the agent's closure workflow must write (catalog Conventions).
- **Minimum volume**: 3+ entities, or 2+ tenants, with alerts sharing the same indicator in 24 hours

## Dependencies

- **Required**: `lookup-domain-map` (`event.dataset` -> `domain_category`). Correlation output is excluded by the `Rule Type: Correlation` rule tag; triage-agent closures carry the `ai-triage` workflow tag written by the agent's closure workflow (agent registry in [Prerequisite 06](../../prerequisites/06-agent-infrastructure.md)). Schemas and conventions live in the [catalog](../correlation-rule-catalog.md).
- **Required**: `lookup-ioc-context` keyed on the typed `shared_ioc` string, with `ioc.allowlisted` (boolean), `ioc.intel_label` (keyword), `ioc.expires` (date), owner, and review date.
- **Upstream**: none. Downstream: [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) narrates the campaign from `Esql.alert_ids`.

## Validation

1. Flag a benign test binary with a test rule and run it on 5 hosts operated by different users. Expect one `sha256:` group with `Esql.entity_count >= 5`, severity high.
2. From one external test IP, generate low-severity identity or cloud alerts for 3 different test identities across 2 test cloud accounts. Expect one `src:` group with `Esql.entity_count >= 3` and `Esql.tenant_count >= 2`, severity high or critical.
3. Close two of the alerts from step 2 by the triage agent (workflow tag `ai-triage`). Expect the group to still fire, with `Esql.ai_closed_count == 2`.
4. Add the test hash to `lookup-ioc-context` with `ioc.allowlisted: true`. Expect the step 1 group to disappear.

## Elastic Comparison

Elastic ships indicator-match rules that compare single events or alerts against threat intel, entity risk scoring that accumulates risk per entity, and Attack Discovery, which groups alerts with an LLM. None of these pivots deterministically on one indicator shared across many entities or tenants with an auditable score. CORR-4A provides that pivot, and its `Esql.alert_ids` output gives Attack Discovery or UC-12 a deterministic cluster to compare against when measuring false merges.

## Changelog

Changelog: 2026-12-30 -- Absorbed CORR-1D, CORR-1E, CORR-4F. Multivalued typed indicators replace COALESCE priority; added external source IP and tenant dimensions; dated intel context; hash down-weighting; closed alerts counted with `Esql.ai_closed_count`; `kibana.alert.severity` replaces `signal.rule.severity`; generic domain lookup replaces the vendor CASE block; technique and tactic IDs replace display names; output contract fields (`Esql.rule_ids`, `Esql.technique_ids`, `Esql.alert_ids`). Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
