# New Source Country Alert Cluster

---

## Metadata

- **Rule ID:** `CORR-6B`
- **Tier:** 6 -- Novelty and Anomaly Detection (family F5 Novelty; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a resolved identity producing alerts from a source country outside its baseline, excluding known cloud egress and corporate VPN networks, and flag impossible-travel spread (two or more countries in a short span) as a booster. Any alert type with source geolocation counts, not only authentication alerts. This is the single surviving geography rule; it runs at P3 because geography is a weak and increasingly noisy signal, and is intended as risk input and triage context rather than a page.
- **Join Key(s):** `canonical_user_id` (identity resolution; falls back to `user.name`), with `source.geo.country_iso_code`
- **Lookback:** 24 hours
- **Schedule:** Every 30 minutes
- **Priority:** P3
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F5`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 3 (novelty over a maintained baseline). Deterministic. AI layer: triage context only ([UC-11](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)).
- **Alert suppression:** per `canonical_user_id` for 24 hours.
- **Latency SLO:** event to correlation alert under 30 minutes.
- **Absorbed:** CORR-5J (SaaS impossible travel). Its multi-country span logic is the booster here; the rule file is deleted and the ID is never reused.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
    AND user.name IS NOT NULL
    AND source.geo.country_iso_code IS NOT NULL
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Drop known cloud egress, corporate VPN, and secure web gateway networks by ASN.
| LOOKUP JOIN lookup-egress-asn ON source.as.number
| WHERE egress.kind IS NULL
// Identity resolution replaces the old service-account name-prefix exclusions.
| EVAL identity_alias = TO_LOWER(user.name)
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    identity_key = COALESCE(canonical_user_id, user.name),
    // One baseline row per identity-country pair: single-field join, no multivalued IN.
    geo_key = CONCAT(identity_key, "|", source.geo.country_iso_code)
| LOOKUP JOIN lookup-geo-baselines ON geo_key
| EVAL
    // New = no history row, or first seen inside the 24-hour lookback (TF-08 catches up within minutes).
    country_is_new = geo.first_seen IS NULL OR geo.first_seen >= NOW() - 24 HOURS,
    is_new_country = CASE(country_is_new, 1, 0),
    new_country = CASE(country_is_new, source.geo.country_iso_code, NULL),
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
    Esql.new_country_alerts = SUM(is_new_country),
    Esql.new_countries = VALUES(new_country),
    Esql.new_country_count = COUNT_DISTINCT(new_country),
    Esql.country_count = COUNT_DISTINCT(source.geo.country_iso_code),
    Esql.countries = VALUES(source.geo.country_iso_code),
    Esql.span_minutes = DATE_DIFF("minute", MIN(@timestamp), MAX(@timestamp)),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.max_severity = MAX(severity_weight),
    Esql.identity_class = VALUES(identity_class),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.source_ips = VALUES(source.ip),
    Esql.source_asns = VALUES(source.as.number),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY identity_key
| WHERE Esql.new_country_alerts >= 1
| EVAL
    entity_type = "user",
    entity_value = identity_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    // Absorbed CORR-5J: two or more countries inside two hours.
    Esql.impossible_travel = CASE(Esql.country_count >= 2 AND Esql.span_minutes <= 120, 1, 0),
    Esql.correlation_severity = CASE(
        Esql.max_severity >= 15 AND Esql.impossible_travel == 1, "high",
        Esql.max_severity >= 15, "medium",
        Esql.impossible_travel == 1 OR Esql.new_country_count >= 2, "medium",
        "low"
    ),
    Esql.description = CONCAT(
        "Identity ", identity_key,
        " | ", TO_STRING(Esql.new_country_alerts), " alerts from new countries: ",
        COALESCE(MV_CONCAT(Esql.new_countries, ","), ""),
        " | Countries in window: ", TO_STRING(Esql.country_count),
        " over ", TO_STRING(Esql.span_minutes), " min",
        " | Impossible travel: ", TO_STRING(Esql.impossible_travel),
        " | Risk: ", TO_STRING(Esql.risk_score)
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Three changes make the surviving geography rule usable in 2027:

1. **Egress networks are removed before anything else.** Corporate VPN, secure web gateway, and cloud provider egress make geography meaningless for a large share of traffic. `lookup-egress-asn` drops them by autonomous system number, which is more stable than IP ranges.
2. **Identity resolution replaces name-prefix exclusions.** The old rule excluded `svc-*`, `sa-*`, `*$`, and similar names, which is exclusion-by-exception and blinds the rule to non-human identities. Now every identity class is in scope; `Esql.identity_class` tells triage whether a workload credential is being used from a new country, which for a non-human identity is a stronger signal than for a traveling human.
3. **One baseline row per identity-country pair.** The old multivalued `IN (expected_countries)` comparison was unreliable ES|QL; a single-field LOOKUP JOIN on `geo_key` is portable to 9.1.

Impossible travel from the old CORR-5J is a booster rather than a separate rule. Identity providers and Elastic prebuilt content already ship impossible-travel detection, and on its own it is noisy under VPN and cloud egress; it adds value only alongside a new country and a meaningful underlying alert.

The rule is held at P3 deliberately. Geography does not help against an operator using a cloud server in your own country, and one 2026 intrusion ran from a single server for 16 days across four cloud accounts (OBSERVED, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). The shared-source pivot in CORR-4A catches that case; this rule does not.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| New country plus impossible travel plus a high or critical underlying alert | High |
| New country plus a high or critical underlying alert | Medium |
| New country plus impossible travel, or 2+ new countries | Medium |
| One new country, lower-severity alerts | Low |

## Notes

- **Blind Spots:**
  - **In-country infrastructure.** Attackers using residential proxies or cloud regions in the user's own country produce no new country.
  - **No geolocation on the alert.** Endpoint and many cloud alerts carry no source geography.
  - **Baseline gaps.** Identities missing from the baseline show every country as new. Hold them back or seed them from 30 days of authentication data before enabling.

- **False Positives:**
  - **Travel.** Mitigation: refresh the baseline from authentication logs weekly; add a travel-calendar exception where one exists.
  - **New egress infrastructure.** A new VPN concentrator or gateway region. Mitigation: add the ASN to `lookup-egress-asn` as part of the network change.
  - **Cloud-hosted desktops.** Mitigation: list their ASNs as egress.

- **Tuning:**
  1. **lookup-egress-asn** -- the main tuning lever; each row needs an owner and a review date.
  2. **Impossible travel span** (default: 120 minutes).
  3. **Severity floor** -- if the rule only feeds risk scoring, set every tier to low and let CORR-3A accumulate it.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `user.name`, `source.geo.country_iso_code`, `source.as.number`, `source.ip`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`, `@timestamp`
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1); GeoIP and ASN enrichment at ingest
- **Minimum volume**: baseline built from 30+ days of authentication data

## Dependencies

- **Required**: no catalog lookup beyond those below. Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag ([catalog](../correlation-rule-catalog.md) Conventions).
- **Required**: `lookup-egress-asn` keyed on `source.as.number`, with `egress.kind` (`vpn`, `gateway`, `cloud`, `vdi`).
- **Required**: `lookup-geo-baselines` restructured to one row per identity-country pair: `geo_key` (`<canonical_user_id>|<ISO country>`) and `geo.first_seen`. Built by transform [TF-08](../../transforms/tf-08-geo-baselines.md) from successful sign-ins.
- **Required**: `lookup-identity-alias` keyed on `identity_alias` (see [identity-resolution-pattern.md](../identity-resolution-pattern.md), [UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)).

## Validation

1. For test user `jsmith@corp.example` with a baseline of one country, generate a high-severity identity alert from a source in a second country through a non-egress ASN. Expect severity medium.
2. Within 30 minutes, generate another alert from a third country. Expect `Esql.impossible_travel == 1`, severity high.
3. Generate an alert from a new country through an ASN listed in `lookup-egress-asn`. Expect no row.

## Elastic Comparison

Elastic ships impossible-travel and rare-location detections (rule and ML based), and identity providers ship their own. CORR-6B is the deterministic, egress-aware, identity-resolved variant that works across all alert types with geography, at low priority, as context and risk input.

## Changelog

Changelog: 2026-12-30 -- Absorbed CORR-5J as the impossible-travel booster; egress ASN exclusion added; service-account name-prefix exclusions replaced by identity resolution and `identity_class`; baseline restructured to one row per identity-country pair; priority lowered to P3 and severities recalibrated; closed alerts counted with `Esql.ai_closed_count`; `kibana.alert.severity` replaces `signal.rule.severity`; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
