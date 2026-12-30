# Coordinated Activity Detection

---

## Metadata

- **Rule ID:** `CORR-4B`
- **Tier:** 4 -- Meta-Correlation (family F6 Campaign; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect coordinated activity where three or more distinct entities, on three or more hosts, trigger alerts mapped to the same ATT&CK tactic within one 15-minute bucket. The pattern indicates a coordinated attack (ransomware deployment, worm propagation, mass credential harvesting), an operator running many agent workers in parallel, or a mass administrative action. The co-occurrence of one tactic across many entities in a short window is the signal; any single alert in it may be low severity.
- **Join Key(s):** `time_bucket` + `kibana.alert.rule.threat.tactic.id`
- **Lookback:** 1 hour
- **Schedule:** Every 10 minutes (15-minute variant); every 1 minute (1-minute swarm variant, see Tuning)
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F6`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 3 (advanced TTP coverage). Deterministic; the AI layer is downstream session narrative ([UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)), capped at A2. A high-severity firing may feed pre-authorized containment under [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) only when a second independent signal agrees.
- **Alert suppression:** per `tactic_id` for 30 minutes.
- **Latency SLO:** under 15 minutes for the 15-minute variant; under 2 minutes for the 1-minute swarm variant.
- **Absorbed:** none.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 1 HOURS
    AND kibana.alert.rule.threat.tactic.id IS NOT NULL
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
// Drop this catalog's own correlation output so it is not re-counted.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    time_bucket = BUCKET(@timestamp, 15 minutes),
    // Tactic IDs, not display names: ATT&CK v19 renamed TA0005 (Stealth) and added TA0112 (Defense Impairment).
    tactic_id = kibana.alert.rule.threat.tactic.id,
    entity_type = CASE(user.name IS NOT NULL, "user", host.name IS NOT NULL, "host", "unknown"),
    entity_value = CASE(user.name IS NOT NULL, user.name, host.name IS NOT NULL, host.name, "unknown"),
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
| WHERE entity_value != "unknown"
// tactic_id is multivalued when a rule maps to several tactics; the alert joins each tactic group.
| STATS
    Esql.entity_count = COUNT_DISTINCT(entity_value),
    Esql.host_spread = COUNT_DISTINCT(host.name),
    Esql.user_spread = COUNT_DISTINCT(user.name),
    Esql.alert_count = COUNT(*),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.entity_values = VALUES(entity_value),
    Esql.host_values = VALUES(host.name),
    Esql.source_ips = VALUES(source.ip),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY time_bucket, tactic_id
| WHERE Esql.entity_count >= 3 AND Esql.host_spread >= 3
| EVAL
    entity_type = "tactic_bucket",
    entity_value = CONCAT(tactic_id, "@", TO_STRING(time_bucket)),
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.span_seconds = DATE_DIFF("second", Esql.first_seen, Esql.last_seen),
    // Low rule diversity across many hosts looks like one push (deployment, GPO).
    // High rule diversity in a tight span looks like an operator, or many workers, improvising.
    Esql.rules_per_host = ROUND(TO_DOUBLE(Esql.unique_rules) / Esql.host_spread, 2),
    Esql.coordination_score = ROUND(Esql.risk_score
        * CASE(Esql.entity_count >= 10, 2.0, Esql.entity_count >= 5, 1.5, 1.0)
        * CASE(Esql.host_spread >= 10, 1.5, Esql.host_spread >= 5, 1.25, 1.0)
        * CASE(Esql.unique_rules >= 3, 1.25, 1.0)),
    Esql.correlation_severity = CASE(
        Esql.entity_count >= 10, "critical",
        Esql.entity_count >= 5, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Coordinated ", tactic_id, " at ", TO_STRING(time_bucket),
        " | ", TO_STRING(Esql.entity_count), " entities on ", TO_STRING(Esql.host_spread), " hosts",
        " | ", TO_STRING(Esql.alert_count), " alerts (", TO_STRING(Esql.ai_closed_count), " closed by triage agent)",
        " | ", TO_STRING(Esql.unique_rules), " rules, ", TO_STRING(Esql.domain_count), " domains",
        " | Span: ", TO_STRING(Esql.span_seconds), "s",
        " | Score: ", TO_STRING(Esql.coordination_score)
    )
| SORT Esql.coordination_score DESC
| LIMIT 50
```

## Strategy

Buckets alerts into 15-minute windows and groups by bucket and tactic ID. The rule fires when three or more entities on three or more hosts share a tactic in one bucket. Grouping keys on `kibana.alert.rule.threat.tactic.id`, not the display name: ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) (STANDARD, 2026-04-28, [MITRE ATT&CK updates](https://attack.mitre.org/resources/updates/updates-april-2026/)), so name-keyed logic splits or loses groups silently when rules are re-tagged.

The 2027 reason to keep this rule is the shape of parallel agent operations. Anthropic describes agentic operators running autonomous loops of parallel recon, exploitation, and theft "for hours or days", and recommends watching for high-tempo activity with hundreds of parallel actions (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). Elastic's agentic offensive framework research reports bursts of 2-25 seconds (VENDOR-CLAIM, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). A swarm that hits many hosts with the same tactic lands in one bucket; a 15-minute bucket is the outer bound and a 1-minute variant (Tuning item 1) catches the tight bursts and feeds the Tier 7 agentic tempo family in the [catalog](../correlation-rule-catalog.md).

`Esql.rules_per_host` and `Esql.span_seconds` are context for the triage step. A software push tends to fire one or two rules on every host; an operator tends to fire several different rules for one tactic. Neither is decisive, and autonomy is not severity (Anthropic, above): a slow human-directed intrusion is still the more serious case, and this rule does not see it.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| entity_count >= 10 in one tactic within one bucket | Critical |
| entity_count >= 5 in one tactic within one bucket | High |
| entity_count >= 3 AND host_spread >= 3 | Medium |

Coordination score multipliers: entity_count >= 10 = 2.0x, >= 5 = 1.5x; host_spread >= 10 = 1.5x, >= 5 = 1.25x; unique_rules >= 3 = 1.25x.

## Notes

- **Blind Spots:**
  - **Multi-tactic coordination.** If each target receives a different tactic, nothing clusters. CORR-4A (shared indicator) and the Tier 7 host burst rules cover parts of that.
  - **Bucket edges.** A burst straddling a bucket boundary splits. The 10-minute schedule over a 1-hour lookback re-evaluates neighboring buckets, but a split cluster can stay under threshold in both halves; the 1-minute variant reduces this.
  - **Stealthier frameworks.** GTIG notes current frameworks "trade stealth for speed" and expects that to change (PREDICTED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). A throttled swarm falls under this rule; do not treat its silence as evidence of absence.
  - **Unmapped rules.** Alerts with no tactic ID are excluded. Track the share of unmapped rules as a coverage metric.

- **False Positives:**
  - **Group Policy and management-tool pushes.** A new startup script flagged as Execution on hundreds of hosts. Mitigation: suppress during change windows from the change calendar; low `Esql.rules_per_host` is the tell.
  - **Patch cycles and agent rollouts.** Mitigation: suppress known deployment windows.
  - **Vulnerability scanning and emulation.** Scanners and purple-team runs touch many hosts with one tactic. Mitigation: exclude scanner hosts by asset tag; emulation runs carry run markers (see [validation-harness.md](../../concepts/validation-harness.md)).
  - **Benign coding agents fleet-wide.** A new coding-agent release can trip the same credential-access rules on many developer hosts at once; Sophos found credential-access rules were 56.2% of blocking hits from legitimate coding agents (OBSERVED, 2026-06 telemetry, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Mitigation: tune known-good agent signatures in the base rules ([UC-25](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)); never exempt the behavior by parent here.

- **Tuning:**
  1. **1-minute swarm variant.** Copy the rule, change `BUCKET(@timestamp, 15 minutes)` to `BUCKET(@timestamp, 1 minute)`, the lookback to 10 minutes, the schedule to 1 minute, and the threshold to `Esql.entity_count >= 5`. Treat it as a Tier 7 feeder at medium severity unless corroborated. Cost: a 10-minute window over the alerts index each minute is cheap; the risk is noise, not compute.
  2. **entity_count threshold** (default: 3) -- raise to 5 in environments with 5,000+ hosts.
  3. **host_spread threshold** (default: 3) -- the key differentiator from single-host correlation; raise if management-tool noise dominates.
  4. **Tactic exclusions** -- if one tactic ID is dominated by fleet-wide building blocks, raise its threshold rather than exclude it. Exclude only with a documented reason and a review date.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `user.name`, `host.name`, `source.ip`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.uuid`, `@timestamp`
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1).
- **Minimum volume**: 3+ entities on 3+ hosts with the same tactic ID in one bucket

## Dependencies

- **Required**: `lookup-domain-map` (schema in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag (catalog Conventions).
- **Upstream**: detection rules must carry ATT&CK tactic and technique mappings. After the v19 re-tag ([UC-36](../../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md)), expect TA0005 and TA0112 groups to change size; re-baseline thresholds rather than letting the fire rate drift.

## Validation

1. Trigger the same Execution-mapped test rule on 5 hosts operated by different users within 10 minutes. Expect a group with `tactic_id == "TA0002"`, `Esql.entity_count >= 5`, severity high.
2. Repeat with three different Credential Access test rules spread over the same 5 hosts in under 60 seconds. Expect `Esql.unique_rules >= 3` and a short `Esql.span_seconds`; the 1-minute variant should also fire.
3. Close the step 1 alerts by the triage agent (workflow tag `ai-triage`) before the next run. Expect the group to still fire with `Esql.ai_closed_count == 5`.

## Elastic Comparison

Elastic ships entity-scoped higher-order rules (multiple alerts on one host, multiple alerts involving one user) and Attack Discovery for LLM grouping. Those answer "what is happening to this entity", not "which tactic is happening to many entities at once". CORR-4B provides the cross-entity, time-and-tactic view, deterministically.

## Changelog

Changelog: 2026-12-30 -- Grouping moved from tactic display name to tactic ID (v19-safe); closed alerts counted with `Esql.ai_closed_count`; generic domain lookup replaces the vendor CASE block; `kibana.alert.severity` replaces `signal.rule.severity`; added rule diversity and span context and the 1-minute swarm variant; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
