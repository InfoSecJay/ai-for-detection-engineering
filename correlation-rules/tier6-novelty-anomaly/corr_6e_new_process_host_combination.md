# New Process-Host Combination

---

## Metadata

- **Rule ID:** `CORR-6E`
- **Tier:** 6 -- Novelty and Anomaly Detection (family F5 Novelty; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect endpoint alerts whose process has never been seen on that host before, judged two ways: by process identity (lowercased name plus code-signing subject, or "unsigned") and by SHA-256 hash. A process identity new to a host -- especially an unsigned one on a server -- that also triggers a detection rule is a strong lead for lateral movement or unauthorized tooling. Hash novelty alone is kept but weighted down, because rebuilt payloads make every hash new.
- **Join Key(s):** `host.name` + process identity; `host.name` + `process.hash.sha256`
- **Lookback:** 24 hours (baseline: 30+ days of raw process telemetry, precomputed)
- **Schedule:** Every 30 minutes
- **Priority:** P2
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F5`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 3 (novelty; depends on a raw-telemetry baseline, which is a Tier 2 data-engineering deliverable). Deterministic. AI layer: triage context ([UC-11](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)).
- **Alert suppression:** per `host.name` for 12 hours.
- **Latency SLO:** event to correlation alert under 30 minutes.
- **Absorbed:** none.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
    AND host.name IS NOT NULL
    AND process.name IS NOT NULL
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| WHERE domain_category == "endpoint"
| EVAL
    signer = COALESCE(process.code_signature.subject_name, "unsigned"),
    is_unsigned = CASE(process.code_signature.subject_name IS NULL OR process.code_signature.trusted == false, 1, 0)
// One baseline index, two key shapes, renamed between joins.
| EVAL baseline_key = CONCAT("proc|", host.name, "|", TO_LOWER(process.name), "|", signer)
| LOOKUP JOIN lookup-process-baselines ON baseline_key
| RENAME baseline.first_seen AS proc_first_seen
| EVAL baseline_key = CONCAT("hash|", host.name, "|", COALESCE(process.hash.sha256, "none"))
| LOOKUP JOIN lookup-process-baselines ON baseline_key
| RENAME baseline.first_seen AS hash_first_seen
| EVAL baseline_key = CONCAT("host|", host.name)
| LOOKUP JOIN lookup-process-baselines ON baseline_key
| RENAME baseline.first_seen AS host_first_seen
// Hosts with less than 30 days of baseline are skipped: everything is new on them.
| WHERE host_first_seen IS NOT NULL AND host_first_seen < NOW() - 30 DAYS
| EVAL
    // New = no baseline row, or first seen inside the 24-hour lookback (TF-09 catches up within minutes).
    proc_is_new = proc_first_seen IS NULL OR proc_first_seen >= NOW() - 24 HOURS,
    hash_is_new = hash_first_seen IS NULL OR hash_first_seen >= NOW() - 24 HOURS,
    is_new_identity = CASE(proc_is_new, 1, 0),
    is_new_hash_only = CASE(NOT proc_is_new AND hash_is_new AND process.hash.sha256 IS NOT NULL, 1, 0),
    new_identity = CASE(proc_is_new, CONCAT(TO_LOWER(process.name), " [", signer, "]"), NULL),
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
| WHERE is_new_identity == 1 OR is_new_hash_only == 1
| STATS
    Esql.new_identities = VALUES(new_identity),
    Esql.new_identity_count = COUNT_DISTINCT(new_identity),
    Esql.new_hash_only_alerts = SUM(is_new_hash_only),
    Esql.unsigned_new = MAX(is_unsigned * is_new_identity),
    Esql.alert_count = COUNT(*),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.max_severity = MAX(severity_weight),
    Esql.process_hashes = VALUES(process.hash.sha256),
    Esql.parent_names = VALUES(process.parent.name),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.user_values = VALUES(user.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY host.name
| RENAME host.name AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS host.name
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.asset_criticality = COALESCE(asset.criticality, "standard"),
    Esql.novelty_score = ROUND(Esql.risk_score
        // A new hash for a known name and signer is weak evidence; a new identity is not.
        * CASE(Esql.new_identity_count >= 1, 1.0, 0.5)
        * CASE(Esql.unsigned_new == 1, 1.5, 1.0)
        * CASE(asset.criticality == "critical", 1.5, asset.criticality == "high", 1.2, 1.0)),
    Esql.correlation_severity = CASE(
        Esql.new_identity_count >= 1 AND Esql.max_severity >= 15
            AND (Esql.unsigned_new == 1 OR asset.criticality IN ("critical", "high")), "critical",
        Esql.new_identity_count >= 1 AND Esql.max_severity >= 15, "high",
        Esql.new_identity_count >= 1 AND Esql.alert_count >= 3, "high",
        Esql.new_identity_count >= 1, "medium",
        "low"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | New process identities: ", COALESCE(MV_CONCAT(Esql.new_identities, "; "), "none"),
        " | New hash only: ", TO_STRING(Esql.new_hash_only_alerts), " alerts",
        " | Unsigned new: ", TO_STRING(Esql.unsigned_new),
        " | Criticality: ", Esql.asset_criticality,
        " | Score: ", TO_STRING(Esql.novelty_score)
    )
| SORT Esql.novelty_score DESC
| LIMIT 50
```

## Strategy

The baseline must come from raw process telemetry, not from alerts. A baseline built from alerts only knows processes that already alerted, so nearly everything looks new. The precompute reads the EDR's process-start events (endpoint telemetry with process ancestry and command lines; for example, in Elastic, the endpoint process event data stream) over 30 or more days and writes one row per host and process identity, one per host and hash, and one per host with its first-seen date.

Novelty is judged on two keys because hash novelty has weakened. Agents rebuild malware until it evades static detection (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)), and ordinary updates change hashes constantly, so "new hash on this host" is common and mostly benign. A new name-plus-signer identity is rarer and more meaningful, and an unsigned new identity on a server more so. Hash-only novelty is kept at half weight and can never exceed low severity on its own.

LOLBins remain invisible here by design: `certutil.exe` signed by the OS vendor is always known. Agentic operators lean on exactly those tools (OBSERVED, vendor telemetry, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)); behavior-chain rules (CORR-2G, CORR-5O) and the Tier 7 tempo family carry that coverage.

**Cost.** The baseline precompute is the expensive part: a daily pivot over 30+ days of process events, grouped by host, lowercased name, and signer (and separately by host and hash). Size it before enabling: rows grow with hosts times distinct processes. Scope it to servers and critical assets first if fleet-wide cost is too high; workstations churn more and benefit less. The detection query itself is cheap (24 hours of endpoint alerts and three single-field joins).

## Severity Logic

| Condition | Severity |
|-----------|----------|
| New process identity with a high or critical alert, unsigned or on a critical/high asset | Critical |
| New process identity with a high or critical alert | High |
| New process identity with 3+ alerts | High |
| New process identity, other | Medium |
| New hash only (known name and signer) | Low |

## Notes

- **Blind Spots:**
  - **LOLBins and signed tools.** Known identities never look new (see Strategy).
  - **Fileless execution.** No process identity to compare.
  - **Young hosts.** Hosts with under 30 days of baseline are skipped; CORR-6A's entity age gate applies the same logic to alerts.
  - **Signature spoofing and stolen certificates.** A trusted signer on a malicious binary looks known if that signer is common on the host.

- **False Positives:**
  - **Software deployment and updates.** New versions under a known signer are hash-only (low); new products are new identities. Mitigation: refresh the baseline right after deployment waves; pre-seed approved tools.
  - **Developer hosts and coding agents.** Builds produce unsigned binaries daily and coding agents launch new tooling. Mitigation: scope developer host groups to medium maximum, or exclude build output paths in the base rules; do not exempt the host.
  - **Admin tools brought to a server for incident work.** Mitigation: exception tied to the change or incident ticket, time-bounded.

- **Tuning:**
  1. **Baseline age gate** (default: 30 days).
  2. **Host vs host group** -- replace `host.name` in the keys with a host-group field if your inventory has one; group baselines reduce noise but hide single-host oddities.
  3. **Hash-only branch** -- drop it entirely if it adds no value after a month; record the decision.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (detection); the EDR's process-start events (baseline)
- **Required fields**: `host.name`, `process.name`, `process.hash.sha256`, `process.code_signature.subject_name`, `process.code_signature.trusted`, `process.parent.name`, `user.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`, `@timestamp`
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1)
- **Minimum volume**: 30+ days of raw process telemetry per host in the baseline

## Dependencies

- **Required**: `lookup-domain-map`, `lookup-critical-assets` (schemas in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag (catalog Conventions).
- **Required**: `lookup-process-baselines` (index mode `lookup`) with `baseline_key` (keyword) and `baseline.first_seen` (date), three key shapes: `proc|<host>|<lowercase name>|<signer or unsigned>`, `hash|<host>|<sha256>`, `host|<host>`. Built by transform [TF-09](../../transforms/tf-09-process-baselines.md): continuous pivots over raw process events, with a destination ingest pipeline that lowercases the name and builds `baseline_key`. Raw process retention must exceed the 30-day threshold.

## Validation

1. On server `SRV-APP-02` (baseline older than 30 days), run an unsigned test binary that triggers a high-severity endpoint test rule. Expect severity critical with the binary listed in `Esql.new_identities`.
2. Recompile the same binary (new hash) after it enters the baseline and trigger the rule again. Expect a hash-only row at low severity.
3. Run a baseline-known signed system binary that triggers a test rule. Expect no row.

## Elastic Comparison

Elastic ML jobs flag unusual processes from raw events statistically, and `new_terms` rules can flag a first-seen process value per host over a history window. CORR-6E adds the signer-aware identity key, hash down-weighting, host age gate, and criticality weighting on top of alerts, deterministically.

## Changelog

Changelog: 2026-12-30 -- Baseline sourced explicitly from raw process telemetry, with cost guidance; novelty keyed on name plus signer as well as hash, with hash-only novelty capped at low; single-index multi-key baseline replaces the two-field join; host age gate and criticality weighting added; closed alerts counted with `Esql.ai_closed_count`; vendor dataset list replaced by the generic domain lookup; `kibana.alert.severity` replaces `signal.rule.severity`; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
