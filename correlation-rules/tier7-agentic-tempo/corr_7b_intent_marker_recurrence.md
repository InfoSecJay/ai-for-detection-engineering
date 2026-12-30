# Intent Marker Recurrence Across Alerts

---

## Metadata

- **Rule ID:** `CORR-7B`
- **Tier:** 7 -- Agentic Operator Tempo (family F7; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a host whose alerts repeatedly carry the bookkeeping artifacts that agentic frameworks leave in commands and file names: numbered intent identifiers (for example `i39350_secrets`) and echo-banner delimiters (for example `===SQL_CTX===`) that let the model split tool output. One marker is weak; the same marker recurring across several distinct rules on one host is strong.
- **Join Key(s):** `host.name`, extracted `intent_id`
- **Lookback:** 60 minutes
- **Schedule:** Every 5 minutes
- **Latency SLO:** event to correlation alert under 5 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F7`
- **Alert suppression:** on `entity_value` for 1 hour (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

Agentic frameworks tag their work so the controlling model can track objectives and parse output.
Those tags surface in scratch directory names, scheduled task names, script names, decode targets,
and echoed section banners. They are cheap to change, so this rule has a shelf life -- but while
they exist they are a high-precision way to tie scattered alerts to one operator session.

## Threat Evidence

- Elastic Security Labs found numbered "intent IDs" (4-7 digits, for example `i39350_secrets`) in
  scratch directories, scheduled task names, script names, and `certutil -decode` targets, plus echo
  banners such as `===SQL_CTX===` and `===END===`. 1,092 of 1,992 peak-hour alerts carried an
  intent ID -- so intent IDs appear in only a subset of alerts. Early versions of Elastic's rule
  false-positived on employee IDs, package-manager temp suffixes, and benign AI assistants
  (OBSERVED, 2026-12-11,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
- The public rule corpus now carries this family across vendors: an Elastic "Agentic Offensive
  Framework Artifacts on a Host" rule (numbered probe files, persistence names, fixed temp prompt
  paths) and Splunk ESCU "Windows Process Command Line With Agentic Intent Identifier" and
  "Section Banner Echo Pattern" rules, both typed Anomaly (OBSERVED, public rule corpus snapshot
  2026-12-30, per the security-detections index; no per-rule dates available).
- Elastic recommends behavior detections over framework fingerprints "because fingerprints vanish
  with the next release" (VENDOR-CLAIM, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
  This rule is a fingerprint layered on behavior alerts, not a replacement for them; give it a
  review date.

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 60 MINUTES
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// One lowercase string of the places markers appear. Backslashes normalised to "/".
| EVAL marker_src = REPLACE(TO_LOWER(CONCAT(
        COALESCE(process.command_line, ""), " ",
        COALESCE(process.parent.command_line, ""), " ",
        COALESCE(file.path, ""))), """\\""", "/")
// Lucene regex in RLIKE is anchored to the whole string, so each pattern starts and ends with an
// optional "non-alphanumeric then anything" group. That gives token boundaries: "i39350_secrets"
// matches, "wiki12345_page" and "i39350secrets" do not.
| EVAL
    has_intent = CASE(marker_src RLIKE """(.*[^a-z0-9])?i[0-9]{4,7}[_-][a-z][a-z0-9]{2,24}([^a-z0-9].*)?""", 1, 0),
    has_banner = CASE(marker_src RLIKE """.*(echo|write-output|write-host|print)[^|;&]{0,20}(={3,}[a-z_]{2,32}={3,}|-{3} ?[a-z_ ]{2,32} ?-{3}).*""", 1, 0)
| WHERE has_intent == 1 OR has_banner == 1
// Extract the first intent ID for grouping (GROK uses Oniguruma; verify behavior in your version).
| GROK marker_src """(?:^|[^a-z0-9])(?<intent_id>i[0-9]{4,7}[_-][a-z][a-z0-9]{2,24})"""
// FP guard 1: an ID that is just the user's own account name or profile folder segment.
| EVAL user_lc = TO_LOWER(COALESCE(user.name, "")),
       intent_is_user = CASE(intent_id IS NOT NULL AND STARTS_WITH(intent_id, user_lc) AND user_lc != "", 1, 0),
       in_profile_seg = CASE(intent_id IS NOT NULL
           AND marker_src RLIKE """.*/users/i[0-9]{4,7}[_-][a-z0-9]+/.*""", 1, 0)
| WHERE intent_is_user == 0 AND in_profile_seg == 0
| EVAL is_cred = CASE(tactics LIKE "*|TA0006|*", 1, 0),
       is_lateral = CASE(tactics LIKE "*|TA0008|*", 1, 0),
       // Closed alerts still count (catalog Conventions).
       is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
       is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0)
// Stage 1: per host and marker
| STATS
    id_alerts = COUNT(*),
    id_rule_ids = VALUES(kibana.alert.rule.rule_id),
    id_banner = SUM(has_banner),
    id_cred = SUM(is_cred),
    id_lateral = SUM(is_lateral),
    id_closed = SUM(is_closed),
    id_ai_closed = SUM(is_ai_closed),
    id_alert_ids = VALUES(kibana.alert.uuid),
    id_techniques = VALUES(kibana.alert.rule.threat.technique.id),
    id_first = MIN(@timestamp),
    id_last = MAX(@timestamp)
  BY host.name, intent_id
| EVAL id_rule_count = MV_COUNT(id_rule_ids)
// Stage 2: per host
| STATS
    Esql.alert_count = SUM(id_alerts),
    Esql.distinct_intent_ids = COUNT_DISTINCT(intent_id),
    Esql.intent_ids = VALUES(intent_id),
    Esql.max_rules_per_intent = MAX(id_rule_count),
    Esql.rule_ids = VALUES(id_rule_ids),
    Esql.banner_count = SUM(id_banner),
    Esql.cred_count = SUM(id_cred),
    Esql.lateral_count = SUM(id_lateral),
    Esql.closed_count = SUM(id_closed),
    Esql.ai_closed_count = SUM(id_ai_closed),
    Esql.technique_ids = VALUES(id_techniques),
    Esql.alert_ids = VALUES(id_alert_ids),
    Esql.first_seen = MIN(id_first),
    Esql.last_seen = MAX(id_last)
  BY host.name
| EVAL Esql.unique_rules = MV_COUNT(Esql.rule_ids)
// Thresholds are hypotheses.
| WHERE Esql.max_rules_per_intent >= 3
    OR (Esql.distinct_intent_ids >= 3 AND Esql.unique_rules >= 3)
    OR (Esql.banner_count >= 1 AND Esql.unique_rules >= 3)
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.intent_ids = MV_SLICE(Esql.intent_ids, 0, 19),
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.max_rules_per_intent >= 3 AND Esql.cred_count >= 1, "critical",
        Esql.distinct_intent_ids >= 3 AND Esql.lateral_count >= 1, "critical",
        Esql.max_rules_per_intent >= 3, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | ", TO_STRING(Esql.distinct_intent_ids), " intent IDs",
        " | max ", TO_STRING(Esql.max_rules_per_intent), " rules on one ID",
        " | ", TO_STRING(Esql.banner_count), " banner alerts",
        " | ", TO_STRING(Esql.unique_rules), " rules, ", TO_STRING(Esql.alert_count), " alerts"
    )
| SORT Esql.max_rules_per_intent DESC
| LIMIT 50
```

## Strategy

The query filters alerts to those whose command line, parent command line, or file path contains
a marker, extracts the first intent ID, and asks whether the same ID recurs across three or more
distinct rules, whether three or more different IDs appear (a framework enumerating objectives),
or whether an echo banner co-occurs with three or more rules. Recurrence across distinct rules is
what separates a framework from a coincidental string: an employee ID in a path tends to appear in
one rule's alerts, while a framework tags every step it takes.

### FP trap fixture (constructed examples, not from the cited sources)

Build this fixture before tuning and keep it with the rule's tests:

| Input fragment | Expected | Why |
|---|---|---|
| `C:\ProgramData\i39350_secrets\dump.bin` | match | Intent ID as a scratch directory |
| `schtasks /create /tn i48211_persist ...` | match | Intent ID as a task name |
| `echo ===SQL_CTX=== & sqlcmd -Q ...` | match (banner) | Output delimiter |
| `C:\Users\i482913_jdoe\Documents\report.docx` | no match (profile segment guard) | Employee-style account ID in the profile path |
| `/home/build/.cache/pip/i1234567-tmpabc/` | review | Temp suffix shaped like an intent ID; add the cache path to the exceptions lookup if it recurs |
| `wiki12345_page.html` | no match | Boundary: preceded by a letter |
| `i39350secrets` | no match | Requires `_` or `-` separator |
| `echo --- build step ---` in a CI script | review | Benign banner; the 3-distinct-rules requirement usually absorbs it |

## Severity Logic

| Condition | Severity |
|-----------|----------|
| One intent ID across 3+ rules, plus credential access | Critical |
| 3+ intent IDs, plus lateral movement | Critical |
| One intent ID across 3+ rules | High |
| Banner plus 3+ rules, or 3+ intent IDs without escalators | Medium |

## Data Requirements

- **Index:** `.alerts-security.alerts-*`
- **Required fields:** `host.name`, `user.name`, `process.command_line`, `process.parent.command_line`,
  `file.path`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.tags`, `kibana.alert.rule.threat.tactic.id`,
  `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Source telemetry:** EDR alerts that copy the triggering event's command line and file path
  into the alert document. If your EDR alerts carry only a summary, this rule cannot work over
  alerts; run the marker regex over raw process events instead and treat it as a building block.
- **Optional:** an exceptions lookup (for example `lookup-marker-exceptions`, keyed on path prefix,
  with owner and expiry) for recurring benign cache paths.

## Notes

- **Blind Spots:**
  - Frameworks that drop or randomise markers. Expected over time (GTIG, PREDICTED, above); the
    rule then goes quiet and CORR-7A carries the load.
  - Markers in fields the alert does not copy (script content, environment variables, process
    memory).
  - Only the first intent ID per alert is extracted; alerts with several IDs undercount distinct IDs.
- **False Positives:**
  - **Employee or contractor IDs** shaped like `i` plus digits, appearing in user names, profile
    paths, or file names. Guarded by the user-name and profile-segment checks; extend with your
    own ID format.
  - **Package-manager and build temp directories** with numeric suffixes. Add stable cache roots to
    the exceptions lookup with an owner.
  - **Benign AI assistants and coding agents** that echo section banners to structure their own
    tool output. Benign agents usually produce banners without credential-access or lateral
    alerts; the severity escalators require those. Pair with [CORR-8A](../tier8-agent-plane/corr_8a_risky_outcome_under_agent_ancestry.md).
- **Tuning:**
  1. `max_rules_per_intent >= 3` (hypothesis). Do not drop to 2 without measuring FP rate.
  2. Digit range `{4,7}` follows Elastic's observation; widen only with evidence.
  3. Review date: re-validate the patterns against current framework releases every quarter and
     retire the rule if markers have disappeared from public framework source.

## Response Guidance

The critical branch is high fidelity and can feed the same pre-authorized containment decision as
[CORR-7A](corr_7a_host_alert_burst.md) through [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md).
The intent IDs are also investigation leads: search raw telemetry across all hosts for each ID in
`Esql.intent_ids` -- the same operator may be active elsewhere with fewer alerts. Medium and high
branches feed [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md),
where the intent IDs make a natural session key.

## Mapping

- **ATT&CK:** meta-correlation over contributing alerts. Marker locations map to T1053.005
  (scheduled task names), T1140 (decode targets), T1059 (command interpreters).
- **ATLAS / OWASP Agentic Top 10:** not applicable (attacker's agent, not yours).

## Validation

No public framework sample is assumed here. In a lab host tagged `emulation-run`, script five
techniques that each embed the same token (for example `i10001_test`) in a directory, a task name,
and a script name, plus one `echo ===TEST_CTX===` wrapper. Expected: `max_rules_per_intent >= 3`.
Negative: run the fixture table above through the regex and confirm expected outcomes.

## Related

- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) -- benign agent baselines
- [Agentic Offense for Detection Engineers](../../concepts/agentic-offense-for-detection-engineers.md)
