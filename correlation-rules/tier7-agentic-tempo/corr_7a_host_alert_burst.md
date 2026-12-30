# Host Alert Burst (Agentic Operator Tempo)

---

## Metadata

- **Rule ID:** `CORR-7A`
- **Tier:** 7 -- Agentic Operator Tempo (family F7; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a single host that produces alerts from many distinct detection rules within minutes. Agentic operators run ordinary post-exploitation at machine cadence, so the rules you already have fire -- but as a burst of low and medium alerts that no single rule escalates. This rule turns the burst itself into one high-priority signal.
- **Join Key(s):** `host.name`
- **Lookback:** 15 minutes
- **Schedule:** Every 1 minute
- **Latency SLO:** event to correlation alert under 2 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F7`
- **Alert suppression:** on `entity_value` for 30 minutes (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

Fixed 4-hour correlation windows on a 10-15 minute schedule are too slow for an operator that
generates dozens of alerts per minute. CORR-7A looks only at the last 15 minutes, runs every
minute, and asks one question: is this host producing alerts from more distinct rules, faster,
than any normal workload does? It is the tempo complement to [CORR-1B](../tier1-entity-centric/corr_1b_multi_domain_alert_correlation_by_host.md)
(cross-domain, 4 hours) and [CORR-2A](../tier2-kill-chain-behavioral/corr_2a_kill_chain_progression_by_host.md)
(stage progression).

## Threat Evidence

- Elastic Security Labs studied four suspected agentic intrusion sessions across eight hosts over
  30 days: more than 15,000 endpoint behavior alerts, a peak of 33 alerts per minute on one host,
  and 1,992 alerts in the peak hour. Techniques were ordinary (SAM/SECURITY hive saves, LSASS dumps
  via comsvcs.dll, DCSync-style replication, base64 staging). Per-operation blocking did not stop
  the sessions -- one host logged more than 5,000 denied alerts and stayed active for 11 hours.
  The remedy that worked was an ES|QL rule over endpoint alerts plus a workflow that isolated the
  host and opened a case (OBSERVED, 2026-12-11,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
- Elastic's framework research describes bursts of 2-25 seconds and frameworks that change route
  when blocked (VENDOR-CLAIM, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
- GTIG reports that current agentic frameworks "trade stealth for speed" and expects stealth to
  improve (OBSERVED and PREDICTED, 2026-11-16,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
  Treat this rule as exploiting a window that may close.
- Anthropic: "autonomy and severity are separate" (OBSERVED, vendor-reported, 2026-09,
  [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). A burst says
  "fast", not "worst"; human-directed intrusions without bursts remain covered by Tiers 1-3.

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 15 MINUTES
    AND host.name IS NOT NULL AND host.name != ""
// Closed alerts are NOT filtered out: a triage agent closing alerts must not starve correlation.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| EVAL
    minute = DATE_TRUNC(1 minute, @timestamp),
    // Exact tactic-ID tokens: TA0006 Credential Access, TA0008 Lateral Movement, TA0007 Discovery
    is_cred = CASE(tactics LIKE "*|TA0006|*", 1, 0),
    is_lateral = CASE(tactics LIKE "*|TA0008|*", 1, 0),
    is_discovery = CASE(tactics LIKE "*|TA0007|*", 1, 0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    is_emulation = CASE(wf_tags LIKE "*|emulation-run|*", 1, 0)
// Stage 1: per host, per minute
| STATS
    minute_alerts = COUNT(*),
    minute_rule_ids = VALUES(kibana.alert.rule.rule_id),
    minute_technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    minute_users = VALUES(user.name),
    minute_alert_ids = VALUES(kibana.alert.uuid),
    minute_cred = SUM(is_cred),
    minute_lateral = SUM(is_lateral),
    minute_discovery = SUM(is_discovery),
    minute_closed = SUM(is_closed),
    minute_ai_closed = SUM(is_ai_closed),
    minute_emulation = SUM(is_emulation),
    minute_first = MIN(@timestamp),
    minute_last = MAX(@timestamp)
  BY host.name, minute
// Stage 2: per host across the window
| STATS
    Esql.alert_count = SUM(minute_alerts),
    Esql.peak_alerts_per_minute = MAX(minute_alerts),
    Esql.active_minutes = COUNT(*),
    Esql.rule_ids = VALUES(minute_rule_ids),
    Esql.technique_ids = VALUES(minute_technique_ids),
    Esql.user_values = VALUES(minute_users),
    Esql.alert_ids = VALUES(minute_alert_ids),
    Esql.cred_count = SUM(minute_cred),
    Esql.lateral_count = SUM(minute_lateral),
    Esql.discovery_count = SUM(minute_discovery),
    Esql.closed_count = SUM(minute_closed),
    Esql.ai_closed_count = SUM(minute_ai_closed),
    Esql.emulation_count = SUM(minute_emulation),
    Esql.first_seen = MIN(minute_first),
    Esql.last_seen = MAX(minute_last)
  BY host.name
| EVAL Esql.unique_rules = MV_COUNT(Esql.rule_ids)
// Thresholds are hypotheses -- see Tuning. Elastic's observed peak was 33 alerts/min.
| WHERE Esql.unique_rules >= 5
    AND (Esql.peak_alerts_per_minute >= 10 OR Esql.alert_count >= 30)
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.cred_count >= 1 AND Esql.lateral_count >= 1, "critical",
        Esql.unique_rules >= 10 OR Esql.peak_alerts_per_minute >= 30, "critical",
        Esql.cred_count >= 1, "high",
        "high"
    ),
    Esql.description = CONCAT(
        "Host ", host.name,
        " | ", TO_STRING(Esql.unique_rules), " distinct rules in ",
        TO_STRING(Esql.active_minutes), " active minutes",
        " | peak ", TO_STRING(Esql.peak_alerts_per_minute), " alerts/min",
        " | ", TO_STRING(Esql.alert_count), " alerts (",
        TO_STRING(Esql.ai_closed_count), " closed by triage agent, ",
        TO_STRING(Esql.emulation_count), " tagged emulation)"
    )
| SORT Esql.peak_alerts_per_minute DESC
| LIMIT 50
```

## Strategy

Two-stage aggregation. Stage 1 counts alerts per host per minute and carries rule IDs forward as
multivalue sets; stage 2 rolls the minutes up per host, so the rule can see both the peak rate
and the breadth of distinct rules across the 15-minute window. Breadth (`unique_rules`) is the
primary condition because one noisy rule firing 40 times a minute is a tuning problem, not an
intrusion; five or more different rules in minutes is not something a normal workload does.

Building block alerts are counted on purpose. In an agentic session most of the signal is low
fidelity; excluding BBRs would remove exactly the alerts this rule exists to aggregate.

### 2027 conventions applied

- **Closed alerts count.** `Esql.ai_closed_count` shows how many were closed by a triage agent;
  a burst whose alerts were all auto-closed is a finding about the triage agent too (see [UC-20](../../use-cases/strategic/20-analyst-workflow-optimization.md)).
- **No self-counting.** `Rule Type: Correlation` alerts are excluded.
- **IDs, not names.** Tactic-ID tokens on a delimited string; rule identity by `rule_id`.
- **Emulation runs are labelled, not dropped.** Validation runs tagged `emulation-run` (see the
  [validation harness](../../concepts/validation-harness.md)) still fire, so the rule is testable;
  the description shows the count so responders can recognise a test.
- **Output contract.** `entity_type`, `entity_value`, `Esql.rule_ids`, `Esql.technique_ids`,
  first and last seen, capped alert IDs.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Credential access and lateral movement alerts both present in the burst | Critical |
| 10 or more distinct rules, or 30 or more alerts in one minute | Critical |
| Burst includes credential access | High |
| Burst crosses threshold otherwise | High |

## Data Requirements

- **Index:** `.alerts-security.alerts-*`
- **Required fields:** `@timestamp`, `host.name`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.tags`,
  `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`,
  `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.uuid`, `user.name`
- **Source telemetry:** endpoint behavior alerts from the EDR with process ancestry and command
  lines. In Elastic's study, behavior alerts outnumbered file, ransomware, and shellcode alerts
  about 50:1, so behavior-rule coverage on servers (IIS, PHP-FPM, SQL Server, database containers)
  matters more than file-scanning coverage.
- **Ingest latency:** the 2-minute SLO only holds if EDR alerts reach the SIEM within about a
  minute. Measure event-to-ingest lag before trusting the schedule.
- **Critical dependency:** detection rules carry ATT&CK tactic IDs; rules without them still count
  toward breadth but not toward the severity escalators.

## Notes

- **Blind Spots:**
  - Operators that pace themselves (GTIG predicts stealth will improve). Slow sessions fall back to
    CORR-1B, CORR-2A, and the 30-day accumulation in CORR-3B.
  - Sessions spread across many hosts with a few alerts each. Use [CORR-7F](corr_7f_dormant_source_return.md)
    and source-IP correlation in CORR-1C.
  - Hosts whose EDR is degraded or blocked: no alerts, no burst. Pair with sensor-health monitoring.
- **False Positives:**
  - **Developer hosts and build runners with coding agents.** Benign agents trip adversary behavior
    rules; credential-access blocking rules were 56.2% of blocking hits in one vendor's telemetry
    (OBSERVED, telemetry June 2026, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)).
    A coding agent iterating on a failing command can produce a burst. Tune the known-good agent
    signature in the source rules, and use [CORR-8A](../tier8-agent-plane/corr_8a_risky_outcome_under_agent_ancestry.md)
    for agent-ancestry context. Do not exclude developer hosts from this rule.
  - **Vulnerability scanners and authenticated configuration audits** that exercise many rules at
    once. Tag scanner hosts in `lookup-critical-assets` with an owner and an expiry, and raise the
    breadth threshold for that asset class rather than excluding it.
  - **Purple-team and emulation runs.** Tag runs `emulation-run`; do not suppress.
  - **Mass software deployment** (installers that touch services, scheduled tasks, and registry run
    keys at once). Usually one or two rules; the breadth threshold absorbs most of it.
- **Tuning:**
  1. `unique_rules >= 5` -- primary breadth threshold (hypothesis). Measure the 99.9th percentile of
     distinct rules per host per 15 minutes over 30 days of production alerts and set the threshold
     above it.
  2. `peak_alerts_per_minute >= 10` -- rate threshold (hypothesis, a third of Elastic's observed peak).
  3. Window -- 15 minutes catches a burst early; extend to 30 minutes if alert ingest is batched.
  4. Server roles -- web, database, and application servers rarely run coding agents; a lower
     breadth threshold (for example 4) for those roles via `lookup-critical-assets` is defensible.

## Response Guidance

This is the rule Elastic used to drive containment: an ES|QL rule over endpoint alerts, evaluated
every 5 minutes, triggering host isolation (about 3 seconds) and case creation (OBSERVED,
2026-12-11, Elastic above). Treat the critical branch as a candidate for pre-authorized
containment through the reversibility gate in [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md):
host isolation is reversible, but it does not undo actions already executed, and it can break a
production server. Pre-decide which asset classes may be isolated automatically and which need a
human. The high branch feeds [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
for session reconstruction and goes to a human queue.

Pair isolation with credential revocation: an operator that has harvested credentials on the host
can continue from elsewhere.

## Mapping

- **ATT&CK:** meta-correlation; techniques come from the contributing alerts
  (`Esql.technique_ids`). In the observed sessions: T1003.001, T1003.002, T1003.006, T1552.006,
  T1059, T1105.
- **ATLAS / OWASP Agentic Top 10:** not applicable -- this detects an attacker's agent, not an
  attack on yours.

## Validation

Emulation, in an isolated lab host tagged `emulation-run`: run an Atomic Red Team sequence of at
least six techniques from different rules (for example local discovery, a registry hive save,
an LSASS access attempt, a scheduled task creation, a base64-decoded script, and an outbound
download) inside five minutes, scripted with no pauses. Expected: one CORR-7A alert with
`unique_rules >= 5`. Negative case: replay a normal patch-day software deployment on a test host
and confirm no alert. Add the emulation session to the correlation golden set.

## Related

- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) -- narrative over the burst
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) -- containment gate
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) -- distinguishing benign agents
- [Agentic Offense for Detection Engineers](../../concepts/agentic-offense-for-detection-engineers.md)
- [Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md) -- adaptive windows and rate design
- [CORR-7B](corr_7b_intent_marker_recurrence.md) -- adds a framework-artifact signal to the burst
