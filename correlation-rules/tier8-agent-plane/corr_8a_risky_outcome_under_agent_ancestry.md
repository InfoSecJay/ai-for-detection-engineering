# Risky Outcome Under AI-Agent Ancestry

---

## Metadata

- **Rule ID:** `CORR-8A`
- **Tier:** 8 -- Agent Plane (family F8; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Escalate credential-access, persistence, tunnelling, command-and-control, and exfiltration alerts whose process ancestry includes an AI coding agent or MCP server, and raise to critical when two or more of those outcome classes occur on one host and user. A trusted agent in the process tree is context for the analyst, never a reason to close the alert.
- **Join Key(s):** `host.name`, `user.name`
- **Lookback:** 1 hour
- **Schedule:** Every 5 minutes
- **Latency SLO:** event to correlation alert under 5 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F8`
- **Alert suppression:** on `entity_value` for 1 hour
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

Coding agents run shells, install packages, and touch credentials as part of normal work, so
their descendants trip adversary rules all day. The tempting fix -- auto-close or exclude anything
under a known agent -- hands an attacker who controls the agent (prompt injection, poisoned
config, malicious package, stolen session) a free pass. CORR-8A does the opposite: it keeps the
routine noise out by focusing on *outcomes* that matter regardless of who initiated them, and it
correlates them so a sequence no single rule covers becomes one alert.

## Threat Evidence

- Elastic Security Labs, "Living off the coding agent": on a macOS developer endpoint, shells
  under Claude Code reached ephemeral tunnels, a Cloudflare quick tunnel, and installed LaunchAgent
  persistence. No single rule covered the sequence; the authors recommend correlating network,
  ancestry, and endpoint outcome, and not auto-closing high-severity outcomes because a trusted
  agent is in the process tree. Their building block "GenAI or MCP Server Child Process Execution"
  provides the ancestry signal (OBSERVED, 2026-08-07,
  [Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).
- Sophos X-Ops: legitimate coding agents trip behavioral rules; credential-access blocking rules
  were 56.2% of blocking hits (examples: DPAPI browser-data decrypt, `cmdkey /list` under a
  permission-bypass flag, certutil then bitsadmin after a block, Startup-folder VBScript). Sophos
  concludes: keep rules on risky behaviors regardless of human or agent origin, tune known-good
  agent signatures, and set policy on what agents may do (OBSERVED, telemetry June 2026,
  [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)).
- The public corpus includes a higher-order Elastic rule that escalates endpoint alerts whose
  process or parent is a GenAI utility to critical (OBSERVED, public rule corpus snapshot
  2026-12-30, per the security-detections index).
- Elastic's November 2026 threat report describes attackers operating through trusted AI apps and
  signed software rather than malware, and recommends monitoring system-level behaviors regardless
  of the initiating app (OBSERVED, 2026-11-04,
  [Elastic](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust)).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 1 HOUR
    AND host.name IS NOT NULL AND host.name != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
       // labels are keywords in ECS; normalise whatever the enrichment wrote.
       agent_tree = CASE(TO_LOWER(TO_STRING(labels.agent_descendant)) == "true", 1, 0)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
    AND agent_tree == 1
    // The ancestry building block itself is context, not an outcome.
    AND NOT rule_tags LIKE "*|Agent Plane: Ancestry|*"
| EVAL
    is_cred = CASE(tactics LIKE "*|TA0006|*", 1, 0),
    is_persist = CASE(tactics LIKE "*|TA0003|*", 1, 0),
    // Tunnelling and proxying: T1572 Protocol Tunneling, T1090 Proxy and sub-techniques
    is_tunnel = CASE(techniques LIKE "*|T1572|*" OR techniques LIKE "*|T1090|*"
        OR techniques LIKE "*|T1090.*", 1, 0),
    is_c2 = CASE(tactics LIKE "*|TA0011|*", 1, 0),
    is_exfil = CASE(tactics LIKE "*|TA0010|*", 1, 0),
    is_high = CASE(kibana.alert.severity IN ("high", "critical")
        AND kibana.alert.rule.building_block_type IS NULL, 1, 0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0)
| WHERE is_cred + is_persist + is_tunnel + is_c2 + is_exfil >= 1
| STATS
    Esql.alert_count = COUNT(*),
    Esql.has_cred = MAX(is_cred),
    Esql.has_persist = MAX(is_persist),
    Esql.has_tunnel = MAX(is_tunnel),
    Esql.has_c2 = MAX(is_c2),
    Esql.has_exfil = MAX(is_exfil),
    Esql.high_count = SUM(is_high),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.agent_names = VALUES(labels.agent_name),
    Esql.parent_names = VALUES(process.parent.name),
    Esql.destinations = VALUES(destination.domain),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY host.name, user.name
| EVAL Esql.outcome_classes = Esql.has_cred + Esql.has_persist + Esql.has_tunnel
        + Esql.has_c2 + Esql.has_exfil
// Fire on any high-severity outcome, or on two outcome classes at any severity.
| WHERE Esql.high_count >= 1 OR Esql.outcome_classes >= 2
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.outcome_classes >= 2 AND (Esql.has_tunnel == 1 OR Esql.has_exfil == 1), "critical",
        Esql.outcome_classes >= 3, "critical",
        Esql.outcome_classes >= 2, "high",
        "high"
    ),
    Esql.description = CONCAT(
        "Host ", host.name, " user ", COALESCE(user.name, "?"),
        " | agent ancestry | outcomes: ",
        CASE(Esql.has_cred == 1, "cred ", ""),
        CASE(Esql.has_persist == 1, "persist ", ""),
        CASE(Esql.has_tunnel == 1, "tunnel ", ""),
        CASE(Esql.has_c2 == 1, "c2 ", ""),
        CASE(Esql.has_exfil == 1, "exfil ", ""),
        "| ", TO_STRING(Esql.alert_count), " alerts (",
        TO_STRING(Esql.ai_closed_count), " closed by triage agent)"
    )
| SORT Esql.outcome_classes DESC
| LIMIT 50
```

## Strategy

The rule depends on an enrichment, not on the alert's parent field: the agent may be several
generations up (agent, then shell, then interpreter, then the risky binary). An ingest or
building-block step marks every process event, and therefore every alert, whose ancestry contains
a sanctioned or unsanctioned AI agent or MCP server with `labels.agent_descendant: true` (and
optionally `labels.agent_name`). For example, in Elastic, the "GenAI or MCP Server Child Process
Execution" building block identifies these processes; a generic EDR equivalent is any rule or
pipeline step that walks the ancestry array the EDR provides.

Then the rule keeps only outcome classes that matter regardless of initiator -- credential access,
persistence, tunnelling, C2, exfiltration -- and fires on one high-severity outcome or on two
classes together. The tunnel plus persistence pair is the Elastic case.

`Esql.ai_closed_count` matters here more than anywhere: if the triage agent closed these alerts
because the parent was a trusted agent, that is the exact failure this rule exists to catch, and
it is evidence for the oversight review in [UC-20](../../use-cases/strategic/20-analyst-workflow-optimization.md).

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Two or more outcome classes including tunnelling or exfiltration | Critical |
| Three or more outcome classes | Critical |
| Two outcome classes | High |
| One high or critical outcome alert | High |

## Data Requirements

- **Index:** `.alerts-security.alerts-*`
- **Required fields:** `labels.agent_descendant` (enrichment), `host.name`, `user.name`,
  `process.parent.name`, `destination.domain`, `kibana.alert.rule.threat.tactic.id`,
  `kibana.alert.rule.threat.technique.id`, `kibana.alert.severity`, `kibana.alert.rule.tags`,
  `kibana.alert.rule.building_block_type`, `kibana.alert.workflow_status`,
  `kibana.alert.workflow_tags`, `kibana.alert.uuid`
- **Telemetry prerequisite:** endpoint process events from the EDR with full ancestry (not only the
  direct parent) and command lines, plus network events with process attribution.
- **Agent inventory:** the list of agent and MCP server process signatures the enrichment uses
  (binary names, signers, package paths), maintained with an owner. Unknown agents found by
  inventory (for example via osquery or EDR inventory) go on the list too -- shadow agents are in
  scope.
- **Optional:** `labels.agent_name` for analyst context.

## Notes

- **Blind Spots:**
  - Agents the inventory does not know. The enrichment cannot flag what it cannot recognise; review
    the agent list quarterly against UC-25 inventory findings.
  - Remote agents acting through APIs (no local process tree). Covered by agent-plane audit logs
    and [CORR-8E](corr_8e_agent_tool_call_rate_deviation.md).
  - Outcomes the EDR does not alert on (for example a benign-looking `git push` of secrets).
- **False Positives:**
  - **Developers asking an agent to configure a tunnel or a launch agent on purpose.** Real and
    expected occasionally. The answer is an agent-use policy (what agents may do on endpoints, per
    Sophos) and a fast confirmation loop with the developer -- not an exclusion.
  - **Agents reading credential stores for legitimate tooling** (cloud CLI config, keychain prompts
    for git). Tune the source rule with a narrow, signed-binary exception for the specific tool
    and path; do not exempt the agent.
  - **CI runners using coding agents headless.** Runner hosts produce many agent-descendant alerts;
    tag runner hosts in `lookup-critical-assets` and route their alerts to the platform team's
    queue, still un-closed by default.
- **Tuning:**
  1. Keep the outcome set narrow. Adding Execution or Discovery would flood the rule with routine
     agent work.
  2. Window 1 hour; the Elastic sequence happened within one session.
  3. If high-severity single outcomes are too frequent on developer fleets, require
     `outcome_classes >= 2` for developer-tagged hosts only and keep the single-outcome branch for
     servers.

## Response Guidance

Never auto-close on agent ancestry. Critical alerts are high fidelity: suspend the agent session,
revoke the tokens the agent holds, and consider host isolation through
[UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) -- isolation of a
developer laptop is reversible, but confirm with the user quickly because the most likely cause
of a true positive is an agent acting on injected instructions, and the developer has the context.
High alerts go to a human with the agent's session context from [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
(the agentic-session reconstruction mode) and, where hook logs exist, the tool calls that led to
the outcome.

## Mapping

- **ATT&CK:** T1003 / T1555 / T1552 (credential access); T1543.001 Launch Agent, T1547.001
  Registry Run Keys / Startup Folder (persistence); T1572 Protocol Tunneling; T1090 Proxy; T1567
  Exfiltration Over Web Service.
- **OWASP Agentic Top 10 (2026):** ASI02 Tool Misuse and Exploitation; ASI05 Unexpected Code
  Execution; ASI10 Rogue Agents (STANDARD, 2025-12-09,
  [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)).
- **ATLAS:** agentic techniques apply when the cause is injected instructions; pin IDs to the ATLAS
  release you use (counts and versions conflict across sources).

## Validation

On a lab developer host with a sanctioned coding agent, have the agent (via a scripted prompt in a
test repository) start a quick tunnel and write a user launch agent or Startup-folder entry.
Expected: two source alerts flagged `agent_descendant`, one CORR-8A critical. Negative: let the
agent run a normal build and test cycle for an hour; expect no CORR-8A alert.

## Related

- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) -- owns the base rules and the ancestry enrichment
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) -- agent identity schema
- [Signal Quality Scoring](../../concepts/signal-quality-scoring.md) -- agent-ancestry dimension
- [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)
