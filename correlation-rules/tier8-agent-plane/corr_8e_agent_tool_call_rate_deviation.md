# Agent Tool-Call Rate Deviation With Corroboration

---

## Metadata

- **Rule ID:** `CORR-8E`
- **Tier:** 8 -- Agent Plane (family F8; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Two layers. Layer 1 is a building block over coding-agent hook logs or MCP gateway logs: an MCP server or agent whose tool-call count or tool diversity for a user deviates sharply from its own 14-day hourly baseline. Layer 2 alerts only when that deviation coincides with at least one independent alert on the same host or user within 2 hours. Deviation alone is not an incident; deviation plus corroboration is worth an analyst.
- **Join Key(s):** Layer 1: `mcp.server.id`, `user.id`; Layer 2: `host.name`, `user.name`
- **Lookback:** Layer 1: 14 days baseline / last complete hour; Layer 2: 2 hours
- **Schedule:** Layer 1 hourly (at a few minutes past the hour); Layer 2 every 15 minutes
- **Latency SLO:** event to correlation alert under 1 hour (Layer 1); under 15 minutes (Layer 2)
- **Priority:** P2
- **Rule tags:** Layer 1: `Agent Plane: Tool-Call Deviation`, `Correlation Family: F8` (building block); Layer 2: `Rule Type: Correlation`, `Correlation Family: F8`
- **Alert suppression:** on `entity_value` for 2 hours
- **Integration:** agent hook logs or MCP gateway logs; [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

An agent's normal is narrow: a fixed set of tools, a typical cadence, one owner. A hijacked agent
(injected instructions, poisoned tool definition, rug-pulled MCP server) shows up first as a change
in what it calls and how often. But agents are also bursty by nature -- one big refactor or a new
project changes the numbers. Requiring an independent alert on the same entity keeps this rule out
of the analyst queue unless something else already looks wrong.

## Threat Evidence

- Datadog describes an MCP anomaly rule that signals when the executed tool-call count for an MCP
  server deviates from baseline (VENDOR-CLAIM, undated,
  [Datadog](https://datadoghq.com/blog/mcp-detection-rules)).
- Public AI-platform audit rules use the same primitives: Codex MCP tool diversity in 30 minutes,
  first-seen user and MCP tool, first-seen MCP app (OBSERVED, public rule corpus snapshot
  2026-12-30, per the security-detections index).
- Elastic's Cursor hooks approach writes JSONL for shell commands, MCP tool calls, file reads and
  edits, and sub-agent and session events (no prompt content) into a `logs-ai_hooks-*` data stream;
  it is sensor-only, fails open, and can be tampered with by admin users, so a silent host is a
  signal (VENDOR-CLAIM, 2026-08-11,
  [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)).
- MCP attack research: tool poisoning, rug-pull redefinition, tool name collision (OBSERVED
  research, 2025-09-19,
  [Elastic](https://www.elastic.co/security-labs/threat-command/mcp-tools-attack-defense-recommendations));
  one 2026 study found some MCP clients highly susceptible to cross-tool poisoning (OBSERVED
  research, 2026-03, [arXiv](https://arxiv.org/html/2603.21642)). Confirmed field incidents remain
  few, which is why this rule is gated on corroboration.

## Query

### Layer 1 -- deviation from the server's own baseline (building block)

Field names below follow the agent-plane schema in [UC-25](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)
(`mcp.server.id`, `mcp.tool.name`). OpenTelemetry GenAI conventions are still in Development
status, so pin your own mapping (STANDARD, Development,
[OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)).

```esql
FROM logs-ai_hooks-*, logs-mcp_gateway-*
| WHERE @timestamp > NOW() - 14 DAYS
    AND @timestamp < DATE_TRUNC(1 hour, NOW())       // complete hours only
    AND event.action == "tool_call"
    AND mcp.server.id IS NOT NULL
| EVAL hour = DATE_TRUNC(1 hour, @timestamp),
       eval_hour = DATE_TRUNC(1 hour, NOW() - 1 HOUR)
// Stage 1: calls and distinct tools per server, user, and hour
| STATS
    calls = COUNT(*),
    tools = COUNT_DISTINCT(mcp.tool.name),
    tool_names = VALUES(mcp.tool.name),
    hosts = VALUES(host.name),
    users = VALUES(user.name)
  BY mcp.server.id, user.id, hour, eval_hour
| EVAL
    is_current = CASE(hour == eval_hour, 1, 0),
    hist_calls = CASE(hour < eval_hour, calls, NULL),
    hist_tools = CASE(hour < eval_hour, tools, NULL),
    cur_calls = CASE(hour == eval_hour, calls, NULL),
    cur_tools = CASE(hour == eval_hour, tools, NULL),
    cur_tool_names = CASE(hour == eval_hour, tool_names, NULL),
    hist_tool_names = CASE(hour < eval_hour, tool_names, NULL)
// Stage 2: baseline versus the last complete hour
| STATS
    Esql.baseline_hours = COUNT(hist_calls),
    Esql.baseline_p95_calls = PERCENTILE(hist_calls, 95),
    Esql.baseline_median_calls = MEDIAN(hist_calls),
    Esql.baseline_max_tools = MAX(hist_tools),
    Esql.current_calls = MAX(cur_calls),
    Esql.current_tools = MAX(cur_tools),
    Esql.current_tool_names = VALUES(cur_tool_names),
    Esql.baseline_tool_names = VALUES(hist_tool_names),
    Esql.hosts = VALUES(hosts),
    Esql.users = VALUES(users),
    Esql.current_present = MAX(is_current)
  BY mcp.server.id, user.id
| WHERE Esql.current_present == 1
| EVAL
    is_new_server = CASE(Esql.baseline_hours == 0, 1, 0),
    // Hypotheses: 3x the 95th percentile with a floor of 50 calls, or 3+ more distinct tools
    // than the busiest baseline hour.
    is_rate_dev = CASE(Esql.baseline_hours >= 24 AND Esql.current_calls >= 50
        AND Esql.current_calls >= 3 * Esql.baseline_p95_calls, 1, 0),
    is_diversity_dev = CASE(Esql.baseline_hours >= 24
        AND Esql.current_tools >= Esql.baseline_max_tools + 3, 1, 0)
| WHERE is_rate_dev == 1 OR is_diversity_dev == 1 OR is_new_server == 1
| EVAL
    entity_type = "agent_server_user",
    entity_value = CONCAT(mcp.server.id, "|", user.id),
    Esql.deviation = CONCAT(
        CASE(is_rate_dev == 1, "rate ", ""),
        CASE(is_diversity_dev == 1, "diversity ", ""),
        CASE(is_new_server == 1, "new-server", ""))
| LIMIT 100
```

`CHANGE_POINT` could replace the percentile comparison for a smoother baseline; it is preview in
recent versions with minimum-sample constraints -- verify against release notes before relying on
it. For simple first-seen server or tool cases, for example in Elastic, a native new-terms rule is
cheaper than this query.

### Layer 2 -- deviation corroborated by an independent alert

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 2 HOURS
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
       is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
       is_dev = CASE(rule_tags LIKE "*|Agent Plane: Tool-Call Deviation|*", 1, 0)
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Corroborators: any non-building-block alert from a different rule, or a high/critical BBR.
| EVAL is_corrob = CASE(is_dev == 0 AND (kibana.alert.rule.building_block_type IS NULL
        OR kibana.alert.severity IN ("high", "critical")), 1, 0)
| WHERE is_dev == 1 OR is_corrob == 1
| EVAL entity_key = COALESCE(host.name, user.name)
| WHERE entity_key IS NOT NULL
| STATS
    Esql.deviation_count = SUM(is_dev),
    Esql.corroborating_count = SUM(is_corrob),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.servers = VALUES(mcp.server.id),
    Esql.users = VALUES(user.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY entity_key
| WHERE Esql.deviation_count >= 1 AND Esql.corroborating_count >= 1
| EVAL
    entity_type = "host_or_user",
    entity_value = entity_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(Esql.corroborating_count >= 3, "high", "medium")
| LIMIT 50
```

## Strategy

Layer 1 compares each MCP server and user pair with its own history, hour by hour, using the
95th percentile of past hourly call counts and the busiest past hour's tool diversity. It
evaluates only the last complete hour so partial hours do not look like drops. New servers (no
baseline) are flagged too, because a first-seen connector is a detection point on its own. Every
Layer 1 alert is a building block.

Layer 2 asks whether anything independent agrees: an endpoint, identity, or cloud alert on the same
host or user within two hours. One corroborator gives medium, three give high. A deviation with
credential-access or egress corroboration should also appear in [CORR-8A](corr_8a_risky_outcome_under_agent_ancestry.md)
when the process tree shows the agent; the two views reinforce each other in UC-12.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Layer 2: deviation plus 3+ corroborating alerts | High |
| Layer 2: deviation plus 1-2 corroborating alerts | Medium |
| Layer 1 alone | Building block (no page) |

## Data Requirements

- **Indices:** coding-agent hook logs (for example `logs-ai_hooks-*`, as in Elastic's Cursor
  example), MCP gateway or server JSON-RPC logs (`logs-mcp_gateway-*` is a placeholder name), and
  `.alerts-security.alerts-*`.
- **Required fields:** `event.action`, `mcp.server.id`, `mcp.tool.name`, `user.id`, `user.name`,
  `host.name`, `@timestamp`; alerts: `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`,
  `kibana.alert.severity`, `kibana.alert.uuid`.
- **Baseline volume:** at least 24 hourly buckets per server and user before the rate branches
  arm; the rule ignores pairs without that history except for the new-server flag.
- **Precompute (recommended at scale):** the `agent-toolcall-hourly` rollup from transform
  [TF-04](../../transforms/tf-04-agent-toolcall-hourly.md) replaces Layer 1's 14-day raw scan;
  the rewritten Layer 1 query is in that file.
- **Sensor health:** hooks fail open and can be disabled. Monitor per-host hook event volume and
  alert when a host that reported events goes silent (owned by UC-25); without that, an attacker
  disables the sensor and this rule sees nothing.
- **Privacy:** hook and gateway logs here carry tool names and arguments, not prompt content. Keep
  it that way unless a privacy review approves more; apply field-level security to arguments.

## Notes

- **Blind Spots:**
  - Agents whose clients have no hooks and no gateway (stdio MCP servers leave no network
    indicator; process telemetry from the EDR is the fallback, as public rule authors note).
  - Low-and-slow hijacks that stay within baseline rate and tool set (a single exfiltrating call).
  - Deviations with no corroborating alert -- by design; they remain visible as building blocks
    for hunting and UC-12.
- **False Positives:**
  - **New projects, large refactors, and onboarding** produce real rate and diversity jumps. The
    corroboration requirement absorbs most; what is left usually has a benign corroborator from a
    developer host (see Sophos on coding agents tripping behavior rules,
    [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry), OBSERVED, telemetry June 2026).
  - **MCP server upgrades** that add tools change diversity for every user at once. Detect fleet-wide
    simultaneous deviation for one server and treat it as a change event (but review the new tool
    definitions -- that is also what a rug-pull looks like).
  - **CI agents** with spiky batch schedules. Baseline per user ID; CI identities have their own.
- **Tuning:**
  1. `3 x p95` with a 50-call floor, and `+3 tools`, are hypotheses. Measure per server class.
  2. Shorten the baseline to 7 days for fast-changing developer populations.
  3. Narrow Layer 2 corroborators to specific tactics (credential access, exfiltration, C2) if
     medium alerts are too frequent.

## Response Guidance

Medium and high alerts go to a human with the agent's recent tool-call sequence (from hook logs)
and the corroborating alerts, reconstructed by [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
in its agentic-session mode. Reasonable reversible steps through [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md):
disable the MCP server for that user, revoke the server's OAuth grant or token, and pin the server
to its last reviewed version. Compare current tool definitions with the reviewed ones; a changed
definition is evidence of a rug-pull.

## Mapping

- **ATT&CK:** depends on corroborating alerts (`Esql.technique_ids`).
- **OWASP Agentic Top 10 (2026):** ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation;
  ASI04 Agentic Supply Chain Vulnerabilities (rug-pull servers); ASI10 Rogue Agents (STANDARD,
  2025-12-09, [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)).
- **ATLAS:** agentic tool-invocation and tool-poisoning techniques; pin IDs to the ATLAS release
  you use (counts and versions conflict across sources).

## Validation

With 14 days of baseline for a test MCP server and user in a lab: in one hour, drive the agent to
call five tools it has never used and three times its usual count, and trigger one independent
endpoint alert on the same host (for example an Atomic Red Team discovery test). Expected: Layer 1
building block, Layer 2 medium. Negative: same deviation without the endpoint alert; expect Layer 1
only.

## Related

- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) -- hook telemetry, schema, sensor health
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) -- agent identities and owners
- [Entity Behavior Profile](../../concepts/entity-behavior-profile.md) -- deterministic baselines
- [Domain-Aware Entity Framework](../../concepts/domain-aware-entity-framework.md) -- AI agents and NHIs
