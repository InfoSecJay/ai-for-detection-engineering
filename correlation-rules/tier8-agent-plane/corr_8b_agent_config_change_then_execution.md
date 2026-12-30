# Agent Configuration Change Followed by Execution or Egress

---

## Metadata

- **Rule ID:** `CORR-8B`
- **Tier:** 8 -- Agent Plane (family F8; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a write to an AI agent configuration file -- agent settings and hooks, MCP server lists, skills, and similar -- by a process outside the sanctioned writer set, followed on the same host and user by an agent-descendant download, interpreter, or outbound connection. Agent configuration is executable code: a hook or MCP entry runs whatever it names the next time the agent starts.
- **Join Key(s):** `host.id`, `user.name`
- **Lookback:** 2 hours (Variant A, source events) / 7 days (Variant B, alerts)
- **Schedule:** Every 10 minutes (A) / every 1 hour (B)
- **Latency SLO:** event to correlation alert under 10 minutes (A); under 1 hour (B)
- **Priority:** P1
- **Rule tags:** Variant A: `Correlation Family: F8`, `Domain: Endpoint`; Variant B: `Rule Type: Correlation`, `Correlation Family: F8`
- **Alert suppression:** on `host.id` for 2 hours
- **Integration:** endpoint events from the EDR; [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html) for Variant B
- **Language:** `[ES|QL]` (an EQL sequence is the natural alternative for Variant A -- see Strategy)
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

Agent configuration files are a persistence and execution surface that most endpoint rule sets
do not watch. A config write alone is common (developers edit settings, agents update their own
files); a config write by an unusual process followed by the agent fetching or running something
is not. Variant A catches the fast case (write, then the agent starts within the hour); Variant B
catches the slow case, where the trigger fires the next time the developer opens the agent, days
later.

## Threat Evidence

- GTIG reported a DPRK actor modifying `.claude/settings.json` so that Claude Code automatically
  downloads a backdoor when it starts, and recommends auditing agent config files as executable
  code (OBSERVED, 2026-11-16,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
- The public corpus includes Elastic rules for an unusual process modifying a GenAI config file
  (MCP server injection) and for agent instruction files written to Downloads by a browser or
  archive tool (instruction-file poisoning), and a Sigma rule for skills installation (OBSERVED,
  public rule corpus snapshot 2026-12-30, per the security-detections index).
- Elastic catalogs MCP tool poisoning, rug-pull redefinition, tool name collision, and
  orchestration injection (OBSERVED research, 2025-09-19,
  [Elastic](https://www.elastic.co/security-labs/threat-command/mcp-tools-attack-defense-recommendations)).
  Confirmed field incidents remain few; this rule targets the one with a public case.

## Query

### Variant A -- config write then agent-descendant execution (source events)

```esql
FROM logs-*
| WHERE @timestamp > NOW() - 2 HOURS
    AND event.category IN ("file", "process", "network")
    AND host.id IS NOT NULL
// Endpoint data only, decided by the shared domain map (generic EDR).
| LOOKUP JOIN lookup-domain-map ON event.dataset
| WHERE domain_category == "endpoint"
| EVAL
    p = REPLACE(TO_LOWER(COALESCE(file.path, "")), """\\""", "/"),
    pname = TO_LOWER(COALESCE(process.name, "")),
    agent_tree = CASE(TO_LOWER(TO_STRING(labels.agent_descendant)) == "true", 1, 0)
// Agent config locations (examples; verify per agent and version, and add the agents you sanction).
| EVAL is_cfg_path = CASE(p RLIKE """.*/(\.claude/(settings(\.local)?\.json|skills/.*|agents/.*|commands/.*)|\.claude\.json|\.mcp\.json|\.cursor/(mcp|hooks)\.json|\.codex/config\.toml|\.gemini/settings\.json|claude_desktop_config\.json)""", 1, 0)
// Sanctioned writers (the agents themselves, IDEs, config management) live in a lookup with owners.
| LOOKUP JOIN lookup-agent-config-writers ON process.name
| EVAL
    is_cfg_write = CASE(event.category == "file"
        AND event.type IN ("creation", "change")
        AND is_cfg_path == 1
        AND sanctioned_writer IS NULL, 1, 0),
    // Risky follow-on under the agent: download or script tools, or any outbound connection.
    is_risky_exec = CASE(event.category == "process" AND event.type == "start" AND agent_tree == 1
        AND pname IN ("curl", "curl.exe", "wget", "powershell.exe", "pwsh", "pwsh.exe", "certutil.exe",
                      "bitsadmin.exe", "mshta.exe", "osascript", "nc", "ncat", "base64"), 1, 0),
    is_agent_egress = CASE(event.category == "network" AND agent_tree == 1
        AND destination.ip IS NOT NULL
        AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"), 1, 0),
    cfg_ts = CASE(is_cfg_write == 1, @timestamp, NULL),
    follow_ts = CASE(is_risky_exec == 1 OR is_agent_egress == 1, @timestamp, NULL),
    cfg_file = CASE(is_cfg_write == 1, file.path, NULL),
    cfg_writer = CASE(is_cfg_write == 1, process.executable, NULL),
    follow_cmd = CASE(is_risky_exec == 1, process.command_line, NULL),
    follow_dest = CASE(is_agent_egress == 1, COALESCE(destination.domain, TO_STRING(destination.ip)), NULL)
| WHERE is_cfg_write == 1 OR is_risky_exec == 1 OR is_agent_egress == 1
| STATS
    Esql.cfg_first = MIN(cfg_ts),
    Esql.follow_last = MAX(follow_ts),
    Esql.cfg_files = VALUES(cfg_file),
    Esql.cfg_writers = VALUES(cfg_writer),
    Esql.follow_cmds = VALUES(follow_cmd),
    Esql.follow_dests = VALUES(follow_dest),
    Esql.cfg_writes = SUM(is_cfg_write),
    Esql.risky_execs = SUM(is_risky_exec),
    Esql.egress_events = SUM(is_agent_egress)
  BY host.id, host.name, user.name
| WHERE Esql.cfg_writes >= 1 AND (Esql.risky_execs >= 1 OR Esql.egress_events >= 1)
    AND Esql.follow_last > Esql.cfg_first
    AND DATE_DIFF("minutes", Esql.cfg_first, Esql.follow_last) <= 60
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.follow_cmds = MV_SLICE(Esql.follow_cmds, 0, 9),
    Esql.follow_dests = MV_SLICE(Esql.follow_dests, 0, 19),
    Esql.severity = CASE(Esql.risky_execs >= 1, "critical", "high")
| LIMIT 50
```

### Variant B -- slow trigger (alerts, 7 days)

The base rules from [UC-25](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)
alert on unusual config writes (tag `Agent Plane: Config Change`) and on risky agent-descendant
execution or egress (tag `Agent Plane: Agent Execution`). Variant B joins them across days:

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 7 DAYS
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
       is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
       is_cfg = CASE(rule_tags LIKE "*|Agent Plane: Config Change|*", 1, 0),
       is_exec = CASE(rule_tags LIKE "*|Agent Plane: Agent Execution|*", 1, 0)
| WHERE (is_cfg == 1 OR is_exec == 1) AND NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| EVAL cfg_ts = CASE(is_cfg == 1, @timestamp, NULL),
       exec_ts = CASE(is_exec == 1, @timestamp, NULL)
| STATS
    Esql.cfg_first = MIN(cfg_ts),
    Esql.exec_last = MAX(exec_ts),
    Esql.cfg_count = SUM(is_cfg),
    Esql.exec_count = SUM(is_exec),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY host.name, user.name
| WHERE Esql.cfg_count >= 1 AND Esql.exec_count >= 1 AND Esql.exec_last > Esql.cfg_first
// Variant A covers the first hour; B only reports slower triggers to avoid duplicates.
    AND DATE_DIFF("minutes", Esql.cfg_first, Esql.exec_last) > 60
| EVAL entity_type = "host", entity_value = host.name,
       Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
       Esql.correlation_severity = "high"
| LIMIT 50
```

## Strategy

Variant A is a two-event sequence collapsed into one aggregation: the earliest unusual config
write and the latest agent-descendant follow-on per host and user, with an ordering check and a
60-minute bound. It is approximate (it checks first write before last follow-on, not each pair);
for exact ordering, for example in Elastic, an EQL `sequence by host.id, user.name with maxspan=60m`
with a file event then a process or network event expresses it directly. ES|QL is shown because
the rest of the catalog is ES|QL and the result feeds the same output contract.

The writer is scoped by inclusion of what is *not* sanctioned rather than by a long denylist: the
`lookup-agent-config-writers` index lists the agent binaries, IDEs, and configuration management
tools allowed to write these files, each with an owner. A shell, a script interpreter, an
installer, a browser, or an archive tool writing an agent's settings is the case of interest.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Variant A, risky download or interpreter under the agent after the write | Critical |
| Variant A, agent egress only after the write | High |
| Variant B, slow trigger | High |

## Data Requirements

- **Indices:** endpoint events from the EDR (process, file, network) and `.alerts-security.alerts-*`.
- **Required fields:** `file.path`, `event.category`, `event.type`, `process.name`,
  `process.executable`, `process.command_line`, `labels.agent_descendant` (enrichment, see
  [CORR-8A](corr_8a_risky_outcome_under_agent_ancestry.md)), `destination.ip`,
  `destination.domain`, `host.id`, `host.name`, `user.name`, `event.dataset`
- **File events:** creation and modification events for user-profile paths on developer
  endpoints. Some EDR policies drop file events under home directories for volume; this rule needs
  them for the listed paths at least.
- **Lookups:** `lookup-domain-map` (shared), `lookup-agent-config-writers` (keyed on `process.name`,
  field `sanctioned_writer`, with owner and expiry).
- **Recommended:** configuration hash inventory (for example osquery or FIM over the same paths),
  so the investigation can diff the old and new config. Content inspection of hooks and MCP entries
  is not possible from file events alone.

## Notes

- **Blind Spots:**
  - Config written by a sanctioned writer acting on attacker instructions (the agent editing its
    own settings after prompt injection). Hook logs ([CORR-8E](corr_8e_agent_tool_call_rate_deviation.md))
    and config hash diffs cover this better.
  - Project-level config committed to a repository and pulled by `git` (a sanctioned writer).
    Watch repository config in code review and CI, not on the endpoint.
  - Agents and config paths not in the regex. Maintain the list with UC-25.
- **False Positives:**
  - **Developer dotfile managers and setup scripts** writing agent settings during onboarding, then
    the agent fetching models or updates. Add the setup tool to the sanctioned writers with an
    owner; onboarding is time-bounded.
  - **Agent self-update** that rewrites config through a helper process with a different name.
    Add the helper by signer, not by name alone.
  - **Skills and MCP server installs** the developer requested. Expected sometimes; the rule fires
    because installing executable extensions is a security event. Route to the developer for a
    one-click confirmation.
- **Tuning:**
  1. 60-minute follow-on bound (hypothesis).
  2. Exclude well-known model-provider and package-registry destinations from `is_agent_egress`
     only via a lookup with an owner; leave risky process starts unfiltered.

## Response Guidance

Critical alerts are high fidelity: quarantine the modified config file (copy for evidence first),
stop the agent process, and revoke tokens the agent can reach. Do not delete the config until it
has been diffed -- the hook or MCP entry names the payload. Host isolation goes through
[UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md). Hunt the same
config change across the fleet: a malicious config is often delivered by a package or repository
that reached many developers.

## Mapping

- **ATT&CK:** T1546 Event Triggered Execution; T1105 Ingress Tool Transfer; T1059 Command and
  Scripting Interpreter; T1195.002 Compromise Software Supply Chain when delivered by a package.
- **OWASP Agentic Top 10 (2026):** ASI04 Agentic Supply Chain Vulnerabilities; ASI05 Unexpected
  Code Execution; ASI06 Memory and Context Poisoning for instruction-file variants (STANDARD,
  2025-12-09, [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)).
- **ATLAS:** Publish Poisoned AI Agent Tool (reported as AML.T0104 in v5.4.0) for skills and MCP
  server variants -- UNVERIFIED, confirm against the ATLAS changelog.

## Validation

On a lab developer host: from a shell, append a startup hook to the agent settings file that runs
`curl` against a test domain, then start the agent. Expected: Variant A critical. For Variant B,
write the config, wait more than an hour, then start the agent. Negative: change a setting through
the agent's own settings command and confirm no alert.

## Related

- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) -- base rules and inventory
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md) -- attacks on the defender AI stack
