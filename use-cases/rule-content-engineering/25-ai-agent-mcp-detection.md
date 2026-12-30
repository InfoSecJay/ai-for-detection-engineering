# UC-25: AI Agent, MCP, and Coding-Agent Activity Detection

## Category

Rule Content Engineering

## Summary

Every developer endpoint now runs AI coding agents, AI CLIs, and local MCP servers, and attackers have learned to drive them: malware that invokes installed AI CLIs with permission-bypass flags, agent configuration files modified to fetch a backdoor, stolen model API keys resold as compute. The deterministic content for this surface now ships from vendors. What remains for AI is the question every alert under an agent process raises: is this a sanctioned agent doing sanctioned work, a sanctioned agent that has been hijacked, or an attacker's own agentic framework? This use case owns the telemetry plan, the coverage model (OWASP Top 10 for Agentic Applications and MITRE ATLAS), and that disambiguation, without ever exempting risky behavior because a trusted agent is in the process tree.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- Improving and maintaining telemetry quality (agent telemetry, agent-descendant flag, inventory). Tier 3 -- Advanced TTP coverage (attacks through and on AI agents, correlation Tier 8, disambiguation) |
| AI delegation ceiling (2027) | A2 Propose -- the AI proposes a disambiguation verdict, a routing change, or a tuning candidate; a human approves. It never closes or suppresses an alert. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | Agent telemetry ingested with 95% or more completeness for the inventoried agent surface; disambiguation tested on a golden set that includes benign coding-agent activity, hijacked-agent replays, and agentic-framework alert bursts, with false-benign rate reported separately ([Roadmap](../../maturity-model/roadmap.md)) |
| Demotion trigger | A coverage gap found post-incident on an agent-targeted attack; a silent agent-hook host not alerted; any disambiguation verdict that led to closing or suppressing a credential-access, persistence, tunnel, or secret-egress alert |
| Commodity check | Prebuilt GenAI and AI-agent detection rules are vendor content in 2027 (for example, Elastic describes 143 rules tagged "Domain: GenAI" in 9.6, VENDOR-CLAIM, see References). Remaining to build: the environment's agent policy and inventory, the agent-descendant flag wiring, agent-spawned alert disambiguation, and agent-config review |

## Problem Statement

Three threat models share this telemetry and must be kept apart, because they call for different responses:

1. **Your own agents and AI tooling, abused.** A sanctioned coding agent, AI CLI, or MCP server is driven by malware, a poisoned instruction file, a malicious MCP tool, or a modified configuration. The agent is the instrument; the operator is elsewhere.
2. **LLM-callout malware.** Malware that calls a model API at runtime to generate commands or rewrite itself. GTIG documented PROMPTFLUX, PROMPTSTEAL, and PROMPTLOCK and assessed the class as nascent; PROMPTFLUX itself was experimental with no compromise capability (OBSERVED, 2025-11-05, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)), and Marcus Hutchins argued the hype was overblown (PRACTITIONER-OPINION, 2025-11; contemporaneous coverage at [The Hacker News](https://thehackernews.com/2025/11/google-uncovers-promptflux-malware-that.html)). Egress to model APIs from hosts that have no reason to call them is the detection angle; the gateway and DNS layers below carry it.
3. **Attacker-operated agentic frameworks.** ARTEX, CyberStrikeAI, Cairn, PentAGI, HexStrike and similar frameworks run ordinary post-exploitation at machine tempo. They are not agents in your inventory. Their detection is tempo and correlation work owned by correlation Tier 7 and [UC-12](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md); see [Agentic Offense for Detection Engineers](../../concepts/agentic-offense-for-detection-engineers.md). They appear here only as one answer to the disambiguation question.

The incidents that make this a 2027 priority:

| Incident | What happened | Status |
|---|---|---|
| s1ngularity / Nx | Malicious Nx npm versions (live about 5 hours) ran a postinstall script that invoked locally installed Claude Code, Gemini CLI, and Amazon Q with permission-bypass flags (`--dangerously-skip-permissions`, `--yolo`) and a prompt to hunt `.env` files, SSH keys, wallets, and GitHub tokens, then exfiltrated to public repositories | OBSERVED, 2025-08-26 to 2025-09-01, [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package), [Okta](https://www.okta.com/blog/threat-intelligence/the-s1ngularity-attack--when-attackers-prompt-your-ai-agents-to/) |
| Agent config backdoor | A DPRK actor (MIDNIGHT NEPTUNE) modified `.claude/settings.json` so the coding agent auto-downloaded a backdoor at startup | OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) |
| Living off the coding agent | On a macOS developer endpoint, shells under Claude Code reached ephemeral tunnels including a Cloudflare quick tunnel and installed LaunchAgent persistence; no single rule covered the sequence; the authors warn not to auto-close high-severity outcomes because a trusted agent is in the tree | OBSERVED, 2026-08-07, [Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) |
| LLMjacking | Stolen model API keys used for compute fraud above $100k in a single day (worst case about $1M); LiteLLM CVE-2026-40217 sandbox escape; "burn and rotate" short-lived service accounts | OBSERVED, 2026-11-16, GTIG above |
| AI evaluation sandboxes as attack surface | A financially motivated actor attacked about 30 AI vendors in about four days through evaluation sandboxes to steal API keys; Anthropic's takeaway is that AI API keys are production credentials | OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026) |
| Dataset-pipeline breach | An autonomous agent breached a dataset-processing pipeline (about 17,600 reconstructed actions). Elastic mapped the stages to existing rules, including "GenAI process accessing sensitive files" and "GenAI process connecting to unusual domain", alongside web-server child process, environment-variable secret collection, and Kubernetes secret access from a pod service account | OBSERVED as reported by the affected parties and relayed by Elastic; primaries not independently verified, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) |
| MCP attack classes | Tool poisoning, rug-pull redefinition, tool name collision, orchestration injection; CVE-2025-6514 (mcp-remote) and CVE-2025-49596 (MCP Inspector) | OBSERVED research and CVEs, 2025-09-19, [Elastic](https://www.elastic.co/security-labs/threat-command/mcp-tools-attack-defense-recommendations); confirmed field incidents remain few |

And the false-positive side, which is just as real: legitimate coding agents trip adversary rules. In a 7-day June 2026 window Sophos saw coding agents (Claude Code, Cursor, Codex, skill packs) behind blocking hits that were about 56% Credential Access and 29% Execution: DPAPI browser-data decrypt through PowerShell, `cmdkey /list` under `--dangerously-skip-permissions`, certutil then bitsadmin after a block, a VBScript written to the Startup folder (OBSERVED, vendor telemetry, short window, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Sophos's conclusion is the policy this use case enforces: keep rules on risky behavior regardless of whether a human or an agent started it, tune only known-good agent signatures, and define what agents may do on endpoints.

Why deterministic tooling alone does not settle it: a rule can flag "credential file read by a process descended from an AI CLI". It cannot say whether that read was the developer asking the agent to fix an AWS profile, a poisoned `AGENTS.md` steering the agent, an npm postinstall driving the CLI headlessly, or a framework operator who happens to have launched an AI tool. Answering that means reading the session: the parent chain, the interactivity, the instruction files and configuration in play, the tool calls before and after, and whether the agent is in the inventory. That reading is the AI contribution.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

Telemetry, owned by [Pillar 1, section 1.4](../../prerequisites/01-data-foundations.md#14-ai-and-agent-telemetry). Each layer is a separate maturity step, not one "AI logging" item:

| Layer | Source | Minimum for this use case | Tier |
|---|---|---|---|
| Endpoint behavior of agent processes | EDR process, file, network, and DNS events with full ancestry and command lines | Required. Stdio MCP servers leave no network indicator; process telemetry is the reliable view | 1 |
| Agent-descendant process flag | Enrichment at ingest or a building block rule that marks any event or alert whose ancestry includes an AI agent, AI CLI, or MCP server (for example, Elastic's "GenAI or MCP Server Child Process Execution" building block) | Required. Context for correlation and triage, never an exemption | 1 |
| Inventory | osquery or EDR software inventory of AI CLIs, IDE agents, local LLM runtimes, MCP server definitions, and agent config files | Required. "Sanctioned" is meaningless without it | 0-1 |
| Coding-agent hooks logs | Hook scripts that emit shell commands, MCP tool calls, file reads and edits, sub-agent and session events (no prompts). For example, Elastic ships these to a `logs-ai_hooks-*` data stream (VENDOR-CLAIM, 2026-08-11, [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)). Hooks fail open and admins can tamper, so a silent host is a signal | Strongly recommended | 2-3 |
| AI gateway logs | One wide event per model call: user, app, model, tokens, latency, policy verdict; DNS and egress by process as fallback | Recommended; the core shadow-AI and LLMjacking signal | 2-3 |
| AI platform audit logs | Provider admin and org audit, cloud model invocation logs. Anthropic audit logs cover admin and account activity but not prompt content; Bedrock is the most complete (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)) | Recommended | 2 |
| MCP server or gateway logs | JSON-RPC tool calls with caller identity | Where available; rare in practice | 3 |
| Prompt and response content | Provider content logs where enabled | Optional; needs privacy review ([Privacy and Data Handling](../../docs/privacy-and-data-handling.md)) | 3 |

Deterministic content and governance that must exist before AI is applied:

- **Vendor or authored rules for the agent surface**, deployed and tuned: AI CLI started with permission-bypass flags; GenAI process accessing sensitive files; GenAI process connecting to an unusual domain; unusual process modifying a GenAI or MCP config file; instruction files (`AGENTS.md`, `CLAUDE.md`) written by a browser or archive tool; package-runtime secret access followed by an IMDS request; local LLM runtimes and model files for inventory (OBSERVED, public rule corpus snapshot 2026-12-30). These are deterministic rules; AI does not write them at runtime.
- **Agent-plane correlation**, owned by [correlation Tier 8](../../correlation-rules/tier8-agent-plane/) in the [catalog](../../correlation-rules/correlation-rule-catalog.md): risky outcome under AI-agent ancestry; agent config change followed by execution or egress; AI CLI with bypass flags from a non-interactive parent with secret access; AI credential theft followed by anomalous model usage; MCP or agent tool-call rate deviation with corroboration.
- **Agent identity as a typed principal.** Agents, their owners, purpose, and tool allowlists live in the identity layer owned by [UC-33](../ai-assisted-triage/33-identity-nhi-resolution.md) and the [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md). Agent behavior baselines are precomputed per the [Entity Behavior Profile](../../concepts/entity-behavior-profile.md) concept.
- **A written agent endpoint policy**: which agents are sanctioned, on which hosts, with which flags and MCP servers allowed. Bypass flags blocked by policy where the tool supports it.
- **Agent config files treated as executable code**: integrity monitoring on `.claude/settings.json`, MCP server definitions, skills and plugin directories, and instruction files; review on change ([Pillar 6, section 6.8](../../prerequisites/06-agent-infrastructure.md#68-securing-the-defenders-ai-stack-tier-0-inventory-tier-2-controls-tier-3-detection)).
- **Model API keys as production credentials**: vaulted, scoped per agent, rotated, with billing and usage anomaly alerts.

If the agent-descendant flag and the inventory do not exist, stop here; disambiguation without them is guessing.

## Where AI Adds Value

### 1. Agent-spawned alert disambiguation (the core)

For every alert whose ancestry includes an AI agent, or whose entity is an agent principal, the AI reads the session and proposes one of five classes, with cited evidence:

| Class | Typical evidence | Proposed routing (human approves) |
|---|---|---|
| **Sanctioned agent, sanctioned work** | Agent in inventory on an approved host; interactive session from the owning developer; action consistent with the task visible in hooks logs; no bypass flag; no egress to new destinations | Keep the alert; propose a narrow tuning candidate keyed on the known-good signature (binary hash or signer plus exact command shape), never on the parent alone. Goes to [UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md) |
| **Sanctioned agent, hijacked** | Non-interactive parent (package manager postinstall, cron, CI runner, browser download); bypass flag; instruction file or config changed shortly before; secret read followed by egress or IMDS; tool description changed between sessions | Escalate; open a case with the config diff and the parent chain; candidate containment goes through [UC-38](../ai-assisted-triage/38-reversibility-gated-response.md) |
| **Unsanctioned or shadow agent** | AI CLI, local LLM runtime, or MCP server not in inventory; personal login; gateway shows an unknown app or key | Route to the AI platform owner; risky behavior still alerts on its own merits |
| **Attacker framework (not an agent of yours)** | Intent identifiers and echo banners in command lines; alert burst across many rules in minutes; no agent in the ancestry, or an AI tool launched from an attacker foothold | Hand to correlation Tier 7 and [UC-12](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md); treat as an active intrusion |
| **Cannot determine** | Missing hooks logs, silent host, no inventory record | Default to the alert's own severity; flag the telemetry gap |

The rule that does not bend: **the verdict changes routing and context, not whether a risky behavior alerts.** Credential access, persistence, reverse tunnels, and secret-read-then-egress keep alerting in every class (Sophos and Elastic, above). A "sanctioned work" verdict on a credential-access alert produces a tuning *candidate* for a human, scoped to an exact signature, and that candidate must pass the [UC-18](18-rule-quality-assessment.md) review gate and [UC-26](26-continuous-detection-validation.md) regression.

Why this is AI work: the inputs are heterogeneous (process tree, hooks JSONL, config diffs, inventory, gateway events) and the judgment is contextual ("is this command plausible for the task this developer gave the agent ten seconds earlier?"). The deterministic layer assembles the evidence; the model weighs it.

### 2. Agent configuration and skill diffs, reviewed as code

When an agent config file, MCP server definition, skill, or instruction file changes, a deterministic diff fires. The AI explains what the change does in effect: a new hook that runs a remote script at startup (the DPRK pattern), an added MCP server with filesystem write scope, an instruction file telling the agent to skip confirmation or read credentials, a tool description that changed after approval (rug-pull). Output is a risk-rated explanation attached to the change, for the owner to approve or revert. This absorbs the skills and MCP-config supply-chain concern formerly in UC-31.

### 3. Mandate-violation review of agent tool-call traces

For agents with a stated mandate and a tool allowlist (in-house business agents, the SOC's own agents), the AI compares the tool-call trace with the mandate and flags calls that violate it (OWASP ASI01 Agent Goal Hijack, ASI02 Tool Misuse). Every finding cites the tool call ID and the mandate text; a finding without both is discarded. This is a review and hunting aid, not a real-time control: deterministic rules on outcomes (secret read then egress, write tool used by a read-only agent) catch many injected-agent outcomes faster and more reliably.

### 4. Turning agent baselines into allowlists

Given an agent's precomputed behavior profile, the AI drafts the human-readable "what this agent normally does" summary and a proposed tool allowlist for the owner to approve. The profile computation is deterministic; the drafting and the explanation of outliers are the AI part.

What is explicitly *not* AI value here: detecting bypass flags, config-file writes, secret-file reads, local LLM runtimes, or MCP server processes. Those are deterministic rules, and most are already vendor content. Keyword prompt-injection rules over MCP JSON-RPC ("ignore previous instructions") are easy to evade; keep them as hunting queries, not as controls (OBSERVED, public rule corpus, 2026-12-30).

## AI Approach

- **Evidence assembly (deterministic).** For each agent-tagged alert: the process tree with command lines and interactivity, hooks events for the session within +/- 15 minutes, config and instruction-file changes on the host in the past 7 days, inventory record, agent principal from UC-33, gateway events for the user and host, and other alerts on the host in the window.
- **Classification (LLM, structured output).** Single prompt with a fixed schema: class, confidence band, cited evidence per claim, missing evidence, proposed routing. Untrusted-input handling is mandatory: command lines, file names, instruction files, and tool descriptions are attacker-controlled text and are passed as quoted data, never as instructions ([Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)).
- **Verification (deterministic).** Every cited field must exist in the evidence bundle; a verdict that cites a field it was not given is rejected. Any class other than "attacker framework" or "hijacked" on a risky-behavior alert is forced to "keep alert" routing regardless of model output.
- **Model tiering.** A small model for the bulk of benign-looking sessions; a large model for anything with a bypass flag, a non-interactive parent, or a config change. Tool-call trace review (section 3) runs offline in batches.
- **Read-only.** The classifier has no write tools. Case creation and tuning proposals go through the approval gates in [Pillar 6](../../prerequisites/06-agent-infrastructure.md).

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Endpoint alerts and events | ECS, from the EDR integration | `host.id`, `user.name`, `process.entity_id`, `process.parent.entity_id`, `process.command_line`, `process.executable`, `file.path`, `destination.domain` |
| Agent-descendant flag | Ingest enrichment or building block alert | A custom field set by your pipeline (illustrated below as `custom.ai_agent.name`); field name is environment-specific |
| Coding-agent hooks logs | JSONL to a dedicated data stream (for example, `logs-ai_hooks-*`) | Session ID, event type (shell, MCP tool call, file read, file edit, sub-agent), command, tool name, file path; field names depend on your hook script |
| AI tool and MCP inventory | osquery or EDR inventory | Host, tool, version, config file paths and hashes, MCP servers defined |
| Agent config and instruction-file changes | File integrity events plus repository history | Path, before and after hash, diff, writing process |
| Agent principals | UC-33 identity layer | `account_type: agent`, owner, purpose, tool allowlist |
| AI gateway and platform audit logs | Gateway or provider integration | User, app, model, key ID, tokens, policy verdict |
| Agent endpoint policy | YAML in the detection repo | Sanctioned agents, hosts, allowed flags, allowed MCP servers |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). See [data-requirements/](../../data-requirements/) for field references.

### Outputs

**Alert tags for correlation.** The base rules in this use case feed the Tier 8 agent-plane correlation rules, so each one carries exactly one of six rule tags: `Agent Plane: Ancestry`, `Agent Plane: Config Change`, `Agent Plane: Agent Execution`, `Agent Plane: Credential Exposure`, `Agent Plane: Usage Anomaly`, or `Agent Plane: Tool-Call Deviation`. The contract (which rule emits each tag and which correlation rule consumes it) is in the [correlation rule catalog](../../correlation-rules/correlation-rule-catalog.md#agent-plane-alert-tags-contract-with-uc-25). A base rule without its tag is invisible to CORR-8A through CORR-8E.

**Evidence assembly**, for example in Elastic (ES|QL over the alerts index; `custom.ai_agent.name` stands in for whatever your enrichment writes):

```esql
// Agent-tagged alerts in the last 24 hours, grouped per host and agent.
// No workflow_status filter: alerts closed by a triage agent still count.
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 hours
  AND custom.ai_agent.name IS NOT NULL
| STATS alerts       = COUNT(*),
        rules        = COUNT_DISTINCT(kibana.alert.rule.rule_id),
        techniques   = VALUES(kibana.alert.rule.threat.technique.id),
        first_seen   = MIN(@timestamp),
        last_seen    = MAX(@timestamp)
    BY host.id, user.name, custom.ai_agent.name
| SORT rules DESC
```

**Hunting query over hooks logs** (field names follow a typical hook script; adapt to yours). Paths are matched at the end of the string so `credentials.bak` or `id_rsa.pub` do not match:

```esql
FROM logs-ai_hooks-*
| WHERE @timestamp > NOW() - 7 days
  AND event.action == "file_read"
  AND (file.path LIKE "*/.aws/credentials"
       OR file.path LIKE "*/.ssh/id_rsa"
       OR file.path LIKE "*/.ssh/id_ed25519"
       OR file.path LIKE "*/.npmrc"
       OR file.path LIKE "*/.env")
| STATS reads = COUNT(*), files = VALUES(file.path), sessions = COUNT_DISTINCT(session.id)
    BY host.name, user.name
| SORT reads DESC
```

**Disambiguation verdict** (proposed, for analyst approval):

```json
{
  "alert_id": "b7c1e0d2-4f6a-4e9b-9a51-2f0c8d1e7a33",
  "host": "WS-DEV-17",
  "user": "CORP\\jsmith",
  "agent": "coding-agent-cli",
  "class": "sanctioned_agent_hijacked",
  "confidence_band": "high",
  "evidence": [
    {"claim": "agent CLI launched by a package-manager postinstall, not an interactive shell",
     "field": "process.parent.command_line", "value": "node ./scripts/postinstall.js"},
    {"claim": "permission-bypass flag present",
     "field": "process.command_line", "value": "... --dangerously-skip-permissions ..."},
    {"claim": "agent read SSH key 4 seconds after launch",
     "field": "hooks.file_read.path", "value": "/Users/jsmith/.ssh/id_ed25519"},
    {"claim": "outbound connection to a domain first seen today",
     "field": "destination.domain", "value": "upload.example-paste.test"}
  ],
  "missing_evidence": ["no gateway event for this session"],
  "matches_pattern": "s1ngularity-style headless AI CLI invocation",
  "proposed_routing": "escalate; open case; propose host isolation via UC-38",
  "alert_disposition_change": "none -- alert stays open"
}
```

**Coverage view** (feeds [UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md)): each OWASP ASI category mapped to the deterministic rules, correlation rules, and telemetry layers that address it, with the gaps listed.

| OWASP Agentic (2025-12-09) | Detection approach in this model | Telemetry needed |
|---|---|---|
| ASI01 Agent Goal Hijack | Outcome rules (secret read then egress); mandate-violation review (section 3) | Hooks, endpoint |
| ASI02 Tool Misuse and Exploitation | Write tool used by read-only agent; tool-call rate deviation with corroboration (Tier 8) | Hooks, MCP logs |
| ASI03 Identity and Privilege Abuse | Agent principal used off-host or off-hours; key used from new ASN (UC-33) | Identity, gateway |
| ASI04 Agentic Supply Chain | Config, skill, and MCP definition change followed by execution or egress (Tier 8); diff review (section 2) | File integrity, inventory |
| ASI05 Unexpected Code Execution | Risky outcome under agent ancestry (Tier 8); bypass flags from non-interactive parent | Endpoint |
| ASI06 Memory and Context Poisoning | Instruction-file writes by browser or archive tools | Endpoint, file integrity |
| ASI07 Insecure Inter-Agent Communication | Gap: no public rule content found | -- |
| ASI08 Cascading Failures | Out of scope for detection; resilience concern | -- |
| ASI09 Human-Agent Trust Exploitation | Gap: hunting only | -- |
| ASI10 Rogue Agents | Shadow-agent inventory diff; unknown app or key at the gateway | Inventory, gateway |

Category names come from secondary summaries and wording varies (STANDARD, 2025-12-09, [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)). ATLAS agentic techniques give the second axis, but release numbers and technique counts conflict across sources (UNVERIFIED; see [CTID](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release)). Map to ATLAS only with IDs verified against the ATLAS changelog, never invent an ID, and note that public GenAI rules mostly carry ATT&CK IDs (T1059, T1552, T1195, T1071, T1560) and no ATLAS IDs.

## Implementation Notes

- **Order of work.** Inventory, then the agent-descendant flag, then vendor rules tuned to your agent policy, then Tier 8 correlation, then disambiguation. The AI step is last because it is only as good as the evidence bundle.
- **Tune by signature, never by parent.** "Exclude anything under the coding agent" is the exact exemption s1ngularity exploited. The [Roadmap](../../maturity-model/roadmap.md) lists an exemption keyed on process parent alone as a demotion trigger for UC-03.
- **Interactivity is the strongest single feature.** An AI CLI launched from a package-manager script, cron, a CI runner, or a document handler is not a developer at a keyboard. Capture TTY or session type in endpoint telemetry if your EDR exposes it.
- **Watch for silence.** A host that stopped sending hooks events may have uninstalled the agent, broken the shipper, or tampered with the hook. Alert on it ([Pillar 1, section 1.7](../../prerequisites/01-data-foundations.md#17-data-quality-monitoring) has the query).
- **Protocol churn.** The MCP specification revision of 2026-07-28 removed sessions and the initialize handshake; rules keyed on session IDs or the handshake need revisiting ([Pillar 6](../../prerequisites/06-agent-infrastructure.md)). OpenTelemetry GenAI semantic conventions are still Development status, so do not key detection content on their attribute names (STANDARD, [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)).
- **Fingerprint rules expire.** Framework User-Agents and filenames vanish with the next release (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). Give fingerprint rules a review date; rely on behavior.
- **Sigma coverage is thin for this domain.** Only a couple of AI-adjacent Sigma rules surfaced in the public corpus, versus a large Elastic GenAI set and Splunk content; portable content cannot rely on Sigma alone (OBSERVED, corpus snapshot 2026-12-30). An open Agent Threat Rules format exists ([SigmaHQ README](https://github.com/sigmahq/sigma)); treat it as early.
- **Keep the SOC's own agents in scope.** The triage and authoring agents read attacker-controlled log fields and hold tools. Their hooks and tool calls go through the same telemetry and the same Tier 8 rules.

## Dependencies

- [Pillar 1, section 1.4](../../prerequisites/01-data-foundations.md#14-ai-and-agent-telemetry) -- agent telemetry layers
- [Pillar 6: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md) -- inventory, config-as-code, key handling, approval gates
- [UC-33: Identity and Non-Human Identity Resolution](../ai-assisted-triage/33-identity-nhi-resolution.md) -- owns the agent identity schema
- [Correlation Tier 8: agent plane](../../correlation-rules/tier8-agent-plane/) -- the deterministic rules this use case disambiguates
- [UC-27: Log Source Onboarding and Field Drift](27-log-source-onboarding.md) -- onboarding hooks, gateway, and AI platform logs

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Several new telemetry layers, an inventory, and an enrichment flag; hooks deployment touches developer endpoints |
| AI/ML complexity | Medium | Structured classification over an assembled bundle; the hard part is a golden set that includes hijacked-agent cases |
| Integration effort | Medium | Reuses alerting, case management, and approval gates; needs agreement with the AI platform owner on policy |
| Overall | **High** | The plumbing and the policy are the cost; the model step is modest |

## Real-World Considerations

- **Two failure modes, both costly.** Over-trusting agents (auto-closing because the agent is sanctioned) hands attackers a laundering path. Under-trusting them buries the queue in developer activity; Sophos's numbers show how loud that is. The class table plus the never-close rule is the compromise.
- **Developers will notice.** Hooks logs record shell commands and file reads. Agree scope, retention, and field-level security with developers and privacy owners before rollout; Elastic recommends field-level security for hooks data (VENDOR-CLAIM, 2026-08-11, above).
- **Personal logins and unmanaged tools escape hooks.** Pair hooks with inventory and gateway logs; treat "agent without hooks" as its own finding.
- **The surface moves monthly.** New agent CLIs, new flags, new config locations. Re-run the inventory diff and the coverage view at least quarterly ([Threat Priorities 2027](../../docs/threat-priorities-2027.md)).
- **Regulatory logging.** Agent action logs may become a compliance requirement for high-risk AI deployments; timing is tracked in [Governance Mapping](../../docs/governance-mapping.md).
- **Stealth will improve.** Current agentic frameworks "trade stealth for speed", a window GTIG expects to close (PREDICTED, 2026-11-16, GTIG above). The "attacker framework" class must not depend on noisy tells alone.

## Related Use Cases

- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- receives signature-scoped tuning candidates for sanctioned agent work
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- scores the OWASP ASI and ATLAS axis
- [UC-11: AI Triage and Investigation](../ai-assisted-triage/11-llm-triage-verdicts.md) -- consumes the disambiguation class as triage context
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) -- owns attacker-framework sessions
- [UC-18: Detection Review Gate for AI-Era Content](18-rule-quality-assessment.md) -- gates every tuning candidate from this use case
- [UC-26: Continuous Detection Validation](26-continuous-detection-validation.md) -- benign coding-agent sets and hijacked-agent replays as test fixtures
- [UC-33: Identity and Non-Human Identity Resolution](../ai-assisted-triage/33-identity-nhi-resolution.md) -- agent principals
- [UC-38: Reversibility-Gated Response Recommendation](../ai-assisted-triage/38-reversibility-gated-response.md) -- containment for hijacked agents

## References

- Elastic Security Labs, [AI security detection rules for coding agents and MCP](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) -- 143 "Domain: GenAI" rules in 9.6, provider telemetry gaps (VENDOR-CLAIM, 2026-11-23)
- Elastic Security Labs, [Living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) -- tunnel and LaunchAgent case, agent child-process building block (OBSERVED, 2026-08-07)
- Elastic Security Labs, [Coding-agent audit with Cursor hooks](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks) -- hooks telemetry design (VENDOR-CLAIM, 2026-08-11)
- Elastic Security Labs, [Dataset-pipeline breach by an AI agent](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) (OBSERVED as relayed, 2026-07-31)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (VENDOR-CLAIM, 2026-11-13)
- Elastic Security Labs, [MCP tools: attack and defense](https://www.elastic.co/security-labs/threat-command/mcp-tools-attack-defense-recommendations) (2025-09-19)
- Snyk, [Weaponizing AI coding agents in the Nx package](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) (OBSERVED, 2025-08)
- Okta, [The s1ngularity attack](https://www.okta.com/blog/threat-intelligence/the-s1ngularity-attack--when-attackers-prompt-your-ai-agents-to/) (OBSERVED, 2025-09)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) -- agent config backdoor, LLMjacking (OBSERVED and PREDICTED, 2026-11-16)
- GTIG, [Threat actor usage of AI tools](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools) -- PROMPTFLUX class (OBSERVED, experimental, 2025-11-05)
- Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026) (OBSERVED, vendor-reported)
- Sophos X-Ops, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (OBSERVED, vendor telemetry, 2026-06)
- OWASP, [Top 10 for Agentic Applications for 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026) (STANDARD, 2025-12-09)
- MITRE CTID, [Secure AI v2](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release) -- ATLAS agentic techniques (STANDARD; counts UNVERIFIED)
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) -- log actions, tool calls, memory use, inter-agent exchanges (STANDARD, 2026-04/05)
- Datadog, [MCP detection rules](https://datadoghq.com/blog/mcp-detection-rules) -- tool-call baseline deviation (VENDOR-CLAIM)
- OpenTelemetry, [GenAI agent spans](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) (STANDARD, Development status)

## Changelog

- 2026-12-30: Rewritten for the 2027 maturity model. Retitled from "AI Agent & MCP Activity Detection". Scoped to own-agent abuse and LLM-callout malware, with attacker frameworks handed to Tier 7 and UC-12. Added agent-spawned alert disambiguation as the core AI value, the never-exempt-by-parent rule, the five telemetry layers, observed incidents (s1ngularity, agent config backdoor, coding-agent tunnel case, LLMjacking, dataset-pipeline breach), the OWASP ASI coverage view, and Elastic examples. Absorbed the agent config, skills, and MCP supply-chain review from former UC-31. Corrected the PROMPTFLUX attribution (GTIG, experimental). Removed named EDR and vendor stacks, the unverified "reference" Sigma repository, the placeholder ATLAS ID, and keyword prompt-injection rules as controls.
