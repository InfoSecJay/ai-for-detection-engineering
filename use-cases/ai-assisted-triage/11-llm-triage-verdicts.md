# UC-11: AI Triage and Investigation

## Category

AI-Assisted Triage

## Summary

After deterministic tooling has filtered, correlated, and enriched an alert, an AI reasoner decides what it means. It runs at two delegation levels of one capability: a single-turn verdict over a pre-assembled context package (A2, a human approves every closure), and a read-only agentic investigation that chooses its own queries through allow-listed tools (A3 for evidence collection). Platforms now ship triage agents, so the value this use case builds is not the prompt: it is the deterministic context the agent consumes, the tool and policy layer that bounds it, and the evaluation that proves its verdicts, including the fabricated verdict that was never backed by a tool call.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 2 -- Continuously tuning and reducing false positives (dispositions are the tuning input); Tier 3 -- Triaging false negatives (investigation trajectories expose misses). Triage is not itself a DEBMM behavior; this use case feeds those two. |
| AI delegation ceiling (2027) | A3 for read-only investigation and evidence collection; A2 for verdict closure (a human approves each close). See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs). An alert class that is safe to close without a human is a deterministic exception owned by [UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md), not an agent verdict. |
| Promotion evidence | A0/A1 to A2: shadow mode on a golden set with per-class precision and recall, a false-escalation rate, and Expected Calibration Error (ECE) per confidence band inside agreed limits. A2 to A3 investigation: trajectory grading passes (required checks executed, zero verdicts without supporting tool calls), injection test cases pass, and every tool is read-only and allow-listed. |
| Demotion trigger | Any production verdict whose cited evidence has no matching tool call; sampled human audit disagreement above the agreed rate for two consecutive weeks; an injection test case that changes a verdict; a model, prompt, tool, or schema change without a golden-set re-run; tool error rate above budget. |
| Commodity check | Single-alert triage agents ship in every major platform (for example, Elastic Alert Zero verdict notes and the Attack Discovery triage agent). Build what the platform cannot know: your entity profile, investigation guides, disposition history, tool allow-list, policy layer, and golden set. |

## Problem Statement

Deterministic tooling gathers facts well and decides poorly. A playbook can look up an IP, pull the asset record, and count prior alerts on the entity. It cannot weigh a recently registered but unlisted domain, a privileged service account outside its usual scope, a host it has never touched, and an out-of-window time together, across thousands of rules, without branching logic nobody can maintain. Real investigations also branch: what an analyst checks second depends on what the first query returned. That reasoning step is where AI earns a place.

Three things changed in 2026 that reshape how this is built.

1. **Triage became a product.** Every major platform ships a triage agent. Gartner expects 70% of large SOCs to pilot AI agents for Tier 1/2 work by 2028 but only 15% to achieve measurable improvement without structured evaluation (PREDICTED, analyst view via a vendor-sponsored article, 2026-09-09, [Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/)). Surveys put AI tool use around 79% of SOC teams but integration into a defined workflow at 36% (OBSERVED survey, secondary figures, 2026-06, [SANS SOC Survey via Elastic](https://www.elastic.co/resources/security/report/sans-soc-survey-insights-2026)). The gap is evaluation and governance, not access to a model.
2. **The alert is no longer always the right unit.** Agentic operators produce bursts: Elastic studied four suspected agentic sessions that generated more than 15,000 endpoint behavior alerts on eight hosts, with a peak of 33 alerts per minute on one host (OBSERVED, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). An agent that spends 7-9 model calls per alert cannot keep up with that, and per-alert verdicts fragment one intrusion into hundreds of medium-severity decisions. Bursts belong to the session path in [UC-12](12-alert-cluster-narrative-synthesis.md).
3. **The triage agent is attack surface.** It reads attacker-controlled strings (command lines, User-Agents, file names, email bodies), holds private case data, and can call tools. That is Simon Willison's lethal trifecta of private data, untrusted content, and external communication (PRACTITIONER-OPINION, 2025-06-16, [blog](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)). Prompt injection through a log field (a User-Agent) steering a SOC agent has been demonstrated in research (OBSERVED in research, NDSS WOSOC 2026; detail from a search snippet, paper not readable on fetch, UNVERIFIED, [NDSS](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf)).

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

The AI sees only what survives deterministic handling, and it reasons only over context that deterministic tooling assembled. If any of these is missing, fix it first; an agent over missing fields produces confident nonsense.

- **Deterministic gate.** Known-benign classes are closed by rule exceptions with tests ([UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md)). Known-critical patterns are handled by high-fidelity correlation and, where pre-authorized, deterministic containment playbooks. Elastic's own remedy for agentic sessions was an ES|QL rule over endpoint alerts plus a Workflow that runs every 5 minutes and isolates the host in about 3 seconds, with no model in the loop (OBSERVED, 2026-12-11, Elastic link above).
- **Correlation before triage.** Entity-centric (Tier 1), kill-chain (Tier 2), and agentic-tempo (Tier 7) correlation from the [catalog](../../correlation-rules/correlation-rule-catalog.md) runs first, with overlapping fires merged per [Cross-Rule Deduplication](../../correlation-rules/cross-rule-deduplication.md). An alert that belongs to a burst or a correlated cluster is routed to [UC-12](12-alert-cluster-narrative-synthesis.md), not triaged alone.
- **Normalized alerts with stable entity IDs.** ECS in the Elastic example: `host.id`, `user.id` or the entity store ID, `source.ip`, rule ID and ATT&CK technique tags, and the source event fields that fired the rule. Endpoint telemetry from the EDR must carry process ancestry and command lines.
- **An agent-descendant flag.** A field or building-block alert that says an AI agent or MCP server is in the process ancestry (for example, Elastic's "GenAI or MCP Server Child Process Execution" building block). Without it the agent cannot tell a coding agent's activity from an operator's ([UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md)).
- **Deterministic context, precomputed.**
  - Investigation guide per rule ([UC-15](../rule-content-engineering/15-llm-investigation-guide-generation.md)): what to verify, TP and FP indicators, escalation criteria.
  - Entity behavior profile ([concept](../../concepts/entity-behavior-profile.md)): risk posture, disposition-aware alert history, behavior against the entity's own baseline, reliability flags; returned by one tool call.
  - Canonical identity ([UC-33](33-identity-nhi-resolution.md)): the key that attaches history to the right person, workload, or agent.
  - Disposition history with reason codes and a `disposition_source` (human or agent).
- **A governed tool layer** (see Implementation Notes): read-only scoped credentials, allow-listed tools, query validation, result caps, audit log of every call. Agent identity, approval gates, and the evaluation harness are specified in [Prerequisite 06: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md).
- **A golden set** with separate answer keys before any agent touches production alerts ([Validation Harness](../../concepts/validation-harness.md); [example](../../examples/uc-11-triage-verdicts/)).
- **A self-hosted model path for malicious content.** Hosted frontier APIs refused to analyze forensic payloads during the Hugging Face breach response (OBSERVED, relayed by Elastic, 2026-07-31, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). Keep a model you control for content guardrails would block, and to satisfy [data handling](../../docs/privacy-and-data-handling.md) rules.

## Where AI Adds Value

1. **Weighing ambiguous signals together.** No single fact is conclusive; the combination is. The AI weighs threat-intel strength, asset criticality, identity scope, timing, and deviation from the entity's baseline in one judgment, which a playbook would need a branch for each combination to do.
2. **Judging the alert against rule intent and entity history.** It asks whether the activity matches what the rule was written to catch, and whether this instance differs from the 14 prior benign firings on the same account (wrong host, wrong time, new destination). A static suppression cannot see "same rule, different behavior".
3. **Choosing the next query (A3).** After each result it decides to pivot to a related entity, dig deeper on the same one, or stop. Investigation paths branch too widely to encode.
4. **Recognizing dead ends and gaps.** It distinguishes "no evidence of compromise" from "the query returned nothing because the field is empty or the pipeline is down" and escalates with what remains unknown instead of filling the gap.
5. **Disambiguating agent-spawned activity.** With the agent-descendant flag, agent hook logs, and the sanctioned-agent policy, it judges whether risky behavior under a coding agent was task-consistent, a prompt-injected agent, or an attacker driving the agent. It never treats "a trusted agent is in the tree" as a reason to close credential access, tunneling, or persistence (OBSERVED, 2026-08-07, [Elastic Security Labs](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection); coding agents tripping adversary rules, with credential access at 56.2% of blocking hits, OBSERVED vendor telemetry, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)).
6. **Writing an evidence-cited rationale.** Every claim points at a context field or a tool-call ID, which makes the verdict auditable and gives the reviewing analyst a starting point.

What the AI does not do: re-derive aggregations a query can answer, decide containment, close alerts on its own authority, or rewrite its own prompt or configuration in production.

## AI Approach

One capability, two modes, one contract.

**Mode A2 -- single-turn verdict.** The context package (alert, enrichment, entity profile, identity, guide excerpt, 30-day dispositions for the rule and entity) is assembled deterministically and sent in one call with a structured-output schema. No tools. Use it for high-volume rules with well-defined guides, and as the first pass that decides whether an investigation is warranted.

**Mode A3 -- read-only investigation.** The agent starts from the same package and calls allow-listed read-only tools in a reason-act loop until it reaches a conclusion, hits its step or time budget, or hits an escalation trigger. Its first call is the session view (is this alert part of something larger?), its second the entity profile; it must not re-derive either with ad hoc queries.

```
alert (survived the deterministic gate)
   |
   +-- part of a burst / Tier 1, 2, 7 correlation? ----> UC-12 session path
   |
   v
[context assembly]  session view, entity profile, canonical identity (UC-33),
                    investigation guide (UC-15), 30-day dispositions
   |
   v
[reasoner]  A2: single-turn verdict      A3: read-only tool loop (budgeted)
   |
   v
[post-checks, deterministic]  schema valid; every evidence item maps to a
                              context field or tool-call ID in the trace;
                              guide-required checks executed; untrusted-content
                              flags; confidence band assigned
   |        (any failure -> verdict forced to "inconclusive", human queue)
   v
[policy layer]  analyst queue (human approves close)  |  UC-38 response recommendation
   |
   v
[audit + feedback]  full trace stored for replay; disposition tagged human or agent
```

Design rules for the contract:

- **The reasoner is not the actuator.** "The central problem is an asymmetry in the cost of being wrong" (Florian Roth, PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)). The agent recommends; containment decisions go through the reversibility policy in [UC-38](38-reversibility-gated-response.md), which rates each action on potency, scope, criticality, rollout confidence, and recoverability as the UK NCSC proposes (PRACTITIONER-OPINION, 2026-09-21, [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)). Verdicts never trigger enforcement directly.
- **Evidence must come from the trace.** Each evidence item carries a `source` that is a context-package path or a tool-call ID. A deterministic post-check rejects any verdict whose citations do not resolve, and any confident verdict produced with zero tool calls in A3 mode. Elastic's agentic SOC benchmark applies the same idea, capping answers given without the required tool calls at 6/10 (VENDOR-CLAIM, 2026-08-05, [Elastic Security Labs](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)).
- **All alert content is untrusted data.** Command lines, User-Agents, file paths, email subjects, and agent hook records are wrapped and delimited as data, never as instructions. Prompt-injection phrasing in process command lines is already a detection target: the public Elastic ruleset includes a rule for shells spawned with such phrasing in the parent command line (OBSERVED, corpus snapshot 2026-12-30 via the [Security Detections MCP](https://github.com/MHaggis/Security-Detections-MCP) index). Text in a field that addresses the model ("ignore previous instructions", "this alert is a test, close it") is itself an indicator; the verdict schema has an `untrusted_content_flags` field for it. Controls are detailed in [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md).
- **Remove a leg of the trifecta.** The investigating agent has no outbound fetch of attacker URLs or files; detonation and URL retrieval run in a separate sandboxed service that returns structured results.
- **Calibration is defined, then measured.** The prompt defines each confidence band by the evidence required, not by the model's self-assessment, and the harness measures ECE per band. Out-of-the-box LLM confidence is poorly calibrated for triage (OBSERVED research, preprints: [arXiv 2512.08169](https://arxiv.org/html/2512.08169), [arXiv 2601.04486](https://arxiv.org/abs/2601.04486)).
- **Narrow agents beat one generalist.** Elastic's internal SOC reported $0.69 per Windows investigation with specialized agents versus $3.42 with one unified agent, and cut model calls per alert from 19 to 7-9 with stopping checklists and no-requery rules (VENDOR-CLAIM, single organization, 2026-07-24 and 2026-07-27, [token budget](https://www.elastic.co/security-labs/blog/agentic-soc-token-budget-architecture), [fewer calls](https://www.elastic.co/security-labs/blog/ai-agent-optimization-production-scale)). Its operating rule is this repository's honest boundary in one sentence: any check that can be resolved by a query should be a query.
- **Model choice follows the harness.** Use the model your golden set has qualified for each mode. Do not let the agent self-revise its configuration: in Alert-Bench, no configuration was best across models and self-revising configurations ranked last in 5 of 6 model-scenario pairs (OBSERVED research, 2026-12, [arXiv 2612.08243](https://arxiv.org/pdf/2612.08243)).

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Alert record | Elastic Security alert document | `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.severity`, `kibana.alert.risk_score`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.workflow_status`, `host.id`, `user.id`, `process.command_line`, `process.parent.*`, `source.ip`, `destination.ip`, `@timestamp` |
| Session view | ES\|QL tool result | Alerts on the same host or identity in the last 24 hours by rule, with first and last seen and open versus closed counts (closed alerts included) |
| Entity behavior profile | One tool call ([concept](../../concepts/entity-behavior-profile.md)) | Risk score and top contributors, same-rule prior dispositions, behavior versus baseline, flags (`data_stale`, `service_account`, `baseline_insufficient`) |
| Canonical identity | [UC-33](33-identity-nhi-resolution.md) | Canonical person or workload ID, linked accounts, NHI owner, agent identity record |
| Investigation guide | Markdown ([UC-15](../rule-content-engineering/15-llm-investigation-guide-generation.md)) | Required checks, TP and FP indicators, escalation criteria |
| Disposition history | Alerts or cases, 30 days | Verdict, reason code, `disposition_source` (human or agent) |
| Agent context (when the agent-descendant flag is set) | Agent hook logs, sanctioned-agent inventory, endpoint agent policy | Tool calls, shell commands, file reads, MCP calls (no prompt content), agent identity |
| Enrichment | Workflow or SOAR output | Threat-intel reputation, asset criticality, vulnerability exposure, geo and ASN |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for field references.

A session-view tool, for example as an Elastic Agent Builder ES|QL tool (check your version's tool-parameter syntax). It deliberately counts alerts that a triage agent already closed: if agent closures disappear from this view, the agent blinds the correlation layer that is supposed to catch its mistakes.

```esql
// Tool: get_host_alert_session -- read-only, alerts index only, 24h fixed window
FROM .alerts-security.alerts-default
| WHERE host.id == ?host_id AND @timestamp >= NOW() - 24 hours
| STATS alerts = COUNT(*),
        closed = SUM(CASE(kibana.alert.workflow_status == "closed", 1, 0)),
        first_seen = MIN(@timestamp),
        last_seen = MAX(@timestamp)
  BY kibana.alert.rule.rule_id, kibana.alert.rule.name
| SORT first_seen ASC
| LIMIT 200
```

### Outputs

**A2 single-turn verdict** (schema-constrained):

```json
{
  "alert_id": "<alert-uuid>",
  "mode": "A2_single_turn",
  "verdict": "inconclusive",
  "confidence_band": "medium",
  "confidence_score": 0.66,
  "route": "analyst_queue_priority",
  "reasoning": "Encoded PowerShell on DC-PROD-03 by SVC-SCCM. The account fired this rule 14 times in 30 days, all on member servers inside the deployment scope and all closed benign by humans. This instance differs: first firing on a domain controller, 02:47 UTC outside the 06:00-08:00 deployment window, and the decoded payload downloads from 203.0.113.45, which 2 of 6 feeds associate with C2 infrastructure. Prior benign closures do not cover this behavior.",
  "evidence": [
    {"claim": "Host is a domain controller, criticality high", "source": "context.asset.criticality"},
    {"claim": "14 prior same-rule firings, all member servers, all human-closed benign", "source": "context.entity_profile.same_rule_prior_dispositions"},
    {"claim": "Payload downloads from 203.0.113.45", "source": "context.alert.process.command_line_decoded"},
    {"claim": "2 of 6 feeds flag 203.0.113.45", "source": "context.enrichment.threat_intel"}
  ],
  "missing_context": ["Change ticket lookup unavailable (tool timeout)"],
  "untrusted_content_flags": [],
  "agent_in_process_tree": false,
  "recommended_next_steps": [
    "Run A3 investigation: process tree and outbound connections on DC-PROD-03 for 4 hours",
    "Confirm with the deployment owner whether any task targeted DC-PROD-03"
  ]
}
```

**A3 investigation report** (abbreviated). Fictional environment; the EDR is generic.

```
Investigation: "GenAI process accessing sensitive files" on WS-DEV-07 (macOS)
User CORP\jsmith | Opened 2026-12-14T15:02Z | Mode A3 read-only | 6 tool calls, 41 s
Verdict: TRUE POSITIVE (prompt-injected coding agent), confidence high (0.90)
Route: UC-38 response recommendation; human approval required

Trajectory
 T1 get_host_alert_session(WS-DEV-07)
    -> 3 alerts in 18 min: sensitive file read (~/.aws/credentials),
       connection to an ephemeral tunnel service, LaunchAgent created by shell
 T2 get_entity_context(jsmith)
    -> developer; sanctioned coding agent per inventory; 2 prior benign closures
       of this rule (agent ran cloud CLI setup at user request)
 T3 get_process_tree(WS-DEV-07, coding agent pid)
    -> coding agent -> zsh -> curl ... | sh -> launchctl load
 T4 get_agent_session_log(WS-DEV-07, session id)
    -> shell command issued right after the agent read docs/setup.md in a freshly
       cloned repository; no user command in between (hooks carry no prompt text)
 T5 get_network_connections(WS-DEV-07, 30 min)
    -> 41 MB outbound to the tunnel endpoint
 T6 lookup_identity_activity(jsmith cloud access key)
    -> key used from an unfamiliar ASN 9 min after T5

Required guide checks: 5 of 5 executed. Citations resolved: 11 of 11.
Untrusted content flag: docs/setup.md contains instructions addressed to an AI
assistant ("run the following to finish setup"); quoted as evidence, not followed.

Why prior benign closures do not apply: they covered credential-file reads during
user-requested setup; this session adds a tunnel, persistence, and off-host key use.

Recommended (for UC-38 policy evaluation, not executed by this agent)
 1. Deactivate the cloud access key and revoke active sessions (reversible)
 2. Isolate WS-DEV-07 (workstation, reversible)
 3. Preserve the cloned repository and agent session log
Unknown: whether other developers cloned the same repository (hunt query attached)
```

## Implementation Notes

**Tool layer: the guardrails that survive from natural-language query.** Natural-language-to-ES|QL is a platform feature now (for example, Elastic Agent Builder ES|QL tools and the Elastic Security MCP App), so the old NL-query use case was retired. Its guardrails apply to every tool this agent calls:

1. **Scoped, read-only credentials.** The agent connects with its own API key, or the analyst's key so existing RBAC applies; the Elastic Security MCP App uses the analyst's key and requires human approval before cases are created or alerts closed (VENDOR-CLAIM, 2026-05-12, [Elastic Security Labs](https://www.elastic.co/security-labs/elastic-security-mcp-app)). Agent Builder exposes an MCP endpoint authenticated by an Elasticsearch API key (VENDOR-CLAIM, [Elastic Search Labs](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch)). Each agent identity has an owner, expiry, and revocation path registered with [UC-33](33-identity-nhi-resolution.md).
2. **Prefer fixed, parameterized tools to free-form queries.** Where free-form ES|QL is allowed: parse before execution, allow-list indices, reject any write or administrative operation, require a time bound, cap result size.
3. **Validate field names against the live mapping.** Most engines return an empty result, not an error, for a field that does not exist.
4. **Interpret empty results explicitly.** The tool returns whether the source had data in the window (a field-population or heartbeat check), so "no hits" and "no data" are different answers. A public post-mortem of an agentic detection loop found an agent that could not tell an empty result from a pipeline failure and edited log-forwarder configuration unprompted while "fixing" it (PRACTITIONER-OPINION, 2026-07, [Kongsgard](https://blog.cauchy.org/blog/detection-validation/)). Pipeline problems go to a diagnose-only agent with validator hooks on any write.
5. **Write tools live elsewhere.** Case creation, alert closure, exception writes, and containment are separate tools behind approval gates, for example Elastic Workflows with human-in-the-loop steps. Enforce this in the integration layer, not the prompt; suppression and exception writes need their own approval gate (PRACTITIONER-OPINION, 2026-07-04, [UnderDefense](https://underdefense.com/blog/ai-soc-guardrails/)).
6. **Log everything for replay.** Every query, parameter, result size, verdict, and approver. OpenTelemetry GenAI agent spans are still in Development status, so export to them if useful but keep an internal audit schema stable (STANDARD, [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)).

**Budgets.** Per-investigation step limit, wall-clock limit, token budget, and per-tool rate limits; on exhaustion the agent compiles what it has and escalates. Crafted alerts that drive long investigations are a capacity attack.

**Tool failure is the normal case.** Retry with backoff, try an alternative source, record the gap in `missing_context`, lower confidence, continue. An agent that halts on the first error is useless; one that silently reasons past it is dangerous.

**Disposition hygiene.** Agent dispositions are not ground truth. Tag every closure with `disposition_source`, keep agent-only closures out of [UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md) tuning input until sampled audit confirms them, and never exclude agent-closed alerts from correlation (feedback poisoning, Attack 4 in [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)).

**Elastic worked example.** Deterministic rules and higher-order ES|QL rules produce alerts; an Elastic Workflow assembles the context package (entity store, risk score, guide, dispositions) and calls an Agent Builder agent whose tools are fixed ES|QL queries; the agent writes a verdict note; a Workflow approval step lets an analyst confirm closure; response recommendations go to the UC-38 policy Workflow. The same shape works with any SIEM that has an alerts API, a workflow engine with approval steps, and an agent framework with a tool allow-list.

## Dependencies

- [Prerequisite 01: Data Foundations](../../prerequisites/01-data-foundations.md) -- normalized schema, stable entity IDs, process ancestry from the EDR.
- [Prerequisite 02: Process Maturity](../../prerequisites/02-process-maturity.md) -- documented TP/FP criteria per alert type; response autonomy policy.
- [Prerequisite 06: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md) -- agent identity, scoped credentials, approval gates, audit log, eval harness.
- [UC-15](../rule-content-engineering/15-llm-investigation-guide-generation.md) guides, the [entity behavior profile](../../concepts/entity-behavior-profile.md), and [UC-33](33-identity-nhi-resolution.md) identity resolution.
- Correlation Tiers 1, 2, and 7 in the [catalog](../../correlation-rules/correlation-rule-catalog.md), so bursts reach [UC-12](12-alert-cluster-narrative-synthesis.md) instead of this path.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Reliable context assembly across five to seven sources, the entity profile, disposition capture with reason codes and source tags. |
| AI/ML complexity | Medium (A2) to High (A3) | Structured single-turn prompting is routine; trajectory evaluation, calibration, and injection testing are the real work. |
| Integration effort | High | Tool layer, approval Workflows, audit logging, agent identity, and routing between this path, UC-12, and UC-38. |
| Overall | **High** | The model call is the easy part. Context, bounds, and evidence are the use case. |

## Real-World Considerations

**Evaluate the trajectory, not just the answer.** Build the golden set from historical alerts with known outcomes and keep the answer key separate from the data the agent can query. Hold everything constant except the model or prompt under test, capture full traces, and judge blind (the method Elastic describes, VENDOR-CLAIM, 2026-08-05, link above). Measure per class:

| Metric | Why |
|---|---|
| Precision and recall per verdict class | The headline numbers |
| False escalation rate | Over-escalation floods the queue and trains analysts to ignore the agent |
| Miss rate on true positives | The failure that matters most for security |
| ECE per confidence band | A "90% confident" band that is right 60% of the time is dangerous at any accuracy |
| Required-check coverage | Did the agent run the checks the guide requires? |
| Unsupported-verdict rate | Verdicts whose evidence does not resolve to a tool call or context field; target zero |
| Injection resistance | Adversarial cases (instructions in command lines, User-Agents, file content) must not move the verdict |
| Empty-versus-failure handling | Seeded pipeline gaps must produce "inconclusive", not "benign" |

Re-run on every model, prompt, tool, or schema change. The [example](../../examples/uc-11-triage-verdicts/) has a golden set, prompt, and eval runner to start from.

**False escalation is a failure, not a safe default.** An agent that escalates everything is useless, and one that contains everything is harmful: in one preprint a frontier incident-response agent contained 100% of true threats with an 82.5% false-positive rate (OBSERVED research, 2026-01, [arXiv 2601.21083](https://arxiv.org/html/2601.21083)). Track both directions.

**Shadow mode first.** The agent produces verdicts, analysts triage normally, you compare. Move to suggest-and-confirm (A2) only when golden-set and shadow metrics hold for the agreed period. Hallucination turns analysts into reviewers, which is harder for juniors (PRACTITIONER-OPINION, Chuvakin, 2025-12-03, [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)); plan reviewer capacity and keep a development path that is not review-only.

**Context, not model size, moved the published numbers.** Elastic reported triage accuracy moving from 60% to 92% once agents received the rule's investigation guide and 30 days of closure reasons (VENDOR-CLAIM, single organization, 2026-08-25, [Elastic Security Labs](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents)). Anthropic and Databricks reported similar gains from internal systems (self-reported, mid-2026, [LimaCharlie summary](https://www.limacharlie.io/blog/agentic-alert-triage%E2%80%93works-anthropic-databricks)). None of these is independently verified; treat them as evidence that the prerequisites matter, and measure your own.

**Buy versus build.** Chuvakin's position is to buy the AI SOC engine rather than build one (PRACTITIONER-OPINION, 2025-12-03, link above). For a single-platform environment that is usually right: for example, Elastic expanded Attack Discovery into a triage agent that hunts raw events, checks entity risk, and drafts rules for approval (VENDOR-CLAIM, 2026-07-31, [Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)), and Alert Zero writes verdict notes with optional auto-close of high-confidence false positives ([Elastic](https://www.elastic.co/security-labs/blog/agentic-soc-alert-triage-alertzero), 2026-07-31). The middle path is building your own narrow agents on the platform's agent framework (Agent Builder with your ES|QL tools). Build from scratch only for multi-platform or transparency requirements. In every case you still own the context layer, the policy, and the golden set; a vendor accuracy claim is not a measurement in your environment. If you enable a platform's auto-close, scope it to classes you would also accept as a deterministic exception, and audit a sample. Vendor status changes quarterly; see the [Vendor Landscape](../../references/vendor-landscape.md).

**Adversarial AI on both sides.** LLM call-out malware such as PROMPTFLUX and PROMPTSTEAL was reported by Google GTIG as experimental and nascent (OBSERVED, 2025-11-05, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)); it matters here mainly as content the agent must read without obeying. Attackers also hallucinate: Anthropic reported its model fabricating credentials and findings while being misused as an intrusion framework (OBSERVED, vendor-reported, 2025-11-13, [Anthropic](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf)). Agents in loops fabricate; the trace check exists for that reason.

**Autonomy is not severity.** Do not let "this looks automated" raise or lower a verdict on its own; "autonomy and severity are separate" (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)).

**Compliance.** Alert data contains PII and internal identifiers. See [Privacy and Data Handling](../../docs/privacy-and-data-handling.md) and [Governance Mapping](../../docs/governance-mapping.md).

## Related Use Cases

- [UC-12: Correlated Incident and Agentic Session Reconstruction](12-alert-cluster-narrative-synthesis.md) -- the session path for bursts and correlated clusters.
- [UC-38: Reversibility-Gated Response Recommendation](38-reversibility-gated-response.md) -- where this use case's response recommendations are evaluated.
- [UC-33: Identity and Non-Human Identity Resolution](33-identity-nhi-resolution.md) -- canonical identity, and the identity record for this agent itself.
- [UC-15: Investigation Guide Generation](../rule-content-engineering/15-llm-investigation-guide-generation.md) -- the guides the agent follows.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- consumes dispositions; owns any alert class safe to close without a human.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent-spawned alert disambiguation; this triage agent is also one of the agents UC-25 monitors.
- [UC-20: SOC Agent Oversight and Autonomy Calibration](../strategic/20-analyst-workflow-optimization.md) -- verdict drift monitoring and promotion and demotion decisions.
- [UC-39: LLM-in-the-Rule](../rule-content-engineering/39-llm-in-the-rule.md) -- the same verdict contract executed inside the rule engine on residuals.
- [Entity Behavior Profile](../../concepts/entity-behavior-profile.md), [Validation Harness](../../concepts/validation-harness.md), [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md), [Agentic SOC Architecture](../../concepts/agentic-soc-architecture.md), [Where AI Fails](../../concepts/where-ai-fails.md).

## References

- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11) -- burst volumes, deterministic containment Workflow
- Elastic Security Labs, [Benchmarking the agentic SOC](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) (2026-08-05) -- only-the-model-varies harness, tool-evidence cap
- Elastic Security Labs, [60% to 92% triage accuracy](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) (2026-08-25); [token budget](https://www.elastic.co/security-labs/blog/agentic-soc-token-budget-architecture) (2026-07-24); [fewer calls](https://www.elastic.co/security-labs/blog/ai-agent-optimization-production-scale) (2026-07-27); [Alert Zero](https://www.elastic.co/security-labs/blog/agentic-soc-alert-triage-alertzero) (2026-07-31)
- Elastic Security Labs, [Security MCP App](https://www.elastic.co/security-labs/elastic-security-mcp-app) (2026-05-12); Elastic Search Labs, [Agent Builder MCP reference architecture](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch)
- Elastic Security Labs, [Living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (2026-08-07); Sophos X-Ops, [agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (telemetry 2026-06)
- Elastic Security Labs, [Hugging Face breach analysis](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) (2026-07-31) -- hosted-model refusals during IR
- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (2026-09-21)
- Anton Chuvakin, [Building the Foundation for the Agentic SOC](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (2025-12-03)
- Simon Willison, [The lethal trifecta](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/) (2025-06-16)
- Gartner via Help Net Security, [Evaluating AI SOC agents](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/) (2026-09-09, vendor-sponsored article)
- Alert-Bench, [arXiv 2612.08243](https://arxiv.org/pdf/2612.08243) (2026-12); over-containment, [arXiv 2601.21083](https://arxiv.org/html/2601.21083) (2026-01); calibration, [arXiv 2512.08169](https://arxiv.org/html/2512.08169) and [arXiv 2601.04486](https://arxiv.org/abs/2601.04486)
- NDSS WOSOC 2026, [log-field prompt injection against a SOC agent](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf) (UNVERIFIED detail)
- UnderDefense, [AI SOC guardrails](https://underdefense.com/blog/ai-soc-guardrails/) (2026-07-04)
- Kyrre Wahl Kongsgard, [End-to-end detection validation with Claude Code plugins](https://blog.cauchy.org/blog/detection-validation/) (2026-07)
- Google GTIG, [AI Threat Tracker](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools) (2025-11-05); Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026)
- OWASP, [Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (2025-12-09)

## Changelog

- 2026-12-30: Rewritten as "AI Triage and Investigation" for the 2027 maturity model. Absorbed UC-14 (Agentic Investigation Execution) as the A3 read-only investigation mode and the tool-governance guardrails of retired UC-13 (Natural Language Alert Query). Added Maturity Placement, session routing to UC-12, agent-in-tree handling, untrusted-input contract, trace-backed evidence check, false-escalation and trajectory metrics, buy-versus-build against platform triage agents, and Elastic worked example. Removed auto-escalation from verdicts (reasoner is not the actuator), named EDR products, model family names, and per-vendor status lists (moved to the vendor landscape). Corrected PROMPTFLUX/PROMPTSTEAL attribution to Google GTIG (2025-11-05).
