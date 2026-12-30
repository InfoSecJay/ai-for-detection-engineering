# Agentic SOC Architecture: Designing the Agents

How to design the AI agents that investigate, propose, and (sometimes) act inside a detection
and response program in 2027. This document is about the agent: its split from the actuator,
the policy layer between them, its tools, its context, how it is evaluated, and what it logs.

Status: rewritten 2026-12-30 for the [2027 Maturity Model](../maturity-model/README.md). The
whole-system view (data plane, detection plane, correlation, case management, lake, agent plane)
lives in the [Reference Architecture](../maturity-model/reference-architecture.md); this
document does not repeat it. Evidence is labelled OBSERVED, PREDICTED, VENDOR-CLAIM,
PRACTITIONER-OPINION, or STANDARD. Elastic is the reference platform for examples; the EDR is
generic.

---

## 1. What "agentic" means here

An agent is a model-driven loop that chooses its next step from intermediate results, calls
tools to gather evidence or change state, and emits a structured result. That separates it from
a SOAR playbook (fixed path) and from a chat assistant (one question, one answer).

Three properties matter for design:

- **It chooses its path.** You cannot audit it by reading a playbook; you audit it by reading
  its trajectory (the tool calls and evidence behind the result).
- **It touches tools.** Every tool is a privilege. The agent's blast radius is the union of its
  tools' blast radii.
- **It reads untrusted content.** Alert fields, command lines, email subjects, threat reports,
  and third-party rule text are attacker-shapeable. Every triage or authoring agent sits on at
  least one leg of the lethal trifecta (see
  [Adversarial AI Considerations](adversarial-ai-considerations.md)).

---

## 2. What changed since the 2026 edition

### The "high-recall rules become viable" thesis is retired

The earlier version of this document argued that agentic triage relaxes the alert-volume
constraint, so detection engineers could write broader, noisier rules and let the agent filter.
The 2026 evidence contradicts that:

- Four suspected agentic intrusion sessions on eight hosts produced more than 15,000 endpoint
  behavior alerts, with peaks of 33 alerts per minute on one host. The rules fired; the problem
  was volume, fragmentation, and containment speed, not recall (OBSERVED, 2026-12-11,
  [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
- In a cloud intrusion attributed to the CyberStrikeAI platform, all 78 alerts were medium or
  low severity and only source-IP correlation tied them together (OBSERVED, AI role inferred,
  2026-11-13,
  [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
- Benign coding agents already trip adversary-oriented endpoint rules; credential-access rules
  were 56.2% of blocking hits in one vendor's June 2026 telemetry (OBSERVED, mid-2026,
  [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)).

Writing broader rules on top of that does not move noise out of the queue; it moves it into the
agent's context window and the token bill, and it buries the low-severity signals that
correlation needs.

### The replacement thesis

1. **Precision stays a rule-level obligation.** The agent is not the noise filter. A rule that
   only works because an agent discards 90% of its output is a broken rule with an expensive
   wrapper (see [Signal Quality Scoring](signal-quality-scoring.md)).
2. **Correlation sits between rules and agents.** Low and medium alerts feed deterministic
   correlation; correlated sessions and high-fidelity alerts feed agents and response
   ([Alert Correlation Patterns](alert-correlation-patterns.md),
   [catalog](../correlation-rules/correlation-rule-catalog.md)).
3. **The unit of triage is the session, not the alert,** for any adversary operating at machine
   tempo ([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)).
4. **AI-closed alerts still count.** An alert an agent closes as benign stays in the correlation
   input, down-weighted, not deleted. Correlation that filters on open workflow status alone is
   starved by the very agents this document describes.
5. **Investigation is where broad autonomy belongs; production change is where it does not.**

---

## 3. The core pattern: the reasoner is not the actuator

> "The central problem is an asymmetry in the cost of being wrong."
> -- Florian Roth (PRACTITIONER-OPINION, 2026-08-12,
> [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/))

An attacker's agent that guesses wrong retries. A defender's agent that guesses wrong takes down
a production server or disables an executive's account. Roth's architectural answer is to
separate the reasoning agent from the component that changes the environment, put a policy layer
between them, give the actuator narrow and temporary privileges, and keep an audit trail.

```
   alerts, correlated sessions, entity context
                    |
                    v
   +-----------------------------------+
   |  REASONER (agent)                 |   read-only tools: SIEM query, entity store,
   |  investigates, proposes           |   EDR process tree, TI lookup, case read
   |  output: finding + proposed       |
   |  action + evidence references     |
   +-----------------+-----------------+
                     | proposal (structured, schema-validated)
                     v
   +-----------------------------------+
   |  POLICY LAYER (deterministic)     |   checks: action type, confidence, asset
   |  allow / require approval / deny  |   criticality, scope, reversibility,
   |                                   |   independent corroboration
   +--------+----------------+---------+
            | allow          | require approval
            v                v
   +----------------+   +-------------------+
   |  ACTUATOR      |   |  HUMAN APPROVAL   |-----> actuator on approve
   |  narrow, short |   |  queue            |
   |  lived creds   |   +-------------------+
   +-------+--------+
           |
           v
   +-----------------------------------+
   |  AUDIT LOG (append-only)          |   every proposal, decision, approver,
   |  + kill switch + rollback         |   action, and result
   +-----------------------------------+
```

Rules for the split:

- **The reasoner holds no write credentials for production.** It can open a case or attach a
  note only if that write is itself classed as low potency by the policy layer.
- **The policy layer is code, not prompt.** Controls in a system prompt are suggestions; controls
  in the integration layer are enforcement (PRACTITIONER-OPINION, 2026-07-04,
  [UnderDefense](https://underdefense.com/blog/ai-soc-guardrails/); also the CSA
  [Agentic Cybersecurity Implementation Guide](https://labs.cloudsecurityalliance.org/agentic/agentic-cybersecurity-implementation-guide-v1/)).
- **The actuator does not reason.** It executes a named, parameter-constrained action from an
  allowlist, with credentials issued for that action and that scope.
- **A proposal carries its evidence.** The policy layer can reject a proposal whose evidence
  references do not resolve to real tool results (the fabricated-verdict failure in
  [Where AI Fails](where-ai-fails.md)).

---

## 4. The policy layer

### The six checks

Roth names six inputs the policy layer evaluates before an action proceeds (2026-08-12, above):

| Check | Question the policy answers | Example rule |
|---|---|---|
| Action type | Is this action class permitted at all for agents? | `disable_account` never at A3; `isolate_host` allowed at A3 only on the workstation class |
| Confidence | Is the reasoner's confidence, calibrated on the golden set, above the bar for this action? | Use calibrated bands, not raw model self-report |
| Asset criticality | How bad is a wrong action on this asset? | Domain controllers, identity providers, hypervisors, and production databases always require approval |
| Scope | How many entities does the action touch? | One host at A3; more than one requires approval |
| Reversibility | Can the action be undone fully and quickly? | Isolation with release: reversible. Credential reset: partially. Data deletion: irreversible, never |
| Corroboration | How many independent signals agree? | At least two detections from different data sources or different rule families, not two alerts from the same rule |

The UK NCSC rates automated defensive actions on a closely related set: potency, scope,
criticality, rollout confidence, and recoverability, and recommends starting with low-potency
advisory AI (PRACTITIONER-OPINION, 2026-09-21,
[NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)). The CISA-led joint
guidance asks for low-risk tasks first, gradual autonomy, stop-and-escalate under uncertainty,
and human approval for high-impact or irreversible actions (STANDARD, 2026-04/05,
[Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)).

### A policy as data

Keep the policy in version control next to the detection content, reviewed like a rule.
Illustrative shape (not a product schema):

```yaml
# policy/response-actions.yaml -- reviewed via pull request, owner: detection engineering
actions:
  isolate_host:
    max_delegation: A3
    allow_if:
      asset_class: [workstation, developer_workstation]
      asset_criticality_max: medium
      scope_max_entities: 1
      corroboration_min_independent_sources: 2
      calibrated_confidence_min: 0.90
    otherwise: require_approval
    reversible: true
    rollback: release_isolation
    post_review_within: 4h
  revoke_sessions_and_tokens:
    max_delegation: A2          # human approves each one
    note: "IP blocks do not revoke issued tokens; pair them"
  disable_account:
    max_delegation: A2
    deny_if:
      identity_class: [privileged_human, break_glass]
  add_rule_exception:
    max_delegation: A3          # only for the bounded classes in UC-03
    require: [harness_pass, expiry_days_max_30]
  modify_detection_rule:
    max_delegation: A2          # never auto-merged
kill_switch:
  scope: all_agent_actuators
  owner: soc_on_call
```

The policy layer evaluates `identity_class` and `asset_criticality` from deterministic sources
(the entity store, the asset inventory, [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)),
never from the reasoner's description of the asset.

---

## 5. Delegation levels per agent function

The [maturity model](../maturity-model/README.md) (section 3)
defines A0 Manual, A1 Assist, A2 Propose, A3 Act within guardrails, and A4 Delegated, set per
behavior and capped by the underlying DEBMM tier. For agent design, the 2027 ceilings are:

| Agent function | 2027 ceiling | Condition for the ceiling | Use case |
|---|---|---|---|
| Read-only investigation and evidence collection | A3 | Tool allowlist, budgets, audit log, trajectory-graded golden set | [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) |
| Verdict that closes an alert | A2 | Closure is a human decision; agent verdicts are routing signals. Sampled audit of agent-suggested closures | UC-11 |
| Session reconstruction and incident narrative | A2 | False-merge and over-split rates measured on a correlation golden set | [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) |
| Rule exception or exclusion | A3 for bounded classes, else A2 | Harness proves the exclusion drops no positive test; expiry; rollback | [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) |
| New or changed detection rule | A2 | Detection-as-code pipeline with tests; never auto-merged | [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) |
| Test execution in an isolated environment | A3 | Catalog-restricted techniques, isolated account, run markers | [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) |
| Containment recommendation | A2 | Policy-layer classification attached to every recommendation | [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) |
| Pre-authorized reversible containment | A3 | Section 6 conditions; Tier 4 program only | UC-38 |
| Model call inside detection logic | A3 inside the rule engine | Deterministic prefilter, residuals only, logged verdict, eval set | [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) |
| Oversight of the agents themselves | A1 | Humans own oversight | [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) |

A4 (humans set policy and audit outcomes) is PREDICTED for 2027 and only for investigation and
evidence collection. Roth's own framing agrees: "Investigation, threat hunting and evidence
collection are much better targets for broad autonomy" (2026-08-12, above).

---

## 6. Response autonomy and pre-authorized containment

The containment action itself is deterministic. The 2026 reference implementations are a rule
plus an orchestration step, not a model:

- An ES|QL rule over endpoint alerts plus an Elastic Workflow on a five-minute schedule that
  isolates the host (about three seconds) and opens a case (OBSERVED design, 2026-12-11,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
- A cloud function that deactivates the access key and applies a token-issue-time deny policy
  (OBSERVED design, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

The AI role is bounded: assess corroboration, classify the proposed action against the policy,
and write the post-action narrative. That is why UC-38 is a recommendation use case with an A3
exception, not an autonomous-response use case.

### Why containment speed matters now

Per-operation blocking did not stop agentic sessions: one host logged more than 5,000 denied
alerts and the session stayed active for 11 hours, because the frameworks route around each
block (OBSERVED, 2026-12-11, Elastic above). Elastic's lesson from the cloud case: high-fidelity
rules should drive automated response; low and medium rules should feed correlation (2026-11-13,
above).

### Why containment needs a policy anyway

Over-containment is the measured failure. In one preprint, a frontier incident-response agent
contained 100% of true threats with an 82.5% false-positive rate (OBSERVED research, 2026-01,
[arXiv 2601.21083](https://arxiv.org/html/2601.21083)). At A3, every false positive is a
self-inflicted outage.

### Pre-authorization conditions (all must hold)

1. The action is on the pre-authorized list in the policy file, with a named rollback.
2. The trigger is a high-fidelity detection or a correlation rule, not an agent verdict alone.
3. At least two independent signals agree (different data sources or rule families).
4. The asset is in an ordinary class (workstation, non-critical server); identity providers,
   domain controllers, privileged and break-glass accounts always require approval (Roth's
   tiering: temporary containment of ordinary workstations "when several independent signals
   agree"; human approval for critical servers, identity, privileged accounts).
5. A kill switch exists and has been exercised in the last quarter.
6. Every action gets a human post-review within a defined window, and the over-containment rate
   is tracked as a promotion and demotion metric
   ([Roadmap](../maturity-model/roadmap.md)).

### What containment does not do

- Isolation does not undo actions already executed.
- IP blocks do not revoke stolen credentials or issued tokens. Pair blocks with session and token
  revocation; some identity-provider tokens remain valid for 60 to 90 minutes without continuous
  access evaluation, and cloud role-session revocation does not affect long-term access keys
  (VENDOR-CLAIM, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
- Containment buys time; it is not eradication.

---

## 7. The tool layer: MCP, scoped credentials, read-only by default

The Model Context Protocol (MCP) is the default way agents reach SIEM, case, and enrichment
tools in 2026. Treat every MCP server as a privileged integration.

### Design rules

| Rule | Why |
|---|---|
| One identity per agent, with an owner, an expiry, and a revocation path | Agents are non-human identities; resolve and govern them in [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) and [Prerequisite 06](../prerequisites/06-agent-infrastructure.md) |
| Read-only tool set by default; write tools in a separate server or role | A prompt-injected reasoner with only read tools cannot change state |
| Allowlist tools and parameters in the wrapper, not the prompt | `query(index in [alerts, endpoint], range <= 24h)`, not arbitrary indices |
| Result size limits | Bounds context bloat and verbose exfiltration |
| Tool results are delimited as untrusted data | Tool output goes into the model context with no equivalent of connection-time vetting (OWASP; see the adversarial doc) |
| Budgets per investigation: tool calls, tokens, wall clock | Bounds runaway loops and cost amplification |
| Separate approval gate for suppression and exception writes | Suppression is the quietest way to blind a SOC (PRACTITIONER-OPINION, 2026-07-04, UnderDefense above) |
| MCP server configuration reviewed as code, versions pinned | Tool-description changes are dependency updates; rug pulls redefine tools after approval |

### The Elastic example

- **Agent Builder** exposes an MCP endpoint at `{KIBANA_URL}/api/agent_builder/mcp` (with a
  space-aware variant), authenticated with an Elasticsearch API key; tools are defined through a
  tools API, typically as ES|QL queries (VENDOR-CLAIM, 9.x era, undated,
  [Elastic Search Labs](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch)).
  Design implication: define narrow ES|QL tools ("alerts for this host.id in the last 24 hours",
  "entity risk and criticality for this user.id") rather than handing the agent a free-form query
  tool, and issue the API key with a role that grants read on exactly those indices.
- **Elastic Security MCP App** renders alert triage, Attack Discovery, cases, rules, and ES|QL
  hunting views inside MCP hosts. It connects with the analyst's own API key so existing RBAC
  applies, requires human approval before cases are created or alerts closed, and passes the
  model compact summaries while the UI loads full data separately (VENDOR-CLAIM, 2026-05-12,
  [Elastic](https://www.elastic.co/security-labs/elastic-security-mcp-app)). That is the
  reasoner/actuator split in product form: the model proposes, the analyst's click acts.
- **Elastic Workflows** is the deterministic actuator in the Elastic example (isolate, open case,
  notify); Elastic reported human-in-the-loop approval, version history, and rollback added in
  2026 (VENDOR-CLAIM, 2026-07-31,
  [coverage](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)).
  Verify feature availability for your version against release notes.

Illustrative tool manifest (not a product schema):

```yaml
agent: triage-investigator
identity: svc-agent-triage            # registered NHI, owner: soc-engineering, expiry 90d
mcp_servers:
  - name: siem-read
    tools:
      - alerts_for_entity:    {params: {entity_id: string, lookback_max: 24h}, max_rows: 200}
      - process_tree:         {params: {host_id: string, process_entity_id: string}}
      - entity_context:       {params: {entity_id: string}}   # entity store, risk, criticality
  - name: case-write          # separate server, separate key
    tools:
      - add_case_note:        {policy: low_potency}
      - propose_action:       {policy: route_to_policy_layer}  # never executes
budgets: {tool_calls: 25, tokens: 200000, wall_clock: 10m}
on_budget_exhausted: escalate_to_human
```

---

## 8. The context layer: precompute, then reason

The 2026 production reports agree that precomputed context moves accuracy more than the model
does. All are single-organization and self-reported:

- Elastic's internal SOC reported triage accuracy rising from 60% to 92% once agents received
  each rule's investigation guide and 30 days of closure reasons; LLM calls per alert falling
  from 19 to 7-9 with stopping checklists and no-requery rules; and $0.69 per Windows
  investigation with specialized agents versus $3.42 with one unified agent. Its operating rule:
  "any check that can be resolved by a query should be a query" (VENDOR-CLAIM, 2026-07 to
  2026-08,
  [Elastic](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents),
  [fewer calls](https://www.elastic.co/security-labs/blog/ai-agent-optimization-production-scale)).
- Anthropic reported its false-positive rate falling from 33% to 7% and about 1,870 analyst hours
  saved in 30 days; Databricks reported seventeen specialized agents triaging 18,000 low-severity
  alerts in 30 days at a 3.2% escalation rate, with deterministic filtering before any model call
  (VENDOR-CLAIM, May to Jul 2026, via a third-party summary,
  [LimaCharlie](https://www.limacharlie.io/blog/agentic-alert-triage%E2%80%93works-anthropic-databricks)).

Design lessons:

1. **Specialized agents over one generalist,** sharing one deterministic context layer.
2. **Precompute what a query can answer:** the [Entity Behavior Profile](entity-behavior-profile.md),
   the rule's investigation guide ([UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md)),
   recent dispositions with reason codes, asset criticality, identity class.
3. **Carry staleness flags.** Every precomputed input says when it was computed and whether it is
   complete; the agent lowers confidence when a flag is set.
4. **Stopping rules.** A checklist of what "enough evidence" means per alert family, and a
   no-requery rule, or the agent re-asks what it already knows.

The counterweight is trust: 53% of surveyed organizations trust AI for narrowly defined actions
and 35% name AI their top risk (VENDOR-CLAIM survey, 2026-07-28,
[Arctic Wolf](https://www.globenewswire.com/news-release/2026/07/28/3334357/0/en/Arctic-Wolf-2026-Trends-Report-Reveals-AI-Trust-Gap-as-Organizations-Race-to-Modernize-Security-Operations-for-the-Age-of-AI.html)).

---

## 9. Evaluation: grade the trajectory, not just the answer

An agent that reaches the right verdict without running the queries that justify it is lucky,
not correct. Evaluation design for 2027:

| Element | What it is | Source |
|---|---|---|
| Golden set per agent function | Labeled inputs with separate answer keys per data set | [Validation Harness](validation-harness.md) |
| Only-the-model-varies harness | Same agent, skills, tools, and data; swap the model to compare | Elastic benchmark (VENDOR-CLAIM, 2026-08-05, [Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)) |
| Tool-evidence cap | Answers without the required tool calls are capped (Elastic caps them at 6/10) | Same |
| Trajectory grading | Score the investigation path; Alert-Bench found no configuration best across models and self-revising configurations ranked last in 5 of 6 model-scenario pairs | OBSERVED research, 2026-12, [arXiv 2612.08243](https://arxiv.org/pdf/2612.08243) |
| False escalation as well as misses | A triage agent that escalates everything has perfect recall and no value | Maturity model Tier 2 gate |
| Correlation golden set | Known multi-alert intrusions; grade false merges and over-splits | Elastic benchmark grades Attack Discovery on finding all 8 seeded intrusions without merging or over-splitting |
| Over-containment rate | For any agent that proposes or takes containment | arXiv 2601.21083, above |

Promotion from A2 to A3 for any function requires a passing harness run on the current model,
prompt, and tool set, and a defined demotion trigger (for example, a regression on the golden
set, a missed true positive in sampled audit, or an over-containment event). Both are specified
in the [Roadmap](../maturity-model/roadmap.md).

---

## 10. Audit: what every agent action leaves behind

Log one record per agent step, append-only, outside the agent's write scope:

| Field | Purpose |
|---|---|
| agent identity, agent version, model ID, prompt version, tool-set version | Reproduce and attribute |
| input reference (alert IDs, session ID, case ID) | Tie to the triggering data |
| each tool call: tool, parameters, result hash, row count, latency | Replay the trajectory; detect parameter abuse |
| output: finding, proposed action, confidence, evidence references | Check that evidence resolves |
| policy decision: allow, approve, deny, rule that fired | Audit the policy layer itself |
| approver identity and time, or "pre-authorized" | Accountability: "the analyst is the one responsible for the actions they take, not the AI" (Allie Mellen, PRACTITIONER-OPINION, 2025-05-21, [Tines Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/)) |
| action result and rollback status | Post-review and over-containment rate |

The audit log is also detection telemetry. Agent tool-call rate deviations, budget exhaustion
loops, and calls outside the usual parameter range feed the Tier 8 agent-plane correlation rules
([catalog](../correlation-rules/correlation-rule-catalog.md)) and
[UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md).

OpenTelemetry GenAI agent and MCP span conventions exist but are still in Development status
(STANDARD, 2026,
[OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)). Use them
as an export format if convenient; keep your internal audit schema stable and do not let
detection content depend on attribute names that may change.

---

## 11. The feedback loop, revised

```
rules -> correlation -> agent investigation -> human decision -> dispositions
  ^                                                                 |
  |            (reason codes, evidence, agent vs human delta)       |
  +---- UC-03 tuning proposals <---- reviewed training feedback <---+
                  |
                  +---- agent golden set (stable, NOT updated from feedback)
```

Rules for the loop:

- **Dispositions carry reason codes,** not just open and closed. They drive tuning proposals in
  [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md).
- **Operational feedback and training feedback are separate.** Overrides route work in real time;
  they become prompt examples or evaluation data only after review (feedback poisoning in the
  [adversarial doc](adversarial-ai-considerations.md)).
- **The golden set is stable and independent of feedback.** A regression after a feedback ingest
  is a tripwire.
- **Agent dispositions are not ground truth.** An agent-closed alert that later appears in a
  confirmed incident is a root-cause event for both the rule and the agent (false-negative
  triage, a DEBMM Tier 3 behavior).
- **Agent-aware tuning:** tune known-good agent signatures; never exempt risky behavior because a
  trusted coding agent is in the process tree (OBSERVED, 2026-08-07,
  [Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection);
  Sophos above).

---

## 12. Roles

- **Analysts become reviewers and owners of decisions.** Reviewing confident machine output is
  harder than triaging from scratch, and harder still for juniors; Chuvakin notes hallucination
  turns analysts from operators into reviewers (PRACTITIONER-OPINION, 2025-12-03,
  [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)).
  Keep a development path that is not review-only ([Prerequisite 03](../prerequisites/03-human-element.md)).
- **Detection engineers own the pipeline end to end:** rules, correlation, the policy file, agent
  tool definitions, and the golden sets. Elastic's framing: "The human is not removed from the
  loop; they are moved to the top of it" (VENDOR-CLAIM, 2026,
  [Elastic](https://www.elastic.co/security-labs/why-2026-is-the-year-to-upgrade-to-an-agentic-ai-soc)).
- **Hunters direct, agents fetch.** Hypothesis and judgment stay human; query execution and
  summarization go to the agent at A3.
- **Someone owns the agents as systems:** identity, versions, evaluations, kill switch, and
  incident response for the agent itself.

---

## 13. Failure modes and adversarial pressure

Do not duplicate here; read the two companion documents:

- [Where AI Fails](where-ai-fails.md): fabricated verdicts without tool calls, calibration drift,
  correlation starvation, false merges, over-containment, silent tool failure, verification burden.
- [Adversarial AI Considerations](adversarial-ai-considerations.md): prompt injection through log
  fields, tool poisoning and rug pulls, attacks on agent configuration files, AI gateways, API
  keys, and evaluation sandboxes.

Two design consequences belong here. First, a reasoner that reads untrusted content and also
holds write tools is a confused deputy; split them (section 3). Second, hosted frontier APIs
refused to analyze forensic payloads during one 2026 incident, so keep a self-hosted analysis
model available for incident response (OBSERVED, relayed by Elastic, 2026-07-31,
[Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).

---

## 14. Progression

The earlier four-phase progression maps onto the delegation scale. The gates live in the
[Roadmap](../maturity-model/roadmap.md); the summary:

| Step | Delegation | Entry evidence | Typical DEBMM tier |
|---|---|---|---|
| Narration and summaries for human-triaged alerts | A1 | AI policy, sanctioned tools, audit log | 0-1 |
| Verdicts and proposals, human decides each | A2 | Golden set per function; false escalation measured | 1-2 |
| Read-only investigation runs on its own; bounded exclusion classes auto-applied | A3 (narrow) | Trajectory-graded harness pass; sampled audit; rollback; kill switch | 2-3 |
| Pre-authorized reversible containment on ordinary assets | A3 (response) | Policy file, corroboration rule, over-containment rate tracked | 4 |
| Policy-and-audit operation for investigation only | A4 | PREDICTED for 2027; research topic, not a deployment target | 4 |

---

## 15. Measuring success

- **Agent precision and recall on the golden set,** including false escalation, per function and
  per model version.
- **Trajectory quality:** share of verdicts with complete tool evidence.
- **Override rate on sampled audit,** by rule family and by analyst (complacency and poisoning
  both show up here).
- **Over-containment rate** and time-to-rollback for any containment at A2 or A3.
- **Correlation false-merge and over-split rate** for AI session grouping.
- **Event-to-alert and alert-to-containment latency** for high-fidelity detections.
- **False negatives found outside detection** (third-party notice, user report). If this rises
  after an agent promotion, demote first and investigate second.
- **Cost per investigation and per incident,** tracked against budget caps
  ([Cost Models](../docs/cost-models.md)).

---

## Sources

- Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (PRACTITIONER-OPINION, 2026-08-12)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (PRACTITIONER-OPINION, 2026-09-21)
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (STANDARD, 2026-04/05)
- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (OBSERVED, 2026-12-11)
- Elastic Security Labs, [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (OBSERVED, 2026-11-13)
- Elastic Security Labs, [agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (VENDOR-CLAIM, 2026-11-13)
- Elastic Security Labs, [LLM benchmarking for the agentic SOC](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) (VENDOR-CLAIM, 2026-08-05)
- Elastic Security Labs, [Elastic Security MCP App](https://www.elastic.co/security-labs/elastic-security-mcp-app) (VENDOR-CLAIM, 2026-05-12)
- Elastic Search Labs, [Agent Builder MCP reference architecture](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch) (VENDOR-CLAIM, undated)
- Elastic Security Labs, [living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (OBSERVED, 2026-08-07)
- Elastic Security Labs, [60% to 92% triage accuracy](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) and [fewer LLM calls](https://www.elastic.co/security-labs/blog/ai-agent-optimization-production-scale) (VENDOR-CLAIM, 2026-07 to 2026-08)
- LimaCharlie, [Anthropic and Databricks triage summary](https://www.limacharlie.io/blog/agentic-alert-triage%E2%80%93works-anthropic-databricks) (VENDOR-CLAIM, 2026)
- arXiv [2601.21083](https://arxiv.org/html/2601.21083) over-containment (OBSERVED research, 2026-01); arXiv [2612.08243](https://arxiv.org/pdf/2612.08243) Alert-Bench (OBSERVED research, 2026-12)
- Sophos X-Ops, [agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (OBSERVED, mid-2026)
- UnderDefense, [AI SOC guardrails](https://underdefense.com/blog/ai-soc-guardrails/) (PRACTITIONER-OPINION, 2026-07-04); CSA, [Agentic Cybersecurity Implementation Guide](https://labs.cloudsecurityalliance.org/agentic/agentic-cybersecurity-implementation-guide-v1/)
- Chuvakin, [The Agentic SOC](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (PRACTITIONER-OPINION, 2025-12-03)
- Mellen, [Autonomous SOC Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/) (PRACTITIONER-OPINION, 2025-05-21)
- OpenTelemetry, [GenAI agent spans](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) (STANDARD, Development status)
