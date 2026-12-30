# Pillar 4: Modern SOC Technology Stack

> **Core principle:** "If your tools lack APIs, take them and go back to the 1990s." (Chuvakin's AI-ready SOC framing; see the [Prerequisites overview](README.md).)

AI agents do not click buttons in web consoles. If rules live in a GUI that cannot export them, the automation layer has no API, or the SIEM cannot be queried programmatically, agents have nothing to work with. This pillar covers the stack an AI-age detection program runs on, what to buy, and what to build.

In the [2027 Maturity Model](../maturity-model/README.md) this pillar is hard from Tier 0: rules in version control with a schema validator are the Tier 0 exit gate, and detection-as-code with parse-and-test CI is the minimum for any AI-authored content (A2). Elastic is the reference SIEM for every example; the EDR is generic. Other platforms have equivalent components; the requirements do not change. The full plane-by-plane design is in the [Reference Architecture](../maturity-model/reference-architecture.md).

What changed for 2027:

- **One reference stack.** Examples use Elastic plus a generic EDR, so the components and their status can be named precisely (section 4.1).
- **Correlation guidance lives in one place.** This pillar no longer carries its own correlation examples; it points to the design doc and the catalog (section 4.4).
- **Much of the AI layer is now commodity.** Natural-language query, single-alert triage, grouping narratives, rule migration, and AI-agent rule packs ship in platforms. Buy those; build evaluation, grounding, governance, and context (section 4.6).
- **Agent governance moved to its own pillar.** Identity, gates, audit, and securing the AI stack are in [Pillar 6](06-agent-infrastructure.md).

---

## 4.1 The Reference Stack: Elastic plus a Generic EDR

Each row names the function, the Elastic component used in this repository's examples, and the requirement any equivalent must meet. Feature status changes quickly: treat anything not marked GA with a cited source as "verify against release notes".

| Function | For example, in Elastic | Requirement (any platform) | Hard from |
|---|---|---|---|
| Collection | Elastic Agent and Fleet integrations | Endpoint, identity, cloud audit, SaaS, AI provider audit logs, agent hook files; field population checked, not just "installed" | Tier 0 |
| Endpoint telemetry and response | The EDR (generic) | Process ancestry, command lines, file and network events, an isolation API callable by automation | Tier 0 |
| Normalization | ECS via ingest pipelines | One documented schema with a tested mapping layer ([Pillar 1](01-data-foundations.md)) | Tier 0 |
| Detection rules | Custom and prebuilt rules, managed as TOML by detection-as-code tooling | Rules as files in Git, deployed by CI, with ATT&CK mapping and investigation guides | Tier 0 |
| Low-signal detections | Building block rules (`building_block_type`) | Signals that feed correlation and risk without paging | Tier 1 |
| Correlation | ES\|QL and EQL rules over the alerts index; alert suppression | Deterministic multi-alert logic with per-entity suppression ([section 4.4](#44-correlation-use-the-catalog-not-a-copy)) | Tier 1 |
| Risk accumulation | Entity risk scoring | Per-entity risk from alerts, asset criticality, and privilege | Tier 2 |
| Context | Entity store, asset criticality, lookup indices joined with `LOOKUP JOIN` | Asset, identity, exposure, and agent-registry context available at query time | Tier 1 |
| Orchestration and actuators | Elastic Workflows, cases | API-triggered workflows with approval steps, version history, rollback, and an audit trail | Tier 1 (enrichment), Tier 4 (containment) |
| Agent tool layer | Agent Builder tools and MCP endpoint; Security MCP App | Tools defined as deterministic queries; agent authenticates with its own scoped key ([Pillar 6](06-agent-infrastructure.md)) | Tier 1 (read-only) |
| LLM grouping overlay | Attack Discovery | Measured for false merges before anyone relies on it ([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)) | Tier 2 |
| Validation | A non-production cluster plus CI | Emulation with run markers and golden-set replay ([UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)) | Tier 2 |
| Audit | Kibana audit logging, API keys, roles, field-level security | Every human and agent action attributable and retained | Tier 1 |

Vendor statements behind the Elastic rows: Agent Builder exposes an MCP endpoint authenticated with an Elasticsearch API key (VENDOR-CLAIM, [Elastic Search Labs](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch)); the Security MCP App uses the analyst's own API key so existing RBAC applies and requires human approval before cases are created or alerts closed (VENDOR-CLAIM, 2026-05-12, [Elastic](https://www.elastic.co/security-labs/elastic-security-mcp-app)); Attack Discovery was expanded into a triage agent that can draft a rule for analyst approval, and Workflows gained human-in-the-loop approval, version history, and rollback, with no quantitative results published (VENDOR-CLAIM, 2026-07-31, [Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)). Release history is tracked in the [Vendor Landscape](../references/vendor-landscape.md).

**Generic EDR means generic.** Rules, correlation, and agents key on ECS fields (`process.parent.name`, `process.command_line`, `event.dataset`), not on a product's index names. Where a rule needs to know which dataset is endpoint telemetry, use a lookup keyed on `event.dataset` rather than hard-coding product names in query logic; that keeps the logic portable and gives one place to tune.

---

## 4.2 Detection-as-Code

### This Is No Longer Optional

Detection-as-code is the substrate for safe AI authoring: an AI-drafted rule is a pull request that has to pass the same gates as a human one. Only 42% of surveyed teams run full CI/CD for detections (OBSERVED survey, secondary, 2026-06-03, [SANS State of Detection Engineering](https://www.sans.org/white-papers/state-detection-engineering-2026); verify against the gated PDF), so for most programs this is still the first job.

Detection-as-code means:

1. **Rules are stored in Git.** Full history; diff, revert, branch, review.
2. **Rules deploy through CI/CD.** A merged pull request deploys; nobody edits production rules in the console.
3. **Rules have automated tests.** The query parses; a documented positive case triggers; a documented negative case does not.
4. **Rules carry structured metadata.** ATT&CK mapping, severity, data source requirements, known false positives, owner, review date, and provenance (human, AI-assisted, AI-generated).
5. **Deployed rules are verifiable.** CI signs the deployable artifact and the deploy step verifies it ([Pillar 2, section 2.6](02-process-maturity.md#26-detection-content-signing-and-provenance)).

### Implementation, for example in Elastic

- Rules stored as TOML in a Git repository using Elastic's [detection-rules](https://github.com/elastic/detection-rules) tooling, which validates schema and ATT&CK mappings and deploys through the Kibana detection engine API.
- Investigation guides in the rule's `note` field, drafted with [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) and reviewed in the same PR.
- Sigma as an optional portable source format: `sigma-cli` and pySigma backends convert deterministically. Format conversion is a compiler problem, not an AI problem.
- Per-PR validation on a non-production cluster: execute the documented test, tag it with a unique run marker, and search for the marker in the resulting alerts ([Validation Harness](../concepts/validation-harness.md#detection-validation-emulation-with-run-markers)).

### Why AI Needs Detection-as-Code

Agents read rules as structured data to assess coverage and quality, propose changes as diffs a human reviews, use metadata to understand what a rule is for, and use history to understand why it changed. None of that is possible if rules live only in a console. Practitioners and vendors converge on the same point: AI works best inside a detection-as-code pipeline, with humans validating against telemetry and approving production deploys (VENDOR-CLAIM and PRACTITIONER-OPINION, 2026-05-27, [Panther](https://panther.com/blog/ai-detection-engineering)).

### Minimum Requirements

| Requirement | Why | Hard from |
|-------------|-----|---|
| All rules in Git with a schema validator | Version history, review, audit trail | Tier 0 |
| CI/CD deployment | No manual deployment, no console drift | Tier 1 |
| Parse check and positive/negative tests in CI | Catch broken and noisy rules before deployment | Tier 1 |
| Structured metadata including provenance | AI and humans need context beyond the query | Tier 1 |
| Code review on all changes, including AI-proposed ones | Human verification before production | Tier 1 |
| Per-PR emulation with run markers | Proves the rule fires on the behavior, not just that it compiles | Tier 2 |
| Artifact signing and deploy-time verification | Detection content is an attack surface | Tier 3 |

---

## 4.3 API Interoperability and Capacity

### Every Tool Must Have an API

| Tool | Has API? | Documented? | Rate limits known? | Scoped credential per agent possible? |
|------|----------|-------------|--------------------|---------------------------------------|
| SIEM | ? | ? | ? | ? |
| Orchestration / workflows | ? | ? | ? | ? |
| EDR | ? | ? | ? | ? |
| Threat intel platform | ? | ? | ? | ? |
| Case management | ? | ? | ? | ? |
| CMDB / asset inventory | ? | ? | ? | ? |
| Identity provider / directory | ? | ? | ? | ? |
| Vulnerability and exposure management | ? | ? | ? | ? |

A tool without an API is a dead end for AI integration: replace it, wrap it, or accept that agents cannot use it. The last column matters as much as the first: if a tool only supports one shared admin key, no agent should hold it ([Pillar 6](06-agent-infrastructure.md)).

### Stress-Test Capacity for Agent Volumes

An API that handles ten analyst queries per minute may need to handle hundreds of agent queries.

1. **Know the documented rate limits.** SaaS tools often throttle below agent-scale volumes.
2. **Compute the throughput you need.** An agent that triages 200 alerts per hour with five calls each (SIEM query, asset lookup, identity lookup, intel check, case update) makes 1,000 calls per hour.
3. **Design rate-limit behavior.** Queue and retry, fail closed to human triage, and alert an operator. Cap calls per agent identity so a looping or hijacked agent fails closed.
4. **Prefer bulk endpoints** and cache slow-changing enrichment (asset criticality, group membership) with a short TTL.
5. **Budget model cost alongside API cost.** Model calls inside queries (for example, ES\|QL `COMPLETION`, status to verify against release notes) are metered per row; prefilter deterministically and bound the residual ([UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md)).

### Tool Interfaces for Agents

Whether through MCP or native function calling, each tool exposed to an agent defines its operations, parameters, structured response format, error behavior, and authorization scope. Keep read tools and write tools separate, and keep write tools out of CI agents. For example, in Elastic, define Agent Builder tools as parameterized ES\|QL queries so the agent chooses inputs but not arbitrary query logic. Allow-listing, version pinning, tool-call logging, and treating MCP configuration as code are in [Pillar 6](06-agent-infrastructure.md#68-securing-the-defenders-ai-stack-tier-0-inventory-tier-2-controls-tier-3-detection).

---

## 4.4 Correlation: Use the Catalog, Not a Copy

Correlation on shared fields is what query engines are built for; it is deterministic, fast, and does not hallucinate. It is also where the 2026 agentic intrusions were caught: all 78 alerts in one cloud intrusion were medium or low severity and only source-IP correlation tied them together (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

This pillar no longer carries correlation examples. Use:

- [Alert Correlation Patterns](../concepts/alert-correlation-patterns.md) -- the design principles: two-layer building block and alert architecture, entity typing, window and decay design including machine-speed and long-dwell windows, corroboration before automated action, and where an LLM overlay fits.
- [Correlation Rule Catalog](../correlation-rules/correlation-rule-catalog.md) -- the ES\|QL rules, by tier, including agentic operator tempo and agent-plane families.

Stack requirements the catalog assumes:

1. **ES\|QL and EQL rules can read the alerts index** (for example, `.alerts-security.alerts-*`), including alerts closed by triage agents, so AI auto-closure does not starve correlation.
2. **Alert suppression per entity** is configured on every correlation rule.
3. **Lookup indices** for asset criticality, identity class, dataset-to-domain mapping, and exposure exist and are joined with `LOOKUP JOIN` (GA in 8.19/9.1; other ES\|QL commands: verify against release notes).
4. **Rules are tagged** so correlation rules can exclude their own output and match on technique IDs rather than rule-name substrings.

AI enters on top: semantic grouping, prioritization, and narrative over correlated clusters ([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)), measured against a correlation golden set.

---

## 4.5 Orchestration: Deterministic First, AI for the Residual

### Standard triage is a workflow, not AI

Before deploying an agent for triage, ask whether a deterministic workflow can do it.

**Workflows handle:** enrichment lookups; known-FP closure on exact field matches; routing by rule category, severity, and owner; notification and escalation on defined criteria; case creation with structured fields; and, at Tier 4, pre-authorized containment.

**AI handles:** alerts whose disposition is still uncertain after enrichment; reasoning over several signals; investigation summaries; next-step suggestions when the runbook does not cover the case.

```
Alert fires
  -> Workflow enriches (lookups -- deterministic)
  -> Workflow checks the known-FP library (exact match -- deterministic)
       matched: close with the documented pattern (no AI)
  -> Not matched: workflow passes the enriched alert to the triage agent (reasoner)
       agent investigates read-only and returns a structured recommendation with evidence
  -> Policy check (deterministic): action class, confidence, asset criticality,
     reversibility, corroboration (Pillar 2, section 2.9)
  -> Route: propose to analyst, close within an approved class, or escalate
  -> Any action that changes the environment runs in the workflow (actuator),
     never in the agent
```

This keeps AI on the alerts that deterministic automation cannot handle, and keeps the reasoner separate from the actuator (Florian Roth, PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)). For example, in Elastic, Workflows run the enrichment and actuator steps with approval routing; Elastic described a workflow that grouped alerts from a suspected agentic session, opened a case, and isolated the host (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).

### Orchestration requirements for AI integration

- API or webhook triggers to invoke agents, and structured JSON in and out.
- Approval steps enforced by the workflow, not requested in a prompt.
- An audit trail recording which decisions were made by the workflow, the agent, or a human.
- Human override of any automated or AI-assisted decision.
- Version history and rollback for the workflows themselves.

---

## 4.6 Commodity vs Build in 2027

Natural-language query, single-alert triage prompts, alert grouping narratives, cross-SIEM rule migration, and prebuilt GenAI and AI-agent rule packs are platform features in 2027 (VENDOR-CLAIM, from vendor material; see the maturity model's [commodity list](../maturity-model/README.md#9-what-is-commodity-in-2027)). Chuvakin's argument is to buy the AI SOC engine: building your own is "a strategic error" -- "You are buying a car, not starting a new automotive company" (PRACTITIONER-OPINION, 2025-12-03, [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)). The counter-position from Elastic and SpecterOps promotes practitioner-owned skills and agents on top of your own pipeline. This repository takes both: buy the engine, build what is specific to you.

| Capability | Buy (example of the platform feature) | Build (where the remaining value lives) |
|---|---|---|
| Natural language to query | For example, Elastic AI Assistant and NL-to-ES\|QL | Tool governance and guardrails ([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)) |
| Single-alert triage | Platform triage agents | Golden set, trajectory grading, calibration, and the deterministic context the agent consumes (UC-11, [entity behavior profile](../concepts/entity-behavior-profile.md)) |
| Alert grouping narrative | For example, Elastic Attack Discovery | False-merge measurement; agentic session reconstruction across hosts and cloud ([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)) |
| Cross-SIEM rule migration | For example, Elastic Automatic Migration | Semantic overlap judgment inside authoring ([UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md)) |
| Prebuilt GenAI and AI-agent rules | Vendor rule packs | Agent-spawned alert disambiguation and environment-specific agent policy ([UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)) |
| Rule drafting | Platform AI rule creation | Search-before-create, grounding, and validation evidence on every PR (UC-19) |

What stays build-only, because no platform knows your environment: evaluation harnesses and golden sets, the response-autonomy policy, exposure-scoped compensating detections ([UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md)), program maturity scoring ([UC-22](../use-cases/strategic/22-detection-program-health-reporting.md)), and compliance mapping ([UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md)). The per-use-case table is in the [Roadmap](../maturity-model/roadmap.md#6-build-versus-buy-against-the-2027-commodity-list).

Rules for both sides:

1. **Evaluate what you buy.** Vendor claims are not calibration. Every agent, bought or built, passes the [Validation Harness](../concepts/validation-harness.md) on your data before it touches production alerts.
2. **Own the context.** Entity profiles, dispositions, investigation guides, and the correlation output contract make any vendor's agent accurate, and they move with you if you switch.
3. **Keep it portable.** Prompts, golden sets, and policies live in your repository, not only in a vendor console; AI SOC vendors were absorbed into platforms throughout 2026 (see the [Roadmap](../maturity-model/roadmap.md#6-build-versus-buy-against-the-2027-commodity-list)).
4. **Build only with the means to run it.** A custom agent needs engineering capacity, a model (hosted or self-hosted), scoped tool integrations, an eval harness, and an operational runbook for when the agent itself misbehaves.

---

## 4.7 Hard vs Nice-to-Have by Tier

| Item | Tier 0 | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---|---|---|---|---|
| Rules in version control with metadata and a schema validator | Hard | Hard | Hard | Hard | Hard |
| Generic-EDR telemetry with ancestry and command lines; an isolation API | Hard | Hard | Hard | Hard | Hard |
| CI/CD deployment; parse and positive/negative tests | Nice | Hard | Hard | Hard | Hard |
| Documented APIs with known rate limits; scoped credentials possible per tool | Nice | Hard | Hard | Hard | Hard |
| Deterministic enrichment and correlation in the SIEM; alert suppression; lookup indices | Nice | Hard | Hard | Hard | Hard |
| Workflow engine with approval steps, audit trail, and rollback | -- | Hard | Hard | Hard | Hard |
| Per-PR emulation with run markers on a non-production cluster | -- | Nice | Hard | Hard | Hard |
| Commodity AI evaluated with the harness rather than rebuilt | -- | Nice | Hard | Hard | Hard |
| Artifact signing and deploy-time verification | -- | -- | Nice | Hard | Hard |
| Workflow actuators for pre-authorized containment | -- | -- | -- | Nice | Hard |

---

## 4.8 Self-Assessment Questions

1. **Are rules managed as code** -- Git, CI/CD, tests, structured metadata including provenance?
2. **Do all SOC tools have documented, stable APIs,** and can each issue a scoped credential to an agent?
3. **Have you stress-tested API and model capacity** at three times the expected agent volume?
4. **Is deterministic correlation in place** from the [catalog](../correlation-rules/correlation-rule-catalog.md), reading all alerts including agent-closed ones?
5. **Does the workflow engine do deterministic triage automation,** with approvals enforced in the workflow and actuators separated from agents?
6. **For each AI capability you run, do you know whether it is bought or built,** and have you evaluated it on your data either way?

**Scoring:** questions 1-2 are hard at Tier 0-1; 3-5 at Tier 1-2; 6 at Tier 2 (see 4.7).

---

## Key Takeaway

Agents are only as capable as the tools they can reach. If rules live in a GUI, the workflow engine is shelfware, correlation is underused, and APIs cannot take the load, no model will help.

Modernize the stack first: detection-as-code for content, the SIEM for correlation, workflows for deterministic automation and for every action that changes the environment. Buy the commodity AI and evaluate it like anything else. Build the evaluation, the grounding, and the governance, because those are specific to you. The best AI deployment is the one with the smallest scope, because everything around it is already handled by the right tool.

---

## References

- Anton Chuvakin, [The Agentic SOC: Humans, Agents, and the Future of Defense](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (2025-12-03)
- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12)
- Elastic, [detection-rules](https://github.com/elastic/detection-rules); [Agent Builder MCP reference architecture](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch); [Security MCP App](https://www.elastic.co/security-labs/elastic-security-mcp-app) (2026-05-12); [ES\|QL LOOKUP JOIN](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)
- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11); [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13)
- Security Boulevard, [Elastic expands Attack Discovery](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/) (2026-07-31 announcement, vendor claims)
- Panther, [AI detection engineering](https://panther.com/blog/ai-detection-engineering) (2026-05-27 byline)
- SANS, [State of Detection Engineering 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) (2026-06-03, gated; figures secondary)
