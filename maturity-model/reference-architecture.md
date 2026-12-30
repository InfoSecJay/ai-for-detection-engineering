# Reference Architecture: Detection Engineering in the AI Age

The planes, components, contracts, and data flows that make the
[2027 Maturity Model](README.md) work. The maturity model says *what* a program should be able to
do at each DEBMM tier and how much of each behavior AI may perform (A0-A4). This document says
*what has to be built* for that to be true, and in what shape.

Status: architecture plan for 2027. Written 2026-12-30. It replaces the ten-block map formerly in
`docs/detection-program-building-blocks.md`; the blocks are kept as components inside the planes
below (mapping in section 9). Evidence is labelled OBSERVED, PREDICTED, VENDOR-CLAIM,
PRACTITIONER-OPINION, or STANDARD. Elastic is the reference SIEM for the worked example; the EDR is
generic ("the EDR": endpoint telemetry with process ancestry and command lines). Every pattern is
portable; Elastic product names illustrate a capability, not a requirement.

Companions: [Roadmap](roadmap.md) (build order and promotion gates) and
[Self-Assessment](self-assessment.md) (where you are today).

---

## 1. Architectural rules

These follow from the [design principles](README.md#2-design-principles) and decide every
boundary in the diagram.

1. **The deterministic core carries the load.** Parsing, normalization, joins, counts,
   thresholds, risk arithmetic, routing, and containment execution are deterministic. "Any check
   that can be resolved by a query should be a query" (VENDOR-CLAIM, Elastic internal SOC,
   2026-07-02, [Elastic](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-elastic-workflows)).
2. **AI sits on top, behind contracts.** Agents read stable, documented outputs (alert fields,
   entity profiles, correlation output) through a governed tool layer. They never parse raw logs
   to rediscover what a pipeline should already have computed.
3. **The reasoner is not the actuator.** The agent that decides is separated from the component
   that changes the environment, with a policy layer between them that checks action type,
   confidence, asset criticality, scope, reversibility, and corroboration (PRACTITIONER-OPINION,
   Florian Roth, 2026-08-12,
   [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)).
4. **Enforce in the integration layer, not the prompt.** Tool allow-lists, scoped credentials,
   approval gates, and rate limits are configuration the model cannot talk its way past
   (PRACTITIONER-OPINION, 2026-07-04, [UnderDefense](https://underdefense.com/blog/ai-soc-guardrails/);
   STANDARD, CISA and partners, 2026-04/05,
   [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)).
5. **Correlation reads everything.** Alerts closed by a triage agent are down-weighted in
   correlation, never dropped. Otherwise the AI layer starves the deterministic layer that exposes
   machine-speed intrusions (section 6).
6. **Every AI step is evaluated and audited.** No agent touches production alerts without a
   golden set and a trajectory log; no promotion between delegation levels without harness
   evidence ([Roadmap](roadmap.md)).
7. **The defender's AI stack is a monitored production system.** Agents, MCP servers, AI
   gateways, agent configuration files, and model API keys are inventoried, identity-governed, and
   covered by detections like any other asset.

---

## 2. The seven planes at a glance

| Plane | Deterministic core | AI contribution | Elastic example | Hard from |
|---|---|---|---|---|
| 1. Telemetry and data | Collection, parsing, normalization (ECS), enrichment at ingest, field-population monitoring, retention and cost tiering, event-to-searchable latency | Parser and mapping drafts for new sources; field-drift diagnosis ([UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)) | Elastic Agent and integrations, ingest pipelines, data streams | Tier 0 |
| 2. Detection content and DaC pipeline | Rules as code, schema validation, parse check, positive and negative tests, provenance, ATT&CK and Detection Strategy mapping, review gate, deployment | Grounded drafting, semantic review, guides, re-mapping, threat-to-backlog ([UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md), [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md), [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md), [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md)) | Detection rules (TOML via detection-as-code tooling), prebuilt rules, rule exceptions | Tier 0 |
| 3. Correlation and risk | Building blocks, entity and chain correlation, risk accumulation, tempo and agent-plane families, deduplication, alert suppression | Narrative over a correlated cluster; gated model calls on pre-aggregated residuals ([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md)) | Building block rules, ES\|QL and EQL rules over alert indices, entity risk scoring | Tier 1 |
| 4. Context services | Entity store, identity resolution and `identity_class`, asset criticality, entity behavior profile, exposure and KEV inventory | Adjudicating ambiguous identity links; classifying account type ([UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)) | Entity store, asset criticality, LOOKUP JOIN lookup indices | Tier 1 |
| 5. Agent plane | Tool layer (MCP), policy layer, actuators (playbooks), approval routing, kill switch | Reasoners: triage and investigation, session reconstruction, response recommendation ([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)) | Agent Builder (tools, MCP endpoint), Attack Discovery, Elastic Workflows, cases | Tier 2 (read-only from Tier 1) |
| 6. Validation | Emulation with run markers, golden sets, regression gates, correlation golden set, benign set | Test selection, failure diagnosis, synthetic data where execution is impossible ([UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)) | CI against a non-production cluster; alerts searched for the run marker | Tier 1 (parse), Tier 2 (emulation) |
| 7. Governance and audit | AI policy, agent identities, delegation register, audit log, error budget, promotion and demotion log, data-handling rules | Audit narration; oversight analytics ([UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md), [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md)); detections on the program's own agents ([UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)) | Kibana audit logging, API key and role management, field-level security | Tier 0 |

"Hard from" is the DEBMM tier at which the plane's deterministic core becomes a hard prerequisite.
Section 8 breaks that down per tier.

---

## 3. Architecture diagram

```
                       +------------------------------------------------------+
                       |  7. GOVERNANCE AND AUDIT (spans every plane)          |
                       |  AI policy | agent identities | delegation register   |
                       |  audit log | error budget | promotion/demotion log    |
                       +------------------------------------------------------+

 SOURCES                  1. TELEMETRY AND DATA            2. DETECTION CONTENT + DaC
 the EDR (process     -->  collect (Elastic Agent,     -->  rules repo -> CI: schema,
   ancestry, cmdline)      integrations)                    parse, tests, provenance
 identity provider         ingest pipelines: ECS,           -> review gate -> deploy
 cloud audit               event.ingested, enrichment,      (rules, building blocks,
 SaaS, email, network      agent-descendant flag            exceptions)
 edge / WAF                field-population monitor                |
 AI gateway, agent hooks   hot SIEM | lake tier                    v
 MCP server logs                 |                          ALERTS (all statuses)
 CI/CD audit                     |                                 |
                                 v                                 v
                    4. CONTEXT SERVICES  <------------->  3. CORRELATION AND RISK
                    entity store, identity               entity, chain, risk,
                    resolution + identity_class,         novelty, campaign,
                    asset criticality, exposure/KEV,     T7 agentic tempo,
                    entity behavior profile              T8 agent plane, dedup,
                                 |                       suppression, risk score
                                 |                                 |
                                 v                                 v
          +------------------------------------------------------------------------+
          | 5. AGENT PLANE                                                         |
          |                                                                        |
          |   REASONERS            TOOL LAYER (MCP)        POLICY LAYER            |
          |   triage/investigate   read-only ES|QL tools    action type, scope,     |
          |   session rebuild  --> entity profile tool --> criticality, confidence,|
          |   response recommend   case read/write         reversibility,          |
          |   (no direct write)    (scoped API keys)       corroboration count     |
          |                                                     |         |        |
          |                                    pre-authorized   |         | other  |
          |                                    reversible class v         v        |
          |                                    ACTUATORS (Workflows)   HUMAN APPROVAL|
          |                                    isolate host, revoke    (case, SLA)  |
          |                                    session, disable key    -> actuator  |
          |                                    KILL SWITCH                          |
          +------------------------------------------------------------------------+
                                 |                                 |
                                 v                                 v
                    CASES + DISPOSITIONS (reason codes, who closed: human or agent)
                                 |
                                 v
          6. VALIDATION -- emulation with run markers, golden sets, trajectory evals,
             correlation golden set, benign set; feeds promotion/demotion (Roadmap)
                                 |
                                 v
          FEEDBACK LOOP -- tuning (UC-03), FN triage, coverage (UC-06), backlog (UC-35)
          back into plane 2
```

The diagram is read top-down for a single event and bottom-up for improvement: dispositions and
validation results flow back into content, correlation thresholds, and delegation levels.

---

## 4. Plane by plane

Each plane lists components, the deterministic core, the AI contribution (what the AI does that
the core cannot), its contract to the next plane, and what "done" looks like.

### 4.1 Telemetry and data

**Components.** Collectors, parsers, a normalized schema with stable entity fields, enrichment at
ingest, retention and tiering, field-population monitoring, and event-time versus ingest-time
tracking. Details in [Pillar 01 Data Foundations](../prerequisites/01-data-foundations.md).

**Deterministic core.** One documented field-mapping layer and a mapping test. Do not bet the
program on a single schema: Elastic states it is contributing ECS to OpenTelemetry semantic
conventions, and OCSF sources arrive by ingest-and-map into ECS (STANDARD, date not confirmed,
[Elastic](https://www.elastic.co/blog/ecs-elastic-common-schema-otel-opentelemetry-faq)). Entity
fields (`host.id`, `user.id`, `source.ip`, `cloud.account.id`, process ancestry) must be populated
consistently; a field populated 60% of the time produces a confident wrong answer 40% of the time.

**Source families that are new since 2025.** The AI stack is now a telemetry domain with five
separable layers: endpoint behavior of agent processes, AI platform audit logs, prompt and response
content, MCP and tool-call logs, and content aimed at agents (email, calendar, web). Treat them as
separate prerequisites with separate maturity steps, not one "AI logging" item (OBSERVED corpus
analysis, 2026-12-30; Elastic 9.6 is described as shipping 143 rules tagged "Domain: GenAI",
VENDOR-CLAIM, 2026-11-23,
[Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)).
Coding-agent session hooks can be shipped as JSONL by Elastic Agent; they fail open and an admin
can tamper, so a host that goes silent is itself a signal (VENDOR-CLAIM, 2026-08-11,
[Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)). OpenTelemetry
GenAI agent span conventions are still in Development status: adopt them as an export format, not a
dependency (STANDARD,
[OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)).

**Lake versus SIEM.** Hot detection sources stay in the SIEM; bulk telemetry can live in a lake
that agents query. The lake does not supply detection logic and becomes a high-value target because
it holds credentials for every source (PRACTITIONER-OPINION, undated,
[TechTarget](https://www.techtarget.com/cybersecurity/tip/The-breakup-Why-CISOs-are-decoupling-data-from-their-SIEMs)).
Cost tiering is covered in [Cost Models](../docs/cost-models.md).

**AI contribution.** Drafting ingest pipelines and mappings from vendor documentation and samples;
diagnosing field-population drift ([UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)).
Everything else in this plane is pipelines.

**Contract out.** Every event carries `@timestamp`, `event.ingested`, normalized entity fields, and
enrichment flags (asset criticality, agent-descendant). The field-population dashboard is published
per source.

**Done looks like.** A field-population dashboard per source with alerting on drops, an intake
process no source bypasses, retention long enough for 30-day accumulation on cloud audit and
identity sources (the CyberStrikeAI operator returned after 14 days, section 6), and measured
event-to-searchable latency per source.

### 4.2 Detection content and the DaC pipeline

**Components.** Rule repository, CI (schema validation, parse check, unit tests with positive and
negative fixtures), provenance metadata (author, AI-assisted flag, model and prompt version where
used), ATT&CK technique and v18 Detection Strategy mapping, review gate, deployment, and a coverage
model with a ranked backlog. Rule format and authoring principles are in
[Pillar 04 Technology Stack](../prerequisites/04-technology-stack.md).

**Deterministic core.** No rule reaches production outside the pipeline. Each idea is labelled at
ideation as an alert, a building block, or a hunt. Coverage scores are arithmetic; the
[Signal Quality Scoring](../concepts/signal-quality-scoring.md) concept defines them. Content is
signed and attributed per [Pillar 02](../prerequisites/02-process-maturity.md).

**Why the gate matters more now.** LLM-generated Sigma reaches high syntax validity but low
exclusion parity (reported 95.9% versus 8.9%) (OBSERVED research, 2025,
[CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). Only 42% of
surveyed teams run full CI/CD for detections (OBSERVED survey, secondary figure, 2026-06,
[SANS](https://www.sans.org/white-papers/state-detection-engineering-2026)).

**AI contribution.** Corpus-grounded drafting with search-before-create
([UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md)); semantic review
and AI-authorship provenance ([UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md));
investigation guides written for both human and agent readers
([UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md));
Detection Strategy re-mapping ([UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md));
threat-informed backlog ([UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md));
hours-scale compensating detections for exposures that cannot be patched in time
([UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md));
coverage confidence ([UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md))
and compliance mapping ([UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md)).
AI drafts arrive as pull requests; the merge is human (A2).

**Contract out.** Every deployed rule carries ID, version, technique IDs and tags (not display
names, which change between ATT&CK releases), severity, owner, provenance, investigation guide,
and a test reference or a documented reason it cannot be tested.

**Done looks like.** Corpus search is a required checklist step, every rule has a test or a stated
reason, AI-authored content is tagged and passes the same gate as human content, and the backlog is
consumed by sprint planning.

### 4.3 Correlation and risk

**Components.** A two-layer rule architecture (building blocks that never page, correlation rules
that do), the [correlation catalog](../correlation-rules/correlation-rule-catalog.md) families
including Tier 7 agentic operator tempo and Tier 8 agent plane,
[cross-rule deduplication](../correlation-rules/cross-rule-deduplication.md), per-entity alert
suppression, and entity risk scoring. Design principles are in
[Alert Correlation Patterns](../concepts/alert-correlation-patterns.md).

**Deterministic core.** All joins and counts. Low and medium alerts feed correlation;
high-fidelity correlations drive response. Windows adapt to the entity: sub-minute tempo windows
for bursts and 30-day accumulation for patient returns.

**Correlation input rule (the most important fix in this plane).** Correlation reads every alert in
its window regardless of workflow status. Alerts closed by a triage agent are counted and
down-weighted, not filtered out. Correlation rules also exclude their own output to avoid recursive
amplification. Illustration, for example in Elastic ES|QL (unvalidated design, test before
production; the catalog defines the canonical filters):

```esql
// Host-centric burst over ALL alerts, including those an agent closed.
// Catalog conventions: correlation rules carry the "Rule Type: Correlation" tag;
// the triage agent's closure workflow writes the "ai-triage" workflow tag.
// Tags are multivalued, so test them as pipe-wrapped strings, never with ==.
FROM .alerts-security.alerts-*
| WHERE @timestamp >= NOW() - 15 minutes
  AND host.name IS NOT NULL
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags   = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| EVAL closed    = CASE(kibana.alert.workflow_status == "closed", 1, 0),
       ai_closed = CASE(closed == 1 AND wf_tags LIKE "*|ai-triage|*", 1, 0),
       weight    = CASE(closed == 1, 0.5, 1.0)
| STATS Esql.alert_count     = COUNT(*),
        Esql.weighted_count  = SUM(weight),
        Esql.rule_count      = COUNT_DISTINCT(kibana.alert.rule.rule_id),
        Esql.rule_ids        = VALUES(kibana.alert.rule.rule_id),
        Esql.technique_ids   = VALUES(kibana.alert.rule.threat.technique.id),
        Esql.closed_count    = SUM(closed),
        Esql.ai_closed_count = SUM(ai_closed),
        Esql.alert_ids       = VALUES(kibana.alert.uuid),
        Esql.first_seen      = MIN(@timestamp),
        Esql.last_seen       = MAX(@timestamp)
  BY host.name
| WHERE Esql.rule_count >= 5 AND Esql.weighted_count >= 10
| EVAL entity_type = "host", entity_value = host.name,
       Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49)
```

Thresholds are hypotheses; no tuned public thresholds for machine-speed windows exist yet
(PRACTITIONER-OPINION, research gap noted 2026-12-30).

**AI contribution.** Not in the join. [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
narrates and reconstructs a cluster the SIEM already correlated, and is graded on false merges and
over-splits. [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) defines the gate
for model calls inside rule logic (deterministic prefilter, model on the residual only, confidence
threshold, logged verdict, eval set, cost cap). LLM grouping such as Attack Discovery is an overlay
on deterministic correlation, never a replacement; no published false-merge rates for LLM grouping
exist (PRACTITIONER-OPINION, 2026, [arXiv 2509.12923](https://arxiv.org/html/2509.12923v2)).

**Contract out (correlation output contract).** Every correlation alert emits `entity_type`,
`entity_value`, `Esql.rule_ids`, `Esql.technique_ids`, `Esql.first_seen`, `Esql.last_seen`,
`Esql.alert_ids` (capped at 50), `Esql.closed_count`, and `Esql.ai_closed_count`. Agents and graders
need alert IDs to score false merges. The full contract and the other harmonized conventions are in
the [catalog](../correlation-rules/correlation-rule-catalog.md#conventions).

**Done looks like.** Tier 1 entity and Tier 3 risk families live with tuned thresholds; per-entity
suppression configured on every correlation rule; deduplication runs before anything reaches an
analyst or an agent; a correlation golden set exists from Tier 3.

### 4.4 Context services

**Components.** Entity store; identity resolution with a canonical key and `identity_class`
(human, service, workload, agent, shared); asset criticality and privilege; exposure and KEV
inventory joined to assets; the precomputed
[entity behavior profile](../concepts/entity-behavior-profile.md). The
[identity resolution pattern](../correlation-rules/identity-resolution-pattern.md) is the
implementation; the [domain-aware entity framework](../concepts/domain-aware-entity-framework.md)
says which field is "the user" per source.

**Deterministic core.** Resolution at ingest or via lookup, entity risk arithmetic, profile
precompute. For example, Elastic entity risk scoring produces a 0-100 score from alert inputs,
asset criticality, and privileged-user status, and 9.4 moves scoring from name-based to ID-based
keys on the entity store (STANDARD docs, 9.4 era, history not migrated,
[Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)).
Context is joined at detection time with LOOKUP JOIN (GA in 8.19/9.1,
[Elastic](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)):

```esql
// Illustration: enrich alerts with criticality and identity class at query time,
// using the catalog's lookup names and keys.
FROM .alerts-security.alerts-*
| WHERE @timestamp >= NOW() - 1 hour
| EVAL identity_alias = user.name, entity_name = host.name
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| LOOKUP JOIN lookup-critical-assets ON entity_name
| WHERE asset.criticality IN ("critical", "high")
   OR identity_class IN ("service", "workload", "agent")
```

Lookup names and fields follow the
[catalog lookup table](../correlation-rules/correlation-rule-catalog.md#lookup-indexes); if you
use Elastic's native asset criticality levels, map them to the lookup's values in one place. Non-human identities are routed
to dedicated rules, never excluded by name pattern.

**AI contribution.** Bounded and adjudicative: the ambiguous middle band of identity linkage,
account-type classification with human confirmation, and agent identity normalization
([UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)). Never the merge decision
on a privileged or agent principal. The entity behavior profile is deterministic; AI is its
consumer.

**Contract out.** One tool call returns the entity profile with reliability flags (for example
`data_stale`, `identity_fragmented`) that agents must honor.

**Done looks like.** Resolution rate above 95% on identity-bearing events, a monthly link-precision
audit, `identity_class` on every principal, and every agent principal in the lookup with an owner,
expiry, and tool allow-list.

### 4.5 Agent plane

The agent plane has four parts with deliberately different trust levels.

| Part | What it is | Trust | Elastic example |
|---|---|---|---|
| Reasoners | Models that triage, investigate, reconstruct sessions, recommend response | Untrusted output; evaluated | Elastic AI Agent with skills; Attack Discovery; custom agents |
| Tool layer | MCP servers and tool definitions the reasoner may call | Read-only by default; scoped per agent identity | Agent Builder tools and its MCP endpoint |
| Policy layer | Deterministic checks between a recommendation and an action | Trusted configuration, versioned and reviewed as code | Workflow conditions and approval steps; delegation register |
| Actuators | Playbooks that change the environment | Only callable through the policy layer | Elastic Workflows; EDR isolation API; IdP session revocation; cloud key deactivation |

**Reasoners.** [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) triage and
investigation (A3 for read-only investigation, A2 for verdict closure),
[UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) session
reconstruction (A2), [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
response recommendation (A2, A3 only for pre-authorized reversible actions). Specialized agents with
a shared context layer beat one generalist on cost: $0.69 versus $3.42 per Windows investigation
(VENDOR-CLAIM, 2026-07-24,
[Elastic](https://www.elastic.co/security-labs/blog/agentic-soc-token-budget-architecture)). Accuracy
moved from 60% to 92% once agents received the rule's investigation guide and 30 days of closure
reasons (VENDOR-CLAIM, 2026-08-25,
[Elastic](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents)):
precomputed context moves accuracy more than the model does.

**Tool layer.** For example, Elastic Agent Builder exposes an MCP endpoint at
`{KIBANA_URL}/api/agent_builder/mcp` with API-key authentication and a tools API (VENDOR-CLAIM,
undated, [Elastic](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch)).
The Elastic Security MCP App connects with the analyst's own API key so existing RBAC applies and
requires human approval before cases are created or alerts closed (VENDOR-CLAIM, 2026-05-12,
[Elastic](https://www.elastic.co/security-labs/elastic-security-mcp-app)). Rules for the tool layer:
one identity per agent with an owner, expiry, and revocation path; read and write tools in separate
sets; suppression and exception writes behind their own approval gate; alert and log field content
treated as untrusted input, because prompt injection through a log field such as User-Agent can
steer a SOC agent (OBSERVED in research, NDSS WOSOC 2026, content read from a search summary only,
[NDSS](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf)). Agents that read
untrusted content, hold private data, and can communicate externally carry the full lethal trifecta
(PRACTITIONER-OPINION, 2025-06-16,
[Simon Willison](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)).

**Policy layer.** Rates every proposed action on the UK NCSC factors (potency, scope, criticality,
rollout confidence, recoverability) (PRACTITIONER-OPINION, 2026-09-21,
[NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)) plus the
corroboration count. The decision table is configuration, for example:

| Action class | Reversible within | Asset or principal | Independent signals | Route |
|---|---|---|---|---|
| Evidence collection, read-only queries | n/a | any | n/a | Auto (A3) |
| Isolate workstation or ordinary server | minutes (release isolation) | not tagged critical | 3 or more agree, at least one high-fidelity correlation | Pre-authorized actuator (A3), human post-review |
| Revoke user sessions, deactivate a cloud access key | minutes to hours | non-privileged principal | 3 or more agree | Pre-authorized actuator (A3), human post-review |
| Any action on domain controllers, IdP, privileged accounts, production databases | any | critical | any | Human approval (A2) |
| Delete, wipe, rule disable, suppression write, log deletion | not reversible or blinds detection | any | any | Human approval (A2); log deletion held for approval per CISA guidance |

Isolation does not undo actions already executed, and IP blocks do not revoke stolen tokens; pair
network blocks with session and key revocation (VENDOR-CLAIM, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
Policy details live in [Pillar 02](../prerequisites/02-process-maturity.md) and
[Pillar 06 Agent Infrastructure](../prerequisites/06-agent-infrastructure.md).

**Actuators.** Deterministic playbooks with a kill switch that disables all A3 routes at once. For
example, Elastic Workflows gained human-in-the-loop approval, version history, and rollback
(VENDOR-CLAIM, 2026-07-31, coverage 2026-08,
[Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)).
In Elastic's agentic-intrusion study, an ES|QL rule over endpoint alerts plus a Workflow running
every 5 minutes isolated the host in about 3 seconds and opened a case (OBSERVED, 2026-12-11,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
Note that the containment trigger was a deterministic correlation, not a model verdict.

**Done looks like.** Every agent has its own identity and a read-only default, every tool call is
logged with parameters and the evidence behind each verdict, approval gates sit in configuration,
and the kill switch is tested quarterly.

### 4.6 Validation plane

**Components.** Per-PR emulation with a unique run marker searched for in SIEM results; a fixed,
pinned technique catalog the AI may choose from; golden sets per AI use case with `must_cite` and
`must_not_invent` lists; trajectory grading; a correlation golden set; a benign set drawn from
production. The spec is the [Validation Harness](../concepts/validation-harness.md); runnable shapes
are in [examples](../examples/README.md).

**Deterministic core.** The gate and the grading. For example, one detection-as-code pipeline lets
an LLM map a changed rule to a technique from a pinned catalog, executes the test in an isolated
cloud account, and searches for the run ID in results; results are advisory and correlation,
anomaly, and new-value rules are skipped (VENDOR-CLAIM, 2026-10-15,
[1Password](https://1password.com/blog/ai-driven-adversary-emulation)). Atomic Red Team's MCP server
requires an explicit opt-in flag to execute (STANDARD/VENDOR, date not confirmed,
[Zscaler](https://www.zscaler.com/blogs/cybersecurity-best-practices/ai-security-testing)). Keep
execution isolated and catalog-restricted so a model cannot choose arbitrary techniques.

**Evaluating agents.** Vary only the model; capture full traces; judge blind; cap answers given
without the required tool evidence (VENDOR-CLAIM, 2026-08-05,
[Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)). Interactive
benchmarks found no configuration best across models and argue evaluation must examine
investigation trajectories (OBSERVED research, 2026-12,
[Alert-Bench, arXiv 2612.08243](https://arxiv.org/pdf/2612.08243)). Gartner is reported to expect
only 15% of SOCs piloting agents to see measurable improvement without structured evaluation
(PREDICTED, analyst, via a sponsored article, 2026-09-09,
[Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/)).

**AI contribution.** Test selection, failure diagnosis, evasion variants, realistic benign data
when execution is impossible ([UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)).
Never grading its own homework.

**Done looks like.** A golden set per deployed AI use case, nightly regression against the pinned
model, a correlation golden set including at least one agentic session and one long-gap return,
and scheduled regression (not only PR-touched rules) from Tier 3.

### 4.7 Governance and audit

**Components.** AI use and data-handling policy; sanctioned tool and MCP inventory; agent identity
register; delegation register (behavior, level, owner, evidence, date); immutable audit log of
queries, tool calls, parameters, verdicts, approvers, and actions; error budget signed by the
accountable executive; promotion and demotion log. Regulatory mapping is in
[Governance Mapping](../docs/governance-mapping.md); data egress rules in
[Privacy and Data Handling](../docs/privacy-and-data-handling.md).

**Securing the defender's AI stack.** Agents, MCP servers, AI gateways, eval sandboxes, agent
configuration files, and model API keys are production assets. Attackers modified agent
configuration files to fetch a backdoor at agent start, stole LLM API keys, and abused evaluation
sandboxes (OBSERVED, 2026-11-16,
[GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold));
malware drove local AI coding CLIs with permission-bypass flags to hunt secrets (OBSERVED,
2025-08, [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package)).
Coverage lives in [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) and
correlation Tier 8; threats in [Adversarial AI Considerations](../concepts/adversarial-ai-considerations.md).
Keep a self-hosted analysis model available for incident response: hosted frontier APIs refused to
analyze forensic payloads during one 2026 incident (OBSERVED, relayed by Elastic, 2026-07-31,
[Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).

**AI contribution.** Audit narration and oversight analytics: verdict drift, override patterns,
autonomy calibration ([UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md), A1 because
humans own oversight); program reporting from the [Self-Assessment](self-assessment.md)
([UC-22](../use-cases/strategic/22-detection-program-health-reporting.md)).

**Done looks like.** Every agent visible in the identity lookup with an owner, MCP configuration
reviewed as code, no write tools in CI agents, skills and agent definitions pinned and inventoried,
the error budget signed, and every delegation change logged with its evidence.

### 4.8 Operating model (cross-plane)

Not a plane, but every plane fails without it. Codified workflows with explicit AI-to-human
handoff criteria ([Pillar 02](../prerequisites/02-process-maturity.md)); detection engineers as
system architects and reviewers, analysts as agent supervisors, and a RACI that names who is
accountable when an agent is wrong ([Pillar 03](../prerequisites/03-human-element.md)). "The analyst
is the one responsible for the actions they take, not the AI" (PRACTITIONER-OPINION, Allie Mellen,
2025-05-21, [Tines](https://www.tines.com/blog/autonomous-soc-forrester-q-a/)). Reviewer-only roles
are harder for juniors; plan a development path that is not review-only (PRACTITIONER-OPINION,
Anton Chuvakin, 2025-12-03,
[Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)).
Gartner predicts SOCs will have 50% more engineers than analysts by 2028 (PREDICTED, analyst,
[BleepingComputer](https://bleepingcomputer.com/news/security/gartner-predicts-socs-will-have-50-percent-more-engineers-than-analysts-by-2028)).

---

## 5. Elastic worked example

The same architecture, built from Elastic components plus a generic EDR. Feature status changes
quickly: treat every version below as "verify against release notes" unless marked GA with a cited
source.

| Plane | Component | Role in the architecture | Status note |
|---|---|---|---|
| 1 | Elastic Agent and Fleet integrations | Collection for endpoint, identity, cloud audit, SaaS, AI provider audit logs, agent hook files | Integration coverage per source; check field population, not just "installed" |
| 1 | The EDR | Process ancestry, command lines, file and network events, isolation API | Generic. Elastic Defend is one option; any EDR whose telemetry lands in ECS works |
| 1 | ECS and ingest pipelines | Normalization, `event.ingested`, enrichment (asset criticality, agent-descendant flag via parent process match) | ECS-to-OTel convergence in progress (section 4.1) |
| 2 | Detection rules (custom and prebuilt), managed as TOML by detection-as-code tooling | Behavior detections, exceptions, investigation guides in the `note` field, `threat` mapping | Elastic tooling ships multi-version ATT&CK mappings (repo text, 2026-09; verify) |
| 2 | Building block rules (`building_block_type`) | Low-signal detections that feed correlation and risk without paging | GA |
| 3 | ES\|QL and EQL rules over `.alerts-security.alerts-*` | Correlation families, tempo windows, sequences | LOOKUP JOIN GA 8.19/9.1; INLINE STATS, CHANGE_POINT, FORK, COMPLETION: verify against release notes |
| 3 | Alert suppression | Per-entity suppression on every correlation rule | GA |
| 3 | Entity risk scoring | Native risk accumulation; the catalog's risk family is the portable, transparent variant or a consumer of it | ID-based scoring on the entity store from 9.4 (docs) |
| 4 | Entity store and asset criticality | Canonical entities, criticality, identity context | 9.4-era docs; verify for your version |
| 4 | Lookup indices | Asset, identity, domain map, exposure and KEV joined with LOOKUP JOIN | GA with LOOKUP JOIN |
| 5 | Agent Builder (tools, skills, MCP endpoint) | Tool layer for internal and external reasoners; ES\|QL tools as deterministic queries | GA per Elastic (VENDOR-CLAIM) |
| 5 | Attack Discovery | LLM grouping overlay and autonomous triage agent that can draft a rule for analyst approval | VENDOR-CLAIM, 2026-07-31; measure false merges before relying on it |
| 5 | Elastic Workflows | Actuators and approval routing; scheduled containment flows | Human-in-the-loop approval, version history, rollback (VENDOR-CLAIM, 2026-07-31) |
| 5 | Cases | Human approval surface, timeline, disposition capture | GA |
| 6 | Non-production cluster plus CI | Emulation with run markers, golden-set replay | Build |
| 7 | Kibana audit logging, API keys, roles, field-level security | Agent identity, scoped credentials, audit trail, hook-log protection | GA |

One API key per agent with a role that grants read on alert, entity-store, and risk-score indices
and nothing else is the Tier 1 default; write privileges (cases, alert status) are added per agent
when its use case reaches A2, and actuator credentials never reach a reasoner.

---

## 6. End-to-end flow: an agentic intrusion

A fictional walk-through built only from patterns that have been observed. The environment is a
large enterprise with an internet-facing web application on `WEB-PORTAL-02` (Linux, ordinary
criticality), a database host `APP-SQL-03` (Windows, tagged high impact), and a cloud account.
Observed basis: Elastic's study of four suspected agentic sessions (intent-ID naming, base64
staging, SAM hive saves, LSASS via comsvcs.dll, peaks of 33 alerts per minute, blocking did not stop
the sessions) (OBSERVED, 2026-12-11,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection))
and the CyberStrikeAI cloud case (56 API calls in 141 ms, all 78 alerts medium or low, return after
a 14-day gap) (OBSERVED, AI role inferred, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

| Time | What happens | Plane and component | AI role (level) |
|---|---|---|---|
| T+0:00 | Exploit of a recently disclosed web-app flaw on `WEB-PORTAL-02`; WAF alert (medium) | 1 telemetry; 2 prebuilt WAF rule | None |
| T+0:00 | Context: the asset appears in the exposure lookup with an open advisory; UC-37 had shipped a compensating rule for this exposure two days earlier | 4 exposure inventory; 2 UC-37 content | Drafted the rule earlier (A2, human merged) |
| T+0:01 | PHP-FPM spawns a shell; scratch directory named with a numbered intent ID; base64 staging to `/var/tmp` | 1 EDR; 2 behavior rules and building blocks | None |
| T+0:02 | Exploit-to-post-exploit chain fires on the same asset (catalog CORR-5O) | 3 correlation, chain family | None |
| T+0:03 | Host burst: 9 distinct rules in 3 minutes on `WEB-PORTAL-02` (Tier 7 tempo family, 1-minute schedule) | 3 correlation, tempo family | None |
| T+0:03 | Policy layer: ordinary asset, isolation reversible, 3 independent signals including a high-fidelity correlation; pre-authorized class matches | 5 policy layer; actuator | Triage reasoner gathers evidence in parallel (A3 read-only) |
| T+0:04 | Workflow isolates `WEB-PORTAL-02` and opens a case with the correlation output contract attached | 5 actuator; cases | None in the action; reasoner writes the case summary (A1) |
| T+0:05 | Credentials harvested from the web host are used against `APP-SQL-03`: PowerShell `-EncodedCommand` under the database service, `reg save` of SAM and SECURITY | 1 EDR; 2 behavior rules; 3 host and chain correlation | Reasoner links the two hosts through the shared source and account (A3 read-only) |
| T+0:06 | Policy layer: `APP-SQL-03` is high impact, so isolation requires approval; UC-38 recommendation posted to the case with evidence and blast radius | 5 policy; UC-38 | Recommendation (A2) |
| T+0:07 | A cloud access key read from the web host's configuration calls `DescribeInstanceAttribute` dozens of times in under a second; three identities call `GetCallerIdentity` from one source within a second | 1 cloud audit; 3 Tier 7 cloud API burst and multi-identity rules | None |
| T+0:08 | Key belongs to a non-privileged service principal (`identity_class` = service); deactivation is reversible and pre-authorized; sessions revoked as well, because an IP block alone does not revoke tokens | 4 identity resolution; 5 policy and actuator | Reasoner confirms principal mapping from the entity profile (A3 read-only) |
| T+0:09 | On-call approves isolation of `APP-SQL-03`; actuator executes | 5 human approval; actuator | None |
| T+0:20 | UC-12 reconstructs the session across both hosts and the cloud account; grader-visible alert IDs attached | 5 reasoner; 3 contract | Reconstruction (A2, analyst accepts or edits) |
| T+14d | The same source returns with a new identity set; a fixed 4-hour window would miss it, the 30-day accumulation and dormant-return rules link it to the prior case | 3 risk accumulation, Tier 7 dormant return | Reasoner attaches prior case context (A3 read-only) |
| After | FN triage: which step had no alert? Gaps go to the backlog; the session joins the correlation golden set; rule thresholds reviewed; delegation register unchanged unless a gate failed | 6 validation; 2 backlog (UC-35, UC-19, UC-26) | Drafts (A2) |

Two features of this flow are deliberate. Every containment action was triggered by deterministic
correlation and executed by a deterministic actuator; the reasoners collected evidence, explained,
and recommended. And none of the correlation inputs were dropped because an agent had already
closed an alert as benign earlier in the session.

---

## 7. Latency SLOs

Machine-speed intrusions make latency a prerequisite, not a tuning detail. One vendor-cited customer
saw an attack roughly every 8 seconds while its SIEM took about 15 minutes to surface alerts
(VENDOR-CLAIM, NDR-vendor-sponsored, 2026-12-07,
[The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)).
The targets below are design targets for 2027 (hypotheses to measure against, not industry
benchmarks). Measure each as p95.

| Segment | Target | How to measure (Elastic example) | Why |
|---|---|---|---|
| Event to searchable, endpoint and identity | 60 s or less | `event.ingested - @timestamp` per data stream | Tempo rules cannot be faster than ingest |
| Event to searchable, cloud audit | Provider-bound; record per source and design windows around it | Same, per integration | Cloud providers deliver audit logs with their own delay |
| Last event to alert, Tier 7 tempo family | 2 min or less | Rule schedule 1 min, lookback with overlap | Peaks of 33 alerts per minute on one host (OBSERVED, above) |
| Last event to alert, chain families | 5 min or less | Rule schedule and lookback | Breakout times measured in minutes (VENDOR-CLAIM, 29-minute average, 27-second fastest, 2026-02-24, [CrowdStrike](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report)) |
| Last event to alert, risk accumulation | 30 min or less, window up to 30 days | Rule schedule; query cost budgeted in the rule description | Patient returns after long gaps |
| Correlation alert to pre-authorized containment | 5 min or less | Workflow run time from alert timestamp | Elastic's PoC ran every 5 min and isolated in about 3 s (OBSERVED, above) |
| Correlation alert to triage evidence package | 5 min or less | Agent trace start and end | Analysts and approvers need evidence before the next stage |
| Containment recommendation to human decision, critical assets | 15 min or less, 24x7 | Case approval timestamps | Approval is the bottleneck once detection is fast |
| Exposure disclosure to compensating detection (UC-37) | Hours, not days; under 24 h for exposed critical assets | Backlog item timestamps | Mean time-to-exploit of about -7 days (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)) |

Publish the measured values in the program report ([UC-22](../use-cases/strategic/22-detection-program-health-reporting.md));
an SLO nobody measures is decoration.

---

## 8. Hard prerequisites versus nice-to-haves per tier

"Hard" means the AI layer of that tier is untrustworthy or unsafe without it. "Nice" accelerates.
The tier's AI layer and delegation ceiling are defined in the [matrix](README.md#4-the-matrix-ai-layer-per-tier).

| Tier | Hard prerequisites | Nice-to-have |
|---|---|---|
| 0 Foundation | Rules in version control with schema validation and parse check; one normalized schema with entity fields; AI use and data-handling policy; sanctioned AI tool inventory; threat model that includes the AI stack | Hosted corpus search for rule ideas; read-only chat over documentation |
| 1 Basic | Field-population monitoring; asset criticality and identity resolution; process ancestry with command lines; cloud audit, edge, CI/CD, and AI-agent telemetry ingested; investigation guide and baseline per rule; building blocks separated from alerts; any agent runs with its own scoped, read-only credential | Agent hook logs; AI gateway logs; automated parser drafting; corpus grounding via MCP |
| 2 Intermediate | Structured dispositions with reason codes and who closed (human or agent); entity behavior profile; per-PR emulation with run markers; golden set per AI use case including false escalation; entity and chain correlation and risk scoring live; correlation reads all alert statuses; approval gates in configuration; agent audit log; per-agent identity with owner and expiry | Lake tier for bulk telemetry; OTel GenAI export; MCP tool-call baselines |
| 3 Advanced | Tier 7 tempo and Tier 8 agent-plane correlation; 30-day accumulation on cloud and identity sources; correlation golden set graded on merge and over-split; trajectory grading with tool-evidence caps; FN triage process fed by incidents and purple-team results; exposure and KEV feed joined to assets; latency SLOs measured | Change-point baselines; self-hosted analysis model; scheduled full-catalog regression |
| 4 Expert | Response policy classifying every action by reversibility and blast radius; pre-authorized containment playbooks with kill switch and post-review; independent audit of agent decisions; over-containment rate tracked; hunting data queryable by agents | Continuous per-capability model benchmarking; agentic hunting with hypothesis generation |

Over-containment is the Tier 4 failure to design against: in one preprint a frontier IR agent
contained 100% of true threats with an 82.5% false-positive rate (OBSERVED research, 2026-01,
[arXiv 2601.21083](https://arxiv.org/html/2601.21083)).

---

## 9. Where the ten building blocks went

The former building-blocks guide organized the program as ten blocks. They map onto the planes as
follows; block-level build order now lives in the [Roadmap](roadmap.md).

| Former block | Now in | Notes |
|---|---|---|
| 1 Telemetry and data foundations | Plane 1 | Cost tiering moved to [Pillar 01](../prerequisites/01-data-foundations.md) and [Cost Models](../docs/cost-models.md) |
| 2 Identity and entity resolution | Plane 4 | UC-33 owns `identity_class` and agent identity |
| 3 Content lifecycle (detection-as-code) | Plane 2 | Corpus grounding folded into UC-19; provenance into UC-18 and Pillar 02 |
| 4 Coverage model and threat-informed roadmap | Plane 2 | UC-06, UC-28, UC-35, UC-36 |
| 5 Signal layering: building blocks, correlation, risk | Plane 3 | Plus Tier 7 and Tier 8 families and the all-statuses input rule |
| 6 Alert handling: context, triage, investigation | Planes 4 and 5 | Reasoner, tool, policy, actuator split replaces "triage agent" as one box |
| 7 Feedback and tuning loop | Feedback loop across planes 2, 3, 6 | UC-03 (tuning, A3 for bounded exclusion classes), UC-01 |
| 8 Validation and testing | Plane 6 | Trajectory grading and correlation golden set added |
| 9 Governance, safety, and provenance | Plane 7 | Delegation register and securing the defender AI stack added |
| 10 People and operating model | Section 4.8 | Unchanged in substance |

---

## 10. Ten questions before adding AI anywhere

Carried over from the building-blocks guide and still the fastest sanity check.

1. Is the field the AI will reason over populated above 95%? (Plane 1)
2. Does the entity in the alert resolve to one principal with a known class? (Plane 4)
3. Can the rule be found, tested, and traced in the repository? (Plane 2)
4. Do we know which technique or Detection Strategy this closes a gap in, and how well? (Plane 2)
5. Is this signal a building block, an alert, or a hunt, and is it labelled? (Plane 3)
6. Does the agent receive precomputed context, or compute it? (Planes 4 and 5)
7. Will the outcome be recorded as a structured disposition, including who closed it? (Plane 5)
8. Is there a golden set, and does it include dangerous-looking benign cases? (Plane 6)
9. Which tools can the agent call, with what credential, and who reviews its configuration? (Plane 7)
10. Who is accountable when it is wrong, and have they agreed to the error budget? (Section 4.8)

A "no" on any of them is the next thing to build, and it is not the AI.

---

## 11. Anti-patterns

- **Agent first.** Buying a triage agent before identity resolution and dispositions exist. Three
  months in, the agent reasons over fragmented identities with nothing to learn from.
- **Triage that starves correlation.** Filtering correlation input to open alerts once an agent
  auto-closes low-severity alerts.
- **Reasoner with actuator credentials.** Any design where the model holds the token that isolates
  a host or disables an account.
- **Guardrails in the prompt.** "Never isolate a domain controller" written in a system prompt
  instead of the policy layer.
- **Exempting by parent.** Excluding everything under a coding agent's process tree. Coding agents
  trip credential-access and execution rules (OBSERVED vendor telemetry, 7-day window, 2026-06/07,
  [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)), and attackers use them; tune
  known-good signatures and never auto-close a high-severity outcome because a trusted agent is in
  the tree (OBSERVED, 2026-08-07,
  [Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).
- **Excluding non-human identities by name pattern.** Short-lived service accounts and stolen keys
  are the target, not noise; route them to dedicated rules.
- **"High-recall rules are fine now, the agent will filter."** Agentic operators already produce
  thousands of alerts per session; recall without correlation and containment moves the flood to
  the agent.

---

## References

All cited inline with date and label. Key sources:

- Elastic, [DEBMM](https://www.elastic.co/security-labs/elastic-releases-debmm) (2024-09-06)
- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11), [CyberStrikeAI](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13), [agentic offensive frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13), [MCP App](https://www.elastic.co/security-labs/elastic-security-mcp-app) (2026-05-12), [benchmarking the agentic SOC](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) (2026-08-05), [coding agent tunnel detection](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (2026-08-07), [Cursor hooks audit](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks) (2026-08-11)
- Elastic, [Agent Builder MCP reference architecture](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch); [entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring); [LOOKUP JOIN](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)
- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (2026-09-21)
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (2026-04/05)
- Anton Chuvakin, [The Agentic SOC](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (2025-12-03)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16)
