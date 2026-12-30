# Roadmap: Building the AI-Age Detection Program in 2027

How to get from where the [Self-Assessment](self-assessment.md) puts you to where the
[2027 Maturity Model](README.md) says you should be: build order by DEBMM tier, per-use-case
promotion gates between delegation levels, demotion triggers, SOC size archetypes, build versus buy
against the 2027 commodity list, and a 90-day, 6-month, and 12-month plan for 2027.

Status: plan for 2027. Written 2026-12-30. It replaces `docs/deployment-roadmap.md` (phased adoption
of 36 use cases) and the build order formerly in `docs/detection-program-building-blocks.md`. It
covers the 20 use cases that survived the 2027 consolidation; retired and merged use cases are
mapped in the [Use Case Index](../use-cases/README.md). The components named here are defined in the
[Reference Architecture](reference-architecture.md). Evidence is labelled OBSERVED, PREDICTED,
VENDOR-CLAIM, PRACTITIONER-OPINION, or STANDARD. Thresholds in the gate tables are suggested starting
points for your own error budget, not industry benchmarks.

---

## 1. How to use this roadmap

1. **Score first.** Complete the [Self-Assessment](self-assessment.md). It gives a maturity level per
   DEBMM behavior, the current delegation level per behavior, and any gating-rule violations.
2. **Fix violations before adding anything.** A use case running above its gate is demoted now, not
   after the next incident.
3. **Find your stage.** Your build stage (section 2) is the lowest tier with an unmet hard
   prerequisite ([Reference Architecture, section 8](reference-architecture.md#8-hard-prerequisites-versus-nice-to-haves-per-tier)).
4. **Pick your archetype** (section 5) to see what is realistic for your headcount.
5. **Start use cases at A1 or A2 and earn promotion** with the gates in section 4. Demotion is
   automatic on the triggers listed.
6. **Apply build versus buy** (section 6) before building anything a platform already ships.
7. **Run the 2027 plan** (section 7) and re-assess quarterly.

This is a recommended sequence, not a mandate. Contracts, regulatory scope, and available data
sources will reorder some steps. What should not be reordered is foundations before AI:
automating a broken process "means you will be generating chaos at machine speed"
(PRACTITIONER-OPINION, Anton Chuvakin, 2025-12-03,
[Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)).
Government guidance says the same in policy language: start agents on low-risk tasks, expand
autonomy gradually, and require human approval for high-impact or irreversible actions (STANDARD,
CISA and partners, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)).

---

## 2. Build order by tier

Five stages, one per DEBMM tier. Each stage lists the deterministic work, the use cases that
become safe to start, the delegation ceiling while you are in that stage, and the exit gate. A
stage's exit gate is the "Advance when" line of the
[matrix](README.md#4-the-matrix-ai-layer-per-tier), made checkable.

### Stage 0 -- Ground (DEBMM Tier 0)

| | |
|---|---|
| Build | Rules in a repository with schema validation and parse check in CI; required rule metadata (ATT&CK tags, severity, owner, provenance); one normalized schema with entity fields (ECS in the Elastic example); AI use and data-handling policy; sanctioned AI tool and MCP inventory; threat model that includes the AI stack (OWASP Top 10 for Agentic Applications, MITRE ATLAS); a documented roadmap; named owners and handoffs |
| Start | [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) baseline assessment (deterministic scoring; AI drafts the narrative only) |
| Ceiling | A1 everywhere |
| Exit gate | Every production rule is in the repository and passes the validator; the AI policy is published; the AI stack appears in the threat model; the first self-assessment is on file |

### Stage 1 -- Baseline and context (DEBMM Tier 1)

| | |
|---|---|
| Build | Baseline metrics per rule (volume, TP and FP rate, time to triage); field-population monitoring; identity resolution with `identity_class`; asset criticality; telemetry for edge devices, cloud control plane, CI/CD, and AI agents (process ancestry with command lines at minimum); building blocks separated from alerts; Tier 1 entity and Tier 3 risk correlation families; one scoped, read-only credential per agent |
| Start | [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md), [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md), [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md), [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md), [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md); [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) telemetry work |
| Ceiling | A2 |
| Exit gate | Every rule has an investigation guide and a baseline; field population is monitored with alerting; AI-authored content is tagged and passes the same gate as human content; resolution rate above 95% on identity-bearing events |

### Stage 2 -- Feedback, validation, and governed triage (DEBMM Tier 2)

| | |
|---|---|
| Build | Dispositions with reason codes and "closed by" (human or agent identity); entity behavior profile precompute; per-PR emulation with run markers; golden set per AI use case including false escalation; chain correlation families; correlation reads all alert statuses; approval gates in configuration; agent audit log; per-agent identity with owner and expiry |
| Start | [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md), [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md), [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md), [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) |
| Ceiling | A2 broadly; A3 for read-only investigation, isolated test execution, and narrow exclusion classes proven safe by the harness |
| Exit gate | Measured FP reduction from AI tuning with no coverage loss; triage agent precision and recall measured on a golden set including false escalation; every rule change has a passing positive test |

### Stage 3 -- Machine-speed coverage (DEBMM Tier 3)

| | |
|---|---|
| Build | Tier 7 agentic tempo and Tier 8 agent-plane correlation; 30-day accumulation on cloud and identity sources; correlation golden set; trajectory grading with tool-evidence caps; FN triage process fed by incidents and purple-team results; external validation; exposure and KEV feed joined to assets; agent and coding-agent telemetry in the SIEM; latency SLOs measured ([Reference Architecture, section 7](reference-architecture.md#7-latency-slos)) |
| Start | [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) coverage, [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md), [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md), [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) |
| Ceiling | A2 for content and verdicts; A3 for test execution, investigation, and gated model calls inside the rule engine |
| Exit gate | Exposure disclosure to compensating detection measured in hours; FN triage closes the loop into content; false-merge rate of AI correlation measured on the correlation golden set |

### Stage 4 -- Governed response and continuous improvement (DEBMM Tier 4)

| | |
|---|---|
| Build | Response policy classifying every action by reversibility and blast radius; pre-authorized containment playbooks with kill switch and post-review; independent audit of agent decisions; hunting data queryable by agents |
| Start | [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md); UC-03 at A3; UC-11 investigation mode for hunting |
| Ceiling | A3 for pre-authorized reversible containment on ordinary assets when several independent signals agree; A4 only for investigation and evidence collection (PREDICTED for 2027) |
| Exit gate | Containment actions audited with over-containment rate tracked; every promotion and demotion is evidence-driven and logged |

A team that starts at Stage 2 because a vendor sold it a triage agent will find the agent reasoning
over fragmented identities and unnormalized telemetry with no dispositions to learn from. That is
the most common failure in this roadmap.

---

## 3. Use case dependency graph

"A --> B" means A's output is consumed by B; A must be in production (not pilot) before B is
reliable. Use cases with no inbound edge can start once their stage's foundations exist.

```
FOUNDATIONS: Pillars 01-06, correlation catalog families, entity behavior profile
     |
     +--> UC-27 Log Source Onboarding -----+--> UC-25 AI Agent / MCP Detection
     |                                     |          |
     +--> UC-33 Identity and NHI ----------+          +--> correlation Tier 8 (agent plane)
     |        |                                       +--> UC-06 (AI-stack coverage axis)
     |        +--> entity behavior profile --+
     |                                       v
     +--> UC-01 Portfolio Health --> UC-03 Disposition-Driven Tuning
     |        |                          (A3 needs UC-26 gate)
     |        +--> UC-22 Maturity Assessment and Reporting <-- (consumes everything)
     |
     +--> UC-15 Investigation Guides --> UC-11 AI Triage and Investigation
     |                                        |  (needs profile, dispositions, golden set)
     |                                        +--> UC-12 Incident and Session Reconstruction
     |                                        |        (needs correlation output contract)
     |                                        +--> UC-38 Reversibility-Gated Response
     |                                        |        (needs UC-12, response policy, Pillar 06)
     |                                        +--> UC-20 Agent Oversight and Calibration
     |
     +--> UC-36 Detection Strategy Re-mapping --> UC-06 Coverage Confidence --> UC-28 Compliance
     |                                                    |
     +--> UC-35 Threat-Informed Backlog <-----------------+
     |        |
     |        +--> UC-19 Grounded Authoring --> UC-18 Review Gate --> deploy
     |        |        ^                             ^
     |        |        +-- UC-26 Validation ---------+  (CI gate for UC-19, UC-03, UC-37)
     |        |
     |        +--> UC-37 Exposure-Window Compensating Detection
     |                 (needs exposure/KEV inventory joined to assets, UC-19, UC-26)
     |
     +--> UC-39 LLM-in-the-Rule (needs a deterministic correlation rule to gate, UC-26 eval set)
```

---

## 4. Promotion gates and demotion triggers per use case

### 4.1 The promotion protocol

Every promotion follows the same protocol, whatever the use case:

1. **Shadow first.** The use case runs at its next level in shadow for a minimum period (default 30
   days at A1 to A2, 60 days at A2 to A3), producing artifacts that are graded but not used.
2. **Evidence from the harness.** The gate below is measured on the golden set and on production
   shadow output, following the [Validation Harness](../concepts/validation-harness.md). Agents are
   graded on trajectories (the tool calls and evidence behind each answer), not only on answers.
3. **Gating-rule check.** The [Self-Assessment](self-assessment.md#part-c----gating-rule-check)
   confirms the underlying DEBMM behavior supports the new level and the action is within its
   reversibility cap.
4. **Sign-off and log.** The use-case owner and the accountable executive sign; the change is
   written to the delegation register with the evidence link
   ([Reference Architecture, plane 7](reference-architecture.md#47-governance-and-audit)).
5. **Canary.** A3 starts on one rule family, alert class, or asset class, then widens.

The UK NCSC advice to validate detections in audit mode or against historical logs before relying
on them applies to every use case below (PRACTITIONER-OPINION, 2026-09-21,
[NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)).

### 4.2 Gate table

Ceilings come from the [maturity model](README.md). "Capped" means no promotion beyond that level in
2027, whatever the evidence.

| UC | Title | Tier | Ceiling | A1 to A2 gate | A2 to A3 gate | Demotion triggers |
|---|---|---|---|---|---|---|
| [01](../use-cases/alert-analysis/01-detection-performance-analytics.md) | Detection Portfolio Health and Drift | 1-2 | A2 | Narratives reviewed weekly for 4 weeks with 3 or more actionable findings per cycle; drift correctly diagnosed on a manufactured silence event | Capped at A2 | False drift alerts above 5 per week; narratives miss issues humans catch in two consecutive cycles |
| [03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) | Disposition-Driven Rule Tuning | 2 | A3 for bounded exclusion classes | 80% or more of proposals accepted by a detection engineer over 30 days; every proposal carries a blast-radius estimate and an FN budget | One exclusion class run for 60 days in shadow with 95% or more of auto-tunings judged correct; UC-26 regression gate passes on every change; rollback exercised in staging; CISO-approved auto-eligibility policy | Accepted tunings later reverted above 15%; rollback fires on 3 or more deployments in 30 days; any missed TP traced to an auto-applied exclusion; exemption keyed on process parent alone (for example, "anything under a coding agent") |
| [06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) | Detection Coverage Confidence | 2 | A2 | Per-rule and per-Strategy scores agree with detection-engineer judgment on a 50-rule sample; AI-stack (ATLAS, OWASP agentic) axis populated | Capped at A2 | Score volatility above 20 points week over week without rule changes; coverage claimed for a technique with no validated test |
| [11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) | AI Triage and Investigation | 2-3 | A3 read-only investigation; A2 verdict closure | Shadow agreement with analysts of 85% or more over 60 days (90% for large SOCs), false escalation and miss rates both measured; every verdict cites entity-profile fields and honors reliability flags; investigation report on 20 historical alerts matches the senior analyst on 80% or more | Read-only investigation only: zero out-of-scope queries over 60 days; trajectory grading on the golden set at or above the agreed threshold; answers without required tool evidence capped and counted. Verdict closure stays A2 in 2027 | Analyst override rate above 20% in any week; a missed TP traced to an AI verdict; any unauthorized query, scope drift, or fabricated tool call; model or prompt version change without a passing regression run; prompt-injection attempt in alert content reaching a verdict |
| [12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) | Correlated Incident and Agentic Session Reconstruction | 3 | A2 | Reconstructions match analyst summaries on 30 historical incidents; false-merge and over-split rates measured on the correlation golden set | Capped at A2 | Any entity or event in a reconstruction that is not in the cited alert IDs; false-merge rate above the agreed threshold |
| [15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) | Investigation Guide Generation | 1 | A2 | 80% or more of generated guides accepted without major edits; guides written for both analyst and agent readers | Capped at A2 | A guide references a field or telemetry source that does not exist in the environment |
| [18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) | Detection Review Gate for AI-Era Content | 1-2 | A2 | Findings reproduce known rule issues from the backlog; AI-authorship provenance tagged on 100% of AI-assisted PRs | Capped at A2 (the merge is human) | High marks given to a rule with a known evasion gap; untagged AI-authored rule found in production |
| [19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) | Grounded Detection Authoring | 2-3 | A2 | Drafts pass syntax and a curated positive and negative test set on 70% or more of attempts; grounding report on 20 drafts reviewed; duplicate rate against the corpus below 5%; no write tools in the agent configuration | Capped at A2 | Generated rule causes a production FP storm; the agent modifies pipeline or SIEM configuration; an adapted rule merged without license and attribution |
| [20](../use-cases/strategic/20-analyst-workflow-optimization.md) | SOC Agent Oversight and Autonomy Calibration | 3-4 | A1 | Capped at A1: humans own oversight | Capped | Oversight analytics found to be computed by the same agent they evaluate |
| [22](../use-cases/strategic/22-detection-program-health-reporting.md) | Detection Program Maturity Assessment and Reporting | 0-4 | A2 | Quarterly draft needs under 30 minutes of editing; every score links to evidence; the scoring itself is deterministic | Capped at A2 | Leadership or audit finds a material factual error; a score without evidence |
| [25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) | AI Agent, MCP, and Coding-Agent Activity Detection | 1 telemetry, 3 coverage | A2 | Agent telemetry ingested with 95% or more completeness for the inventoried agent surface; agent-spawned alert disambiguation tested against benign coding-agent activity | Capped at A2 | Coverage gap found post-incident on an agent-targeted attack; a silent agent-hook host not alerted |
| [26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) | Continuous Detection Validation | 2-3 | A3 for test execution in an isolated environment | Test-to-rule mapping covers 80% or more of the catalog; CI gate on every PR touching detections; run markers found in results | Technique selection restricted to a pinned catalog; execution confined to an isolated environment; 60 days without an execution outside scope | Gate blocks legitimate changes repeatedly; synthetic events confused with real attacks; any execution outside the isolated environment |
| [27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) | Log Source Onboarding and Field Drift | 1 | A2 | Median onboarding time cut by half on representative sources; field-population drift monitored continuously | Capped at A2 | Generated parsers below 90% field-extraction rate on validation samples |
| [28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) | Compliance Detection Mapping | 2 | A2 | Coverage assessment for one primary framework reviewed by the control owner | Capped at A2 | Auditor finds a material gap between assessed and actual operating effectiveness |
| [33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) | Identity and Non-Human Identity Resolution | 1 | A2 | Resolution rate of 95% or more on the first two identity sources; 100-link audit precision of 98% or more; privileged and agent links routed to humans | Capped at A2 | Wrong merge of a privileged or agent principal; resolution rate drop after a source change |
| [35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md) | Threat-Informed Detection Backlog | 1-2 | A2 | Ranking reproduces the prior quarter's manual top five; every claim traces to a fetched source with observed or predicted label | Capped at A2 | Ranking rests on a single publisher class; observed and predicted labels missing |
| [36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) | ATT&CK Detection Strategy Re-mapping | 1-2 | A2 | Re-tag reviewed on the top 50 techniques; correlation tactic thresholds re-baselined | Capped at A2 | Model emits identifiers absent from the pinned STIX bundle; kill-chain alert rate shifts without a threshold decision |
| [37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) | Exposure-Window Compensating Detection | 3 | A2 | Drafted compensating rules pass a positive test on emulation or a verified PoC before merge; time from disclosure to merged rule measured; every rule carries an expiry tied to patch status | Capped at A2 | A compensating rule ships untested; rules left active after patch without review; drafts built on an unverified PoC |
| [38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) | Reversibility-Gated Response Recommendation | 4 | A2; A3 only for pre-authorized reversible actions | Recommendations graded on 50 or more historical incidents with over-containment and under-containment measured; every recommendation states reversibility, blast radius, and corroborating signals | Only for the pre-authorized classes in the policy layer: 60 days of shadow recommendations with an over-containment rate inside the error budget; kill switch tested; post-review on 100% of actions | Any action outside a pre-authorized class; action on a critical asset without approval; kill switch used; over-containment rate above budget in any 30-day window |
| [39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) | LLM-in-the-Rule: Gated Model Calls in Detection Logic | 3 | A3 inside the rule engine on residuals | Model verdicts on residuals agree with analyst labels on the eval set at the agreed threshold; every verdict logged; cost cap set | Deterministic prefilter proven to bound volume; 60 days of shadow verdicts with no missed TP among residuals the model would have suppressed | Prompt injection observed in residual content; cost above cap over a billing cycle; verdict drift after a model change; residual volume exceeds the prefilter bound |

### 4.3 Program-level demotion triggers

Pause the affected use case (or all A3 routes, using the kill switch), run an after-action, and
remediate or retire:

- **Trust collapse.** Analysts ignore AI output or work around it.
- **Error budget burned.** AI-attributed FNs or FPs exceed the CISO-approved threshold for the quarter.
- **Evaluation regression.** Any model, prompt, tool, or skill change without a passing golden-set and
  trajectory regression run.
- **Adversarial signal.** Attempted manipulation of AI behavior through crafted alerts, poisoned
  threat intelligence, log-field injection, or feedback loops
  ([Adversarial AI Considerations](../concepts/adversarial-ai-considerations.md)).
- **Agent-plane compromise indicator.** A Tier 8 correlation or UC-25 alert involving one of the
  program's own agents, MCP servers, or API keys.
- **Correlation starvation.** Correlation input found filtered to open alerts after an agent began
  closing alerts.
- **Cost overrun.** Model spend at 2x the modelled estimate over a billing cycle
  ([Cost Models](../docs/cost-models.md)).
- **Regulatory finding.** Undocumented automated decisions or data-handling violations
  ([Privacy and Data Handling](../docs/privacy-and-data-handling.md)).

---

## 5. SOC size archetypes

| Archetype | Headcount | Detection rules | Alerts per day | Realistic 2027 end state |
|---|---|---|---|---|
| Small | 3-8, including 1 detection engineer | under 500 | under 2,000 | Stage 1 complete, Stage 2 partial; A2 ceiling everywhere |
| Medium | 10-25, 2-4 detection engineers | 500-2,000 | 2,000-20,000 | Stage 2 complete, Stage 3 started; A3 for read-only investigation and one exclusion class |
| Large | 30+, dedicated detection, IR, research | 2,000+ | 20,000+ | Stage 3 complete, Stage 4 started; A3 for pre-authorized containment on ordinary assets |

Match yourself honestly; most teams overestimate maturity by one tier. Only about 10% of SOCs
surveyed in early 2026 said AI delivered excellent value (OBSERVED survey, via secondary coverage,
2026-06, [The Hacker News](https://thehackernews.com/2026/06/only-10-of-socs-say-theyre-getting.html)).

### Small SOC

Adopt a minimum viable AI footprint that one person can verify. Buy the platform triage assistant
and govern it; build only what is specific to your environment.

| Order | Months | Use cases | Exit criteria |
|---|---|---|---|
| 0 | -3 to 0 | None: Stage 0 foundations | Rules in Git with CI; normalization at 90% or more on top sources; AI policy |
| 1 | 0-3 | UC-01, UC-33 (humans and service accounts; no model adjudication yet) | Weekly portfolio narrative reviewed; canonical key on IdP and endpoint events |
| 2 | 3-6 | UC-15, UC-18, UC-03 (A2 only) | Guides for the top 100 rules; review gate in PRs; 20 or more rules tuned from proposals |
| 3 | 6-12 | UC-35 in consume mode (read the published [Threat Priorities](../docs/threat-priorities-2027.md)); UC-25 for the AI tools you run; platform triage at A1 | Top five priorities reviewed against telemetry each quarter; agent inventory covered |

**Do not attempt** at this size in 2027: UC-12, UC-19 beyond ad hoc drafting, UC-20, UC-26 beyond
parse checks, UC-37, UC-38, UC-39, and any A3. You lack the validation capacity; a wrong A3 action
at this size has no one to catch it.

### Medium SOC

The sweet spot for this repository. Most use cases are achievable in 12-18 months with realistic
engineering investment.

| Order | Months | Use cases | Exit criteria |
|---|---|---|---|
| 0 | -3 to 0 | Stage 0 plus correlation Tier 1 entity and Tier 3 risk families | Correlation in production 60 days; lookups populated |
| 1 | 0-6 | UC-01, UC-15, UC-18, UC-27, UC-33, UC-36; UC-35 quarterly | Stage 1 exit gate met |
| 2 | 3-9 | UC-03 (A2), UC-26, UC-06, UC-11 (shadow, then A2) | Golden sets live; UC-11 shadow agreement 85% or more over 60 days |
| 3 | 9-15 | UC-19, UC-28, UC-25; UC-11 read-only investigation at A3; UC-03 one exclusion class at A3 | Stage 2 exit gate met |
| 4 | 12-18 | UC-12, UC-37, UC-20; correlation Tiers 7 and 8 | Correlation golden set; disclosure-to-rule time measured |

**Defer:** UC-38 beyond recommendation (A2), UC-39 until a correlation rule's residuals are
well understood.

### Large SOC

Run parallel workstreams. Treat this as a program, not a project.

| Workstream | Months | Use cases | Exit criteria |
|---|---|---|---|
| A Foundations and context | 0-6 | UC-27, UC-33, entity behavior profile, correlation Tiers 1-3 | Stage 1 exit gate across all business units |
| B Content engineering | 0-12 | UC-15, UC-18, UC-19, UC-36, UC-35 | Grounding report mandatory on AI-drafted PRs |
| C Validation backbone | 3-12 | UC-26, correlation golden set | CI emulation on all rule families; scheduled regression |
| D Triage and reconstruction | 6-15 | UC-11, UC-12, UC-20 | Trajectory grading in place before A3 |
| E Tuning loop | 6-15 | UC-01, UC-03 to A3 for bounded classes | Auto-eligibility policy approved; rollback exercised |
| F Machine-speed coverage | 6-18 | UC-25, UC-37, UC-39, correlation Tiers 7 and 8 | Latency SLOs measured and published |
| G Response | 12-24 | UC-38 | Over-containment rate tracked; kill switch tested quarterly |
| H Posture and reporting | 3-12, then quarterly | UC-06, UC-28, UC-22 | Quarterly assessment drives every workstream's backlog |

---

## 6. Build versus buy against the 2027 commodity list

The maturity model's [commodity list](README.md#9-what-is-commodity-in-2027) names what platforms
ship in 2027: natural language to query, single-alert triage prompts, alert grouping narratives,
cross-SIEM rule migration, and prebuilt GenAI and AI-agent rule packs. Analysts place AI SOC agents
at the peak of inflated expectations with 1-5% penetration and warn of agent-washing (STANDARD and
analyst, via vendor secondary coverage, 2026-06-05,
[Dropzone summary](https://www.dropzone.ai/blog/gartner-hype-cycle-security-operations-2026)). The
build-versus-buy question is therefore per use case: buy the commodity engine, build the parts that
are specific to your environment. Chuvakin's version: building your own AI SOC engine is "a
strategic error" -- "You are buying a car, not starting a new automotive company"
(PRACTITIONER-OPINION, 2025-12-03, link above).

| UC | Use the platform for | Build (this repository) | Elastic example of the commodity part |
|---|---|---|---|
| 01 | Rule dashboards, alert counts | Disposition-aware health, drift diagnosis across rules and parsers | Rule monitoring views |
| 03 | Exception management, rule change history | Disposition-driven proposals, blast-radius estimate, FN budget, auto-eligibility policy | Rule exceptions; closing reasons |
| 06 | Technique coverage views | Detection Strategy-level confidence, AI-stack axis, validated-test weighting | ATT&CK coverage page |
| 11 | Triage agent and its UI | Golden set, trajectory grading, calibration, deterministic context (entity profile, guides), tool governance | Elastic AI Agent, alert analysis workflow (VENDOR-CLAIM, 2026-07-31, [Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)) |
| 12 | Alert grouping narrative | Correlation golden set, false-merge measurement, agentic session reconstruction across hosts and cloud | Attack Discovery |
| 15 | Inline guide drafting | Bulk backfill under version control, agent-readable judgment criteria | Rule `note` field authoring |
| 18 | Syntax validation | Semantic review, AI-authorship provenance, exclusion parity | Detection-as-code tooling validators |
| 19 | NL-to-rule drafting with preview; cross-SIEM migration | Search-before-create, grounding report, validation evidence on every PR | AI rule creation; Automatic Migration |
| 20 | Agent activity logs | Oversight analytics, verdict drift, autonomy calibration | Audit logs |
| 22 | Dashboards | Deterministic scoring from the [Self-Assessment](self-assessment.md) plus narrative | -- (build) |
| 25 | Prebuilt GenAI rule packs | Agent-spawned alert disambiguation, environment-specific agent policy, agent identity mapping | Rules tagged "Domain: GenAI" (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)) |
| 26 | Breach-and-attack-simulation platforms if already owned | SIEM-native CI with run markers, pinned catalog, golden-set replay | -- (build on a non-production cluster) |
| 27 | Automatic import of new sources | Field-population drift monitoring, mapping tests | Automatic Import |
| 28 | -- | All of it; vendor coverage is thin | -- (build) |
| 33 | Entity store, IdP-native identity threat detection | Cross-domain canonical key, `identity_class`, agent identities with owners | Entity store |
| 35 | Vendor threat reports as inputs | The ranking, labels, and backlog | -- (build) |
| 36 | Multi-version ATT&CK technique conversion | Detection Strategy and Analytic mapping | Detection-as-code tooling threat mappings |
| 37 | Exposure and vulnerability management feeds | Exposure-scoped compensating rules within hours, expiry tied to patch status | -- (build on LOOKUP JOIN against an exposure index) |
| 38 | Workflow engine, EDR and IdP response APIs | Policy layer, pre-authorized classes, over-containment measurement | Elastic Workflows with approval steps |
| 39 | In-query model call | Prefilter, residual bound, eval set, cost cap, logged verdicts | ES\|QL COMPLETION (verify against release notes) |

Principles:

1. **Build the evaluation even when you buy the agent.** Vendor capability claims are not
   calibration; the [Validation Harness](../concepts/validation-harness.md) applies to every agent.
   Gartner's reported evaluation axes (workload, outcomes, vendor durability, analyst development,
   autonomy bounds, integration, transparency) are a reasonable procurement checklist (PREDICTED and
   analyst, via a sponsored article, 2026-09-09,
   [Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/)).
2. **Own the deterministic context.** Entity profiles, dispositions, investigation guides, and the
   correlation output contract are what make any vendor's agent accurate.
3. **Expect consolidation.** AI SOC startups were absorbed into platforms throughout 2026 (OBSERVED,
   M&A, 2026, for example [SecurityWeek](https://www.securityweek.com/cisco-to-acquire-widefield-security-to-boost-splunks-agentic-soc/));
   keep prompts, golden sets, and policies portable.
4. **Hybrid is normal.** Buy UC-11's engine, build UC-22, UC-28, UC-37. There is no consistency
   requirement. Re-evaluate annually; the vendor landscape is in the
   [Vendor Landscape](../references/vendor-landscape.md).

---

## 7. The 2027 plan

Written for a medium SOC starting from Stage 1 with partial Stage 2 foundations. Small SOCs stop at
the 6-month column; large SOCs run the 12-month column in parallel workstreams from day one.

### First 90 days (Q1 2027)

- **Assess.** Run the [Self-Assessment](self-assessment.md); publish the baseline via UC-22. Fix every
  gating-rule violation by demotion.
- **Stop correlation starvation.** Change every correlation rule to read all alert statuses and
  down-weight agent-closed alerts; add "closed by" to dispositions.
- **Agent identity.** One scoped, read-only credential per agent; inventory agents, MCP servers, AI
  gateways, and agent configuration files; add them to the threat model.
- **Telemetry for the new threat model.** Process ancestry with command lines everywhere; cloud audit
  and identity retention long enough for 30-day accumulation; ingest AI provider audit logs and
  agent hooks where available.
- **Measure latency.** Record event-to-searchable per source and last-event-to-alert per correlation
  family.
- **Content currency.** Re-map technique tags with UC-36; replace any tactic-name or rule-name
  substring logic in correlation with technique IDs and tags.
- **Golden sets.** One per AI use case already in use, including false escalation and
  dangerous-looking benign cases.
- **External dates.** NIST SP 800-53 AI overlay drafts are open for comment until 2027-02-12
  (STANDARD, project reportedly renamed in 2026-10, rename UNVERIFIED,
  [NIST](https://csrc.nist.gov/projects/cosais)).

Exit: Stage 1 gate met; no gating violations; latency baseline published.

### By 6 months (end of Q2 2027)

- **Stage 2 foundations complete.** Entity behavior profile live; per-PR emulation with run markers;
  approval gates in configuration; agent audit log.
- **Use cases.** UC-03 at A2; UC-11 at A2 with read-only investigation promoted to A3 if the gate is
  met; UC-26 as the CI gate; UC-06 and UC-28 for the primary framework.
- **Correlation.** Chain families rewritten on technique IDs; 30-day accumulation; alert suppression
  on every rule.
- **Machine-speed pilot.** Tier 7 tempo rules in shadow with thresholds treated as hypotheses.
- **Exposure lane.** Exposure and KEV feed joined to assets; UC-37 pilot on internet-facing assets.

Exit: Stage 2 gate met; first promotion decisions logged with evidence.

### By 12 months (end of 2027)

- **Stage 3 complete.** Tier 7 and Tier 8 correlation in production; correlation golden set with at
  least one agentic session and one long-gap return; trajectory grading; FN triage loop closing into
  content; disclosure-to-compensating-detection time measured in hours.
- **Use cases.** UC-12 and UC-37 at A2; UC-39 on one correlation rule; UC-03 one exclusion class at
  A3; UC-20 oversight analytics reviewed monthly.
- **Stage 4 started (large SOCs; medium SOCs that met Stage 3 early).** Response policy approved;
  UC-38 recommendations at A2; pre-authorized containment for workstations and ordinary servers at
  A3 with kill switch and post-review.
- **Regulatory watch.** EU AI Act high-risk obligations for stand-alone systems were proposed for
  deferral to 2027-12-02 under the Digital Omnibus, with formal adoption not confirmed (STANDARD,
  status uncertain, 2026-06-30,
  [DLA Piper](https://knowledge.dlapiper.com/dlapiperknowledge/globalemploymentlatestdevelopments/2026/The-Digital-AI-Omnibus-Proposed-deferral-of-high-risk-AI-obligations-under-the-AI-Act));
  SOC AI is generally not Annex III high-risk, so treat it as a logging and vendor-transparency
  concern ([Governance Mapping](../docs/governance-mapping.md)).

Exit: Stage 3 gate met; 2028 targets set from the Q4 self-assessment.

### Quarterly cadence throughout 2027

| Cadence | Activity | Use case |
|---|---|---|
| Weekly | Tuning proposals review; override and verdict drift review | UC-03, UC-20 |
| Monthly | Promotion and demotion review against gates; latency SLO review; link-precision audit | Section 4; UC-33 |
| Quarterly | Self-assessment re-score; threat-informed backlog refresh; program report | UC-22, UC-35 |
| On event | Exposure disclosure on an exposed asset: compensating detection lane | UC-37 |
| On event | Model, prompt, or tool change: regression run before re-enabling A2 and A3 routes | Validation harness |

---

## 8. What this roadmap does not cover

The repository is scoped to detection engineering. Adjacent AI categories (threat intelligence
operations, standalone threat hunting programs, full incident response, adversary emulation
program design, malware analysis) are bridged, not covered: UC-35 touches threat intelligence,
UC-26 touches emulation, UC-38 touches response, and UC-11's investigation mode touches hunting.
