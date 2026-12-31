# AI for Detection Engineering

A practitioner-maintained maturity model, reference architecture, and use-case catalog for
detection engineering in the AI age -- built for 2027.

---

## Why This Exists

Most "AI for SOC" content is product positioning. It rarely answers the practitioner's
questions: *What does this do? What has to exist first? How do I know it works? Is AI even
the right tool here?* This repository answers them with structured, evidence-labelled
documentation and a hard line between deterministic engineering and genuine AI value.

**Platform stance: built for Elastic, portable to any SIEM.** Every query, transform, lookup, and
workflow here is written for Elastic Security (ES|QL rules, `LOOKUP JOIN`, transforms, the
alerts index, Kibana rules) so it can be deployed as written. The EDR is always generic. Each
artifact states its logic in platform-neutral terms (the key, the time bucket, the numbers kept)
and the [transforms](transforms/README.md#other-siems) and playbooks map the Elastic features to
their Splunk, Sentinel, and data-lake equivalents. No vendor alignment beyond that choice.

---

## Start Here: the 2027 Maturity Model

**[Detection Engineering in the AI Age: the 2027 Maturity Model](maturity-model/README.md)**
extends Elastic's DEBMM (Tier 0 Foundation through Tier 4 Expert) with an AI layer. Each
DEBMM behavior gets an AI delegation level -- A0 Manual, A1 Assist, A2 Propose, A3 Act within
guardrails, A4 Delegated -- and one gating rule: *AI delegation may not exceed what the
underlying behavior supports, and anything that changes production is capped by its
reversibility.*

| Document | What it gives you |
|---|---|
| [Maturity Model](maturity-model/README.md) | What changed, ten design principles, the tier-by-tier AI matrix, threat drivers, crosswalks, who is driving the debate, what is commodity in 2027 |
| [Reference Architecture](maturity-model/reference-architecture.md) | The planes and components (telemetry, content pipeline, correlation, context services, agent plane, validation, governance) with Elastic as the worked example |
| [Roadmap](maturity-model/roadmap.md) | Build order by tier, promotion gates and demotion triggers per use case, 90-day to 12-month plan |
| [Self-Assessment](maturity-model/self-assessment.md) | Score each DEBMM behavior and its current AI delegation level |

### Run it in production

| Folder | What it gives you |
|---|---|
| [Playbooks](playbooks/README.md) | Step-by-step production workflows: who does what, on which day, with which query, and what you should see when it worked. Deploying the precompute layer, the daily check, the weekly tuning loop, new detections, operating the triage agent, the KEV lane, log source onboarding, promotions and demotions, monthly and quarterly reviews |
| [Transforms](transforms/README.md) | The 19 Elastic transforms that build every baseline, history, and lookup the rules and the triage agent read (ES|QL cannot write an index), with run modes, health monitoring, and the nightly job |
| [Integration Map](transforms/integrations.md) | The Elastic integration, data stream, and fields behind every input: Okta and Entra ID sign-ins, Entity Analytics for Active Directory, Entra ID, and Okta, the ServiceNow CMDB, cloud audit, vulnerability scanners, and the `kibana.alert.*` fields used on alerts |

---

## What Changed Going Into 2027

The [2027 Research Review](docs/2027-research-review.md) carries the evidence. The short version:

- **Agentic operators changed the tempo, not the techniques.** Studies of 2026 intrusions show ordinary post-exploitation at machine cadence -- thousands of behavior alerts, millisecond API bursts, returns after two-week gaps. Existing behavior rules fire; correlation, triage, and containment speed are what fail.
- **The vulnpocalypse moved exploitation ahead of patching.** Time-to-exploit is negative and patch-diff exploit agents exist. Detection engineering needs a fast lane for compensating detections on unpatchable exposure.
- **Validation is the bottleneck.** AI made plausible rules, reports, and PoCs cheap. Review and test capacity, not generation, decides whether AI helps.
- **The AI SOC is a product category.** Natural-language query, triage prompts, alert grouping, and rule migration ship in every platform. The remaining work is evaluation, governance, grounding, and the deterministic context the agents consume.
- **The defender's AI stack is attack surface.** Malware drove local AI coding agents, agent configuration files were backdoored, and AI API keys were stolen. Agents need identities, scoped credentials, audit logs, and their own detection coverage.

---

## The Honest Boundary

Many things marketed as "AI for SOC" are SIEM correlation, SOAR automation, and data
engineering problems. This repository draws a hard line between what should be deterministic
and where AI adds value. Read these before the use cases:

- [Prerequisites](prerequisites/) -- six pillars that must exist before AI adds value
- [Where AI Fits (And Doesn't)](concepts/where-ai-fits-and-doesnt.md) -- the decision framework and the 2027 commodity list
- [Where AI Fails](concepts/where-ai-fails.md) -- the failure taxonomy and mitigations

---

## Prerequisites

> **If these are not in place, start here before looking at AI use cases.**

1. **[Data Foundations](prerequisites/01-data-foundations.md)** -- normalized schema, stable entity IDs, AI telemetry, latency SLO, cost tiering
2. **[Process Maturity](prerequisites/02-process-maturity.md)** -- detection-as-code, response autonomy policy, VulnOps interface, content signing
3. **[Human Element](prerequisites/03-human-element.md)** -- reviewer capacity, skills, junior development
4. **[Technology Stack](prerequisites/04-technology-stack.md)** -- the reference stack and what to buy versus build
5. **[Metrics and Feedback](prerequisites/05-metrics-and-feedback.md)** -- validation speed, FN triage, agent precision, over-containment
6. **[Agent Infrastructure](prerequisites/06-agent-infrastructure.md)** -- agent identity, approval gates, audit, eval gates, securing the defender AI stack

Use the [Readiness Checklist](prerequisites/readiness-checklist.md) for per-tier gates.

---

## Use Case Index

**20 use cases**, each with a Maturity Placement (DEBMM tier and AI delegation ceiling). The
December 2026 review consolidated 36 into 20; the [mapping table](use-cases/README.md#retired-and-merged-use-cases)
shows where every retired number went.

### Alert Analysis

| # | Use Case | What AI Actually Does | Tier | Ceiling |
|---|---|---|---|---|
| 01 | [Detection Portfolio Health and Drift](use-cases/alert-analysis/01-detection-performance-analytics.md) | Diagnoses silent, surging, and drifting rules; portfolio synthesis; burst guard for agentic sessions | 1 | A2 |
| 03 | [Disposition-Driven Rule Tuning](use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) | Tuning proposals from dispositions; A3 closed loop for a bounded exclusion class; agent-aware tuning | 2 | A3 bounded |

### Posture Assessment

| # | Use Case | What AI Actually Does | Tier | Ceiling |
|---|---|---|---|---|
| 06 | [Detection Coverage Confidence](use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) | Coverage at ATT&CK v18 Detection Strategy level; cross-domain complementarity; AI-stack axis | 2 | A2 |
| 28 | [Compliance Detection Mapping](use-cases/posture-assessment/28-compliance-detection-mapping.md) | Interprets controls, judges satisfaction with citations, maps agent-logging controls | 2 | A2 |

### AI-Assisted Triage

| # | Use Case | What AI Actually Does | Tier | Ceiling |
|---|---|---|---|---|
| 11 | [AI Triage and Investigation](use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) | Evidence-backed verdicts and read-only investigations over precomputed context; graded on trajectories | 2 | A3 investigate / A2 close |
| 12 | [Correlated Incident and Agentic Session Reconstruction](use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) | Reconstructs incidents and machine-speed sessions from deterministic correlation; graded for false merges | 3 | A2 |
| 33 | [Identity and Non-Human Identity Resolution](use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) | Adjudicates ambiguous identity links; owns the agent identity schema | 1 | A2 |
| 38 | [Reversibility-Gated Response Recommendation](use-cases/ai-assisted-triage/38-reversibility-gated-response.md) | Proposes containment; deterministic policy gates by reversibility, blast radius, corroboration | 4 | A2 / A3 pre-authorized |

### Rule Content Engineering

| # | Use Case | What AI Actually Does | Tier | Ceiling |
|---|---|---|---|---|
| 15 | [Investigation Guide Generation](use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) | Triage guides written as contracts for triage agents | 1 | A2 |
| 18 | [Detection Review Gate for AI-Era Content](use-cases/rule-content-engineering/18-rule-quality-assessment.md) | Semantic review, over-match checks, permutation testing, AI provenance | 1-2 | A2 |
| 19 | [Grounded Detection Authoring](use-cases/rule-content-engineering/19-detection-rule-generation.md) | Search-before-create against public and internal corpora; drafts end in a PR | 2-3 | A2 |
| 25 | [AI Agent, MCP, and Coding-Agent Activity Detection](use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) | Agent and MCP detection content; disambiguates sanctioned, hijacked, and attacker agents | 1 / 3 | A2 |
| 26 | [Continuous Detection Validation](use-cases/rule-content-engineering/26-continuous-detection-validation.md) | Catalog-restricted emulation per change, synthetic data, failure diagnosis | 2-3 | A3 isolated |
| 27 | [Log Source Onboarding and Field Drift](use-cases/rule-content-engineering/27-log-source-onboarding.md) | Parser and mapping drafts; parser-side drift diagnosis | 1 | A2 |
| 36 | [ATT&CK Detection Strategy Re-mapping](use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) | Rules to v18 Detection Strategies and Analytics | 1-2 | A2 |
| 37 | [Exposure-Window Compensating Detection](use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) | Expiring post-exploitation detections for unpatchable exposures, in hours | 3 | A2 |
| 39 | [LLM-in-the-Rule](use-cases/rule-content-engineering/39-llm-in-the-rule.md) | Gated model calls on pre-aggregated residuals inside detection logic | 3 | A3 in-engine |

### Strategic

| # | Use Case | What AI Actually Does | Tier | Ceiling |
|---|---|---|---|---|
| 20 | [SOC Agent Oversight and Autonomy Calibration](use-cases/strategic/20-analyst-workflow-optimization.md) | Agent decision audit, verdict drift, evidence-driven promotion and demotion | 3-4 | A1 |
| 22 | [Detection Program Maturity Assessment and Reporting](use-cases/strategic/22-detection-program-health-reporting.md) | Fills the self-assessment with cited evidence; scorecard and leadership report | 0-4 | A2 |
| 35 | [Threat-Informed Detection Backlog](use-cases/strategic/35-threat-landscape-to-detection-backlog.md) | Per-report, per-actor, and quarterly threat reading into a scored backlog | 1-2 | A2 |

---

## Correlation Framework

The [Correlation Rule Catalog](correlation-rules/correlation-rule-catalog.md) holds ES|QL
correlation rules in eight tiers: entity-centric, kill-chain, risk accumulation,
meta-correlation, domain-specific, novelty, and -- new for 2027 -- **agentic operator tempo**
(Tier 7) and **agent plane** (Tier 8). Design principles live in
[Alert Correlation Patterns](concepts/alert-correlation-patterns.md); supporting specs are
[Cross-Rule Deduplication](correlation-rules/cross-rule-deduplication.md) and the
[Identity Resolution Pattern](correlation-rules/identity-resolution-pattern.md). Every lookup
the rules join is built by a [transform](transforms/README.md) or loaded from a reviewed file.

---

## Foundational Concepts

| Concept | Description |
|---|---|
| [Where AI Fits (And Doesn't)](concepts/where-ai-fits-and-doesnt.md) | The honest-boundary decision framework and the 2027 commodity list |
| [Where AI Fails](concepts/where-ai-fails.md) | Failure taxonomy with per-use-case mitigations |
| [Agentic SOC Architecture](concepts/agentic-soc-architecture.md) | Agent design: reasoner/actuator split, policy layer, delegation levels, response autonomy |
| [Agentic Offense for Detection Engineers](concepts/agentic-offense-for-detection-engineers.md) | What agentic operators look like in telemetry, observed vs predicted, and where to detect them |
| [Adversarial AI Considerations](concepts/adversarial-ai-considerations.md) | Threat model for the defender's AI stack: prompt injection, tool poisoning, key theft, feedback poisoning |
| [Validation Harness](concepts/validation-harness.md) | Golden sets, trajectory grading, correlation golden sets, emulation run markers, regression gates |
| [Signal Quality and Detection Confidence Scoring](concepts/signal-quality-scoring.md) | Rule-level signal quality and technique-level detection confidence |
| [Entity Behavior Profile](concepts/entity-behavior-profile.md) | A deterministic per-entity profile that triage agents read in one tool call |
| [Domain-Aware Entity Framework](concepts/domain-aware-entity-framework.md) | Which field is "the user" or "the host" per domain, including Kubernetes, cloud, and AI agents |
| [Alert Correlation Patterns](concepts/alert-correlation-patterns.md) | Correlation design principles for machine-speed adversaries |

---

## Operations

| Document | Description |
|---|---|
| [Threat Priorities 2027](docs/threat-priorities-2027.md) | Ranked threats for 2027 with evidence, logs to own, and what to build |
| [2027 Research Review](docs/2027-research-review.md) | What moved September to December 2026, the evidence ledger, and what changed here |
| [Cost Models](docs/cost-models.md) | Token economics, data tiering, and ROI framing (prices dated; verify) |
| [Privacy and Data Handling](docs/privacy-and-data-handling.md) | What leaves your environment and how to control it |
| [Governance Mapping](docs/governance-mapping.md) | CISA agentic guidance, NIST Cyber AI Profile, AI overlays, EU AI Act status, audit artifacts per use case |
| [2026 H2 Research Review](docs/2026-h2-research-review.md) | Historical: the September 2026 review |

## Data Requirements

- [Alert Log Fields](data-requirements/alert-log-fields.md) -- alert fields used as AI input (ECS in the Elastic example)
- [Rule File Formats](data-requirements/rule-file-formats.md) -- rule formats and required metadata
- [Domain Entity Mapping](data-requirements/domain-entity-mapping.md) -- mapping observables to resolved entities

## Examples

Working prompts, golden sets, and eval scaffolding -- see the [Examples Index](examples/):
[UC-15](examples/uc-15-investigation-guides/) (recommended start), [UC-01](examples/uc-01-detection-performance/),
[UC-11](examples/uc-11-triage-verdicts/), and the [Entity Behavior Profile](examples/entity-behavior-profile/).

## References

- [Tools and Projects](references/tools-and-projects.md)
- [Vendor Landscape](references/vendor-landscape.md) (factual, no endorsements)
- [Reading List](references/reading-list.md)

---

## Out of Scope (Future Companion Repositories)

This repository is scoped to **AI for Detection Engineering**. Threat intelligence, threat
hunting, incident response, adversary emulation, and malware analysis each deserve their own
treatment. UC-35 (threat-informed backlog), UC-26 (validation), and UC-38 (response
recommendation) touch those domains only where they intersect with detection engineering.

---

## Who This Is For

- **Detection engineers** building or evaluating AI-assisted detection workflows
- **SOC managers** deciding where AI can realistically improve the program, and in what order
- **Security architects** designing platforms that host SOC agents safely
- **Detection-as-code and automation engineers** building the pipelines AI depends on

---

## Author

**Jay Tymchuk**

- GitHub: [InfoSecJay](https://github.com/InfoSecJay)
- LinkedIn: [jay-tymchuk](https://www.linkedin.com/in/jay-tymchuk/)

---

## License

This project is licensed under the [MIT License](LICENSE).
