# Use Case Index

**20 use cases** for applying AI to detection engineering, each placed on the
[2027 maturity model](../maturity-model/README.md) (DEBMM tier plus an AI delegation ceiling).
The December 2026 review consolidated 36 use cases into 20: 19 were merged or retired and 3 were
added. The [mapping table](#retired-and-merged-use-cases) below says where every retired number
went. Numbers are never reused.

## The Honest Boundary

Every use case draws an explicit line between what deterministic tooling handles and where AI
adds value. Each document carries:

- **Prerequisites (What Your SIEM/SOAR Should Already Handle)** -- the deterministic foundation.
- **Where AI Adds Value** -- the reasoning, synthesis, or generation task deterministic tooling cannot perform.
- **Maturity Placement** -- DEBMM tier and behavior, AI delegation ceiling, promotion evidence, demotion trigger, and a commodity check (what platforms already ship).

If the AI contribution cannot be separated from the deterministic foundation, it is not a use
case here. If a platform ships the capability, the use case covers only what remains to build.
See [prerequisites/](../prerequisites/) for the six pillars and
[Where AI Fits (And Doesn't)](../concepts/where-ai-fits-and-doesnt.md) for the decision framework.

Delegation levels: **A1** Assist, **A2** Propose (human approves each artifact), **A3** Act within
guardrails (bounded, reversible, audited), **A4** Delegated (PREDICTED; investigation only).

---

## By DEBMM Tier

| Tier | Use cases |
|---|---|
| 0 Foundation | 22 (baseline assessment) |
| 1 Basic | 01, 15, 18, 27, 33, 35, 36 |
| 2 Intermediate | 03, 06, 11, 19, 26, 28 |
| 3 Advanced | 12, 20, 25, 37, 39 |
| 4 Expert | 38 (and 03 at A3, 20 for autonomy calibration) |

---

## By Category

### Alert Analysis

| # | Use Case | What AI Does | DEBMM tier | Ceiling |
|---|---|---|---|---|
| 01 | [Detection Portfolio Health and Drift](alert-analysis/01-detection-performance-analytics.md) | Diagnoses why rules went silent, surged, or drifted; synthesizes portfolio health across rules; burst guard routes agentic sessions to triage | 1 | A2 |
| 03 | [Disposition-Driven Rule Tuning](alert-analysis/03-automated-rule-tuning-recommendations.md) | Proposes tuning from dispositions with safety assessment; A3 closed loop for a bounded exclusion class; agent-aware tuning that never exempts risky behavior | 2 | A3 (bounded) |

### Posture Assessment

| # | Use Case | What AI Does | DEBMM tier | Ceiling |
|---|---|---|---|---|
| 06 | [Detection Coverage Confidence](posture-assessment/06-mitre-attack-posture-scoring.md) | Scores coverage at ATT&CK v18 Detection Strategy level, judges cross-domain complementarity, adds an AI-stack axis (ATLAS, OWASP Agentic Top 10) | 2 | A2 |
| 28 | [Compliance Detection Mapping](posture-assessment/28-compliance-detection-mapping.md) | Interprets control prose, judges satisfaction with citations, maps agent-logging controls to detection content | 2 | A2 |

### AI-Assisted Triage

| # | Use Case | What AI Does | DEBMM tier | Ceiling |
|---|---|---|---|---|
| 11 | [AI Triage and Investigation](ai-assisted-triage/11-llm-triage-verdicts.md) | Weighs ambiguous evidence into a verdict (A2) and runs read-only investigations (A3) over precomputed context; graded on trajectories | 2 | A3 investigate / A2 close |
| 12 | [Correlated Incident and Agentic Session Reconstruction](ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) | Reconstructs incidents and machine-speed sessions from deterministic correlation output; graded for false merges and over-splits | 3 | A2 |
| 33 | [Identity and Non-Human Identity Resolution](ai-assisted-triage/33-identity-nhi-resolution.md) | Adjudicates ambiguous identity links, classifies account type, owns the agent identity schema | 1 | A2 |
| 38 | [Reversibility-Gated Response Recommendation](ai-assisted-triage/38-reversibility-gated-response.md) | Proposes containment; a deterministic policy layer gates each action by reversibility, blast radius, and corroboration | 4 | A2 / A3 pre-authorized reversible |

### Rule Content Engineering

| # | Use Case | What AI Does | DEBMM tier | Ceiling |
|---|---|---|---|---|
| 15 | [Investigation Guide Generation](rule-content-engineering/15-llm-investigation-guide-generation.md) | Writes triage guides by reasoning about detection logic; the primary context for triage agents | 1 | A2 |
| 18 | [Detection Review Gate for AI-Era Content](rule-content-engineering/18-rule-quality-assessment.md) | Reviews human and AI-authored rules for semantic quality, over-match, ATT&CK accuracy, evasion; tracks AI provenance | 1-2 | A2 |
| 19 | [Grounded Detection Authoring](rule-content-engineering/19-detection-rule-generation.md) | Searches public and internal corpora before drafting, judges semantic overlap, drafts in house conventions, ends in a PR | 2-3 | A2 |
| 25 | [AI Agent, MCP, and Coding-Agent Activity Detection](rule-content-engineering/25-ai-agent-mcp-detection.md) | Detection content for agents and MCP; disambiguates sanctioned, hijacked, and attacker-operated agents | 1 telemetry / 3 coverage | A2 |
| 26 | [Continuous Detection Validation](rule-content-engineering/26-continuous-detection-validation.md) | Picks catalog tests per rule change, generates synthetic data where emulation cannot reach, diagnoses failures | 2-3 | A3 (isolated test execution) |
| 27 | [Log Source Onboarding and Field Drift](rule-content-engineering/27-log-source-onboarding.md) | Drafts parsers and mappings from vendor docs and samples; diagnoses parser-side field drift | 1 | A2 |
| 36 | [ATT&CK Detection Strategy Re-mapping](rule-content-engineering/36-attack-detection-strategy-remapping.md) | Matches rules to v18 Detection Strategies and Analytics; drafts uncovered Analytics | 1-2 | A2 |
| 37 | [Exposure-Window Compensating Detection](rule-content-engineering/37-exposure-window-compensating-detection.md) | Reads advisories and patch diffs for unpatchable exposures and drafts expiring post-exploitation detections in hours | 3 | A2 |
| 39 | [LLM-in-the-Rule: Gated Model Calls in Detection Logic](rule-content-engineering/39-llm-in-the-rule.md) | Labels pre-aggregated residuals inside the rule engine after deterministic filtering, under cost and latency gates | 3 | A3 (inside the rule engine) |

### Strategic

| # | Use Case | What AI Does | DEBMM tier | Ceiling |
|---|---|---|---|---|
| 20 | [SOC Agent Oversight and Autonomy Calibration](strategic/20-analyst-workflow-optimization.md) | Audits agent decisions, detects verdict drift, clusters AI-analyst disagreement, recommends delegation promotions and demotions | 3-4 | A1 |
| 22 | [Detection Program Maturity Assessment and Reporting](strategic/22-detection-program-health-reporting.md) | Fills the maturity self-assessment with cited evidence and writes the scorecard and leadership report | 0-4 | A2 |
| 35 | [Threat-Informed Detection Backlog](strategic/35-threat-landscape-to-detection-backlog.md) | Reads threat reporting per report, per actor, and quarterly; labels observed vs predicted; argues a rubric-scored backlog | 1-2 | A2 |

---

## Retired and Merged Use Cases

| Old # | Old title | Where it went | Why |
|---|---|---|---|
| 02 | Entity Cardinality Noise Analysis | [UC-03](alert-analysis/03-automated-rule-tuning-recommendations.md) | Analysis stage of tuning with no independent consumer |
| 04 | Detection Drift Monitoring | [UC-01](alert-analysis/01-detection-performance-analytics.md) (rule side), [UC-27](rule-content-engineering/27-log-source-onboarding.md) (parser side) | Duplicate silence analysis |
| 05 | Temporal Pattern Detection | [UC-01](alert-analysis/01-detection-performance-analytics.md) | Statistics, not AI; the LLM only explained the output |
| 07 | Threat-Informed Gap Prioritization | [UC-35](strategic/35-threat-landscape-to-detection-backlog.md) | Same CTI-to-gap-to-ranking pipeline |
| 08 | Kill Chain Completeness Analysis | [UC-35](strategic/35-threat-landscape-to-detection-backlog.md) (per-actor mode) | Depended on UC-06/07; narrative only |
| 09 | Cross-Domain Detection Coverage | [UC-06](posture-assessment/06-mitre-attack-posture-scoring.md) | Same complementarity assessment |
| 10 | Executive Posture Reporting | [UC-22](strategic/22-detection-program-health-reporting.md) | Self-declared subset |
| 13 | Natural Language Alert Query | Retired; guardrails moved to [UC-11](ai-assisted-triage/11-llm-triage-verdicts.md) | Productized by every platform |
| 14 | Agentic Investigation Execution | [UC-11](ai-assisted-triage/11-llm-triage-verdicts.md) (A3 mode) | Higher autonomy level of the same capability |
| 16 | Observable Artifact Extraction | [UC-18](rule-content-engineering/18-rule-quality-assessment.md) | Now deterministic output of corpus services |
| 17 | Rule Comparison and Gap Analysis | [UC-19](rule-content-engineering/19-detection-rule-generation.md) | A method consumed by authoring |
| 21 | Threat Intelligence Synthesis | [UC-35](strategic/35-threat-landscape-to-detection-backlog.md) (per-report mode) | Same pipeline |
| 23 | Synthetic Detection Testing Data | [UC-26](rule-content-engineering/26-continuous-detection-validation.md) | Same DEBMM behavior (internal validation) |
| 24 | Cross-SIEM Rule Migration | Retired; note in [UC-19](rule-content-engineering/19-detection-rule-generation.md) | Vendor commodity (for example, Elastic Automatic Migration) |
| 29 | SIEM Cost and Data Tiering | [Prerequisite 01](../prerequisites/01-data-foundations.md), [Cost Models](../docs/cost-models.md) | Deterministic; failed the honest boundary |
| 30 | Self-Optimizing Closed-Loop Tuning | [UC-03](alert-analysis/03-automated-rule-tuning-recommendations.md) (A3 mode) | An autonomy level of UC-03 |
| 31 | Detection Content Provenance | [UC-18](rule-content-engineering/18-rule-quality-assessment.md) (AI provenance), [Prerequisite 02](../prerequisites/02-process-maturity.md) (signing) | Deterministic core |
| 32 | Entity Behavior Profile | [Entity Behavior Profile concept](../concepts/entity-behavior-profile.md) | Deterministic; AI is its consumer (UC-11) |
| 34 | Corpus-Grounded Detection Engineering via MCP | [UC-19](rule-content-engineering/19-detection-rule-generation.md) | The tool layer of authoring |

---

## Dependencies at a Glance

- **Context first:** UC-15 guides, UC-33 identity, and the entity behavior profile feed UC-11 and UC-12.
- **One authoring loop:** UC-35 and UC-37 produce ideas, UC-19 drafts, UC-18 reviews, UC-26 validates, UC-36 maps, UC-06 scores.
- **One tuning loop:** UC-11 dispositions (human-confirmed only for A3) feed UC-03; UC-01 watches the result.
- **One response chain:** correlation Tiers 7-8 and UC-12 hand off to UC-38; UC-20 audits every agent in the chain.

See the [Roadmap](../maturity-model/roadmap.md) for the build order and promotion gates.
