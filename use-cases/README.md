# Use Case Index

This directory contains **36 documented use cases** for applying AI and machine learning to detection engineering and SOC operations. Each use case is a detailed write-up covering what AI actually does, what the SIEM/SOAR should already handle, required data inputs, architecture patterns, and implementation guidance.

## Categorization

Use cases are organized into five categories based on what they operate on and who they serve:

| Category | Focus | Primary Consumer |
|----------|-------|-----------------|
| **Alert Analysis** | Operating on alert log data to measure detection health | Detection engineers |
| **Posture Assessment** | Measuring detection capability against ATT&CK | Detection engineering leads, security leadership |
| **AI-Assisted Triage** | Augmenting analyst triage decisions with AI reasoning | SOC analysts, triage teams |
| **Rule Content Engineering** | Applying AI to detection rule content itself | Detection engineers, content authors |
| **Strategic** | Program-level intelligence and optimization | SOC managers, CISOs, detection engineering leads |

## The Honest Boundary: SIEM/SOAR vs. AI

Every use case in this repo draws an explicit line between what deterministic tooling should handle and where AI genuinely adds value. This is not a philosophical position — it is a practical one. Applying an LLM to a problem that a lookup table, aggregation query, or SOAR playbook can solve makes the system slower, more expensive, and less reliable.

Each use case document includes:

- **Prerequisites (What Your SIEM/SOAR Should Already Handle)** — the deterministic foundations that must be in place before AI is applied.
- **Where AI Adds Value** — the specific reasoning, synthesis, or generation task that deterministic tooling cannot perform.

If your SIEM is not parsing logs correctly, your SOAR is not enriching alerts, or your detection rules lack MITRE mappings, fix those problems first. They are data engineering and tooling problems, not AI problems. See [prerequisites/](../prerequisites/) for the five pillars of an AI-ready SOC.

---

## Status Tracking

All 36 use cases with current development status. Each use case follows the standard [TEMPLATE.md](TEMPLATE.md).

### Alert Analysis

| # | Name | Category | What AI Does | Complexity | Status |
|---|------|----------|-------------|-----------|--------|
| 01 | [Detection Performance Analytics](alert-analysis/01-detection-performance-analytics.md) | Alert Analysis | Synthesizes per-rule metrics into prioritized narratives; identifies cross-rule patterns invisible to individual dashboards | Medium | Draft |
| 02 | [Entity Cardinality Noise Analysis](alert-analysis/02-entity-cardinality-noise-analysis.md) | Alert Analysis | Interprets entity concentration patterns in detection context; clusters near-identical observables by semantic similarity | Medium | Draft |
| 03 | [Automated Rule Tuning Recommendations](alert-analysis/03-automated-rule-tuning-recommendations.md) | Alert Analysis | Generates contextual tuning proposals with safety assessment and residual signal analysis | Medium | Draft |
| 04 | [Detection Drift Monitoring](alert-analysis/04-detection-drift-monitoring.md) | Alert Analysis | Diagnoses likely root cause of rule silence or behavioral drift by cross-referencing data source dependencies | Medium | Draft |
| 05 | [Temporal Pattern Detection](alert-analysis/05-temporal-pattern-detection.md) | Alert Analysis | Identifies complex temporal patterns (business-cycle, shifting schedules) and explains their operational context | Low-Medium | Draft |
| 30 | [Self-Optimizing Closed-Loop Tuning](alert-analysis/30-self-optimizing-tuning.md) | Alert Analysis | Closes the loop on UC-03: analyst dispositions auto-generate, validate, deploy (via mandatory-review PR), and monitor tuning changes with rollback guardrails | Very High | Draft |

### Posture Assessment

| # | Name | Category | What AI Does | Complexity | Status |
|---|------|----------|-------------|-----------|--------|
| 06 | [MITRE ATT&CK Posture Scoring](posture-assessment/06-mitre-attack-posture-scoring.md) | Posture Assessment | Generates health narratives per technique; assesses observable diversity across rules; produces executive posture summaries | High | Draft |
| 07 | [Threat-Informed Gap Prioritization](posture-assessment/07-threat-informed-gap-prioritization.md) | Posture Assessment | Synthesizes CTI reports into structured technique lists; risk-ranks gaps by environmental relevance and attack chain position | Medium-High | Draft |
| 08 | [Kill Chain Completeness Analysis](posture-assessment/08-kill-chain-completeness-analysis.md) | Posture Assessment | Assesses operational meaningfulness of detection at each attack stage; identifies where attackers would evade the detection chain | Medium | Draft |
| 09 | [Cross-Domain Detection Coverage](posture-assessment/09-cross-domain-detection-coverage.md) | Posture Assessment | Evaluates quality and complementarity of cross-domain coverage; identifies where adding a detection domain would provide most value | Medium | Draft |
| 10 | [Executive Posture Reporting](posture-assessment/10-executive-posture-reporting.md) | Posture Assessment | Transforms technical posture scores into leadership-consumable narratives with trend analysis and investment recommendations | Medium | Draft |
| 28 | [Detection Coverage Mapping for Compliance](posture-assessment/28-compliance-detection-mapping.md) | Posture Assessment | Maps detection content to compliance control libraries (NIST 800-53/COSAiS, CSA AICM, ISO 27001, PCI DSS, EU AI Act); produces audit-ready evidence and cross-regime work prioritization | Medium-High | Draft |

### AI-Assisted Triage

| # | Name | Category | What AI Does | Complexity | Status |
|---|------|----------|-------------|-----------|--------|
| 11 | [LLM Triage Verdicts](ai-assisted-triage/11-llm-triage-verdicts.md) | AI-Assisted Triage | Weighs ambiguous signals from enriched alert context; produces structured verdicts with cited reasoning | High | Draft |
| 12 | [Alert Cluster Narrative Synthesis](ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) | AI-Assisted Triage | Generates coherent attack narratives from pre-correlated alert clusters; assesses malicious vs. benign behavior | Medium-High | Draft |
| 13 | [Natural Language Alert Query](ai-assisted-triage/13-natural-language-alert-query.md) | AI-Assisted Triage | Translates natural language questions to SIEM queries (text-to-KQL/ESQL); summarizes results in plain language | Medium | Draft |
| 14 | [Agentic Investigation Execution](ai-assisted-triage/14-agentic-investigation-execution.md) | AI-Assisted Triage | Executes dynamic investigations where next steps depend on findings; reasons about pivot decisions in real time | Very High | Draft |
| 32 | [Entity Behavior Profile for AI Triage](ai-assisted-triage/32-entity-behavior-profile.md) | AI-Assisted Triage | Reads a precomputed per-entity profile (risk, disposition-aware alert history, baseline deviation, reliability flags) in one tool call; reasons about deviation in context and honors the profile's own staleness flags | Medium-High | Draft |
| 33 | [Identity and Non-Human Identity Resolution](ai-assisted-triage/33-identity-nhi-resolution.md) | AI-Assisted Triage | Adjudicates the ambiguous band of probabilistic record linkage, maps new identity sources, classifies account type, normalizes AI-agent identities; never merges privileged accounts unassisted | High | Draft |

### Rule Content Engineering

| # | Name | Category | What AI Does | Complexity | Status |
|---|------|----------|-------------|-----------|--------|
| 15 | [LLM Investigation Guide Generation](rule-content-engineering/15-llm-investigation-guide-generation.md) | Rule Content Engineering | Generates structured triage guides by reasoning about detection logic, expected artifacts, and decision points | Medium | Draft |
| 16 | [Observable Artifact Extraction](rule-content-engineering/16-observable-artifact-extraction.md) | Rule Content Engineering | Extracts and classifies observables from complex query logic; assesses specificity of each indicator | Low-Medium | Draft |
| 17 | [Rule Comparison & Gap Analysis](rule-content-engineering/17-rule-comparison-and-gap-analysis.md) | Rule Content Engineering | Semantic comparison of rules across formats and query languages; analyzes rules against source threat reports | Medium | Draft |
| 18 | [Rule Quality Assessment](rule-content-engineering/18-rule-quality-assessment.md) | Rule Content Engineering | Assesses semantic quality, MITRE mapping accuracy, and evasion gaps in detection logic | Medium | Draft |
| 19 | [Detection Rule Generation](rule-content-engineering/19-detection-rule-generation.md) | Rule Content Engineering | Generates candidate detection rules from threat intel, CVE advisories, or ATT&CK technique descriptions | Medium-High | Draft |
| 23 | [Synthetic Detection Testing Data Generation](rule-content-engineering/23-synthetic-detection-testing-data.md) | Rule Content Engineering | Generates diverse, schema-compliant synthetic log events (TP, FP, evasion variants) for validating detection rule logic | Medium | Draft |
| 24 | [Cross-SIEM Rule Migration & Semantic Translation](rule-content-engineering/24-cross-siem-rule-migration.md) | Rule Content Engineering | Bulk migration of detection-rule corpus across SIEM platforms via semantic dedup against target's prebuilt library + intent-aware translation of the residual | High | Draft |
| 25 | [AI Agent & MCP Activity Detection](rule-content-engineering/25-ai-agent-mcp-detection.md) | Rule Content Engineering | Detection content for AI agents, MCP servers, A2A telemetry, agent-tool-call traces; OWASP Agentic Top 10 / MITRE ATLAS coverage; LLM-callout malware detection | High | Draft |
| 26 | [Continuous Detection Validation (Atomic Test CI)](rule-content-engineering/26-continuous-detection-validation.md) | Rule Content Engineering | AI-orchestrated execution of Atomic Red Team / Caldera / Stratus tests against rules with diagnosis of failure causes and evasion variant generation | High | Draft |
| 27 | [AI-Driven Log Source Onboarding & Parser Generation](rule-content-engineering/27-log-source-onboarding.md) | Rule Content Engineering | Generates ingest pipeline configs from vendor docs and samples; suggests schema mappings; monitors field-population drift; identifies rogue data sources | Medium-High | Draft |
| 31 | [Detection Content Provenance & Supply Chain Integrity](rule-content-engineering/31-detection-content-provenance.md) | Rule Content Engineering | Cryptographic signing, attribution chains, modification anomaly detection, AI-generation tracking, and audit-trail narration for the detection-content lifecycle | Medium-High | Draft |
| 34 | [Corpus-Grounded Detection Engineering via MCP](rule-content-engineering/34-corpus-grounded-detection-engineering.md) | Rule Content Engineering | Overlap verdicts against public and internal corpora, drafting in corpus conventions, validation interpretation; search-before-create loop ending in a draft PR over MCP and REST tool layers | Medium | Draft |
| 36 | [ATT&CK Detection Strategy and Analytic Re-mapping](rule-content-engineering/36-attack-detection-strategy-remapping.md) | Rule Content Engineering | Matches rules to Detection Strategy and Analytic objects, adjudicates the v19 tactic split, drafts uncovered Analytics; identifier validation and version maps stay deterministic | Medium | Draft |

### Strategic

| # | Name | Category | What AI Does | Complexity | Status |
|---|------|----------|-------------|-----------|--------|
| 20 | [Analyst Workflow Optimization](strategic/20-analyst-workflow-optimization.md) | Strategic | Identifies investigation patterns across analysts; finds guide gaps; surfaces automation candidates from workflow data | Medium | Draft |
| 21 | [Threat Intelligence Synthesis](strategic/21-threat-intelligence-synthesis.md) | Strategic | Extracts TTPs from natural-language reports; maps to ATT&CK; compares against posture; generates actionable gap briefs with work orders | Medium | Draft |
| 22 | [Detection Program Health Reporting](strategic/22-detection-program-health-reporting.md) | Strategic | Synthesizes all quantitative program metrics into narrative health reports for leadership with trend analysis and investment recommendations | Medium | Draft |
| 29 | [SIEM Cost & Data Tiering Optimization](strategic/29-siem-cost-data-tiering.md) | Strategic | Analyzes per-source cost vs. detection coverage value; recommends hot/warm/cold tier placement with detection-impact modeling; field-level filtering opportunities | Medium | Draft |
| 35 | [Threat Landscape to Detection Backlog](strategic/35-threat-landscape-to-detection-backlog.md) | Strategic | Reads the quarter's reports with citations, labels observed vs. predicted, drafts logs-to-own and what-to-build, argues a rubric-scored ranking and the quarterly diff; corpus and coverage joins deterministic | Medium | Draft |

---

## Template

All use cases follow the standard template: [TEMPLATE.md](TEMPLATE.md)

The template enforces the honest boundary between deterministic tooling and AI by requiring both a **Prerequisites** section (what the SIEM/SOAR handles) and a **Where AI Adds Value** section (what the LLM/ML component actually does). If a use case cannot clearly articulate the AI contribution separately from the deterministic foundation, it probably is not an AI use case.

---

## Prerequisites

Before working on any use case, ensure the foundational capabilities described in [prerequisites/](../prerequisites/) are in place:

1. **Data Foundations** — Parsed, normalized, enrichable alert data queryable at scale
2. **Process Maturity** — Codified investigation workflows, structured case management
3. **Human Element** — Leadership acceptance of probabilistic outcomes, redefined analyst roles
4. **Technology Stack** — Detection-as-code, API-driven tools, working SOAR automation
5. **Metrics & Feedback** — Baseline measurements, feedback loops, continuous tuning

Use cases in the **Alert Analysis** and **Posture Assessment** categories have the lightest prerequisites (primarily Pillars 1 and 4). **AI-Assisted Triage** use cases require all five pillars. **Strategic** use cases depend on outputs from multiple other use cases and require organizational maturity across all pillars.
