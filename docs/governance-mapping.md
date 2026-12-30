# Governance Mapping for Detection Engineering

What a Detection Engineering team actually needs to do to satisfy the AI-governance asks they will receive from CISO, Privacy, Legal, Internal Audit, and (depending on jurisdiction) regulators. Scoped to detection engineering -- broader enterprise AI governance is the CISO/Privacy team's domain. This document tells you what to produce so you don't get blocked by a governance review.

Last refreshed 2026-12-30 for the [2027 maturity model](../maturity-model/README.md). Evidence labels follow the repository convention: OBSERVED, PREDICTED, VENDOR-CLAIM, PRACTITIONER-OPINION, STANDARD. Regulatory status changes faster than this page; every date below says when it was last checked.

The framework with the broadest applicability is NIST's AI Risk Management Framework (AI RMF 1.0). It is voluntary, vendor-neutral, and the most-cited reference for organizations operationalizing AI governance. Use it as the spine; map your local regulatory regime onto it. For the security-specific view, NIST IR 8596 (the Cyber AI Profile) and the CISA-led agentic AI guidance are the two 2026 documents most likely to be cited at you; both are mapped below.

---

## How Governance Scales With the Maturity Model

The maturity model scores every behavior on two axes: the DEBMM tier of the underlying practice and the AI delegation level (A0 Manual, A1 Assist, A2 Propose, A3 Act within guardrails, A4 Delegated). Governance rigor follows the delegation level, not the novelty of the model.

| Delegation level | Governance expected before production | Examples in this repo |
|---|---|---|
| A0-A1 | Charter, Data Handling Record, Change Log | UC-22 report drafting, UC-15 guide drafts reviewed before publication |
| A2 (human approves each artifact) | Full artifact set below; approval recorded per artifact | UC-19 rule PRs, UC-03 tuning diffs, UC-11 verdicts, UC-37 compensating detections |
| A3 (acts inside a bounded class) | Full artifact set plus the Autonomy and Agent Scope Record; harness evidence for the class; sampled human audit; tested rollback and kill switch | UC-03 narrow exclusion classes, UC-11 read-only investigation, UC-26 test execution in an isolated environment, UC-39 model calls on residuals inside the rule engine, UC-38 pre-authorized reversible containment |
| A4 (humans set policy, audit outcomes) | Not recommended for production changes in 2027 (PREDICTED); research only, for investigation and evidence collection | -- |

Promotion between levels and automatic demotion triggers are specified in the [Roadmap](../maturity-model/roadmap.md). The governance artifacts below are the evidence those gates consume.

---

## NIST AI RMF in One Page

NIST AI RMF organizes work into four functions:

| Function | What it Means | What DE Owns |
|---|---|---|
| **GOVERN** | Policies, roles, accountability | Use-case approval, delegation ceilings, error budgets, escalation |
| **MAP** | Context, scope, risk identification | Use case definition, data flow, threat model (including the AI stack itself) |
| **MEASURE** | Quantitative + qualitative assessment | Validation harness, trajectory grading, metrics, audit trail |
| **MANAGE** | Risk response, monitoring, change | Deployment gates, monitoring, rollback and demotion procedures |

Each AI use case in this repository should produce evidence of all four functions before going to production. The artifacts are concrete and finite -- not "write a 200-page risk assessment."

---

## Per-Use-Case Governance Artifact Set

For each AI use case in production, maintain seven artifacts. These satisfy the bulk of governance asks across NIST AI RMF, NIST IR 8596, the CISA agentic AI guidance, EU AI Act high-risk system requirements, ISO 42001 management-system requirements, and most internal-audit checklists.

### 1. Use Case Charter (MAP)

A one-page document covering:

- Use case ID and name
- Owner (named individual or team)
- Problem solved and intended benefit
- DEBMM tier and behavior the use case advances (from its Maturity Placement section)
- Current AI delegation level and the ceiling for 2027
- Decisions the AI makes or influences (this drives risk classification)
- Inputs (data categories, sources) -- including which inputs are untrusted content (log fields, CTI text, email bodies)
- Outputs (consumers, downstream actions)
- Out-of-scope items (what this use case does NOT do)
- Risk classification (low / medium / high blast radius)

Most of this is already in the use case markdown files -- pull it into a single charter format your governance team can review. The classification matters: high-blast-radius use cases ([UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) response recommendation, [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) verdict closure, [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) at A3, [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) model calls inside detection logic) need more rigor than low-blast-radius ones ([UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) portfolio narratives, [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) reports).

### 2. Data Handling Record (MAP, GOVERN)

Per use case, what data leaves your environment and why. See [privacy-and-data-handling.md](privacy-and-data-handling.md) for the full template. Required fields:

- Data categories sent
- Field allow-list
- Redaction transforms applied
- Vendor + region + retention (or "self-hosted")
- Legal basis for processing (where relevant: GDPR Art. 6, other national and state privacy law)

### 3. Validation Evidence (MEASURE)

Per use case, the most recent evaluation report from the [validation harness](../concepts/validation-harness.md):

- Golden set version + size
- Metrics achieved per category (accuracy, calibration, hallucination rate, false escalation, and for correlation use cases the false-merge rate)
- For agentic use cases: trajectory evidence -- the tool calls behind each verdict, and the share of answers given without the required tool evidence
- Comparison against documented gates
- Date of last run
- Outstanding regressions or known issues

This is not a one-time artifact. Refresh on every prompt, tool, or model change and at least quarterly.

### 4. Failure Mode Register (MAP, MANAGE)

The failure modes from [where-ai-fails.md](../concepts/where-ai-fails.md) and [adversarial-ai-considerations.md](../concepts/adversarial-ai-considerations.md) that apply to this use case, with the controls in place. Per-use-case mapping is already in `where-ai-fails.md` -- your job is to confirm controls are actually implemented and tested. For any use case that reads alert or log content, prompt injection through log fields belongs in the register.

### 5. Monitoring + Rollback Plan (MANAGE)

- Production metrics tracked (from `validation-harness.md` section Continuous Production Monitoring)
- Alert thresholds + on-call routing
- Demotion triggers (the conditions that drop the use case one delegation level automatically)
- Documented rollback procedure (how do you turn the use case off in <1 hour if needed)
- Last rollback test date

If you have not exercised the rollback at least once, you do not have a rollback procedure -- you have a hope.

### 6. Change Log (GOVERN, MANAGE)

A version-controlled record of every:

- Prompt or skill change (with diff + validation result)
- Model version change (with parallel-run results)
- Tool added to or removed from the agent's tool set
- Schema change to inputs (from upstream pipelines)
- Threshold, guardrail, or delegation-level change (promotions and demotions, with the evidence)

Keeping this in git alongside the use case is sufficient. Do not invent a separate document store.

### 7. Autonomy and Agent Scope Record (GOVERN, MANAGE) -- required at A3

New for 2027. Any use case that runs an agent with tools, or acts without per-artifact approval, records:

- The agent's own identity (not a shared analyst account), owner, credential scope, and expiry -- see [Prerequisite 06: Agent Infrastructure](../prerequisites/06-agent-infrastructure.md) and [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)
- The tool allow-list, split into read-only and write tools; write tools behind an approval gate enforced in the integration layer, not the prompt
- The bounded action class the agent may take on its own, with the reversibility rating of each action
- Where agent actions, tool calls, and parameters are logged, and who reviews the sample
- The kill switch and who may pull it

This is the artifact that answers the CISA guidance's asks on least privilege, logging of tool calls, and human approval for high-impact actions (mapped below).

---

## NIST AI RMF Mapping (Detailed)

For audits that require explicit NIST AI RMF traceability:

### GOVERN

| Subcategory | DE Evidence |
|---|---|
| GV-1.1 Legal/regulatory requirements understood | Charter section "Risk classification" + Data Handling Record "Legal basis" |
| GV-1.2 Trustworthy AI characteristics integrated | This repository's prerequisites + concept docs constitute the integration |
| GV-2.1 Roles, responsibilities documented | Use Case Charter "Owner"; SOC RACI; Autonomy and Agent Scope Record owner |
| GV-3.2 Workforce trained | Analyst and reviewer training records (from Pillar 3) |
| GV-4.1 Diverse perspectives in design | DE + analyst + IR + privacy review of charter before approval |
| GV-4.3 Periodic review | Quarterly governance review of artifact set |
| GV-6.1 AI lifecycle policies | The [Roadmap](../maturity-model/roadmap.md) defines promotion gates and demotion triggers |

### MAP

| Subcategory | DE Evidence |
|---|---|
| MP-1.1 Context established | Use Case Charter |
| MP-2.1 Categorization of AI system | Charter "Risk classification" and delegation level |
| MP-2.3 System scope, goals documented | Charter |
| MP-3.1 Benefits assessed | Charter "Intended benefit" + [cost-models.md](cost-models.md) ROI |
| MP-3.4 Risks identified | Failure Mode Register + Adversarial AI Considerations |
| MP-4.1 Impacts on individuals/groups | Privacy Data Handling Record |
| MP-5.1 Likelihood and impact of risks | Failure Mode Register with explicit ratings |

### MEASURE

| Subcategory | DE Evidence |
|---|---|
| MS-1.1 Approach to measurement identified | Validation Harness spec for the use case |
| MS-2.1 Test sets representative | Golden Set composition documented |
| MS-2.5 AI system valid and reliable | Validation Evidence (latest harness run) |
| MS-2.7 AI system secure and resilient | Adversarial AI controls implemented + tested; agent-plane detections in place ([UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)) |
| MS-2.8 AI system safe | Rollback procedure exercised |
| MS-2.9 AI system explainable | Cite-and-verify pattern + tool-call trace captured |
| MS-2.10 AI system privacy-enhanced | Data Handling Record + redaction transforms |
| MS-2.13 Effectiveness measured continuously | Production monitoring metrics; agent verdict drift ([UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md)) |
| MS-3.2 Risk tracking | Change log + production monitoring |
| MS-4.2 Measurement results integrated | Validation gates enforce results |

### MANAGE

| Subcategory | DE Evidence |
|---|---|
| MG-1.1 Risk responses documented | Failure Mode Register includes mitigation |
| MG-2.1 Resources allocated | Cost model + headcount allocation, including reviewer capacity |
| MG-2.2 Mechanisms to sustain value | Quarterly review cadence |
| MG-3.1 Risks treated, transferred, accepted | Risk-acceptance decisions in change log |
| MG-4.1 Post-deployment monitoring | Production monitoring metrics + alerts |
| MG-4.2 Continuous improvement | Override capture, feedback-loop hardening |
| MG-4.3 Regular incident response | Rollback procedure tested; demotion triggers exercised |

You do not need to map every subcategory. Focus on the ones your auditor or risk team asks about.

---

## NIST IR 8596 -- Cyber AI Profile

NIST IR 8596 applies the six CSF 2.0 functions to three focus areas: **Secure** (AI system components), **Defend** (AI-enabled cyber defense), and **Thwart** (AI-enabled attacks). Preliminary draft published 2025-12-16; comments closed 2026-01-30; the next stated step is an initial public draft, and none had been found as of 2026-12-30 (STANDARD, draft, [NIST](https://csrc.nist.gov/pubs/ir/8596/iprd)). Cite it as a lens, not as a final standard.

The three-area split is the cleanest government crosswalk for this repository:

| Focus area | What it covers here | Use cases and components |
|---|---|---|
| **Secure** -- protect the AI systems you run | The defender's own AI stack: triage agents, MCP servers, AI gateways, agent configuration files, API keys | [Prerequisite 06](../prerequisites/06-agent-infrastructure.md); [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md); [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) agent identity; Tier 8 agent-plane correlation; [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) AI-authorship provenance |
| **Defend** -- use AI in cyber defense | The AI layer at each DEBMM tier | UC-01, UC-03, UC-06, UC-11, UC-12, UC-15, UC-18, UC-19, UC-20, UC-22, UC-26, UC-27, UC-28, UC-35, UC-36, UC-38, UC-39 |
| **Thwart** -- counter AI-enabled attacks | Detection of agentic operators and AI-accelerated exploitation | Tier 7 agentic-tempo correlation; [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md); [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) agentic session reconstruction; [Agentic Offense for Detection Engineers](../concepts/agentic-offense-for-detection-engineers.md) |

Map each use case to one or more focus areas in its charter. Several use cases sit in two: UC-25 is Secure (it watches your own agents) and Thwart (it catches attacker-driven agents on your endpoints).

NIST also published a concept note on 2026-04-07 for an AI RMF Profile on Trustworthy AI in Critical Infrastructure (existing repo reference; check NIST for status). If your environment is in critical infrastructure scope, it may become an additional alignment target.

---

## CISA and Partners -- "Careful Adoption of Agentic AI Services"

Joint guidance led by CISA with international partners, published 2026-04-30 or 2026-05-01 (sources disagree) (STANDARD, government guidance, [Canadian Centre for Cyber Security copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai), page modified 2026-09-10; [CISA bulletin](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/41544ff); [CISA resource page](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services)). It names five risk categories -- privilege, design and configuration, behavioral, structural, accountability -- and makes recommendations that map directly onto this repository:

| Guidance ask | Where it lands here |
|---|---|
| Start with low-risk, non-sensitive tasks | The gating rule: delegation may not exceed what the DEBMM tier supports; A1-A2 first |
| Least privilege for agents | Autonomy and Agent Scope Record; [Prerequisite 06](../prerequisites/06-agent-infrastructure.md); read-only by default |
| Expand autonomy gradually | Promotion gates in the [Roadmap](../maturity-model/roadmap.md) |
| Stop and escalate when uncertain | Abstain paths in UC-11 and UC-38; confidence thresholds in UC-39 |
| Log actions, tool calls, memory use, inter-agent exchanges | Agent audit log (Prerequisite 06); Change Log; [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) telemetry |
| Monitor identity and privilege changes and goal drift | [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md); Tier 8 agent-plane correlation; [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) agent oversight |
| Human approval for high-impact or irreversible actions | Reversibility gating in [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md); A3 only for pre-authorized reversible actions |
| Hold log-deletion requests for human approval | Write tools that delete or suppress data (including suppression and exception writes) sit behind their own approval gate |

---

## NIST SP 800-53 AI Overlays (COSAiS, Reportedly Renamed COSIS)

The NIST project page for the SP 800-53 control overlays for AI says the project formerly called "Control Overlays for Securing AI Systems (COSAiS)" was renamed "SP 800-53 Control Overlays for Super Intelligence Systems (COSIS)" on 2026-10-20 following a 2026-09-29 executive order; that drafts NISTIR 8605 (methodology) and 8605A (predictive systems) were released 2026-12-11 with comments open to 2027-02-12; and that a volume on generative and agentic systems is planned for 2027, with "Controls for Securing Agentic Systems -- Single and Multi-Agent" as a listed use case (STANDARD, draft, [NIST CSRC](https://csrc.nist.gov/projects/cosais), fetched 2026-12-30). The rename and the executive order were seen on one NIST page fetch and could not be corroborated independently -- UNVERIFIED. Re-check the page before citing either name.

What matters for detection engineering: the agentic overlay -- the one that would govern SOC agents -- is not published, and is not expected before 2027. If your environment runs federal or federal-adjacent compliance (FedRAMP, FISMA, CMMC), these overlays will become the substrate for AI-system control assessments.

Action: track NIST publications. When the agentic overlay drafts publish, map them through [UC-28 (Compliance Detection Mapping)](../use-cases/posture-assessment/28-compliance-detection-mapping.md) into your existing 800-53 coverage.

---

## EU AI Act -- High-Risk Timing Uncertain

For organizations within scope of the EU AI Act:

- **Status of the deferral is not confirmed.** The Commission's Digital Omnibus on AI, proposed 2025-11-19, would defer stand-alone (Annex III) high-risk obligations from 2026-08-02 to 2027-12-02, and obligations for AI embedded in regulated products to 2028-08-02 (STANDARD, proposal, [Euronews](https://www.euronews.com/2025/11/19/european-commission-delays-full-implementation-of-ai-act-to-2027)). A 2026-06-30 law-firm update reported a provisional agreement that included the deferral and warned that the original dates apply if it was not formally adopted before 2026-08-02 ([DLA Piper](https://knowledge.dlapiper.com/dlapiperknowledge/globalemploymentlatestdevelopments/2026/The-Digital-AI-Omnibus-Proposed-deferral-of-high-risk-AI-obligations-under-the-AI-Act)). Formal adoption and Official Journal publication were not confirmed by 2026-12-30. Check EUR-Lex before planning against either date. Article 50 transparency duties (disclosure of AI interaction, marking of synthetic content) were not part of the deferral as reported.
- **What applies either way.** Article 15 (accuracy, robustness, cybersecurity) and Article 12 automatic logging are the obligations for high-risk systems; penalties were not reported as changed. A deferral buys time, not exemption.
- **Most SOC AI use cases are not high-risk** under Annex III categorization. Detection engineering AI is generally not "biometric identification," "education," "employment," or "essential services" use cases as defined. Impact on SOC teams is mainly indirect -- through vendor obligations and logging and transparency expectations (PREDICTED relevance).
- **Use cases approaching high-risk territory**:
  - **[UC-20 (SOC Agent Oversight and Autonomy Calibration)](../use-cases/strategic/20-analyst-workflow-optimization.md)** measures agents, not people. If its outputs are ever extended to evaluate individual analysts, it could implicate "employment, workers management" -- keep that out of scope, or handle it with HR and Legal involvement.
  - **[UC-25 (AI Agent, MCP, and Coding-Agent Activity Detection)](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)** intersects Article 12 logging when applied to monitor high-risk AI systems in your environment. Treat agent telemetry as a compliance artifact.
  - **[UC-03 (Disposition-Driven Rule Tuning)](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) at A3** and **[UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)** if their autonomous actions affect individuals (rare, but possible when containment or tuning touches user accounts).
- **AI agent logging requirements** are particularly sharp. Help Net Security (2026-04-16, existing repo reference, [helpnetsecurity.com](https://www.helpnetsecurity.com/2026/04/16/eu-ai-act-logging-requirements/)) described the logging mandate: structured, tamper-evident, retained for the period the high-risk AI is in service. Pair UC-25 telemetry with the AI-authorship provenance record in [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) and the signing controls in [Prerequisite 02](../prerequisites/02-process-maturity.md). Whatever the final date, the telemetry has to exist for the retention period before it.
- **General-purpose AI (GPAI) provider obligations** fall on the LLM vendor, not on you as a deployer. You inherit deployer obligations: transparency to users about AI involvement, human oversight, monitoring.
- **Documentation is the practical hammer**: the Use Case Charter + Data Handling Record + Validation Evidence cover most deployer documentation expectations.

If you are not in EU AI Act scope, you still benefit from these documentation patterns -- most other emerging AI regulations and voluntary frameworks ask for similar evidence.

---

## CSA AI Controls Matrix (AICM)

2026 CSO Award winner (2026-03-10, existing repo reference). Foundation for the upcoming **STAR for AI** certification. CSA also announced the **CSAI Foundation** (2026-03-23) for "Securing the Agentic Control Plane."

For detection engineering specifically, AICM controls map cleanly to:

- Model-signing verification events -> rule signing in [Prerequisite 02](../prerequisites/02-process-maturity.md) (parallel pattern) and AI-authorship provenance in [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md)
- Training-data lineage events -> not directly DE; flag for AI/ML platform team
- Agent activity audit -> [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) and the agent audit log in [Prerequisite 06](../prerequisites/06-agent-infrastructure.md)
- Pipeline integrity -> covers ingest pipelines, applies to [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)

If your organization is in CSA STAR scope or pursuing STAR for AI, AICM mapping is now table-stakes evidence.

---

## Guidance That Arrived in 2026

None of these are binding on a detection team by itself, but each is the kind of document an audit or a regulator will cite. Dates are as recorded in the source or in the [reading list](../references/reading-list.md); verify before citing externally.

| Item | Date | What it asks | Where it lands here |
|---|---|---|---|
| CISA and partners, "Careful Adoption of Agentic AI Services" ([Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)) | 2026-04-30 / 05-01 | Low-risk first, least privilege, gradual autonomy, log tool calls, human approval for irreversible actions | Section above; Autonomy and Agent Scope Record; UC-25, UC-38 |
| US Executive Order on AI innovation and security (existing repo reference) | 2026-06-02 | AI Cybersecurity Clearinghouse for AI-assisted vulnerability scanning and patch coordination; CISA to expand AI-enabled defensive tooling | Relevant if you integrate AI-assisted vulnerability triage; [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) |
| Five Eyes joint statement ([CISA](https://www.cisa.gov/news-events/news/five-eyes-cyber-security-agencies-statement)) | 2026-06-22 | AI compresses the offense and defense timeline to "months, not years"; deploy AI for earlier detection and faster response | Executive framing for the program ([UC-22](../use-cases/strategic/22-detection-program-health-reporting.md)) |
| EU DORA supervisors (EBA, ESMA, EIOPA) frontier AI statement ([summary](https://doragrc.com/blog/esas-frontier-ai-statement-dora-2026)) | 2026-07-31 | Inventory AI assets; continuous vulnerability detection; strengthen SOCs and red teams with AI tools; extend third-party terms to AI vendors | Entities under DORA: the artifact set above is the evidence; UC-28 for the control mapping |
| OWASP Top 10 for LLM Applications 2026 ([OWASP](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)) | 2026-08-03 | Reordered on incident evidence; Excessive Agency rose to third | Failure Mode Register categories |
| OWASP Agent Control Standard v0.1 preview ([OWASP](https://genai.owasp.org/resource/agent-control-standard-acs/)) | 2026-09-01 | Runtime governance for agents with middleware hooks, declarative policy, and an Agent Bill of Materials | UC-25 telemetry; UC-18 provenance; the AIBOM note below |
| NIST SP 800-53 AI overlay drafts NISTIR 8605 / 8605A ([NIST](https://csrc.nist.gov/projects/cosais)) | 2026-12-11 (comments to 2027-02-12) | Overlay methodology and predictive-systems controls; agentic volume planned for 2027 | Section above; UC-28 once the agentic volume publishes |

Earlier anchors still in force: OWASP Top 10 for Agentic Applications (STANDARD, 2025-12-09, [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)) as the threat-model input at Tier 0, and NIST IR 8596 above.

---

## ISO/IEC 42001 -- When It Applies

ISO 42001 is the AI management system standard (analogous to ISO 27001 for information security). If your organization is pursuing certification:

- DE owns the operational evidence; the certification effort is led by your management-systems team
- Your contribution: the artifact set above, kept current
- Pay attention to ISO 42001 Annex A controls A.6 (AI system lifecycle), A.7 (data for AI), A.9 (information for interested parties) -- the artifacts above cover the bulk

If certification is not on the roadmap, do not adopt ISO 42001 voluntarily for DE alone -- it's a heavy framework for a single team.

---

## Practical Workflow

A workable cadence:

| Cadence | Action |
|---|---|
| Per new use case | Produce Charter, Data Handling Record, Failure Mode Register, Monitoring Plan before pilot |
| Per pilot exit | Produce initial Validation Evidence; review artifact set with Privacy + Security |
| Per delegation promotion | Produce the harness evidence the Roadmap gate requires; for A3, the Autonomy and Agent Scope Record |
| Per production change | Update Validation Evidence + Change Log; re-run regression gates |
| Monthly | Review production monitoring metrics and the sampled audit of autonomous actions; update Change Log |
| Quarterly | Refresh Validation Evidence; review Failure Mode Register against incidents; exercise rollback and the kill switch |
| Annually | Full artifact-set review with Internal Audit |

This is real work but it is bounded. A team running 8 use cases in production can manage the artifact set with roughly 0.2 FTE of effort (planning estimate); add more for each use case running at A3, where the sampled audit is recurring work.

---

## What This Document Does Not Cover

- **Model card and system card publication** -- relevant if you build foundation models; not for SOC use cases consuming them
- **Algorithmic impact assessment** -- relevant in some public-sector regimes; covered by the Use Case Charter pattern with minor extensions
- **AI Bill of Materials (AIBOM)** -- emerging concept; OWASP's Agent Control Standard preview (2026-09) defines an Agent Bill of Materials, and NSA's March 2026 supply-chain guidance calls for an AI SBOM (existing repo references); track, and reuse the AI-authorship provenance record from [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) plus the agent inventory from [Prerequisite 06](../prerequisites/06-agent-infrastructure.md) as the SOC-side equivalent, but no separate artifact is recommended yet
- **Watermarking/provenance of generated media** -- relevant for content-generation use cases; not for triage/posture/correlation

If your governance team asks for one of these by name, route to the broader enterprise AI governance program rather than building it inside DE.

---

## Common Mistakes

1. **Building governance artifacts as a one-time exercise** -- they decay quickly; bake refresh into the cadence
2. **Producing artifacts only when asked by audit** -- at that point you're behind; produce them as part of normal use case development
3. **Treating AI governance as separate from existing change management** -- it isn't; reuse your existing change-control process and add AI-specific evidence
4. **Skipping rollback testing** -- every governance framework expects you can turn the system off; few teams have actually exercised it
5. **Letting validation evidence go stale** -- quarterly refresh is the floor, not the ceiling
6. **Governing the model but not the agent** -- the risk sits in the tools and credentials an agent holds, not in the model name; scope and log the tools
7. **Citing draft standards as final** -- NIST IR 8596 is a preliminary draft, the 800-53 agentic overlay is unpublished, and the EU AI Act deferral is unconfirmed as of 2026-12-30
