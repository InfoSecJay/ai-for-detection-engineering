# Self-Assessment: Scoring Your Program Against the 2027 Maturity Model

A scoring sheet for the [2027 Maturity Model](README.md). It scores every DEBMM behavior on the five
DEBMM levels, records the current and target AI delegation level (A0-A4) per behavior, scores the five
cross-cutting dimensions, and runs the gating-rule check. The completed sheet is the input to
[UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) and the starting point of the
[Roadmap](roadmap.md).

Status: 2027 edition. Written 2026-12-30. DEBMM tiers, behaviors, and the five assessment levels are
Elastic's (STANDARD-style vendor framework, 2024-09-06,
[elastic.co](https://www.elastic.co/security-labs/elastic-releases-debmm)); DEBMM's own per-behavior
criteria remain authoritative where this sheet is silent. The AI-age evidence columns, delegation
scale, dimensions, and gating checks are this repository's extension.

---

## How to run it

- **Who.** The detection engineering lead scores; a second reviewer (SOC lead or an engineer from
  another team) challenges every score above Repeatable. Self-scoring alone inflates by about one
  tier.
- **Evidence or it did not happen.** Every score links to an artifact: a CI run, a dashboard, a golden
  set result, a policy document, a log query. A score without a link is recorded as Initial.
- **Cadence.** Quarterly, and after any event that triggers a program-level demotion
  ([Roadmap, section 4.3](roadmap.md#43-program-level-demotion-triggers)).
- **Time.** Two to four hours for a medium SOC once the evidence links exist; the first run takes
  longer because finding the evidence is itself a finding.
- **AI's role.** The scoring is deterministic and human. AI may draft the narrative in UC-22 (A2); it
  never assigns the scores it will later be judged by.

---

## Scales

### Behavior maturity (DEBMM levels)

| Score | Level | General meaning, applied to each behavior |
|---|---|---|
| 1 | Initial | Ad hoc, person-dependent, undocumented. Happens when someone remembers |
| 2 | Repeatable | Done regularly by a known person or team; partly documented; results not measured |
| 3 | Defined | Documented process, owner, and artifacts in version control; outputs reviewable |
| 4 | Managed | Measured against targets; metrics drive changes; exceptions tracked |
| 5 | Optimized | Continuously improved from measured outcomes; automation with evidence; externally validated where it applies |

### AI delegation (per behavior)

| Level | Name | Meaning |
|---|---|---|
| A0 | Manual | No AI |
| A1 | Assist | AI explains, summarizes, drafts; human decides and acts |
| A2 | Propose | AI produces a concrete artifact; a human approves each one before it takes effect |
| A3 | Act within guardrails | AI acts on bounded, reversible, test-covered classes; sampled audit; automatic rollback; kill switch |
| A4 | Delegated | Humans set policy and audit outcomes. PREDICTED for 2027; only for investigation and evidence collection |

Record **current** (what actually happens today, including unsanctioned use you know of) and
**target** (end of 2027). Current is often higher than people admit: an analyst pasting alerts into
a chat tool and acting on the answer is A1 in practice, with none of the governance.

---

## Part A -- DEBMM behavior scoring sheet

Fill the last three columns. "2027 ceiling" is the highest delegation the
[maturity model](README.md#4-the-matrix-ai-layer-per-tier) recommends for that behavior; the gating
check in Part C may lower it further for your program.

### Tier 0 -- Foundation

| # | Behavior | AI-age evidence for Defined (3) or better | 2027 ceiling | Use cases | Maturity (1-5) | Current A | Target A |
|---|---|---|---|---|---|---|---|
| 0.1 | Structured approach to rule development and management | Rules in a repository with schema validation and parse check in CI; required metadata includes provenance and an AI-assisted flag; review gate applies equally to AI-authored content | A1 | [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) | | | |
| 0.2 | Creation and maintenance of detection rules | Behavior-first content; each idea labelled alert, building block, or hunt; AI drafts only enter through pull requests | A1 | [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) (A1 at this tier) | | | |
| 0.3 | Roadmap documented or planned | Written roadmap that names which behaviors may be AI-delegated, at what level, and by when | A1 | [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md), [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md) | | | |
| 0.4 | Threat modeling performed | Threat model covers agentic operators and machine tempo, exposure windows, and the defender's own AI stack (OWASP Top 10 for Agentic Applications, MITRE ATLAS); AI use and data-handling policy published; sanctioned tool and MCP inventory | A1 | [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) | | | |

### Tier 1 -- Basic

| # | Behavior | AI-age evidence for Defined (3) or better | 2027 ceiling | Use cases | Maturity (1-5) | Current A | Target A |
|---|---|---|---|---|---|---|---|
| 1.1 | Creating a baseline | Per-rule volume, TP and FP rate, time to triage; dispositions record who closed (human or agent identity) | A2 | [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) | | | |
| 1.2 | Managing and maintaining rulesets | Rule health and drift monitored; ATT&CK tags and Detection Strategy mapping current; every rule has an investigation guide readable by humans and agents | A2 | [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md), [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) | | | |
| 1.3 | Improving and maintaining telemetry quality | Field-population monitoring with alerting; identity resolution with `identity_class`; process ancestry with command lines; cloud, edge, CI/CD, and AI-agent telemetry ingested; event-to-searchable latency measured | A2 | [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md), [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md), [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) | | | |
| 1.4 | Reviewing threat landscape changes | Quarterly backlog with observed and predicted labels and sources; exposure disclosures reach detection engineering | A2 | [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md) | | | |
| 1.5 | Driving the feature with product owners | Telemetry and platform gaps (for example, missing agent hooks or file-read events) raised as tracked requests with the detection they block | A1 | [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md), [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) | | | |
| 1.6 | End-to-end release testing and validation | Every rule change passes parse and fixture tests; AI-authored content runs the same gate plus provenance tagging; eval runs for AI use cases are part of release | A2 | [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) | | | |

### Tier 2 -- Intermediate

| # | Behavior | AI-age evidence for Defined (3) or better | 2027 ceiling | Use cases | Maturity (1-5) | Current A | Target A |
|---|---|---|---|---|---|---|---|
| 2.1 | Continuously tuning and reducing false positives | Tuning from structured dispositions with documented FP reduction and an FN budget per change; agent-aware tuning (known-good agent signatures, never exemption by parent) | A3 for bounded exclusion classes | [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) | | | |
| 2.2 | Understanding and documenting gaps | Coverage scored at Detection Strategy level with validated-test weighting; AI-stack coverage axis; compliance view for the primary framework | A2 | [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md), [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) | | | |
| 2.3 | Testing and validation (internal) | Per-PR emulation with run markers from a pinned catalog; golden set per AI use case including false escalation; correlation rules read all alert statuses | A3 for test execution in an isolated environment | [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) | | | |

### Tier 3 -- Advanced

| # | Behavior | AI-age evidence for Defined (3) or better | 2027 ceiling | Use cases | Maturity (1-5) | Current A | Target A |
|---|---|---|---|---|---|---|---|
| 3.1 | Triaging false negatives | FN triage after every incident and purple-team exercise, closing into backlog items; long-gap returns and agentic sessions included in the correlation golden set | A2 | [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) | | | |
| 3.2 | External validation | Independent red or purple team exercises, including at least one emulating machine-tempo operation; AI-generated detections validated by someone other than their author | A2 | [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) | | | |
| 3.3 | Advanced TTP coverage | Tier 7 agentic tempo and Tier 8 agent-plane correlation; compensating detections for unpatchable exposure within hours; coverage of the program's own agents | A2 | [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md), [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md), [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) | | | |

### Tier 4 -- Expert

| # | Behavior | AI-age evidence for Defined (3) or better | 2027 ceiling | Use cases | Maturity (1-5) | Current A | Target A |
|---|---|---|---|---|---|---|---|
| 4.1 | Hunting in telemetry and internal data | Hypothesis-driven hunts with outcomes logged; hunting data queryable by agents through governed read-only tools | A3 for investigation; A4 for evidence collection only (PREDICTED) | [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) (investigation mode), [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) | | | |
| 4.2 | Continuous improvement and potential enhancements | Promotion and demotion decisions logged with evidence; oversight analytics on agent verdicts; quarterly re-assessment changes the roadmap | A2 | [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md), [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md), [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) at A3 | | | |

### Operational AI capabilities (scored alongside, not DEBMM behaviors)

DEBMM scores the detection engineering practice; it does not name triage, reconstruction, or response
as behaviors. The model places these capabilities on a tier, so score them here with the tier as
their prerequisite.

| # | Capability | Placed at tier | 2027 ceiling | Use case | Maturity (1-5) | Current A | Target A |
|---|---|---|---|---|---|---|---|
| X.1 | Triage and investigation | 2 | A3 read-only investigation; A2 verdict closure | [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) | | | |
| X.2 | Incident and agentic session reconstruction | 3 | A2 | [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) | | | |
| X.3 | Model calls inside detection logic | 3 | A3 inside the rule engine on residuals | [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) | | | |
| X.4 | Response recommendation and pre-authorized containment | 4 | A2; A3 only for pre-authorized reversible actions | [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) | | | |
| X.5 | Agent oversight and autonomy calibration | 3-4 | A1 | [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) | | | |

---

## Part B -- Cross-cutting dimensions

The five dimensions from the [maturity model](README.md#5-cross-cutting-dimensions), each scored 1-5.
Pick the highest row whose description is fully true.

### B.1 Governance

| Score | Anchor |
|---|---|
| 1 | No AI policy; tools used individually without sanction |
| 2 | AI use and data-handling policy published; sanctioned tool list exists |
| 3 | Per-use-case owners; approval gates enforced in the integration layer, not the prompt; delegation register lists every AI use case and its level |
| 4 | Promotion and demotion decisions logged with evidence; error budget signed by the accountable executive |
| 5 | Independent audit of agent decisions; governance mapped to external frameworks ([Governance Mapping](../docs/governance-mapping.md)) and reviewed on a schedule |

### B.2 Evaluation

| Score | Anchor |
|---|---|
| 1 | AI output judged by impression |
| 2 | Plan for golden sets; spot checks on AI output |
| 3 | Golden set per AI use case with `must_cite` and `must_not_invent`; regression gate on model and prompt changes; false escalation measured alongside misses |
| 4 | Trajectory grading with caps on answers lacking tool evidence; correlation golden set graded on merge and over-split |
| 5 | Drift monitoring of agent verdicts in production; per-capability model selection from continuous benchmarking |

Spec: [Validation Harness](../concepts/validation-harness.md).

### B.3 Security of the AI stack

| Score | Anchor |
|---|---|
| 1 | Agents, MCP servers, and model API keys not inventoried |
| 2 | Inventory of agents, MCP servers, AI gateways, agent configuration files, and keys |
| 3 | One scoped identity per agent with owner and expiry; read-only default; alert and log content treated as untrusted input |
| 4 | Agent-plane detections (correlation Tier 8, UC-25) live, including on the program's own agents; kill switch tested |
| 5 | Self-hosted analysis model available for incident response; agent configuration and skills reviewed and pinned as code |

Requirements: [Pillar 06 Agent Infrastructure](../prerequisites/06-agent-infrastructure.md).

### B.4 People

| Score | Anchor |
|---|---|
| 1 | No training on AI output; accountability for AI-influenced decisions undefined |
| 2 | Analysts trained to review rather than accept AI output |
| 3 | RACI names who is accountable when an agent is wrong; reviewer capacity planned against AI output volume |
| 4 | Junior development path that is not review-only; detection engineers trained on agent supervision and trajectory review |
| 5 | Engineering capacity grows with automation; roles and handoffs revised from measured outcomes |

See [Pillar 03](../prerequisites/03-human-element.md).

### B.5 Telemetry

| Score | Anchor |
|---|---|
| 1 | Core sources parsed; entity fields inconsistent |
| 2 | Process ancestry and command lines; cloud audit; identity provider logs; field population monitored on top sources |
| 3 | Agent-descendant flag; AI provider audit and gateway logs; field-population monitoring on all detection sources; 30-day retention for accumulation on cloud and identity |
| 4 | Agent session hooks with silent-host alerting; MCP tool-call baselines; event-to-searchable latency measured per source |
| 5 | Latency SLOs from event to alert met and published per correlation family ([Reference Architecture, section 7](reference-architecture.md#7-latency-slos)) |

---

## Part C -- Gating-rule check

The model's gating rule: the AI delegation level of a behavior may not exceed what the underlying
DEBMM behavior supports, and any action that changes production is capped by its reversibility. This
part makes that checkable. Run every check against **current** delegation (to find violations) and
against **target** (to find plans that cannot work).

| Check | Rule | If violated |
|---|---|---|
| G1 Behavior maturity | Maximum delegation by the behavior's own maturity: Initial = A0; Repeatable = A1; Defined = A2; Managed = A3; Optimized = A3 (A4 only for investigation and evidence collection) | Demote to the allowed level, or raise the behavior's maturity first |
| G2 2027 ceiling | Delegation may not exceed the behavior's 2027 ceiling in Part A | Demote; the ceiling is not negotiable in 2027 |
| G3 Tier below | A2 on a Tier N behavior requires every Tier N-1 behavior at Repeatable or better; A3 requires every Tier N-1 behavior at Defined or better | Demote, and put the weak lower-tier behavior at the top of the roadmap |
| G4 Dimension floors | Governance below 2: nothing above A1. Evaluation below 3: nothing at A3. Security of the AI stack below 3: no agent holds write tools. Telemetry below 2: no AI triage beyond A1 | Demote all affected use cases |
| G5 Reversibility | Any production-changing action that is irreversible, touches a critical asset or privileged identity, or blinds detection (rule disable, suppression write, log deletion) is capped at A2 regardless of G1-G4 | Move the action behind human approval in the policy layer |
| G6 Evidence | Every A2 and A3 entry has a promotion record with harness evidence in the delegation register ([Roadmap, section 4.1](roadmap.md#41-the-promotion-protocol)) | Treat as one level lower until evidence exists |

The allowed level for a behavior is the minimum across G1 to G5. A violation is any current level
above the allowed level.

**Program tier.** The highest tier T for which every behavior in tiers 0 through T scores Defined (3)
or better. If a Tier 0 behavior is below Defined, the program is "pre-Tier 0". **Foundation gap.**
The lowest tier containing any behavior below Defined; this is the
[Roadmap](roadmap.md#2-build-order-by-tier) stage to work on first.

---

## Part D -- Worked example (fictional)

The environment: a medium SOC with 18 people, 3 detection engineers, about 1,200 rules, Elastic as
the SIEM, and a generic EDR. Last year it bought a platform triage agent and turned on auto-closure
for low-severity alerts. Scores below are fictional.

### Behavior scores

| # | Behavior | Maturity | Current A | Target A | Allowed now | Note |
|---|---|---|---|---|---|---|
| 0.1 | Structured rule development | 4 | A1 | A1 | A1 (ceiling) | Rules in Git, CI validation |
| 0.2 | Rule creation and maintenance | 3 | A1 | A1 | A1 | |
| 0.3 | Roadmap | 2 | A0 | A1 | A1 | Roadmap exists, no AI delegation plan |
| 0.4 | Threat modeling | 2 | A0 | A1 | A1 | AI stack missing from the threat model |
| 1.1 | Baseline | 3 | A1 | A2 | A2 | Dispositions lack "closed by" |
| 1.2 | Ruleset maintenance | 3 | A2 | A2 | A2 | Guides for top 300 rules only |
| 1.3 | Telemetry quality | 2 | A1 | A2 | A1 | No identity resolution; agent telemetry absent |
| 1.4 | Threat landscape review | 3 | A2 | A2 | A2 | |
| 1.5 | Product owners | 2 | A0 | A1 | A1 | |
| 1.6 | Release testing | 3 | A1 | A2 | A2 | |
| 2.1 | FP tuning | 3 | A2 | A3 | A2 | |
| 2.2 | Gap documentation | 2 | A1 | A2 | A1 | |
| 2.3 | Internal validation | 2 | A0 | A3 | A1 | Parse checks only; no emulation |
| 3.1 | FN triage | 1 | A0 | A2 | A0 | |
| 3.2 | External validation | 2 | A0 | A1 | A1 | Annual pen test, no purple team |
| 3.3 | Advanced TTP coverage | 1 | A0 | A2 | A0 | No tempo or agent-plane correlation |
| 4.1 | Hunting | 2 | A1 | A3 | A1 | |
| 4.2 | Continuous improvement | 2 | A1 | A2 | A1 | |
| X.1 | Triage and investigation (placed at Tier 2) | 2 | **A3** (auto-close) | A3 read-only, A2 closure | A1 | See violations |

### Dimension scores

| Dimension | Score | Why |
|---|---|---|
| Governance | 2 | Policy published; no delegation register |
| Evaluation | 1 | Vendor accuracy claims only; no golden set |
| Security of the AI stack | 2 | Agents inventoried; triage agent shares a broad service account with write access |
| People | 2 | Analysts briefed, no RACI for agent errors |
| Telemetry | 2 | Process ancestry and cloud audit present; no agent-descendant flag; 7-day hot retention on cloud audit |

### Gating result

| Finding | Checks failed | Action |
|---|---|---|
| Triage auto-closure at A3 | G1 (maturity 2 allows A1); G2 (closure ceiling is A2); G3 (A3 on a Tier 2 capability needs every Tier 1 behavior at Defined; 1.3 and 1.5 are at Repeatable); G4 (Evaluation 1 bars A3); G6 (no promotion record) | Turn off auto-closure now; run the agent in shadow at A1; build a golden set |
| Triage agent holds write tools | G4 (Security of the AI stack 2 bars write tools) | Issue a dedicated read-only identity; move case and status writes behind approval |
| Ruleset maintenance at A2 | Passes G1-G5; G6 has no promotion record | Record the evidence (guide acceptance rate) or treat as A1 |
| Correlation starvation risk | Not a gating check, but the auto-closure removed alerts from correlation input | Change correlation to read all statuses before any agent closes alerts again |
| Target A3 for internal validation (2.3) | G1 on target: maturity 2 must reach Managed first | Re-plan: A2 by mid-2027, A3 only after emulation is measured |

**Program tier:** pre-Tier 0 (behaviors 0.3 and 0.4 are below Defined, even though 0.1 is
Managed). **Foundation gap:** Tier 0 (0.3, 0.4), followed by Tier 1 (1.3, 1.5). **Roadmap start:** Stage 0
exit gate (roadmap with delegation plan, AI stack in the threat model), then Stage 1 telemetry and
identity work, while the triage agent is demoted to shadow. The headline for leadership: the program
bought Tier 2-3 automation on a Tier 0-1 foundation, and the first quarter of 2027 is about fixing
that, not adding more AI.

---

## Part E -- How UC-22 consumes the sheet

[UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) turns the sheet into the
quarterly program report. The split follows the repository's honest boundary.

**Deterministic (no AI):** loading the scores, computing allowed levels, violations, program tier,
foundation gap, and quarter-over-quarter deltas; checking that every score has an evidence link;
pulling measured values (latency SLOs, FP reduction, golden-set results, over-containment rate) from
their sources.

**AI (A2):** drafting the narrative for leadership -- what changed, why the program tier moved or
did not, which violations were fixed, and what the next quarter's roadmap stage needs -- with every
statement citing a score, a check, or an evidence link. A human edits and signs. The model never
writes scores, never edits evidence, and is evaluated on a golden set of past quarters
(`must_cite` every violation; `must_not_invent` a score or metric).

### Sheet format

Keep the sheet as version-controlled YAML next to the evidence it links to, so UC-22 can compute
from it and diffs show what changed:

```yaml
assessment:
  date: 2027-03-31
  assessor: CORP\jsmith
  reviewer: CORP\adoe
  model_version: debmm-2024-09-06+ai-ext-2027
behaviors:
  - id: "2.1"
    name: Continuously tuning and reducing false positives
    maturity: 3
    current_delegation: A2
    target_delegation: A3
    ceiling_2027: A3          # bounded exclusion classes only
    use_cases: [UC-03]
    evidence:
      - https://git.corp.example/detections/-/merge_requests?label=tuning
      - dashboard: fp-reduction-quarterly
capabilities:
  - id: "X.1"
    name: Triage and investigation
    placed_at_tier: 2
    maturity: 2
    current_delegation: A1
    target_delegation: A3     # read-only investigation; closure stays A2
    use_cases: [UC-11]
    evidence: [golden-set/uc-11/2027-q1-results.json]
dimensions:
  governance: 3
  evaluation: 3
  security_of_ai_stack: 3
  people: 2
  telemetry: 3
promotion_records:
  - use_case: UC-11
    change: A1 -> A2 (verdict proposals)
    date: 2027-02-14
    evidence: golden-set/uc-11/2027-q1-results.json
    approved_by: [CORP\jsmith, CORP\ciso]
```

URLs and paths in the example are fictional.

---

## Common scoring mistakes

- **Scoring the vendor, not the program.** A platform that ships a triage agent does not make your
  triage behavior Managed; your measurements of that agent do.
- **Ignoring shadow AI in "current".** If analysts act on chat-tool answers, current is A1 with
  Governance at 1, whatever the policy says.
- **Averaging tiers.** One Initial behavior at Tier 0 or 1 matters more than a Managed behavior at
  Tier 3; that is why program tier is a minimum, not an average.
- **Counting rules as coverage.** Gap documentation (2.2) at Defined requires validated tests behind
  the coverage claim, not a rule count.
- **Letting the target drive the score.** Targets belong in the target column; the gating check
  exists to show which targets the foundations cannot yet support.
