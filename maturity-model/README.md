# Detection Engineering in the AI Age: the 2027 Maturity Model

An extension of Elastic's Detection Engineering Behavior Maturity Model (DEBMM) for a world in
which attackers run agentic frameworks, vulnerabilities are found faster than they are patched,
and every SIEM vendor ships an AI assistant. This document is the spine of the repository: the
use cases, the correlation catalog, and the prerequisites are all placed on it.

Status: vision and architecture plan for 2027. Written 2026-12-30. Evidence is labelled
OBSERVED (incident or measured data cited), PREDICTED (forecast), VENDOR-CLAIM,
PRACTITIONER-OPINION, or STANDARD. Elastic is the reference SIEM for examples; the EDR is generic.

Companion documents:

- [Reference Architecture](reference-architecture.md) -- the planes, components, and data flows that make the model work, with Elastic as the worked example
- [Roadmap](roadmap.md) -- build order by tier, promotion gates, and demotion triggers
- [Self-Assessment](self-assessment.md) -- the scoring sheet behind [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md)
- [2027 Research Review](../docs/2027-research-review.md) -- the evidence ledger this model is built on
- [Threat Priorities 2027](../docs/threat-priorities-2027.md) -- what to point the program at

---

## 1. What changed, and what did not

Four shifts between mid-2025 and the end of 2026 change how a detection program has to be built.

**1. Attackers delegate operations to agents, and the change is tempo, not technique.**
Elastic Security Labs studied four suspected agentic intrusion sessions across eight hosts:
more than 15,000 endpoint behavior alerts, peaks of 33 alerts per minute on one host, and
ordinary post-exploitation (SAM hive saves, LSASS dumps via comsvcs.dll, DCSync-style
replication, base64 staging). Blocking individual actions did not stop the sessions; the
frameworks routed around each block. The fix was correlation over many alerts plus automated
host isolation (OBSERVED, 2026-12-11,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
In a cloud case, an operator using the open-source CyberStrikeAI platform made 56 API calls in
141 ms; all 78 resulting alerts were medium or low severity and only source-IP correlation tied
them together. The operator came back after a 14-day gap, outside any fixed correlation window
(OBSERVED, AI role inferred, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
Google's threat intelligence group reported agentic frameworks in the wild in November 2026,
including an agent that diffs patches and exploits them with no human in the loop, and noted
that current frameworks "trade stealth for speed" -- a window it expects to close (OBSERVED and
PREDICTED, 2026-11-16,
[GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
Anthropic described the same move "from assistant to orchestrator", with the caveat that
"autonomy and severity are separate" (OBSERVED, vendor-reported, 2026-09,
[Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)).

What this means: the behavior rules you already have mostly fire. What fails is correlation,
triage, and containment speed. That is where the AI layer earns its place, and only on top of
a deterministic foundation.

**2. The vulnpocalypse: discovery outruns remediation.**
Mandiant measured a mean time-to-exploit of about -7 days, with exploits the top initial access
vector at 32% (OBSERVED, vendor telemetry, 2026-03-24,
[M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)).
Frontier models now find vulnerabilities at a scale maintainers cannot absorb; the figures
published so far are vendor claims (VENDOR-CLAIM, 2026-04 to 2026-05,
[Project Glasswing](https://www.anthropic.com/research/glasswing-initial-update)).
Anton Chuvakin's working definition is useful because it is falsifiable: a vulnpocalypse needs a
step increase in vulnerability volume, exploit-development speed, exploitation volume, *and*
damage -- all four (PRACTITIONER-OPINION, 2026-05,
[Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/)).
Evidence for the first two is strong; broad damage is still mostly PREDICTED.

What this means: per-CVE signatures arrive after exploitation. Detection engineering has to own
a fast lane that writes compensating behavior detections for exposures that cannot be patched in
time ([UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md)).

**3. Validation, not generation, is the bottleneck.**
AI made plausible artifacts cheap. LLM-generated Sigma reaches high syntax validity but low
exclusion parity (reported 95.9% vs 8.9%) (OBSERVED research, 2025,
[CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). curl ended its
paid bug bounty because AI-generated reports swamped triage (OBSERVED, 2026-01,
[The Register](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/)); GTIG saw hundreds of
non-functional LLM-generated PoCs follow one disclosure. A detection program whose review and
test capacity does not scale with its AI output gets worse, not better.

**4. The AI SOC is a product category, and the defender's AI stack is attack surface.**
Every major platform ships triage agents, natural-language query, rule drafting, and LLM alert
grouping (see [Vendor Landscape](../references/vendor-landscape.md)). Those capabilities are no
longer differentiating use cases; evaluating and governing them is. Meanwhile attackers target
the AI stack itself: malware that drove local AI coding CLIs with permission-bypass flags to
hunt secrets (OBSERVED, 2025-08,
[Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package)),
agent configuration files modified to fetch a backdoor, LLM API key theft, and evaluation
sandboxes abused to steal keys (OBSERVED, 2026-09 and 2026-11, Anthropic and GTIG above).

What did not change: data quality, detection-as-code, entity resolution, and behavior-first
content are still the foundation. The SANS 2026 surveys put AI tool use at around 80% of teams
but integration into a defined workflow at 36% and trust for core work like tuning at 42%; only
42% run full CI/CD for detections (OBSERVED survey, secondary figures, 2026-06,
[SANS SOC Survey](https://www.elastic.co/resources/security/report/sans-soc-survey-insights-2026),
[SANS State of DE](https://www.sans.org/white-papers/state-detection-engineering-2026)).
The gap is foundations and governance, not access to models.

---

## 2. Design principles

These ten principles are the operative core. Every use case, rule, and prerequisite in the
repository is expected to obey them.

1. **Foundations before AI.** AI maturity trails detection engineering maturity. Automating a
   broken process "means you will be generating chaos at machine speed" (Chuvakin,
   PRACTITIONER-OPINION, 2025-12-03,
   [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)).
2. **Deterministic core, AI on top.** Rules, joins, counts, thresholds, and lookups stay
   deterministic. AI is used where reasoning, synthesis, or generation is actually required. If
   the AI contribution cannot be separated from the deterministic foundation, it is not a use case
   (see [Where AI Fits](../concepts/where-ai-fits-and-doesnt.md)).
3. **Validation is the constraint.** Every AI-produced artifact passes the same gate as a human
   one -- schema, positive and negative test, FP review -- and review capacity is planned as
   deliberately as generation capacity.
4. **Autonomy scales with reversibility.** "The central problem is an asymmetry in the cost of
   being wrong" (Florian Roth, PRACTITIONER-OPINION, 2026-08-12,
   [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)).
   Broad autonomy for investigation and evidence collection; strong guarantees before anything
   changes production. The UK NCSC rates each automated action on potency, scope, criticality,
   rollout confidence, and recoverability (PRACTITIONER-OPINION, 2026-09-21,
   [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)).
5. **The reasoner is not the actuator.** The agent that decides is separated from the component
   that changes the environment, with a policy layer between them that checks action type,
   confidence, asset criticality, scope, reversibility, and corroboration (Roth, above).
6. **Detect capabilities, not tools.** Agents rebuild payloads until they evade, so hash and
   tool-name content decays faster than ever. Capability abstraction (Jared Atkinson,
   PRACTITIONER-OPINION, 2020-02-06,
   [SpecterOps](https://specterops.io/blog/2020/02/06/capability-abstraction/)) and ATT&CK v18
   Detection Strategies are the coverage unit.
7. **Correlation first against machine speed.** Low and medium alerts feed correlation;
   high-fidelity correlations drive response. Windows adapt to the entity, not a fixed clock.
8. **The defender's AI stack is in scope.** Triage agents, MCP servers, AI gateways, agent
   configuration files, and API keys get the same threat model, identity governance, and
   detection coverage as any other production system.
9. **Measure trajectories, not answers.** Agents are evaluated on the tool calls and evidence
   behind a verdict, not just the verdict. Elastic's agentic SOC benchmark caps answers given
   without the required tool evidence (VENDOR-CLAIM, 2026-08-05,
   [Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)).
10. **Buy the commodity, build the differentiator.** Natural-language query, single-alert triage
    prompts, and narrative summaries are platform features in 2027. Build the parts that are
    specific to your environment: grounding, evaluation, governance, and the deterministic
    context the platform agents consume.

---

## 3. The model: two axes and one gating rule

### Axis 1 -- DEBMM tier (what the detection practice can do)

DEBMM (Elastic, 2024-09-06, STANDARD-style vendor framework,
[elastic.co](https://www.elastic.co/security-labs/elastic-releases-debmm)) defines five tiers of
behaviors, each assessed on five levels (Initial, Repeatable, Defined, Managed, Optimized). We
keep the tiers and behaviors unchanged:

| Tier | Name | DEBMM behaviors |
|---|---|---|
| 0 | Foundation | Structured approach to rule development and management; creation and maintenance of detection rules; roadmap documented or planned; threat modeling performed |
| 1 | Basic | Creating a baseline; managing and maintaining rulesets; improving and maintaining telemetry quality; reviewing threat landscape changes; driving the feature with product owners; end-to-end release testing and validation |
| 2 | Intermediate | Continuously tuning and reducing false positives; understanding and documenting gaps; testing and validation (internal) |
| 3 | Advanced | Triaging false negatives; external validation; advanced TTP coverage |
| 4 | Expert | Hunting in telemetry and internal data; continuous improvement and potential enhancements |

### Axis 2 -- AI delegation level (how much of a behavior AI performs)

The scale is set per behavior, not per organization. It synthesizes the autonomy models that
converged on five steps in 2025-2026 (crosswalk in section 7).

| Level | Name | Who decides | Who acts | Example |
|---|---|---|---|---|
| A0 | Manual | Human | Human | Analyst writes the rule and the tuning |
| A1 | Assist | Human | Human | AI explains a rule, summarizes an alert cluster, drafts text |
| A2 | Propose | Human approves each artifact | System, after approval | AI opens a rule PR, a tuning diff, a verdict, a containment recommendation |
| A3 | Act within guardrails | AI, inside a bounded class | AI, reversible, test-covered | AI runs read-only investigations; auto-applies a narrow exclusion class with rollback and sampled audit |
| A4 | Delegated | Humans set policy and audit outcomes | AI | PREDICTED for 2027. Only for investigation and evidence collection, never production changes |

### The gating rule

> The AI delegation level of a behavior may not exceed what the underlying DEBMM behavior
> supports, and any action that changes production is capped by its reversibility.

Concretely: you do not run A3 tuning (Tier 2 behavior) without a Tier 1 baseline and a
validation harness that proves the exclusions are safe; you do not run A2 rule authoring
without detection-as-code and test fixtures; and you do not let any agent isolate a domain
controller at A3 regardless of tier. Promotion between levels requires evidence (an eval gate);
demotion is automatic on defined triggers. Both are specified in the [Roadmap](roadmap.md).

---

## 4. The matrix: AI layer per tier

Each tier lists the deterministic foundation that must exist, what AI adds, the highest
delegation level recommended for 2027, the use cases and correlation tiers that live there, and
the evidence needed to advance.

### Tier 0 -- Foundation

| | |
|---|---|
| Deterministic foundation | Rules in version control with metadata (ATT&CK, severity, owner, provenance); a documented roadmap; a threat model that includes the AI stack itself (OWASP Top 10 for Agentic Applications, MITRE ATLAS); an AI use and data-handling policy; a sanctioned AI tool inventory |
| AI layer | Advisory only: explain rules, draft documentation, summarize threat reports for the roadmap |
| Max delegation | A1 |
| Use cases | [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) (baseline self-assessment) |
| Prerequisite pillars | [01 Data Foundations](../prerequisites/01-data-foundations.md), [04 Technology Stack](../prerequisites/04-technology-stack.md), [06 Agent Infrastructure](../prerequisites/06-agent-infrastructure.md) (policy and inventory parts) |
| Advance when | Every production rule is in a repository with a schema validator; an AI policy is published; the AI stack appears in the threat model |
| Failure if skipped | AI drafts land in production unreviewed; no one can say which rules an AI wrote |

### Tier 1 -- Basic

| | |
|---|---|
| Deterministic foundation | Baseline metrics (alert volume, TP/FP rate, time to triage per rule); normalized schema (ECS in the Elastic example) with stable entity IDs; identity resolution; telemetry for edge devices, the cloud control plane, CI/CD, and AI agents; parse-and-test CI for rules |
| AI layer | Investigation guides for every rule; threat-landscape digestion into candidate ideas; parser and field-mapping drafts; identity link adjudication; rule-to-Analytic mapping; first-pass review of AI-authored rules |
| Max delegation | A2 |
| Use cases | [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md), [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md), [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md), [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md), [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md), [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) |
| Correlation | Tier 1 entity-centric and Tier 3 risk accumulation ([catalog](../correlation-rules/correlation-rule-catalog.md)) |
| Advance when | Every rule has a guide and a baseline; field population is monitored; AI-authored content is tagged and passes the same gate as human content |
| Failure if skipped | Triage agents reason over missing fields and unguided rules and produce confident nonsense |

### Tier 2 -- Intermediate

| | |
|---|---|
| Deterministic foundation | Disposition capture with reason codes; entity behavior profiles precomputed ([concept](../concepts/entity-behavior-profile.md)); per-PR emulation with run markers; risk scoring; kill-chain correlation; a golden set per AI use case |
| AI layer | Tuning proposals from dispositions; coverage confidence at Detection Strategy level; triage verdicts with evidence; grounded rule authoring; test generation and failure diagnosis; compliance mapping |
| Max delegation | A2 broadly; A3 for read-only investigation and for narrow exclusion classes proven safe by the harness |
| Use cases | [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md), [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md), [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md), [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) |
| Correlation | Tier 2 kill-chain and behavioral, Tier 5 domain-specific |
| Advance when | Measured FP reduction from AI tuning with no coverage loss; triage agent precision and recall measured on a golden set, including false escalation; every rule change has a passing positive test |
| Failure if skipped | Closed-loop tuning silently suppresses true positives; agent dispositions become poisoned ground truth |

### Tier 3 -- Advanced

| | |
|---|---|
| Deterministic foundation | Agentic tempo and agent-plane correlation; FN triage process fed by incidents and purple-team results; external validation; exposure and KEV feeds wired to detection engineering; AI agent and coding-agent telemetry in the SIEM |
| AI layer | Incident and agentic session reconstruction; compensating detections for unpatchable exposure; AI agent and MCP activity detection with agent-spawned alert disambiguation; model calls inside detection logic on pre-aggregated residuals; agent oversight |
| Max delegation | A2 for content and verdicts; A3 for test execution and investigation |
| Use cases | [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md), [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md), [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md), [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) |
| Correlation | Tier 4 meta-correlation, Tier 6 novelty, Tier 7 agentic operator tempo, Tier 8 agent plane |
| Advance when | Time from exposure disclosure to compensating detection measured in hours; FN triage closes the loop into content; false-merge rate of AI correlation measured on a correlation golden set |
| Failure if skipped | Machine-speed intrusions surface as hundreds of unlinked medium alerts; the defender's own agents become the softest target |

### Tier 4 -- Expert

| | |
|---|---|
| Deterministic foundation | A response policy that classifies every action by reversibility and blast radius; pre-authorized containment playbooks with kill switches; independent audit of agent decisions; hunting data in a queryable lake |
| AI layer | Reversibility-gated response recommendation; agentic hunting with hypothesis generation; continuous improvement loops across tuning, validation, and coverage |
| Max delegation | A3 for pre-authorized reversible containment on ordinary assets when several independent signals agree; A4 only for investigation and evidence collection (PREDICTED) |
| Use cases | [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md), [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md), [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) at A3 |
| Advance when | Containment actions audited with an over-containment rate tracked; autonomy promotions and demotions are evidence-driven and logged |
| Failure if skipped | Agents over-contain: in one preprint a frontier IR agent contained 100% of true threats with an 82.5% false-positive rate (OBSERVED research, 2026-01, [arXiv 2601.21083](https://arxiv.org/html/2601.21083)) |

---

## 5. Cross-cutting dimensions

Five dimensions run across every tier. They are scored in the [Self-Assessment](self-assessment.md).

| Dimension | Tier 0-1 | Tier 2 | Tier 3-4 |
|---|---|---|---|
| Governance | AI policy, sanctioned tools, data-handling rules | Approval gates in the integration layer, not the prompt; per-use-case owners | Promotion and demotion evidence logged; independent audit |
| Evaluation | Plan for golden sets | Golden set per use case; regression gate; false escalation measured | Trajectory grading; correlation golden set; drift monitoring of agent verdicts |
| Security of the AI stack | Agent configs and MCP servers inventoried | Scoped agent identities; read-only by default; untrusted-input handling for log fields | Agent-plane detections (Tier 8); self-hosted model available for incident response |
| People | Analysts trained to review, not just accept | Reviewer capacity planned against AI output | Junior development path that is not review-only; engineers outnumber analysts |
| Telemetry | Process ancestry and command lines; cloud audit; identity | Agent-descendant flag; AI gateway logs; field-population monitoring | Agent session hooks; MCP tool-call baselines; latency SLO from event to alert |

Hosted frontier APIs refused to analyze forensic payloads during one 2026 incident, which is why
a self-hosted analysis model appears under Tier 3-4 (OBSERVED, relayed by Elastic, 2026-07-31,
[Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).

---

## 6. Threat drivers mapped to the model

| Driver | Status | Tier where it is answered | Repository response |
|---|---|---|---|
| Agentic operators at machine tempo | OBSERVED (2026-11, 2026-12) | 3 | Correlation Tier 7; [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md); [Agentic Offense concept](../concepts/agentic-offense-for-detection-engineers.md) |
| Return after long dormancy (14-day gap) | OBSERVED (2026-11) | 2-3 | Adaptive windows in Tier 3 risk accumulation and Tier 7 |
| Exploitation before patch, patch-diff exploit agents | OBSERVED (2026-03, 2026-11) | 3 | [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md); Tier 5 exploit-to-post-exploit chain (CORR-5O) |
| Malware driving local AI agents; agent config backdoors | OBSERVED (2025-08, 2026-11) | 1 telemetry, 3 coverage | Correlation Tier 8; [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) |
| Benign coding agents tripping adversary rules | OBSERVED (2026-06/07, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)) | 2 | Agent-aware tuning in [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) and disambiguation in UC-25: tune known-good signatures, never exempt risky behavior by parent |
| LLM API key theft and LLMjacking | OBSERVED (2026-11) | 3 | Correlation Tier 8; [Prerequisite 06](../prerequisites/06-agent-infrastructure.md) |
| Prompt injection against SOC agents via log fields | OBSERVED in research (2026) | 2 | [Adversarial AI Considerations](../concepts/adversarial-ai-considerations.md); untrusted-input handling in UC-11 |
| Stealthier agentic frameworks | PREDICTED (GTIG, 2026-11) | 3-4 | Do not tune only for "AI-like" tempo; behavior chains and FN triage stay primary |

---

## 7. Crosswalks

### Autonomy scales

| This model | arXiv 2505.23397 (SAE-style) | CSA / Darktrace AI Maturity (2026-01) | Community DE AI Maturity Framework (2026-12) |
|---|---|---|---|
| A0 Manual | L0 Manual | L0 Manual / L1 Automation rules | L0 None |
| A1 Assist | L1 AI-assisted | L2 AI assistance | L1 Experimental |
| A2 Propose | L2 Semi-autonomous | L3 AI collaboration | L2 Integrated |
| A3 Act within guardrails | L3 Conditionally autonomous | L4 AI delegation (bounded) | L3 Autonomous (with guardrails) |
| A4 Delegated | L4 Fully autonomous | L4 AI delegation | -- |

Sources: [arXiv 2505.23397](https://arxiv.org/html/2505.23397v2) (PRACTITIONER-OPINION, 2025-05);
[CSA](https://cloudsecurityalliance.org/blog/2026/01/08/introducing-the-ai-maturity-model-for-cybersecurity)
(VENDOR-influenced, 2026-01-08); [Detection Engineering AI Maturity Framework](https://infosecb.github.io/detection-engineering-ai-maturity/levels/)
(PRACTITIONER-OPINION, community, updated 2026-12-23). The community framework is the closest
peer to this model and shares its core claim that AI maturity must trail detection engineering
maturity. The difference is that this model is anchored to DEBMM behaviors rather than a second
lifecycle taxonomy, and scores delegation per behavior.

### Standards

| Standard | How this model maps to it |
|---|---|
| MITRE ATT&CK v18 Detection Strategies and Analytics (STANDARD, 2025-10, [MITRE](https://attack.mitre.org/resources/updates/updates-october-2025/)) | Coverage unit for UC-06 and UC-36; correlation rules are Analytics under a Strategy |
| MITRE ATLAS agentic techniques (STANDARD, 2025-10 onward; counts UNVERIFIED, [CTID](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release)) | Coverage axis for the AI stack in UC-06 and UC-25 |
| OWASP Top 10 for Agentic Applications (STANDARD, 2025-12-09, [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)) | Threat model input at Tier 0; Tier 8 correlation and UC-25 coverage |
| NIST IR 8596 Cyber AI Profile, preliminary draft (STANDARD, 2025-12-16, [NIST](https://csrc.nist.gov/pubs/ir/8596/iprd)) | Secure = prerequisite 06 and Tier 8; Defend = the AI layer per tier; Thwart = Tier 3 agentic-offense coverage |
| CISA and partners, Careful Adoption of Agentic AI Services (STANDARD, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)) | Low-risk first, gradual autonomy, human approval for irreversible actions: encoded in the gating rule and the Roadmap |

Regulatory timing (EU AI Act, NIST overlays) is tracked in [Governance Mapping](../docs/governance-mapping.md).

---

## 8. Who is driving the conversation

Positions from the practitioners shaping the 2026 debate, with what each implies for the model.
Where only secondhand material was found, that is stated.

| Voice | Position | Implication for the model |
|---|---|---|
| Anton Chuvakin (Google Cloud) | Agentic SOC needs five pillars first: unified telemetry, process maturity, detection engineering as code, identity-centricity, human-on-the-loop governance. Buy the AI SOC engine rather than build it. Hallucination turns analysts into reviewers, which is harder for juniors. Four-condition vulnpocalypse test. (PRACTITIONER-OPINION, 2025-12-03 and 2026-05, links above) | Foundations before AI; principle 10; the people dimension |
| Florian Roth (Nextron, Sigma) | Defensive AI has a harder job because the cost of being wrong is asymmetric. Autonomy should scale with reversibility; separate the reasoning agent from the component that changes the environment; behavior-based detection plus cross-signal correlation. (PRACTITIONER-OPINION, 2026-08-12, link above) | Principles 4, 5, 7; UC-38; the A3/A4 ceilings |
| David Kennedy (Binary Defense, TrustedSec) | AI gives attackers speed and defenders clarity; humans remain essential; data quality decides AI quality; behavior and deception beat automation. (PRACTITIONER-OPINION via publisher summary, no first-person quote retrieved, 2025-11-13, [Abnormal podcast](https://abnormal.ai/resources/podcasts/ai-future-of-cyber-defense-dave-kennedy)); his company repositioned around an agentic SOC platform in 2026 (VENDOR-CLAIM, 2026-05-14) | Foundations and behavior-first content; deception and canaries as Tier 3 signals |
| Allie Mellen (Forrester) | Task-oriented AI over general agents; "the analyst is the one responsible for the actions they take, not the AI". (PRACTITIONER-OPINION, 2025-05-21, [Tines Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/)) | Narrow single-task use cases; A2 as the default ceiling |
| Rob T. Lee (Dragos, formerly SANS) | "The ratio of attack velocity to detection velocity is the problem"; rebuild detection for non-linear intrusion flows that start in unmonitored AI systems. (PRACTITIONER-OPINION, 2025-12-19, [SANS](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense)) | Tier 7 tempo correlation; event-to-alert latency SLO |
| Dave Chismon (UK NCSC) | "All defensive problems are political problems"; rate automated actions on potency, scope, criticality, rollout confidence, recoverability; validate detections in audit mode first. (PRACTITIONER-OPINION, 2026-09-21, link above) | Response policy in prerequisite 02; Roadmap promotion gates |
| Rich Mogull (CSA) | The real vulnpocalypse exposure is the deployment gap: inventory, patch velocity, segmentation. (PRACTITIONER-OPINION, 2026-04-08, [CSA](https://cloudsecurityalliance.org/articles/anthropic-s-mythos-is-here-defending-from-the-vulnpocalypse)) | UC-37 depends on asset and exposure inventory |
| Phil Venables | Agent security is an identity problem; govern agents through an enterprise control plane. (PRACTITIONER-OPINION, secondhand summary, 2026, [ISMG](https://www.bankinfosecurity.com/ai-tidal-wave-what-defenders-must-do-now-a-31166)) | UC-33 owns agent identity; prerequisite 06 |
| Simon Willison | The lethal trifecta: private data, untrusted content, and external communication in one agent; remove a leg. (PRACTITIONER-OPINION, 2025-06-16, [blog](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)) | Triage and authoring agents read untrusted log content, so they are in scope |
| Jared Atkinson (SpecterOps) | Detect the capability, not the tool. (PRACTITIONER-OPINION, 2020, link above) | Principle 6 |

**Consensus.** Fundamentals and data quality come first. A human stays accountable for
consequential actions. Behavior beats IOCs because variants are now cheap. Validation is the
bottleneck. Detection-as-code is the substrate for safe AI authoring.

**Disagreement.** Pace of autonomy (Lee and most vendors push machine-speed defense; Mellen,
NCSC, Roth, and Chuvakin push narrow, governed AI). Build versus buy (Chuvakin says buy the
engine; Elastic and SpecterOps promote practitioner-owned skills on top of your own pipeline).
Detection versus remediation as the answer to the vulnpocalypse (Mogull says the gap is
patching; Lee and GTIG say detection must be rebuilt). This model takes the narrow-and-governed
side on autonomy, buys commodity capabilities, and treats compensating detection as a bridge to
remediation, not a substitute for it.

---

## 9. What is commodity in 2027

Do not build these as standalone projects; evaluate and govern the platform feature instead.
Labelled VENDOR-CLAIM because availability comes from vendor material (see the
[Vendor Landscape](../references/vendor-landscape.md)).

| Capability | Example of the platform feature | Where the remaining value lives |
|---|---|---|
| Natural language to query | For example, Elastic AI Assistant and NL-to-ES\|QL | Guardrails and tool governance in UC-11 |
| Single-alert triage prompt | Platform triage agents | Evaluation, calibration, and deterministic context (UC-11, entity profile) |
| Alert grouping narrative | For example, Elastic Attack Discovery | False-merge measurement and agentic session reconstruction (UC-12) |
| Cross-SIEM rule migration | For example, Elastic Automatic Migration | Semantic overlap judgment inside authoring (UC-19) |
| Prebuilt GenAI / AI-agent detection rules | Vendor rule packs | Agent-spawned alert disambiguation and environment-specific agent policy (UC-25) |

---

## 10. How to use this model

1. Score your program with the [Self-Assessment](self-assessment.md): DEBMM tier per behavior,
   current AI delegation level per behavior, and the five cross-cutting dimensions.
2. Find the lowest tier with unmet foundations. Fix that first; AI above it is premature.
3. Pick use cases from your current tier in the [Use Case Index](../use-cases/README.md). Each
   one carries a Maturity Placement section with its tier and delegation ceiling.
4. Follow the [Roadmap](roadmap.md) for promotion gates. Treat A3 as something you earn with
   harness evidence, and A4 as a 2027 research topic, not a deployment target.
5. Re-assess quarterly; the [Threat Priorities](../docs/threat-priorities-2027.md) and the
   research review say when the landscape has moved enough to re-score.
