# Where AI Fails

The companion to [Where AI Fits and Doesn't](where-ai-fits-and-doesnt.md). That document draws
the boundary between AI problems and deterministic problems. This one assumes AI is correctly in
scope and catalogs how it still goes wrong. Adversarial failures (prompt injection, tool
poisoning, attacks on the AI stack) are in
[Adversarial AI Considerations](adversarial-ai-considerations.md); this document covers failures
that happen without an adversary, or that an adversary merely exploits.

A failure mode is not a reason to abandon a use case. It is a reason to design around it. Every
use case in this repository is exposed to at least one of the failures below, and each one's
Maturity Placement names the demotion trigger that fires when the failure shows up.

Updated 2026-12-30 for the [2027 Maturity Model](../maturity-model/README.md). Evidence labels:
OBSERVED, PREDICTED, VENDOR-CLAIM, PRACTITIONER-OPINION, STANDARD.

---

## Failure Taxonomy

Fifteen families. Most real failures combine two or three. Families 11 to 15 are new in this
edition and come from 2026 production and research evidence.

### 1. Hallucination: confident output not grounded in input

The model produces fields, hosts, IPs, techniques, query syntax, or facts that look plausible but
were not in the context. Most common in narrative generation (UC-01, UC-12, UC-22), query and
rule generation (UC-19), and investigation guides (UC-15) that reference fields the rule does not
produce. Offensive agents hallucinate too: Anthropic reported its model fabricating credentials
and findings during the GTG-1002 campaign (OBSERVED, vendor-reported, 2025-11-13,
[Anthropic](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf)).

**Why it happens:** models interpolate. Asked to be specific about something the context
underspecifies, they fill the gap from training data.

**Detect it:** verify every named entity against the input payload; every field reference against
the schema (ECS in the Elastic example); every ATT&CK technique against the rule's actual
mapping; every generated query against the parser before execution.

**Mitigate it:** cite-and-verify (each claim quotes its input span); schema-constrained outputs;
reject responses that name entities absent from the input; low temperature for extraction.

### 2. Fabricated verdict without tool evidence

New framing of an old problem for agents. The agent returns a verdict, often correct, without
having run the queries that would justify it, or cites evidence that does not resolve to any tool
result. A lucky right answer is indistinguishable from a reasoned one unless you grade the
trajectory.

**Evidence:** Elastic's agentic SOC benchmark caps answers given without the required tool calls
at 6/10 (VENDOR-CLAIM, 2026-08-05,
[Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)); Alert-Bench argues
evaluation must examine investigation trajectories and found no configuration best across models
(OBSERVED research, 2026-12, [arXiv 2612.08243](https://arxiv.org/pdf/2612.08243)).

**Detect it:** check that every evidence reference in the output maps to a logged tool call and
result; track the share of verdicts with complete tool evidence.

**Mitigate it:** the policy layer rejects proposals whose evidence does not resolve
([Agentic SOC Architecture](agentic-soc-architecture.md)); the golden set grades trajectories, not
only verdicts ([Validation Harness](validation-harness.md)); a per-alert-family stopping checklist
defines the minimum evidence.

### 3. Calibration drift: confidence does not mean what it should

The model says "high confidence" on cases it gets wrong. UC-11 and UC-38 live or die on this.

**Why it happens:** stated confidence is an artifact of token probabilities and phrasing, not a
correctness probability.

**Detect it:** expected calibration error on a held-out set (bin by stated confidence, measure
accuracy per bin); confirm top-band verdicts are right at the rate the band claims; watch a
rolling window for drift.

**Mitigate it:** confidence is a routing signal, not a closure or action signal; recalibrate
against the golden set on every model or prompt change; combine with deterministic floors
(severity, asset criticality, identity class). Research worth reading for calibration design:
AIDR information-dense reasoning (arXiv 2512.08169) and decision-aware trust signal alignment for
SOC triage (arXiv 2601.04486).

### 4. Anchoring on prior context

The model fixates on the first interpretation and reasons in its direction even when later
evidence contradicts it: staged enrichment in UC-11, the first alert in a cluster setting the frame
in UC-12, an executive summary that disagrees with the report body in UC-35.

**Detect it:** shuffle context order and compare verdicts; check whether contradicting evidence
appears in the reasoning.

**Mitigate it:** a forced "consider the alternative" step; two-pass extract-then-reason; present
the strongest contradicting evidence first when known.

### 5. Prompt injection

Covered in full, with controls, in
[Adversarial AI Considerations](adversarial-ai-considerations.md) (Attacks 1, 2, and 10). The
non-adversarial lesson for this document: detection AI processes attacker-shapeable input by
definition, so every failure below can be induced deliberately as well as occur by accident.

### 6. Data quality regression

A parser change, a renamed field, or a dropped enrichment source breaks a use case that worked.
The model keeps producing confident output on partial data.

**Detect it:** schema diff on the payload entering the model; field-population canaries per use
case; freshness checks on lookup indices (asset, identity, criticality).
[UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) owns parser-side drift.

**Mitigate it:** prompt rules that state missing data and lower confidence; hard-fail when
critical enrichment is missing; scheduled harness runs.

### 7. Empty results and silent tool failure

The agent queries a field that does not exist, gets zero rows and no error, and concludes there is
nothing to find. A July 2026 detection-validation post-mortem described exactly this: without
knowing what a populated result looks like, the agent cannot tell a bad query from a real pipeline
failure (PRACTITIONER-OPINION, 2026-07,
[Kongsgard](https://blog.cauchy.org/blog/detection-validation/)). The same failure hides behind a
stopped transform, an unsynced disposition field, or a rate-limited corpus API. In Elastic, ES|QL
rejects an unknown column at query verification (verify the behavior for your version and index
patterns against release notes), which helps; searches that tolerate unmapped fields return zero
hits silently, so the agent's tools should prefer the strict path.

**Mitigate it:** a schema knowledge base per source; field-population checks before conclusions
("this field is populated 99% of the time, so zero rows is a finding"); staleness and availability
flags on every precomputed input; a diagnose-only path for pipeline problems so the agent reports
the gap instead of "fixing" it. The [entity behavior profile example](../examples/entity-behavior-profile/)
gates on this behavior.

### 8. Cost and latency blow-up

Works at 50 alerts a day, breaks at 5,000; returns in 4 seconds in development and 80 under load.
Agentic tool paths are unbounded by default, and machine-tempo intrusions create alert floods
(more than 15,000 behavior alerts from four sessions; OBSERVED, 2026-12-11,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).

**Detect it:** load-test at three times expected volume; track p50/p95/p99 latency, tool-call
count distributions, and daily spend per use case.

**Mitigate it:** hard caps on tokens, tool calls, retries; correlate before investigating (one
agent run per session, not per alert); prompt caching; a small fast model first and a frontier
model only on low-confidence cases; asynchronous processing for non-realtime work (UC-01, UC-06,
UC-22). See [Cost Models](../docs/cost-models.md).

### 9. Feedback loop poisoning

Overrides feed prompt examples or tuning; over time the system learns analyst biases, including
wrong ones. Agent dispositions accepted without audit compound this.

**Mitigate it:** separate operational feedback from training feedback; dual review on training
ingest; a stable golden set that feedback never updates; per-analyst override tracking. The
adversarial version is Attack 4 in the adversarial doc.

### 10. Silent degradation from model updates

The provider ships a new version; the use case quietly changes behavior on prompts the provider
never tested.

**Mitigate it:** pin model versions; track deprecations; run the harness on a schedule and on
every migration; parallel-run old and new for a window; treat migration as a change request with
sign-off.

### 11. Correlation starvation by AI closure (new)

The triage agent closes low-severity alerts; correlation rules that read only open alerts lose
their inputs; the multi-alert intrusion that correlation would have caught disappears. This is the
2026 failure with the largest blast radius, because agentic intrusions present as piles of low and
medium alerts that only correlation ties together: in one cloud case all 78 alerts were medium or
low and only source-IP correlation exposed the intrusion (OBSERVED, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

**Detect it:** compare correlation hit rates before and after an agent promotion; replay known
multi-alert intrusions from the correlation golden set with agent closure enabled.

**Mitigate it:** correlation reads every alert in the window regardless of workflow status and
down-weights AI-closed alerts instead of dropping them (a cross-cutting rule for the
[correlation catalog](../correlation-rules/correlation-rule-catalog.md)); agent closure stays at
A2 until correlation coverage is proven unaffected.

### 12. False merges and over-splits in LLM grouping (new)

AI alert grouping merges a real intrusion into an unrelated benign cluster (a false merge) or
splits one intrusion into several low-priority stories (an over-split). Both hide the attack.
There are no published false-merge rates for LLM grouping; aggressive grouping on weak signals is
the named risk, and at least one vendor shipped deterministic correlation first and kept AI
grouping in beta (PRACTITIONER-OPINION, 2026,
[arXiv 2509.12923](https://arxiv.org/html/2509.12923v2),
[Xurrent](https://www.xurrent.com/blog/your-alerts-know-theyre-related-they-still-cant-tell-you-why)).
Elastic's benchmark grades its own grouping on finding all eight seeded intrusions without merging
or over-splitting (VENDOR-CLAIM, 2026-08-05, Elastic above).

**Detect it:** a correlation golden set of known multi-alert intrusions plus benign clusters;
score merges and splits per release.

**Mitigate it:** deterministic correlation (shared entity, sequence, risk accumulation) is the
base; the LLM overlay proposes groupings with the shared evidence named; an analyst can split a
cluster in one action, and splits feed the golden set.
[UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) owns this metric.

### 13. Over-containment (new)

An agent that proposes or takes containment acts on too much. In one preprint a frontier
incident-response agent contained 100% of true threats with an 82.5% false-positive rate
(OBSERVED research, 2026-01, [arXiv 2601.21083](https://arxiv.org/html/2601.21083)). Perfect
recall with that false-positive rate is an outage generator.

**Detect it:** track over-containment rate (contained entities later judged benign) and
time-to-rollback for every containment proposal and action.

**Mitigate it:** reasoner/actuator split with a deterministic policy layer checking action type,
confidence, asset criticality, scope, reversibility, and corroboration (Roth, PRACTITIONER-OPINION,
2026-08-12,
[Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/));
A3 only for pre-authorized reversible actions on ordinary assets
([UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)).

### 14. Verification burden: cheap plausible artifacts (new)

AI makes plausible output cheap and checking it expensive. The receiver's review capacity, not
the generator's speed, becomes the constraint.

**Evidence:**

- LLM-generated Sigma reached high syntax validity but low exclusion parity (reported 95.9% versus
  8.9%) (OBSERVED research, 2025,
  [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). Compiling is
  not detecting.
- curl ended its paid bug bounty after AI-generated reports swamped triage (OBSERVED, 2026-01,
  [The Register](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/)).
- After one disclosure, GTIG observed hundreds of non-functional LLM-generated PoCs (OBSERVED,
  2026-11-16,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).

**Where it bites:** AI-drafted rules (UC-19), tuning diffs (UC-03), backlog items from threat
reports (UC-35), compensating detections written against PoCs (UC-37), coverage claims (UC-06).

**Mitigate it:** the same gate for AI and human artifacts (schema, positive and negative test, FP
review) in [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md); exclusion
parity and FP rate as the quality metric, not "rules generated"; verify PoCs before building on
them; plan reviewer capacity against AI output volume
([Prerequisite 03](../prerequisites/03-human-element.md)).

### 15. Guardrail refusal on security content (new)

Hosted models refuse or degrade on malware, exploit code, and forensic payloads, which is exactly
the content incident response needs. During one 2026 incident, hosted frontier APIs blocked
forensic payload analysis (OBSERVED, relayed by Elastic, 2026-07-31,
[Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).
A refusal is visible; a silently softened analysis is worse.

**Mitigate it:** keep a self-hosted analysis model for incident response; detect refusals and
hedged output in the harness and route to a human; do not let a refusal read as "nothing found".

---

## Per-Use-Case Failure Profile

The failure families most likely to bite each of the 20 use cases, and the highest-priority
control. Numbers refer to the taxonomy above.

| Use case | Top failure modes | Highest-priority control |
|---|---|---|
| [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) Detection Portfolio Health and Drift | 1, 6, 4 | Deterministic statistics compute every metric; the LLM only explains; numeric fact-check of the narrative |
| [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) Disposition-Driven Rule Tuning | 9, 1 (exclusion syntax), 14 | Harness proves no positive test is dropped; exclusion expiry; tuning revert rate tracked; A3 only for bounded classes |
| [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) Detection Coverage Confidence | 3, 6, 14 | Coverage scored from validated tests at Detection Strategy level, not from rule metadata alone |
| [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) AI Triage and Investigation | 2, 3, 11, 8 | Trajectory-graded golden set; evidence must resolve; closure stays A2; AI-closed alerts still feed correlation |
| [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) Correlated Incident and Agentic Session Reconstruction | 12, 4, 1 | Correlation golden set scoring merges and splits; deterministic correlation underneath |
| [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) Investigation Guide Generation | 1 (fields, telemetry) | Field validation against the rule's data source schema; engineer review before merge |
| [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) Detection Review Gate for AI-Era Content | 3, 14 | Review score validated against known-bad rules; findings cite the specific query weakness |
| [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) Grounded Detection Authoring | 1, 14, 8 (regeneration loops) | Parse, schema, positive and negative tests in CI; retry cap; human merge |
| [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) SOC Agent Oversight and Autonomy Calibration | 4, 9 | Oversight metrics from audit logs and sampled review, not agent self-report |
| [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) Detection Program Maturity Assessment and Reporting | 1 (metrics), 4 | Numerical fact-check pass; every figure cites its source metric |
| [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) AI Agent, MCP, and Coding-Agent Activity Detection | 6, 1 | Telemetry presence checks per agent type; never auto-close because a trusted agent is in the tree |
| [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) Continuous Detection Validation | 7, 1 (synthetic schema) | Run markers searched in results; catalog-restricted techniques; synthetic data never enters production indices |
| [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) Log Source Onboarding and Field Drift | 1 (field mappings), 6 | Mapping tests against sample events; field-population monitoring after deploy |
| [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) Compliance Detection Mapping | 1, 3 | Each control mapping cites the rule and the test that proves it |
| [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) Identity and Non-Human Identity Resolution | 12 (false links), 3 | Deterministic rules decide high-confidence links; the model adjudicates residuals with evidence; false-link rate measured |
| [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md) Threat-Informed Detection Backlog | 4, 14, 5 | Multi-source corroboration before ranking; TTP mapping validated; reports treated as untrusted input |
| [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) ATT&CK Detection Strategy Re-mapping | 1 (technique and strategy IDs) | Validate every ID against the current ATT&CK release; no tactic display-name matching |
| [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) Exposure-Window Compensating Detection | 14, 1 | Verify the PoC or advisory before drafting; positive test against emulated exploitation; expiry tied to patch status |
| [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) Reversibility-Gated Response Recommendation | 13, 3, 2 | Deterministic policy layer; corroboration rule; over-containment rate as demotion trigger |
| [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) LLM-in-the-Rule | 8, 3, 10 | Deterministic prefilter and aggregation; model on residuals only; confidence threshold; logged verdict; eval set rerun on model change |

---

## Engineering Patterns That Reduce Failure

Six patterns recur across the mitigations. Build them once in the platform; reuse them per use
case.

1. **Cite-and-verify:** every claim ties to an input span or a tool result; a deterministic
   post-step rejects what does not resolve.
2. **Two-pass extract then reason:** a structured fact list first, reasoning over facts second.
3. **Schema-constrained generation** for anything a downstream system parses.
4. **Confidence-banded routing:** confidence routes to review tiers; it never maps directly to an
   action.
5. **Golden-set and trajectory regression** on every prompt, model, tool, or schema change
   ([Validation Harness](validation-harness.md)).
6. **Deterministic floors and a policy layer** between any AI output and any production change
   ([Agentic SOC Architecture](agentic-soc-architecture.md)).

If a use case cannot apply at least four of these, it is not ready for production, and its
delegation level should stay at A1.
