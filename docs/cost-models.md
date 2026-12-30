# Cost Models

Token economics, data-tiering economics, and ROI estimation for the use cases in this repository. All numbers below are **planning estimates**, not commitments. Real costs swing 2-5x based on prompt design, batching, and the chattiness of your environment. Validate against the [validation harness](../concepts/validation-harness.md) on representative data before signing a budget.

Last refreshed 2026-12-30: per-use-case tables re-keyed to the 20 use cases of the [2027 maturity model](../maturity-model/README.md), and the SIEM cost and data-tiering method from the retired UC-29 folded in (section "SIEM Cost and Data Tiering" below).

---

## Pricing Reference (snapshot 2026-09 -- verify before budgeting)

Public list pricing for common production models, as recorded on 2026-09-15 from the vendor pricing page. **This table is dated.** Newer model versions have shipped since the snapshot, and list prices and model names change several times a year; re-check the vendor pricing page and re-run the arithmetic before any budget request. Vendor and reseller discounts vary; enterprise customers often negotiate below list. Cached input pricing (where supported) is materially lower for repeated system prompts.

| Model (2026-09 snapshot) | Input ($/MTok) | Output ($/MTok) | Cached Input ($/MTok) | Notes |
|---|---|---|---|---|
| Frontier tier (Claude Fable 5.1 at snapshot) | $10.00 | $50.00 | $1.00 | Reserve for the hardest reasoning (UC-11 investigation dead ends, UC-19 novel techniques, UC-33 adjudication of privileged links) |
| Large tier (Claude Opus 5 at snapshot) | $5.00 | $25.00 | $0.50 | Default for agentic and coding work |
| Mid tier (Claude Sonnet 5 at snapshot) | $2.00 | $10.00 | $0.20 | Default workhorse for most use cases |
| Small tier (Claude Haiku 4.5 at snapshot) | $1.00 | $5.00 | $0.10 | Triage classification, extraction, routing, in-rule residual verdicts |
| Comparable tiers from other vendors | varies | varies | varies | Check current vendor pricing |
| Self-hosted open-weight (70B class) | infrastructure-only | -- | -- | Roughly $0.50-$2.00/MTok effective on dedicated GPUs at sustained load (planning estimate) |

Cached-input figures assume a cache-read rate of one tenth of input; confirm on the pricing page. The per-use-case tables below use these snapshot tiers ("Small", "Mid", "Large", "Frontier") rather than model names so that a price change is a single multiplication, not a rewrite.

**Prompt caching is the single largest cost lever.** For UC-01 batch analysis, UC-15 guide generation, UC-19 rule authoring -- anywhere the system prompt is large and stable -- caching cuts input cost roughly 10x.

---

## Cost Drivers

Six variables dominate per-use-case spend:

1. **Volume**: alerts/day, rules/portfolio, reports/quarter, residual groups reaching an in-rule model call
2. **Token width**: how much context per invocation (alert payload size, rule body length, batch size, tool results returned to an agent)
3. **Output length**: a one-line verdict vs. a paragraph narrative
4. **Model tier**: small -> mid -> large -> frontier
5. **Cache hit rate**: stable system prompts at >70% hit rate change the math
6. **Agent loop length**: tool calls per investigation; the variable most likely to surprise you

Always compute cost as: `(input_tokens x in_price + output_tokens x out_price) x invocations_per_period`. Apply cache discount to the cached portion of input.

One cost is not on the invoice: **review capacity**. Every A2 use case produces artifacts a human must approve. A program that generates 100 rule PRs a month and has reviewer time for 20 has not saved money; it has built a queue. Budget reviewer hours next to tokens (see [Prerequisite 03](../prerequisites/03-human-element.md)).

---

## Per-Use-Case Cost Estimates

Estimates use a **medium SOC** baseline (1,500 rules, 10,000 alerts/day, 50 active analysts and detection engineers). Scale linearly for your size. All numbers are USD/month at the 2026-09 snapshot prices with reasonable caching; they are upper bounds if prices have fallen since. Former use cases that were merged are listed in the Notes column so old budgets can be reconciled.

### Alert Analysis

| UC | Tier | Invocations/Month | Tokens In/Invocation | Tokens Out/Invocation | Est. Cost/Month | Notes |
|---|---|---|---|---|---|---|
| [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) Detection Portfolio Health and Drift | Mid | ~120 portfolio batches + ~60 drift diagnostics + ~30 temporal explanations | 15-60K (system and rule-metadata block cached) | 1-2K | $45-90 | Absorbs former UC-04 and UC-05. Drift detection and temporal statistics are deterministic; the model only diagnoses and explains |
| [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) Disposition-Driven Rule Tuning | Mid | ~200 per-rule analyses + ~100 tuning proposals | 8-12K | 1.5-2K | $30-55 | Absorbs former UC-02 (cardinality analysis) and UC-30 (A3 mode). A3 mode adds no tokens but adds sampled-audit reviewer time |

**Subtotal: $75-145/month.**

### Posture Assessment

| UC | Tier | Invocations/Month | Tokens In/Invocation | Tokens Out/Invocation | Est. Cost/Month | Notes |
|---|---|---|---|---|---|---|
| [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) Detection Coverage Confidence | Mid | ~600 Detection Strategies x 1 (monthly) + quarterly cross-domain pass | 12-30K (cached: 8K) | 1.5-4K | $35-60 | Absorbs former UC-09. Scoring math is deterministic; the model narrates and flags weak evidence |
| [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) Compliance Detection Mapping | Mid | ~4 framework passes per quarter + new-control deltas | 30K | 4K | $5-15 | Low frequency; spikes when a new framework or overlay publishes |

**Subtotal: $40-75/month.**

### AI-Assisted Triage

This is where costs scale with alert volume and where most budget surprises live.

| UC | Tier | Invocations/Month | Tokens In/Invocation | Tokens Out/Invocation | Est. Cost/Month | Notes |
|---|---|---|---|---|---|---|
| [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) AI Triage and Investigation -- verdict mode | Small (80%) -> Mid (20% escalation) | ~300K alerts | 4K (cached: 3K) | 1K | $250-500 | Tiered model use is critical; otherwise cost 3-5x |
| UC-11 -- entity profile context | none (deterministic) | included above | +0.5K | -- | +$15-40 | The [entity behavior profile](../concepts/entity-behavior-profile.md) is precomputed by cluster jobs; it adds tokens to each verdict but replaces ad hoc baseline queries the agent would otherwise run |
| UC-11 -- investigation mode | Mid + Large on hard cases | ~1.5K investigations x ~15 tool calls | 8K per call (cached system: 6K) | 1.5K per call | $1,500-3,500 | Absorbs former UC-14. Highest cost; biggest variance; cap tool calls. Elastic reported $0.69 per Windows investigation with specialized agents versus $3.42 with one unified agent, and 19 down to 7-9 model calls per alert with stopping checklists (VENDOR-CLAIM, single organization, 2026-07, [token budget](https://www.elastic.co/security-labs/blog/agentic-soc-token-budget-architecture), [fewer calls](https://www.elastic.co/security-labs/blog/ai-agent-optimization-production-scale)) |
| [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) Correlated Incident and Agentic Session Reconstruction | Mid | ~2K clusters | 15K (cached: 10K) | 2K | $80-150 | Cluster size dominates token width. Agentic sessions can produce thousands of alerts per host; summarize deterministically before the model sees them |
| [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) Identity and Non-Human Identity Resolution | Small (classification) + Mid (adjudication) | ~2K ambiguous pairs + weekly classification of ~5K principals | 3K | 0.5K | $20-60 | One-time backfill of the ambiguous band is larger (~$200 for 20K pairs); the model share falls as rules absorb its decisions |
| [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) Reversibility-Gated Response Recommendation | Large | ~300 high-fidelity correlations | 20K | 2K | $30-80 | Invoked only when a correlation crosses the response threshold; token cost is trivial next to the cost of a wrong containment |

**Subtotal: $395-830/month without investigation mode; $1,895-4,330 with it.** Investigation mode dominates.

Former UC-13 (natural-language alert query) is retired as a platform feature; its cost now sits in the platform license, not in this table.

### Rule Content Engineering

| UC | Tier | Invocations/Month | Tokens In/Invocation | Tokens Out/Invocation | Est. Cost/Month | Notes |
|---|---|---|---|---|---|---|
| [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) Investigation Guide Generation | Mid | ~200 (new + modified rules) | 8K (cached: 5K) | 3K | $30-60 | Bulk first-time backfill is a one-time cost (~$500 for 1,500 rules) |
| [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) Detection Review Gate for AI-Era Content | Small + Mid | ~200 PR reviews + observable extraction | 4-10K | 1-2K | $25-50 | Absorbs former UC-16 and UC-31 (AI provenance). Review changed rules plus a rolling sample, not the whole corpus nightly |
| [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) Grounded Detection Authoring | Large (hard) + Mid (drafting) | ~30 authoring runs x ~40 corpus and tool calls + ~50 overlap comparisons | 6-25K (cached corpus context) | 1-5K | $115-260 | Absorbs former UC-17 and UC-34. Corpus API quotas (for example, 200 calls/day on the hosted Security Detections MCP free tier, 40 requests per 10 s on the Detection Explorer API, per existing repo references) bind before tokens do. Budget for regeneration loops |
| [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) AI Agent, MCP, and Coding-Agent Activity Detection | Mid | ~100 agent-spawned alert disambiguations + content drafts | 6K | 1K | $10-30 | The detections are deterministic rules; the model cost is the disambiguation and drafting |
| [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) Continuous Detection Validation | Mid | ~100 rules under test (technique mapping, variant generation, failure diagnosis) | 10K | 3-4K | $25-50 | Absorbs former UC-23. Emulation compute in the isolated environment is a separate line item |
| [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) Log Source Onboarding and Field Drift | Mid | ~10 new sources + drift diagnoses | 20K | 4K | $10-30 | Parser drafts and field-mapping proposals; drift detection itself is deterministic |
| [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) ATT&CK Detection Strategy Re-mapping | Mid | one-time ~24K rule x Analytic matches, then ~500 per ATT&CK release | 2K (cached Detection Strategy context per technique) | 0.3K | $60-120 one-time; $5-15 per release | Batch by technique so the Detection Strategy context is cached |
| [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) Exposure-Window Compensating Detection | Large | ~20 exposures that cannot be patched in time | 30K | 5K | $20-60 | Advisory, patch diff, and asset context in; behavioral hypothesis and rule draft out. Spikes after mass-exploitation events |
| [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) LLM-in-the-Rule | Small | ~50K residual groups after deterministic pre-filter and aggregation | 2K | 0.3K | $100-400 | The only use case whose cost scales with telemetry volume. The deterministic pre-filter is the cost control: if it lets 10x more through, the bill is 10x. Set a per-rule daily budget and fail closed to a plain alert when it is spent |

**Subtotal: $340-955/month, plus ~$500 one-time for UC-15 and $60-120 one-time for UC-36.** UC-39 and UC-19 drive the range.

### Strategic

| UC | Tier | Invocations/Month | Tokens In/Invocation | Tokens Out/Invocation | Est. Cost/Month | Notes |
|---|---|---|---|---|---|---|
| [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) SOC Agent Oversight and Autonomy Calibration | Mid | weekly analysis of sampled agent verdicts and trajectories | 40K | 5K | $10-30 | Humans own oversight; the model summarizes drift and disagreement patterns |
| [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) Detection Program Maturity Assessment and Reporting | Mid | 1 monthly + 1 quarterly | 50K | 10K | $6-13 | Absorbs former UC-10. Synthesis of metrics produced elsewhere |
| [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md) Threat-Informed Detection Backlog | Large (reading and ranking) + Mid (extraction) | per-report mode ~8/month; per-actor mode quarterly; quarterly landscape pass of ~60 reports + ~200 corpus and coverage calls | 25-30K | 4-5K | $20-45 | Absorbs former UC-07, UC-08, UC-21. Corpus calls are free; the reading is not |

**Subtotal: $36-88/month.**

---

## Total Cost Envelope (Medium SOC)

| Block | Lower bound | Upper bound | Notes |
|---|---|---|---|
| Alert Analysis | $75 | $145 | Stable, predictable |
| Posture Assessment | $40 | $75 | Low frequency |
| AI-Assisted Triage (without investigation mode) | $395 | $830 | Scales with alert volume |
| AI-Assisted Triage (with investigation mode) | $1,895 | $4,330 | Investigation mode dominates |
| Rule Content Engineering | $340 | $955 | + ~$560-620 one-time backfills |
| Strategic | $36 | $88 | Negligible |
| **Total without investigation mode** | **$886** | **$2,093** | Typical through Tier 2 |
| **Total with investigation mode** | **$2,386** | **$5,593** | After the UC-11 promotion gate for A3 read-only investigation |

For a small SOC, divide by 3-5. For a large SOC, multiply by 4-8 -- at very large scale, UC-11 investigation mode and UC-39 alone can exceed $30K/month and warrant self-hosted inference (see below).

Using a platform's built-in triage agent instead of building UC-11 moves the cost from tokens to license. The comparison that matters is the platform price against the table above plus the engineering you would not have to do -- and in both cases the evaluation, governance, and deterministic context remain your cost.

---

## SIEM Cost and Data Tiering

This section absorbs the cost content of the retired UC-29. It was retired as a use case because the core work -- measuring per-source cost and volume, mapping which rules depend on which fields, choosing a storage tier -- is deterministic finance and platform work; the model's contribution is limited to explaining trade-offs. The method is still valuable, and it lives here and in [Prerequisite 01: Data Foundations](../prerequisites/01-data-foundations.md).

### Why it matters in 2027

SIEM ingest and retention are often the largest SOC cost after headcount. Analysts reported in 2026 that storing all data in a traditional SIEM is becoming too expensive for some organizations and recommended pairing security data lakes with data pipelines (VENDOR-CLAIM / analyst, Gartner abstract via search snippet, 2026-05, [gartner.com](https://www.gartner.com/en/documents/7893177)). The decoupled pattern -- a pipeline normalizes data into a lake, the SIEM is fed from the lake -- moves cost from ingest to query scan, and the lake does not supply detection logic; it also becomes a high-value target because it holds credentials for every source (PRACTITIONER-OPINION, undated, [TechTarget](https://www.techtarget.com/cybersecurity/tip/The-breakup-Why-CISOs-are-decoupling-data-from-their-SIEMs)).

The agentic-offense evidence pushes the other way on retention. An attacker in one cloud case returned after a 14-day gap, outside any fixed correlation window (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). Cheap tiers are fine for bulk telemetry; the sources that feed correlation and the dormant-return rules need retention long enough to see the return.

### The two failure modes

1. **Ingest everything, drop nothing** -- driven by "we might need it for IR." Cost grows without bound, and the data is consulted only after an incident.
2. **Across-the-board cuts** -- a percentage reduction is demanded and sources are dropped without coverage analysis. Detection regresses silently until an incident lands in the blind spot.

### The method (deterministic first)

For example, in Elastic, the tiers are hot, warm, cold, and frozen, with frozen backed by searchable snapshots in object storage ([Elastic data tiers](https://www.elastic.co/guide/en/elasticsearch/reference/current/data-tiers.html)); the same reasoning applies to any SIEM-plus-lake architecture.

1. **Measure per-source ingest and cost.** Bytes per day per data stream (for example, Elastic stack monitoring per index or data stream), multiplied by the per-tier rate.
2. **Build the rule dependency map.** For every rule, the data streams and fields it reads. [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) maintains this.
3. **Attach rule value.** Signal quality and validation status per rule ([UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)). A rule that fails validation provides no detection value, so its data dependencies carry none from it either.
4. **Classify each source**: load-bearing (several high-signal rules depend on it), supplementary (alternatives exist), IR-only (no rules, but needed for investigation), observability-only (no security purpose).
5. **Filter fields before shifting tiers.** Many environments carry a large share of ingested fields that no rule references (planning assumption; measure yours). Dropping unreferenced fields at ingest (for example, with an Elastic ingest pipeline or an upstream telemetry pipeline) saves money with zero detection impact and should always be phase 1.
6. **Respect latency budgets.** A correlation rule with a 5-minute window does not care whether data lands in 30 seconds or 5 minutes; a rule that drives automated containment does. Tier decisions follow per-rule latency budgets, not blanket assumptions. Agentic-tempo detection makes this tighter, not looser (see the event-to-alert latency SLO in the [maturity model](../maturity-model/README.md)).
7. **Replay the counterfactual.** Before approving a change, replay it against 90 days of alert and incident history: which alerts would have been delayed, which missed, which investigations hampered. This is the strongest evidence for or against a change, and it is a query, not a model call.
8. **Respect retention mandates.** Compliance retention constrains how cheap "cold" can go; combine with [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md).

Where a model helps: drafting the source classification rationale for review, and writing the stakeholder narrative that explains the trade-offs to finance and audit. Both are A1-A2 and cheap (a few dollars per quarter at the snapshot prices).

### Cautions carried over from UC-29

- **Vendor savings claims assume an all-hot baseline.** Reductions of 43% (ReliaQuest case study, [reliaquest.com](https://reliaquest.com/digital-guide/is-siem-still-worth-the-cost)) and up to 80% TCO (Databricks Lakewatch, [databricks.com](https://www.databricks.com/company/newsroom/press-releases/databricks-enters-security-market-launch-lakewatch-new-open-agentic)) are VENDOR-CLAIM, 2026. A SOC that already tiers will see much less.
- **Sampling is risky for low-volume sources.** A 1% sample of 100 events is one event. Sample high-volume noise, never low-volume strategic telemetry such as identity or agent audit logs.
- **Lake search latency is uneven.** Seconds on warm, potentially minutes on frozen or full scans. Test latency against actual rule queries.
- **Tiering creates lock-in.** The warm-tier choice is a new vendor relationship and migration cost.
- **The decision is political.** Finance wants cuts, detection wants coverage, compliance wants retention. The analysis is evidence for the decision, not the decision.
- **Track cost-attribution drift.** A new connector can quietly add hundreds of GB/day to a modest source; monitor per-source cost continuously.

---

## ROI Framing

A fully loaded analyst FTE is often in the range of $150K-$200K/year, about $12K-$17K/month (planning assumption; use your own figure). **One FTE equivalent of saved time pays for the token cost of the entire AI program at a medium SOC, even at the upper bound.** ROI flips negative if:

- Time savings are not measured (Pillar 5 failure)
- AI-generated false negatives create incidents (cost: incident handling + reputational)
- An autonomous action over-contains and causes an outage
- Review work grows faster than the time saved, because AI output exceeds reviewer capacity
- Engineering build cost exceeds run cost by an unrecovered margin

**Plan for 18-month payback** on the engineering investment. Use cases that don't pencil out at that horizon should be deprioritized regardless of how interesting they are.

---

## Cost Levers

When the bill comes in higher than modelled, pull these in order:

1. **Cache the system prompt** (roughly 10x input cost reduction on the cached portion). This alone is the difference between affordable and not affordable for UC-01, UC-15, UC-19, UC-22.
2. **Tier the model**: small models for classification, extraction, and in-rule residual verdicts; mid for reasoning; large and frontier only for hard cases (UC-11 investigation dead ends, UC-19 novel techniques, UC-38). UC-11 verdicts on an all-mid configuration are roughly 3x the tiered bill.
3. **Do it in the query, not the model**: "any check that can be resolved by a query should be a query" (VENDOR-CLAIM, Elastic, 2026, [elastic.co](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents)). Deterministic lookups, joins, and counts cost a fraction of a model call and do not hallucinate.
4. **Trim context width**: send only the fields the use case actually reads. Most alert payloads carry kilobytes of fields the model doesn't need.
5. **Batch where latency-tolerant**: UC-01, UC-06, UC-22 batch well. UC-11 verdicts and UC-38 do not.
6. **Async + offline**: posture scoring and program reporting do not need real-time inference. Run on cheaper compute or nightly windows.
7. **Cap agentic loops**: UC-11 investigation mode needs hard tool-call ceilings (for example, 25 tool calls). Without caps, runaway loops are the most common cost surprise.
8. **Pre-filter before in-rule model calls**: for UC-39, tighten allowlists, redaction, and aggregation so the model sees residual groups, not raw events; give each rule a daily budget.
9. **Sample, don't enumerate**: review on changed rules plus a rolling sample (for example, 5%) is most of the value of a nightly full-corpus pass at a small fraction of the cost.

---

## When to Consider Self-Hosted / Open-Weight Models

External-API costs become structural at:

- UC-11 verdicts on >5,000 alerts/day sustained
- UC-11 investigation mode with >100 investigations/day sustained
- UC-39 with high residual volume across many rules
- Heavily regulated environments where data egress to a hosted API is itself the blocker (see [privacy-and-data-handling.md](privacy-and-data-handling.md))

Approximate breakeven: ~$8K-$15K/month of API spend equates to operating a single multi-GPU node hosting a 70B-parameter-class model at moderate utilization (planning estimate). Below that, hosted APIs are cheaper. Above it, the math depends on whether you have GPU-ops capability in-house.

Open-weight models in the 70B+ class are sufficient for many use cases in this repo *except* UC-19 (authoring) and UC-11 investigation mode (complex agentic reasoning), where frontier quality still matters. A hybrid posture -- open-weight for high-volume classification and in-rule residuals, hosted frontier for hard cases -- is the most cost-efficient configuration above the breakeven threshold.

There is a second reason to keep a self-hosted model that has nothing to do with cost: during one 2026 incident, hosted frontier APIs refused to analyze forensic payloads because of their guardrails (OBSERVED, relayed by Elastic, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). The maturity model places a self-hosted incident-response analysis model at Tier 3-4; budget it as resilience, not as savings. A modest model on existing GPU capacity, or a reserved cloud instance that can be started on demand, is enough.

---

## Budget Template

A starter template you can hand to finance (planning estimates at 2026-09 snapshot prices; re-run before submitting):

```
AI-for-Detection program -- annual budget request

Inference (hosted API, list pricing, no negotiated discount):
  Alert Analysis block                 $1,300
  Posture Assessment block               $700
  Triage block (without investigation)  $7,500
  Rule Content block                    $7,800 + $600 one-time
  Strategic block                        $750
  Subtotal                             $18,050 + $600
  Add 30% headroom for spikes           $5,415
  TOTAL inference                      $23,465 + $600

Engineering (build):
  Year 1: 1.0 FTE detection-eng-AI specialist  $200,000
  Year 2: 0.5 FTE sustained                     $100,000

Validation harness + governance:
  Tooling + golden-set maintenance              $25,000
  (includes trajectory grading for agentic use cases)

Optional resilience:
  Self-hosted IR analysis model (on demand)     scope locally

Total Year 1 (excluding optional)              $249,065
Expected savings (1.0 analyst FTE equivalent)  $180,000
Net Year 1                                     -$69,065
Total Year 2                                   $148,465
Net Year 2                                     +$31,535  (positive once build cost amortizes)
```

If the math doesn't work in your environment, the right move is to scope down, not to skip the financial modelling. A program that delivers 60% of the catalog at break-even is a better outcome than 100% of the catalog at a loss. Start with the use cases at your current DEBMM tier; the [Roadmap](../maturity-model/roadmap.md) gives the order.
