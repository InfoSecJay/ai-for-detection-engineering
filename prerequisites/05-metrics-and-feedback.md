# Pillar 5: SOC Metrics and Feedback Loops

> **Core principle:** "You are ready for AI if you can, after adding AI, answer the 'what got better?' question." (Chuvakin's AI-ready SOC framing; see the [Prerequisites overview](README.md).)

If you cannot measure current performance with real numbers, you cannot tell whether AI improved it. Every vendor will show an impressive demo. The only question that matters is whether the detection program got measurably better at its job.

In the [2027 Maturity Model](../maturity-model/README.md) this pillar is hard from Tier 1 (baselines gate A2) and supplies the evidence for every promotion and demotion in the [Roadmap](../maturity-model/roadmap.md): A3 needs documented FP reduction with no coverage loss, and Tier 4 containment needs an over-containment rate. It carries the DEBMM behaviors "Creating a baseline" (Tier 1), "Continuously tuning and reducing false positives" (Tier 2), "Triaging false negatives" (Tier 3), and "Continuous improvement" (Tier 4).

What changed for 2027:

- **Speed metrics moved from triage to the whole loop.** Validation speed, exposure-to-detection time, and event-to-alert latency matter more than how fast an analyst clicks "close" (section 5.3).
- **MTTD and MTTR are contested** once agents triage (section 5.4).
- **Agents are measured on precision, false escalation, and the evidence behind verdicts,** and containment on how often it was unnecessary (section 5.5).
- **Golden-set design lives in one place:** [Validation Harness](../concepts/validation-harness.md). This pillar covers what to measure and how to close the loop (section 5.2).

---

## 5.1 Establish Baselines Before AI Deployment

Before deploying any AI to a workflow, record the current state of that workflow. Without a "before", every claim about AI is anecdotal.

### Core baselines

| Metric | Definition | Notes |
|---|---|---|
| **Time to triage** | Alert creation to disposition, P50/P90 per rule category | Break down: queue wait, active investigation, waiting on enrichment, escalation |
| **FP rate per rule** | FP dispositions / all dispositions, per rule | Never only as an aggregate: a 30% overall rate can hide rules at 90% |
| **Alert volume** | Per day, per category and severity, per analyst per shift | Trend matters more than level |
| **Analyst agreement** | Share of sampled alerts where two analysts reach the same disposition | Below 80% means the process is ambiguous ([Pillar 2](02-process-maturity.md)) |
| **Escalation rate** | Share escalated beyond first-line triage | High rates often mean missing context or authority |
| **Event-to-alert latency** | Event time to alert creation, p95 per rule | Query and SLO targets in [Pillar 1, section 1.2](01-data-foundations.md#12-time-event-time-ingest-time-and-the-latency-slo) |

### How to capture them

Pull the last 90 days of dispositions from structured case data ([Pillar 2, section 2.3](02-process-maturity.md#23-structured-case-management)) and build a dashboard that stores weekly snapshots; that dashboard becomes the AI performance monitor.

```esql
// For example, in Elastic: time to triage and FP share per rule over 90 days,
// split by who closed the alert. Field names for closing reason and closer
// vary by version and by how your case workflow writes them -- verify first.
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 90 days AND kibana.alert.workflow_status == "closed"
| EVAL triage_min = DATE_DIFF("minutes", @timestamp, kibana.alert.workflow_status_updated_at)
| EVAL is_fp = CASE(kibana.alert.workflow_reason == "false_positive", 1, 0)
| STATS p50_triage = PERCENTILE(triage_min, 50),
        p90_triage = PERCENTILE(triage_min, 90),
        closed = COUNT(*),
        fp = SUM(is_fp)
    BY kibana.alert.rule.uuid, kibana.alert.rule.name, closed_by_type
| EVAL fp_pct = ROUND(fp * 100.0 / closed, 1)
| SORT closed DESC
```

`closed_by_type` (human, agent, playbook) is a field your case workflow must write ([Pillar 2](02-process-maturity.md)); without it you cannot separate agent performance from analyst performance.

### The baseline document

| Metric | Current value | Period | Source | Notes |
|--------|--------------|--------|--------|-------|
| Median triage time (phishing) | 11 min | Last 90 days | Case data | Excludes after-hours |
| FP rate (phishing rules) | 62% | Last 90 days | Dispositions | Dominated by two rules |
| Median triage time (endpoint) | 23 min | Last 90 days | Case data | Manual EDR pivots |
| p95 event-to-alert (endpoint behavior) | 4 min | Last 30 days | Alerts index | Feeds containment |
| Analyst agreement | 74% | 200 sampled alerts | Manual audit | Phishing highest |

Values are illustrative. Guard this document: every "AI saved us X minutes" claim is measured against it.

---

## 5.2 Golden Sets: Where They Live

No AI workflow reaches production without a golden set -- expert-validated cases with known-correct answers -- and no prompt, model, or tool change ships without re-running it. Construction, structure, metrics per use-case type, trajectory grading, the correlation golden set, regression gates, and the eval runner are all in [Validation Harness](../concepts/validation-harness.md); per-use-case sets and runners are in [`examples/`](../examples/). The enforcement side (the harness as a release gate) is in [Pillar 6, section 6.6](06-agent-infrastructure.md#66-evaluation-harness-and-golden-sets-as-a-gate-tier-2-hard-trajectories-at-tier-3).

What this pillar requires of them:

- **One per AI use case**, sized and refreshed per the harness doc, with cases the agent got wrong in production added every quarter.
- **Scores reported against the baseline**, not in isolation: the golden-set result says the agent is accurate; the baseline says whether that made anything better.
- **Thresholds written before the run** and tied to the error budget ([Pillar 3](03-human-element.md#31-leadership-must-accept-probabilistic-outcomes)).

---

## 5.3 Detection Engineering Metrics for 2027

These measure whether the detection program keeps up with adversaries who move at machine speed and with AI that produces more content than humans can check.

| Metric | Definition | Why it matters in 2027 | Hard from |
|---|---|---|---|
| **Validation speed** | Time from a candidate rule (human or AI) to a validated, deployed rule: PR opened to tests passed to production | AI made drafting cheap; validation is the constraint. A vendor framing: measure validation speed, not alert volume (VENDOR-CLAIM, 2026-06-11, [Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html)) | Tier 2 |
| **Review queue depth** | AI-produced artifacts awaiting review, and their age | Signals that generation has outrun reviewer capacity ([Pillar 3](03-human-element.md#33-the-reviewer-role-and-the-verification-burden)) | Tier 2 |
| **Exclusion parity / FP on first deploy** | For AI-drafted rules: share whose exclusions match what a reviewer required, and FP rate in the first 14 days | Syntax validity is not detection quality: reported 95.9% syntax validity vs 8.9% exclusion parity for LLM Sigma (OBSERVED research, 2025, [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)) | Tier 2 |
| **Documented FP reduction** | FP rate per rule before and after each tuning change, with the coverage test still passing | DEBMM Tier 2 behavior; the evidence that lets bounded auto-tuning reach A3 ([UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)) | Tier 2 |
| **Rule decay** | Rules whose positive test now fails, whose data source went quiet, or whose firing pattern changed without a rule change | Content decays faster when attackers rebuild tooling until it evades; silent rules are invisible failures ([UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)) | Tier 2 |
| **FN triage throughput** | False negatives logged (from incidents, purple team, external validation, hunts), median days to a validated rule, share closed in content | DEBMM Tier 3; the only metric that counts what you missed ([Pillar 2, section 2.8](02-process-maturity.md#28-false-negative-triage)) | Tier 3 |
| **Exposure-to-compensating-detection time** | Disclosure of a vulnerability on an exposed asset to a tested compensating detection in production; and share of such exposures covered within N hours | Mean time-to-exploit was about -7 days in Mandiant's data (OBSERVED, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)); target hours ([UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md)) | Tier 3 |
| **Event-to-alert latency** | p95 from event time to alert, per rule and per correlation family | Machine-speed intrusions peaked at 33 alerts per minute on one host (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)); a 15-minute alert pipeline loses that race | Tier 3 |
| **Correlation false-merge and over-split rate** | On the correlation golden set: incidents wrongly merged or split, for deterministic rules and for any LLM grouping | No published false-merge rates exist for LLM grouping; measure your own ([Validation Harness](../concepts/validation-harness.md#correlation-golden-set)) | Tier 3 |
| **Benign-agent FP rate** | Alerts whose process tree includes a sanctioned coding agent, by disposition | Coding agents trip endpoint behavior rules, with blocks concentrated in credential access and execution (OBSERVED, vendor telemetry, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)); tune known-good signatures, never exempt risky outcomes by parent | Tier 2 |

---

## 5.4 Are MTTD and MTTR Vanity Metrics Now?

The Google Cloud Security Podcast asked in February 2026 whether MTTD and MTTR become "vanity metrics" once agents triage (PRACTITIONER-OPINION, EP264, 2026-02-23, [Cloud Security Podcast](https://cloudsecuritypodcast.libsyn.com/2026/02)). The concern is sound:

- **MTTR collapses trivially when an agent closes alerts in seconds.** It measures how fast the queue empties, not whether the closures were right. An agent that closes everything has excellent MTTR.
- **MTTD is only measurable for what you detected.** It says nothing about the attacks you missed, and mean values hide the tail that matters.
- **Both reward speed without accuracy,** the exact trade AI makes cheap.

This repository's position: keep them, demote them, and never report them alone.

| Instead of | Report |
|---|---|
| MTTR across all alerts | Time to triage split by `closed_by` (human, agent, playbook), paired with the sampled false-closure rate for agent closures |
| MTTD | Event-to-alert latency p95 for detected activity, plus FN triage throughput for what was missed, plus exposure-to-compensating-detection time |
| Alerts handled per analyst | Validation speed and review queue depth |
| Mean time to contain | Time to contain for true positives, paired with the over-containment rate |

A speed metric without its paired accuracy metric is not a result.

---

## 5.5 Agent-Specific KPIs

SOC-level metrics say whether outcomes improved; agent KPIs say whether the agent is a reliable component. Measure on the golden set before deployment and on sampled production decisions after.

| KPI | Definition | Notes |
|---|---|---|
| **Precision of escalations** | Escalated alerts that were true positives / all escalations | Low precision moves the flood from the queue to the escalation path |
| **False escalation rate** | Benign alerts the agent escalated / benign alerts handled | Measured separately from misses ([Pillar 6](06-agent-infrastructure.md#66-evaluation-harness-and-golden-sets-as-a-gate-tier-2-hard-trajectories-at-tier-3)) |
| **False closure rate** | True positives the agent closed or recommended closing / true positives handled | The costly error; breaching the budget demotes the workflow |
| **Unsupported-claim rate** | Verdicts citing evidence with no matching tool call in the trajectory | Elastic's benchmark caps answers given without the required tool evidence at 6/10 (VENDOR-CLAIM, 2026-08-05, [Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)) |
| **Trajectory score** (Tier 3) | Graded investigation path: required tools called, nothing critical skipped | Alert-Bench argues evaluation must examine trajectories (OBSERVED research, 2026-12, [arXiv 2612.08243](https://arxiv.org/pdf/2612.08243)) |
| **Confidence calibration** | Stated confidence vs observed accuracy per bucket | An overconfident agent makes confidence thresholds meaningless |
| **Analyst override rate** | Agent proposals rejected or modified | Too high: the agent is wrong. Below about 3%: check for rubber-stamping |
| **Coverage** | Share of alerts the agent processes; share handled at each delegation level | Expansion should follow evidence, not schedule |
| **Latency and failure rate** | Time per alert; errors, timeouts, refusals, malformed output | Failures fall back to human triage; refusals on forensic content are a known failure mode ([Pillar 6](06-agent-infrastructure.md#69-a-self-hosted-model-available-for-incident-response-tier-3)) |
| **Over-containment rate** (Tier 4) | Automated or agent-recommended containments later judged unnecessary / all containments | In one preprint a frontier IR agent contained 100% of true threats with an 82.5% false-positive rate (OBSERVED research, 2026-01, [arXiv 2601.21083](https://arxiv.org/html/2601.21083)); a demotion trigger for [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) |
| **Verdict drift** | Change in the agent's disposition mix for the same rule over time, with no change in the rule or environment | Model or prompt changes show up here first ([UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md)) |

### KPI dashboard (illustrative targets)

| KPI | Target | Current (7-day) | Trend |
|-----|--------|-----------------|-------|
| False closure rate (sampled) | < 2% | 1.1% | Stable |
| False escalation rate | < 15% | 12.4% | Declining |
| Unsupported-claim rate (sampled) | 0 | 0 | Stable |
| Calibration error | < 5 points | 3.2 | Stable |
| Median processing time | < 60 s | 34 s | Improving |
| Analyst override rate | 3-15% | 11.2% | Declining |
| Failure rate | < 1% | 0.4% | Stable |

Review weekly. A breached threshold triggers investigation and, per the [Roadmap](../maturity-model/roadmap.md), automatic demotion of that workflow.

---

## 5.6 Close the Feedback Loop

### The loop

```
Alert fires
  -> Agent triages: disposition, confidence, evidence (tool calls)
  -> Human approves, rejects, or modifies (A2), or samples (A3)
  -> Feedback logged as structured data with a reason code
  -> Feeds:
      1. Agent tuning (prompt, tools, thresholds) -- re-run golden set before release
      2. Detection tuning (FP patterns, severity) -- UC-03, with coverage test
      3. Golden set (new hard cases)
      4. FN triage (misses found in review or incidents)
      5. Baselines and KPIs
```

### Triage results feed detection tuning

AI-assisted triage at scale produces structured disposition data that detection engineers can use:

```
Agent triages 500 alerts for Rule X over 30 days (dispositions confirmed by sampling):
  - 310 FP (62%), 140 BTP (28%), 50 TP (10%)

Patterns in the 310 FPs:
  - 180: host in the build-server asset group AND parent is the CI runner process
  - 95:  identity_class == "service" for three named deployment identities
  - 35:  miscellaneous

Proposals for detection engineering (each a PR with a positive test still passing):
  1. Narrow exception: CI runner parent on build-server hosts only (removes 58% of FPs)
  2. Narrow exception for the three named deployment identities, with expiry
     -- not a blanket service-account exclusion, which would blind the rule
     to non-human identity abuse
  3. Review the remaining 35 by hand
  4. Re-measure FP rate after 14 days and record the reduction (DEBMM Tier 2 evidence)
```

The AI finds the patterns; a detection engineer validates and merges the exceptions. Bounded auto-application is an A3 mode that must be earned ([UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)).

### Analyst feedback mechanisms

- **Agree:** one click, logged automatically.
- **Disagree:** required reason code (missed context, outdated information, wrong disposition, confidence wrong, unsupported claim), the correct disposition, optional note.
- **Cadence:** weekly review of disagreements by the agent supervisor; monthly review of AI-driven tuning proposals by detection engineering; quarterly golden-set refresh, baseline update, and error-budget review.

### Feedback loop traps

1. **Automation bias.** Reviewers start approving without reading. Watch override rates; seed known-wrong agent outputs periodically and check they are caught.
2. **Poisoned ground truth.** Agent closures that are never sampled become the labels the next tuning cycle learns from. Sample agent closures and keep them distinguishable in the data.
3. **Correlation starvation.** Alerts closed by an agent must still feed correlation; filtering correlation to open alerts hides exactly the low-and-medium piles that agentic intrusions produce (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
4. **Feedback drift.** Inconsistent reviewer labels make the data noisy; measure agreement on review tasks too.
5. **Stale golden set.** It stops reflecting current attacks and the environment; refresh quarterly.
6. **Optimizing one number.** Speed alone hurts accuracy; accuracy alone makes the agent escalate everything. Report pairs (section 5.4).

---

## 5.7 Hard vs Nice-to-Have by Tier

| Item | Tier 0 | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---|---|---|---|---|
| Baselines per rule: volume, TP/FP, time to triage | Nice | Hard | Hard | Hard | Hard |
| Dispositions split by `closed_by` (human, agent, playbook) | -- | Hard | Hard | Hard | Hard |
| Golden set per AI use case, scored against the baseline | -- | Nice | Hard | Hard | Hard |
| Agent KPIs incl. false escalation, false closure, unsupported claims | -- | Nice | Hard | Hard | Hard |
| Documented FP reduction per tuning change with coverage test | -- | Nice | Hard | Hard | Hard |
| Validation speed, review queue depth, rule decay, benign-agent FP rate | -- | -- | Hard | Hard | Hard |
| FN triage throughput; exposure-to-compensating-detection time; event-to-alert latency SLO | -- | -- | Nice | Hard | Hard |
| Trajectory scores; correlation false-merge rate | -- | -- | Nice | Hard | Hard |
| Over-containment rate; promotion and demotion evidence log | -- | -- | -- | Nice | Hard |

---

## 5.8 Self-Assessment Questions

1. **Do you have 90-day baselines** for triage time, FP rate per rule, and volume, by category?
2. **Can you separate agent closures from human ones** in every metric?
3. **Does each AI use case have a golden set** run before every change, scored against the baseline?
4. **Do you track false escalation, false closure, and unsupported claims** for each agent?
5. **Do you know your validation speed** and how many AI-produced artifacts are waiting for review?
6. **Do you count false negatives,** and how long it takes to close each one in content?
7. **How long does it take from disclosure of a vulnerability on an exposed asset to a compensating detection in production?**
8. **Can you answer "what got better?"** with before-and-after numbers that pair speed with accuracy?

**Scoring:** questions 1-2 are hard at Tier 1; 3-5 at Tier 2; 6-7 at Tier 3; 8 at every tier (see 5.7).

---

## Key Takeaway

Metrics are the mechanism that decides whether AI is worth it and how far to trust it. Baselines say whether anything improved; golden sets say whether the agent is right; detection metrics say whether the program keeps pace with machine-speed attackers; paired speed-and-accuracy reporting stops agents from gaming the dashboard. The most common AI failure is not "the AI was bad" -- it is "we never measured, so we don't know."

Measure before. Measure during. Measure after. Pair every speed number with an accuracy number. Close the loop into content.

---

## References

- Google Cloud Security Podcast, [February 2026 episodes](https://cloudsecuritypodcast.libsyn.com/2026/02) (EP264, 2026-02-23)
- Splunk, [Defending in the post-Mythos era](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html) (2026-06-11, vendor view)
- CTID, [SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) (APAC 2025)
- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) (2026-03-24)
- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11); [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13); [agentic SOC benchmarking](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) (2026-08-05)
- Sophos X-Ops, [agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (2026-06 data)
- arXiv, [2612.08243 Alert-Bench](https://arxiv.org/pdf/2612.08243) (2026-12); [2601.21083](https://arxiv.org/html/2601.21083) (2026-01, preprint)
