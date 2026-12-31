# Playbook 09: Monthly Program Review and Quarterly Maturity Assessment

| | |
|---|---|
| Trigger | Monthly: first week of the month. Quarterly: first month of each quarter, in place of that month's review |
| Owner | DE lead; attendees: DE team, SOC lead, use-case owners; quarterly adds the accountable executive |
| Time | Monthly: 60 minutes plus 2 hours preparation. Quarterly: half a day |
| Uses | [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md), [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md), [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), [Self-assessment](../maturity-model/self-assessment.md), [roadmap](../maturity-model/roadmap.md), transforms TF-15 to TF-18 |

## Outcome

Monthly: one page that says whether detection is getting better, with numbers from the rollups, and a backlog re-ordered against the current threat picture. Quarterly: a scored self-assessment against the AI-Extended DEBMM, the promotion and demotion decisions for the next quarter, and the roadmap stage you are in.

## Monthly review

**Preparation (DE lead, with UC-22 drafting at A2):**

1. **Pull the numbers** from the rollups for the month versus the previous month:

   | Number | Source |
   |---|---|
   | Alerts, closed as FP share, agent-closed share | [TF-16](../transforms/tf-16-rule-alert-daily.md) |
   | Rules silent more than 7 days; rules past `review_by` | TF-16 plus `lookup-rule-inventory` |
   | p95 event-to-alert latency for critical rules | TF-16 `latency_pct_s` |
   | Correlation clusters, and the false-merge rate from weekly samples | [TF-15](../transforms/tf-15-correlation-cluster-daily.md), sample sheet |
   | Rules validated in the last 30 days, share of enabled rules | [TF-18](../transforms/tf-18-rule-validation.md) |
   | Source outages and field drops, hours affected | [TF-17](../transforms/tf-17-datasource-health-hourly.md) |
   | Tuning changes merged, alerts removed, true positives removed | Tuning log ([Playbook 03](03-weekly-tuning-loop.md)) |
   | New rules shipped, first-30-day FP rate by provenance (human, AI-assisted, AI-generated) | Rule repository plus TF-16 |
   | KEV lane: median disclosure-to-rule time, rules past expiry | Advisory tickets ([Playbook 06](06-kev-drop-to-compensating-detection.md)) |
   | Triage agent: override rate, false escalation, audit disagreement | [Playbook 05](05-operating-the-triage-agent.md) weekly lines |
   | Transform health: hours any transform was stale | Transform health rule history |
   | Model spend versus estimate | Provider billing ([Cost Models](../docs/cost-models.md)) |

2. **Draft the one-pager (AI, A2).** Give UC-22 the table and ask for a draft that cites each number's source. Every sentence that states a number must point at a cell in the table; delete any that does not.
3. **Refresh the backlog (AI, A2).** Run UC-35 over the month's threat reports: candidate detection ideas mapped to your coverage (UC-06), each with a source link and date. A DE triages them into the backlog.

**Meeting agenda (60 minutes):**

1. Numbers that moved the wrong way, and the owner of each (15 min).
2. The delegation register: any trigger fired, any promotion pending ([Playbook 08](08-promote-or-demote-an-ai-use-case.md)) (10 min).
3. Backlog: top 10 re-ordered by threat relevance and coverage gap (20 min).
4. Retirement candidates: rules past `review_by` with no true positives (10 min).
5. Decisions recorded (5 min).

**You should see** at the end: an owner and a date on every red number, the backlog top 10 agreed, and the one-pager published.

## Quarterly assessment

1. **Score the self-assessment.** Each DEBMM behavior on the five-level scale with evidence links; the five cross-cutting dimensions; the gating-rule check (Part C). Use the [Self-assessment](../maturity-model/self-assessment.md) worksheet, or the DEBMM assessment tool if you use it for the core tiers.
   **You should see:** achieved DEBMM tier (the highest tier where every behavior in it and below is at least Defined), each AI use case's current level against its ceiling, and any gating-rule violation named.
2. **Gating violations first.** Any use case running above what its behavior supports is demoted now, not at the next quarter.
3. **Promotions for next quarter.** Only use cases whose evidence is already in shadow data are candidates.
4. **Roadmap stage.** Confirm which [roadmap](../maturity-model/roadmap.md) stage you are in and the next three foundations to build. Foundations before AI: if Tier 1 behaviors are below Defined, the next quarter's work is Tier 1.
5. **Precompute and cost review.** Transform checkpoint durations and cluster cost; retire transforms whose consumers were retired.
6. **Record** the scores, decisions, and the next review date.

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Numbers cannot be pulled | A rollup missing or stale | That is the first finding; fix the precompute layer before the next review |
| Every number is green every month | Targets too loose or the wrong numbers | Add the true-positives-removed and false-merge numbers; they are rarely green by accident |
| Assessment scores rise with no new evidence | Self-report bias | Require an evidence link per score; have someone outside the team audit one tier per quarter |

## What gets recorded

The monthly one-pager, the backlog changes, the quarterly scored assessment, and register updates. Over a year these are the program's evidence of maturity.
