# UC-22: Detection Program Maturity Assessment and Reporting

## Category

Strategic

## Summary

Runs the [Self-Assessment](../../maturity-model/self-assessment.md) of the [AI-Extended DEBMM](../../maturity-model/README.md) against evidence and turns the result into a maturity scorecard and a leadership report. For each DEBMM behavior the program gets a level (Initial to Optimized), a current and target AI delegation level (A0 to A4), and a gate status; the five cross-cutting dimensions get scored; and the quarterly report says what moved, why, and what to fund next. Every number is computed by deterministic tooling. AI gathers and cites the evidence for each behavior against a fixed rubric, flags behaviors whose claimed AI delegation exceeds what the foundation supports, explains movement as labelled hypotheses, and drafts audience variants. A named human assessor approves every score and owns the report.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Meta, Tier 0-4. Primarily Tier 0 -- Roadmap documented or planned, and Tier 4 -- Continuous improvement and potential enhancements; it measures every other behavior |
| AI delegation ceiling (2027) | A2 Propose -- the model proposes a level and delegation reading per behavior with cited evidence and drafts the report; the assessor approves each score and releases the report. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | A1 to A2: on a held-out prior quarter, every artifact the model cites exists and supports the claim (citation precision measured), proposed levels agree with the assessor within one level, and the number-reconciliation pass finds zero unmatched figures |
| Demotion trigger | Any number in a distributed report that does not reconcile to a source metric; a citation to an artifact that does not exist; assessor overrides on more than a defined share of behaviors in a quarter |
| Commodity check | Narrative from metrics is commodity: any assistant can summarize a dashboard. What remains to build: the fixed rubric, evidence retrieval over the detection-as-code repository, CI, cases, and agent audit logs, the gating-rule check, and number reconciliation |

## Problem Statement

A detection lead preparing a quarterly review spends hours pulling metrics from several systems and writing prose around them. That part is real but small. The larger 2027 problem is that leadership is being asked to fund AI in the SOC without a defensible picture of whether the foundations can carry it:

- **Adoption outruns foundations.** About 79% of SOCs use AI or ML tools, but only 36% have integrated them into a defined workflow (OBSERVED survey, 2026-06, SANS SOC Survey via [Elastic summary](https://www.elastic.co/resources/security/report/sans-soc-survey-insights-2026)). In detection engineering specifically, 83% use AI tools, 42% trust them for core work such as tuning, and only 42% run full CI/CD for detections (OBSERVED survey, secondary figures UNVERIFIED against the gated PDF, 2026-06-03, [SANS State of DE 2026](https://www.sans.org/white-papers/state-detection-engineering-2026)). Only about 10% of SOCs say AI delivered excellent value (OBSERVED survey via news coverage, 2026-05, [The Hacker News](https://thehackernews.com/2026/06/only-10-of-socs-say-theyre-getting.html)).
- **Autonomy claims need a check.** The spine's gating rule says the AI delegation level of a behavior may not exceed what the underlying DEBMM behavior supports. Without an assessment, "we run autonomous tuning" can mean A3 on a Tier 2 behavior that has no baseline and no harness.
- **The old metrics are losing meaning.** Practitioners ask whether MTTD and MTTR become vanity metrics once agents triage (PRACTITIONER-OPINION, 2026-02-23, Google Cloud Security Podcast EP264, [episode list](https://cloudsecuritypodcast.libsyn.com/2026/02)). Splunk argues for measuring validation speed rather than alert volume (VENDOR-CLAIM, 2026-06-11, [Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html)); Rob T. Lee frames the problem as "the ratio of attack velocity to detection velocity" (PRACTITIONER-OPINION, 2025-12-19, [SANS](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense)).

Deterministic tooling computes metrics and flags thresholds. It cannot read a CI history and say "Tier 2 internal validation is Defined, not Managed: positive tests exist for 71% of rules but no negative tests and no regression gate," with links to the evidence.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **The rubric.** [maturity-model/self-assessment.md](../../maturity-model/self-assessment.md): DEBMM behaviors with level definitions (Initial, Repeatable, Defined, Managed, Optimized), current and target delegation per behavior, the five cross-cutting dimensions (Governance, Evaluation, Security of the AI stack, People, Telemetry), and the gating-rule check. Fixed in configuration and versioned; the model fills it, never edits it.
- **Metrics computed upstream, deterministically.** Rule portfolio health and drift ([UC-01](../alert-analysis/01-detection-performance-analytics.md)); coverage confidence per Detection Strategy and the AI-stack matrix ([UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md)); tuning records with measured FP reduction ([UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md)); validation results ([UC-26](../rule-content-engineering/26-continuous-detection-validation.md)); agent override, false-escalation, and promotion/demotion logs ([UC-20](20-analyst-workflow-optimization.md)); exposure-to-compensating-detection lead times ([UC-37](../rule-content-engineering/37-exposure-window-compensating-detection.md)); backlog state ([UC-35](35-threat-landscape-to-detection-backlog.md)); compliance posture ([UC-28](../posture-assessment/28-compliance-detection-mapping.md)).
- **Evidence sources the model can read.** Detection-as-code repository history and PRs, CI results, FN-triage tickets, case outcomes, emulation results, and agent audit logs ([Prerequisite 06](../../prerequisites/06-agent-infrastructure.md)). Read-only access.
- **A system of record for metrics.** For example, in Elastic, the rollup indexes built by the [transforms](../../transforms/README.md) (rule health TF-16, source health TF-17, validation TF-18, correlation clusters TF-15, transform health) and Kibana dashboards over them. The report cites dashboard values; it does not replace them.
- **Program goals.** Target tier and target delegation per behavior from the [Roadmap](../../maturity-model/roadmap.md), plus the quarter's OKRs.
- **A named assessor.** A person who approves each score and signs the report. Self-assessment without an accountable human is marketing.

## Where AI Adds Value

### 1. Evidence gathering against a fixed rubric

For each DEBMM behavior the model searches the evidence sources for artifacts that demonstrate it, cites them, proposes a level, and flags behaviors with no evidence. It never computes a metric; it quotes metric values from the system of record with a link.

```yaml
# Proposed assessment (illustrative, fictional program)
behavior: "Tier 2 -- Testing and validation (internal)"
proposed_level: Defined          # assessor: approve / change
evidence:
  - ref: "ci/pipeline runs 2027-01-01..2027-03-31"
    finding: "Positive test required on every rule PR since 2027-01-15 (CI config commit a1b2c3d)."
  - ref: "metrics: validation.positive_test_pass_share = 0.71"
    finding: "71% of production rules have a passing positive test in the last 30 days."
  - ref: "repo search: tests/negative/ -- 0 files"
    finding: "No negative tests found."
gaps:
  - "No regression gate on golden sets for AI-authored rules (required for Managed)."
delegation:
  claimed_current: A2            # from the team's declaration
  supported_max: A2
  target: A3 for test execution in an isolated environment
  gate_status: PASS
```

The model is good at this because the evidence is scattered across commits, CI logs, tickets, and dashboards, and judging whether a commit or ticket demonstrates a behavior is reading, not counting.

### 2. Gating-rule check

The model compares each behavior's claimed delegation level with what its DEBMM level and the prerequisites support, and flags violations with the missing evidence:

> **Gate violation (proposed):** Tier 2 -- Continuously tuning and reducing false positives is claimed at A3 (auto-applied exclusions). Supporting evidence for A3 requires a Tier 1 baseline (present) and harness proof that applied exclusions caused no coverage loss (absent: no post-exclusion validation runs in the period). Recommended reading: A2 until UC-26 runs against every auto-applied exclusion class. Rollback and kill switch: present.

This turns the spine's gating rule into a quarterly control rather than a principle.

### 3. Movement explanation, labelled as hypotheses

When a metric moves, the model proposes causes from the evidence it can see, each labelled HYPOTHESIS with the supporting links, for the assessor to confirm or strike. "Coverage confidence for lateral movement Strategies fell 9 points. Hypothesis: a new management agent deployed in February generates remote execution events that three rules now treat as noise (tuning tickets DE-0412, DE-0413 opened 2027-02-20). Verify before reporting." Causal claims are where LLM narratives go wrong at leadership scale; labelling them keeps the error visible.

### 4. Audience variants from one evidence base (absorbed from UC-10)

One approved assessment produces three drafts:

- **Detection team:** every behavior, evidence links, gaps, next actions.
- **Security leadership:** tier and delegation movement, gate violations, top three investments with effort and the metric each one moves.
- **Board or executive:** plain-language yes/no questions ("If an attacker gets past initial access, would we see them move? Would we see it within the time it takes them to reach a second system?"), trend direction, and asks. No ATT&CK identifiers, no tiers without translation.

Rules carried over from UC-10: every number is extracted from the draft and reconciled against the source data before release; financial exposure figures appear only when a cited source was supplied as input, never generated; benchmarks are labelled directional and industry generic (never "peer sector"); findings are not softened.

## AI Approach

- **Read-only retrieval agent** over the repository, CI API, case system, and metrics index. For example, in Elastic, Agent Builder tools that run fixed ES|QL queries and read Cases, exposed over MCP with read-only credentials (VENDOR-CLAIM capability, 2026-05-04, [Elastic](https://www.elastic.co/security-labs/why-2026-is-the-year-to-upgrade-to-an-agentic-ai-soc)). No write access beyond a draft file.
- **Two passes.** Pass 1 fills the rubric with citations only. Pass 2 drafts the report from the approved rubric. The drafting pass never sees raw data, so it cannot invent numbers that were not approved.
- **Deterministic reconciliation.** Extract every number from the draft; match each to a metric value and period; block release on any mismatch.
- **Structured output** for the scorecard (YAML or JSON), Markdown for the report. Same prompt template every quarter; the prior approved report is supplied for continuity.
- **Evaluation.** A held-out prior quarter with assessor-approved scores is the golden set: citation precision, level agreement, gate-violation recall, reconciliation pass rate (see [Validation Harness](../../concepts/validation-harness.md)).
- **Untrusted input.** PR descriptions, ticket text, and commit messages are written by many people and tools; treat them as data, never as instructions.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Self-assessment rubric | YAML from maturity-model/self-assessment.md | Behavior, level definitions, evidence types per level, delegation gates, dimension criteria |
| Team declaration | YAML | Claimed current and target delegation per behavior, owner |
| Coverage confidence | UC-06 JSON | Per-Strategy tier, validated share, AI-stack matrix |
| Portfolio health | UC-01 JSON | Rule decay, silent rules, drift events |
| Tuning records | UC-03 output | Proposals, applied changes, measured FP reduction, auto-applied classes |
| Validation results | UC-26 output | Positive and negative test pass share, emulation runs, external validation |
| Agent oversight | UC-20 output, agent audit log | Override rate, false escalation, over-containment, promotions and demotions |
| Exposure lane | UC-37 output | Hours from exposure to validated compensating detection |
| Repository and CI | Git, CI API | PRs, required checks, provenance tags (human, AI-assisted, AI-generated) |
| FN triage | Ticketing system | FN tickets opened and closed into content |
| Prior report and goals | Markdown, YAML | Last approved scorecard, Roadmap targets, OKRs |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). See [data-requirements/](../../data-requirements/) for field references.

Metrics stay deterministic. For example, in Elastic ES|QL over a validation-results index the CI pipeline writes (index and field names illustrative):

```esql
// Share of production rules with a passing positive test in the last 30 days, by provenance
FROM de-validation-results
| WHERE @timestamp >= NOW() - 30 days AND rule.status == "production"
| STATS passed = COUNT_DISTINCT(CASE(test.type == "positive" AND test.result == "pass", rule.id, null)),
        rules = COUNT_DISTINCT(rule.id)
  BY rule.provenance
| EVAL pass_share = ROUND(passed * 1.0 / rules, 2)
```

### The 2027 metric set

The report leads with metrics that measure detection velocity and trustworthiness, not alert throughput:

| Metric | What it shows | Source |
|---|---|---|
| Validation speed | Time from threat publication or exposure to a validated detection | UC-35, UC-37, UC-26 |
| Event-to-alert latency p95 vs SLO | Whether rules fire in time against machine-speed operators | UC-06 |
| Coverage confidence (validated share) | Strategies with working, tested detection | UC-06 |
| FN triage closed into content | Misses that became rules | Tickets, repository |
| Rule decay rate | Rules dropping a tier per quarter | UC-01 |
| Positive and negative test share | Rules that can be shown to fire and not over-fire | UC-26 |
| Agent override and false-escalation rate | Whether AI triage can be trusted at its current level | UC-20 |
| Over-containment rate (Tier 4 only) | Reversible actions taken that a human reversed | UC-20, UC-38 |
| AI provenance mix | Share of rules human-written, AI-assisted, AI-generated, and their test pass shares | Repository, UC-18 |
| Gate violations | Behaviors whose delegation exceeds their foundation | This use case |

MTTT and alerts per analyst remain in the team appendix as context, not as headline metrics.

### Outputs

**1. Maturity scorecard** (illustrative, fictional program):

```
DETECTION PROGRAM MATURITY -- 2027 Q1   (assessor-approved 2027-04-08; subset of behaviors shown)

Tier  Behavior                                         Level       Deleg (cur/target)  Gate
0     Structured rule development and management       Managed     A1 / A1             PASS
0     Threat modeling performed (incl. AI stack)       Repeatable  A1 / A1             PASS
1     Creating a baseline                              Defined     A1 / A2             PASS
1     Improving and maintaining telemetry quality      Defined     A2 / A2             PASS
1     Reviewing threat landscape changes               Managed     A2 / A2             PASS
1     End-to-end release testing and validation        Defined     A1 / A2             PASS
2     Continuously tuning and reducing FPs             Defined     A3 / A3             FAIL, read as A2
2     Understanding and documenting gaps               Defined     A2 / A2             PASS
2     Testing and validation (internal)                Defined     A2 / A3             PASS
3     Triaging false negatives                         Repeatable  A0 / A1             PASS
3     External validation                              Initial     A0 / A0             PASS
3     Advanced TTP coverage                            Repeatable  A1 / A2             PASS
4     Hunting in telemetry and internal data           Initial     A1 / A1             PASS
4     Continuous improvement                           Repeatable  A1 / A2             PASS

Lowest tier with unmet foundations: Tier 1 (release testing has no negative tests)
Cross-cutting: Governance Defined | Evaluation Repeatable | AI-stack security Repeatable
               People Defined | Telemetry Defined (no MCP tool-call logs)
```

**2. Leadership report, first page** (illustrative; every figure fictional):

```
DETECTION PROGRAM -- 2027 Q1 SUMMARY

Where we are: Tier 1 foundations mostly in place; Tier 2 partly. One gate violation:
automatic tuning was running ahead of the evidence that it is safe. It is now back
to human-approved changes until validation covers every automatic exclusion class.

What moved:
- Validated coverage rose from 41% to 53% of prioritized Detection Strategies.
- Median time from a published exposure to a validated compensating detection: 30 h
  (target 24 h).
- Event-to-alert p95 for cloud control-plane rules: 9 min against a 2 min target.
  An operator moving at machine speed would reach a second system before the alert.

Can an attacker who gets past initial access move without being seen?
  Partly. Endpoint movement: likely seen. Cloud identity movement: seen, but too late.

Asks for Q2:
1. Cloud control-plane latency fix (streaming ingest, shorter rule intervals): 3 weeks.
2. Negative tests for the top 200 rules: 4 weeks. Unblocks Tier 1 release testing.
3. MCP and AI gateway logging: 2 weeks plus a privacy review. Closes the AI-stack gap.
```

**3. Crosswalk appendix.** The same scores mapped to NIST CSF 2.0 functions and to the NIST Cyber AI Profile focus areas: Secure (AI-stack security dimension, Tier 8 correlation), Defend (the AI layer per tier), Thwart (agentic-offense coverage) (STANDARD, preliminary draft 2025-12-16, [NIST IR 8596](https://csrc.nist.gov/pubs/ir/8596/iprd)).

## Implementation Notes

- **Batch, quarterly.** Monthly for the team scorecard if useful; the leadership report is quarterly and timed to land before budget decisions.
- **Version everything.** Store the rubric version, the approved scorecard, the metric snapshot, and the report together in the repository. Quarter-over-quarter comparison is only honest if the method is pinned; change it with a version note.
- **Benchmarks, labelled.** External figures (SANS, SOC-CMM, above) are directional context, labelled with their source and status, and phrased industry generically ("surveyed SOCs", never "peers in our sector").
- **Differentiate from the community framework.** The Detection Engineering AI Maturity Framework (PRACTITIONER-OPINION, community, updated 2026-12-23, [infosecb.github.io](https://infosecb.github.io/detection-engineering-ai-maturity/levels/)) shares the core claim that AI maturity must trail detection-engineering maturity. This assessment is anchored to DEBMM behaviors and scores delegation per behavior, so the two can be crosswalked but are not interchangeable.
- **People dimension.** Gartner predicts SOCs will have 50% more engineers than analysts by 2028 (PREDICTED, [BleepingComputer](https://bleepingcomputer.com/news/security/gartner-predicts-socs-will-have-50-percent-more-engineers-than-analysts-by-2028)); the scorecard should show reviewer capacity against AI output volume, and whether juniors have a development path that is not review-only.

## Dependencies

- [Self-Assessment](../../maturity-model/self-assessment.md) and the [Maturity Model](../../maturity-model/README.md) -- the rubric and the gating rule. Hard dependency.
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) and [UC-01: Detection Portfolio Health and Drift](../alert-analysis/01-detection-performance-analytics.md) -- core metrics.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- validation metrics.
- [UC-20: SOC Agent Oversight and Autonomy Calibration](20-analyst-workflow-optimization.md) -- agent metrics and promotion and demotion records.
- [Prerequisite 05: Metrics and Feedback](../../prerequisites/05-metrics-and-feedback.md) -- baselines must exist before trends mean anything.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium | Metrics from several upstream pipelines into one index; read access to repository, CI, cases |
| AI/ML complexity | Medium | Retrieval with citation, rubric filling, reconciliation; the drafting itself is easy |
| Integration effort | Medium | Breadth of read-only sources rather than depth |
| Overall | **Medium** | Value depends on mature upstream metrics. Without UC-01, UC-06, and UC-26 the assessment has nothing to cite |

## Real-World Considerations

- **Garbage in, confident garbage out.** A narrative over bad metrics reads as more authoritative than a spreadsheet of bad metrics. Validate inputs first.
- **Self-assessment inflation.** Teams over-rate themselves. Requiring a cited artifact for every level above Initial is the main defense; "we do this" without evidence scores Initial.
- **Metric gaming.** Once validated coverage drives budget, teams will write easy tests. Sample tests in external validation and report negative-test share alongside positive.
- **The "AI wrote this" credibility trap.** One wrong figure in a board report damages the program for years. The assessor is the author; the model is the drafting tool; reconciliation is mandatory.
- **Sensitivity.** The scorecard and gap list describe exactly where detection is weak. Restrict distribution.
- **Report fatigue.** One page for executives; detail in appendices. The same approved evidence feeds both.

## Related Use Cases

- [UC-35: Threat-Informed Detection Backlog](35-threat-landscape-to-detection-backlog.md) -- validation speed and backlog state.
- [UC-37: Exposure-Window Compensating Detection](../rule-content-engineering/37-exposure-window-compensating-detection.md) -- exposure lead-time metric.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- tuning evidence and the most common gate violation.
- [UC-18: Detection Review Gate for AI-Era Content](../rule-content-engineering/18-rule-quality-assessment.md) -- AI provenance mix.
- [UC-28: Compliance Detection Mapping](../posture-assessment/28-compliance-detection-mapping.md) -- compliance posture in the report.
- [Roadmap](../../maturity-model/roadmap.md) -- promotion gates and demotion triggers the scorecard checks.

## References

- Elastic, [DEBMM](https://www.elastic.co/security-labs/elastic-releases-debmm) (2024-09-06) -- tiers, behaviors, and the Initial-to-Optimized scale. STANDARD-style vendor framework
- SANS, [State of Detection Engineering 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) (2026-06-03) -- figures secondary, UNVERIFIED. OBSERVED survey
- SANS 2026 SOC Survey, [Elastic summary](https://www.elastic.co/resources/security/report/sans-soc-survey-insights-2026) (2026-06). OBSERVED survey
- The Hacker News, [SOC-CMM 2026 coverage](https://thehackernews.com/2026/06/only-10-of-socs-say-theyre-getting.html) (2026-06). OBSERVED survey, secondary
- Splunk, [Defending in the post-Mythos era](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html) (2026-06-11). VENDOR-CLAIM
- Rob T. Lee, [SANS blog](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense) (2025-12-19). PRACTITIONER-OPINION
- Google Cloud Security Podcast, [February 2026 episodes](https://cloudsecuritypodcast.libsyn.com/2026/02) (EP264, 2026-02-23). PRACTITIONER-OPINION
- Anton Chuvakin, [The Agentic SOC: Humans, Agents, and the Future of Defense](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (2025-12-03) -- foundations before agents. PRACTITIONER-OPINION
- [Detection Engineering AI Maturity Framework](https://infosecb.github.io/detection-engineering-ai-maturity/levels/) (community, updated 2026-12-23). PRACTITIONER-OPINION
- NIST, [IR 8596 Cyber AI Profile, preliminary draft](https://csrc.nist.gov/pubs/ir/8596/iprd) (2025-12-16). STANDARD
- BleepingComputer, [Gartner: 50% more engineers than analysts by 2028](https://bleepingcomputer.com/news/security/gartner-predicts-socs-will-have-50-percent-more-engineers-than-analysts-by-2028) (2026). PREDICTED

## Changelog

- 2026-12-30: Rewritten as "Detection Program Maturity Assessment and Reporting" (was "Detection Program Health Reporting"). Absorbed UC-10 (Executive Posture Reporting): audience variants, number reconciliation, board yes/no framing, sourcing rules for financial figures. Now consumes maturity-model/self-assessment.md and produces a per-behavior maturity scorecard with delegation levels and a gating-rule check. Replaced MTTT-led metrics with the 2027 set (validation speed, latency, validated coverage, FN triage, decay, test share, agent override, provenance mix). Removed named products from the example environment, fabricated unlabelled figures, "targeting our sector" phrasing, invented peer-sector benchmarks, and the Gartner 2025 and stale Chuvakin references.
