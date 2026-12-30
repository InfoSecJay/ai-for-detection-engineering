# Alert Correlation Patterns: Design Principles for 2027

## Overview

This is the design-principles document for alert correlation in this repo. It explains why correlation is built the way it is; the rules themselves live in the [correlation rule catalog](../correlation-rules/correlation-rule-catalog.md), and the harmonized implementation conventions (tags, lookups, output contract) are in the catalog's [Conventions](../correlation-rules/correlation-rule-catalog.md#conventions) section. Nothing here re-implements a catalog rule.

Elastic is the reference SIEM for every example ("for example, in Elastic ..."); the patterns port to any platform that can query its own alerts. EDR is generic: "the EDR", meaning endpoint telemetry with process ancestry and command lines.

> **Changelog: 2026-12-30** -- Rewritten from a 2025-2026 market survey into the single correlation design-principles document. Absorbed the gap analysis and multi-tier design of the former correlation rule framework document (its rule implementations were superseded by the catalog). Added machine-speed design, the all-statuses input rule, the AI-on-top layer, and verify-status flags on every ES|QL feature newer than 9.1. Splunk RBA and Sentinel survey sections removed except one short comparison.

---

## 1. Deterministic correlation first

Correlating alerts by a shared entity inside a window is a query problem. It is cheap, auditable, testable, and reproducible, and it is the layer every AI consumer stands on. Three rules follow.

1. **Correlation before AI.** Deterministic correlation and risk scoring are a hard prerequisite at DEBMM Tier 2 before AI correlation is trusted; a labeled correlation golden set is a hard gate at Tier 3 ([maturity model](../maturity-model/README.md)).
2. **AI on top, never instead.** LLM grouping is an overlay that must be measured for false merges and over-splits against the deterministic layer. No published false-merge rates for LLM alert grouping exist, vendor or academic (PRACTITIONER-OPINION, 2026, [arXiv 2509.12923](https://arxiv.org/html/2509.12923v2); [Xurrent](https://www.xurrent.com/blog/your-alerts-know-theyre-related-they-still-cant-tell-you-why)).
3. **Correlation reads everything.** The single most important 2027 fix: a correlation rule reads every alert in its window regardless of workflow status. Alerts closed by a triage agent are counted at reduced weight, never dropped. Otherwise the AI triage layer starves the deterministic layer that exposes agentic intrusions, which in 2026 were piles of medium and low alerts tied together only by correlation (OBSERVED, AI role inferred, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

---

## 2. What the naive pattern gets wrong

Most teams start with one rule: "alerts from multiple integrations for a single user", aggregating by `user.name` with a minimum rule count, a minimum data-source count, and at least one high or critical alert. It queries the alerts index (correct), keeps building blocks out of the severity counts (correct), and namespaces computed fields with `Esql.` (correct). Its gaps are the reason the catalog has eight tiers:

| Gap | Symptom | Catalog answer |
|---|---|---|
| One entity dimension | Host-centric malware under SYSTEM, IP-centric operators, and cross-entity chains never converge on one `user.name` | Typed entities: user, host, source IP, cloud workload, indicator (Tiers 1 and 4) |
| Equal weighting | A critical credential-dumping alert counts the same as a low firewall block | Severity weight x building block factor x status factor; criticality and privilege multipliers (Tier 3) |
| No temporal design | Five alerts in ten minutes look like five alerts in seven days | Several windows per question, adaptive windows (section 5) |
| Tactics collected, not used | Tactic diversity, the strongest multi-stage signal, sits in the output unread | Stage and tactic-ID logic (Tier 2), v19-safe |
| Dataset count as diversity | Three endpoint datasets pass a "3 data sources" threshold | Count domains from one domain map, not datasets |
| No host spread | One user on 15 hosts looks like one user on one host | Host spread in user rules; lateral spread rule (CORR-2C) |
| Name-pattern exclusions | `svc-*`, `*$` exclusions hide the identities attackers favor and hand them a naming convention | `identity_class` routing from identity resolution (CORR-1H) |
| Single threshold | A borderline and a clearly malicious cluster get the same alert | Tiered correlation severity |
| No baseline | The admin who always alerts fires daily | Velocity against the entity's own baseline (CORR-3C) |
| No closed-alert handling | Open-only filters drop what the triage agent closed | All statuses, `Esql.ai_closed_count` |
| No self-exclusion | Correlation alerts carry `user.name` and are re-counted by the next run | `Rule Type: Correlation` tag excluded from input |

---

## 3. Architecture: two layers of rules, then correlation families

**Layer 1 -- building blocks and base detections.** Building block rules detect one atomic behavior each, carry ATT&CK IDs and a severity, and do not page. In Elastic, building block alerts are written to the alerts index but hidden from the default Alerts view, so correlation can read them without cluttering the queue. One behavior per building block; test each independently; version them with the correlation rules that consume them, because a changed building block can silently break a correlation.

**Layer 2 -- correlation rules.** Correlation rules read the alerts index, join on a typed entity, apply windows and thresholds, and write analyst-facing alerts. They are low-volume and precision-oriented. The catalog groups them into eight families by the question asked: entity (F1), identity and NHI (F2), chains (F3), risk accumulation (F4), novelty (F5), campaign (F6), agentic operator tempo (F7), and agent plane (F8).

**Layering is downstream, not suppressive.** One entity can fire Tier 1, 2, 3, 7, and 8 rules at once, and that is correct: each answers a different question. Do not suppress Tier 1 because Tier 3 fired; emit all fires and deduplicate downstream ([cross-rule deduplication](../correlation-rules/cross-rule-deduplication.md)).

**Design principles carried into every rule** (from the former framework doc, updated):

1. Domain categorization over dataset counting, from one lookup.
2. Weighted risk, not raw counts; criticality and privilege as multipliers.
3. Tactic diversity and stage order as first-class thresholds, keyed to IDs.
4. Host spread and identity spread as signals.
5. Tiered output severity.
6. Several windows per question, plus adaptive windows.
7. Non-human identities routed to dedicated rules, never excluded by name.
8. A stable output contract so dedup and AI consumers can rely on the fields.

---

## 4. Elastic building blocks for correlation

Status labels are what this repo can support; check every feature against the release notes for your version before relying on it.

| Building block | Use in correlation | Status |
|---|---|---|
| Building block rules (`building_block_type`) | Low-signal detections that feed correlation and risk without paging | GA |
| EQL sequences (`sequence by ... with maxspan`, `until`, missing events) | Tight, ordered, same-entity sequences over events; the natural form for short chains such as CORR-8B Variant A | GA |
| ES\|QL aggregations over `.alerts-security.alerts-*` (`STATS ... BY`, `MV_CONCAT`, `MV_SLICE`, `DATE_TRUNC`, `BUCKET`) | Every catalog correlation; multi-hour, cross-domain, risk-weighted | GA |
| `LOOKUP JOIN` with lookup index mode | Domain map, identity alias, asset criticality, exposure, baselines; single-field joins | GA in 8.19/9.1, tech preview 8.18 ([Elastic](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)) |
| Multi-field and expression-based `LOOKUP JOIN` | Composite keys without building a key string | 9.2 per blog; verify against release notes. The catalog avoids it |
| `INLINE STATS`, `TS` | Per-row aggregates; time series | Preview in 9.2 per research, GA 9.3 per earlier repo text; verify against release notes |
| `CHANGE_POINT` | Baseline shifts in per-entity rates (an option for CORR-3C and 8E) | Preview since 9.1 per docs, minimum-sample constraints; verify against release notes |
| `FORK`, FROM subqueries | Multi-branch queries; joining a live window to a precomputed rollup | Verify against release notes |
| `COMPLETION` | A model call inside a query; the [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) pattern | GA 9.3 per research; verify against release notes. Not used in the catalog |
| Entity risk scoring | 0-100 per entity from alert inputs, asset criticality, and privileged-user status | STANDARD, Elastic docs, 9.4 era ([Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)) |
| Entity store (9.4, ID-based) | Stable entity IDs and resolution of IdP-backed users; risk scoring moves from name-based to ID-based keys and history is not migrated | STANDARD, Elastic docs ([entity store](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-store), [risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)) |
| Attack Discovery | LLM grouping of alerts into attack scenarios; verifies cited alert IDs before publishing (VENDOR-CLAIM, 2026-08-04, [What's new in 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0)) | Overlay; measure for false merges (section 7) |
| Alert suppression | Per-entity suppression so frequent schedules over long windows do not re-fire | GA for rule types that support it; verify for ES\|QL rules in your version |

**Native first, catalog where it adds something.** Elastic published thirty-plus ES|QL higher-order rules over the alerts index (Security Labs, 2026-04-02, [Elastic](https://www.elastic.co/security-labs/blog/higher-order-detection-rules)), and native entity risk scoring covers much of what Tier 3 computes. The catalog keeps its own rules where it adds canonical identity, domain diversity from one map, closed-alert handling, explicit thresholds, or the tempo and agent-plane families; where native risk scores exist, CORR-3A can consume them. The catalog's "What Elastic ships natively" table records the split.

**Entity resolution under everything.** Every pattern depends on joining alerts to the right entity. The 9.4 entity store resolves IdP-backed users; it does not stamp a cross-platform key on cloud control-plane, email, or AI-gateway events or type agents and workloads, which is why the catalog joins its own [identity alias lookup](../correlation-rules/identity-resolution-pattern.md) and keeps `canonical_user_id` equal to the entity ID where possible.

**One short comparison.** Splunk risk-based alerting pioneered "risk events never page; risk incident rules over accumulated risk do", which is the same two-layer idea as building blocks plus Tier 3 ([Splunk](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/how-risk-scores-work-in-splunk-enterprise-security)). The lesson that transfers is the separation of signal from alert, not any product mechanism.

---

## 5. Machine-speed design

The defender-relevant change in agentic offense is tempo and economics, not new techniques ([Agentic Offense for Detection Engineers](agentic-offense-for-detection-engineers.md)). The rules you already have mostly fire; what fails is correlation that is too slow on one end and too short on the other.

### Windows: fast and patient at once

- **Too slow.** Agentic sessions peaked around 33 alerts per minute (OBSERVED, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). A 10-15 minute schedule over a 4-hour window answers after the operator has moved. Tier 7 runs 1-5 minute schedules over 10-60 minute windows.
- **Too short.** The CyberStrikeAI operator returned after a 14-day gap, outside any fixed correlation window (OBSERVED, 2026-11-13, Elastic, above); a Cairn actor cluster averaged about 23 hours per project (VENDOR-CLAIM and OBSERVED per Elastic, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). CORR-3B scans 30 days and CORR-7F looks for returns; dedup keeps 30-day parent clusters.

### Adaptive windows

A fixed window is a guess about the adversary's clock. An adaptive window is relative to the entity: CORR-7F calls a gap "dormant" when it is at least 72 hours and longer than the source's own earlier activity span, so a source active for five days and silent for three is not a return, while one active for two days and silent for fourteen is. Dedup widens a cluster's window from 4 to 24 hours when a Tier 7 rule fired on the key. Both numbers are hypotheses to re-baseline locally.

### Rate and cadence as features

Count what machines do differently: distinct rules per host per minute (CORR-7A), distinct read APIs per principal per second (CORR-7C, from 56 `DescribeInstanceAttribute` calls in 141 ms in the CyberStrikeAI case), identities per source (CORR-7D), create-and-delete churn of service accounts (CORR-7E), and tool-call rates against an agent's own baseline (CORR-8E). None of these is uniquely agentic -- scanners, CI pipelines, and benign coding agents produce the same shapes -- so each rule documents its benign population and none acts alone.

### Corroboration count

Before automation acts, require independent corroboration: several signals that agree, at least one of them a high-fidelity correlation. CORR-8E Layer 2 fires only when a tool-call deviation coincides with an independent alert, and the containment policy in the [reference architecture](../maturity-model/reference-architecture.md) keys on a corroboration count. This follows the reversibility argument: "The central problem is an asymmetry in the cost of being wrong" (Florian Roth, PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)). Low and medium alerts feed correlation; high-fidelity correlations drive response.

### Latency SLO

Set an event-to-correlation-alert target per rule and measure it. Every catalog rule states one (equal to its schedule interval; under 2 minutes for the tempo rules). A vendor-cited customer waited about 15 minutes for SIEM alerts against an attack every 8 seconds (VENDOR-CLAIM, sponsor is an NDR vendor, 2026-12-07, [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)). Ingest delay counts against the SLO; measure event time against ingest time.

### Fingerprints expire

Framework artifacts (intent IDs, echo banners, user agents) are cheap, accurate signals today and gone with the next release; Elastic recommends behavior detections over fingerprints for that reason (VENDOR-CLAIM, 2026-11-13, Elastic, above). Layer a fingerprint rule (CORR-7B) on behavior alerts, never instead of them, and give it a review date.

---

## 6. Risk accumulation and decay

Accumulated risk lets low-fidelity signals matter without paging. Decay controls how long a signal stays relevant:

- **Window-based (no decay):** full weight inside the window, zero outside. Simple and explainable; creates cliff edges.
- **Step decay:** full weight for a day, then a fraction for the following days. Easy to tune.
- **Exponential decay:** `score * e^(-lambda * hours)`, set by a half-life. Smooth; harder to explain at review.

The catalog uses windows plus day-level rollups (CORR-3B scores sustained 7-day and slow 30-day paths separately) because they are reviewable and testable. Whatever you choose, never decay a closed alert to zero: closure status reduces weight, it does not delete evidence.

---

## 7. Deduplication and measuring grouping quality

Correlation fires overlap by design. The [deduplication spec](../correlation-rules/cross-rule-deduplication.md) defines two deterministic layers -- entity clusters with adaptive windows, and 30-day parent clusters keyed by source, ASN, identity set, intent marker, or campaign -- and sends boundary candidates (same entity after a gap; shared source with different identities) to adjudication instead of auto-merging them.

Measure grouping like any other detection: a correlation golden set of labeled multi-alert incidents, including at least one agentic session, one phase-separated case with a gap longer than the default window, and decoys (patching on an attacked host, a benign coding agent). Score false merges and over-splits pairwise, for the deterministic layer alone, with AI adjudication, and for the platform's own LLM grouping. Elastic graded Attack Discovery on whether it found 8 seeded intrusions without merging or over-splitting (VENDOR-CLAIM, 2026-08-05, [Elastic Security Labs](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)); the same shape grades a deterministic layer. See the [validation harness](validation-harness.md).

---

## 8. Where AI sits on top

| Layer | Who | What AI does | What AI does not do |
|---|---|---|---|
| Correlation | Deterministic rules | Nothing | Join, count, or threshold |
| Gated model call in a rule | [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) | Verdict on a pre-aggregated residual after a deterministic prefilter, with a confidence threshold, logged verdict, eval set, and cost cap | Replace the prefilter, or see raw log fields without injection controls |
| Cluster narrative and boundary adjudication | [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) | Narrate a cluster, reconstruct an agentic session, adjudicate boundary candidates with cited alert IDs; analyst approves merges | Merge clusters on its own |
| Triage | [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) | Verdict and evidence per cluster, not per fire | Hide alerts from correlation (closures carry the `ai-triage` tag and still count) |
| Response | [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) | Recommend; assemble evidence | Trigger containment; a deterministic policy acts on pre-authorized reversible classes |

Elastic now ships model calls inside rules (for example, "LLM-Based Attack Chain Triage by Host" over correlated alerts; OBSERVED, public rule corpus snapshot 2026-12-30, per the security-detections index). Treat those as UC-39 instances: a triage step executed by the rule engine, with the same calibration, prompt-injection, cost, and reproducibility concerns, not a correlation step.

---

## 9. Takeaways

1. Build the two-layer architecture: building blocks that never page, correlation rules that do.
2. Read every alert in the window; down-weight closed alerts, never drop them; exclude your own correlation output.
3. Key on typed, resolved entities; route non-human identities, never exclude them by name.
4. Match ATT&CK by ID, never by rule name or tactic display name.
5. Run fast windows and patient windows; make windows adaptive where the evidence supports it.
6. Require corroboration before anything automated acts; state and measure a latency SLO.
7. Use native platform features where they cover the question; keep catalog rules where they add identity, diversity, transparency, or the tempo and agent-plane families.
8. Put AI on top of deterministic correlation and grade it on false merges against the same golden set.
9. Treat correlation rules as code: version control, positive and negative tests, re-baselining after ATT&CK or schema changes.

---

## References

- Elastic, [ES|QL LOOKUP JOIN](https://www.elastic.co/blog/esql-lookup-join-elasticsearch); [ES|QL reference](https://www.elastic.co/docs/reference/query-languages/esql); [EQL syntax](https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax)
- Elastic, [Entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring); [Entity store](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-store)
- Elastic Security Labs, [Higher-order detection rules](https://www.elastic.co/security-labs/blog/higher-order-detection-rules) (2026-04-02); [LLM benchmarking for the agentic SOC](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) (2026-08-05); [CyberStrikeAI intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13); [Agentic offensive frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13); [Agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11)
- Elastic, [What's new in 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0) (2026-08-04)
- Florian Roth, [Why defensive AI has a harder job than offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12)
- [arXiv 2509.12923](https://arxiv.org/html/2509.12923v2) and [Xurrent](https://www.xurrent.com/blog/your-alerts-know-theyre-related-they-still-cant-tell-you-why) on alert grouping limits (2026)
- Splunk, [How risk scores work](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/how-risk-scores-work-in-splunk-enterprise-security)

### Related in this repository

- [Correlation rule catalog](../correlation-rules/correlation-rule-catalog.md) -- the rules, conventions, lookups, and build order.
- [Cross-rule deduplication](../correlation-rules/cross-rule-deduplication.md) and [identity resolution pattern](../correlation-rules/identity-resolution-pattern.md).
- [Domain-Aware Entity Framework](domain-aware-entity-framework.md) -- which field is "the user" per source.
- [Signal Quality Scoring](signal-quality-scoring.md) -- rule-level and technique-level signal quality feeding risk weights.
- [Entity Behavior Profile](entity-behavior-profile.md) -- peer and baseline context, consumed by triage.
- [Agentic SOC Architecture](agentic-soc-architecture.md) and the [reference architecture](../maturity-model/reference-architecture.md).
