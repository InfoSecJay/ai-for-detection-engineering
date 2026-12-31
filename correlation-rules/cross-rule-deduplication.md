# Cross-Rule Deduplication Guidance

The [correlation rule catalog](correlation-rule-catalog.md) is intentionally layered. One entity can fire Tier 1, 2, 3, 6, 7, and 8 rules at once, and that is correct: each tier asks a different question. Every downstream consumer (analysts, the AI use cases [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) and [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), case management, response policy in [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)) must still decide how to merge or rank overlapping fires. This document is the specification for that layer.

> **Changelog: 2026-12-30** -- 2027 rebuild: fixed 4-hour clusters replaced by adaptive, entity-anchored windows with long-horizon parent clusters; false-merge and over-split measurement on a correlation golden set added; Elastic is the reference implementation; the 2026 multi-vendor implementation list removed; tier priority updated for the surviving tiers and new Tiers 7 and 8; references to retired rules removed; UC-14 references redirected to UC-11; latency budget added. **Absorbed:** the rule-health observations formerly raised by retired Tier 4 rules (alert surge, silent rule reactivation) now belong to [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), not the analyst queue.

---

## Why Overlap Happens by Design

- **Tier 1 (entity-centric)**: is this user, host, IP, or cloud resource active across several domains?
- **Tier 2 (kill chain)**: is this entity progressing through attack stages?
- **Tier 3 (risk accumulation)**: has it accumulated enough risk, over hours or weeks?
- **Tier 4 (meta-correlation)**: are several entities part of one campaign or coordinated activity?
- **Tier 5 (domain-specific)**: is this a known cross-domain chain?
- **Tier 6 (novelty)**: is this new for this entity?
- **Tier 7 (agentic tempo)**: is the activity running at machine tempo, or returning after a gap?
- **Tier 8 (agent plane)**: did a risky outcome happen under an AI agent's process or configuration?

A real intrusion answers several at once. Suppressing overlap by design ("if Tier 3 fires, suppress Tier 1") loses information. The pattern is **emit all fires, deduplicate downstream**.

---

## Expected Overlap Patterns

| Pattern | Description | Treatment |
|---|---|---|
| Entity activity burst | CORR-1A or 1B plus CORR-3A on one entity | One cluster; 3A scales severity, 1A gives the domain breakdown |
| Kill chain with risk | CORR-2x plus CORR-3A or 3E | One cluster; the chain is the headline, risk scales severity |
| Machine-tempo intrusion | CORR-7A or 7C plus CORR-2x on one host or principal | One cluster; Tier 7 tempo is the headline because it changes the response clock |
| Agent-mediated outcome | CORR-8x plus Tier 1 or 2 on the same host | One cluster; Tier 8 is the headline, because the remediation target is the agent and its configuration |
| Novel risky behavior | CORR-6A plus CORR-3A | One cluster; novelty drives priority, risk scales it |
| Domain chain with risk | CORR-5B, 5E, 5K, or 5O plus CORR-3A | One cluster; the specific chain is the headline |
| Campaign across entities | CORR-4A plus several per-entity fires sharing an indicator, source, or ASN | One parent cluster; per-entity clusters become children |
| Coordinated activity | CORR-4B plus several Tier 2 fires across entities | One parent cluster; per-entity chains become children |
| Phase-separated return | CORR-7F or CORR-3B return path plus an older closed cluster on the same source, identity set, or host | Boundary candidate: link as parent and child, then adjudicate (below) |

---

## Deduplication Algorithm

The 2026 design grouped fires into fixed 4-hour buckets per entity. That over-splits in exactly the case that mattered in 2026: the CyberStrikeAI intrusion paused 14 days between phases, used 8 identities across 4 accounts, and source IP was the only pivot (OBSERVED, AI role inferred, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). It also over-merges: an admin's patching run on a host lands in the same bucket as an intrusion on that host. The 2027 algorithm uses two layers.

**Layer 1 -- entity clusters with adaptive windows.**

```
INPUT:  correlation fires (Rule Type: Correlation), each carrying the output contract:
        entity_type, entity_value, Esql.rule_ids, Esql.technique_ids,
        Esql.first_seen, Esql.last_seen, Esql.alert_ids, Esql.closed_count, Esql.ai_closed_count
OUTPUT: entity clusters, parent clusters, boundary candidates

For each fire (ordered by Esql.first_seen):
  key = (entity_type, entity_value)            # canonical principal for users, see identity-resolution-pattern.md
  window = adaptive_window(key)                # default 4h; 24h if a Tier 7 rule fired on key;
                                               # extends while fires keep arriving within the idle gap
  If an open cluster for key has last_seen within window:
      append; recompute headline and severity
  Else if a closed or older cluster for key exists within 30 days:
      create a new cluster AND emit a boundary candidate (older_cluster, new_cluster, gap_days)
  Else:
      create a new cluster
  Cluster on the union of Esql.alert_ids as well as the key: two fires citing the same
  source alert belong together even if their entity keys differ (user vs host).
```

**Layer 2 -- long-horizon parent clusters.** A parent groups entity clusters that share a source IP or ASN, an identity set (canonical principals linked by the resolver), an intent marker (CORR-7B), or a Tier 4 campaign fire, over 30 days. Parents are cheap to compute because they run over correlation output, not raw events. They are where a 14-day return reconnects to the first phase.

**Boundary candidates go to adjudication, not auto-merge.** A candidate is a pair of clusters that the deterministic layer cannot decide: same entity after a gap, shared source with different identities, two unrelated events on one host. [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) adjudicates these with cited evidence and an analyst approves merges at A1; the deterministic layer never merges a boundary candidate on its own.

**Closed alerts count.** Clusters include fires whose source alerts were closed, including closures by a triage agent (`Esql.ai_closed_count`). Filtering correlation input to open alerts deletes the first phase of a phase-separated campaign.

---

## Tier Priority for Headline Selection

| Priority | Tier | Why |
|---|---|---|
| 1 | Tier 4 -- Meta-correlation | Campaign or coordination frames per-entity stories |
| 2 | Tier 8 -- Agent plane | The remediation target is the agent, its configuration, and its credentials |
| 3 | Tier 7 -- Agentic tempo | Changes the response clock; minutes matter |
| 4 | Tier 5 -- Domain-specific chain | Specific known-bad chains are directly actionable |
| 5 | Tier 2 -- Kill chain | Multi-stage progression beats activity alone |
| 6 | Tier 6 -- Novelty | Needs explanation; pairs with another tier |
| 7 | Tier 3 -- Risk accumulation | Best as severity scaling, not the headline |
| 8 | Tier 1 -- Entity-centric | Supporting evidence; rarely the right headline alone |

**Severity scaling.** When Tier 3 fires alongside another tier, its score scales the headline's severity (for example, a CORR-2A headline with a CORR-3A score of 180 escalates to critical). When Tier 7 fires, the cluster inherits the Tier 7 latency target regardless of headline.

---

## When NOT to Deduplicate

- **Same entity, unrelated stories.** Two clusters on one host with no shared lineage, source, identity link, or marker stay separate even inside the window; this is the over-merge case the boundary step exists for.
- **Rule-health observations.** Alert surges by rule and silent rule reactivation are detection-engineering signals; route them to [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), not the analyst queue.
- **Novelty unrelated to the rest.** A CORR-6A first-time trigger whose rule is unrelated to the other fires is its own observation.

---

## Measuring Dedup Quality: False Merges and Over-Splits

A dedup layer that cannot report its own error rates is not ready to feed an AI consumer. There are no published false-merge rates for alert grouping, vendor or academic (PRACTITIONER-OPINION, 2026, [arXiv 2509.12923](https://arxiv.org/html/2509.12923v2); [Xurrent](https://www.xurrent.com/blog/your-alerts-know-theyre-related-they-still-cant-tell-you-why)). Measure your own.

1. **Build a correlation golden set.** Labeled incidents with known membership: emulation runs with run markers ([UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)), replayed past incidents, and decoys (a patching run on an attacked host, a human-paced operator, a benign coding agent). Include at least one phase-separated case with a gap longer than your default window. Elastic graded models on Attack Discovery over 8 seeded intrusions, scoring whether they grouped alerts without merging or over-splitting (VENDOR-CLAIM, 2026-08-05, [Elastic Security Labs](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)); the same shape works for a deterministic layer.
2. **Score pairwise.** For every pair of alerts in the set: false merge = clustered together but belong to different incidents; over-split = in different clusters but belong to one incident. Report both rates, per pattern.
3. **Grade deterministic and AI layers on the same set.** Layer 1 and 2 alone, then with UC-12 adjudication, then the platform's own grouping (for example, Attack Discovery). Promotion and demotion follow the evidence in [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) and the [validation harness](../concepts/validation-harness.md).
4. **Treat a production false merge that hid an incident as a regression**, re-run the golden set after any change to rules, windows, identity resolution, model, or prompt.

---

## Latency Budget

Dedup sits between correlation and response, so its delay adds to everything downstream. Corelight argues SIEM pipelines carry about 15 minutes of latency against AI-driven attackers (VENDOR-CLAIM, 2026-12-07, [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)); Elastic observed peaks of about 33 alerts per minute from agentic sessions (OBSERVED, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Set a separate latency target for clusters with a Tier 7 or Tier 8 fire, measure fire-to-cluster time, and let endpoint-local response act without waiting for the cluster where policy allows ([UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)).

---

## Consumption by AI Use Cases

### UC-11 (LLM Triage Verdicts)

One cluster per analyst-facing item: headline rule, description, severity, ATT&CK technique IDs; supporting fires as a list; the typed entity and its enrichment (identity class, criticality, exposure); shared field values. Do not pass each fire separately; the model will produce inconsistent verdicts. Investigation tool-call budgets are set per cluster, not per fire.

### UC-12 (Alert Cluster Narrative Synthesis)

The full cluster with per-fire detail preserved, the parent reference, and the boundary candidates touching it. UC-12 narrates across fires and adjudicates boundaries; dedup gives it the chapter list and the open questions.

### UC-38 (Reversibility-Gated Response)

The cluster's headline tier, severity, latency class, and entity list are the inputs to the response policy. A cluster is the unit of containment, so a false merge can widen a containment action; another reason to measure it.

---

## Elastic Reference Implementation

Elastic is the reference SIEM in this repo; the pattern ports to any platform that can query its own alerts.

1. **Correlation rules emit the output contract.** Every catalog rule tags itself `Rule Type: Correlation` and emits `entity_type`, `entity_value`, `Esql.alert_ids`, and the other contract fields, so dedup can run as queries over `.alerts-security.alerts-*` filtered to correlation alerts. The tag test is multivalue-safe (`MV_CONCAT` into a pipe-wrapped string, then `LIKE`), as defined in the [catalog conventions](correlation-rule-catalog.md#conventions). Tier 7 and Tier 8 base detections that read raw events (CORR-7C, 7D, 7E, 8B Variant A, 8C, and the Layer 1 rules of 8D and 8E) are deliberately not tagged; they are inputs to correlation, not fires to deduplicate.
2. **Layer 1 as ES|QL.** A scheduled query groups correlation alerts by `entity_type, entity_value` over 24 hours. ES|QL cannot write the cluster records itself; persist them with transform [TF-15](../transforms/tf-15-correlation-cluster-daily.md), which keeps one row per entity per day, and use the query below for the live view. Unvalidated design -- test before production:

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 24 HOURS
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|")
| WHERE rule_tags LIKE "*|Rule Type: Correlation|*"
    AND entity_type IS NOT NULL AND entity_value IS NOT NULL
| STATS
    cluster_first = MIN(@timestamp),
    cluster_last = MAX(@timestamp),
    fire_count = COUNT(*),
    rule_ids = VALUES(kibana.alert.rule.rule_id),
    families = VALUES(kibana.alert.rule.tags),
    max_risk = MAX(kibana.alert.risk_score),
    correlation_alert_ids = VALUES(kibana.alert.uuid)
  BY entity_type, entity_value
| WHERE fire_count >= 2
| SORT max_risk DESC
```

   `entity_type` and `entity_value` must be mapped on the alerts index (they are ES|QL rule output columns; confirm they persist on the alert document in your version, otherwise copy them into a mapped field such as a custom `labels` field).
3. **Layer 2 and boundary candidates.** A second scheduled query over 30 days groups correlation alerts by source IP, ASN, or canonical identity set and flags pairs separated by a gap; the UC-12 boundary-candidate query is a worked example.
4. **Orchestration.** An Elastic Workflow attaches cluster members to one case, sets the case severity from the headline rule, calls an Agent Builder agent for boundary adjudication with read-only tools, and asks an analyst to approve merges (as described in [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)). Verify Workflows and Agent Builder availability against your stack version.
5. **Native grouping alongside.** Attack Discovery produces its own LLM-grouped scenarios and verifies every cited alert ID before publishing (VENDOR-CLAIM, 2026-08-04, [What's new in 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0)). Run it alongside the deterministic layer and grade both on the golden set rather than choosing one by assumption.

A minimal stateful aggregator for platforms without these features, in pseudocode:

```python
# Pseudocode -- adapt to your stream processor
DEFAULT_WINDOW_H = 4
TEMPO_WINDOW_H = 24
RETURN_LOOKBACK_D = 30

def assign(fire, clusters, boundary_candidates):
    key = (fire.entity_type, fire.entity_value)
    window = TEMPO_WINDOW_H if fire.tier == 7 or any_tier7(clusters.get(key)) else DEFAULT_WINDOW_H
    current = latest_cluster(clusters, key)
    if current and hours_between(current.last_seen, fire.first_seen) <= window:
        current.add(fire)
    else:
        new = clusters.new(key, fire)
        if current and days_between(current.last_seen, fire.first_seen) <= RETURN_LOOKBACK_D:
            boundary_candidates.append((current.id, new.id, days_between(current.last_seen, fire.first_seen)))
    merge_on_shared_alert_ids(clusters, fire.alert_ids)   # same source alert -> same cluster

def headline(cluster):
    return max(cluster.fires, key=lambda f: (TIER_PRIORITY[f.tier], SEVERITY_RANK[f.severity]))
```

---

## Open Questions

Environment-specific; document local answers in your runbook.

1. **User and host merging.** CORR-1A on a user and CORR-1B on that user's primary host: one cluster or two? Depends on the strength of the identity-to-host binding ([identity-resolution-pattern.md](identity-resolution-pattern.md)); the shared-alert-ID rule merges them when they cite the same source alerts.
2. **Parent window.** 30 days covers the observed 14-day return; longer gaps need a cost decision.
3. **Suppression after closure.** Do not suppress re-fires on a closed cluster; flag them as recurrence and emit a boundary candidate.

---

## Validation

1. Replay 30 days of correlation fires; compare cluster count to fire count and report the reduction.
2. Score false merges and over-splits on the correlation golden set, per pattern, for Layer 1, Layer 1 plus 2, and with adjudication.
3. Confirm a phase-separated golden case (gap longer than the default window) lands in one parent cluster with a boundary candidate.
4. Confirm a decoy (patching on an attacked host) stays a separate cluster.
5. Measure fire-to-cluster latency against the Tier 7 target.

If any of these fail, fix the dedup logic before exposing it to UC-11, UC-12, or UC-38.
