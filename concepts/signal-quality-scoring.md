# Signal Quality and Detection Confidence Scoring

Updated 2026-12-30 for the [2027 maturity model](../maturity-model/README.md). This document
merges three earlier concepts -- signal quality scoring, entity cardinality as a false-positive
proxy, and detection confidence scoring -- into one method with two levels:

1. **Rule level -- Signal Quality Score (SQS).** A deterministic 0-100 score per rule from the
   statistics of its alert population. Answers: how likely is this rule to produce alerts an
   analyst would find worth investigating?
2. **Technique level -- Detection Confidence.** A roll-up of rule scores per ATT&CK technique or
   Detection Strategy. Answers: how well can we actually detect this behavior across the
   environment?

All of the math is deterministic: no model, no probabilistic scoring, reproducible from the same
alerts and configuration. AI is used only downstream, to explain what the scores mean and draft
recommendations. Evidence labels: OBSERVED, PREDICTED, VENDOR-CLAIM, PRACTITIONER-OPINION,
STANDARD.

**Maturity placement.** Computing SQS is DEBMM Tier 1 "creating a baseline"; acting on it is Tier 2
"continuously tuning and reducing false positives"; Detection Confidence feeds Tier 2
"understanding and documenting gaps". Consumers:
[UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) (portfolio health and
drift), [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)
(disposition-driven tuning), [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md)
(coverage confidence), and [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md)
(review gate). The entity fields used throughout come from the
[Domain-Aware Entity Framework](domain-aware-entity-framework.md).

---

## Part 1 -- Disposition First, Cardinality as the Fallback

The best measure of rule quality is analyst disposition: for each alert, true positive, false
positive, or benign true positive, with a reason code. Many programs still lack reliable
dispositions: analysts close tickets without categorizing under load, taxonomies differ between
analysts, history is sparse, and low-severity alerts age out untriaged.

In 2027 there is a new reason to distrust dispositions: many are now written by triage agents. An
AI-closed alert is a model output, not ground truth. Use agent dispositions in scoring only after
the triage agent has passed its harness gates ([Validation Harness](validation-harness.md)), weight
them below human dispositions, and never let them silently become the label set.

When dispositions are missing or untrusted, **entity cardinality** is the proxy. The core insight:
a rule's entity distribution says something about its signal quality without knowing which alerts
are true. A rule that fires on 500 distinct hosts in 30 days is usually matching a common benign
pattern; a rule that fires on 3 hosts is usually catching something specific. This is a heuristic,
not a law, and it has one important inversion in 2027 (see
[Concentration Is Ambiguous](#concentration-is-ambiguous-agentic-sessions-and-benign-agents)).

### The three cardinality metrics

These are SQS dimensions 1 to 3 below.

```
alert_to_entity_ratio = total_alerts / count_distinct(primary_entity)
top_n_concentration   = sum(alerts for top N entities) / total_alerts      # N = 1, 5, 10
normalized_entropy    = -sum(p_i * log2(p_i)) / log2(count_distinct(entity))
                        where p_i = alerts_for_entity_i / total_alerts      # 0 = one entity, 1 = uniform
```

Entropy matters because distinct count hides shape. Two rules with 100 distinct hosts and 1,000
alerts: one with host-1 at 910 alerts and 99 hosts at one each (normalized entropy about 0.15,
functionally a single-host detector), one with 10 alerts per host (entropy 1.0, uniform).

For example, in Elastic, per-rule inputs come straight from the alerts index. Include alerts in
every workflow status, including those closed by a triage agent:

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days
| STATS alerts = COUNT(*),
        hosts  = COUNT_DISTINCT(host.id),
        users  = COUNT_DISTINCT(user.id)
  BY kibana.alert.rule.uuid
| EVAL alerts_per_host = TO_DOUBLE(alerts) / hosts
| SORT alerts DESC
```

Top-N concentration and entropy need per-entity counts; compute them in a second `STATS ... BY
kibana.alert.rule.uuid, host.id` pass or a scheduled transform.

### Starting thresholds

Calibrate per environment and domain; these assume a 30-day window.

| Metric | Concentrated is better (most endpoint, identity, targeted rules) | Distributed is better (scanning, worm, spray rules) |
|---|---|---|
| Distinct entities | Good < 20; noisy > 200 | Good > 100; weak < 20 |
| Alert-to-entity ratio | Good > 50; noisy < 10 | Good < 5; weak > 20 |
| Top-5 concentration | Good > 60%; noisy < 30% | Good < 20%; weak > 50% |
| Normalized entropy | Good < 0.4; noisy > 0.7 | Good > 0.8; weak < 0.5 |

Express entity counts as a share of the population where an asset inventory exists
(`entity_coverage = count_distinct(entity) / population(entity_type)`): 50 hosts means something
different in a 200-host environment than in a 50,000-host one.

### Multi-entity analysis

Compare distinct counts across entity pairs. For a rule keyed on host and user, 200 hosts and 5
users (40 hosts per user) points to a service account, lateral movement with one credential, or an
admin mass operation:

| Pattern | Interpretation |
|---|---|
| Many hosts, few users | Service or workload identity, lateral movement, admin activity |
| Few hosts, many users | Shared or jump hosts, or a compromised host serving many users |
| Many hosts, many users | Broad rule matching common behavior |
| Few hosts, few users | Targeted activity -- or a single noisy automation source |

Since agent and workload identities are now first-class (`identity_class` from
[UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)), report the pattern per
identity class. "Many hosts, few users" is expected for a deployment agent and alarming for a human
account.

### Upgrade path to dispositions

| Phase | Primary signal | Activity |
|---|---|---|
| 1 (0-3 months) | Cardinality | Start recording dispositions with reason codes; require them on high severity |
| 2 (3-6 months) | Cardinality | Compare cardinality-predicted noise with disposition-derived FP rates; adjust domain thresholds where they diverge |
| 3 (6-12 months) | Hybrid | Blend by data availability (below) |
| 4 (12+ months) | Dispositions | Cardinality remains a sanity check and covers new rules; divergence becomes a finding ("high cardinality but 90% TP -- why?") |

```
hybrid_score = disposition_weight * disposition_score + (1 - disposition_weight) * cardinality_score
  where disposition_weight = min(1.0, trusted_dispositioned_alerts / 100)
```

`trusted_dispositioned_alerts` counts human dispositions plus agent dispositions only from an agent
currently passing its gates.

---

## Part 2 -- Rule-Level Signal Quality Score

### Dimensions

**1. Entity diversity.** `count_distinct(field) / total_alerts`, normalized 0-100 with a
domain-specific direction. For an endpoint rule keyed on `host.id` (1,000 alerts): 0-10 hosts
scores 85-100, 11-100 scores 50-84, 101-500 scores 20-49, 500+ scores 0-19. The direction inverts
for DNS rules keyed on `dns.question.name`, where high cardinality may be the DGA signal.

```
normalized_diversity = interpolate(raw_ratio, domain.diversity_low, domain.diversity_high,
                                   domain.diversity_direction)   # lower_is_better | higher_is_better
```

**2. Entity concentration.** Top-N share. Moderate concentration (top-5 at 30-60%) scores highest;
top-5 at 95% scores about 20 (one source dominates); top-5 at 5% scores about 40 (very broad).
Read the caveat below before acting on a high-concentration penalty.

**3. Entity entropy.** Normalized Shannon entropy. For endpoint rules `100 * (1 -
normalized_entropy)`; for scanning-type network rules `100 * normalized_entropy`.

**4. Volume stability.** Coefficient of variation of daily counts over the window:
`stability = 100 * max(0, 1 - std_dev / mean)`. CV 0.1 scores 90; CV 2.0 scores 0. Zero-alert rules
get no SQS and a silence flag (Part 3).

**5. Periodicity.** Maximum autocorrelation of the hourly series at lags of 1, 4, 8, 12, 24, and 168
hours: `periodicity = 100 * (1 - max_autocorrelation)`. Clockwork firing almost always means
scheduled automation. Agentic operators run long and continuously but are bursty, not periodic, so
this dimension does not penalize them.

**6. Co-occurrence rate.** Share of the rule's alerts with at least one alert from a different rule
on the same entity within 15 minutes: `co_occurrence = 100 * rate`. Corroborated alerts are better
signal.

**7. Cross-domain correlation.** Share of alerts with a correlated alert from a different data
source domain (for example, endpoint plus network) within 30 minutes, using the entity mappings in
the [Domain-Aware Entity Framework](domain-aware-entity-framework.md#cross-domain-considerations):
`cross_domain = 100 * min(1, rate / 0.3)`. Even well-correlated rules rarely exceed 30%.

**8. Data source health.** `100 * mean(min(1, actual_events / expected_events))` per day. A source
silent for 10 of 30 days scores about 67. Silence caused by a parser change is drift, owned by
[UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) and
[UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md).

### Agent-ancestry split (2027 addition)

Legitimate AI coding agents trip endpoint rules built for adversaries. In one vendor's June 2026
telemetry, credential-access rules were 56.2% of blocking hits from agents such as Claude Code,
Cursor, and Codex, with examples including DPAPI browser-data decryption, `cmdkey /list`, and a
certutil-then-bitsadmin download pivot (OBSERVED, short window, single vendor, 2026-06 telemetry,
[Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Elastic recommends correlating
network, ancestry, and endpoint outcome for agent-spawned activity and not auto-closing
high-severity outcomes because a trusted agent is in the process tree (OBSERVED, 2026-08-07,
[Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).

So the score is computed **twice** where the endpoint data supports it: once over alerts whose
process ancestry includes an AI agent, and once over the rest. The agent-descendant flag is an
enrichment (for example, a custom `labels.agent_descendant` field set from an ancestry building
block rule; Elastic ships a "GenAI or MCP Server Child Process Execution" building block). Report:

```
agent_share   = agent_descended_alerts / total_alerts
sqs_agent     = SQS over agent-descended alerts
sqs_non_agent = SQS over the remainder
```

A rule whose noise is almost entirely agent-descended needs agent-aware tuning -- exclude the
specific known-good agent signature (tool, command pattern, target path), never "anything under an
agent parent" -- and this is a bounded tuning class in
[UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md). Rules covering
credential access, persistence, and tunnels keep alerting regardless of parent; the disambiguation
of agent-spawned alerts is [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md).

### Concentration Is Ambiguous: Agentic Sessions and Benign Agents

The cardinality heuristic assumes concentration on one entity means a persistent FP source. Two
2026 patterns break that assumption in opposite directions.

**Inversion 1 -- agentic intrusions concentrate true positives on one host.** Elastic studied four
suspected agentic intrusion sessions on eight hosts: more than 15,000 endpoint behavior alerts,
peaks of 33 alerts per minute on one host, ordinary post-exploitation techniques, and sessions that
routed around per-action blocks (OBSERVED, 2026-12-11,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
Scored naively, every rule involved would show extreme top-1 concentration, low entropy, a volume
spike, and a stability collapse -- exactly the profile this method labels "one noisy host, exclude
it". An automated tuner acting on that profile would suppress an active intrusion.

**Inversion 2 -- benign coding agents concentrate false positives on developer hosts.** The Sophos
data above means the same profile on a developer workstation is often legitimate agent activity.

**Rule.** Before any concentration penalty turns into a tuning action, check the concentrated
entity for burst and breadth:

- **Rule diversity in short windows** -- distinct rules (and distinct technique IDs) firing on that
  entity per minute or per 15 minutes. A persistent FP source fires one or two rules steadily; an
  agentic session fires many distinct rules in bursts.
- **Novelty** -- was the entity quiet on this rule until recently? Persistent FP sources are old.
- **Ancestry** -- is the activity agent-descended, and does it include a risky outcome (credential
  access, persistence, tunnel, egress to a new destination)?

For example, in Elastic:

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND host.id == "h-0042"
| EVAL minute = DATE_TRUNC(1 minute, @timestamp)
| STATS alerts = COUNT(*),
        rules  = COUNT_DISTINCT(kibana.alert.rule.uuid)
  BY minute
| WHERE rules >= 5
| SORT minute
```

Any minute with five or more distinct rules on the concentrated host (a hypothesis threshold; tune
locally) makes the host a **correlation candidate, not a tuning candidate**: route it to the agentic
tempo correlation family in the [correlation catalog](../correlation-rules/correlation-rule-catalog.md)
and to [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), and block
any automated exclusion for that entity. This check is a hard precondition for running UC-03 at A3.

### Domain-specific weights

Weights sum to 1.0. The agent-ancestry split is applied before weighting, not as a weight.

| Dimension | Endpoint | Network firewall | Cloud control plane | Identity provider |
|---|---|---|---|---|
| Entity diversity | 0.15 | 0.20 | 0.15 | 0.15 |
| Entity concentration | 0.15 | 0.20 | 0.20 | 0.20 |
| Entity entropy | 0.10 | 0.10 | 0.10 | 0.10 |
| Volume stability | 0.10 | 0.10 | 0.10 | 0.10 |
| Periodicity | 0.15 | 0.10 | 0.15 | 0.10 |
| Co-occurrence | 0.15 | 0.10 | 0.10 | 0.15 |
| Cross-domain correlation | 0.10 | 0.10 | 0.10 | 0.10 |
| Data source health | 0.10 | 0.10 | 0.10 | 0.10 |

Rationale in brief: periodicity is weighted up for endpoint and cloud because scheduled tasks,
functions, and configuration-compliance jobs dominate their noise; concentration is weighted up for
cloud and identity because a few principals generating most alerts is meaningful there; firewall
rules lean on IP diversity and top-talker analysis. For endpoint rules that key on
`process.command_line`, apply a 1.3x multiplier to the entity diversity contribution (capped at
100) to reflect command-line variety.

### Composite

```
signal_quality_score = sum(weight_i * dimension_score_i)    # 0-100, deterministic
```

### Worked example: endpoint rule "Suspicious PowerShell Download Cradle"

30-day window: 847 alerts; 12 distinct hosts; 8 users; 23 distinct command lines; top-5 hosts 78%;
top-1 host 41%; no agent-descended alerts.

| Dimension | Calculation | Score | Weight | Weighted |
|---|---|---|---|---|
| Entity diversity | 12 hosts / 847 alerts, concentrated | 82 | 0.15 | 12.30 |
| Entity concentration | Top-5 78%, top-1 41% | 55 | 0.15 | 8.25 |
| Entity entropy | Normalized 0.75; 100 x (1 - 0.75) | 25 | 0.10 | 2.50 |
| Volume stability | Mean 28.2, std 11.4, CV 0.40 | 60 | 0.10 | 6.00 |
| Periodicity | Autocorrelation 0.72 at 24 h | 28 | 0.15 | 4.20 |
| Co-occurrence | 340 of 847 within 15 min | 40 | 0.15 | 6.00 |
| Cross-domain | 85 of 847 with network/proxy alert; 0.10 / 0.30 | 33 | 0.10 | 3.30 |
| Data source health | 95% delivery | 95 | 0.10 | 9.50 |
| **Total** | | | **1.00** | **52.05** |

Command-line multiplier: 12.30 x 1.3 = 15.99, adjusted total 55.74. **SQS = 56.**

Burst check on the top host: no minute with more than two distinct rules, alerts at the same hour
daily for 30 days. It is a tuning candidate, not a correlation candidate.

**What AI adds** (the only AI step): "Investigate the top host (41% of volume) for a scheduled
PowerShell task. The daily periodicity and single-host concentration, with no rule burst on that
host, suggest a legitimate automation script. Excluding that script's specific command pattern on
that host would likely lift the score above 70; the remaining alerts co-occur with other endpoint
detections and should stay." The narrative is AI. The 56 is not.

---

## Part 3 -- Technique-Level Detection Confidence

Signal quality says how well one rule performs. Detection Confidence says how well a behavior is
detected. Four mediocre rules on the same artifact from the same source are one detection with
four signatures; two strong rules on different artifacts in different domains are genuinely good
coverage.

Since ATT&CK v18 the natural unit is the **Detection Strategy** and its Analytics (STANDARD,
2025-10, [MITRE](https://attack.mitre.org/resources/updates/updates-october-2025/)): an "observable
set" below corresponds closely to an Analytic. [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md)
consumes this score per strategy, and [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md)
maintains the rule-to-Analytic mapping it depends on. Map by technique ID, never by tactic display
name, because the v19 tactic split renames tactics.

### Inputs per technique or strategy

All mapped rules; each rule's SQS and alert volume; entity fields and detection mechanism; data
source domain; whether the rule fired in the window; and whether it passed an emulation test in the
window ([Validation Harness](validation-harness.md#detection-validation-emulation-with-run-markers)).

### Components

**Base score** -- volume-weighted mean SQS of rules that fired:

```
base = sum(sqs_i * volume_i) / sum(volume_i)        # 0 if no rule fired
```

**Observable diversity multiplier** -- distinct (primary field set, detection mechanism)
combinations:

```
observable_diversity = min(1.5, 0.7 + 0.2 * unique_observable_sets)   # 1 -> 0.9, 2 -> 1.1, 3 -> 1.3, 4+ -> 1.5
```

It starts below 1.0 because a single artifact type is fragile, and more so now that agents rebuild
payloads until they evade.

**Domain breadth multiplier** -- distinct data source domains:

```
domain_breadth = min(1.4, 0.8 + 0.2 * unique_domains)                 # 1 -> 1.0, 2 -> 1.2, 3+ -> 1.4
```

It starts at 1.0 because many techniques only manifest in one domain (registry persistence).

**Silence penalty** -- share of mapped rules with zero alerts:

```
silence_ratio   = silent_rules / all_rules
silence_penalty = 1.0 - 0.5 * silence_ratio ** 2     # 25% -> 0.97, 50% -> 0.88, 75% -> 0.72, 100% -> 0.50
```

A silent rule is either detecting something that has not happened, broken, or too narrow. The
2027 refinement: a silent rule that **passed an emulation test with a run marker inside the window**
is "verified silent" and does not count toward `silence_ratio`. This rewards continuous validation
(UC-26) and removes the old limitation that a rare-technique rule was penalized the same as a
broken one.

**Composite**:

```
detection_confidence = clamp(base * observable_diversity * domain_breadth * silence_penalty, 0, 100)
```

### Tiers

| Tier | Score | Operational meaning |
|---|---|---|
| Strong | 80-100 | Diverse, active, cross-domain. Review periodically |
| Functional | 60-79 | Works with known blind spots. Improve when resources allow |
| Degraded | 40-59 | Fires but unreliable or narrow. Tuning needed; may be feeding fatigue |
| Abandoned | 20-39 | Mostly silent or poor. Major rework |
| Blind | 0-19 | No effective detection. Highest priority for new content |

Degraded is in some ways worse than Blind for high-priority techniques: the program believes it has
coverage that analysts have learned to ignore.

### Worked example: T1059.001 PowerShell

| Rule | Domain | Observable set | SQS | Alerts |
|---|---|---|---|---|
| Download cradle (command-line match) | Endpoint | Process creation, command-line pattern | 56 | 847 |
| Base64 encoded command (command-line regex) | Endpoint | Same set as above | 71 | 234 |
| Script block suspicious keywords | Endpoint | Script block content | 68 | 412 |
| Outbound connection within 60 s of PowerShell start | Network firewall | Network connection, temporal correlation | -- | 0 (silent) |

```
base                 = (56*847 + 71*234 + 68*412) / (847 + 234 + 412) = 92,062 / 1,493 = 61.66
observable_diversity = min(1.5, 0.7 + 0.2*3) = 1.3
domain_breadth       = min(1.4, 0.8 + 0.2*2) = 1.2
silence_penalty      = 1.0 - 0.5 * 0.25**2   = 0.969
detection_confidence = 61.66 * 1.3 * 1.2 * 0.969 = 93.2   -> Strong
```

The multipliers carry the score: an attacker must evade command-line, script block, and network
observation. If the silent network rule passed an emulation test in the window, the penalty is 1.0
and the score is 96.2. With only the first two rules (one observable set, one domain), the score
falls to 59.25 x 0.9 = 53.3, Degraded -- two rules doing the same thing from the same source add
little.

### Using the scores

- Sort ascending; Blind and Abandoned are the gap list. High-priority techniques in Degraded come
  next.
- High base with low multipliers: good rules, too narrow. A rule in another domain or on another
  observable moves the score most.
- Many silent rules: check data and parsers before writing new content; add emulation tests so
  silence becomes verifiable.
- Weight the gap list by threat relevance before acting; this score measures capability, not
  adequacy against a threat model ([UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md)
  supplies the threat side).
- Leadership view: techniques per tier, trend over time, coverage by tactic ID.

---

## Scoring Window, Refresh, and Edge Cases

- **Window**: 30 days rolling for SQS. For entities with long-gap behavior, correlation uses
  longer adaptive windows; scoring does not need to.
- **Minimum data**: 10 alerts. Rules with 1-9 alerts are scored with a "low confidence" flag and
  reduced weight in the Detection Confidence roll-up; zero-alert rules get the silence flag.
- **Refresh**: daily recommended, weekly acceptable; store daily scores for trend lines. A falling
  score means the rule's environment changed (new FP source, data degradation) -- or an intrusion
  started; the burst check decides which.
- **Multi-source rules**: score against the primary data source in the rule metadata, else infer
  from the grouping fields.
- **New rules**: prorated with a "new rule" flag; the 10-alert minimum still applies.
- **Correlation rules**: excluded from the population of the rules they consume, so a correlation
  alert does not re-count its own inputs.

## Limitations

1. **Cardinality is not causation.** A worm on 500 hosts is high-cardinality and entirely true
   positive; an agentic session on one host is extreme concentration and entirely true positive.
2. **Entity resolution quality.** `SERVER01`, `server01.corp.example`, and `10.1.2.3` must resolve to
   one host (prefer `host.id`) and `jsmith` and `CORP\jsmith` to one user before counting;
   otherwise counts inflate.
3. **Severity-blind.** Cardinality ignores severity; weight or filter where severity is reliable.
4. **Window sensitivity.** Longer windows accumulate entities; keep the window fixed for
   comparability.
5. **Mapping quality.** Detection Confidence is only as good as the rule-to-technique mapping.
6. **Presence, not completeness.** A Strong score means existing rules work; new variants within the
   technique may still evade all of them.
7. **Multiplier caps.** Diminishing returns are intentional; 4 and 10 observable sets score the
   same.
8. **Agent dispositions.** Hybrid scoring inherits any drift in a triage agent's verdicts; that is
   why agent dispositions count only while the agent passes its gates.

## Where AI Adds Value -- and Where It Does Not

AI does not compute, adjust, or override any score. It explains a score in context, drafts the
tuning hypothesis (which exclusion, on which entity, with what expected effect), writes the
technique-level gap narrative for leadership, and flags where a score and the burst check disagree.
Every number it cites must come from the deterministic outputs, and its recommendations are A2
proposals except for the bounded exclusion classes UC-03 has proven safe in the harness.
