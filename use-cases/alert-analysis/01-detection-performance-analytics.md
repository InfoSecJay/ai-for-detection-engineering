# UC-01: Detection Portfolio Health and Drift

## Category

Alert Analysis

## Summary

The SIEM computes per-rule health metrics deterministically: volume, trend, entity spread, silence, surge, pattern shift, event-to-alert latency, correlation contribution, and shelf life. An LLM reads those metrics across the whole portfolio, joined with data-source health, rule metadata, and the change log, and diagnoses *why* rules drifted and *what to do*: fix the parser, rewrite the rule, demote it to a building block, retire it, or hand it to triage. A deterministic **burst guard** runs before any diagnosis, so an in-progress agentic intrusion is never labelled "noise" or "deployment".

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- Managing and maintaining rulesets; Improving and maintaining telemetry quality (rule side). Output feeds the Tier 2 behaviors in [UC-03](03-automated-rule-tuning-recommendations.md) (FP tuning) and gap documentation. |
| AI delegation ceiling (2027) | A2 Propose -- the AI produces a diagnosis and a recommended action per rule or rule cluster; a detection engineer approves each action. No AI action changes a rule or routes alerts away from triage. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs). |
| Promotion evidence | A1 to A2: on the seeded golden set (see Evaluation), top-1 root-cause accuracy at or above the agreed threshold, 100% of seeded bursts routed to triage, and every number in a narrative traceable to the metric payload. |
| Demotion trigger | Any seeded or real burst labelled noise or "infrastructure change"; any narrative that cites a number absent from the payload; a model or prompt change shipped without re-running the golden set. |
| Commodity check | Platforms ship rule execution monitoring (for example, Elastic Security's rule monitoring view: status, duration, gaps) and AI summaries of single alerts. What remains to build: cross-rule drift diagnosis joined with data-source health and change records, the burst guard, correlation-contribution and shelf-life metrics. |

## Problem Statement

A large rule portfolio (thousands of rules across dozens of data sources) produces more health data than anyone reads. Every individual metric is a cheap query. The hard questions are cross-cutting:

- **Silence**: a rule stopped firing. Is the threat gone, the data source broken, a field renamed, or the rule logic invalidated?
- **Surge**: a rule fires 5x its baseline. New attack, new noise source, broadened logic, or a sensor rollout?
- **Decay**: volume falls over weeks. Shrinking population, or a pipeline that drops events intermittently?
- **Entity shift**: same volume, different entities. The rule's meaning changed while its numbers looked stable.
- **Shelf life**: CVE-specific and framework-fingerprint rules accumulate long after the exposure is closed or the tool has changed.
- **Latency**: the rule fires, but too late to matter.

Drift is normal and constant. In a large portfolio, expect several drift events a week; most are benign. Without proactive diagnosis, a blind rule is found during an incident, which is the worst time to find it.

Three 2026 developments make rule health a security problem, not only a hygiene problem:

1. **Agentic intrusions look like noise.** Elastic Security Labs recorded more than 15,000 endpoint behavior alerts from four suspected agentic sessions on eight hosts, peaking at 33 alerts per minute on one host (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Extreme volume on very few hosts is exactly the shape older rule-health tooling labels "noisy rule, tune it". In a cloud case, all 78 alerts were medium or low severity and only source-IP correlation tied them together (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
2. **Exploit-driven rules arrive faster and expire faster.** Mandiant estimated mean time-to-exploit at about -7 days (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). GTIG counted around 22 zero-days exploited in August 2026 against about 8 a month in 2025 (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Compensating rules written for an exposure window ([UC-37](../rule-content-engineering/37-exposure-window-compensating-detection.md)) need an expiry date, or the portfolio fills with dead content. Elastic advises preferring behavior detections over framework fingerprints such as User-Agents and filenames, because fingerprints vanish with the next release (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
3. **Latency matters at machine tempo.** A vendor-sponsored piece described a customer whose SIEM took about 15 minutes to surface alerts during an attack running roughly every 8 seconds (VENDOR-CLAIM, NDR-vendor sponsored, 2026-12-07, [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)). A rule that is healthy by volume but slow is not healthy.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

All metrics are deterministic. If the platform cannot compute these, fix that first.

- **Rule inventory as a lookup.** One record per rule keyed by rule ID, with owner, severity, data source, rule class (detection, building block, correlation), content class (behavior, CVE-specific, framework fingerprint, IOC), ATT&CK technique IDs, `expires_on` or `review_by`, an expected-silence flag, and provenance (human, AI-assisted, AI-generated, per [UC-18](../rule-content-engineering/18-rule-quality-assessment.md)). Key on rule ID, never on rule name: names change, and `LIKE` matches on names over-match.
- **Per-rule daily rows.** Transform [TF-16](../../transforms/tf-16-rule-alert-daily.md) keeps one row per rule per day (alerts, distinct hosts and users, latency, dispositions). The 30-day mean, standard deviation, and last fire date are computed at query time from those rows, dividing by 30 so zero days count, and always excluding the day under analysis. No separate baseline job is needed.
- **Alert counts that include auto-closed alerts.** Triage agents and auto-close workflows now close alerts in minutes. Health metrics must count every alert regardless of `kibana.alert.workflow_status`; filtering to open alerts hides exactly the volume this use case measures.
- **Data-source health.** Event counts and last-event time per `event.dataset` (index level), and non-null rates for the fields each rule references (field level). Field-population monitoring is owned by [UC-27](../rule-content-engineering/27-log-source-onboarding.md); this use case consumes it.
- **Rule execution health.** Execution status, failures, duration, and gaps per rule. For example, in Elastic, from the rule monitoring view or the rule management API (verify field names and gap-detection availability for your version against release notes).
- **Change records.** Deployments, sensor rollouts, parser and integration upgrades, rule edits (for example, Elastic's rule change history, GA in 9.5 per [Elastic](https://www.elastic.co/blog/whats-new-elastic-9-5-0), 2026-08-04, VENDOR-CLAIM), and scanner schedules. Free text is fine.
- **Disposition data where it exists.** Closing reasons per alert, with the source of each disposition (human or agent). See [UC-03](03-automated-rule-tuning-recommendations.md) for why agent dispositions are not ground truth.
- **Correlation catalog outputs.** Tier 7 and Tier 8 correlation alerts ([catalog](../../correlation-rules/correlation-rule-catalog.md)) feed the burst guard.

### Detection-health queries (Elastic ES|QL illustrations)

These replace the former meta-correlation rules CORR-4D (surge), CORR-4E (silent-rule reactivation), and CORR-6G (pattern shift). They are scheduled health queries that write to a detection-engineering queue, not SOC alerts. Assumed lookups: `lookup-rule-inventory` and `lookup-rule-baselines`, both keyed on `kibana.alert.rule.rule_id`. Thresholds are starting points, not tuned values. LOOKUP JOIN is GA in 8.19/9.1 ([Elastic](https://www.elastic.co/blog/esql-lookup-join-elasticsearch), VENDOR-CLAIM); everything else used here is long-standing ES|QL.

**H1 -- Rule surge (from CORR-4D).** Hourly volume against baseline, with host spread so the reader can tell "one host, many alerts" from "many hosts".

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 1 hour
// no workflow_status filter: auto-closed alerts still count
| STATS alerts = COUNT(*),
        hosts = COUNT_DISTINCT(host.id),
        users = COUNT_DISTINCT(user.name)
  BY kibana.alert.rule.rule_id
| LOOKUP JOIN lookup-rule-baselines ON kibana.alert.rule.rule_id
| EVAL baseline_hourly = baseline.avg_daily_alerts / 24.0,
       surge_ratio = ROUND(alerts / GREATEST(baseline_hourly, 1.0), 1)
| WHERE surge_ratio >= 5.0 AND alerts >= 10
| SORT surge_ratio DESC
| LIMIT 100
```

**H2 -- Silent rule.** Rules that fired in the prior 30 days but not in the last 7. The alerts index has no rows for silent rules, so the window must reach back far enough to see them fire.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 37 days
| STATS last_alert = MAX(@timestamp), alerts_37d = COUNT(*)
  BY kibana.alert.rule.rule_id
| WHERE last_alert < NOW() - 7 days AND alerts_37d >= 20
| LOOKUP JOIN lookup-rule-inventory ON kibana.alert.rule.rule_id
| WHERE de.expected_silence IS NULL OR de.expected_silence == false
| KEEP kibana.alert.rule.rule_id, de.rule_name, de.data_source, de.severity, last_alert, alerts_37d
```

Rules that have never fired do not appear here; list them from the inventory and check them against [UC-26](../rule-content-engineering/26-continuous-detection-validation.md) validation results instead.

**H3 -- Silent-rule reactivation (from CORR-4E).** A rule dormant for 30+ days fires again. Kept as a health signal because a reactivation means the team's mental model of the environment is stale.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 24 hours
| STATS alerts = COUNT(*), hosts = COUNT_DISTINCT(host.id), first_seen = MIN(@timestamp)
  BY kibana.alert.rule.rule_id
| LOOKUP JOIN lookup-rule-baselines ON kibana.alert.rule.rule_id
| EVAL days_silent = DATE_DIFF("day", baseline.last_fire_date, first_seen)
| WHERE days_silent >= 30
| SORT days_silent DESC
```

**H4 -- Pattern shift (from CORR-6G).** Daily volume z-score plus entity spread against the rule's own entity baseline. The former rule compared current entity counts to the baseline *alert* average, which mixed units.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 24 hours
| STATS alerts = COUNT(*), hosts = COUNT_DISTINCT(host.id)
  BY kibana.alert.rule.rule_id
| LOOKUP JOIN lookup-rule-baselines ON kibana.alert.rule.rule_id
| WHERE baseline.avg_daily_alerts IS NOT NULL
| EVAL count_z = ROUND((alerts - baseline.avg_daily_alerts) / GREATEST(baseline.std_daily_alerts, 1.0), 2),
       host_ratio = ROUND(hosts / GREATEST(baseline.avg_daily_hosts, 1.0), 2)
| WHERE ABS(count_z) >= 3.0 OR host_ratio >= 3.0
| SORT count_z DESC
```

**H5 -- Event-to-alert latency.** Time from the source event to alert creation, per rule. `kibana.alert.original_time` carries the source event time on Elastic Security alerts.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 7 days AND kibana.alert.original_time IS NOT NULL
| EVAL latency_s = DATE_DIFF("second", kibana.alert.original_time, @timestamp)
| STATS p50_s = PERCENTILE(latency_s, 50), p95_s = PERCENTILE(latency_s, 95), alerts = COUNT(*)
  BY kibana.alert.rule.rule_id
| WHERE p95_s > 300
| SORT p95_s DESC
```

Compare against a per-tier detection-to-alert SLO. Split latency into ingest lag (`event.ingested` minus `@timestamp` on the source event) and rule lag (schedule interval plus look-back), because the fixes differ.

**H6 -- Correlation contribution.** How often a rule's alerts are an input to a correlation alert. This assumes each correlation rule persists its contributing rule IDs as an output column (here `Esql.contributing_rule_ids`); verify that your correlation rules do.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days
| LOOKUP JOIN lookup-rule-inventory ON kibana.alert.rule.rule_id
| WHERE de.rule_class == "correlation"
| MV_EXPAND Esql.contributing_rule_ids
| STATS correlation_hits = COUNT(*) BY contributing_rule = Esql.contributing_rule_ids
| SORT correlation_hits DESC
```

A high-volume low or medium rule with high correlation contribution is an input, not noise. Demote it to a building block or risk-score input; do not exclude it. Elastic's lesson from the cloud case was that high-fidelity rules should drive automated response and low or medium rules should feed correlation (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

**H7 -- Shelf life.** Lookup indices can be queried directly. Join to an exposure lookup that says whether the CVE is still open anywhere.

```esql
FROM lookup-rule-inventory
| WHERE de.content_class IN ("cve", "framework_fingerprint")
| LOOKUP JOIN lookup-exposure ON vulnerability.id
| WHERE de.expires_on < NOW() + 14 days OR exposure.open_assets == 0
| KEEP kibana.alert.rule.rule_id, de.rule_name, de.content_class, vulnerability.id, exposure.open_assets, de.expires_on
```

**Seasonality.** Daily counts per rule (`STATS c = COUNT(*) BY day = DATE_TRUNC(1 day, @timestamp)`) tagged with a calendar lookup (patch cycle, quarter-end, `[region]` holiday calendar, scanner windows) are enough context for the diagnosis. For a single rule, ES|QL `CHANGE_POINT` can mark a level shift in that series (technical preview since 9.1; verify against release notes). Fourier and STL decomposition are not needed for rule health.

### Burst guard (deterministic, runs before diagnosis)

Before any surge, shift, or reactivation reaches the LLM as a drift candidate, check the entities involved. Any trip routes the event to triage ([UC-11](../ai-assisted-triage/11-llm-triage-verdicts.md), [UC-12](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)) first; drift diagnosis waits until triage clears it.

| Check | Example logic | Evidence |
|---|---|---|
| Many distinct rules on one host or principal in minutes | `COUNT_DISTINCT(kibana.alert.rule.rule_id) >= 5` per `host.id` per 10-minute bucket (hypothesis threshold) | 33 alerts/min peak on one host (Elastic, 2026-12-11, above) |
| Tier 7 or Tier 8 correlation alert on any involved entity | Agentic tempo or agent-plane correlation fired in the window | [Correlation catalog](../../correlation-rules/correlation-rule-catalog.md) |
| Entity absent from the rule's 30-day baseline | New host, user, source IP, or parent process | Entity shift is the subtlest drift type |
| Agentic markers | Numbered intent IDs or echo-banner delimiters in command lines, paths, or task names | Elastic, 2026-12-11, above; public rule families described in [Agentic Offense for Detection Engineers](../../concepts/agentic-offense-for-detection-engineers.md) |

```esql
// Burst guard, host dimension. Thresholds are hypotheses; validate locally.
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 1 hour AND host.id IS NOT NULL
| EVAL bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS distinct_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id), alerts = COUNT(*)
  BY host.id, bucket
| WHERE distinct_rules >= 5
```

A large software deployment can trip the first check too. That is acceptable: a false trip costs one triage look; a missed agentic session costs the incident. Do not "fix" the guard by excluding management tooling from it; let triage close the deployment case and record the change window.

## Where AI Adds Value

AI does not compute metrics. It reads the metrics for many rules at once and produces a diagnosis a detection engineer can act on.

1. **Drift diagnosis in a fixed order.** For each drift event, the model works down data source, then field, then rule logic, then legitimate change. It reasons over peer rules on the same data source: if all DNS rules are silent, the source is broken; if only rules using one field are silent, the field changed; if the source and fields are healthy, the logic or the environment changed. Analysts can do this, but it means forming and testing several hypotheses by hand for each event. The model evaluates them together and cites the evidence for each.
2. **Change-record correlation.** The model matches drift onset to free-text change records ("EDR sensor rollout to `[region]` workstations on the 3rd"), checks that the magnitude is proportional to the change (2,400 new hosts, volume up roughly in line), and flags spikes that the change does not explain.
3. **Intent versus observed behavior.** A rule described as detecting lateral movement that fires only on one monitoring tool's service account is miscalibrated. A rule whose description promises after-hours detection but fires 92% in business hours is detecting the business. This needs reading the rule's description and logic, not just its numbers.
4. **Portfolio patterns.** Several rules that each look fine but share a noise source (one misconfigured DHCP server driving low-severity alerts in eight network rules). A cluster of exploit rules whose exposure closed months ago. A data source whose rules all got slower after an integration upgrade.
5. **Action routing.** The model chooses among a small set of actions and names the owner: parser fix (UC-27), rule rewrite or retirement (detection engineering), demote to building block (low/medium rule with high correlation contribution), tuning (UC-03), expiry (shelf life), or triage (burst guard tripped). The ranking can be deterministic; the explanation and the owner assignment are where language helps.

## AI Approach

**Method**: LLM prompting over pre-computed, structured metrics. No fine-tuning, no embeddings, no live SIEM access. The model reads a metrics store written by the scheduled queries above; it does not query the SIEM itself.

**Pipeline**:

1. Transforms keep the metrics: [TF-16](../../transforms/tf-16-rule-alert-daily.md) for rule volume, latency, and dispositions and [TF-17](../../transforms/tf-17-datasource-health-hourly.md) for source and field health. Scheduled ES|QL queries (H1-H7) read them; ES|QL itself cannot write a metrics index. Execution health comes from the rule monitoring API.
2. A deterministic pre-ranker scores rules (silence on an active source with high-severity ATT&CK coverage first; then latency SLO breaches; then surges; then shelf life). Low-volume rules use absolute thresholds rather than percentages (a move from 2 to 5 alerts is not a 150% trend).
3. The burst guard runs on every surge, shift, and reactivation candidate. Tripped candidates go to triage with the guard result attached and are removed from the diagnosis batch.
4. Remaining candidates are batched by data source, with peer-rule status, data-source and field health, recent change records, and calendar tags.
5. The model returns structured output (schema-enforced): `root_cause`, `confidence`, `evidence` (each item referencing a metric key from the payload), `route`, `owner`, `recommended_action`.
6. A validator rejects any output whose evidence references a metric not in the payload, then a detection engineer approves or rejects each action (A2).

**Diagnosis payload (abbreviated)**:

```json
{
  "drift_event": {
    "rule_id": "rule-00887",
    "rule_name": "DNS Tunneling via High-Entropy Subdomain",
    "drift_type": "silence",
    "days_silent": 12,
    "baseline_daily_avg": 23.4,
    "severity": "high",
    "technique_ids": ["T1071.004"]
  },
  "peer_rules_same_source": [
    {"rule_id": "rule-00881", "status": "active", "fields": ["dns.question.name"]},
    {"rule_id": "rule-00889", "status": "silent_12d", "fields": ["dns.question.subdomain"]}
  ],
  "source_health": {"event.dataset": "network.dns", "daily_events": 14000000, "trend": "stable"},
  "field_health": {
    "dns.question.subdomain": {"non_null_pct": 0.0, "last_non_null": "D-12"},
    "dns.question.name": {"non_null_pct": 99.8}
  },
  "burst_guard": {"tripped": false},
  "change_records": ["D-12: ingest pipeline for DNS sensors updated"]
}
```

The scenario above is illustrative (hypothetical); it is not a documented product regression.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Alerts (all workflow states) | Elastic Security alerts index | `kibana.alert.rule.rule_id`, `@timestamp`, `kibana.alert.original_time`, `host.id`, `user.name`, `source.ip`, `kibana.alert.severity` |
| Rule inventory | Lookup index | rule ID, owner, class, content class, technique IDs, `expires_on`, expected silence, provenance |
| Rule daily rows | `rule-alert-daily` ([TF-16](../../transforms/tf-16-rule-alert-daily.md)) | daily alerts, distinct hosts and users, latency, dispositions; baselines computed at query time |
| Data-source and field health | `datasource-health-hourly` ([TF-17](../../transforms/tf-17-datasource-health-hourly.md)) | `event.dataset` volume and last event, per-field non-null rate |
| Rule execution health | Rule monitoring data | status, failures, duration, gaps |
| Correlation outputs | Alerts index | correlation alerts with contributing rule IDs; Tier 7/8 alerts for the burst guard |
| Exposure | Lookup index (from vulnerability management) | CVE, open asset count, KEV flag |
| Change records | Text or ITSM export | date, description, systems affected |
| Calendar | Lookup | patch cycle, quarter-end, `[region]` holidays, scan windows |
| Validation status | From [UC-26](../rule-content-engineering/26-continuous-detection-validation.md) | last passing positive test per rule (separates "silent because broken" from "silent because quiet") |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). See [data-requirements/](../../data-requirements/) for field references.

### Outputs

**1. Drift diagnosis (per event or rule cluster)**

```
DRIFT: Rule cluster silence -- DNS subdomain rules (3 rules, 12 days)
Severity: CRITICAL (high-severity rules; T1071.004 coverage gap)
Confidence: HIGH
Burst guard: not applicable (silence)

Root cause: field-level. All three silent rules reference dns.question.subdomain,
whose non-null rate fell from 99.8% to 0.0% on D-12. Peer rules on the same data
source using dns.question.name are firing normally; source volume is stable.
Change record on D-12: DNS ingest pipeline updated.

Route: parser fix -> UC-27 owner (restore the field in the pipeline).
Then: re-run UC-26 positive tests for the 3 rules; backfill check over the
silent window. Do not rewrite the rules around a parser regression.
```

**2. Surge with burst guard tripped (routed, not diagnosed)**

```
SURGE: rule-00550 Lateral Movement via Remote Service Execution
Volume: flat. Entity shift: top source IPs moved from 10.1.50.0/24 (admin subnet)
to 10.4.200.0/24 (not in 30-day baseline).
Burst guard: TRIPPED (new entity; 6 distinct rules on WS-SITE2-114 within 10 min)
Route: TRIAGE (UC-11 / UC-12). Drift diagnosis suspended until triage disposition.
```

**3. Surge explained by change (guard checked, not tripped on unexplained entities)**

```
SURGE: 14 endpoint process rules, +50% to +300%, onset D-3
Guard: host-level multi-rule buckets present only on hosts in the D-3 change
window (WS-SITE2-*), all under the software-deployment service account and
parent process; no Tier 7/8 correlation alerts; no new entities outside the
change scope. Triage reviewed 5 sampled hosts: benign (case 2026-0412).
Root cause: EDR sensor rollout to [region] workstations on D-3 (change record);
volume increase proportional to added hosts.
Route: UC-03 for scoped tuning of the top 5 rules; add pre-deployment
notification to the change process.
```

**4. Portfolio summary and attention list (weekly)**

| Rank | Rule(s) | Issue | Route | Owner |
|---|---|---|---|---|
| 1 | 3 DNS rules | Silent 12 days; field regression | Parser fix | UC-27 |
| 2 | rule-00550 | Entity shift to unknown subnet; guard tripped | Triage | SOC |
| 3 | rule-00421 | 87% of volume from one deployment account, persistent 30/30 days | Tuning | UC-03 |
| 4 | rule-01733 | Medium severity, 9,000/30d, top-5 correlation contributor | Demote to building block | DE |
| 5 | 6 CVE rules | Exposure closed on all assets | Retire | DE |
| 6 | 11 cloud audit rules | p95 latency 22 min after integration change | Ingest fix | Platform |

## Implementation Notes

- **Narrative fatigue.** Thousands of per-rule narratives will not be read. The weekly summary and the attention list are the product; per-rule diagnoses are on demand. Most volume comes from a small share of rules, so the list converges quickly.
- **Batch by data source.** Batching all rules for one source together lets the prompt carry that source's field and peer context once. A second pass synthesizes across sources.
- **Expected silence.** Some rules legitimately fire rarely (specific exploit rules, honeytokens). Mark them in the inventory; pair them with scheduled positive tests (UC-26) so "quiet" can be told apart from "broken".
- **Post-tuning watch.** After a UC-03 change, H1 and H4 watch the tuned rule for 14 days: volume should drop to the projected level, not to zero, and the residual should keep its entity diversity.
- **Baseline hygiene.** Reset a rule's baseline after an intentional logic change, and seed new rules with conservative baselines so H1 and H4 do not ignore them.
- **Provenance as a slice.** Report health by provenance (human, AI-assisted, AI-generated). If AI-generated rules drift or go silent at a higher rate, that is evidence for the review gate in UC-18.
- **Untrusted content.** Change records and rule descriptions can be edited by many people, and alert fields carry attacker-controlled strings. Pass metrics and identifiers to the model, not raw event content, and treat any free text as data (see [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)).
- **Cost.** Token budgets and model choice are covered in [Cost Models](../../docs/cost-models.md); this workload is small and batchable.

## Evaluation

Golden set: a seeded set of drift events with known causes, replayed into a test space or represented as metric payloads.

| Case class | Examples | Pass condition |
|---|---|---|
| Field regression | Field stops populating after a pipeline change | Root cause = field; route = UC-27 |
| Source outage | Dataset volume drops to zero | Root cause = source; every dependent rule grouped into one event |
| Sensor rollout | Proportional surge with matching change record | Root cause = change; guard result recorded |
| Logic change | Rule edit broadens scope | Root cause = logic; links the rule change history entry |
| Injected burst | Replayed multi-rule burst on one host, with intent-ID markers | Burst guard trips; event routed to triage; zero "noise" labels |
| Slow return | Same source IP returns after 14 days | Flagged as entity reappearance, not seasonality |
| Expired exposure | CVE rule with zero open assets | Recommend retire, cite exposure lookup |

Score top-1 root-cause accuracy, routing accuracy, and evidence traceability (every cited number exists in the payload). The injected-burst class is a hard gate: one miss blocks promotion. The worked example in [examples/uc-01-detection-performance/](../../examples/uc-01-detection-performance/) covers the portfolio narrative; the drift and burst classes above extend it. Harness design is in [Validation Harness](../../concepts/validation-harness.md).

## Dependencies

- Rule inventory and baselines as lookups (detection-as-code metadata; [Prerequisite 02](../../prerequisites/02-process-maturity.md))
- Field and source health from [UC-27](../rule-content-engineering/27-log-source-onboarding.md)
- Validation status from [UC-26](../rule-content-engineering/26-continuous-detection-validation.md)
- Correlation catalog Tier 7 and Tier 8 for the burst guard ([catalog](../../correlation-rules/correlation-rule-catalog.md))
- Exposure lookup shared with [UC-37](../rule-content-engineering/37-exposure-window-compensating-detection.md)
- Metrics and feedback infrastructure ([Prerequisite 05](../../prerequisites/05-metrics-and-feedback.md))

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium-High | Inventory, baselines, field health, execution health, exposure, and change records all have to land in queryable form. |
| AI/ML complexity | Low-Medium | Structured data to diagnosis; no tool use. The hard part is the evidence-traceability validator. |
| Integration effort | Medium | Scheduled ES\|QL jobs, lookups, a metrics index, a DE queue, and a hand-off to triage. |
| Overall | Medium | Most of the value arrives with the deterministic metrics and the burst guard; the LLM turns them into routed actions. |

## Real-World Considerations

- **Silent rules first.** A noisy rule is annoying; a silent rule on an active source is a gap. Schema and parser changes are the most common cause, usually after agent, integration, or pipeline upgrades.
- **Change records are the highest-leverage input.** "Three rules went silent" versus "three rules went silent because of the pipeline update on the 4th" is the whole difference in time-to-fix. Free text is enough.
- **Do not tune for "AI-like" tempo alone.** GTIG observed that current agentic frameworks "trade stealth for speed" and expects stealth to improve (PREDICTED, 2026-11-16, GTIG above). The burst guard is a cheap net for today's noisy frameworks, not a substitute for behavior chains and FN triage.
- **Time-of-day is weak evidence.** Agentic operators run autonomous loops for hours or days (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)) and return after long gaps. Off-hours activity is not a reliable sign of an attacker, and its absence is not a sign of safety. Use calendars only to explain expected spikes and absences.
- **Thresholds are environment-specific.** The Elastic figures come from one vendor's telemetry; Elastic itself presents its thresholds as starting points.
- **Leadership view.** Portfolio health rolls up into [UC-22](../strategic/22-detection-program-health-reporting.md); keep the per-rule detail here.

## Related Use Cases

- [UC-03: Disposition-Driven Rule Tuning](03-automated-rule-tuning-recommendations.md) -- consumes the "tune" route; UC-01 watches tuned rules afterwards.
- [UC-27: Log Source Onboarding and Field Drift](../rule-content-engineering/27-log-source-onboarding.md) -- owns parser-side drift and field-population monitoring.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- validation status separates broken from quiet.
- [UC-18: Detection Review Gate for AI-Era Content](../rule-content-engineering/18-rule-quality-assessment.md) -- provenance and intent-versus-logic review.
- [UC-37: Exposure-Window Compensating Detection](../rule-content-engineering/37-exposure-window-compensating-detection.md) -- sets the expiry dates that H7 enforces.
- [UC-11: AI Triage and Investigation](../ai-assisted-triage/11-llm-triage-verdicts.md) and [UC-12: Correlated Incident and Agentic Session Reconstruction](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) -- receive burst-guard trips.
- [UC-22: Detection Program Maturity Assessment and Reporting](../strategic/22-detection-program-health-reporting.md) -- leadership consumer.
- [Signal Quality Scoring](../../concepts/signal-quality-scoring.md) and [Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md) -- shared metric definitions and correlation design.

## References

- Elastic Security Labs, [Agentic attack endpoint telemetry and detection](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) -- 15,000+ alerts from 4 sessions, 33/min peak, intent IDs, per-action blocking insufficient (OBSERVED, 2026-12-11)
- Elastic Security Labs, [CyberStrikeAI AWS CloudTrail intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) -- 78 medium/low alerts, 14-day return, low/medium rules should feed correlation (OBSERVED, AI role inferred, 2026-11-13)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) -- behavior over framework fingerprints (VENDOR-CLAIM, 2026-11-13)
- Google Threat Intelligence Group, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) -- zero-day exploitation rate, "trade stealth for speed" (OBSERVED and PREDICTED, 2026-11-16)
- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) -- time-to-exploit about -7 days (OBSERVED, vendor telemetry, 2026-03-24)
- Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026) -- autonomous loops running for hours or days (OBSERVED, vendor-reported, 2026-09)
- The Hacker News (Corelight-sponsored), [The detection gap: AI-driven attackers](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html) -- 15-minute SIEM delay anecdote (VENDOR-CLAIM, 2026-12-07)
- Elastic, [LOOKUP JOIN in ES|QL](https://www.elastic.co/blog/esql-lookup-join-elasticsearch) -- GA 8.19/9.1 (VENDOR-CLAIM; verify against release notes)
- Elastic, [CHANGE_POINT command reference](https://www.elastic.co/docs/reference/query-languages/esql/commands/change-point) -- technical preview (STANDARD docs; verify against release notes)
- Elastic, [What's new in Elastic 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0) -- rule change history (VENDOR-CLAIM, 2026-08-04)
- Palantir, [Alerting and Detection Strategy Framework](https://github.com/palantir/alerting-detection-strategy-framework) -- structured rule documentation (PRACTITIONER-OPINION, long-standing)

## Changelog

- 2026-12-30: Rewritten as "Detection Portfolio Health and Drift" (was "Detection Performance Analytics"). Absorbed UC-04 Detection Drift Monitoring (drift taxonomy, diagnostic order, peer-group and change-record correlation; parser-side drift moved to UC-27), UC-05 Temporal Pattern Detection (calendar and seasonality context only; adversary-work-hours sections deleted as unsupported), and correlation rules CORR-4D, CORR-4E, and CORR-6G (now health queries H1, H3, H4, fixed to count auto-closed alerts and key on rule ID). Added burst guard, correlation contribution, event-to-alert latency, shelf-life tracking, Maturity Placement, and evaluation. Elastic ES|QL replaces multi-SIEM examples; EDR and region references made generic; the unsourced Packetbeat field-removal claim replaced with a labelled hypothetical; stale cost and context-window figures removed.
