# UC-32: Entity Behavior Profile for AI Triage

## Category

AI-Assisted Triage

## Summary

Precompute per-entity state in the SIEM so that every new alert, triage verdict (UC-11), or investigation (UC-14) does one lookup by entity and gets back a compact context block: current risk posture, recent alert history with analyst dispositions, and a behavioral baseline compared with the last 24 hours. The AI never computes "what is normal for this user" at triage time. It reads a profile that transforms and the native risk engine maintain continuously, and spends its reasoning on what the profile means for this alert.

This is not UC-02 (Entity Cardinality Noise Analysis). It uses the same alert data grouped the opposite way. UC-02 groups by rule and asks "is this rule noisy?" for a detection engineer. UC-32 groups by entity and asks "is this user acting abnormally right now?" for a triage agent. The two share one index and one transform, described below.

## Problem Statement

A SOC with thousands of indicator-grade alerts per day cannot triage them one at a time, and an AI triage layer inherits the same problem in a worse form. The questions an analyst asks first about any alert are about the entity, not the rule:

- How risky is this user right now, and why?
- Has this user tripped this rule before? What did we decide last time?
- Is this user's activity today unusual for this user, or unusual only in the abstract?
- Is this a service account, a break-glass account, a scanner, or a person?

If the triage agent answers these by running ad hoc aggregations on every alert, three things go wrong. The queries are expensive at alert volume (a 14-day baseline over identity telemetry per alert is not a triage-time query). The answers are inconsistent because each prompt phrases the aggregation slightly differently. And the agent spends its context window on raw rows instead of on reasoning.

The deterministic fix is old: precompute per-entity state the way Splunk's risk index, Sentinel UEBA, and Elastic Entity Analytics already do for risk, and extend the same idea to alert history and behavioral baselines. What is new in 2026 is the consumer. The profile is built to be read by an LLM in one tool call, so it has to be compact, typed, self-describing, and honest about its own staleness.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

Everything that produces the profile is deterministic and belongs to the SIEM, its transforms, and its ingest pipelines:

- **Identity normalization.** `jsmith`, `CORP\jsmith`, `jsmith@corp.example`, and the IdP's internal ID must collapse to one canonical key before anything is grouped by user. Otherwise the baseline fragments into four thin profiles and every comparison is wrong. See [UC-33](33-identity-nhi-resolution.md) and the [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md). This repo standardizes on `canonical_user_id` as the stored key; the design below assumes it exists on alerts and on the behavior telemetry.
- **Service and non-human account tagging.** `account_type` (`human | service | system | shared | agent`) on the identity lookup, so mega-entities can be flagged rather than baselined as if they were people. CORR-1H's service account patterns are the starting list.
- **Native entity risk scoring, enabled and tuned.** Every major platform ships one: Elastic's Entity Analytics risk engine (hourly, user, host, and service scores from open and acknowledged alerts over a default 30-day window, weighted by asset criticality and, from 9.4, by watchlist membership), Splunk RBA's risk index and Risk Incident Rules, Sentinel UEBA and entity pages, Google SecOps entity risk. Do not rebuild it. Do tune it: high-volume indicator rules must carry a low risk weight so they contribute to the score without inflating it (the Splunk RBA pattern of "risk contributor, not queue item").
- **Alert index with dispositions.** `kibana.alert.workflow_status` (or the platform equivalent) must be populated by the analyst workflow. If dispositions live only in the case management or SOAR platform, a sync back to the alert index is a prerequisite, not an option. Closed-as-false-positive per user per rule is the single most valuable field in the profile.
- **Behavior telemetry parsed to a common schema.** Identity sources first (Okta, Entra ID, Google Workspace): `event.outcome`, `source.ip`, `source.geo.country_iso_code`, `source.as.number`, application or OAuth client ID, MFA method. Endpoint and proxy later.
- **Transform and enrichment capability.** Continuous pivot transforms (Elastic), summary indexes and data model acceleration (Splunk), summary rules and materialized tables (Sentinel), or a scheduled job that writes daily rollups.
- **Optional but valuable.** Asset criticality assignments, a privileged-users watchlist (in Elastic the standalone privileged user monitoring feature was removed in 9.4 in favor of watchlists), and anomaly detection (ML) jobs whose records can be joined by the same canonical key.

## Where AI Adds Value

The profile is deterministic. The AI is its consumer, and the value is in four places that a lookup cannot provide:

1. **Interpreting deviation in context of the alert and the rule's intent.** `country_dc` went from a 14-day average of 1.0 to 3 today. For a rule that detects new-country sign-ins on a finance clerk, that is the whole story. For a sales director in a travel week, it is noise. For a service account, it is impossible and therefore critical. The numbers are identical; the LLM reasons about which case applies using `account_type`, `asset_criticality`, `privileged`, and the rule description together.

2. **Refusing the "matches history" shortcut.** A user whose profile shows 40 prior alerts on the same rule, all closed as false positive, is the most tempting auto-close in the queue. It is also exactly what a patient attacker who has studied the environment produces. The LLM is instructed to treat prior false-positive dispositions as a prior, not a verdict, and to look for the one dimension that differs this time (new host, new ASN, off-hours, privilege change). This is the UC-11 reasoning step applied to a richer input.

3. **Weighing the layers against each other.** Risk score, alert history, behavioral deviation, ML anomalies, and flags are five independent signals that disagree constantly. A high risk score with a flat baseline means the risk came from other rules, not from behavior change. A flat risk score with a sharp baseline deviation means the behavior is new but no rule fired on it yet. The LLM produces the synthesis and the explanation an analyst can check.

4. **Reasoning about the profile's own reliability.** `data_stale: true`, a fragmented identity (two canonical IDs that look like one person), or a baseline with fewer than seven days of history all change how much the profile should be trusted. The LLM is told to downgrade confidence and say why, rather than reason confidently from a broken profile.

The one authoring-time contribution: given a new data source's field list, an LLM can propose the per-entity daily metrics worth tracking for that source (which distinct counts, which outcome ratios) for the detection engineer to confirm. This is a small, bounded generation task.

## AI Approach

**Deterministic three-layer precompute, one parameterized tool, LLM consumption inside UC-11 and UC-14 prompts.**

### Layer 1: Alert-driven risk (native, do not rebuild)

- **Source:** the platform's entity risk engine. In Elastic: `risk-score.risk-score-latest-<space>` (current score) and `risk-score.risk-score-<space>` (history). The engine runs hourly, scores users, hosts, and services from detection alerts over a rolling 30-day window, normalizes to 0-100 (Unknown below 20, Low 20-40, Moderate 40-70, High 70-90, Critical above 90), and takes asset criticality as an input. The current score and level are also stamped on every alert at alert time (`user.risk.calculated_score_norm`, `user.risk.calculated_level`).
- **Additional inputs:** asset criticality; watchlists or the platform's privileged-user equivalent.
- **Tuning rule:** indicator-grade rules that fire thousands of times a day get a low `risk_score` in the rule itself. They become low-weight contributors. The queue only sees what the correlation tiers (CORR-3A, CORR-3B) and the triage layer promote.

### Layer 2: Behavioral baseline (custom transform)

The native risk engine scores alerts. It has no notion of normal behavior, so this layer is custom.

- **Transform:** continuous pivot over the behavior telemetry.
- **Group by:** `canonical_user_id` plus a `date_histogram` at 1-day granularity.
- **Destination:** `entity-user-behavior-daily`.
- **Metrics per user per day (starting set for identity sources):** auth success count, auth failure count, distinct `source.ip`, distinct `source.geo.country_iso_code`, distinct `source.as.number`, distinct hosts, distinct applications or OAuth clients, distinct MFA methods, off-hours event count.
- **Comparison:** done at query time. Last 24 hours versus the trailing 14-day average. The transform stores daily rows; it never stores a rolling window.

### Layer 3: Alert history with outcomes (custom transform, shared grain)

- **Source:** the alerts index (`.alerts-security.alerts-*` in Elastic; notable index in Splunk; SecurityAlert in Sentinel).
- **Group by:** `canonical_user_id` plus `kibana.alert.rule.uuid` plus a 1-day `date_histogram`.
- **Destination:** `entity-alert-daily`.
- **Metrics:** alert count; max severity and max risk score; tactic and technique values; count by workflow status; count closed as false positive.

**Shared-grain benefit.** One row per user x rule x day serves two use cases. Aggregate by rule and you have UC-02's tuning metrics (entity cardinality per rule, concentration, persistence). Aggregate by user and you have UC-32's triage history. One index, one transform to monitor, one definition of "closed as false positive" for both consumers.

### The tool

A single ES|QL (or SPL, or KQL) tool, parameterized by canonical user ID, that runs the query-time comparison and returns one JSON block. In Elastic this is an Agent Builder ES|QL tool; in other stacks it is a SOAR enrichment step or a function the agent framework exposes. The contract is the JSON schema below, not the query.

```
Alert fires
  -> canonical_user_id resolved (ingest pipeline or lookup)
  -> get_entity_context(canonical_user_id)         one tool call, one JSON block
  -> UC-11 verdict prompt or UC-14 agent receives alert + rule + entity context
  -> verdict cites profile fields by name
```

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Entity risk (Layer 1) | Platform risk index (Elastic `risk-score.risk-score-latest-*`) | `user.name` / `user.risk.calculated_score_norm`, `user.risk.calculated_level`, `user.risk.inputs[]` (top contributing alerts), `@timestamp` |
| Asset criticality, privileged flag | Entity store / identity lookup | `asset.criticality`, `is_privileged`, `account_type` |
| Alert history (Layer 3) | `entity-alert-daily` transform destination | `canonical_user_id`, `kibana.alert.rule.uuid`, `day`, `alert_count`, `max_severity`, `max_risk_score`, `tactics[]`, `techniques[]`, `status_open`, `status_acknowledged`, `status_closed`, `closed_false_positive` |
| Behavior baseline (Layer 2) | `entity-user-behavior-daily` transform destination | `canonical_user_id`, `day`, `auth_success_count`, `auth_fail_count`, `source_ip_dc`, `country_dc`, `asn_dc`, `host_dc`, `app_dc`, `mfa_method_dc`, `off_hours_count` |
| ML anomaly records (optional) | Anomaly detection results index | `user.name` (joined via lookup), `job_id`, `record_score`, `timestamp`, `function_description` |
| Identity lookup | `lookup-identity-resolution` | `canonical_user_id`, `account_type`, `is_active`, `is_privileged`, `display_name` |
| Transform health | `_transform/<id>/_stats` (Elastic) or scheduler status | `state`, `health.status`, `health.issues[]`, `checkpointing.last.timestamp`, `checkpointing.changes_last_detected_at`, `stats.exponential_avg_checkpoint_duration_ms` |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, Splunk YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

**The entity context block.** This is the contract between the deterministic layers and the AI. Every field is either a number the transforms computed or a flag the pipeline set. Nothing in it is generated.

```json
{
  "entity": "u-104872",
  "display_name": "jsmith",
  "account_type": "human",
  "risk": {
    "score": 61,
    "level": "moderate",
    "top_contributors": [
      {"rule": "Okta: Sign-in from New Country", "risk": 21, "at": "2026-09-14T22:41:05Z"},
      {"rule": "M365: Inbox Rule Created", "risk": 18, "at": "2026-09-14T22:58:30Z"},
      {"rule": "Entra: Device Code Authentication", "risk": 12, "at": "2026-09-14T22:39:12Z"}
    ]
  },
  "asset_criticality": "medium_impact",
  "privileged": false,
  "alert_history_14d": {
    "total": 9,
    "distinct_rules": 4,
    "fp_closed_ratio": 0.67,
    "same_rule_prior_count": 3,
    "same_rule_prior_dispositions": ["closed_false_positive", "closed_false_positive", "closed_false_positive"]
  },
  "behavior_vs_baseline": {
    "source_ip_dc":  {"last_24h": 4, "avg_14d": 1.2},
    "country_dc":    {"last_24h": 2, "avg_14d": 1.0},
    "asn_dc":        {"last_24h": 3, "avg_14d": 1.1},
    "app_dc":        {"last_24h": 6, "avg_14d": 5.8},
    "mfa_method_dc": {"last_24h": 2, "avg_14d": 1.0},
    "auth_fail":     {"last_24h": 0, "avg_14d": 0.3},
    "off_hours":     {"last_24h": 5, "avg_14d": 0.4},
    "baseline_days": 14
  },
  "ml_anomalies_7d": [
    {"job": "auth_rare_source_country", "score": 82, "at": "2026-09-14T22:41:00Z"}
  ],
  "flags": {
    "service_account": false,
    "data_stale": false,
    "identity_fragmented": false,
    "baseline_insufficient": false
  },
  "profile_generated_at": "2026-09-15T06:10:44Z"
}
```

**What UC-11 does with it (excerpt of a verdict that cites the profile):**

> Verdict: escalate (confidence 0.81). The triggering rule ("Okta: Sign-in from New Country") has fired three times for this user in 14 days and all three were closed as false positive, which argues for closing again. Three things differ today and none was present in the prior three: a second MFA method was registered (`mfa_method_dc` 2 vs baseline 1.0), an inbox rule was created within 17 minutes of the sign-in (risk contributor 2), and the session used device-code authentication from a third ASN (`asn_dc` 3 vs 1.1). Off-hours activity is 12x baseline. The combination is the device-code-then-inbox-rule composite described in the threat priorities, not a repeat of the travel pattern that explained the earlier closures.

**Baseline query sketch (Elastic ES|QL).** It follows the `Esql.<field>_<function>` naming convention used throughout the correlation catalog and uses the per-aggregation `WHERE` filter documented for `STATS` (GA), which filters one aggregate without affecting the others. `AVG(CASE(...))` also works but is not a documented pattern. Validate against your cluster and version.

```esql
FROM entity-user-behavior-daily
| WHERE canonical_user_id == ?user AND day >= NOW() - 15 days
| EVAL is_today = day >= DATE_TRUNC(1 day, NOW())
| STATS
    Esql.source_ip_dc_baseline_avg = AVG(source_ip_dc)    WHERE NOT is_today,
    Esql.source_ip_dc_today_max    = MAX(source_ip_dc)    WHERE is_today,
    Esql.country_dc_baseline_avg   = AVG(country_dc)      WHERE NOT is_today,
    Esql.country_dc_today_max      = MAX(country_dc)      WHERE is_today,
    Esql.asn_dc_baseline_avg       = AVG(asn_dc)          WHERE NOT is_today,
    Esql.asn_dc_today_max          = MAX(asn_dc)          WHERE is_today,
    Esql.auth_fail_baseline_avg    = AVG(auth_fail_count) WHERE NOT is_today,
    Esql.auth_fail_today_max       = MAX(auth_fail_count) WHERE is_today,
    Esql.off_hours_baseline_avg    = AVG(off_hours_count) WHERE NOT is_today,
    Esql.off_hours_today_max       = MAX(off_hours_count) WHERE is_today,
    Esql.baseline_days             = COUNT(day)           WHERE NOT is_today,
    Esql.last_seen_max             = MAX(day)
```

On 9.5 and later, `FROM` subqueries (GA 9.5, preview 9.4) let the tool union the daily rollup with a live count over the last 24 hours of raw telemetry in one query, so "today" comes from raw events while the baseline comes from the rollup. On 9.4 and earlier, keep the two reads separate.

The alert-history half is the same shape against `entity-alert-daily`, with a second `STATS` restricted to `kibana.alert.rule.uuid == ?rule` for the `same_rule_prior_*` fields. Risk, criticality, privilege, and flags come from `LOOKUP JOIN` against the risk-latest index and the identity lookup, or from two further tool calls if your platform cannot join in-query.

**Layer 2 transform sketch (Elastic, continuous pivot).** Untested; shows the shape, not a deployable artifact.

```json
{
  "source": { "index": ["logs-okta.system-*", "logs-azure.signinlogs-*"] },
  "dest":   { "index": "entity-user-behavior-daily" },
  "frequency": "10m",
  "sync":   { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "align_checkpoints": true },
  "retention_policy": { "time": { "field": "day", "max_age": "45d" } },
  "pivot": {
    "group_by": {
      "canonical_user_id": { "terms": { "field": "canonical_user_id" } },
      "day": { "date_histogram": { "field": "@timestamp", "calendar_interval": "1d" } }
    },
    "aggregations": {
      "auth_success_count": { "filter": { "term": { "event.outcome": "success" } } },
      "auth_fail_count":    { "filter": { "term": { "event.outcome": "failure" } } },
      "source_ip_dc":       { "cardinality": { "field": "source.ip" } },
      "country_dc":         { "cardinality": { "field": "source.geo.country_iso_code" } },
      "asn_dc":             { "cardinality": { "field": "source.as.number" } },
      "app_dc":             { "cardinality": { "field": "okta.target.id" } },
      "mfa_method_dc":      { "cardinality": { "field": "okta.authentication_context.credential_type" } },
      "off_hours_count":    { "filter": { "script": { "source": "doc['@timestamp'].value.hour < 6 || doc['@timestamp'].value.hour > 20" } } }
    }
  }
}
```

## Implementation Notes

**Suggested build order.** Each step unblocks something else; do not start at the tool.

1. Identity normalization pipeline and service account tagging ([UC-33](33-identity-nhi-resolution.md)).
2. Enable and tune the native risk engine (Layer 1). Lower `risk_score` on indicator rules.
3. `entity-alert-daily` transform (Layer 3). This also unblocks UC-02's metrics.
4. `entity-user-behavior-daily` transform for identity sources (Layer 2).
5. Transform health meta-monitor and the `data_stale` flag.
6. The context tool, wired into the UC-11 prompt and the UC-14 tool set.
7. Extend Layer 2 to endpoint and proxy telemetry; add a host-centric equivalent (`entity-host-behavior-daily`).

**Gotchas that must be designed around, not discovered.**

1. **Stale rolling windows.** Continuous transforms recompute only the entities and time buckets that received new data since the last checkpoint; the Elastic checkpoint docs say so explicitly (change detection "only updates documents with those hosts but does not update documents that store information about" unchanged hosts, and for date histograms it will "only update those" buckets). A `now-14d` filter inside the transform leaves quiet users frozen with old statistics that look current, and the scale guidance warns that "less than" date filters in the source query conflict with checkpoint logic. Store daily rows and apply the window at query time. Sync on `event.ingested` with a delay at least as long as your ingest lag so late-arriving events land in the right bucket.
2. **Identity normalization is upstream of everything.** Elastic's entity resolution shipped in 9.4 (the resolution doc marks it generally available; the entity store doc still says preview, so check your version). It auto-links user records that share `user.email` every five minutes into a resolution group with one primary and aliases, and the 9.4 entity store keys IdP-backed users as `user:<email>@<provider>` and endpoint-observed users as `user:<name>@<host.id>@local`, excluding shared accounts such as `root` and `jenkins` from the local namespace. That solves the IdP side. It does not, by itself, give you a stable `canonical_user_id` on endpoint, cloud, and email events, so on any version normalize in an ingest pipeline with an enrich processor against the identity lookup as well. The transforms group on the canonical key, never on raw `user.name`.
3. **Risk score inflation.** Noisy indicator rules pollute Layer 1 unless their risk weight is tuned down. Audit the top risk contributors weekly; if the same three indicator rules dominate every user's score, the engine is measuring rule volume, not risk.
4. **Mega-entities.** Service, break-glass, scanner, and shared accounts skew baselines and have no "normal" in the human sense. Tag them (`account_type`), surface the tag in `flags.service_account`, and either exclude them from Layer 2 or baseline them separately with their own metrics.
5. **Silent transform failure.** A failed transform stops updating and raises nothing; temporary errors are retried up to ten times and then the transform stops. Meta-monitor `_transform/<id>/_stats` for `state != started`, `health.status` not green, a `checkpointing.changes_last_detected_at` older than two frequencies, or `exponential_avg_checkpoint_duration_ms` growing toward the frequency, and set `data_stale` when any of those trips or when `last_seen` for an active account is older than two days. The tool must return the flag; the prompt must honor it.
6. **Transforms are statistics, not anomaly detection.** Layer 2 gives distinct counts and averages. It does not give an anomaly score, seasonality handling, or peer-group comparison. Anomaly detection jobs are a separate input (`ml_anomalies_7d`) and remain the right tool for the questions transforms cannot answer.
7. **Cardinality is a proxy.** Low-diversity activity on a single user can be a focused, real attack. The prompt must not treat "matches history" or "flat baseline" as automatically benign. Same caveat as UC-02, opposite grouping.
8. **Baseline window and calendar effects.** Fourteen days is the default because it is short enough to reflect a role change and long enough to include two weekends. A 30-day window is smoother but hides recent change. If weekday and weekend behavior differ materially (most identity telemetry does), compare like with like: weekday today against weekday baseline. The transform already stores `day`; the tool decides the comparison set.
9. **Dispositions may live elsewhere.** If analysts close alerts in the SOAR or case platform and the SIEM's `workflow_status` is never updated, Layer 3's most valuable field is empty. Build the sync first. Until then, `fp_closed_ratio` must be reported as unknown, not zero.
10. **One tool, not five.** The agent should call `get_entity_context` once per alert. If the platform cannot join risk, history, baseline, and identity in one query, the tool wrapper makes the sub-calls and assembles the block. Do not expose the sub-queries to the LLM.

**Platform equivalents.** The pattern is vendor-agnostic; the parts map as follows.

| Layer | Elastic | Splunk | Sentinel | Google SecOps |
|---|---|---|---|---|
| Alert-driven risk | Entity Analytics risk engine, `risk-score.*` indices, asset criticality, watchlists (9.4+) | RBA risk index, Risk Incident Rules, Asset and Identity framework | UEBA entity pages, `BehaviorAnalytics`, `IdentityInfo` | Entity risk score, entity graph |
| Behavior baseline | Continuous pivot transform to a daily index (Elastic's own 9.4 entity store moved from transforms to scheduled ES\|QL pipelines with `LOOKUP JOIN`, the alternative if you prefer a Kibana-managed maintainer) | Summary index via scheduled `tstats` on accelerated data models | Summary rules to a custom table; KQL materialized views | Reference lists and scheduled YARA-L outcomes; `$risk_entity_to_score` |
| Alert history | Transform over `.alerts-security.alerts-*` | Scheduled search over `notable` with `status` | Summary over `SecurityAlert` and `SecurityIncident` | Detections API export per entity |
| Tool | Agent Builder ES|QL tool with `?user` parameter | SOAR enrichment action running the saved search | Logic App or Sentinel MCP tool running the KQL function | SOAR integration calling the Detections and entity APIs |

**Cost.** The context block is 400 to 700 tokens. Adding it to every UC-11 verdict costs less than the enrichment it replaces and removes the ad hoc aggregation calls a UC-14 agent would otherwise make. The transforms cost cluster resources proportional to identity event volume; the daily grain keeps the destination indices small (users x days x sources).

## Dependencies

- **Prerequisite -- Pillar 1 (Data Foundations):** identity telemetry normalized; alert index populated with dispositions; canonical user key present on both.
- **Prerequisite -- Pillar 4 (Technology Stack):** transform or summary capability; risk engine enabled; a way to expose a parameterized query as a tool.
- [UC-33: Identity and Non-Human Identity Resolution](33-identity-nhi-resolution.md) -- produces the canonical key and `account_type` this design groups on.
- [UC-02: Entity Cardinality Noise Analysis](../alert-analysis/02-entity-cardinality-noise-analysis.md) -- sibling consumer of `entity-alert-daily`; reuse its Domain-Aware Entity Framework table and known-service-account guidance rather than restating them.
- [UC-11: LLM Triage Verdicts](11-llm-triage-verdicts.md) and [UC-14: Agentic Investigation Execution](14-agentic-investigation-execution.md) -- the consumers.
- [Correlation Rule Framework](../../concepts/correlation-rule-framework.md) Tier 3 (CORR-3A, CORR-3B) -- the risk accumulation rules whose output Layer 1 summarizes.
- [Identity Resolution Pattern](../../correlation-rules/identity-resolution-pattern.md) -- the lookup index and pipeline step.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Identity normalization, two transforms, disposition sync, and meta-monitoring. The AI part is trivial by comparison. |
| AI/ML complexity | Low-Medium | Prompt changes to UC-11 and UC-14 so they cite profile fields and honor flags. No new model. |
| Integration effort | Medium | One tool exposed to the agent; SOAR or agent-framework wrapper if the platform cannot join in-query. |
| Overall | **Medium-High** | The value is high and the AI risk is low. The cost is almost entirely in the deterministic layers, which is where it should be. |

## Real-World Considerations

**The profile is only as honest as its flags.** The single most common production failure is a transform that stopped three weeks ago and a triage agent that keeps reading a confident, frozen profile. Ship the `data_stale` flag and the meta-monitor before the tool, and make the prompt reduce confidence when the flag is set. Treat any verdict that cited a stale profile as a defect.

**Decide where dispositions live before building Layer 3.** Teams that track closures in a case platform and never write back to the SIEM discover the `fp_closed_ratio` field is permanently empty. The sync is a data engineering task and usually the longest pole in the build.

**Identity fragmentation shows up as a flat baseline.** A user with two canonical IDs has two half-profiles, each of which looks calm. The `identity_fragmented` flag is set by the identity lookup when a display name or email maps to more than one canonical ID; the profile cannot detect it on its own.

**Baseline days matter more than baseline math.** A new joiner, a returning leaver, or a user whose telemetry source was onboarded last week has three days of history. Report `baseline_days` and set `baseline_insufficient` below seven; the LLM should say "no baseline" rather than compute a ratio against two data points.

**Agents are entities too.** When the environment's AI agents and service principals start producing identity telemetry, they need profiles of their own, with narrower baselines and an `account_type` of `agent`. The same transforms work; the metrics differ (tool-call counts, distinct tools, distinct targets). See [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md) for the telemetry and [UC-33](33-identity-nhi-resolution.md) for the typing.

**Vendor products cover part of this.** Every platform's entity page shows risk and recent alerts for a human reader. The gaps this use case fills are the behavioral baseline against the user's own history, the disposition-aware alert history, and the single machine-readable contract an agent can consume. If your platform's native entity API already returns all three, wrap it and skip the transforms.

**Closure reasons are the highest-value context, and a vendor has now measured it.** Elastic's account of its internal agentic SOC reports triage accuracy moving from 60% to 92% once agents were given the rule's investigation guide and 30 days of closure reasons as context (Elastic Security Labs, 2026-08-25). That is Layer 3 of this design plus UC-15, measured in production. The same team's operating rule, "any check that can be resolved by a query should be a query," is this repository's honest boundary in one sentence.

**Open decisions to settle per environment.** Stack version (native entity resolution or pipeline normalization); whether the risk engine is licensed and enabled in the target space; which identity sources come first; 14-day versus 30-day baseline and whether to make it weekday-aware; whether dispositions need a sync from the case platform.

## Related Use Cases

- [UC-02: Entity Cardinality Noise Analysis](../alert-analysis/02-entity-cardinality-noise-analysis.md) -- same data, grouped by rule instead of by user; shares the `entity-alert-daily` grain.
- [UC-11: LLM Triage Verdicts](11-llm-triage-verdicts.md) -- primary consumer; the context block becomes part of the verdict prompt.
- [UC-14: Agentic Investigation Execution](14-agentic-investigation-execution.md) -- exposes `get_entity_context` as a first-call tool so the agent does not aggregate on its own.
- [UC-33: Identity and Non-Human Identity Resolution](33-identity-nhi-resolution.md) -- prerequisite; canonical key and account typing.
- [UC-25: AI Agent and MCP Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent identities need the same profiles with different metrics.
- [UC-05: Temporal Pattern Detection](../alert-analysis/05-temporal-pattern-detection.md) -- the weekday and business-cycle effects that determine the right comparison set.
- [UC-30: Self-Optimizing Closed-Loop Tuning](../alert-analysis/30-self-optimizing-tuning.md) -- disposition data in Layer 3 is the same signal the closed loop consumes.
- [Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md) -- weighted scoring models and UEBA integration this design builds on.

## References

- Elastic, [Entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring) -- native Layer 1; index naming and inputs
- Elastic, [Asset criticality](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/asset-criticality) -- risk engine input
- Elastic, [Transform checkpoints](https://www.elastic.co/docs/explore-analyze/transforms/transform-checkpoints), [limitations](https://www.elastic.co/docs/explore-analyze/transforms/transform-limitations), and [stats API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-transform-get-transform-stats) -- change detection semantics, late data, and health monitoring
- Elastic, [Entity resolution](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-resolution) and [Entity store](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-store) -- 9.4 resolution groups, EUID scheme, `entities-latest-<space>` alias
- Elastic Security Labs, [How a team of entity maintainers monitors, connects and scores entities](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security) (2026-08-24) -- ES\|QL entity pipelines replacing transforms; five-minute auto-resolution on `user.email`
- Elastic Security Labs, [Your UEBA is lying to you: why entity record quality decides everything](https://www.elastic.co/security-labs/blog/ueba-entity-record-quality-analytics) (2026-05-05) -- confidence tiers for IdP-backed versus endpoint-observed entities; shared accounts poison baselines
- Elastic Security Labs, [How we took AI alert triage from 60% to 92% accuracy](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) (2026-08-25) -- investigation guides plus 30 days of closure reasons as agent context
- Elastic, [ES|QL STATS ... BY](https://www.elastic.co/docs/reference/query-languages/esql/commands/stats-by) and [FROM subqueries](https://www.elastic.co/docs/reference/query-languages/esql/esql-from-subquery) -- per-aggregation `WHERE`, `DATE_TRUNC`, `LOOKUP JOIN`, named parameters
- Splunk, [How risk scores work in Enterprise Security](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/how-risk-scores-work-in-splunk-enterprise-security) -- the "risk contributor, not queue item" pattern
- Microsoft, [Sentinel UEBA](https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics) -- entity pages, `BehaviorAnalytics`, `IdentityInfo`
- Google, [SecOps risk analytics](https://cloud.google.com/chronicle/docs/detection/risk-analytics) -- entity risk scoring reference
- [Threat-Informed Detection Priorities 2026-2027](../../docs/threat-priorities-2026-2027.md) -- the identity composites (device code, inbox rule, MFA registration) the example verdict recognizes
