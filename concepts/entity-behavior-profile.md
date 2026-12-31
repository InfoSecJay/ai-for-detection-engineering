# Entity Behavior Profile

A deterministic, precomputed, per-entity context block that an AI triage step reads in one tool call. The SIEM's transforms and native risk engine maintain it continuously; [UC-11: AI Triage and Investigation](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) consumes it. The AI never computes "what is normal for this user" at triage time. It reads a profile and spends its reasoning on what the profile means for this alert.

This was use case UC-32 until 2026-12-30. It was reframed as a concept because its own design says "the profile is deterministic; the AI is its consumer": under the repository's honest-boundary rule, the AI contribution belongs to UC-11, and the profile is a pattern UC-11 depends on. In the [maturity model](../maturity-model/README.md) it is part of the Tier 2 deterministic foundation ("entity behavior profiles precomputed") and implements the DEBMM Tier 1 behavior "Creating a baseline". The worked example lives in [examples/entity-behavior-profile/](../examples/entity-behavior-profile/).

Elastic is the reference implementation throughout; the pattern is portable to any SIEM with summary tables and a risk engine.

---

## 1. Why precompute

The questions an analyst asks first about any alert are about the entity, not the rule:

- How risky is this principal right now, and why?
- Has it tripped this rule before, and what did we decide last time?
- Is today unusual for this principal, for its peers, or only in the abstract?
- Is it a person, a service account, a break-glass account, a scanner, or an AI agent?

If a triage agent answers these with ad hoc aggregations on every alert, three things go wrong. The queries are expensive at alert volume (a 14-day baseline over identity telemetry per alert is not a triage-time query). The answers are inconsistent because each prompt phrases the aggregation differently. And the agent spends its context window on raw rows instead of reasoning. Elastic's internal agentic SOC team reduced this to a rule: "any check that can be resolved by a query should be a query" (VENDOR-CLAIM, 2026-08-25, [Elastic Security Labs](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents)).

The deterministic fix is old: per-entity state, the way every SIEM's risk engine already works, extended to alert history, behavioral baselines, tempo, and peer comparison. What is new is the consumer. The profile is built to be read by an LLM in one tool call, so it has to be compact, typed, self-describing, and honest about its own staleness.

The same Elastic team reports triage accuracy moving from 60% to 92% once agents were given each rule's investigation guide and 30 days of closure reasons as context (VENDOR-CLAIM, single organization, 2026-08-25, same source). That is Layer 3 of this design plus [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) investigation guides. Treat the figure as one vendor's internal measurement, not a benchmark.

---

## 2. What must exist first

All of it is deterministic and belongs to the SIEM, its transforms, and its ingest pipelines.

- **Identity resolution.** `jsmith`, `CORP\jsmith`, `jsmith@corp.example`, and the IdP's internal ID collapse to one `canonical_user_id` on alerts and behavior telemetry, typed by `identity_class` (`human`, `service`, `machine`, `workload`, `agent`, `shared`). Without it the baseline fragments into four thin profiles and every comparison is wrong. See [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) and the [identity resolution pattern](../correlation-rules/identity-resolution-pattern.md).
- **Native entity risk scoring, enabled and tuned.** For example, Elastic's entity risk engine (hourly; 0-100 scores for users, hosts, and services from alerts over a rolling window, weighted by asset criticality and, from 9.4, watchlists). Do not rebuild it. Do tune it: high-volume indicator rules carry a low risk weight so they contribute without inflating the score. In 9.4 Elastic moved risk scoring from name-based to ID-based on the entity store, and risk history was not migrated (STANDARD, Elastic docs, [entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)). Plan the cutover; a profile that suddenly shows "no risk history" for everyone after an upgrade is a known failure, not a quiet week.
- **Alert index with dispositions.** `kibana.alert.workflow_status` and a closure reason populated by the analyst workflow, including closures made by triage agents. If dispositions live only in a case platform, a sync back to the alert index is a prerequisite. Closed-as-false-positive per entity per rule is the most valuable field in the profile.
- **Behavior telemetry parsed to a common schema.** Identity sources first (`event.outcome`, `source.ip`, `source.geo.country_iso_code`, `source.as.number`, application or OAuth client ID, MFA method); cloud control plane (`event.action`, target resource) for tempo; endpoint (EDR process telemetry with ancestry) and AI-agent telemetry later.
- **Transform or scheduled-pipeline capability.** For example, Elastic continuous pivot transforms, or the scheduled ES|QL pipelines with `LOOKUP JOIN` that Elastic's own 9.4 entity store moved to (VENDOR-CLAIM, 2026-08-24, [Elastic Security Labs](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security)).
- **Optional but valuable.** Asset criticality assignments, a privileged-users watchlist, anomaly detection jobs keyed by the same canonical ID, and a peer-group mapping (department, role, or team) from HR or the directory.

---

## 3. The layers

Five layers, each with one owner and one refresh cadence. Layer 1 is native; the rest are custom.

### Layer 1 -- Alert-driven risk (native, do not rebuild)

- **Source:** the platform's entity risk engine. For example, in Elastic: `risk-score.risk-score-latest-<space>` (current) and `risk-score.risk-score-<space>` (history). Levels: Unknown below 20, Low 20-40, Moderate 40-70, High 70-90, Critical above 90. Current score and level are also stamped on alerts at alert time.
- **Inputs:** alerts, asset criticality, watchlists.
- **Tuning rule:** indicator-grade rules that fire thousands of times a day get a low rule `risk_score`. The queue only sees what correlation tiers and the triage layer promote.

### Layer 2 -- Daily behavioral baseline (custom)

The risk engine scores alerts; it has no notion of normal behavior.

- **Group by:** `canonical_user_id` plus a 1-day `date_histogram`. **Destination:** `entity-user-behavior-daily`.
- **Metrics (starting set for identity sources):** auth success count, auth failure count, distinct `source.ip`, distinct country, distinct `source.as.number`, distinct hosts, distinct applications or OAuth clients, distinct MFA methods, off-hours event count.
- **Comparison:** at query time -- last 24 hours versus the trailing 14-day average. The transform stores daily rows, never a rolling window (see gotcha 1).

### Layer 2b -- Tempo (custom, new for machine-speed operators)

Daily rollups cannot see machine-speed activity. The evidence: 56 `DescribeInstanceAttribute` calls in 141 ms and three `GetCallerIdentity` calls in the same second across three accounts (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)); agentic-framework bursts of 2-25 seconds (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)); peaks of 33 endpoint alerts per minute on one host (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).

- **Minute grain, short retention:** per `canonical_user_id` per minute -- event count, distinct sensitive actions (a maintained list of high-value API calls and admin operations), distinct target resources, distinct accounts or tenants touched. Destination `entity-user-tempo-minute`, retained 48 hours.
- **Daily rollup of peaks:** per principal per day, the maximum and 95th percentile of the per-minute counts. This gives a cheap 14-day baseline for peak tempo without keeping 14 days of minute rows.
- **Profile fields:** today's peak events per minute and peak distinct sensitive actions per 10 minutes versus the 14-day baseline peak.

Two limits. Sub-second bursts are a job for correlation rules over raw events (the catalog's agentic-tempo tier), not for the profile; the profile's job is to tell the triage agent that this principal's peak tempo today is far above its own history. And no tuned public thresholds exist for machine-speed features; every number here is a design hypothesis to calibrate locally (PRACTITIONER-OPINION synthesis of the sources above). Tempo is also not severity: a slow, human-paced intrusion with a flat tempo profile is not benign.

### Layer 3 -- Alert history with outcomes (custom, shared grain)

- **Source:** the alerts index (for example, `.alerts-security.alerts-*`).
- **Group by:** `canonical_user_id` plus `kibana.alert.rule.uuid` plus a 1-day `date_histogram`. **Destination:** `entity-alert-daily`.
- **Metrics:** alert count; max severity and max risk score; technique IDs (not tactic display names, which changed in ATT&CK v19); count by workflow status; count closed as false positive; count closed by an agent versus a human.
- **Shared grain:** one row per entity x rule x day serves two consumers. Aggregate by rule and you have the tuning metrics of [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) (entity cardinality per rule, concentration, persistence; see [Signal Quality Scoring](signal-quality-scoring.md) for why concentration inverts for agentic sessions). Aggregate by entity and you have triage history. One index, one transform to monitor, one definition of "closed as false positive".

### Layer 4 -- Peer-group comparison (custom, weekly)

A user's own history misses role-relative risk: a risk score of 60 can be ordinary for an IT administrator and alarming for someone in a role that rarely triggers anything. This layer absorbs the peer-group deviation logic formerly in correlation rule CORR-3D (retired 2026-12-30).

- **Lookup:** `lookup-peer-baselines` (`index.mode: lookup`), one row per `peer_group` (department, role, or team from HR or the directory): `peer_group_size` and that group's mean and standard deviation of daily risk over the prior 30 days. The user's `peer_group` comes from `lookup-identity-alias`. Rebuilt nightly by transform [TF-05](../transforms/tf-05-peer-risk-baselines.md).
- **Computation:** at query time, `risk_z = (entity_risk_24h - peer_mean) / GREATEST(peer_stddev, 1)`.
- **Guards carried over from CORR-3D:** exclude groups smaller than 10 (one outlier skews a group of three); require a minimum absolute risk (CORR-3D used 30) so near-zero groups do not produce large z-scores from trivial risk; mark unique roles (`peer_group_size < 10`) as `peer_insufficient` rather than comparing against zero; class service, shared, and agent principals out of human peer groups.
- **Known false positives:** team leads and managers with broader access than their group; security staff during authorized testing; seasonal work (quarter-end, audits). Separate peer groups for leads and a testing-window exclusion handle most of them.
- **Fixes relative to the retired rule:** join on `canonical_user_id`, never `user.name`; include closed alerts in the risk sum (a triage agent closing alerts must not reduce the evidence); match technique IDs or rule tags, not rule-name substrings or vendor `event.dataset` prefixes.

The z-score is a profile field, not an alert. If you want a scheduled rule from it, write one that reads the profile and treat its threshold (CORR-3D used 3 sigma) as a starting hypothesis.

### Agent entities

AI agents and the SOC's own agents need profiles too, with narrower baselines and different metrics. `account_type: agent` comes from the agent identity schema in UC-33, including `agent_owner`, `agent_tool_allowlist`, and `agent_runtime`. Metrics per agent per day, from agent hook logs, AI gateway logs, and provider audit logs:

- tool-call count, distinct tools, distinct MCP servers, tool calls outside `agent_tool_allowlist`;
- distinct target resources and sensitive file reads;
- model calls and tokens or spend, and model calls from a source other than `agent_runtime`.

GTIG recommends billing and usage anomaly alerts against LLMjacking, where single-day fraud exceeded $100k (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)); the spend metric is that signal at entity grain. Hook telemetry is sensor-only and fails open, so a silent agent host is itself a signal (VENDOR-CLAIM, 2026-08-11, [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)); report it as a flag, not as a calm baseline. Collection and detection content for agents are owned by [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md).

---

## 4. The contract

### The tool

A single parameterized tool, called once per alert. For example, in Elastic: an Agent Builder ES|QL tool (or a small wrapper over several) exposed to the triage agent through Agent Builder or MCP with a read-only API key. The contract is the JSON schema, not the query.

```
Alert fires
  -> canonical_user_id resolved (ingest enrich or lookup)
  -> get_entity_context(canonical_user_id, rule_uuid)   one tool call, one JSON block
  -> UC-11 receives alert + rule + investigation guide + entity context
  -> verdict cites profile fields by JSON path
```

In UC-11's single-turn mode the wrapper calls the tool and injects the block; in its tool-using investigation mode the agent calls it once as its first entity step, after the session or cluster view from [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md). The full input and output schema, the wrapper's assembly rules, and the system-prompt addendum are in [examples/entity-behavior-profile/prompt.md](../examples/entity-behavior-profile/prompt.md).

### The context block

Every field is a number the transforms computed or a flag the pipeline set. Nothing in it is generated.

```json
{
  "entity": "u-104872",
  "display_name": "jsmith",
  "account_type": "human",
  "risk": {
    "score": 61,
    "level": "moderate",
    "top_contributors": [
      {"rule": "IdP: Sign-in from New Country", "risk": 21, "at": "2026-12-14T22:41:05Z"},
      {"rule": "Mail: Inbox Rule Created", "risk": 18, "at": "2026-12-14T22:58:30Z"},
      {"rule": "IdP: Device Code Authentication", "risk": 12, "at": "2026-12-14T22:39:12Z"}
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
  "tempo": {
    "peak_events_per_min":            {"last_24h": 7, "baseline_peak_14d": 6},
    "peak_sensitive_actions_per_10m": {"last_24h": 1, "baseline_peak_14d": 1}
  },
  "peer_comparison": {"peer_group": "[team]", "peer_group_size": 42, "risk_z": 2.1},
  "ml_anomalies_7d": [
    {"job": "auth_rare_source_country", "score": 82, "at": "2026-12-14T22:41:00Z"}
  ],
  "flags": {
    "service_account": false,
    "data_stale": false,
    "identity_fragmented": false,
    "baseline_insufficient": false,
    "peer_insufficient": false
  },
  "profile_generated_at": "2026-12-15T06:10:44Z"
}
```

Null means "not available", never zero. A block is 500 to 800 tokens.

### How UC-11 uses it

The reasoning belongs to UC-11; the profile changes what it is allowed to say. Four behaviors the prompt addendum enforces and the golden set tests:

1. **Interpret deviation against the rule's intent and the account type.** `country_dc` going from 1.0 to 3 is the whole story for a new-country rule on a desk-bound role, noise for a travelling executive, and impossible (therefore critical) for a service account.
2. **Treat prior dispositions as a prior, not a verdict.** Forty prior closures on the same rule is exactly what a patient attacker who studied the environment produces. Before closing, the model names a dimension that is unchanged; before escalating, one that differs.
3. **Weigh the layers.** High risk with a flat baseline means the risk came from other rules; flat risk with a sharp deviation means new behavior no rule caught; high peer z with a flat personal baseline means a long-standing outlier, which is a question for the access review, not the queue.
4. **Honor the reliability flags.** `data_stale`, `identity_fragmented`, `baseline_insufficient`, and `peer_insufficient` lower confidence and forbid certain claims. A verdict that cited a stale profile is a defect.

An excerpt of a verdict that uses the block above:

> Verdict: escalate (confidence band high). The rule has fired three times for this user in 14 days and all three were closed as false positive, which argues for closing again. Three things differ today and none was present before: a second MFA method (`behavior_vs_baseline.mfa_method_dc` 2 vs 1.0), an inbox rule created 17 minutes after the sign-in (`risk.top_contributors[1]`), and device-code authentication from a third ASN (`behavior_vs_baseline.asn_dc` 3 vs 1.1). Off-hours activity is far above baseline. This matches the device-code-then-inbox-rule composite in the [threat priorities](../docs/threat-priorities-2027.md), not the travel pattern behind the earlier closures.

---

## 5. Elastic implementation sketch

### Baseline query (ES|QL)

Uses the `Esql.<field>_<function>` naming convention from the correlation catalog and the per-aggregation `WHERE` filter on `STATS`. Validate against your cluster and version.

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

`FROM` subqueries (documented as preview in 9.4 and GA in 9.5; verify against release notes) let one query union the daily rollup with a live 24-hour count from raw telemetry. On earlier versions keep the two reads separate.

The alert-history half has the same shape against `entity-alert-daily`, with a second aggregate restricted to `kibana.alert.rule.uuid == ?rule` for the `same_rule_prior_*` fields. Risk, criticality, privilege, peer statistics, and flags come from `LOOKUP JOIN` (GA 8.19/9.1) against the identity and peer lookups.

### Peer comparison (ES|QL)

```esql
// Peer-group risk z-score for one entity. Replaces retired CORR-3D.
// Counts all alerts regardless of workflow status, so agent closures do not hide risk.
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 24 hours AND canonical_user_id == ?user
// Same risk definition as the baseline (TF-05 sums kibana.alert.risk_score per user per day).
| STATS Esql.entity_risk_sum = SUM(kibana.alert.risk_score), Esql.alert_count = COUNT(*)
  BY canonical_user_id
| EVAL identity_alias = canonical_user_id
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| LOOKUP JOIN lookup-peer-baselines ON peer_group
| EVAL Esql.risk_z = CASE(
    peer_group_size >= 10 AND Esql.entity_risk_sum >= 30,
    ROUND((Esql.entity_risk_sum - peer_risk_mean) / GREATEST(peer_risk_stddev, 1.0), 1),
    NULL)
| KEEP canonical_user_id, peer_group, peer_group_size, Esql.entity_risk_sum, Esql.risk_z
```

A null `Esql.risk_z` sets `flags.peer_insufficient` (small group) or means risk is below the floor. The floor of 30 is inherited from the retired rule and is a hypothesis. The observed value and the baseline must use the same risk definition; if you weight building blocks down here, weight them in TF-05 too.

### Layer 2 transform (continuous pivot)

Untested; shows the shape. The deployable versions of every transform in this profile, with destination mappings, run modes, and production runbooks, are in [transforms/](../transforms/README.md): [TF-01](../transforms/tf-01-entity-alert-daily.md) (Layer 3), [TF-02](../transforms/tf-02-entity-user-behavior-daily.md) (Layer 2), [TF-03](../transforms/tf-03-entity-user-tempo.md) (Layer 2b), [TF-04](../transforms/tf-04-agent-toolcall-hourly.md) (agent entities), [TF-05](../transforms/tf-05-peer-risk-baselines.md) (Layer 4). Source indices are examples of identity integrations.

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

The tempo layer uses the same shape with a `1m` histogram, a 48-hour retention policy, and cloud control-plane sources; the daily peak rollup is a second transform over its output.

Other SIEMs have equivalents (summary indexes, summary rules, materialized tables, entity graphs). If your platform's native entity API already returns risk, disposition-aware history, and a behavioral baseline in one machine-readable call, wrap it and skip the transforms.

---

## 6. Gotchas to design around

1. **Stale rolling windows.** Continuous transforms recompute only the entities and buckets that received new data since the last checkpoint (Elastic's checkpoint docs say so explicitly). A `now-14d` filter inside the transform leaves quiet users frozen with old statistics that look current. Store daily rows, apply the window at query time, and sync on `event.ingested` with a delay at least as long as ingest lag.
2. **Identity normalization is upstream of everything.** Elastic 9.4 entity resolution auto-links IdP-backed users sharing `user.email` and keys endpoint-observed users as `user:<name>@<host.id>@local`. That solves the IdP side, not the cross-domain key; normalize in an ingest pipeline against the identity lookup as well, and group on `canonical_user_id`, never raw `user.name`.
3. **Risk score inflation.** Noisy indicator rules dominate Layer 1 unless their weight is tuned down. Audit top contributors weekly.
4. **Risk history reset on the 9.4 ID cutover.** See section 2. Set `baseline_insufficient`-style flags on risk history until it has rebuilt.
5. **Mega-entities.** Service, break-glass, scanner, and shared accounts skew baselines. Tag them, surface `flags.service_account`, and baseline them separately or not at all.
6. **Silent transform failure.** A failed transform stops updating and raises nothing. Meta-monitor `_transform/<id>/_stats` (`state`, `health.status`, `checkpointing.changes_last_detected_at`, checkpoint duration) and set `data_stale` when any trips or when an active account's `last_seen` is older than two days. The tool returns the flag; the prompt honors it.
7. **Transforms are statistics, not anomaly detection.** Layer 2 gives counts and averages, not seasonality. ML anomaly jobs remain a separate input (`ml_anomalies_7d`).
8. **Cardinality is a proxy.** Low-diversity activity can be a focused attack, and agentic sessions invert concentration assumptions. The prompt must not treat "matches history" or "flat baseline" as benign.
9. **Calendar effects.** Fourteen days reflects a role change and includes two weekends. If weekday and weekend behavior differ materially, compare like with like.
10. **Dispositions may live elsewhere.** Until the case-platform sync exists, report `fp_closed_ratio` as null, not zero. Agent closures are dispositions too, but they are not ground truth; keep `closed_by` so a poisoned feedback loop can be detected.
11. **One tool, not five.** If the platform cannot join everything in one query, the wrapper makes the sub-calls and assembles the block. Do not expose the sub-queries to the LLM.
12. **`display_name` is attacker-influenceable.** It comes from the IdP. The prompt treats it as data.

**Suggested build order.** Identity resolution and account typing (UC-33); tune the native risk engine; `entity-alert-daily`; `entity-user-behavior-daily`; transform health monitor and `data_stale`; the tool wired into UC-11; peer lookup; tempo layer; agent and host-centric profiles.

**Cost.** The block replaces the ad hoc "prior alerts for this user" query and the aggregation calls a tool-using agent would otherwise make. Transforms cost cluster resources proportional to event volume; the daily grain keeps destination indices small.

---

## 7. Evaluation

The profile itself is tested like any data pipeline (row counts, freshness, a known user's numbers match a hand query). Its consumption by UC-11 is tested with the golden set in [examples/entity-behavior-profile/](../examples/entity-behavior-profile/): flag honoring is a hard gate at 100%, and every `entity_context.*` citation must resolve to a field that exists in the served block. The harness design is in [Validation Harness](validation-harness.md).

---

## Related

- [UC-11: AI Triage and Investigation](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) -- the consumer.
- [UC-33: Identity and Non-Human Identity Resolution](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) -- canonical key, `identity_class`, agent schema.
- [UC-03: Disposition-Driven Rule Tuning](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) -- sibling consumer of `entity-alert-daily`, grouped by rule.
- [UC-38: Reversibility-Gated Response Recommendation](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) -- reads the profile when proposing containment.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) -- telemetry for agent profiles.
- [UC-01: Detection Portfolio Health and Drift](../use-cases/alert-analysis/01-detection-performance-analytics.md) -- weekday and business-cycle effects on the comparison set.
- [Alert Correlation Patterns](alert-correlation-patterns.md) -- risk accumulation and machine-speed correlation design that Layer 1 and Layer 2b complement.
- [Signal Quality Scoring](signal-quality-scoring.md) -- entity cardinality as an FP proxy and its limits.
- [Domain-Aware Entity Framework](domain-aware-entity-framework.md) -- which field is "the user" per data source.
- [Correlation Rule Catalog](../correlation-rules/correlation-rule-catalog.md) -- risk accumulation (Tier 3) and agentic tempo (Tier 7) rules.

## References

- Elastic, [Entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring) and [Asset criticality](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/asset-criticality) (9.4 docs) -- Layer 1, ID-based scoring, history not migrated (STANDARD)
- Elastic, [Transform checkpoints](https://www.elastic.co/docs/explore-analyze/transforms/transform-checkpoints), [limitations](https://www.elastic.co/docs/explore-analyze/transforms/transform-limitations), and [stats API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-transform-get-transform-stats) -- change detection, late data, health (STANDARD)
- Elastic, [Entity resolution](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-resolution) and [Entity store](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-store) -- 9.4 resolution groups and entity ID scheme (STANDARD)
- Elastic Security Labs, [Entity maintainers](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security) (2026-08-24) -- ES|QL entity pipelines replacing transforms (VENDOR-CLAIM)
- Elastic Security Labs, [Your UEBA is lying to you](https://www.elastic.co/security-labs/blog/ueba-entity-record-quality-analytics) (2026-05-05) -- entity record quality; shared accounts poison baselines (VENDOR-CLAIM)
- Elastic Security Labs, [How we took AI alert triage from 60% to 92% accuracy](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) (2026-08-25) -- investigation guides plus 30 days of closure reasons (VENDOR-CLAIM, single organization)
- Elastic Security Labs, [CyberStrikeAI AWS CloudTrail intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13) -- millisecond API bursts (OBSERVED, AI role inferred)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13) -- 2-25 second bursts; per-identity tempo (VENDOR-CLAIM)
- Elastic Security Labs, [Agentic attack endpoint telemetry detection](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11) -- 33 alerts per minute peak (OBSERVED)
- Elastic Security Labs, [AI coding agent audit with Cursor hooks](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks) (2026-08-11) -- hook telemetry; silent host as a signal (VENDOR-CLAIM)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16) -- LLMjacking, billing anomaly alerts (OBSERVED)
- Elastic, [ES|QL STATS ... BY](https://www.elastic.co/docs/reference/query-languages/esql/commands/stats-by), [FROM subqueries](https://www.elastic.co/docs/reference/query-languages/esql/esql-from-subquery), and [LOOKUP JOIN](https://www.elastic.co/blog/esql-lookup-join-elasticsearch) -- per-aggregation `WHERE`, named parameters, joins (STANDARD)

## Changelog

- 2026-12-30: Reframed from use case UC-32 to a concept consumed by UC-11 (number retired, not reused). Added a tempo layer for machine-speed principals, a peer-group layer absorbing retired CORR-3D (with its join-key, closed-alert, and substring fixes), agent-entity metrics, and the 9.4 ID-based risk scoring caveat. Labelled the 60% to 92% figure as a single-organization vendor claim. Collapsed the four-platform table to Elastic plus one sentence. Redirected links from retired UC-02, UC-05, UC-14, UC-30 and the merged correlation framework.
