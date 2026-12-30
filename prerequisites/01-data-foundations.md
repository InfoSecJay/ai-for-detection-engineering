# Pillar 1: Data Foundations

> **Core principle:** "Security context and data are available and can be queried by machines (API, MCP, etc) in a scalable and reliable manner." (Chuvakin's AI-ready SOC framing; see the [Prerequisites overview](README.md).)

This is the pillar that kills most AI initiatives before they start. If an agent cannot reliably query your data, get consistent field values, and access enrichment context, it does not matter how good the model is. LLMs are remarkably good at making garbage sound convincing.

In the [2027 Maturity Model](../maturity-model/README.md) this pillar carries the DEBMM Tier 1 behavior "Improving and Maintaining Telemetry Quality", and it is hard from Tier 0. Elastic is the reference SIEM for the examples (ECS, ingest pipelines, ES|QL); the EDR is generic: "endpoint telemetry with process ancestry and command lines". Other platforms have equivalent schemas and pipelines; the requirements are identical.

What changed for 2027:

- **AI and agent telemetry is a data family of its own** (section 1.4), not one "AI logging" checkbox.
- **Time matters at machine speed.** Event-to-alert latency is a measured SLO (section 1.2).
- **Retention and tiering are detection decisions.** Agentic intrusions return after long gaps; cost cuts on the wrong sources break the correlation that catches them (section 1.6, absorbing former UC-29).
- **Do not bet on one schema.** The prerequisite is a tested mapping layer, not a schema choice (section 1.1).

---

## 1.1 Normalization and the Mapping Layer

### Field extraction belongs to the ingest pipeline, not AI

Every log source entering the SIEM is parsed into structured fields in a normalized schema. This is a data engineering problem with deterministic, testable solutions. In the Elastic example the schema is the [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html); Fleet integrations handle supported sources and ingest pipelines handle the rest.

```yaml
# For example, in Elastic: ingest pipeline for a custom application's auth log.
# Deterministic, version-controlled, and testable with _simulate (below).
processors:
  - dissect:
      field: message
      pattern: "%{event.created} %{log.level} user=%{user.name} src=%{source.ip} result=%{_tmp.result}"
  - set:
      field: event.kind
      value: event
  - set:
      field: event.category
      value: [authentication]
  - script:
      description: "Map the app's result token to ECS event.outcome (full-token match, not substring)"
      source: >
        def r = ctx._tmp?.result;
        ctx.event.outcome = (r == 'OK') ? 'success' : (r == 'FAIL' ? 'failure' : 'unknown');
  - remove:
      field: _tmp
      ignore_missing: true
```

### What "normalized" actually means

1. **Common entity fields are reliably populated across sources.** Every authentication event, whether from the identity provider, on-prem directory, or a Linux PAM module, populates the same `user.name`, `source.ip`, and `event.outcome`.
2. **Field values are consistent.** `CORP\jsmith` and `jsmith@corp.example` resolve to one identity before the data is used (see the canonical identity key below).
3. **Timestamps are parsed and normalized to UTC**, and ingest time is recorded separately (section 1.2).

Fields that must be reliably populated:

| Field | Meaning |
|---|---|
| `user.name` / `user.id` | Who |
| `source.ip` / `destination.ip` | Network context |
| `host.name` / `host.id` | Where |
| `event.action` / `event.outcome` | What happened and whether it succeeded |
| `process.name` / `process.command_line` / `process.parent.*` | What ran, with ancestry (endpoint) |
| `file.path` / `file.hash.*` | What was touched |
| `cloud.account.id` / `orchestrator.*` | Cloud account and Kubernetes context |

If an agent asks "show me all failed logins for jsmith in the last 24 hours" and three of five authentication sources do not populate `user.name`, it gets an incomplete answer and does not know it. That is worse than no AI.

### The canonical identity key

Every identity-bearing event carries a resolved `canonical_user_id` and `identity_class` (human, service account, AI agent). Malware-free activity was 82% of one vendor's detections in 2025 (VENDOR-CLAIM, 2026-02-24, [CrowdStrike 2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report)), so identity joins carry most of the correlation load. The pipeline step and lookup index are in the [identity resolution pattern](../correlation-rules/identity-resolution-pattern.md); the program component, including non-human and AI-agent identities, is [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md). A resolution rate below 95% on identity-bearing events is a Pillar 1 failure every entity-centric use case inherits.

### The mapping layer: ECS, OCSF, and OpenTelemetry

Schemas are converging, not settled:

- Elastic is contributing ECS to OpenTelemetry toward a merged schema with OTel semantic conventions; ECS data remains supported (STANDARD, date not confirmed, [Elastic ECS and OTel FAQ](https://www.elastic.co/blog/ecs-elastic-common-schema-otel-opentelemetry-faq)).
- OCSF arrives by ingest-and-map: for example, Elastic pulls AWS Security Hub findings in OCSF and normalizes them to ECS (VENDOR-CLAIM, 2026-04-04, [Elastic](https://www.elastic.co/security-labs/elastic-security-integrations-roundup-q1-2026)), and the Amazon Security Lake integration reads OCSF Parquet (its docs cite OCSF v1.0.0, which is dated; [Elastic docs](https://www.elastic.co/docs/reference/integrations/amazon_security_lake)).
- Agent traces may arrive as OpenTelemetry GenAI spans, which are still Development status ([Pillar 6, section 6.10](06-agent-infrastructure.md#610-telemetry-export-opentelemetry-genai-as-a-format-not-a-dependency)).

The prerequisite is therefore **a documented field-mapping layer with mapping tests**, not loyalty to one schema:

- One mapping document per source: source field, target ECS field, transform, owner.
- A test fixture per pipeline: sample raw events in, expected normalized fields out, run in CI on every pipeline change.
- Rules reference the normalized field, never the raw vendor field, unless the rule is explicitly scoped to that source.

```json
// For example, in Elastic: a mapping test. Run in CI against every pipeline change;
// assert on event.outcome, user.name, and source.ip in the response.
POST _ingest/pipeline/custom-app-auth/_simulate
{
  "docs": [
    { "_source": { "message": "2027-01-14T09:12:03Z INFO user=jsmith src=10.20.30.40 result=FAIL" } },
    { "_source": { "message": "2027-01-14T09:12:04Z INFO user=jsmith src=10.20.30.40 result=FAILOVER_TEST" } }
  ]
}
```

The second document is a deliberate trap: a substring match on `FAIL` would mark it a failure. Full-token matching maps it to `unknown`. Parser and field drift after onboarding is [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md).

---

## 1.2 Time: Event Time, Ingest Time, and the Latency SLO

At machine speed, when an event becomes an alert matters as much as whether it does.

- Elastic observed a peak of 33 endpoint behavior alerts per minute on one host from a suspected agentic session and contained it with a workflow that isolated the host in about 3 seconds (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
- CrowdStrike reports average eCrime breakout of 29 minutes, fastest 27 seconds (VENDOR-CLAIM, 2026-02-24, CrowdStrike above).
- A sponsored piece describes a customer whose SIEM took about 15 minutes to surface alerts during an attack cadence of roughly one every 8 seconds (VENDOR-CLAIM, NDR-vendor sponsored, 2026-12-07, [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)).

Requirements:

1. **Record both times.** `@timestamp` is when the event happened; `event.ingested` is when the SIEM received it. Never overwrite one with the other.
2. **Measure ingest lag per source** and alert lag per rule.
3. **Set a latency SLO per response class**, and tie tiering decisions (section 1.6) to it.

```esql
// For example, in Elastic: p50/p95 ingest lag per dataset over the last day.
FROM logs-*
| WHERE @timestamp > NOW() - 1 day AND event.ingested IS NOT NULL
| EVAL lag_s = DATE_DIFF("seconds", @timestamp, event.ingested)
| STATS p50 = PERCENTILE(lag_s, 50), p95 = PERCENTILE(lag_s, 95), events = COUNT(*)
    BY data_stream.dataset
| SORT p95 DESC
```

```esql
// Event-to-alert lag per rule: original event time vs alert creation time.
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 7 days
| EVAL alert_lag_s = DATE_DIFF("seconds", kibana.alert.original_time, @timestamp)
| STATS p95_lag_s = PERCENTILE(alert_lag_s, 95), alerts = COUNT(*) BY kibana.alert.rule.name
| SORT p95_lag_s DESC
```

Starting SLO targets (hypotheses to tune against your own data, not published benchmarks):

| Response class | Sources | p95 event-to-alert target |
|---|---|---|
| Feeds automated or pre-authorized containment | Endpoint behavior, identity provider, cloud control plane | Minutes, single digit |
| Feeds analyst or agent triage | Most detection sources | Under 15 minutes |
| Hunting and retrospective correlation | Lake-resident bulk telemetry | Hours acceptable |

The SLO becomes a hard gate at Tier 3, when Tier 7 tempo correlation and response recommendation depend on it.

---

## 1.3 Enrichment with Security Context

### Enrichment is a SIEM and SOAR function, not AI

When an alert fires, the analyst or agent needs context: is this a crown-jewel asset, is the user privileged, is the IP known-bad, is the host missing patches? All of that is a lookup. It is an API call, an enrich processor, a lookup join, or a playbook step.

| Source | Provides | For example, in Elastic |
|---|---|---|
| Asset inventory / CMDB | Criticality, owner, environment | Asset criticality on the entity store; feeds entity risk scoring |
| Identity provider / directory | Groups, privileged flag, account status | Privileged-user monitoring; entity store |
| Vulnerability and exposure data | Open CVEs, KEV status, exposure window | Lookup index joined at query time; feeds [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) |
| Threat intelligence | Indicator matches, actor and TTP context | Threat Intel integrations and indicator match rules |
| HR data | Employment status, department, termination date | Lookup index |
| Geo-IP / ASN | Location, ASN ownership | `geoip` ingest processor |
| AI agent registry | Agent owner, purpose, delegation level | Lookup index keyed on agent identity ([Pillar 6](06-agent-infrastructure.md)) |

Elastic's entity risk scoring produces a 0-100 score from alert inputs, asset criticality, and privileged-user status; in 9.4 it moves from name-based to ID-based scoring on the entity store and does not migrate history, so stable entity IDs are a precondition (STANDARD, Elastic docs, 9.4 era, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)).

**At ingest:** geo-IP, indicator matching, asset tags. **At query or alert time:** criticality, privilege, vulnerability, and agent-registry context. In ES|QL, `LOOKUP JOIN` (GA in 8.19/9.1) joins a lookup index at query time; multi-field joins arrived in 9.2 (verify against release notes) ([Elastic](https://www.elastic.co/blog/esql-lookup-join-elasticsearch), [Elastic 9.2](https://www.elastic.co/search-labs/blog/esql-elasticsearch-9-2-multi-field-joins-ts-command)).

```esql
// For example, in Elastic: join open alerts to an asset criticality lookup index.
// The lookup index (here asset-context) must be created in lookup mode.
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 1 hour
| LOOKUP JOIN asset-context ON host.name
| KEEP @timestamp, kibana.alert.rule.name, host.name, asset.criticality, asset.owner
| SORT asset.criticality DESC
```

The agent's job starts **after** enrichment: reasoning over the enriched alert, not performing lookups. A raw alert with no context produces a coin flip dressed in confident prose. Precomputed per-entity baselines that agents consume are the [entity behavior profile](../concepts/entity-behavior-profile.md).

---

## 1.4 AI and Agent Telemetry

AI systems are now both an attack surface and a process parent on every developer endpoint. Public detection content exists for five distinct telemetry layers, and each is a separate prerequisite with its own maturity step (OBSERVED, public rule corpus snapshot 2026-12-30; Elastic describes 143 SIEM rules tagged "Domain: GenAI" in 9.6, VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)).

| Layer | Source | What it gives you | Hard at |
|---|---|---|---|
| 1. Endpoint behavior of agent processes | EDR process telemetry with full ancestry and command lines | Which processes descend from a coding agent, MCP server, or AI CLI; bypass flags; secret access; egress | Tier 1 |
| 2. AI platform audit logs | Provider admin and org audit logs; cloud model invocation logs | Key creation, MCP connector changes, usage spikes, new users | Tier 2 |
| 3. Prompt and response content | Provider content logs where enabled; cloud model invocation logs | Secrets in prompts, injection content | Tier 3 (where available) |
| 4. MCP and tool-call logs | Agent hooks, MCP gateway or server JSON-RPC logs | Tool calls, parameters, sub-agent and session events | Tier 3 |
| 5. AI gateway logs | LLM proxy or gateway | One wide event per model call: user, app, model, tokens, latency, policy verdict; shadow AI | Tier 2 (nice), Tier 3 |

Notes per layer:

- **Agent-descendant flag (layer 1).** Enrich every endpoint event and alert with whether its process ancestry includes an AI agent. For example, Elastic ships a building block rule "GenAI or MCP Server Child Process Execution" for this (OBSERVED, 2026-08-07, [Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)). The flag is context for correlation and triage, never a reason to auto-close: in that Elastic case, shells under a coding agent reached a quick tunnel and installed LaunchAgent persistence, and no single rule covered the sequence.
- **Benign coding agents trip adversary rules.** Sophos saw coding agents trigger endpoint behavioral rules, mostly Credential Access (about 56%) and Execution (about 29%), in a 7-day window (OBSERVED, vendor telemetry, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Tune known-good agent signatures; keep alerting on risky behavior; do not exempt by parent. Agent-aware tuning is [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md); disambiguation is [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md).
- **Provider audit logs differ (layer 2-3).** Anthropic audit logs cover admin and account activity but not prompt content, so content-level rules do not apply there; Bedrock is the most complete (invocation logs, guardrail verdicts, AgentCore, CloudTrail). Content rules need prompt logging enabled at the provider (VENDOR-CLAIM, 2026-11-23, Elastic above).
- **Hooks logs (layer 4).** Elastic's own deployment writes coding-agent hook events (shell commands, MCP tool calls, file reads and edits, sub-agent and session events, no prompt content) as JSONL shipped to a `logs-ai_hooks-*` data stream. Hooks are sensor-only and fail open; admin users can tamper, so **a host that goes silent is itself a signal** (VENDOR-CLAIM, 2026-08-11, [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)). Personal logins are not covered; pair with inventory.
- **Stdio MCP leaves no network indicator.** Process telemetry is the most reliable place to see a local MCP server (OBSERVED, public rule corpus). JSON-RPC logs are rare in practice.
- **Gateway logs (layer 5)** are the core shadow-AI signal; DNS and egress by process are the fallback (VENDOR and PRACTITIONER sources, 2026, [ClickHouse](https://clickhouse.com/resources/engineering/what-is-shadow-ai), [Corelight](https://corelight.com/blog/shadow-ai-detection)).

Also required, because the 2026 incidents ran through them:

- **Edge appliances** (VPN, firewall management planes): exploits were the top initial access vector at 32% in Mandiant's data (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)), and internet-facing appliances are where many of them land; see [Threat Priorities 2027](../docs/threat-priorities-2027.md).
- **Kubernetes audit logs** and container runtime telemetry: the 2026 dataset-pipeline breach Elastic analyzed moved from a conversion-worker pod to cluster secrets (OBSERVED, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).
- **Cloud control-plane audit logs** with retention long enough for multi-week correlation (section 1.6).

The [Agent Infrastructure pillar](06-agent-infrastructure.md) covers the SOC's own agents; this section covers the telemetry needed to see every agent in the environment.

---

## 1.5 Machine-Queryable Data Access

### The "API or die" audit

For every data source and tool: Does it have an API? Is it documented and stable? What are the rate limits (an agent making 100 queries a minute hits limits a human never does)? What authentication does it require? Does it return raw events or only summaries?

### Federated access

Data lives in the SIEM, the case system, ticketing, the TIP, the EDR console, and cloud security tools. An agent that can query only the SIEM has a partial view. In the Elastic example, Agent Builder exposes an MCP endpoint over Elasticsearch data with tools you define (VENDOR-CLAIM, [Elastic](https://www.elastic.co/search-labs/blog/agent-builder-mcp-reference-architecture-elasticsearch)); other sources join through their own MCP servers or a gateway. Governance of those tool connections (identity, scope, approval, audit) is [Pillar 6](06-agent-infrastructure.md); capacity planning is [Pillar 4](04-technology-stack.md).

### Past incident data: the hard problem

Triage and tuning agents need to know how similar alerts were resolved. That history is often trapped in freeform notes, recorded inconsistently, or left behind in a legacy tool.

- Mandate structured closure fields on every alert: disposition (TP, FP, benign TP), reason code, ATT&CK technique, affected entities, root cause. The schema is in [Pillar 2](02-process-maturity.md).
- Record **who** closed it: human, or which agent at which version. Alerts closed by triage agents must stay queryable and still count in correlation; filtering correlation input to open alerts silently starves it.
- Back-fill at least 12 months where you can, even manually.

---

## 1.6 Telemetry Tiering, Retention, and Cost

This section absorbs the deterministic core of former UC-29 (SIEM Cost and Data Tiering), which was retired as a use case because every step except narration was deterministic. Dollar modeling is in [Cost Models](../docs/cost-models.md).

### Build the dependency map first

Before any tiering, retention, or filtering decision, you need three deterministic inputs:

1. **Per-source volume and cost.** Events and bytes per data stream per day; cost per tier from your contract or pricing.
2. **Rule dependency map.** For every rule: which data streams and which fields it reads. Generated by static analysis of the rule repository (queries are code), maintained with [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md).
3. **Per-rule value.** Signal quality and validation status from [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) and [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md). A rule that fails validation gives its sources no detection value.

```esql
// For example, in Elastic: daily event volume per dataset (bytes come from index stats).
FROM logs-*
| WHERE @timestamp > NOW() - 1 day
| STATS events = COUNT(*) BY data_stream.dataset
| SORT events DESC
```

From those, classify each source. This is a rule count with quality weights, not an AI task:

| Class | Definition | Default placement |
|---|---|---|
| Load-bearing | Several validated, good-quality rules depend on it, or it feeds automated response | Hot, full fields |
| Supplementary | Some rules use it; alternatives exist | Hot with field filtering, or warm |
| IR and hunt only | No rules, but needed for investigation and long-lookback correlation | Warm, cold, or frozen with searchable access |
| Observability only | No security purpose | Route out of the SIEM |

```yaml
# Example classification record (deterministic output of the dependency map).
data_stream: logs-cloud_audit.control_plane-default
class: load_bearing
rules_dependent: 23
rules_validated: 21
feeds_automated_response: true
fields_referenced_by_rules: 31
fields_ingested: 88
latency_slo_class: containment
retention_floor_days: 400
```

### Tiering rules for machine-speed and long-dwell adversaries

1. **Filter fields before shifting tiers.** Fields no rule or investigation guide references are the cheapest savings with no detection impact. For example, in Elastic, drop them with an ingest pipeline `remove` processor, after checking the dependency map and the investigation guides.
2. **Key tier decisions to the latency SLO (section 1.2).** A warm or frozen tier that adds seconds to minutes is fine for hunting; it is not fine for a source that feeds pre-authorized containment.
3. **Set a retention floor for cloud control-plane and identity logs.** An agentic intrusion Elastic analyzed ran 16 days across four AWS accounts with eight identities, with a 14-day gap before the operator returned; all 78 alerts were medium or low and only source-IP correlation tied them together (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). One related actor cluster averaged about 23 hours per successful project (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). Cost-driven retention cuts on these sources break exactly the long-lookback correlation that catches such intrusions. Keep at least enough searchable history for 30-day accumulation windows, more for hunting.
4. **Do not let volume weighting demote low-volume, high-value sources.** Agent hooks, AI gateway, AI platform audit, and identity provider logs are small and load-bearing. A volume-weighted cost model will wrongly flag them as observability-only.
5. **Sample only high-volume noise.** A 1% sample of a million events is ten thousand events; a 1% sample of a hundred is one. Never sample strategic, low-volume telemetry.
6. **Compliance retention is a floor, not a target.** Retention requirements from your regulatory obligations constrain how cheap "cold" can go; [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) maps them. Confirm the exact requirement text with your compliance owner.
7. **Replay before you cut.** Before approving a tiering change, replay the last 90 days of alerts and incidents against the proposed placement: alerts that would have been delayed, missed, or harder to investigate. This is a deterministic query over history.

### Decoupling the lake from the SIEM

A pipeline that normalizes data into a lake, with the SIEM fed from the lake, moves cost from ingest to query scan. The lake does not supply detection logic, and it becomes a high-value target because it holds credentials for every source (PRACTITIONER-OPINION, undated, [TechTarget](https://www.techtarget.com/cybersecurity/tip/The-breakup-Why-CISOs-are-decoupling-data-from-their-SIEMs)). Gartner reportedly recommends pairing security data lakes with data pipelines because storing everything in a traditional SIEM is too expensive for some organizations (VENDOR-CLAIM, 2026-05, abstract via search snippet only, [Gartner](https://www.gartner.com/en/documents/7893177)).

For example, in Elastic the same pattern is available inside one platform: hot, warm, cold, and frozen data tiers managed by index lifecycle policies, with searchable snapshots keeping frozen data queryable from ES|QL for hunts ([Elastic data tiers](https://www.elastic.co/guide/en/elasticsearch/reference/current/data-tiers.html)). Third-party pipelines (for example Cribl) can filter and route before ingest; treat them as options, not requirements.

Lake or pipeline tiering is nice-to-have at Tier 2 and hard at Tier 3, when hunting and long-lookback correlation depend on cheap, queryable history.

### Where AI fits here

Narration only (A1): explaining a tiering proposal to finance, summarizing the replay result. Classification, proposals, replay, and field-usage analysis are deterministic and should stay that way.

---

## 1.7 Data Quality Monitoring

Data quality degrades silently. A source stops sending, a field mapping breaks after an upgrade, a new source arrives with non-compliant field names. Agents reasoning over that data give wrong answers without knowing it.

**Field population** (target above 95% on critical fields; hard at Tier 1):

```esql
// For example, in Elastic: critical-field population per dataset, last 24 hours.
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours
| STATS total = COUNT(*), has_user = COUNT(user.name),
        has_src = COUNT(source.ip), has_host = COUNT(host.name)
    BY data_stream.dataset
| EVAL user_pct = ROUND(has_user * 100.0 / total, 1),
       src_pct = ROUND(has_src * 100.0 / total, 1),
       host_pct = ROUND(has_host * 100.0 / total, 1)
| WHERE user_pct < 95 OR host_pct < 95
| SORT total DESC
```

**Silent sources and silent hosts:**

```esql
// Hosts that previously sent agent hook events but have been silent for 24 hours.
// A silent host can mean an uninstalled agent, a broken shipper, or tampering.
FROM logs-ai_hooks-*
| WHERE @timestamp > NOW() - 14 days
| STATS last_seen = MAX(@timestamp) BY host.name
| WHERE last_seen < NOW() - 24 hours
| SORT last_seen ASC
```

Also required:

1. Volume-drop monitors per data stream, with an owner who gets paged.
2. A data quality dashboard reviewed weekly by detection engineering.
3. An intake gate: no new source goes to production without a mapping document and passing mapping tests (section 1.1).

---

## 1.8 Data Handling for Models

Sending telemetry to a model is a data flow like any other: classify it, redact it, record it. Rules for what may go to hosted vs self-hosted models, pseudonymization patterns, and the per-use-case Data Handling Record are in [Privacy and Data Handling](../docs/privacy-and-data-handling.md). A self-hosted model for incident response is a [Pillar 6](06-agent-infrastructure.md#69-a-self-hosted-model-available-for-incident-response-tier-3) requirement because hosted models refused forensic payloads in at least one 2026 incident.

---

## 1.9 Hard vs Nice-to-Have by Tier

| Item | Tier 0 | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---|---|---|---|---|
| Normalized schema with critical entity fields | Hard | Hard | Hard | Hard | Hard |
| Process ancestry and command lines; cloud audit; identity provider logs | Hard | Hard | Hard | Hard | Hard |
| Field-population monitoring above 95% on critical fields | Nice | Hard | Hard | Hard | Hard |
| Canonical identity key including agent identities | Nice | Hard | Hard | Hard | Hard |
| Asset criticality and identity context joined at query time | Nice | Hard | Hard | Hard | Hard |
| Mapping document and mapping tests per pipeline | Nice | Hard | Hard | Hard | Hard |
| Structured dispositions, including agent closures | Nice | Hard | Hard | Hard | Hard |
| Rule dependency map and source classification | -- | Nice | Hard | Hard | Hard |
| Agent-descendant flag; AI platform audit logs | -- | Nice | Hard | Hard | Hard |
| Retention floor for cloud control plane and identity (30-day accumulation) | -- | Nice | Hard | Hard | Hard |
| Ingest and event-to-alert latency measured | -- | Nice | Nice | Hard | Hard |
| Latency SLO per response class | -- | -- | Nice | Hard | Hard |
| Agent hooks logs; AI gateway logs; MCP tool-call baselines | -- | -- | Nice | Hard | Hard |
| Lake or pipeline tiering with replay before cuts | -- | -- | Nice | Hard | Hard |
| Prompt content logs where the provider supports them | -- | -- | -- | Nice | Nice |

---

## 1.10 Self-Assessment Questions

1. Can a machine query every key security data source through an API? List the ones that need a human.
2. Are critical fields above 95% populated, measured per dataset, with an alert when they drop?
3. Does every pipeline have a mapping document and a test fixture that runs in CI?
4. Is enrichment automated, including asset criticality, privilege, exposure, and agent-registry context?
5. Can you programmatically answer "how did we resolve the last ten alerts of this type, and who or what closed them?"
6. Do you know p95 event-to-alert latency for the sources that feed response?
7. Can you identify every process descended from an AI agent on your endpoints?
8. Do you have a rule dependency map, and was it consulted the last time someone cut retention or dropped a source?
9. Is cloud control-plane and identity history searchable for at least 30 days?

**Scoring:** questions 1-5 are hard at Tier 1. Questions 6-9 are hard at Tier 2-3 (see the table in 1.9). The [Readiness Checklist](readiness-checklist.md) turns these into tier gates.

---

## Key Takeaway

Fixing field mappings, wiring enrichment, measuring latency, and keeping the right logs long enough is unglamorous work. Every AI use case in this repository assumes the data is structured, complete, timely, and still there when the attacker comes back two weeks later. If that assumption is wrong, AI makes things worse by producing confident answers from broken data.

Fix the pipes before you install the AI faucet.

---

## References

- Elastic, [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html); [ECS and OpenTelemetry FAQ](https://www.elastic.co/blog/ecs-elastic-common-schema-otel-opentelemetry-faq); [data tiers](https://www.elastic.co/guide/en/elasticsearch/reference/current/data-tiers.html); [entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring); [ES|QL LOOKUP JOIN](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)
- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11); [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13); [agentic offensive frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13); [AI security detection rules](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) (2026-11-23); [coding agent hooks audit](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks) (2026-08-11); [living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (2026-08-07)
- Sophos X-Ops, [agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (2026-06 data)
- CrowdStrike, [2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report) (2026-02-24, vendor claims)
- TechTarget, [Why CISOs are decoupling data from their SIEMs](https://www.techtarget.com/cybersecurity/tip/The-breakup-Why-CISOs-are-decoupling-data-from-their-SIEMs)
