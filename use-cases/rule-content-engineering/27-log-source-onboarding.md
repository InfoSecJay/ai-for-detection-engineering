# UC-27: Log Source Onboarding and Field Drift

## Category

Rule Content Engineering

## Summary

Detection coverage cannot exceed the telemetry it reads, and telemetry degrades silently. This use case covers both ends of a source's life: drafting the ingest pipeline and ECS field mapping for a new source from vendor documentation and samples, and then watching the parser side for field-population drift that quietly breaks the rules depending on it. The AI drafts parsers and mappings, explains drift, and names the rules a parser change will break; deterministic pipelines, mapping tests, and population monitors do the rest. In 2027 the sources that matter most are new: AI coding-agent hooks, AI gateways, AI platform audit logs, edge appliances, and long-retention cloud audit.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- Improving and maintaining telemetry quality |
| AI delegation ceiling (2027) | A2 Propose -- the AI drafts a pipeline, a mapping, or a drift diagnosis; a data engineer approves and merges. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | Median onboarding time cut by half on representative sources; field-population drift monitored continuously with every drift alert carrying its rule impact ([Roadmap](../../maturity-model/roadmap.md)) |
| Demotion trigger | Generated parsers below 90% field-extraction rate on held-out validation samples; a drift event that broke a rule and was not flagged |
| Commodity check | Pipeline drafting from samples is a platform feature (for example, Elastic Automatic Import; existing repo text describes it as GA since 9.0 and analyzing up to 1,000 sample documents in 9.4 -- verify against release notes). Remaining to build: mapping tests in CI, the rule-to-field dependency map, drift-to-rule impact analysis, and onboarding of AI telemetry that has no prebuilt integration |

## Problem Statement

Onboarding a source is mostly not detection work, yet detection waits on it: read poor vendor documentation, write a parser that survives every event type, map fields to the normalized schema, test on samples the documentation does not mention, deploy, and then keep it working as the vendor changes formats. A single new SaaS source can take weeks.

After onboarding, the bigger risk is silent decay. Schema changes are the most common reason rules go silent: an agent or integration upgrade renames a field, a new event type arrives without the field the rule needs, a mapping change moves a value. A field that drops from 99% to 60% population does not raise an error; it removes coverage. Healthy-looking logs can be useless (for example, process-creation events without command lines) (VENDOR-CLAIM, 2026-07-09, [Intezer](https://intezer.com/blog/detection-engineering-in-ai-era)).

The 2026 incidents add sources most programs have never onboarded:

- **AI and agent telemetry.** Coding-agent hooks, AI gateways, AI platform audit logs, and model invocation logs are prerequisites for [UC-25](25-ai-agent-mcp-detection.md) and correlation Tier 8. Most have no stable schema; OpenTelemetry GenAI semantic conventions are still Development status (STANDARD, [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)).
- **Edge appliances.** Exploits were the top initial access vector at 32% in Mandiant's 2025 investigations, with mean time-to-exploit estimated at -7 days (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). Compensating detections for unpatched exposure ([UC-37](37-exposure-window-compensating-detection.md)) need the appliance's own logs.
- **Cloud audit with long retention.** An agentic operator returned after a 14-day gap, outside any fixed correlation window (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

The deterministic part (running a parser, validating a mapping, counting non-null fields) is the SIEM's job. The AI-shaped parts are reading documentation and samples to draft the parser and mapping, judging which source field means which ECS field and saying when none fits, explaining why a field's population moved, and naming the rules that will break.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Pipelines as code.** Ingest pipelines and integration configuration live in version control and deploy through CI (for example, in Elastic, ingest pipelines as JSON and Fleet integration policies managed via API).
- **A documented mapping layer with mapping tests.** One mapping document per source (source field, target ECS field, transform, owner) and a fixture per pipeline that runs on every change ([Pillar 1, section 1.1](../../prerequisites/01-data-foundations.md#11-normalization-and-the-mapping-layer)).
- **Sample access** from a vendor sandbox, a logging tap, or a staging tenant. The AI cannot draft a parser for a shape it has not seen.
- **A staging ingest path** where parsers are tested before production.
- **Field-population monitoring** per data stream and per critical field, with volume-drop and silent-host monitors ([Pillar 1, section 1.7](../../prerequisites/01-data-foundations.md#17-data-quality-monitoring)).
- **A rule-to-field dependency map** generated from the detection repo: which rules reference which fields from which data streams. Without it, drift cannot be tied to impact.
- **An intake gate**: no new source reaches production without a mapping document and passing mapping tests.
- **Redaction at ingest** for credentials, tokens, and prompt content ([Privacy and Data Handling](../../docs/privacy-and-data-handling.md)).

## Where AI Adds Value

### 1. Pipeline drafting from documentation and samples

Given vendor documentation and 50-500 sample events, the AI drafts an Elastic ingest pipeline: JSON, key-value, syslog-wrapped, multiline, and mixed header-plus-JSON formats, including sources where the shape varies by event type. Use the platform feature first (for example, Elastic Automatic Import) and reach for a custom drafting step only for sources it cannot handle or for AI telemetry produced by your own hook scripts.

### 2. Mapping with justification, including "no good home"

For each extracted field the AI proposes an ECS target with a reason, and explicitly flags fields with no clean mapping instead of inventing one. Those stay under the vendor namespace for human decision. The mapping decisions that carry opinions ("is `user.name` the email, the SAM account, or the SaaS UUID?") are surfaced for review, because the [identity layer](../ai-assisted-triage/33-identity-nhi-resolution.md) depends on them.

The schema landscape is converging, not settled. Elastic is contributing ECS to OpenTelemetry toward a merged schema, and ECS data remains supported (STANDARD, date not confirmed, [Elastic ECS and OTel FAQ](https://www.elastic.co/blog/ecs-elastic-common-schema-otel-opentelemetry-faq)). OCSF arrives by ingest-and-map: for example, Elastic pulls AWS Security Hub findings in OCSF and normalizes them to ECS (VENDOR-CLAIM, 2026-04-04, [Elastic](https://www.elastic.co/security-labs/elastic-security-integrations-roundup-q1-2026)), and the Amazon Security Lake integration reads OCSF Parquet, though its docs cite OCSF v1.0.0 ([Elastic docs](https://www.elastic.co/docs/reference/integrations/amazon_security_lake)). OCSF-to-ECS and OTel-to-ECS mappings are a good AI drafting task because both sides are documented; the mapping test is what makes them trustworthy.

### 3. Field-drift diagnosis (parser side)

When a population monitor fires, the AI receives the field's population series, the event types and integration versions in the window, recent pipeline commits, and the vendor changelog where available. It returns a cited explanation that separates causes: a new event type that never carries the field, an integration upgrade that renamed it, a pipeline regression, or an unexplained residual. Rule-side drift (a rule gone silent for reasons other than the parser) is owned by [UC-01](../alert-analysis/01-detection-performance-analytics.md); the two use cases share the dependency map.

### 4. Rule impact before and after a parser change

Before a pipeline change merges, the AI reads the diff against the dependency map and states which rules will stop matching ("renames `vendor.event_action` to `event.action`; 14 rules reference the old field"). After a drift event, it lists the rules already degraded. This turns a data-quality signal into a detection work order, and the affected rules go to [UC-26](26-continuous-detection-validation.md) for re-validation.

### 5. Onboarding AI telemetry

Hooks logs, gateway logs, and AI platform audit logs arrive in vendor- or script-specific JSON with no stable schema. The AI drafts the pipeline and an ECS mapping (with `gen_ai` fields where Elastic's proposed ECS GenAI fields apply; VENDOR-CLAIM, 2024-05-06, [Elastic](https://www.elastic.co/security-labs/elastic-advances-llm-security)), and flags fields that carry prompt content or secrets for redaction or field-level security.

What is not AI work here: running parsers, schema validation, population counting, volume monitors, silent-host alerts, and rogue-source detection by allowlist. Those are deterministic.

## 2027 priority sources

| Source | Why now | Notes |
|---|---|---|
| Coding-agent hooks logs | Agent-plane detection ([UC-25](25-ai-agent-mcp-detection.md), Tier 8) | For example, Elastic ships hook JSONL to `logs-ai_hooks-*`: shell commands, MCP tool calls, file reads and edits, sub-agent and session events, no prompts. Hooks fail open; a silent host is a signal (VENDOR-CLAIM, 2026-08-11, [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)) |
| AI gateway logs | Shadow AI, LLMjacking, key misuse | One wide event per model call; DNS and egress by process as fallback ([Pillar 1, section 1.4](../../prerequisites/01-data-foundations.md#14-ai-and-agent-telemetry)) |
| AI platform audit and invocation logs | Connector changes, key creation, usage anomalies | Coverage differs by provider: Anthropic audit logs lack prompt content; Bedrock is the most complete (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)) |
| Endpoint process ancestry with command lines | Agent-descendant flag; every behavior rule | Confirm command-line and parent fields are populated, not just present in the mapping |
| Edge appliance logs (VPN, firewall management) | Exploitation before patch | Often syslog with vendor-specific formats; a strong drafting candidate |
| Cloud control-plane audit | Multi-week, multi-account intrusions | Retention long enough for adaptive correlation windows ([Pillar 1, section 1.6](../../prerequisites/01-data-foundations.md#16-telemetry-tiering-retention-and-cost)) |
| Kubernetes audit and container runtime | Pod-to-cluster-secret movement in the 2026 dataset-pipeline breach (OBSERVED as relayed, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)) | Map service-account identities into the identity layer |
| CI/CD and source-control audit | Supply-chain worms and publish-token theft | Workflow changes, secret creation, runner tampering |

## AI Approach

1. **Relevance pass (LLM)** over long vendor documentation to extract the log-format sections.
2. **Draft (LLM)** the ingest pipeline and mapping document from documentation plus a draft sample set.
3. **Validate (deterministic)** with the pipeline simulate API; on rejection, retry with the error (capped retries).
4. **Held-out test (deterministic)** on samples not used for drafting: parse success, field extraction rate, and assertions on critical fields, including deliberate over-match traps (for example, a `result=FAILOVER_TEST` event that a substring match on `FAIL` would mislabel).
5. **Impact (deterministic plus LLM)**: diff against the dependency map; the LLM writes the summary.
6. **PR** with pipeline, mapping document, fixtures, and validation report; a human merges.
7. **Monitor (deterministic)** population per critical field; **diagnose (LLM)** when a monitor fires.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Vendor documentation | HTML, PDF, text | Format specification, field definitions, event taxonomy, changelog |
| Sample events | Raw text or JSON | 50-500 events spanning event types; a separate held-out set |
| Target schema | ECS reference (and OCSF or OTel source definitions when mapping from them) | Field names, types, allowed values |
| Existing pipelines | Elastic ingest pipeline JSON | Conventions to follow |
| Rule-to-field dependency map | Generated from the detection repo | `rule_id`, data stream, fields referenced |
| Field-population series | `datasource-health-hourly` ([TF-17](../../transforms/tf-17-datasource-health-hourly.md)) | Per data stream, per field, hourly non-null count and event count |
| Integration and pipeline change log | Git and Fleet history | Version, date, diff |

### Outputs

**Mapping test**, for example in Elastic (run in CI on every pipeline change):

```json
POST _ingest/pipeline/custom-vpn-auth/_simulate
{
  "docs": [
    { "_source": { "message": "2027-01-14T09:12:03Z vpn01 auth user=jsmith src=203.0.113.40 result=FAIL" } },
    { "_source": { "message": "2027-01-14T09:12:04Z vpn01 auth user=jsmith src=203.0.113.40 result=FAILOVER_TEST" } }
  ]
}
```

Assert `event.outcome: failure` on the first document and `event.outcome: unknown` on the second; a substring match would mark both failures.

**Drift monitor input**, for example in Elastic (ES|QL; daily population of the fields the dependency map marks critical):

```esql
FROM logs-*
| WHERE @timestamp > NOW() - 14 days
| EVAL day = DATE_TRUNC(1 day, @timestamp)
| STATS total = COUNT(*), has_cmd = COUNT(process.command_line),
        has_parent = COUNT(process.parent.executable), has_user = COUNT(user.name)
    BY data_stream.dataset, day
| EVAL cmd_pct = ROUND(has_cmd * 100.0 / total, 1),
       parent_pct = ROUND(has_parent * 100.0 / total, 1),
       user_pct = ROUND(has_user * 100.0 / total, 1)
| SORT data_stream.dataset, day
```

Detection of the drop is a threshold on this series (deterministic). The diagnosis below is the AI part.

**Drift diagnosis with rule impact** (example):

```text
FIELD DRIFT -- data stream: endpoint process events -- 2027-01-12
process.command_line  99.1% -> 71.4% from 2027-01-09
Cause (cited):
  (a) 22.6 pp: EDR integration upgraded on 2027-01-09; the new version emits a
      separate "process_start_light" event type without command line
      [integration changelog; event.action distribution before/after]
  (b) 5.1 pp: unexplained residual on macOS hosts only [population by host.os.type]
Rules affected (dependency map): 37 rules reference process.command_line on this stream;
  9 are critical, including "AI CLI with permission-bypass flag" and two Tier 8 correlations
Proposed actions (for approval):
  1. Filter the light event type out of command-line rules, or enable full events in EDR policy
  2. Open a parser investigation for the macOS residual
  3. Queue the 9 critical rules for UC-26 regression after the fix
```

**Onboarding report** for a new source: fields extracted, confident mappings, fields flagged for review with the reason, held-out parse and extraction rates, redaction applied, rules and correlation tiers the source unlocks.

## Implementation Notes

- **Draft on one sample set, validate on another.** Otherwise the extraction rate measures overfitting.
- **Vendor documentation is wrong often enough to matter**: documented fields missing from real logs, undocumented fields present, wrong types, missing enum values. The held-out samples are the ground truth.
- **Always present drift with impact.** A population drop is a curiosity; "nine critical rules are degraded" is a work order.
- **Watch population, not presence.** A field can exist in the mapping and be empty in 30% of events after an upgrade.
- **AI telemetry needs a privacy decision before ingest.** Hooks and gateway logs can contain commands, file paths, and, if enabled, prompt content. Decide redaction, retention, and field-level security with privacy owners first.
- **Do not key on unstable attribute names.** For OTel GenAI spans, map to an internal stable field set and treat the source attributes as volatile.
- **Some sources defy drafting.** Undocumented proprietary formats that change every release need a human; do not burn cycles forcing the model.

## Dependencies

- [Pillar 1: Data Foundations](../../prerequisites/01-data-foundations.md) -- mapping layer, AI telemetry, data quality monitoring, tiering
- [Pillar 2: Process Maturity](../../prerequisites/02-process-maturity.md) -- pipelines and rules as code
- [UC-33: Identity and Non-Human Identity Resolution](../ai-assisted-triage/33-identity-nhi-resolution.md) -- consumes identity field mappings

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium-High | Mapping tests, dependency map, and population monitoring are the bulk of the work and are valuable without AI |
| AI/ML complexity | Medium | Structured drafting with deterministic validation; drift diagnosis over cited evidence |
| Integration effort | Medium | CI for pipelines, Fleet or pipeline APIs, detection repo |
| Overall | **Medium** | Narrowed to one reference platform (Elastic) and to the parser side of drift |

## Real-World Considerations

- **Onboarding speed is a coverage lever.** A program that onboards a source in days instead of months covers new attack surface (AI tooling, new appliances) while it still matters.
- **The draft is not the decision.** Mapping choices encode opinions about identity and outcome; humans own them.
- **Drift monitoring is the under-appreciated half.** Parsers decay as vendors change formats. The population monitors and the dependency map are at least as valuable as the drafting.
- **Pipelines upstream of the SIEM** (pipeline products, lakes) change where parsing happens. The mapping tests and population monitors must run where the detection reads, not only where the data is parsed.
- **Cost belongs in the onboarding decision.** Volume and tiering for a new source are decided in [Pillar 1, section 1.6](../../prerequisites/01-data-foundations.md#16-telemetry-tiering-retention-and-cost) and [Cost Models](../../docs/cost-models.md).

## Related Use Cases

- [UC-01: Detection Portfolio Health and Drift](../alert-analysis/01-detection-performance-analytics.md) -- rule-side drift; shares the dependency map
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- field population is part of coverage confidence
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](25-ai-agent-mcp-detection.md) -- depends on the AI telemetry sources onboarded here
- [UC-26: Continuous Detection Validation](26-continuous-detection-validation.md) -- re-validates rules after parser changes; uses field health in failure diagnosis
- [UC-37: Exposure-Window Compensating Detection](37-exposure-window-compensating-detection.md) -- needs edge and application logs for exposed assets

## References

- Elastic, [Ingest pipelines](https://www.elastic.co/guide/en/elasticsearch/reference/current/ingest.html) and [ECS reference](https://www.elastic.co/guide/en/ecs/current/index.html)
- Elastic, [ECS and OpenTelemetry FAQ](https://www.elastic.co/blog/ecs-elastic-common-schema-otel-opentelemetry-faq) (STANDARD, date not confirmed)
- Elastic, [Integrations roundup Q1 2026](https://www.elastic.co/security-labs/elastic-security-integrations-roundup-q1-2026) -- OCSF ingest-and-map (VENDOR-CLAIM, 2026-04-04)
- Elastic, [Amazon Security Lake integration](https://www.elastic.co/docs/reference/integrations/amazon_security_lake) -- OCSF Parquet; docs cite OCSF v1.0.0
- Elastic Security Labs, [Advancing LLM security with standardized fields](https://www.elastic.co/security-labs/elastic-advances-llm-security) -- proposed ECS GenAI fields (VENDOR-CLAIM, 2024-05-06)
- Elastic Security Labs, [Coding-agent audit with Cursor hooks](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks) (VENDOR-CLAIM, 2026-08-11)
- Elastic Security Labs, [AI security detection rules for coding agents and MCP](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) (VENDOR-CLAIM, 2026-11-23)
- OpenTelemetry, [GenAI agent spans](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) (STANDARD, Development status)
- [OCSF schema](https://schema.ocsf.io/)
- Intezer, [Detection engineering in the AI era](https://intezer.com/blog/detection-engineering-in-ai-era) (VENDOR-CLAIM, 2026-07-09)

## Changelog

- 2026-12-30: Updated for the 2027 maturity model. Retitled from "AI-Driven Log Source Onboarding & Parser Generation". Now owns parser-side field-population drift moved from former UC-04 (rule-side drift went to UC-01). Narrowed the worked example to Elastic ingest pipelines and ECS; removed Splunk, Sentinel, and Chronicle parser targets and the pre-ingest cost section (now in Pillar 1 and Cost Models, after former UC-29 was folded there). Added ECS and OCSF ingest-and-map and ECS-to-OTel convergence, a 2027 priority-sources table with AI telemetry as new onboarding targets, mapping tests with over-match traps, drift-with-rule-impact output, and a privacy note for prompt-content logs. Removed named pipeline-vendor and EDR products.
