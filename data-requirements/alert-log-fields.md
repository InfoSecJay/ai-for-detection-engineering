# Alert Log Fields

Reference for SIEM detection alert schemas. Every major SIEM stores alerts in a structured, documented format. Understanding these schemas is a prerequisite for any AI-assisted analysis -- the fields already exist, parsed and normalized by the SIEM. AI consumes them; it does not create them.

Elastic Security and the Elastic Common Schema (ECS) are the reference throughout this repository; a short mapping to other platforms is at the end. The EDR is generic: any EDR whose process, file, network, and DNS events are mapped to ECS fills the same fields. Last refreshed 2026-12-30.

## What an Alert Record Contains

Every SIEM alert record has two layers:

1. **Alert metadata** -- fields the SIEM adds when a rule fires: rule ID, rule name, severity, risk score, MITRE ATT&CK mapping, timestamp, workflow status.
2. **Source event fields** -- the original event data that triggered the rule, parsed into the platform's normalized schema plus any vendor-specific fields that survived ingestion.

In 2027 a third layer matters for AI use cases: **enrichment and disposition fields** -- entity risk and asset criticality joined at detection time, and the record of who (a human or a triage agent) closed the alert and why. Field availability depends on the SIEM and the pipeline doing their jobs -- not on any AI processing.

---

## Elastic Security

### Alert Index

```
.internal.alerts-security.alerts-default-*
```

Query it through the `.alerts-security.alerts-default` alias. Higher-order rules (correlation over alerts) read from this index; see the [correlation catalog](../correlation-rules/correlation-rule-catalog.md).

### Alert Metadata Fields

| Field | Description |
|---|---|
| `kibana.alert.rule.name` | Detection rule name |
| `kibana.alert.rule.uuid` | Rule object identifier in this Kibana space |
| `kibana.alert.rule.rule_id` | Stable rule identifier that survives export and import; key correlation and tuning on this, not on the name |
| `kibana.alert.severity` | Rule severity: low, medium, high, critical |
| `kibana.alert.risk_score` | Numeric risk score (0-100) |
| `kibana.alert.rule.threat.*` | MITRE ATT&CK mapping (tactic, technique, subtechnique IDs and names) |
| `kibana.alert.rule.tags` | Rule tags, including MITRE and provenance tags |
| `kibana.alert.rule.type` | Rule type: query, eql, esql, threshold, machine_learning, new_terms, etc. |
| `kibana.alert.rule.description` | Rule description text |
| `kibana.alert.building_block_type` | Set to `default` for building block alerts, which feed correlation and risk but are hidden from the default alert view |
| `kibana.alert.original_time` | Timestamp of the source event (as opposed to alert creation) |
| `@timestamp` | Alert creation timestamp; the gap to `kibana.alert.original_time` is the event-to-alert latency |
| `kibana.alert.workflow_status` | Alert status: open, acknowledged, closed |
| `kibana.alert.workflow_reason` | Closing reason, where the version supports it (verify against your release) |
| `kibana.alert.workflow_user` | User that last changed the workflow status (verify against your release). Population varies with version and API-key use, so the correlation catalog identifies agent closures by the `ai-triage` workflow tag instead |

Two cross-cutting rules for AI-era use:

- **Match technique IDs, not tactic display names.** ATT&CK v19 split Defense Evasion into Stealth and Defense Impairment, so logic keyed on tactic names breaks on re-tagging. Use `kibana.alert.rule.threat.technique.id` or rule tags.
- **Alerts closed by a triage agent still count.** Correlation, risk accumulation, and portfolio metrics must not filter to `workflow_status == "open"` only; an agent may close an alert in seconds that a correlation rule still needs to see.

### Entity Enrichment Fields

Joined at detection time by Elastic entity analytics (for example, entity risk scoring and asset criticality; field availability depends on version and configuration):

| Field | Description |
|---|---|
| `host.risk.calculated_level`, `host.risk.calculated_score_norm` | Host risk level and normalized score |
| `user.risk.calculated_level`, `user.risk.calculated_score_norm` | User risk level and normalized score |
| `host.asset.criticality`, `user.asset.criticality` | Asset criticality assigned by the organization |

Elastic 9.4 moved risk scoring from name-based to ID-based on the entity store, without migrating history, so stable entity IDs (`host.id`, `user.id`, `entity.id`) matter more than names (VENDOR-CLAIM, docs, 9.4 era, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)).

### ECS-Normalized Source Fields

These fields follow the [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html) and appear in alert documents when the triggering event contained the relevant data.

| Field | Description | Example |
|---|---|---|
| `host.name`, `host.id` | Hostname and stable host ID of the source system | `WS-FINANCE-04` |
| `host.os.name` | Operating system name | `Windows 11` |
| `user.name`, `user.id` | Username and stable user ID | `jsmith` |
| `user.domain` | User domain | `CORP` |
| `process.name` | Process name | `powershell.exe` |
| `process.command_line` | Full command line | `powershell.exe -enc SQBFAFgA...` |
| `process.args` | Command line split into tokens; prefer it for exact flag matching over substring matches on `process.command_line` | `["powershell.exe", "-enc", "SQBFAFgA..."]` |
| `process.pid`, `process.entity_id` | Process ID and unique process identifier | `4528` |
| `process.parent.name` | Parent process name | `cmd.exe` |
| `process.parent.command_line` | Parent command line | `cmd.exe /c start powershell` |
| `process.parent.executable` | Parent executable path | `C:\Windows\System32\cmd.exe` |
| `source.ip` | Source IP address | `10.1.5.22` |
| `destination.ip` | Destination IP address | `203.0.113.50` |
| `destination.port` | Destination port | `443` |
| `dns.question.name` | Queried domain | `example.org` |
| `file.path` | File path | `C:\Users\jsmith\AppData\Local\Temp\payload.exe` |
| `file.hash.sha256` | File SHA-256 hash | `a1b2c3d4...` |
| `cloud.account.id`, `cloud.provider` | Cloud account and provider | `123456789012`, `aws` |
| `user_agent.original` | User-Agent string (untrusted input; can carry prompt-injection text) | `aws-cli/2.x` |
| `event.action` | Action taken | `connection_attempted` |
| `event.category` | Event category | `process`, `network`, `authentication` |
| `event.outcome` | Event outcome | `success`, `failure` |

Full process ancestry (more than one parent level) is not in ECS by default. Agent-descendant detection and many agentic-session correlations need it; either the EDR provides an ancestry field, or the pipeline derives it from `process.entity_id` and `process.parent.entity_id`.

### Vendor-Specific Fields

When data sources are ingested via integrations, vendor-specific fields are preserved under their namespace:

| Namespace | Source | Example Fields |
|---|---|---|
| `aws.cloudtrail.*` | AWS CloudTrail | `aws.cloudtrail.user_identity.type`, `aws.cloudtrail.request_parameters` |
| `okta.*` | Okta Identity | `okta.actor.display_name`, `okta.outcome.reason` |
| `azure.*` | Microsoft Azure / Entra | `azure.signinlogs.properties.conditional_access_status` |
| `panw.*` | Palo Alto Networks firewall | `panw.panos.action`, `panw.panos.rule_name` |
| EDR integration namespace | The EDR | Vendor detection name, prevention disposition, process ancestry -- map what rules need into ECS so content stays EDR-agnostic |

---

## AI-Era Fields: Dispositions, Agent Provenance, and Agent Telemetry

The use cases in this repository need fields that no platform guarantees out of the box. Names below marked *proposed* are custom fields; put them under your organization's custom namespace or `labels.*` and document them in your field dictionary.

### Disposition and triage provenance (UC-03, UC-11, UC-20)

| Field | Status | Description |
|---|---|---|
| `kibana.alert.workflow_status`, `kibana.alert.workflow_reason` | Elastic native (reason: verify version) | Status and closing reason |
| `triage.actor_type` | *proposed* | `human` or `agent` -- who set the disposition |
| `triage.actor_id` | *proposed* | Analyst ID or the agent's own identity (never a shared account) |
| `triage.reason_code` | *proposed* | Controlled vocabulary: true positive, benign true positive, false positive by cause (rule logic, known-good software, coding agent, test activity) |
| `triage.confidence`, `triage.evidence_refs` | *proposed* | Agent confidence and the IDs of the queries or tool calls behind the verdict |
| `triage.human_override` | *proposed* | Whether a human reversed an agent disposition; the main input to [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) |

Without `triage.actor_type`, agent dispositions become indistinguishable ground truth and closed-loop tuning ([UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)) learns from its own mistakes.

### Agent-descendant and coding-agent telemetry (UC-25, Tier 8)

| Field | Status | Description |
|---|---|---|
| `process.parent.*`, ancestry | ECS / EDR | Identify processes whose ancestry includes an AI coding agent or MCP server; Elastic ships a building block rule "GenAI or MCP Server Child Process Execution" for this ([Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection), 2026-08-07) |
| `agent_descendant` | *proposed* | Boolean set by the pipeline or a building block when ancestry includes a sanctioned or unsanctioned agent; used to tune known-good signatures, never to auto-close risky outcomes |
| Hook records: shell command, MCP tool call, file read or edit, sub-agent and session events | Vendor or custom | Elastic's coding-agent hooks pattern writes JSONL of actions without prompts or content (VENDOR-CLAIM, 2026-08-11, [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)); privacy design in [privacy-and-data-handling.md](../docs/privacy-and-data-handling.md) |
| `gen_ai.*` | ECS proposal, aligned to OpenTelemetry GenAI | Model, token counts, guardrail and prompt-injection scores, refusals for AI-platform and gateway logs (STANDARD / VENDOR-CLAIM, 2024-05-06, [Elastic](https://www.elastic.co/security-labs/elastic-advances-llm-security)); verify names against current ECS |
| OpenTelemetry GenAI agent spans (`invoke_agent`, `execute_tool`, MCP client and server spans) | Development status | Usable as an export format; do not make detection logic depend on the attribute names yet ([OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)) |
| Agent identity: `canonical_user_id`, `identity_class: agent`, `agent_owner`, `agent_tool_allowlist` | Repo schema | Owned by [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) |

AI-provider audit logs differ widely in what they contain: Elastic notes that one major provider's audit logs carry admin and account activity but not prompt content, while another cloud AI service's invocation logs are the most complete (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)). Inventory what each source actually gives you before writing content against it.

---

## Mapping to Other Platforms

The concepts are portable; only names change. Use this table when porting logic or reading a vendor's documentation.

| Concept | Elastic (ECS / alerts index) | Splunk ES (CIM / notable) | Microsoft Sentinel (ASIM / SecurityAlert) |
|---|---|---|---|
| Rule name | `kibana.alert.rule.name` | `search_name`, `rule_name` | `AlertName` |
| Severity | `kibana.alert.severity` | `severity`, `urgency` | `AlertSeverity` |
| ATT&CK technique | `kibana.alert.rule.threat.technique.id` | `annotations.mitre_attack` / content tags | `Techniques` |
| Workflow status | `kibana.alert.workflow_status` | `status`, `owner` | `Status` (incident level) |
| Host | `host.name`, `host.id` | `dest` | Host entity / `DvcHostname` |
| User | `user.name`, `user.id` | `user` | Account entity / `ActorUsername` |
| Process | `process.name`, `process.command_line` | `process_name`, `process` | `TargetProcessName`, `TargetProcessCommandLine` |
| Network | `source.ip`, `destination.ip`, `destination.port` | `src_ip`, `dest_ip`, `dest_port` | `SrcIpAddr`, `DstIpAddr`, `DstPortNumber` |

References: [Splunk CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Overview), [Microsoft ASIM](https://learn.microsoft.com/en-us/azure/sentinel/normalization). Field availability on those platforms depends on add-ons and parsers in the same way ECS fields depend on integrations.

---

## Key Takeaway

These field schemas are what any AI-based analysis operates on. The fields are already structured, normalized, and queryable. When building AI-assisted triage or investigation workflows, the starting point is always: what fields does this alert already contain, which of them are stable IDs rather than display names, which carry untrusted content, and who -- human or agent -- set the disposition?
