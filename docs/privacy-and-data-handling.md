# Privacy and Data Handling

When alert payloads, log lines, and rule contents leave your environment to reach a hosted LLM API, you have made a data-egress decision -- whether or not you've documented it. This guide covers what to consider, what to redact, when to self-host inference, and how to collect AI-agent telemetry without collecting everyone's prompts. Scoped to detection engineering -- broader enterprise AI governance is the CISO/Privacy team's domain.

Last refreshed 2026-12-30: re-keyed to the 20 use cases of the [2027 maturity model](../maturity-model/README.md); adds the self-hosted incident-response model lesson and the privacy design of coding-agent and AI-platform telemetry.

---

## What Actually Leaves Your Environment

Per use case, here is what enters the LLM context (and therefore is processed by the model provider, unless you self-host). Most teams underestimate this list.

| Use Case | Data Sent to the Model | Sensitivity |
|---|---|---|
| [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) Detection Portfolio Health and Drift | Rule names, descriptions, aggregated and time-bucketed metrics, drift statistics, top-N entity names (truncated or hashed if configured) | Medium -- rule content reveals detection strategy; entity names may include staff |
| [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) Disposition-Driven Rule Tuning | Rule content, disposition reason codes, entity concentration (usernames, hostnames, IPs, command lines), proposed exclusion logic | High -- direct PII and infrastructure detail |
| [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) Detection Coverage Confidence | Rule metadata, scores, technique and Detection Strategy mappings, data-source inventory | Low-Medium -- the inventory reveals security posture |
| [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) AI Triage and Investigation | **Full alert payload** including raw event fields, enrichment, identity context, entity profile; in investigation mode, iterative tool results (SIEM queries, EDR results, identity records) | **Critical** -- broadest exposure of any use case |
| [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) Correlated Incident and Agentic Session Reconstruction | Multiple alert payloads per cluster, often hundreds per host for agentic sessions | **Critical** |
| [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) Investigation Guide Generation | Rule content + sample telemetry for context | Medium |
| [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) Detection Review Gate | Rule content, metadata, provenance record | Medium |
| [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) Grounded Detection Authoring | CTI or technique description, your rule corpus and public corpus results for context, field schema | Medium -- your corpus reveals coverage and gaps |
| [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) SOC Agent Oversight and Autonomy Calibration | Sampled agent verdicts, trajectories, human overrides; may include reviewer names | Medium-High -- staff identifiers in override records |
| [UC-22](../use-cases/strategic/22-detection-program-health-reporting.md) Detection Program Maturity Assessment and Reporting | Aggregated metrics and self-assessment scores | Low |
| [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) AI Agent, MCP, and Coding-Agent Activity Detection | Agent process trees, tool-call records, MCP server inventory for disambiguation | High -- developer command lines and file paths; secrets risk |
| [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) Continuous Detection Validation | Rule content, schema, emulation results from a non-production environment | Low-Medium |
| [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) Log Source Onboarding and Field Drift | Sample raw log lines from new sources | High -- raw samples are unredacted by definition; sample from test data where possible |
| [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) Compliance Detection Mapping | Control text, rule metadata | Low |
| [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) Identity and Non-Human Identity Resolution | Pairs of identity records (names, emails, account attributes, owners) | High -- direct PII |
| [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md) Threat-Informed Detection Backlog | CTI report text + your coverage metadata | Medium -- CTI may itself be licensed |
| [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) ATT&CK Detection Strategy Re-mapping | Rule content + public ATT&CK data | Low |
| [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) Exposure-Window Compensating Detection | Advisory text, patch diffs, affected-asset list and exposure context | High -- the exposed-asset list is a target list |
| [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) Reversibility-Gated Response Recommendation | Correlated incident, asset criticality, identity context, available response actions | **Critical** |
| [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) LLM-in-the-Rule | Pre-aggregated, redacted residual groups (for example, normalized destination plus redacted command lines per host) | High -- runs continuously inside the rule engine; redaction must happen before the model call |

**Rule of thumb**: any use case touching alert payloads or raw logs (UC-11, UC-12, UC-25, UC-27, UC-38, UC-39) is your highest-risk egress. Use cases working only on metadata and aggregates (UC-06, UC-22, UC-28, UC-36) are lowest-risk.

---

## Categories of Sensitive Content in Alert Payloads

What is actually inside the things you're sending out? In a typical enterprise alert, expect:

- **Identity**: usernames, email addresses, employee IDs, manager chains, group memberships
- **Endpoint context**: hostnames, OS versions, installed software, file paths revealing user profile names
- **Network**: internal IP addresses (revealing topology), internal hostnames, cloud account IDs, region/zone
- **Process detail**: command lines (often containing credentials, tokens, or sensitive paths), parent processes, working directories
- **Authentication artifacts**: session IDs, MFA factor types, login locations, device fingerprints
- **Business context**: from CMDB enrichment -- application owners, business unit, project codes, criticality
- **AI-agent content**: prompts, tool arguments, file contents read by a coding agent, model responses -- when agent or AI-platform content logging is enabled
- **Sometimes secrets**: command lines invoking `--password`, environment variables echoed in process trees, API keys in URL parameters, connection strings, AI provider API keys in agent configuration files

The last category is the worst. A misconfigured application that logs credentials gets those credentials sent to your model provider every time UC-11 triages an alert from that source. AI API keys deserve the same treatment as any production credential: attackers steal them for LLMjacking (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).

Alert content is also **untrusted input**. A log field can carry instructions aimed at the model reading it; prompt injection through a User-Agent field steering a SOC agent has been shown in research (OBSERVED in research, 2026, [NDSS WOSOC](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf)). Privacy controls and injection controls overlap -- allow-listing fields reduces both -- but they are not the same control; see [Adversarial AI Considerations](../concepts/adversarial-ai-considerations.md).

---

## Redaction Patterns

Five redaction strategies, ordered by complexity:

### 1. Field allow-list (simplest, recommended baseline)

For each use case, define the explicit set of fields that may be sent. Drop everything else. Default-deny.

Example for UC-11, using Elastic alert and ECS field names:
```yaml
fields_allowed_uc11:
  - "@timestamp"
  - "event.action"
  - "event.outcome"
  - "kibana.alert.rule.name"
  - "kibana.alert.rule.description"
  - "kibana.alert.severity"
  - "kibana.alert.rule.threat.technique.id"   # technique IDs, not tactic display names
  - "kibana.alert.workflow_status"
  - "host.name"
  - "host.asset.criticality"
  - "user.name"
  - "process.name"
  - "process.parent.name"
  - "process.command_line"  # with secret-pattern redaction (see #3)
  - "source.ip"
  - "destination.ip"
```

Anything outside this list never reaches the model. New fields require a review. Agent tools that run queries should be held to the same list: an investigation agent that can run an arbitrary query can fetch any field, so restrict the tool's returned fields, not just the initial prompt.

### 2. Hash or tokenize identifiers (preserves correlation, removes content)

Replace usernames, hostnames, IPs with deterministic hashes. The model can still reason about "the same user appears in two alerts" without ever seeing the actual username.

```
Before: user.name = "jsmith"
After:  user.name_hash = "u_7c4f3a91"
```

Trade-off: the model cannot use semantic features of the username (for example, recognizing service-account naming conventions). For UC-03 and UC-33 this matters; for UC-01 and UC-06 it does not.

### 3. Pattern-based secret redaction (essential for command lines)

Run command lines, environment variables, URLs, and file paths through a redaction pass before sending. Replace matches:

| Pattern | Replacement |
|---|---|
| `--password\s+\S+` | `--password [REDACTED]` |
| `aws_secret_access_key=\S+` | `aws_secret_access_key=[REDACTED]` |
| `Bearer\s+[A-Za-z0-9-_=]{20,}` | `Bearer [REDACTED]` |
| Connection strings with `pwd=` or `password=` | replaced with `[REDACTED]` |
| AI provider API key formats in config files and environment variables | replaced with `[REDACTED]` |
| Credentials in URLs | URL credentials stripped |

Tools: `detect-secrets`, `gitleaks` patterns adapted to log content, or your DLP product's regex set. Test the patterns against a fixture of tricky inputs, including near-misses, before trusting them. For UC-39, Elastic's public LLM-in-the-rule examples redact command-line secrets inside the query before the model call (OBSERVED, public rule corpus snapshot 2026-12-30, `elastic/detection-rules`); copy the ordering, not just the regex.

### 4. Differential summarization (advanced)

Pre-summarize sensitive sections deterministically before sending. Instead of sending the full process command line, send `"PowerShell command, 412 chars, contains -EncodedCommand flag, 2 base64-decoded URLs reference {domain1, domain2}"`. The model gets the relevant signal without the raw content.

Trade-off: information loss. Suitable for high-volume use cases where the model needs the gist, not the detail.

### 5. Local pre-processing with self-hosted inference (most thorough)

Run a local model to extract or classify the sensitive parts. Send only the extracted features to the hosted frontier model. This combines self-hosted privacy with hosted-frontier capability.

Trade-off: complexity. Worth it for regulated environments and high-volume Tier-1 alert processing (UC-11, UC-39).

---

## Vendor / Region Considerations

When evaluating a model provider for SOC use:

| Question | Why it matters |
|---|---|
| Does the vendor train on customer inputs by default? | Enterprise tiers commonly say no -- but verify in the contract, not the marketing page |
| What is the data retention policy? | 30 days is common for abuse monitoring; ensure this matches your retention policy and incident-response needs |
| Where is inference physically performed? | Region matters for data-residency regulations (GDPR and other national and state privacy law) |
| Is there a zero-data-retention option? | Available from major vendors at enterprise tier; required for some compliance regimes |
| Is the vendor SOC 2 / ISO 27001 / FedRAMP or equivalent attested as appropriate to your regulatory regime? | Required for many enterprise procurement processes |
| Subprocessor list and notification policy? | Model providers use cloud subprocessors; ensure these are also approved |
| Logging on the vendor side -- is your prompt content visible to their staff? | Some vendors offer customer-managed encryption keys; many do not |
| Will the model analyze malicious content? | Provider safety filters may refuse malware, exploit, or forensic payloads -- exactly the content incident response needs (see next section) |
| What is the breach notification SLA? | Typical: 72 hours; ensure it matches your regulatory requirements |

Negotiate. Default vendor terms are written for marketing departments, not SOCs handling sensitive operational telemetry.

---

## Self-Hosted Model for Incident Response

During the July 2026 breach of Hugging Face's dataset-processing pipeline by an autonomous AI agent, the hosted frontier APIs the responders tried to use blocked analysis of the forensic payloads through their guardrails; Elastic's analysis draws the lesson that incident responders should have a self-hosted analysis model available (OBSERVED, relayed by Elastic from the Hugging Face and OpenAI disclosures, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). The primary disclosures were not independently reviewed for this repository.

Two lessons for data handling:

1. **Refusal is an availability risk.** The content incident response must analyze -- malware, exploit code, attacker scripts, stolen-credential dumps -- is exactly what provider safety layers are built to refuse. A hosted-only design fails at the moment it is most needed.
2. **IR content is also the most sensitive content.** Live attacker tooling, exfiltrated data samples, and credential material should not leave the environment during an active incident anyway.

Recommendation, matching Tier 3-4 of the maturity model: keep a self-hosted model (open-weight, on existing GPU capacity or a reserved instance that can be started on demand) with its own runbook, test it quarterly on a sample of real malicious artifacts, and document in the IR plan when responders switch to it. Capability will be below the frontier; availability and confidentiality are the point. Cost framing is in [cost-models.md](cost-models.md).

---

## AI-Agent and Coding-Agent Telemetry Without Prompt Content

Detecting misuse of AI agents ([UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md), Tier 8 correlation) requires telemetry from developer workstations and AI platforms. That telemetry can easily become a record of everything every developer typed into a model. Design it so it does not.

**Coding-agent hooks: actions, not prompts.** Elastic's internal deployment uses a coding-agent hooks script that writes JSONL records for shell commands, MCP tool calls, file reads and edits, sub-agent and session events -- explicitly with no prompts or content -- shipped to the SIEM by the endpoint agent's file input (VENDOR-CLAIM, 2026-08-11, [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)). The same post notes the design limits: the sensor fails open, admin users can tamper with it (so a host that goes silent is itself a signal), personal logins are not covered, and field-level security is recommended on the resulting index. Adopt the pattern:

- Collect **what the agent did** (command, tool name, target path, MCP server, session ID, exit status), not **what the user asked**.
- Still apply secret-pattern redaction to command lines and tool arguments; agents run commands that contain tokens.
- Restrict the index with field-level and document-level security (for example, in Elastic, a role that hides command arguments from general analysts and exposes them to the agent-security owner).
- Treat sensor silence as an alert, not a gap.
- Pair it with process telemetry from the EDR, which shows agent-spawned processes without any content collection.

**AI-platform audit logs: know what you are and are not getting.** Elastic's 2026 GenAI rule set notes that one major provider's audit logs cover admin and account activity but not prompt content, so content-level rules do not apply there; another platform's invocation logs are the most complete; and content-inspecting rules require prompt logging to be enabled at the provider (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)). Enabling prompt logging is a privacy decision, not a detection toggle:

- Start with audit-level logs (who created which key, which MCP server or connector was added, usage volume). They cover most of the agent-plane detections at low privacy cost.
- Turn on prompt and response logging only for scoped, documented purposes (for example, a sanctioned customer-facing agent, or a time-boxed investigation), with privacy review, a retention limit, and restricted access.
- Never route prompt logs into the general SIEM index alongside ordinary telemetry.

**AI gateway logs** (one wide event per model call: user, app, model, tokens, latency, policy verdict) are the best shadow-AI signal and can be collected without content (PRACTITIONER-OPINION / VENDOR, 2026, [Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/splunking-llm-gateways.html)). Prefer metadata mode by default.

Telemetry standards are still moving: the OpenTelemetry GenAI and agent span conventions are in Development status with no stabilization timeline (STANDARD, in development, [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)). Field mappings are in [Alert Log Fields](../data-requirements/alert-log-fields.md) and [Domain Entity Mapping](../data-requirements/domain-entity-mapping.md).

---

## When to Self-Host Inference

Default to hosted inference for most use cases. Move to self-hosted when one or more of these is true:

1. **Regulatory requirement** -- your data classification or regulatory regime forbids egress. Air-gapped or sovereign-cloud requirements.
2. **Cost crossover** -- sustained spend exceeds the breakeven for dedicated GPU infrastructure. See [cost-models.md](cost-models.md). Approximate threshold: $8K-$15K/month of API spend (planning estimate).
3. **Latency requirement** -- UC-11 or UC-39 at very high volumes hits hosted-API rate limits or latency floors.
4. **Operational sensitivity** -- your detection logic or incident telemetry is itself an operational secret you don't want a vendor to log even temporarily.
5. **Incident response resilience** -- see the section above; this one applies even when the other four do not.

What "self-hosted" means in 2027:
- **Open-weight models**: adequate for metadata-heavy and classification work (UC-01, UC-03, UC-06, UC-15, UC-18, UC-39 residual verdicts) and for IR analysis where availability matters more than peak quality; weaker than frontier models for UC-19 authoring and UC-11 investigation mode
- **Provider models in your cloud tenancy**: some providers and cloud platforms offer in-region or in-VPC deployment with provisioned throughput
- **Hybrid**: self-hosted for volume and sensitivity (UC-11 small-tier verdicts, UC-39); hosted frontier for hard cases (UC-11 investigation escalations, UC-19 authoring, UC-38)

---

## Per-Use-Case Recommended Posture

| Use Case | Recommended Posture | Reason |
|---|---|---|
| UC-01, UC-06, UC-22, UC-28, UC-36 | Hosted API, field allow-list, no PII redaction needed | Metadata-heavy, low entity exposure |
| UC-03, UC-20 | Hosted API, field allow-list + hash entities and reviewer names | Entities used but exact values not needed for narrative |
| UC-15, UC-18, UC-26 | Hosted API, rule content only; sample telemetry redacted | Rule files don't contain runtime PII |
| UC-19 | Hosted frontier (quality matters), rule + CTI + corpus input | Output reviewed before deployment |
| UC-11, UC-12 | Hosted with field allow-list + secret-pattern redaction + tool-level field restriction; consider self-hosted for high-volume verdicts | Highest-volume PII exposure |
| UC-25, UC-27 | Hosted with secret-pattern redaction on command lines and samples; prefer test data for UC-27 samples | Developer and raw-log content |
| UC-33 | Hosted with minimum identity attributes per pair; privileged links adjudicated by humans | Direct PII |
| UC-35 | Hosted with vendor allow-list on CTI sources | Some CTI is licensed and cannot be redistributed |
| UC-37 | Hosted with asset identifiers tokenized; exposure list never sent in full | The exposed-asset list is a target list |
| UC-38 | Hosted frontier or self-hosted large model; full audit of inputs and recommendation | Highest consequence; inputs must be replayable |
| UC-39 | Self-hosted or hosted small tier; redaction and aggregation inside the query before the model call; logged verdicts | Continuous, high-volume, inside the detection path |
| Incident response analysis | Self-hosted model available on demand | Hosted refusal and sensitivity of IR content |

---

## Documentation You Need

For each use case in production, maintain a one-page **Data Handling Record** containing:

- Use case ID and owner
- Data categories sent to the model
- Field allow-list (and, for agents, the fields each tool may return)
- Redaction transforms applied
- Vendor + region + retention policy, or "self-hosted"
- Whether any prompt or response content is logged, where, for how long, and who can read it
- Legal basis for processing (relevant for GDPR and other privacy regimes)
- Date of last review

This is not a paperwork exercise. When the privacy team or auditor asks "what does our SOC send to model providers?" -- and they will -- you need an answer in writing. See [governance-mapping.md](governance-mapping.md) for how this fits into broader frameworks.

---

## Common Mistakes

1. **Sending the full alert document because it was easy** -- most fields are unread by the prompt. Allow-list what you actually use.
2. **Forgetting that command lines contain secrets** -- every command line containing `--password`, a connection string, or a base64 token leaves your environment unredacted by default.
3. **Treating CTI as non-sensitive** -- vendor TI is usually licensed; redistributing report content via a model may violate license terms. Read the TOS.
4. **Logging prompts and responses to a non-restricted log store** -- your prompt logs contain everything you sent to the model. Apply the same access controls as you would to the source data.
5. **Assuming "enterprise tier = compliant"** -- verify the specific provisions for your regulatory regime. Defaults vary.
6. **Skipping the redaction step in pilot, then forgetting to add it for production** -- pilot data is often the same data as production data. Redact from day one.
7. **Allow-listing the prompt but not the agent's tools** -- an investigation agent with an unrestricted query tool can pull any field into its context.
8. **Turning on AI-platform prompt logging to get more detections** -- most agent-plane detections need audit and action logs, not content. Enable content logging only with a scoped purpose and privacy review.
9. **Having no self-hosted fallback for incident response** -- the hosted model may refuse the payload you most need analyzed.
