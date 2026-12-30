# UC-15: Investigation Guide Generation

## Category

Rule Content Engineering

## Summary

Uses an LLM to draft the investigation guide for every detection rule by reasoning from the rule's logic, data sources, and ATT&CK context. In 2027 the guide has two readers: the analyst and the triage agent. For the agent it is the single most valuable piece of per-rule context, so the guide is written as a contract -- threat model, true-positive criteria, benign criteria, the evidence that settles the question, and the class of response action that is allowed -- not as a click path. In the Elastic reference stack the output lands in the rule's `note` field and is versioned with the rule.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- Managing and maintaining rulesets (every rule carries documentation: purpose, investigation steps, FP analysis, related rules) |
| AI delegation ceiling (2027) | A2 Propose -- AI drafts the guide, a detection engineer approves it in the rule PR. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | On a golden set of reviewed guides: zero references to fields absent from the schema, every step cites a rule element, and a measured triage-agent accuracy gain with the guide versus without it ([validation harness](../../concepts/validation-harness.md)) |
| Demotion trigger | A production guide is found citing a nonexistent field or a stale detection condition; or a guide's stored rule-logic hash no longer matches the rule. Either drops the rule set back to human-written guides until the batch is re-reviewed |
| Commodity check | Vendor prebuilt rules ship with guides, and platform assistants explain alerts on demand. What remains to build: guides for custom and correlation rules, environment-specific benign criteria, and the agent-facing contract fields below |

## Problem Statement

Rule sets run to hundreds or thousands of rules, and each one should have a guide that tells the responder what to verify first, how to separate a true positive from benign activity, what evidence to collect, and when to escalate. In practice most custom rules ship with no guide, a boilerplate paragraph, or a description that drifted from the logic months ago. Writing one by hand takes a detection engineer who understands the rule and the data source 30-60 minutes; for 500 rules that is a multi-month project that loses to new content every quarter.

Templates do not solve it. A guide for LSASS memory dumping needs different steps from one for a cloud IAM policy change or anomalous DNS. The steps depend on what the rule actually matches, which fields it reads, what the surrounding attack chain looks like, and what benign activity trips it.

Two things raised the stakes for 2027:

- **Triage agents read the guide.** Elastic's internal SOC reported triage accuracy moving from 60% to 92% once the agent received the rule's investigation guide and 30 days of closure reasons as context (VENDOR-CLAIM, single organization, 2026-08-25, [Elastic Security Labs](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents)). Jack Naglieri argued the same month that guides consumed by agents should state the threat model and judgment criteria rather than click paths, so an agent can improve the detection instead of only closing the alert (PRACTITIONER-OPINION, 2026-05-12, [Detection at Scale](https://www.detectionatscale.com/p/ep-77-how-ai-is-reinventing-the-soc)). An agent reasoning over an unguided rule produces confident nonsense; that is the Tier 1 failure mode in the [maturity model](../../maturity-model/README.md).
- **Alerts arrive in bursts from agentic operators, and benign coding agents trip the same rules.** Elastic recorded peaks of 33 alerts per minute on one host from suspected agentic sessions (OBSERVED, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)), while Sophos X-Ops found legitimate coding agents generating credential-access blocking hits (56.2% of blocking hits in a June 2026 window) (OBSERVED, vendor telemetry, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). A guide has to tell the responder how to recognize both.

Parsing rule metadata is deterministic. Reasoning from rule logic to "what would make this real, what would make it benign, and what settles it" is where the LLM adds value.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Rule metadata extraction**: name, description, severity, ATT&CK tags, index patterns, and query are parsed from the rule format (Elastic TOML, Sigma YAML) with a parser, not a model.
- **ATT&CK mapping on every rule**: missing tags are a metadata problem; fix them first ([UC-36](36-attack-detection-strategy-remapping.md) maps to ATT&CK v18 Detection Strategies and Analytics).
- **Rules in version control** with CI, so guides can be regenerated when the logic changes and stored next to the rule ([Pillar 2](../../prerequisites/02-process-maturity.md)).
- **A field inventory of the SIEM**: the list of fields actually populated per index, used to reject guides that cite fields that do not exist. For example, in Elastic, the field capabilities API plus a field-population check over the last 30 days ([UC-27](27-log-source-onboarding.md) owns population drift).
- **A documented guide standard**: the section structure your team and your triage agent expect. The LLM fills the standard; it does not invent one.
- **A response action catalog classified by reversibility** (for example: isolate a workstation = reversible, pre-authorized; disable a privileged account = needs approval). The guide references actions from the catalog; it does not create them ([UC-38](../ai-assisted-triage/38-reversibility-gated-response.md), [Pillar 2](../../prerequisites/02-process-maturity.md)).
- **Closure reasons captured as structured dispositions**, so known benign patterns can be injected as context instead of guessed ([UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md)).

## Where AI Adds Value

1. **Contextual triage steps.** From `process.parent.name == "winword.exe" and process.name == "powershell.exe"`, the model infers the analyst should decode any encoded command, check whether the document came from email or a browser download, and check whether the user's role routinely runs macros. A template cannot make that inference across a thousand different rules.
2. **True-positive and benign criteria.** The model reasons about likely benign sources from the logic: a `schtasks.exe /create` rule has different benign patterns (software deployment, IT automation) from a `vssadmin delete shadows` rule (backup software). It writes them as testable criteria, not "legitimate admin activity".
3. **Settling evidence.** It names the specific artifacts that decide the case -- process tree, dump file writes, outbound connections, authentications in the window -- and expresses them as pivot queries against the reference schema.
4. **Response class.** It maps the rule's threat to entries in the response catalog and states which are pre-authorized and reversible and which need human approval. Roth's framing is the reason: the cost of being wrong is asymmetric, so the guide must say which actions are safe to automate (PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)).
5. **Burst and agent context.** For endpoint and cloud rules it adds escalation hypotheses for agentic-operator tempo and a benign-coding-agent section (see Outputs). These are stated as hypotheses, not tuned thresholds.
6. **Consistency with per-rule specificity.** Across hundreds of rules the model keeps one structure while tailoring content to each rule's logic.

## AI Approach

**Schema-constrained LLM generation with few-shot examples, run in CI.**

1. Parse the rule deterministically (detection-rules TOML loader, pySigma).
2. Build the prompt: rule metadata and query; ATT&CK technique text; the index field inventory; the response action catalog; benign patterns from the last 30 days of closure reasons for this rule (if any); 3-5 exemplar guides covering endpoint process, network, cloud API, identity, and correlation rules.
3. Generate a fixed JSON structure (sections below), then render it to Markdown for the Elastic `note` field.
4. Post-process: reject any field not in the inventory, any response action not in the catalog, any step that does not cite a rule element; flag for human review.
5. Store the rule-logic hash, model identifier, and prompt version with the guide so drift and provenance are checkable ([UC-18](18-rule-quality-assessment.md) consumes the provenance field).

**Treat rule text and closure notes as untrusted input.** Descriptions, references, and free-text closure notes can carry injected instructions; log-field prompt injection against SOC agents has been demonstrated in research (OBSERVED in research, 2026, [NDSS WOSOC](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf)). The generator has no tools and no write access; its output goes through the PR like any other change ([Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)).

**Why few-shot, not fine-tuning.** The task is structured generation. Few-shot examples set format, tone, and depth; fine-tuning only pays off with hundreds of gold guides and a cost problem.

This is an evolution of the [sigma-llm-doc](https://github.com/InfoSecJay/sigma-llm-doc) approach, extended with structured output, field grounding, and the agent contract. A runnable example lives in [examples/uc-15-investigation-guides/](../../examples/uc-15-investigation-guides/).

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Detection rule | Elastic TOML (reference), Sigma YAML | `name`, `description`, `severity`, `risk_score`, `threat`, `index`, `query`, `type`, existing `note` |
| ATT&CK context | STIX 2.1 bundle | Technique description, Detection Strategy and Analytic (v18+), procedure examples |
| Field inventory | JSON from the SIEM field capabilities API | Field names and population rate per index pattern |
| Response action catalog | YAML | Action ID, reversibility class, approval requirement, asset-criticality limits |
| Closure history (optional) | Structured dispositions | Disposition, reason code, benign pattern, last 30 days |
| Exemplar guides | Markdown or JSON | 3-5 reviewed guides across rule types |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for field references.

### Outputs

A guide per rule, rendered into the Elastic rule `note` field using the section headings of Elastic's prebuilt rules (triage and analysis, possible investigation steps, false positive analysis, response and remediation; see [elastic/detection-rules](https://github.com/elastic/detection-rules)) plus the agent-contract sections. Example for a generic-EDR rule detecting LSASS memory dumping through `comsvcs.dll` (a procedure Elastic observed in agentic sessions, 2026-12-11, link above):

````markdown
## Triage and analysis

### Investigating LSASS Memory Dump via comsvcs.dll MiniDump

Threat model: an operator with local admin reads LSASS memory to harvest credentials,
usually as a step toward lateral movement. The rule matches rundll32.exe loading
comsvcs.dll with the MiniDump export against the LSASS process ID.

### True-positive criteria (any one is sufficient to escalate)
- A dump file is written by the rundll32.exe process (file.extension "dmp" or an
  unusual extension in a user-writable path) and later read, compressed, or sent off-host.
- The parent chain leads to a web server, database engine, remote management tool,
  or scripting host rather than an interactive admin session.
- Other credential-access alerts fired on the same host.id within 60 minutes.

### Benign criteria (all must hold to close as benign)
- Execution is tied to a documented crash-diagnostics procedure (change ticket or
  approved support tool) for this host.
- No dump file leaves the host and no new authentications from this host follow.
- Note: coding agents and AI assistants are NOT a benign criterion on their own. If the
  process ancestry contains an AI coding agent, keep the alert open and confirm what
  prompted the agent; never close because a trusted agent is in the tree.

### Possible investigation steps (ES|QL pivots, replace values from the alert)
1. Process tree around the alert:
   FROM logs-*
   | WHERE event.category == "process" AND host.id == "<host.id>"
       AND (process.entity_id == "<process.entity_id>"
            OR process.parent.entity_id == "<process.entity_id>"
            OR process.entity_id == "<process.parent.entity_id>")
   | KEEP @timestamp, process.name, process.command_line, process.parent.name, user.name
   | SORT @timestamp
2. Dump files written in a +/- 15 minute window:
   FROM logs-*
   | WHERE event.category == "file" AND host.id == "<host.id>"
       AND process.entity_id == "<process.entity_id>"
   | KEEP @timestamp, file.path, file.extension, event.action
3. Outbound connections from the host in the same window:
   FROM logs-*
   | WHERE event.category == "network" AND host.id == "<host.id>"
       AND @timestamp >= "<alert time - 15m>" AND @timestamp <= "<alert time + 15m>"
   | STATS connections = COUNT(*) BY destination.ip, destination.port, process.name
4. Other alerts on the host, any workflow status (agent-closed alerts still count):
   FROM .alerts-security.alerts-*
   | WHERE host.id == "<host.id>" AND @timestamp >= "<alert time - 60m>"
   | STATS alerts = COUNT(*), rules = COUNT_DISTINCT(kibana.alert.rule.uuid)

### Agentic-operator escalation hypotheses (not tuned thresholds)
- Ten or more distinct rules on this host within 10 minutes.
- Numbered intent identifiers (for example i39350_secrets) or echo banners such as
  ===END=== in paths, task names, or command lines on the host.
- Activity resumes after a multi-day gap from the same source or principal.
If any holds, escalate to the incident queue and link to the session reconstruction
workflow rather than triaging alerts one by one.

### False positive analysis
- Vendor crash-dump tooling that calls comsvcs.dll: identify by signed parent and fixed path.
- Benign coding agents that run credential-listing commands during development tasks:
  tune by known-good agent signature and command, never by excluding the parent process.

### Response and remediation
- Pre-authorized, reversible: isolate the workstation (not servers or domain controllers).
- Requires approval: reset credentials of accounts logged on to the host; disable any
  privileged account seen in the tree.
- Collect before containment: the dump file hash and path, full process tree, and
  network connections from step 3.
````

## Implementation Notes

- **Batch in CI, never inline.** Generate on rule change (PR trigger) and backfill nightly. Do not call the model during alert handling; the triage agent reads the stored guide.
- **Consistency at scale.** Use a rigid JSON schema rendered to Markdown, validate before accepting, keep the same exemplars in every prompt, and spot-check structure drift weekly.
- **Field grounding is the main defense against hallucination.** Cross-check every field and index against the inventory; unknown fields fail the PR check.
- **Regenerate on logic change.** Store the rule-logic hash with the guide; a mismatch marks the guide stale and opens a regeneration PR.
- **Write the agent sections as criteria.** "Benign if all of A, B, C hold" is testable by an agent; "check whether this is expected" is not.
- **Keep thresholds honest.** Escalation numbers in guides are hypotheses until the burst rules in the correlation catalog are validated locally ([correlation catalog](../../correlation-rules/correlation-rule-catalog.md)).
- **Iterate from the top.** Start with high-severity rules, have engineers correct the first 50 guides, and promote the best corrections to exemplars.

## Dependencies

- Parseable rule repository with CI ([Pillar 2](../../prerequisites/02-process-maturity.md)).
- Field inventory and population monitoring ([UC-27](27-log-source-onboarding.md)).
- Response action catalog classified by reversibility ([UC-38](../ai-assisted-triage/38-reversibility-gated-response.md)).
- [UC-18](18-rule-quality-assessment.md): fix rule quality before documenting flawed logic.
- LLM access with a data-handling policy that allows rule text to leave the environment, or a self-hosted model ([Privacy and Data Handling](../../docs/privacy-and-data-handling.md)).

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Low | Rule parsing, a field inventory export, and a response catalog file. |
| AI/ML complexity | Medium | Structured generation with few-shot examples; consistency and grounding are the hard parts. |
| Integration effort | Low | Writes to the rule `note` field through the normal PR path. |
| Overall | **Medium** | Simple to build; the work is exemplar curation, field grounding, and the review loop. |

## Real-World Considerations

- **Analyst and agent trust are earned on the first batch.** A guide that cites a field the SIEM does not have teaches analysts to ignore guides and teaches the agent to query nothing. Review the first batch heavily.
- **Environment knowledge has to be supplied.** The model does not know that a business unit runs a scheduled PowerShell job every Monday at 03:00. Inject benign patterns from closure history; that is the same context that produced the Elastic accuracy result above.
- **Measure both readers.** Track analyst usefulness (thumbs up/down per guide) and triage-agent accuracy with and without the guide on the golden set in [UC-11](../ai-assisted-triage/11-llm-triage-verdicts.md).
- **Cost is not the constraint.** The original estimate in this repo was roughly $0.01-0.05 per guide (estimate, 2025); 1,000 guides cost tens of dollars. Review time is the cost.
- **Do not let the guide authorize what policy does not.** The response section can only reference actions already in the catalog with their approval class. A guide that says "auto-isolate" for a domain controller is a defect.

## Related Use Cases

- [UC-11: AI Triage and Investigation](../ai-assisted-triage/11-llm-triage-verdicts.md) -- the primary consumer of the guide.
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) -- where the agentic-operator escalation path leads.
- [UC-18: Detection Review Gate for AI-Era Content](18-rule-quality-assessment.md) -- reviews the rule before the guide is written; tracks guide provenance.
- [UC-19: Grounded Detection Authoring](19-detection-rule-generation.md) -- new rules ship with a guide in the same PR.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](25-ai-agent-mcp-detection.md) -- the agent-spawned alert policy the benign section follows.
- [UC-38: Reversibility-Gated Response Recommendation](../ai-assisted-triage/38-reversibility-gated-response.md) -- the response catalog the guide references.
- [Entity Behavior Profile](../../concepts/entity-behavior-profile.md) -- the guide tells the agent which profile fields matter for this rule.

## References

- Elastic Security Labs, [How we took AI alert triage from 60% to 92% accuracy](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) (2026-08-25) -- guides plus closure reasons as agent context (VENDOR-CLAIM)
- Jack Naglieri, [Closing the Alert vs. Closing the Loop](https://www.detectionatscale.com/p/ep-77-how-ai-is-reinventing-the-soc) (2026-05-12) -- write criteria for agents (PRACTITIONER-OPINION)
- Elastic Security Labs, [Agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11) -- burst rates, intent identifiers, echo banners (OBSERVED)
- Sophos X-Ops, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (telemetry 2026-06) -- benign coding agents tripping adversary rules (OBSERVED)
- Elastic Security Labs, [Living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (2026-08-07) -- do not auto-close because a trusted agent is in the tree (OBSERVED)
- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12) (PRACTITIONER-OPINION)
- [elastic/detection-rules](https://github.com/elastic/detection-rules) -- rule TOML schema and investigation guide conventions
- [sigma-llm-doc](https://github.com/InfoSecJay/sigma-llm-doc) -- original project for LLM-generated Sigma documentation
- [pySigma](https://github.com/SigmaHQ/pySigma); [MITRE ATT&CK](https://attack.mitre.org/)

## Changelog

- 2026-12-30: Retitled. Restructured the output around the triage agent as primary reader (threat model, TP and benign criteria, settling evidence, response class tied to a reversibility catalog). Replaced the Sysmon-centric example with a generic-EDR, ECS, ES|QL example in the Elastic `note` format. Added agentic-operator escalation hypotheses, the benign coding-agent FP class, untrusted-input handling, Maturity Placement, and dated evidence. No use cases absorbed.
