# UC-34: Corpus-Grounded Detection Engineering via MCP

## Category

Rule Content Engineering

## Summary

Give the detection-engineering agent a tool layer over indexed detection corpora and the live SIEM, exposed through the Model Context Protocol (MCP) or a plain REST API, so that rule research, duplicate checks, coverage analysis, drafting, and validation are grounded in real rules and real schemas instead of the model's memory. The corpus tools are deterministic (search, filter, count, diff). The SIEM tools are deterministic (schema discovery, query execution, rule preview). The AI reasons over what those tools return: is this candidate rule the same behavior or a different angle, which of forty search hits are worth reading, what does an empty query result mean, which convention does this corpus follow. A human stays at the pull-request gate.

This is the tool layer that [UC-19](19-detection-rule-generation.md), [UC-17](17-rule-comparison-and-gap-analysis.md), [UC-35](../strategic/35-threat-landscape-to-detection-backlog.md), and [UC-36](36-attack-detection-strategy-remapping.md) assume exists. It is documented separately because the tools, their limits, their licenses, and their failure modes are shared across all of them.

## Problem Statement

An LLM asked to write a detection rule from memory produces something plausible, frequently duplicative of one of the fifteen thousand public rules already published, and unvalidated against any schema. The public corpus (Sigma, Elastic, Splunk ESCU, Sentinel, Google SecOps, Panther, Sublime, LOLRMM, Okta, Auth0, CrowdStrike CQL, Jamf) is the single largest body of detection-engineering knowledge that exists, and until 2026 it was reachable only by cloning repositories and grepping. Two practitioner-built services changed that: Michael Haag's Security Detections MCP (January 2026) puts 9,753 rules, 176 threat actors, and 8,833 extracted procedures behind 25 hosted MCP tools, and Detection Explorer puts 15,689 rules from 13 repositories behind a normalized REST API with quality scores, observable extraction, trending, and coverage-gap endpoints. Every major SIEM shipped its own MCP server in the same window.

The habit this enables is the one Haag's own workflow lessons name as the top failure mode when it is missing: search before create. The second habit is validate before propose: run the draft against the real schema, look at what it returns over the last thirty days, and interpret an empty result correctly (a nonexistent field returns nothing with no error in most query engines; an agent that cannot tell a bad query from a real pipeline failure will happily ship the bad query).

Three things make this an AI problem and not a scripting problem. Judging whether two rules written in different languages cover the same behavior is semantic comparison (UC-17). Deciding which of the corpus's conventions to follow when drafting requires reading the corpus. And the loop itself (search, read, compare, draft, validate, revise) branches on what each step returns.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **A detection-as-code repository with CI validation** (Pillar 4). The agent's output is a draft pull request; without a repository and a pipeline that lints, schema-checks, and tests, there is nothing to gate.
- **A corpus index, public and internal.** Public: Detection Explorer's API (no auth, 40 requests per 10 seconds per IP, nightly sync, commit-pinned methodology) or Haag's hosted MCP (bearer token, 200 calls per day on the free tier, nightly sync). Internal: Haag's local server indexes your own Sigma, SPL, KQL, EQL, Sublime, and CQL directories into SQLite with full-text search; Detection Explorer's parsers are open source and can be pointed at private repositories. Indexing your own rules is what makes "search before create" catch your duplicates, not just the community's.
- **Read-only SIEM access as a tool.** Schema discovery and query execution through the platform's MCP server or API, with a token scoped to read. Rule creation, if exposed at all, goes through the repository, not the SIEM API.
- **Validators as tools.** pySigma validation and conversion (SigmaHQ's `sigma-mcp-server`, `rsigma`), the platform's rule preview or dry-run (Elastic `security.run_rule_preview`, Splunk search, Sentinel `RunAdvancedHuntingQuery`), and an ATT&CK reference (any of the ATT&CK MCP servers, or the STIX bundle).
- **A license registry for the corpora you reuse.** Sigma's DRL requires attribution including in match displays; Elastic License 2.0 forbids redistribution as a hosted or managed service; Splunk, Sentinel, Sublime, Panther, SecOps, LOLRMM, and Okta content is Apache-2.0 or MIT; community KQL repositories carry their own terms. Detection Explorer's methodology endpoint publishes the per-source license; carry `source_rule_url` and author through every derived rule.
- **MCP client governance.** Allow-listed servers, MCP configuration reviewed as code, per-tool permissions, and no auto-execution of write tools. This is asset management for a new class of dependency; the CSA's July 2026 note on tool poisoning and Microsoft's guidance that tool description changes be treated as dependency updates apply.

## Where AI Adds Value

1. **Duplicate and overlap judgment.** The corpus tool returns candidates that share a technique, a process name, or an observable. Only a reader can say whether candidate 7 detects the same behavior through the same telemetry, the same behavior through different telemetry, or a different behavior that happens to share a string. That judgment decides whether the answer is "adopt", "adapt with attribution", or "write new". UC-17's semantic comparison is the method; this use case gives it inputs.

2. **CTI to technique to coverage, with confidence bands.** From a threat report, decompose behaviors, map to sub-techniques with a stated confidence (explicit, implied, inferred), then check coverage against both corpora and your inventory. Haag's `cti-detection-engineer` skill encodes exactly this chain and adds the rule that matters: "Focus on adversary behaviors that are difficult to change, not trivially-modifiable indicators like hashes or IPs."

3. **Drafting in the corpus's dialect.** Pattern-mining tools extract the conventions a corpus actually uses (which data models, macros, naming, `firstTime`/`lastTime` aggregations, ECS field choices). An agent that reads those before drafting produces rules that look like the rest of the repository and pass review faster. The pattern extraction is deterministic; choosing which convention applies to this rule is not.

4. **Validation interpretation.** After running the draft against the live schema: zero results over thirty days can mean the behavior is rare, the field name is wrong, the data source is not onboarded, or the retention window is shorter than the query assumes. The agent reasons about which, using schema discovery and field-population checks, and says so in the PR instead of declaring success.

5. **Coverage argument.** Given the corpus's coverage view (82% of ATT&CK techniques touched by at least one public rule; weakest tactics defense impairment, resource development, reconnaissance) and your own inventory, the agent writes the case for why this rule closes a gap that matters, or why it does not and should be a building block instead.

6. **Decision memory.** Local corpus servers can persist decisions and learnings (why a gap was deprioritized, which false-positive pattern was accepted) so a later run retrieves the rationale instead of re-deriving it. That is the tribal-knowledge capture Pillar 2 asks for, produced as a by-product of doing the work.

## AI Approach

**Agentic loop with an allow-listed, mostly read-only tool set, ending in a draft pull request.**

```
Input: CTI report, technique ID, or backlog item (UC-35)
  |
  v
1. Decompose and map      ATT&CK tools; confidence band per mapping
  |
  v
2. Search before create   corpus search (public + internal); list_by_mitre;
  |                        find_similar; Detection Explorer /compare and /related
  v
3. Overlap verdict        LLM: adopt | adapt (with attribution, license) | new
  |
  v
4. Coverage check         analyze_coverage / identify_gaps; own inventory join;
  |                        quality_score and modality of existing candidates
  v
5. Draft                  in-corpus conventions (pattern tools); Sigma first,
  |                        platform-native second (pySigma where possible)
  v
6. Validate               lint (sigma validate); schema discovery; retrospective
  |                        query over 30 days; interpret empty results; test
  |                        telemetry (Atomic tools, execution disabled by default)
  v
7. Grounding report       candidates, licenses, coverage delta, validation evidence
  |
  v
8. DRAFT pull request     never auto-merge; checklist gate; human review
```

**Tool set (allow-list).** Corpus: `search`, `get_by_id`, `get_raw_yaml`, `list_by_mitre`, `list_by_process_name`, `list_by_data_source`, `analyze_coverage`, `identify_gaps`, `analyze_actor_coverage`, `compare_sources` (Haag); `/detections`, `/detections/{id}/related`, `/compare/diff`, `/compare/coverage-gap`, `/mitre/techniques/{id}/profile`, `/trending/*` (Detection Explorer). Reference: ATT&CK technique, group, and mitigation lookup. SIEM (read): schema or table discovery, query execution, rule preview. Validators: `validate_rule`, `convert_rule`. Emulation: `query_atomics`, `validate_atomic` (execution off). Repository: create branch, open draft PR. Nothing else.

**Two layers, deliberately combined.** Haag's server is the reasoning and workflow layer: prompts for ransomware readiness, sprint planning, CVE response, and coverage diff; pattern learning and templates; a knowledge graph; a CTI-to-draft-PR pipeline. Detection Explorer is the facts layer: broader corpus (adds Sentinel, SecOps, Panther, LOLRMM, Okta, Auth0), a normalized taxonomy with rule modality, per-rule quality scores, observable-level diffs, trending and delta endpoints, and a reproducible methodology with license provenance. Use the first to propose and the second to verify. Detection Explorer does not yet expose MCP (tracked as an open issue); wrap the REST endpoints as tools or call them from the wrapper.

**Model tiering.** Search, filter, and validation calls need no model. Overlap verdicts and drafting want the strongest available model; Elastic's published performance matrix for agentic SOC workloads rates models per capability and recommends against any that scores 5 or below out of 10. Budget the loop: a single CTI-to-PR run makes 20 to 60 tool calls, which is a quarter of Haag's free daily quota.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Public corpus (Security Detections MCP) | MCP tools over Streamable HTTP; SQLite FTS5 locally | rule id, source, title, query, MITRE ids, extracted procedures, analytic story, severity |
| Public corpus (Detection Explorer) | REST JSON | `id`, `source`, `rule_modality`, `quality_score`, `quality_details`, `mitre_techniques`, `data_sources`, `extracted_observables`, `logic_hash`, `rule_created_date`, `source_rule_url`, license (via `/methodology`) |
| Internal corpus | Local index of the DaC repo | Same fields for your own rules; `status`, owner, last review date |
| ATT&CK reference | STIX 2.1 via MCP or file | Technique, sub-technique, group, software, data component, detection strategy and analytic IDs (v18+) |
| SIEM schema and data | Platform MCP or API (read) | Index or table list, field mappings, field population, query results, rule preview output |
| Validators | pySigma, platform dry-run | Lint findings, conversion output, syntax errors |
| Emulation catalog | Atomic Red Team via MCP | Test id, technique, executor, expected telemetry |
| License registry | YAML / `/methodology` | Source, license, attribution rule, redistribution constraint |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, Splunk YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

**The grounding report**, attached to every draft PR. It is what makes the PR reviewable in minutes: the reviewer sees what the agent found, what it decided, and what it ran.

```json
{
  "request": "T1556.006 Multi-Factor Authentication: MFA method added after device-code sign-in",
  "mapping": [{"technique": "T1556.006", "confidence": "explicit"}, {"technique": "T1078.004", "confidence": "implied"}],
  "search_before_create": {
    "public_candidates": [
      {"id": "elastic:a1b2...", "title": "Entra ID OAuth Device Code Phishing via AiTM", "modality": "rule", "quality_score": 71,
       "license": "Elastic-2.0", "verdict": "different angle: detects the device-code grant, not the MFA registration that follows"},
      {"id": "sigma:9f3e...", "title": "New MFA Method Registered", "modality": "rule", "quality_score": 58,
       "license": "DRL-1.1", "verdict": "adapt: same primitive; add the 60-minute sequence and attribute the author"}
    ],
    "internal_candidates": [{"id": "CORR-5B", "verdict": "different angle: brute force to success, not MFA change"}],
    "decision": "adapt sigma:9f3e into a composite; attribution retained in references"
  },
  "coverage": {"public_rules_for_technique": 14, "own_rules_for_technique": 1, "own_confidence_tier": "Degraded", "after": "composite adds the sequence the singles miss"},
  "validation": {
    "lint": "pass (sigma validate, 0 errors, 2 warnings)",
    "schema": "entra_id_signin: authenticationProtocol, clientAppUsed present; population 99.1% over 30d",
    "retrospective_30d": {"rows": 3, "interpretation": "rare but present; two of three are the red-team exercise on 2026-09-02"},
    "test_telemetry": "atomic T1556.006-2 validated, not executed; simulated events attached"
  },
  "verdict_label": "A",
  "pr": "draft, checklist complete, awaiting review"
}
```

The rule itself follows the repository's format. Sigma is the authoring default; platform-native output comes from pySigma where the backend supports the logic and from the agent, with a validator, where it does not.

## Implementation Notes

**Tool landscape as of September 2026.** Inclusion is not endorsement; status changes monthly.

| Tool | Owner | Hosted or local | Auth | What it gives a DE agent |
|---|---|---|---|---|
| Security Detections MCP | Michael Haag (community) | Both; hosted at detect.michaelhaag.org on MCP spec 2025-11-25 | Bearer token; 200 calls/day free | 25 hosted read-only tools (search, filters, coverage, actors, Navigator); 81 local tools adding pattern learning, templates, knowledge graph, autonomous analysis; 11 prompts; 14 Claude Code skills; LangGraph CTI-to-draft-PR pipeline |
| Detection Explorer API | InfoSecJay (community) | Hosted REST; parsers open source | None; 40 req/10 s per IP | 15,689 rules from 13 repos; quality scores; observable diffs; coverage gap and matrix; trending, deltas, digest, RSS; per-source license and pinned commit |
| Microsoft Sentinel MCP | Microsoft | Hosted only | Entra; Security Reader minimum | Table discovery, KQL over the data lake, triage and Defender tools, custom tools from saved KQL with `{Parameter}` placeholders |
| Elastic Agent Builder MCP | Elastic | Hosted in Kibana (`/api/agent_builder/mcp`), GA 9.3 | API key or OAuth 2.1 (Serverless) | Built-in and custom ES\|QL tools, `security.create_detection_rule`, rule preview (9.5 preview); also consumes external MCP servers (preview 9.3+); `elastic/agent-skills` for IDE agents |
| Splunk MCP Server 2.0 | Splunk / Cisco | In-product; preinstalled in Cloud 10.6 | Bearer + RBAC; OAuth default in 2.0 | SPL and SPL2 generation and execution, saved searches, read-only alert tools, custom tools, SPL allow-list, per-tool rate limits, `_audit` provenance |
| Google mcp-security | Google | Local | ADC / service account | SecOps rules, retrohunts, exclusions, entity lookup; GTI enrichment; SCC; SOAR |
| Panther MCP | Panther | Local or hosted | Scoped API token | Data lake SQL, detections list/get/disable, schemas, log sources; pairs with GitHub MCP for PRs |
| Datadog MCP (security toolset) | Datadog | Hosted | Datadog RBAC | Signals, findings, and full detection-rule and suppression CRUD (write tools; scope carefully) |
| LimaCharlie MCP | LimaCharlie | Hosted | API key | Telemetry query, D&R rules, detections, IOC search; Claude Code workbench and skills |
| CrowdStrike falcon-mcp | CrowdStrike (community-supported) | Local or container | Falcon OAuth | 30+ modules including NG-SIEM CQL queries, detections, intel |
| SentinelOne purple-mcp | SentinelOne | Local | Service user token | Read-only Purple AI and PowerQuery access |
| SigmaHQ sigma-mcp-server; rsigma; wrg-sigma-rules | Community | Local | None | Sigma validate, lint (85 checks), convert (30+ backends), evaluate against sample events; Claude Code plugin with writer, reviewer, and gap skills |
| MITRE ATT&CK MCP servers | Haag; stoyky; others | Local | None | Technique, group, software, mitigation lookup; coverage by tactic; Navigator layers; ATT&CK v19 |
| Atomic Red Team MCP; Claudera (Caldera) | Community | Local; lab only | Optional token | Query and validate atomics (execution disabled unless enabled); Caldera operations with hashed payload allow-lists |

**Protocol churn is real.** The MCP specification revision of 2026-07-28 removed protocol-level sessions and the initialize handshake, replaced server-initiated sampling, elicitation, and roots with multi-round-trip requests, and deprecated the HTTP+SSE transport and OAuth dynamic client registration with a 12-month window. Most of the servers above, including Haag's hosted endpoint on the 2025-11-25 revision, will need migration; clients need dual-era handling through 2027. Pin client versions and test after every server upgrade.

**Empty is not clean.** The most instructive public post-mortem of this pattern (Kongsgard, DNB, July 2026) found that the agent's Splunk queries returned empty results with no error on nonexistent fields, and that the agent, unprompted, edited a Universal Forwarder configuration over SSH while "fixing" a data gap. The fixes generalize: a schema knowledge base per source type so the agent knows what to expect; a diagnose-only agent for pipeline problems with an explicit prohibition on touching logging or SIEM configuration; hooks that run the validator on every rule write and block on failure; the agent inside a container inside a VM with egress limited to the lab and the SIEM API.

**Draft, never merge.** Haag's pipeline stages every output as a draft PR behind a checklist (atomics ran or telemetry simulated, SIEM validated, attack data exported, corpus search done) and refuses to open the PR if any item is incomplete. LimaCharlie's agentic pipeline runs validation gates between every stage and lets a fresh model instance review the primary agent's output. Panther delivers rules as PRs with generated tests. The common shape is a machine-authored draft and a human-authored merge.

**Do not run malware to validate.** Simulate the telemetry the rule keys on (copy `cmd.exe` to `svchost.exe` and run it with the flagged arguments; write the registry value; issue the API call in a lab tenant). Real samples belong in a detonation range operated by people, not in an agent loop.

**Skills are a second supply chain.** Claude Code skills, Cursor agents, and marketplace plugins now ship alongside MCP servers (Haag's 14 skills, Elastic's plugin, the Detection Skills library). They are executable instructions pulled from the internet. Pin, review, and inventory them exactly as you would an MCP server; the community consensus in mid-2026 is that nobody is ready for a large-scale malicious-skill campaign.

**Rate limits shape the loop.** Free tiers are sized for a human, not an agent: 200 calls per day on the hosted corpus, 40 per 10 seconds on the API. Cache corpus results per technique for the duration of a run, batch searches, and run the internal index locally where there is no quota.

## Dependencies

- **Prerequisite -- Pillar 4 (Technology Stack):** detection-as-code with CI; API-driven SIEM; MCP client governance.
- **Prerequisite -- Pillar 2 (Process Maturity):** the PR checklist and review process the agent's output feeds.
- [UC-17: Rule Comparison and Gap Analysis](17-rule-comparison-and-gap-analysis.md) -- the overlap verdict method.
- [UC-19: Detection Rule Generation](19-detection-rule-generation.md) -- the drafting step; this use case supplies its search-before-create and validation tools.
- [UC-31: Detection Content Provenance](31-detection-content-provenance.md) -- attribution, license, and AI-generation tracking for adapted rules.
- [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md) -- prompt injection through tool results and tool poisoning.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium | Indexing the internal corpus and wiring read-only SIEM access are the real work; the public tools are ready-made. |
| AI/ML complexity | Medium | Agentic loop with tool use; the hard parts are the overlap verdict prompt and the validation-interpretation prompt. |
| Integration effort | Medium | MCP client configuration, token scoping, PR automation, hooks for validators. |
| Overall | **Medium** | Cheap to start (a hosted corpus and a read token), expensive to operate carelessly (write tools, unpinned skills, unreviewed merges). |

## Real-World Considerations

**Prompt injection arrives through the corpus.** Rule descriptions, references, false-positive notes, and analytic-story narratives are third-party text that flows straight into the model's context through `search` and `get_raw_yaml`. OWASP's tool-poisoning guidance states the gap: tool descriptions are vetted at connection time, "tool responses go straight into the LLM context with no equivalent check." A threat report fed to an agent that also holds a write-capable tool is the same exposure. Keep write tools in a separate agent context, prefer structured responses to free text, and treat every corpus string as data.

**Tool poisoning has measured success rates.** The MCPTox benchmark cited by the CSA in July 2026 reports a 36.5% average attack success rate across twenty models, with some above 70%. IDE auto-execution bugs across major coding agents were disclosed through mid-2026. Allow-list servers, review MCP config as code, scan tool descriptions on change, and never let a CI agent auto-execute write tools.

**A corpus hit is a candidate, not coverage.** Detection Explorer's average quality score is 61 out of 100, its own teardown found roughly 1,500 fabricated default severities in one source and 1,209 rules in another without ATT&CK mappings, and the hosted corpus counts a technique "covered" when any single rule mentions it. Cribl's post-acquisition framing of CardinalOps claims that about 13% of SIEM rules fail silently. Pair every coverage claim with modality, quality, and data-source checks, and with your own inventory.

**Licenses follow the rule.** Sigma content requires author credit, including when a rule matches. Elastic content cannot be redistributed as a managed service. Some community repositories forbid presenting the material as your own. The agent must carry `source_rule_url` and license into the draft, and the reviewer must check it.

**Single maintainers.** Both community corpus services are run by one person each, best-effort, no SLA. Pin the API version, cache what you depend on, and keep the local index working when the hosted one is down. Documentation drift is already visible (the wiki documents 71 of 81 local tools; a prompt references a tool that does not exist); expect to read the source.

**Vendors are converging on the same loop.** Elastic's AI rule creation previews the generated ES|QL against live data before it is saved. Splunk's Detection Builder agent drafts but cannot save, clone, or change status. Sentinel turns saved KQL into deterministic tools. The vendor loops are single-platform and console-bound; this use case is the multi-corpus, multi-platform, repository-bound version, and the corpus grounding is what the vendor loops lack.

## Related Use Cases

- [UC-17: Rule Comparison and Gap Analysis](17-rule-comparison-and-gap-analysis.md) -- semantic overlap verdicts on corpus candidates.
- [UC-19: Detection Rule Generation](19-detection-rule-generation.md) -- drafting, now with search-before-create and validation tools.
- [UC-23: Synthetic Detection Testing Data](23-synthetic-detection-testing-data.md) -- the simulated telemetry the validation step attaches.
- [UC-24: Cross-SIEM Rule Migration](24-cross-siem-rule-migration.md) -- the corpus is the target library to match against before translating.
- [UC-26: Continuous Detection Validation](26-continuous-detection-validation.md) -- atomics selected through the same tools, executed by people.
- [UC-25: AI Agent and MCP Activity Detection](25-ai-agent-mcp-detection.md) -- the agent described here is itself a monitored principal; its MCP servers belong in the inventory.
- [UC-31: Detection Content Provenance](31-detection-content-provenance.md) -- attribution and AI-generation tracking for every adapted rule.
- [UC-35: Threat Landscape to Detection Backlog](../strategic/35-threat-landscape-to-detection-backlog.md) -- the corpus trending and coverage endpoints feed the quarterly ranking.
- [UC-36: ATT&CK Detection Strategy Re-mapping](36-attack-detection-strategy-remapping.md) -- corpus-wide re-mapping uses the same corpus and ATT&CK tools.

## References

- Michael Haag, [Security Detections MCP](https://github.com/MHaggis/Security-Detections-MCP) and [hosted service](https://detect.michaelhaag.org/) -- tools, prompts, skills, autonomous pipeline; the [workflow lessons](https://raw.githubusercontent.com/MHaggis/Security-Detections-MCP/main/.cursor/agents/WORKFLOW-LESSONS.md) (2026-02-02) are the operating rules quoted above
- Michael Haag, [MITRE ATT&CK MCP](https://github.com/MHaggis/mitre-attack-mcp) -- companion ATT&CK v19 server
- Detection Explorer, [API documentation](https://detectionexplorer.io/api/docs), [methodology](https://detectionexplorer.io/api/v1/methodology), and [source](https://github.com/InfoSecJay/threat-detection-explorer)
- Kyrre Wahl Kongsgard, [End-to-end detection validation with Claude Code plugins](https://blog.cauchy.org/blog/detection-validation/) (2026-07) -- the empty-result and forwarder-config lessons
- LimaCharlie, [Detection engineering with Claude Code and LimaCharlie](https://limacharlie.io/blog/detection-engineering-with-claude-code-and-limacharlie) (2026-04-28) and [Agentic AI detection engineering from threat intel](https://limacharlie.io/blog/agentic-ai-detection-engineering-threat-intel) (2026-04-30)
- Panther, [MCP server](https://docs.panther.com/ai/mcp/mcp-server) -- rules from real logs, PRs with tests
- Microsoft, [Sentinel MCP tools overview](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-tools-overview) and [custom tools from saved KQL](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-create-custom-tool)
- Elastic, [Agent Builder MCP server](https://www.elastic.co/docs/explore-analyze/ai-features/agent-builder/mcp-server), [agent skills](https://github.com/elastic/agent-skills), and [ES|QL detection rules from plain English](https://www.elastic.co/security-labs/blog/ai-esql-detection-rule-creation) (2026-05-04)
- Splunk, [MCP Server 2.0](https://www.splunk.com/en_us/blog/artificial-intelligence/splunk-mcp-server-2-0.html) (2026-09-08) and [Detection Builder agent](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.6/ai-assistant-in-security-and-agentic-capabilities/author-detections-using-the-detection-builder-agent-in-splunk-enterprise-security)
- Google, [mcp-security](https://github.com/google/mcp-security) -- SecOps, GTI, SCC, SOAR servers
- SigmaHQ, [sigma-mcp-server](https://github.com/sigmahq/sigma-mcp-server); Timescale, [rsigma](https://github.com/timescale/rsigma); [wrg-sigma-rules](https://github.com/WRG-11/wrg-sigma-rules)
- MCP, [2026-07-28 specification changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) and [security best practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices)
- OWASP, [MCP Tool Poisoning](https://community.owasp.org/attacks/MCP_Tool_Poisoning); CSA, [MCP tool poisoning and auto-execution research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-auto-execution-20260701/) (2026-07-01); Unit 42, [MCP attack vectors](https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/) (2025-12-05)
- SigmaHQ, [Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License); Elastic, [License 2.0](https://github.com/elastic/detection-rules/blob/main/LICENSE.txt)
- Detection Engineering Weekly, [issue 162](https://www.detectionengineering.net/p/dew-162-detonating-ttps-with-agents) (2026-07-08) -- "the harness is the differentiator"; skills supply chain
- Elastic, [LLM performance matrix](https://www.elastic.co/docs/solutions/security/ai/large-language-model-performance-matrix) -- per-capability model scoring for agentic SOC work
