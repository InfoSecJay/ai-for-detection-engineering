# UC-26: Continuous Detection Validation

## Category

Rule Content Engineering

## Summary

AI made rules cheap to write; it did not make them cheap to trust. This use case is the program's evidence that each rule fires on the behavior it claims, does not fire on the benign activity next to it, and keeps doing both after parsers, exceptions, and the EDR change. It combines four evidence layers in one pipeline: per-PR emulation with unique run markers, replay against historical production data, synthetic events for what cannot be emulated, and scheduled regression across the whole catalog. AI maps rules to tests from a pinned catalog, generates permutations and synthetic sequences, and diagnoses failures. Execution stays deterministic, isolated, and opt-in.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 2 -- Testing and validation (internal). Tier 3 -- Triaging false negatives and external validation (FN fixtures, purple-team results, scheduled regression) |
| AI delegation ceiling (2027) | A3 Act within guardrails for test execution in an isolated environment from a pinned catalog; A2 Propose for everything that changes a rule, a test catalog, or a pipeline. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | To A2: test-to-rule mapping covers 80% or more of the catalog; CI gate on every PR touching detections; run markers found in results. To A3: technique selection restricted to a pinned catalog, execution confined to an isolated environment, 60 days without an execution outside scope ([Roadmap](../../maturity-model/roadmap.md)) |
| Demotion trigger | Any execution outside the isolated environment; synthetic or emulated events confused with real attacks in production analytics; the gate repeatedly blocks legitimate changes; the validation agent edits pipeline or forwarder configuration |
| Commodity check | Breach and attack simulation platforms and vendor rule-test frameworks exist. Remaining to build: the mapping from your rules to a pinned catalog, run-marker plumbing into your SIEM, production-sourced benign sets, correlation-rule fixtures, and failure diagnosis tied to your change history |

## Problem Statement

A rule's existence is not evidence that it works. Rules fail because the data source is not ingested in that environment, a parser change dropped a field, an exception grew to swallow the detection, the EDR changed event shape, the rule fires with the wrong entities or severity, or a trivial variant bypasses it. Each failure is silent until an incident exposes it.

Three 2026 changes make this the bottleneck of an AI-era program:

- **Generation outran validation.** LLM-generated Sigma reached high syntax validity but low exclusion parity (reported 95.9% vs 8.9%) (OBSERVED research, 2025, [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). Every AI-authored rule from [UC-19](19-detection-rule-generation.md), every tuning change from [UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md), and every compensating detection from [UC-37](37-exposure-window-compensating-detection.md) needs a test before it ships.
- **Variants are cheap.** Agents rebuild payloads until they evade (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). Rules should be permutation-tested because LLMs make variants cheap (VENDOR-CLAIM, 2026-07-09, [Intezer](https://intezer.com/blog/detection-engineering-in-ai-era)).
- **The attacks that matter are correlations.** Agentic intrusions surface as many low and medium alerts across hosts, identities, and accounts, with multi-day gaps (OBSERVED, 2026-11-13 and 2026-12-11, see [Agentic Offense for Detection Engineers](../../concepts/agentic-offense-for-detection-engineers.md)). Per-rule emulation does not test whether the correlation layer groups them.

The deterministic part (executing a test, querying the SIEM, recording pass or fail) is orchestration. The AI-shaped parts are choosing which catalog test exercises a given rule, generating variants and synthetic sequences that a static library does not hold, and explaining why a rule failed in terms a detection engineer can act on.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Detection-as-code with CI.** Rules in version control, schema validation, and a query-parses check on every change ([Pillar 2](../../prerequisites/02-process-maturity.md)). Without this there is no PR to attach a test result to.
- **An isolated test environment** on the production telemetry path: hosts with the same EDR and policy, a lab identity tenant, a separate cloud account, the same ingest pipelines. No production data or credentials. Reset between runs.
- **A pinned test catalog.** A versioned fork of Atomic Red Team, Stratus Red Team, Caldera abilities, and your own emulation scripts. Nothing outside it runs.
- **Run-marker plumbing.** Every execution carries a unique run ID in a field the SIEM indexes (command line, file name, user agent, resource tag), and validation traffic is tagged at ingest so [UC-01](../alert-analysis/01-detection-performance-analytics.md) portfolio metrics can exclude it.
- **SIEM query access for the validator** with a read-only key.
- **A telemetry latency baseline** per data source (event to alert), so "no fire" is declared only after the right wait ([Pillar 1, section 1.2](../../prerequisites/01-data-foundations.md#12-time-event-time-ingest-time-and-the-latency-slo)).
- **A historical data window** in a replayable tier, for benign replay and audit-mode runs.
- **Rule metadata**: ATT&CK technique IDs, data sources, criticality, and rule type (query, EQL sequence, threshold, new terms, ML, ES|QL), because the rule type decides which evidence layer applies.

## Where AI Adds Value

### 1. Catalog-restricted test selection

For each rule changed in a PR, the AI reads the rule and proposes a test **from the pinned catalog only**, with a confidence band. It may not invent a test or pick from outside the catalog, and it returns nothing when it is unsure; "no mapping" becomes a coverage finding, not a guess. This is the published pattern: an LLM maps the changed rule to a technique from a pinned Stratus Red Team fork, Threatest executes in an isolated cloud account, a unique ID per run is searched for in SIEM results, and a bot posts pass or fail on the PR. Results are advisory; anomaly, new-value, and correlation rules are skipped; only PR-touched rules are tested (VENDOR-CLAIM, 2026-10-15, [1Password](https://1password.com/blog/ai-driven-adversary-emulation)). The same pattern appears in a SANS white paper pairing LLM logic conversion with Atomic Red Team simulation (VENDOR-CLAIM, 2025-11, [SANS](https://www.sans.org/white-papers/building-scalable-detection-code-pipelines-agentic-validation-refinement/)).

When the catalog is exposed to an agent as tools, execution stays behind an explicit opt-in: the Atomic Red Team MCP server exposes 1,500+ tests and requires `ART_EXECUTION_ENABLED=true` to run any of them (STANDARD/VENDOR, date not confirmed, [Zscaler](https://www.zscaler.com/blogs/cybersecurity-best-practices/ai-security-testing)). Leave it off in the authoring agent; enable it only in the isolated runner.

### 2. Permutation testing

For a rule that passes its canonical test, the AI proposes variants that probe the rule's scope: renamed binary, alternative tool for the same capability, argument reordering and casing, encoding, COM or API path instead of the CLI, a different parent. Each variant is labelled with the expected outcome (should fire, or known gap) and a one-line rationale. Variants that can be executed are added to the catalog after review; the rest become synthetic events (section 3). Focus on critical rules and rules keyed on a tool name, since those decay fastest.

### 3. Synthetic events for what cannot be emulated

Some behaviors cannot be run safely or cheaply: domain-controller credential theft, destructive actions, a 16-day multi-account cloud intrusion, a 33-alerts-per-minute host burst. The AI generates schema-compliant ECS events or alert sequences for them:

- **Logic and scope tests** for a single rule: positives across procedure variants, plus evasion variants labelled `expected_detection: false` so gaps are recorded.
- **Correlation sequences**: chronologically coherent events and alerts sharing entity values, for correlation tiers that per-PR emulation cannot reach. Include agentic-tempo shapes: bursts of 2-25 seconds, many identities from one source, millisecond-scale API calls, and a return after a multi-day gap (OBSERVED shapes, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex); 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). These feed the correlation golden set in the [Validation Harness](../../concepts/validation-harness.md#correlation-golden-set).

Synthetic data validates logic and field matching. It does not prove the environment produces those fields when the attack happens; only emulation does.

### 4. Failure diagnosis

When a mapped test does not produce the expected alert, the AI receives the execution log, the alerts that did fire around the run marker, the rule query, the rule's recent commits and exception changes, and field-population health for the data sources involved. It returns a structured diagnosis with cited evidence: data source not ingested, field missing or renamed (hand-off to [UC-27](27-log-source-onboarding.md)), exception now matches the test, logic broken by a recent change, or evasion. Diagnosis is read-only. Keep the agent diagnose-only for pipeline problems: fixing ingest or forwarder configuration is a change to production and belongs to a human-approved UC-27 change, not to the validation agent.

### 5. FN triage into fixtures (Tier 3)

Post-incident misses, purple-team findings, and external validation results are turned into test fixtures. The AI drafts the fixture (catalog test, variant, or synthetic sequence) and the expected outcome from the incident write-up; a detection engineer approves it. This is how false-negative triage closes the loop into content.

What AI does not do here: run anything outside the catalog, decide that a failing rule is acceptable, or generate the benign set (section below).

## The benign side

Synthetic false-positive events are the weakest evidence in this pipeline. A rule validated only against synthetic benign traffic has not earned its false-positive rate. In order of strength:

1. **Replay against historical production data in audit mode.** Run the candidate rule over the last 14-30 days and count what it would have alerted. Validate detections in audit mode against historical logs before relying on them (PRACTITIONER-OPINION, 2026-09-21, [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)).
2. **Production-sourced benign fixtures**: known-benign events captured from the environment, including **benign coding-agent activity**, because legitimate agents trip credential-access and execution rules (OBSERVED, vendor telemetry, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)); see [UC-25](25-ai-agent-mcp-detection.md).
3. **Synthetic benign events**, only to probe a specific over-match trap (substring on a process name, an unanchored path).

## AI Approach

| Stage | Who | Detail |
|---|---|---|
| Trigger | Deterministic | PR touching a rule, exception, or pipeline; nightly and weekly schedules |
| Test selection | LLM, constrained | Rule to catalog test, confidence band, abstain when unsure |
| Execution | Deterministic, A3 | Isolated runner, opt-in execution flag, unique run marker per run |
| Wait | Deterministic | Per-source latency window |
| Assertion | Deterministic | Run marker search; expected rule fired; entities and severity as expected; no unexpected rules fired |
| Benign replay | Deterministic | Candidate rule over historical data; alert count and top entities |
| Synthetic and permutation tests | LLM generates, deterministic validates | Schema validation of every generated event; injected into a staging data stream |
| Diagnosis | LLM | Structured, cited, read-only |
| Reporting | Deterministic, LLM narrative | PR comment, weekly portfolio view |

**Scheduled regression (Tier 3).** Per-PR testing only re-tests rules that changed. Parser upgrades, EDR updates, and exception growth break untouched rules, so run the full mapped catalog on a schedule, tiered by rule criticality (critical rules nightly, others weekly), because full runs queue at scale. Pick the order from `lookup-rule-validation` (transform [TF-18](../../transforms/tf-18-rule-validation.md)): the rules with the oldest last validation go first.

**Limits by rule type.** Query and EQL sequence rules suit per-PR emulation. Threshold, new-terms, ML anomaly, and correlation rules are hard to emulate: test them with synthetic sequences, replayed alert sequences, and the correlation golden set, and say so in the rule's test metadata.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Detection rules | Elastic TOML or Sigma YAML in the detection repo | Query, rule type, `threat` technique IDs, data sources, severity, criticality |
| Pinned test catalog | Atomic Red Team YAML, Stratus Red Team, Caldera abilities, custom scripts | Test ID, technique ID, platform, executor, cleanup |
| Test-to-rule mapping | YAML in the repo | `rule_id`, `test_id`, `confidence`, `verified_by`, `expected_outcome` |
| Alerts index | Elastic alert schema | `kibana.alert.rule.rule_id`, `host.id`, `user.name`, run-marker fields |
| Rule change history | Git log | Commits and exception changes per rule |
| Field-population health | Data quality monitors | Per-source, per-field non-null rate |
| Incident and purple-team findings | Case records, reports | Missed technique, procedure, timestamps |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema. See [data-requirements/](../../data-requirements/) for field references.

### Outputs

**Run-marker assertion**, for example in Elastic (ES|QL over the alerts index). The run marker is a full token embedded in the test's command line:

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 30 minutes
  AND process.command_line LIKE "*cdv-run-7f3c91*"
| STATS hits = COUNT(*), hosts = VALUES(host.name)
    BY kibana.alert.rule.rule_id, kibana.alert.rule.name
```

The expected rule absent from the result is a failing test; any other rule present is a scope finding to review.

**Benign replay** (audit mode) for a candidate rule, run before merge. Example: a candidate rule for an AI CLI started with a permission-bypass flag, matched as a full token after a space:

```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days
  AND event.type == "start"
  AND process.command_line RLIKE ".*[ ](--dangerously-skip-permissions|--yolo)([ ].*)?"
| STATS would_alert = COUNT(*), hosts = COUNT_DISTINCT(host.id),
        parents = VALUES(process.parent.name)
    BY user.name
| SORT would_alert DESC
| LIMIT 50
```

**PR comment** (advisory):

```text
Detection validation -- PR 412 -- rule 3b2f...e1 "AI CLI with permission-bypass flag"
Emulation : PASS  test cat-T1059-ai-cli-02, run cdv-run-7f3c91, alert in 41 s, entities host.id user.name
Variants  : 3 of 4 PASS; FAIL "flag passed via config file, not CLI" -> known gap, documented in rule
Replay    : 30 days, 112 would-alert events, 9 hosts, all interactive shells of sanctioned developers
            -> scope finding: rule should require a non-interactive parent (see UC-25)
Unexpected: none
Mapping   : confidence high (catalog test chosen by model, verified by reviewer on 2026-12-02)
```

**Per-rule validation record:**

```json
{
  "rule_id": "3b2f9c1e-0d4a-4b7e-8f21-6a5c9e0d71e1",
  "rule_type": "query",
  "last_validated": "2026-12-29T02:14:00Z",
  "evidence": {
    "emulation": {"test_id": "cat-T1059-ai-cli-02", "status": "pass", "time_to_alert_s": 41},
    "variants": {"run": 4, "pass": 3, "known_gaps": ["flag set in config file"]},
    "replay": {"days": 30, "would_alert": 112, "status": "scope_finding"},
    "synthetic": {"run": 6, "pass": 6}
  },
  "diagnosis": null,
  "open_work_orders": ["narrow to non-interactive parents"]
}
```

**Failure diagnosis** (example):

```json
{
  "rule_id": "a91d0c55-7e2b-4c3f-9b8a-1f6e2d4c8b90",
  "test_id": "cat-T1003.001-lsass-03",
  "status": "fail",
  "category": "field_missing",
  "evidence": [
    {"claim": "rule matches on process.command_line", "source": "rule_query"},
    {"claim": "process.command_line non-null rate for the EDR data stream fell from 99% to 0% on 2026-12-18", "source": "field_health"},
    {"claim": "EDR integration upgraded on 2026-12-18", "source": "change_log"}
  ],
  "work_order": {"owner": "UC-27 field drift", "action": "restore field mapping or update rule"}
}
```

Portfolio numbers in any dashboard built on these records are your own; this document publishes none.

## Implementation Notes

- **Isolation is non-negotiable.** Emulation runs real attacker behavior. A test that escapes the lab is a self-inflicted incident. Separate network, identities, cloud account, and EDR policy; reset between runs.
- **Simulate the telemetry, do not run malware.** Copy the binary, write the registry key, issue the API call in a lab tenant. Live samples are not needed to prove a rule fires.
- **Pin and review the catalog.** Catalog changes are code changes with review. The model chooses from the catalog; it never edits it.
- **Use obviously synthetic entities** in generated events (`WS-TEST-42`, `test_user@corp.example`) and write them to a dedicated staging data stream so they cannot be mistaken for real events.
- **Validate generated events deterministically.** Every field must exist in the target ECS version; event codes and parent-child relationships must be plausible; timestamps must respect causality.
- **Verify PoCs before using them as positives.** After one 2026 disclosure GTIG saw hundreds of non-functional LLM-generated PoCs (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). A rule validated against a fake PoC is untested; this matters most for [UC-37](37-exposure-window-compensating-detection.md).
- **Randomize schedules** and keep human-led red teaming on top, so the automated runs are not a predictable blind spot.
- **Store the prompt, model, and catalog version** with every generated test and mapping, so results can be reproduced.

## Dependencies

- [Pillar 2: Process Maturity](../../prerequisites/02-process-maturity.md) -- detection-as-code and CI
- [Pillar 5: Metrics and Feedback](../../prerequisites/05-metrics-and-feedback.md) -- validation results routed to the backlog; FN triage
- [Validation Harness](../../concepts/validation-harness.md#detection-validation-emulation-with-run-markers) -- run-marker pattern, correlation golden set, regression gates
- [UC-27: Log Source Onboarding and Field Drift](27-log-source-onboarding.md) -- field-health data used in diagnosis

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Isolated environment on the production telemetry path, run-marker plumbing, replay tier, staging data stream |
| AI/ML complexity | Medium | Constrained mapping, generation with schema validation, and cited diagnosis; no training |
| Integration effort | High | Detection repo, CI, emulation tooling, SIEM, case management |
| Overall | **High** | The environment and plumbing dominate; the AI steps are modest once they exist |

## Real-World Considerations

- **Test environments lag production.** A source onboarded in production on day 1 may reach the lab weeks later. Report which rules ran against which data parity; do not present lab results as production truth.
- **Catalog coverage is uneven.** Endpoint techniques are well covered, cloud is growing, identity and SaaS are thin. Track catalog gaps as findings.
- **A pass is a tripwire, not a guarantee.** A passing test says the rule fired on this procedure in this environment. It says nothing about the variant you did not try.
- **Gate friction is real.** If the gate blocks legitimate changes repeatedly, engineers route around it. Tier test depth by rule criticality and keep emulation advisory until mapping accuracy is measured.
- **Measure the AI step.** Track mapping accuracy (reviewer-verified picks), abstention rate, and diagnosis accuracy against the eventual root cause. These numbers are what promote the use case.
- **Vendor platforms exist.** Breach and attack simulation products and productized "continuous detection engineering" loops are available; see the [Vendor Landscape](../../references/vendor-landscape.md). Self-built is justified when you need the run-marker gate in your own detection-as-code pipeline.

## Related Use Cases

- [UC-01: Detection Portfolio Health and Drift](../alert-analysis/01-detection-performance-analytics.md) -- a silent rule that also fails validation has a different problem than a silent rule that passes
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- every tuning change, including A3 exclusion classes, passes the regression gate
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- validated rules score higher than unvalidated ones
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) -- consumes the correlation golden set
- [UC-18: Detection Review Gate for AI-Era Content](18-rule-quality-assessment.md) -- review and validation are both required before merge
- [UC-19: Grounded Detection Authoring](19-detection-rule-generation.md) -- every drafted rule arrives with a mapped test
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](25-ai-agent-mcp-detection.md) -- benign coding-agent fixtures and hijacked-agent replays
- [UC-37: Exposure-Window Compensating Detection](37-exposure-window-compensating-detection.md) -- verified PoCs as positive tests

## References

- 1Password, [AI-driven adversary emulation in detection CI](https://1password.com/blog/ai-driven-adversary-emulation) (VENDOR-CLAIM, 2026-10-15)
- Zscaler, [AI security testing with the Atomic Red Team MCP server](https://www.zscaler.com/blogs/cybersecurity-best-practices/ai-security-testing) (STANDARD/VENDOR, date not confirmed)
- SANS, [Building scalable detection code pipelines with agentic validation](https://www.sans.org/white-papers/building-scalable-detection-code-pipelines-agentic-validation-refinement/) (VENDOR-CLAIM, 2025-11)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) -- audit-mode validation (PRACTITIONER-OPINION, 2026-09-21)
- Intezer, [Detection engineering in the AI era](https://intezer.com/blog/detection-engineering-in-ai-era) -- permutation testing (VENDOR-CLAIM, 2026-07-09)
- MITRE CTID, [SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) -- syntax validity vs exclusion parity (OBSERVED research, 2025)
- Elastic Security Labs, [Agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (OBSERVED, 2026-12-11)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (VENDOR-CLAIM, 2026-11-13)
- Sophos X-Ops, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (OBSERVED, vendor telemetry, 2026-06)
- Red Canary, [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team); DataDog, [Stratus Red Team](https://github.com/DataDog/stratus-red-team); MITRE, [Caldera](https://github.com/mitre/caldera); Elastic, [detection-rules RTA](https://github.com/elastic/detection-rules/tree/main/rta)

## Changelog

- 2026-12-30: Rewritten for the 2027 maturity model; absorbed former UC-23 (Synthetic Detection Testing Data). Retitled from "Continuous Detection Validation (Atomic Test CI Loop)". Adopted catalog-restricted test selection with run markers (1Password pattern) and opt-in execution (Atomic Red Team MCP) as the default; added benign replay in audit mode ahead of synthetic false-positive events, permutation testing, agentic-tempo correlation sequences, scheduled regression, limits by rule type, and FN triage into fixtures. Replaced unlabelled portfolio numbers and the "auto-applied work orders" figure; converted examples to Elastic ES|QL; removed vendor press-release references to the vendor landscape.
