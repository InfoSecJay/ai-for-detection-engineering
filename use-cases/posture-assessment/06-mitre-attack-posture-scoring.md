# UC-06: Detection Coverage Confidence

## Category

Posture Assessment

## Summary

Answers "if an attacker does this here, will we see it, and how fast?" for every ATT&CK Detection Strategy and for the environment's own AI stack. Deterministic tooling computes rule health, validation age, telemetry health, and event-to-alert latency, and rolls them up from rule to Analytic to Detection Strategy to technique. AI does the one task that is not arithmetic: reading rule logic to judge which Analytic a rule actually implements, whether several rules see different observables or the same one, whether rules in different telemetry domains complement each other, and how ATLAS and OWASP agentic-risk prose maps onto rules and telemetry. Every AI judgment is a proposed label that an engineer approves before it changes a score.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 2 -- Understanding and documenting gaps. Consumes Tier 2 Testing and validation (internal) and Tier 3 External validation evidence |
| AI delegation ceiling (2027) | A2 Propose -- the model proposes Analytic, observable, complementarity, and AI-stack labels; an engineer approves each before it enters the score. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | A1 to A2: on a labelled golden set of rule-to-Analytic pairs and same/different-observable rule pairs, engineer agreement is measured and published, and approved labels are versioned in the rule repository. No A3: posture labels change what leadership is told, so they stay human-approved |
| Demotion trigger | Engineer override rate on proposed labels rises above the agreed threshold for a quarter; golden-set regression after a model or prompt change; an ATT&CK release lands and labels are not re-checked within one cycle |
| Commodity check | Platforms ship ATT&CK coverage views (for example, Elastic Security's MITRE ATT&CK coverage page; verify the current feature name against release notes) and vendor agents that "assess coverage against new threats" (Google SecOps Detection Engineering agent, VENDOR-CLAIM, undated docs, [Google](https://cloud.google.com/solutions/agentic-soc)). Those count mapped rules. What remains to build: Detection-Strategy-keyed scoring, validation and latency caps, cross-domain complementarity, the AI-stack axis, and a transparent method that works across platforms |

## Problem Statement

A green ATT&CK heatmap answers "does a rule mention this technique?" The question that matters is "would we detect it, in this environment, in time?" A technique covered by six rules, four of them drowned in noise and one fed by a log source that stopped arriving, is not covered. Practitioners now say technique-level coverage above 70% is "usually inflated" (VENDOR-CLAIM, author heuristic, unsourced, 2026-07-09, [Intezer](https://intezer.com/blog/detection-engineering-in-ai-era)).

Four changes since 2025 make the old technique heatmap the wrong instrument:

1. **The coverage unit changed.** ATT&CK v18 retired free-text Detections and Data Sources and introduced Detection Strategies (behavior-first containers) and Analytics (platform-specific logic tied to log sources and Data Components) (STANDARD, 2025-10, [MITRE](https://attack.mitre.org/resources/updates/updates-october-2025/)). After v19, Enterprise has 697 Detection Strategies and 1,758 Analytics, and Defense Evasion is split into Stealth (TA0005) and Defense Impairment (TA0112) (STANDARD, 2026-04-28, [MITRE v19](https://attack.mitre.org/resources/updates/updates-april-2026/), via [UC-36](../rule-content-engineering/36-attack-detection-strategy-remapping.md)). "Which Strategies of this technique do we implement?" is a truer question than "does any rule carry T1059?"
2. **Validation, not existence, is the bottleneck.** LLM-generated Sigma reached 95.9% syntax validity but 8.9% exclusion parity (OBSERVED research, 2025, [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). As more content is AI-drafted, "mapped" and "works" diverge further. A score without validation evidence is a claim.
3. **Volume-based health proxies misread agentic intrusions.** Elastic's study of four suspected agentic sessions saw more than 15,000 endpoint behavior alerts on eight hosts, peaking at 33 per minute on one host (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Fed naively into entity-diversity and concentration dimensions, the rules that caught a real intrusion score as "noisy and concentrated" and get flagged for tuning.
4. **The AI stack is attack surface that ATT&CK alone does not describe.** Agent configuration files, MCP servers, AI gateways, and LLM API keys are attacked and are also the source of benign alerts (see [Threat Priorities 2027](../../docs/threat-priorities-2027.md)). MITRE ATLAS and the OWASP Top 10 for Agentic Applications describe this surface in prose with no Detection Strategy equivalent, and public rules carry no ATLAS identifiers (OBSERVED, public rule corpus snapshot 2026-12-30, see [2027 Research Review](../../docs/2027-research-review.md)).

Latency also belongs in coverage now. A rule that fires 15 minutes after the event does not cover an operator who moves in seconds; one NDR-sponsored piece reports a customer whose SIEM took about 15 minutes to surface alerts (VENDOR-CLAIM, 2026-12-07, [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)).

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Rule inventory with structured ATT&CK metadata.** For example, in Elastic, the `threat` array in each rule (TOML in the detection-rules repository, or the Detection Rules API), including multi-version threat mappings where the stack spans ATT&CK v18 and v19. Rules without mappings are a content gap, not an AI problem.
- **Detection Strategy and Analytic mapping.** Produced and maintained by [UC-36](../rule-content-engineering/36-attack-detection-strategy-remapping.md). UC-06 consumes it; it does not re-derive it.
- **Alert history with outcomes.** 30 to 90 days of alerts (for example, `.alerts-security.alerts-*` in Elastic) joined to case or disposition outcomes. Count alerts closed by triage agents too; filtering to `kibana.alert.workflow_status == "open"` silently drops most of the evidence.
- **Per-rule signal quality metrics.** Computed by [UC-01](../alert-analysis/01-detection-performance-analytics.md) using the dimensions in [Signal Quality Scoring](../../concepts/signal-quality-scoring.md). UC-06 references those metrics and does not restate them.
- **Validation evidence.** Last positive-test pass per rule from [UC-26](../rule-content-engineering/26-continuous-detection-validation.md), ideally per-PR emulation with a unique run marker searched in SIEM results (pattern: VENDOR-CLAIM, 2026-10-15, [1Password](https://1password.com/blog/ai-driven-adversary-emulation)), plus external validation results (purple team, red team) where they exist.
- **Telemetry health.** Data source volume and field-population monitoring from [UC-27](../rule-content-engineering/27-log-source-onboarding.md). A rule whose required fields are empty is Blind regardless of its history.
- **Canonical telemetry-domain tag per rule.** Endpoint, identity, cloud control plane, network, email, SaaS, Kubernetes, CI/CD, AI platform. Derive it from the data stream and the `event.dataset` filter, not just the index pattern (`logs-*` with an `event.dataset: aws.cloudtrail` filter is a cloud rule). This is metadata enrichment, not AI.
- **Schedule and lag facts.** Rule interval and lookback from the rules API; ingest lag from `event.ingested` versus `@timestamp`; a declared event-to-alert latency SLO per rule class.
- **Entity normalization across domains.** ECS fields (`user.name`, `host.name`, `source.ip`, cloud account and identity IDs) per the [Domain-Aware Entity Framework](../../concepts/domain-aware-entity-framework.md). Cross-domain complementarity is only real if the domains can be joined.
- **AI-stack inventory and telemetry presence.** Which coding agents, local model runtimes, MCP servers, and AI gateways exist (from EDR process telemetry or osquery), and which of the five AI telemetry layers are collected: endpoint agent behavior, AI platform audit logs, prompt and response content, MCP and tool-call logs, and content aimed at agents (email, calendar, web). Ownership of agent identities sits with [UC-33](../ai-assisted-triage/33-identity-nhi-resolution.md); the telemetry itself with [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md) and [Prerequisite 06](../../prerequisites/06-agent-infrastructure.md).

## Where AI Adds Value

Everything below is a judgment about what rule logic means. A parser can list the fields a query touches; it cannot say whether two different queries catch the same attacker behavior, or whether an ATLAS technique described in prose is observable in a given log source. The output of each judgment is a proposed label, cached against the rule's content hash and the ATT&CK version, that an engineer approves.

### 1. Analytic-level coverage judgment

The model reads each rule and the Analytics under the Strategies of its mapped techniques, and proposes which Analytic the rule implements, if any. It then judges observable diversity across rules that share a Strategy: are they different angles on the behavior, or the same artifact repeated?

> **Proposed labels -- T1059.001 PowerShell (illustrative; Strategy and Analytic IDs are placeholders)**
>
> - "Encoded PowerShell Command Line" -- implements the process-creation Analytic of Strategy DET-XXXX-A. Observable: command line content.
> - "PowerShell Script Block -- Suspicious Content" -- implements the script-block Analytic of DET-XXXX-A. Observable: deobfuscated script content. Independent of process name.
> - "PowerShell Spawned by Office Application" -- same Analytic as rule 1 by a different observable (parent-child ancestry). Counts as diversity.
> - "Encoded PowerShell Process" -- duplicates rule 1 (both key on `-enc` in `process.command_line` for `powershell.exe`). No diversity credit. Note: both match only `process.name == "powershell.exe"`; `pwsh.exe` and renamed binaries evade both. Suggest keying on `process.pe.original_file_name`.
> - Strategy DET-XXXX-B (network behavior of the interpreter): no implementing rule. Gap.
>
> Engineer action required: approve, edit, or reject each label.

This is the same rule-semantics task that [UC-36](../rule-content-engineering/36-attack-detection-strategy-remapping.md) performs during re-mapping and that [UC-19](../rule-content-engineering/19-detection-rule-generation.md) performs when checking overlap before authoring. Use one golden set for all three.

### 2. Cross-domain complementarity (absorbed from UC-09)

Counting how many telemetry domains have a rule for a technique is a group-by. Judging whether those rules see complementary stages, or the same narrow artifact twice, is not.

> **Complementarity -- T1078 Valid Accounts (illustrative)**
>
> - Identity provider: sign-in from a new device and location for the user; MFA push fatigue followed by acceptance. Observable: authentication metadata.
> - Cloud control plane: role assumption from an account that has never used the role. Observable: post-authentication API use.
> - Endpoint: interactive logon from a source outside the user's baseline. Observable: downstream effect on hosts.
>
> Assessment: three distinct stages of the same technique; genuine defense in depth. The identity and endpoint rules share `user.name` and usually `source.ip`; the cloud rule shares the identity only after the cloud principal is resolved to a person (see [UC-33](../ai-assisted-triage/33-identity-nhi-resolution.md)).
>
> Phantom coverage: the email-domain rule mapped to T1078 is Blind (its log source stopped 41 days ago). Raw count says three domains plus email; quality-weighted count says three.

Two points from UC-09 survive unchanged. First, always report raw and quality-weighted domain counts; the gap between them is phantom coverage. Second, not every technique needs several domains: T1114.003 (email forwarding rule) is inherently an email observable. The goal is coverage in every domain where the technique leaves an artifact, not "three domains everywhere".

What changed in 2027 is that cross-domain value increasingly means cross-identity stitching. In one AWS intrusion an operator used eight identities across four accounts over 16 days; six rules each caught part of it, and only source-IP correlation tied the 78 medium and low alerts together (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). The stitching itself is a correlation primitive, deterministic, and lives in the [correlation catalog](../../correlation-rules/correlation-rule-catalog.md) (Tier 1 entity-centric) and the [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md). UC-06 only records whether such a correlation exists and has fired, as evidence that the complementary rules work together in practice.

### 3. AI-stack coverage axis (ATLAS and OWASP agentic risks)

ATT&CK posture cannot see attacks on the environment's own agents. This axis scores that surface separately:

- **Rows:** MITRE ATLAS techniques, including the agent-oriented techniques added since late 2025 (STANDARD, 2025-10 onward; technique counts conflict across sources and are UNVERIFIED, [CTID](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release)), and the OWASP Top 10 for Agentic Applications, ASI01 Agent Goal Hijack through ASI10 Rogue Agents (STANDARD, 2025-12-09, [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026); category names via secondary summary, [Picus](https://www.picussecurity.com/resource/blog/owasp-top-10-for-agentic-applications-2026-what-every-security-team-should-know)).
- **Columns:** the five AI telemetry layers listed in the prerequisites.
- **What AI does:** maps each ATLAS or ASI entry, which exists only as prose, to the layers where it would be observable and to the existing rules whose logic actually observes it. It also proposes a durability label per rule: durable behavior (an AI CLI launched with permission-bypass flags by a non-interactive parent; an unusual process modifying an agent config file) versus a short-lived fingerprint (an offensive framework's User-Agent or file names, which change with the next release) with a proposed review date. Rules whose logic is keyword matching on prompt-injection phrases in MCP JSON-RPC are labelled "hunting only": trivially evaded and high false-negative (OBSERVED, public rule corpus snapshot 2026-12-30, see [2027 Research Review](../../docs/2027-research-review.md)).

Context for calibration: Elastic describes 143 prebuilt rules tagged "Domain: GenAI" across provider audit logs and endpoint telemetry (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)); the same post notes that one major provider's audit logs carry no prompt content, so content-level rules cannot apply to it. Sigma coverage of this domain is thin. A gap analysis has to be layer-aware or it will report rules that cannot fire because the layer is not collected. Practitioners have also argued that ATT&CK and ATLAS together still leave gaps for agent control-plane techniques (PRACTITIONER-OPINION, 2026-03-27, [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-atlas-agentic-gap-analysis-20260327/)); record such gaps as "no taxonomy entry" rather than forcing a mapping.

Benign coding agents trip adversary rules (credential-access rules were 56.2% of blocking hits in one telemetry study; OBSERVED, mid-2026, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). The AI-stack axis therefore also flags rules exempted by "trusted agent in the process tree" logic. Those exemptions reduce coverage and are scored as such.

### 4. Gap statements for engineers

For each Strategy that drops a tier or stays Blind, the model writes a three-line gap statement (what is missing, why, the smallest fix) citing the rules and evidence. These feed [UC-35](../strategic/35-threat-landscape-to-detection-backlog.md) for prioritization and [UC-22](../strategic/22-detection-program-health-reporting.md) for leadership reporting. Long narratives and executive summaries are commodity and live in UC-22, not here.

## AI Approach

1. **Deterministic scoring engine.** Computes per-rule signal quality (dimensions and weights in [Signal Quality Scoring](../../concepts/signal-quality-scoring.md)), validation age, telemetry health, and latency, then rolls up. No model is involved in arithmetic.
2. **LLM labelling passes** (structured output, temperature near 0): rule-to-Analytic, observable diversity, cross-domain complementarity, AI-stack mapping and durability. Inputs are rule logic, the Analytic and Strategy text from pinned STIX, and the ATLAS or OWASP entry text. Rule descriptions from third-party packs are untrusted input; strip them to the query and metadata fields.
3. **Approval and cache.** Labels land as a PR against a sidecar file in the rule repository, keyed by rule ID, rule content hash, and ATT&CK version. A rule change or framework release invalidates only the affected labels.
4. **Evaluation.** A golden set of labelled rule pairs (same or different observable) and rule-to-Analytic pairs, scored for agreement on every model or prompt change, per the [Validation Harness](../../concepts/validation-harness.md). Human review is mandatory regardless of score: the SigmaGen result above shows how plausible rule-semantics output can be wrong.

### Scoring model

Per Detection Strategy, using only approved labels:

| Dimension | Source | Effect |
|---|---|---|
| Implementation | Approved rule-to-Analytic labels | Share of the Strategy's applicable Analytics implemented by at least one rule; applicability excludes platforms the environment does not run |
| Signal quality | UC-01 metrics, per the concept doc | Weighted average across implementing rules. Alerts attached to confirmed true-positive cases are excluded from volume dimensions, so an agentic burst does not read as noise |
| Observable diversity and domain complementarity | Approved labels | Bounded bonus for distinct observables and complementary domains; duplicates earn nothing |
| Validation | UC-26 results, external validation | **Cap:** no passing positive test in the validation window caps the Strategy at Functional and labels it "mapped, unvalidated". A failed external validation caps it at Degraded until re-tested |
| Telemetry health | UC-27 field population and volume | **Cap:** required fields unpopulated or source silent caps the implementing rule at Blind |
| Latency | Rule interval, lookback, measured event-to-alert p95 | Penalty when p95 exceeds the declared SLO for the rule class |
| Silence | Days since last alert | Penalty, suppressed for rules tagged "expected low volume" |

Tiers keep the established bands: Strong 80-100, Functional 60-79, Degraded 40-59, Abandoned 20-39, Blind 0-19. Technique scores roll up from their Strategies (best Strategy plus a bonus for a second independent one). Tactic rollups key on technique IDs and the v19 technique-to-tactic map, never on tactic display names, so the Stealth / Defense Impairment split does not silently merge or drop rules.

The AI-stack axis does not produce a 0-100 number. Each ATLAS or ASI row gets a status per telemetry layer: not collected, collected but no rule, rule exists, rule validated. A numeric score would imply a precision the taxonomy does not support.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Alerts | Elastic alerts index (`.alerts-security.alerts-*`) | `kibana.alert.uuid`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.original_time`, `@timestamp`, `host.name`, `user.name`, `source.ip` |
| Case outcomes | Lookup index built from Elastic Cases or the case system | `kibana.alert.uuid`, outcome (true positive, benign true positive, false positive), closing actor (human or agent) |
| Rule inventory | Elastic detection rules (TOML or API); Sigma YAML where used | Rule ID, query, `threat` mappings, `interval`, `from`, data stream, `event.dataset` filter, tags (expected low volume, domain) |
| Detection Strategy and Analytic map | UC-36 sidecar | Rule ID to DET and AN identifiers per ATT&CK version |
| ATT&CK, ATLAS, OWASP ASI | STIX 2.1 bundles (ATT&CK, pinned per version); ATLAS data; OWASP ASI text | Strategy and Analytic text, applicable platforms, technique-to-tactic map, ATLAS and ASI entry text |
| Validation results | UC-26 output | Rule ID, last pass, run marker, external validation outcome |
| Telemetry health | UC-27 output | Data stream, field population per required field, last event |
| AI-stack inventory | EDR process telemetry or osquery; gateway config | Agent binaries, MCP servers, gateways, which AI telemetry layers are collected |
| Approved labels | Sidecar YAML in the rule repository | Rule hash, ATT&CK version, label, approver, date |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). See [data-requirements/](../../data-requirements/) for field references.

Two deterministic queries carry most of the load. For example, in Elastic ES|QL (LOOKUP JOIN is GA from 8.19/9.1; the lookup index must use the `lookup` index mode and a join field with the same name):

```esql
// Per-rule volume and entity spread, excluding alerts attached to confirmed TP cases
// so that a real agentic burst is not scored as noise. Do not filter on workflow_status:
// alerts closed by triage agents must still count.
FROM .alerts-security.alerts-*
| WHERE @timestamp >= NOW() - 90 days
| LOOKUP JOIN case_outcomes ON kibana.alert.uuid
| WHERE case.outcome IS NULL OR case.outcome != "true_positive"
| STATS alerts = COUNT(*),
        hosts = COUNT_DISTINCT(host.name),
        users = COUNT_DISTINCT(user.name)
  BY kibana.alert.rule.rule_id
```

```esql
// Event-to-alert latency per rule: source event time to alert creation time.
FROM .alerts-security.alerts-*
| WHERE @timestamp >= NOW() - 30 days AND kibana.alert.original_time IS NOT NULL
| EVAL event_to_alert_s = DATE_DIFF("seconds", kibana.alert.original_time, @timestamp)
| STATS p50 = PERCENTILE(event_to_alert_s, 50),
        p95 = PERCENTILE(event_to_alert_s, 95)
  BY kibana.alert.rule.rule_id
| SORT p95 DESC
```

`case_outcomes` is a lookup index the pipeline builds from case data; the name is illustrative.

### Outputs

**Per-Strategy coverage card** (illustrative, fictional values):

```
Strategy:   DET-XXXX-A  (placeholder)  -- PowerShell execution behavior
Technique:  T1059.001   Tactic: Execution     ATT&CK: v19
Period:     2027-01-01 to 2027-03-31

Coverage Confidence: 58 / 100   Tier: Degraded   Status: mapped, partly unvalidated

Analytics implemented: 2 of 3 applicable (network-behavior Analytic: no rule)
Implementing rules:
  Rule                                   SQ   Validated     Latency p95   Label status
  Encoded PowerShell Command Line        84   2027-03-12    48 s          approved
  PowerShell Script Block -- Suspicious  71   2027-02-20    95 s          approved
  PowerShell Spawned by Office App       66   none in 90d   52 s          approved
  Encoded PowerShell Process             35   2027-01-09    48 s          duplicate of rule 1
Caps and penalties:
  Validation cap: 1 of 3 distinct rules unvalidated (no cap on Strategy; flagged)
  Latency: within 120 s SLO
  Excluded from volume dimensions: 212 alerts on confirmed TP case CASE-0193
Gap statement (AI draft, engineer-approved):
  No rule implements the network-behavior Analytic. Smallest fix: interpreter
  outbound connection to a first-seen domain, endpoint network telemetry.
  Retire "Encoded PowerShell Process" (duplicate, noisy).
```

**AI-stack coverage matrix** (illustrative):

```
Layer                         Collected   Rules   Validated   Notes
Endpoint agent behavior       yes         14      9           3 rules exempt "trusted agent" parents -- review
AI platform audit logs        partial     6       2           one provider: admin events only, no prompts
Prompt / response content     no          0       0           privacy review pending
MCP / tool-call logs          no          0       0           stdio MCP visible only via process telemetry
Content aimed at agents       yes         3       1           email platform classifier

OWASP ASI02 Tool Misuse:      rule exists (endpoint), validated
OWASP ASI06 Memory/Context:   not collected
ATLAS "Publish Poisoned AI Agent Tool": collected (endpoint), no rule
Fingerprint rules past review date: 2 (framework User-Agent rules) -- propose retire or refresh
```

**Coverage summary for downstream use cases:** JSON with per-Strategy, per-technique, and per-tactic (v19-safe) scores, raw versus quality-weighted domain counts, the AI-stack matrix, and gap statements. Consumed by UC-35, UC-22, and UC-28. An ATT&CK Navigator layer export is optional.

## Implementation Notes

- **Start with the Strategies that matter.** Score the Strategies behind the top techniques from [UC-35](../strategic/35-threat-landscape-to-detection-backlog.md) first. Labelling 1,758 Analytics against thousands of rules in one pass is a reading task, not a batch job.
- **The old Observable Diversity Multiplier is no longer "computed by LLM".** It is an approved label. The score is deterministic given approved labels, and the label file shows who approved what.
- **Canonical domain taxonomy.** Validate rule-to-domain tags in CI. Misclassification from index patterns is the largest data-quality issue inherited from UC-09.
- **Elastic illustration.** Rules and mappings from the detection-rules repository or the Detection Rules API; alert metrics with ES|QL; telemetry health from data stream stats; labels and scores written to a metrics index and shown in Kibana. Entity risk scoring moved to ID-based scoring on the entity store in 9.4 (STANDARD, Elastic docs, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)); if complementarity evidence relies on entity joins, use the stable entity IDs.
- **ATT&CK version pinning.** Keep v18 and v19 mappings side by side while stacks differ; never let a tactic rename change a score without a recorded remap.
- **Batch, not real time.** Recompute scores daily or weekly; re-run labelling only on rule changes and framework releases.

## Dependencies

- [UC-36: ATT&CK Detection Strategy Re-mapping](../rule-content-engineering/36-attack-detection-strategy-remapping.md) -- Strategy and Analytic mapping. Hard dependency.
- [UC-01: Detection Portfolio Health and Drift](../alert-analysis/01-detection-performance-analytics.md) -- per-rule signal quality metrics. Hard dependency.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- validation evidence for the cap. Hard dependency for anything above Functional.
- [UC-27: Log Source Onboarding and Field Drift](../rule-content-engineering/27-log-source-onboarding.md) -- telemetry health.
- [Signal Quality Scoring](../../concepts/signal-quality-scoring.md) -- dimension definitions, weights, and the rule-to-technique rollup that this use case re-keys to Detection Strategies.
- [Domain-Aware Entity Framework](../../concepts/domain-aware-entity-framework.md) -- entity fields per domain.
- [Prerequisite 06: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md) -- AI-stack inventory and telemetry.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Alert metrics, case outcomes, validation results, telemetry health, latency, and Strategy mappings joined per rule across the whole inventory |
| AI/ML complexity | Medium | Structured labelling with a golden set; the semantic judgment across query languages is the hard part |
| Integration effort | Medium | Read-only access to rules, alerts, cases, CI results; writes only to a label sidecar (via PR) and a metrics index |
| Overall | **High** | The deterministic foundation is most of the work. Without UC-01, UC-26, and UC-36 the AI layer has nothing trustworthy to sit on |

## Real-World Considerations

- **Calibration takes cycles.** Expect several passes adjusting weights per domain before scores match practitioner intuition. Start with a small set of well-understood rules; publishing scores engineers immediately dispute destroys credibility.
- **Beware the green heatmap.** If 90% of Strategies are Strong, the model is too generous. The validation cap usually fixes this on its own.
- **Silence is not always failure.** Rare-behavior rules legitimately stay quiet; tag them as expected low volume and rely on validation, not alert volume, for their health.
- **Do not tune for "AI-like" tempo only.** Current agentic frameworks trade stealth for speed, and that window is expected to close (PREDICTED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Coverage of the underlying behaviors stays primary.
- **Fingerprint content decays.** Framework User-Agents and artifact names change with each release; the durability label and review date keep them from inflating coverage after they stop working.
- **Domain expansion can beat tuning.** A new identity-domain rule may be cheaper than rescuing a noisy endpoint rule, and it adds complementarity. Compare both options in the gap statement.
- **Concentration inside a domain.** If all endpoint coverage depends on one sensor, a single agent failure blinds every endpoint Strategy. Treat sensor health as part of telemetry health.
- **Sensitivity.** A coverage map is a target list. Restrict distribution.

## Related Use Cases

- [UC-35: Threat-Informed Detection Backlog](../strategic/35-threat-landscape-to-detection-backlog.md) -- consumes coverage confidence as the "our coverage" input.
- [UC-22: Detection Program Maturity Assessment and Reporting](../strategic/22-detection-program-health-reporting.md) -- consumes the summary for the Tier 2 gap behavior and leadership reporting.
- [UC-28: Compliance Detection Mapping](28-compliance-detection-mapping.md) -- uses coverage confidence as operating-effectiveness evidence.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- the rule content the AI-stack axis scores.
- [UC-19: Grounded Detection Authoring](../rule-content-engineering/19-detection-rule-generation.md) -- shares the rule-semantics golden set; closes the gaps found here.
- [UC-37: Exposure-Window Compensating Detection](../rule-content-engineering/37-exposure-window-compensating-detection.md) -- uses Strategy coverage to decide whether an exposure already has behavior coverage.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- acts on Degraded rules; must not tune away rules flagged here as catching confirmed incidents.

## References

- MITRE, [ATT&CK v18 release notes](https://attack.mitre.org/resources/updates/updates-october-2025/) (2025-10) -- Detection Strategies and Analytics. STANDARD
- MITRE, [ATT&CK v19 release notes](https://attack.mitre.org/resources/updates/updates-april-2026/) (2026-04-28) -- tactic split and counts. STANDARD
- MITRE CTID, [Secure AI v2](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release) (2026-05-06) -- ATLAS agentic techniques; counts UNVERIFIED. STANDARD
- OWASP, [Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026) (2025-12-09). STANDARD
- CSA, [ATLAS agentic gap analysis](https://labs.cloudsecurityalliance.org/research/csa-research-note-atlas-agentic-gap-analysis-20260327/) (2026-03-27). PRACTITIONER-OPINION
- Elastic Security Labs, [AI security detection rules for coding agents and MCP](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) (2026-11-23). VENDOR-CLAIM
- Elastic Security Labs, [Agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11). OBSERVED
- Elastic Security Labs, [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13). OBSERVED
- CTID, [SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) (2025). OBSERVED research
- 1Password, [AI-driven adversary emulation](https://1password.com/blog/ai-driven-adversary-emulation) (2026-10-15). VENDOR-CLAIM
- Intezer, [Detection engineering in the AI era](https://intezer.com/blog/detection-engineering-in-ai-era) (2026-07-09). VENDOR-CLAIM
- Sophos, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (mid-2026). OBSERVED
- [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) -- manual visibility and detection scoring; inspiration for the tiered model
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) and [mitreattack-python](https://github.com/mitre-attack/mitreattack-python)
- [Elastic detection-rules](https://github.com/elastic/detection-rules) -- rules with multi-version ATT&CK mappings

## Changelog

- 2026-12-30: Rewritten as "Detection Coverage Confidence" (was "MITRE ATT&CK Posture Scoring"). Absorbed UC-09 (Cross-Domain Detection Coverage): complementarity, phantom coverage, quality-weighted domain counts. Re-keyed scoring to ATT&CK Detection Strategies and Analytics with v19-safe tactic rollups; added validation and telemetry caps, event-to-alert latency, exclusion of confirmed-TP alerts from volume dimensions, and the AI-stack axis (MITRE ATLAS, OWASP Top 10 for Agentic Applications). LLM multiplier is now an engineer-approved label. Executive summaries moved to UC-22. Examples converted to Elastic; Splunk, Sentinel, and named EDR and IdP products removed; unsourced accuracy and single-domain percentages removed.
