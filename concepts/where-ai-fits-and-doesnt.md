# Where AI Fits (And Doesn't)

Updated 2026-12-30 for the [2027 maturity model](../maturity-model/README.md). This is the
honest-boundary anchor of the repository: every use case, correlation rule, and prerequisite is
expected to pass the test in this document. Evidence labels follow the model: OBSERVED,
PREDICTED, VENDOR-CLAIM, PRACTITIONER-OPINION, STANDARD.

## Why This Document Exists

Vendors claim AI detects threats. Analysts hear AI will replace them. Executives are told AI
will solve alert fatigue. Most of these claims are imprecise. This document draws a specific
line between problems AI should solve in detection engineering and problems it should not. The
line is not about capability -- modern models can attempt most of these tasks. It is about
**whether AI is the right tool**, given reliability, auditability, cost, reversibility, and
failure modes.

The guiding principle: **use deterministic methods for deterministic problems; use AI for
problems that need judgment, synthesis, or natural language understanding.** When in doubt, err
toward deterministic. AI earns its place by solving what deterministic approaches cannot.

### The honest-boundary test

Every use case in this repository carries two sections: "Prerequisites (What Your SIEM/SOAR
Should Already Handle)" and "Where AI Adds Value". If the AI contribution cannot be separated from
the deterministic foundation, it is not a use case for this repo. In 2027 the test has a second
half: if a platform already ships the AI contribution as a standard feature, the use case is about
evaluating and governing that feature, not rebuilding it (see [What Is Commodity in
2027](#what-is-commodity-in-2027)).

### How this maps to the maturity model

The model scores two things per behavior: the DEBMM tier the detection practice has reached, and
the AI delegation level (A0-A4) at which AI performs the behavior. The full definitions are in
the [maturity model, Axis 2](../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs).

| Level | Name | In one line |
|---|---|---|
| A0 | Manual | No AI |
| A1 | Assist | AI explains, summarizes, drafts; a human decides and acts |
| A2 | Propose | AI produces a concrete artifact (verdict, rule PR, tuning diff, containment recommendation); a human approves each one |
| A3 | Act within guardrails | AI acts on bounded, reversible, test-covered classes, with sampled audit, automatic rollback, and a kill switch |
| A4 | Delegated | Humans set policy and audit outcomes. PREDICTED for 2027; investigation and evidence collection only, never production changes |

Gating rule: the delegation level may not exceed what the underlying DEBMM behavior supports, and
any action that changes production is capped by its reversibility. This document decides
*whether* a task belongs to AI at all; the gating rule decides *how far* AI may go once it does.

---

## NOT an AI Problem

These tasks have deterministic, reliable solutions. Using AI here adds cost, latency,
non-determinism, and failure modes without meaningful benefit.

### Field Parsing and Log Normalization

**What it is**: Converting raw formats (syslog, JSON, CEF, LEEF, Windows Event XML) into a
normalized schema (ECS in the Elastic example; OCSF arrives by ingest-and-map).

**Why AI is wrong here**: Log formats are structured. A Sysmon Event ID 1 always has the same XML
schema; a firewall vendor's traffic log always has the same column order. A parsing rule written
today parses the same format in two years.

**What to use instead**: Ingest pipelines (for example, Elastic integrations and ingest
processors), pipeline tools, SIEM-native parsers. Deterministic, fast, unit-testable.

**Concrete example**: Parsing a process-creation event. Deterministic: field extraction pulls
`process.command_line`, `process.parent.executable`, and `user.name` in microseconds and never
invents a value. AI: hundreds of milliseconds, a per-call cost, occasional misparses, no unit
test for correctness. Where AI does help is drafting a parser or field mapping for a new source,
which a human reviews and a test then pins ([UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)).

---

### Enrichment Lookups (CMDB, Directory, Threat Intel, Vulnerability Data)

**What it is**: Looking up context for an entity in an alert (IP, host, user, hash).

**Why AI is wrong here**: It is a key-value lookup. "Is this IP in our intel feed?" and "Which
department owns this host?" are queries, not reasoning. A model asked "what do you know about
10.2.3.4?" knows nothing about your CMDB; with tool use it calls the same APIs with extra overhead.

**What to use instead**: Lookup indices joined at query time (for example, ES|QL `LOOKUP JOIN`,
GA in Elastic 8.19/9.1), enrichment policies, workflow enrichment steps.

---

### IOC Matching

**What it is**: Checking whether a hash, domain, IP, or URL matches a known indicator.

**Why AI is wrong here**: It is set membership. There is no ambiguity to reason about.

**What to use instead**: Indicator match rules (for example, Elastic indicator match rules
against threat intel indices), intel platforms, YARA for file content.

---

### Alert Correlation by Shared Fields

**What it is**: Grouping alerts that share an entity value (host, user, source IP, cloud
principal) within a window.

**Why AI is wrong here**: It is a join. Alerts are related by definition because they share the
specified field value.

**What to use instead**: Correlation rules over the alerts index. For example, in Elastic:

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 15 minutes
| STATS alert_count = COUNT(*),
        rule_count  = COUNT_DISTINCT(kibana.alert.rule.uuid)
  BY host.id
| WHERE rule_count >= 3
```

Two 2027 requirements for the deterministic layer: it must read **all** alerts in the window,
including alerts already closed by a triage agent (down-weight them, do not drop them), and its
windows must adapt to the entity, because an agentic operator in one 2026 cloud case returned
after a 14-day gap, outside any fixed window (OBSERVED, AI role inferred, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
Design rules are in [Alert Correlation Patterns](alert-correlation-patterns.md); the rules are in
the [catalog](../correlation-rules/correlation-rule-catalog.md). AI may add value in interpreting
what the grouped alerts mean together ([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)).

---

### Rule Format Conversion (pySigma)

**What it is**: Translating detection logic between formats (for example, Sigma to an Elastic
query language).

**Why AI is wrong here**: It is formal translation. `process.name == "powershell.exe" and
process.command_line contains "-enc"` has an exact translation; pySigma backends produce it
deterministically from a field-mapping pipeline. A model produces something that looks right but
may carry field-mapping errors, wrong escaping, or wrong boolean grouping. A converted query that
runs cleanly but misses 10% of matches is worse than one that fails loudly.

**What to use instead**: pySigma with the Elasticsearch backend and a processing pipeline; custom
transpilers for non-Sigma formats. Cross-SIEM *migration* of whole rule sets is now a platform
feature (for example, Elastic Automatic Migration); the remaining human-and-AI work is judging
semantic overlap with existing content inside authoring
([UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md)).

---

### Basic Aggregation Metrics (Volume, Cardinality, Time Series)

**What it is**: Alert volume, distinct entity counts, periodicity, entropy.

**Why AI is wrong here**: These are aggregations with exact answers. The
[Signal Quality Scoring](signal-quality-scoring.md) method computes all of them deterministically;
AI only explains what the numbers mean.

---

### Fixed-Sequence Workflow Execution

**What it is**: Running a predefined sequence: enrich, check reputation, pull the process tree
from the EDR, open a case, notify.

**Why AI is wrong here**: The judgment was applied when the workflow was designed. Each step has a
defined input and output.

**What to use instead**: Workflow engines (for example, Elastic Workflows, which in 2026 added
version history, rollback, and human-in-the-loop approval steps; VENDOR-CLAIM, 2026-08,
[Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)).
AI may help choose which workflow to run or interpret the combined results.

---

### Containment Execution

**What it is**: Isolating a host, disabling an account, revoking a session or key.

**Why AI is wrong here as the actor**: The cost of being wrong is asymmetric -- "The central
problem is an asymmetry in the cost of being wrong" (Florian Roth, PRACTITIONER-OPINION,
2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)).
The component that reasons must be separate from the component that changes the environment, with
a deterministic policy layer between them checking action type, confidence, asset criticality,
scope, reversibility, and corroboration.

**What to use instead**: Pre-authorized, deterministic containment playbooks triggered by
high-fidelity correlations. Elastic's agentic-intrusion study used an ES|QL rule over endpoint
alerts plus a workflow that isolated the host in about 3 seconds and opened a case (OBSERVED,
2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
**AI advises; deterministic policy acts.** The AI part -- weighing corroboration and recommending
an action with its reversibility class -- is [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md),
capped at A2 except for pre-authorized reversible actions.

---

### Threshold Alerting

**What it is**: Firing when a metric crosses a threshold (more than 50 failed logins in 5
minutes, more than 1 GB egress to one destination in an hour).

**Why AI is wrong here**: The comparison is arithmetic. The hard part is choosing the threshold,
and that is mostly statistics (see the Gray Zone).

---

## IS an AI Problem

These tasks need judgment, synthesis, language understanding, or reasoning over ambiguous input.
Deterministic approaches either cannot do them or produce brittle results. Several are now
shipped by every platform; that changes *what you build*, not whether AI fits (see the commodity
section).

### Narrative Synthesis Over Multiple Data Points

**What it is**: Turning alert details, enrichment, entity context, and history into a coherent
explanation of what happened and why it matters.

**Why AI is right here**: Templates produce flat, repetitive text analysts learn to ignore. A
model can select the relevant facts and connect them.

**Concrete example**:
- Template: "Alert: Suspicious PowerShell on WS-FINANCE-04. User: CORP\jsmith. Command: [raw].
  Host risk: Medium."
- AI: "PowerShell on WS-FINANCE-04 ran a download cradle under CORP\jsmith. The URL resolves to
  an IP present in three intel feeds. The precomputed profile shows no PowerShell use by this
  user in 90 days, and the host has no software-deployment tooling that would explain it. Likely
  initial access via a phishing payload."

The second version is only trustworthy if every claim cites an input field. "What is normal for
this user" must come from a precomputed [entity behavior profile](entity-behavior-profile.md),
not from the model aggregating raw events.

---

### Semantic Reasoning About Detection Logic

**What it is**: Understanding what a rule detects, finding logical gaps, explaining it.

**Why AI is right here**: A linter checks syntax and field names. It cannot tell you that a rule
matching only `powershell.exe` misses `pwsh.exe`, PowerShell hosted through
`System.Management.Automation.dll`, or concatenation-based obfuscation. That needs knowledge of
both the query and the technique. This is the core of [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md).

---

### Contextual Triage With Ambiguous Signals

**What it is**: Deciding what to do with an alert whose evidence is neither clearly malicious nor
clearly benign.

**Why AI is right here**: Most alerts sit in the ambiguous middle. Weighing several imperfect
factors is judgment.

**Concrete example**: A host makes 47 DNS queries in an hour to incrementing subdomains of a
3-day-old domain that is in no intel feed. AI reasoning: "Pattern is consistent with DNS
tunneling or DGA beaconing; domain age plus pattern warrants investigation. Recommend: pull the
process tree from the EDR, submit the domain to sandbox analysis, and propose host isolation to
the response policy. Priority: High."

Note the last step: the AI *proposes* isolation (A2); the response policy decides. Triage
verdicts must be graded on the tool calls behind them, not just the answer -- Elastic's agentic
SOC benchmark caps answers given without the required tool evidence (VENDOR-CLAIM, 2026-08-05,
[Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)). See
[UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) and the
[Validation Harness](validation-harness.md).

---

### Natural Language Generation for Reports

**What it is**: Executive summaries, incident timelines, posture reports for different audiences.

**Why AI is right here**: Tone, detail, and focus must change with the audience and with what the
data shows. A template says "12,847 alerts; top rule Failed Login (4,231)". A model can say the
failed-login rule rose 340% over its baseline, driven by attempts against the VPN gateway from one
hosting provider's address block, and that three cloud rules went silent after a logging
configuration change on Tuesday -- a gap, not an absence of activity. Every number in that
narrative still comes from a deterministic query ([UC-22](../use-cases/strategic/22-detection-program-health-reporting.md)).

---

### Query Translation From Natural Language

**What it is**: Turning an analyst's request into a working query.

**Why AI is right here**: Natural language is ambiguous and the mapping to fields is many-to-one.

**Concrete example**: "Find users who authenticated to more than 5 hosts in under 10 minutes over
RDP." For example, in Elastic:

```esql
FROM logs-system.security-*
| WHERE event.code == "4624" AND winlog.event_data.LogonType == "10"
| EVAL bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS distinct_hosts = COUNT_DISTINCT(host.id), hosts = VALUES(host.name)
  BY user.name, bucket
| WHERE distinct_hosts > 5
```

This is now a platform feature (for example, Elastic AI Assistant natural language to ES|QL). AI
is the right tool for the first draft; the query is reviewed before it is saved, and the
guardrails (read-only credentials, the analyst's own RBAC, logged queries) are what remain to build
([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)).

---

### Dynamic Investigation Path Planning

**What it is**: Deciding what to look at next based on what has been found so far.

**Why AI is right here**: Investigation branches. A phishing alert leads to "did the user open
it?", which leads to "winword.exe spawned powershell.exe", which leads to "which other hosts
reached that domain in 30 days?". A fixed workflow handles a linear path; a model can follow the
evidence. Because every step is a read-only query, this is the behavior where A3 is reasonable at
Tier 2 and A4 is discussed for 2027 -- investigation and evidence collection only.

---

### Threat Report Analysis and TTP Extraction

**What it is**: Reading reports, advisories, and patch diffs and extracting behaviors, techniques,
and detection opportunities.

**Why AI is right here**: "The operators used a legitimate remote access tool for persistence"
implies T1219 without naming a tool; regex cannot see it. In 2027 the same skill runs on a
shorter clock: attackers diff patches and produce working exploits within a day (OBSERVED,
2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)),
so reading an advisory or diff into a behavioral hypothesis within hours is the AI part of
[UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md); the
quarterly and per-report modes live in [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md).

---

### Quality Assessment Requiring Domain Judgment

**What it is**: Judging whether a rule, a triage action, or a configuration is operationally good,
not just syntactically valid.

**Why AI is right here**: "Does this certutil rule catch `-split` variants? Is the field
case-sensitive in the target? Does it need a parent filter for certificate maintenance?" is
reasoning. It matters more now because AI-authored rules reach high syntax validity but low
exclusion parity (reported 95.9% vs 8.9%) (OBSERVED research, 2025,
[CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). The review gate is
[UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md).

---

## The Gray Zone

Tasks on the boundary. The pattern that resolves almost all of them: a deterministic core does
the counting and joining, and AI is confined to the step that needs reading, under an explicit
gate.

### Adaptive Thresholds and Windows
Statistical methods (z-scores, MAD, percentiles, change-point detection) handle most baselines.
Correlation windows that adapt to the entity (for example, a 30-day lookback for a source that was
alerted before) are also deterministic. AI adds value only when explaining a shift or when the
baseline is shaped by events it can read about (a migration, a holiday freeze).

### Alert Grouping and Deduplication
Field-based grouping is deterministic. Recognizing that two differently shaped alerts describe one
incident needs semantics, and every platform now ships LLM grouping (for example, Elastic Attack
Discovery). The risk is a false merge -- a real incident folded into the wrong cluster -- and no
published false-merge rates for LLM grouping exist (PRACTITIONER-OPINION, 2026,
[arXiv 2509.12923](https://arxiv.org/html/2509.12923v2)). Deterministic grouping first; LLM
grouping as an overlay graded on a correlation golden set
([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md),
[Validation Harness](validation-harness.md#correlation-golden-set)).

### Rule Tuning
"Exclude this host; it is 80% of the FPs" is a deterministic recommendation from cardinality.
"Restructure the logic to cut FPs without losing the technique" needs reasoning. Bounded exclusion
classes proven safe by the harness can run at A3; everything else is a proposal
([UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)). Benign coding
agents now trip adversary rules; tune known-good agent signatures, never exempt risky behavior
because an agent is the parent (OBSERVED, 2026-06 telemetry,
[Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)).

### Identity Resolution
Exact joins on immutable identifiers and probabilistic record linkage resolve most records. AI
belongs in the ambiguous middle band only, adjudicating candidate pairs with cited evidence and
never auto-linking privileged accounts. Agent and workload identities are part of the same schema
([UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)).

### Corpus-Grounded Rule Drafting
Searching a rule corpus is a query; deciding whether a candidate covers the same behavior through
the same telemetry is semantic comparison (AI); validating the draft against the schema is a
query; interpreting an empty result is judgment (AI); merging is a human decision. Deterministic at
every step where it can be, AI at the two that need reading
([UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md)).

### Precomputed Context for Triage
"What is normal for this user" is a transform, not a prompt. The model reads the precomputed
profile and reasons about deviation in the context of the rule; it does not aggregate
([Entity Behavior Profile](entity-behavior-profile.md)).

### AI Inside the Rule
A model call inside detection logic is now shipping. Elastic publishes prebuilt rules that use the
ES|QL `COMPLETION` command to ask a model for a verdict over pre-aggregated, redacted data and alert
only on suspicious verdicts above a confidence threshold, for example LLM-based triage of curl and
wget activity and of correlated alerts per host (OBSERVED, public rule corpus snapshot
2026-12-30; [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/beyond-behaviors-ai-augmented-detection-engineering-with-esql-completion)).
`COMPLETION` status: verify against release notes. This fits the boundary only behind a gate:

1. A deterministic prefilter and aggregation reduce the input to a small residual.
2. Secrets are redacted and log content is treated as untrusted input (it can carry prompt
   injection).
3. The model returns a verdict and confidence; a threshold decides; the verdict is logged with its
   input.
4. A golden set grades the rule like any other AI use case, and a cost cap bounds the call volume.

Treat it as triage executed by the rule engine, not as correlation. The pattern, its delegation
ceiling (A3 inside the rule engine on residuals), and its eval are in
[UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md).

### Containment Decisioning
Choosing whether to contain needs judgment about corroboration and blast radius; executing it does
not. AI recommends with a reversibility class; a deterministic policy layer acts; humans audit
over-containment ([UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)).

---

## What Is Commodity in 2027

Do not build these as standalone projects; evaluate and govern the platform feature instead. This
list matches [section 9 of the maturity model](../maturity-model/README.md#9-what-is-commodity-in-2027)
and is labelled VENDOR-CLAIM because availability comes from vendor material (see the
[Vendor Landscape](../references/vendor-landscape.md)).

| Capability | Example of the platform feature | Where the remaining value lives |
|---|---|---|
| Natural language to query | For example, Elastic AI Assistant and NL-to-ES\|QL | Guardrails and tool governance in UC-11 |
| Single-alert triage prompt | Platform triage agents | Evaluation, calibration, and deterministic context (UC-11, entity profile) |
| Alert grouping narrative | For example, Elastic Attack Discovery | False-merge measurement and agentic session reconstruction (UC-12) |
| Cross-SIEM rule migration | For example, Elastic Automatic Migration | Semantic overlap judgment inside authoring (UC-19) |
| Prebuilt GenAI / AI-agent detection rules | Vendor rule packs | Agent-spawned alert disambiguation and environment-specific agent policy (UC-25) |

Alert summarization, enrichment narratives, and natural-language rule drafting sit in the same
bucket: Elastic's Attack Discovery drafts a detection rule for analyst approval when it finds a
coverage gap (VENDOR-CLAIM, 2026-07-31, [Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)),
and Google SecOps documents a detection engineering agent that drafts rules (VENDOR-CLAIM, docs
undated, [Google Cloud](https://cloud.google.com/solutions/agentic-soc)). Drafting is commodity;
grounding, validation, exclusion parity, and lifecycle governance are not.

A use case that claims a commodity capability as its differentiation fails the honest-boundary
test. A use case that measures, bounds, or feeds that capability with context it cannot build
itself passes it.

---

## Decision Framework

When deciding whether to use AI for a task, ask in order:

1. **Is the input structured and well-defined?** If yes, deterministic first.
2. **Is the output a fixed format with exact values?** If yes, deterministic first.
3. **Would a wrong answer be silently dangerous?** If yes, deterministic, or AI with mandatory
   human review (A2 at most).
4. **Does the task synthesize several heterogeneous inputs?** If yes, consider AI.
5. **Does it need language understanding or generation?** If yes, AI is likely right.
6. **Does it apply domain expertise to ambiguous evidence?** If yes, AI with human oversight.
7. **Does the action change production?** If yes, AI proposes and a deterministic policy acts;
   the delegation ceiling is set by reversibility, not by model confidence.
8. **Does the platform already ship it?** If yes, the work is evaluation, governance, and context,
   not a new build.
9. **Can you grade it?** If there is no golden set and no trajectory to inspect, the use case
   stays at A1 regardless of the answers above ([Validation Harness](validation-harness.md)).

The goal is not to minimize AI use; it is to maximize reliability. Deterministic methods give
guaranteed correctness; AI gives judgment where nothing else can. The combination, gated by
evidence and reversibility, is stronger than either alone. For how AI fails when these rules are
ignored, see [Where AI Fails](where-ai-fails.md).
