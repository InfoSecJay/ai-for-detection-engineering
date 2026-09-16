# Detection Program Building Blocks

How to build a detection program in 2026, block by block, and where AI belongs in each block. This is the map from "we have thousands of alerts and a pile of rules" to an operating program, with every block tied to the prerequisites, concepts, use cases, correlation tiers, and threat priorities in this repository, and to the evidence the industry published this year.

Written 2026-09-15. The blocks do not change often; the evidence and the vendor features do. Re-read the evidence sections with each research review.

---

## Why This Document Exists

The use cases in this repository answer "what does the AI do?" one workflow at a time. Teams starting or rebuilding a program ask a different question first: what are the parts, in what order do we build them, and which ones does AI actually change? Three things make 2026 the year to answer that carefully.

**Attackers log in.** Malware-free intrusions were 82% of CrowdStrike's detections (GTR 2026, vendor telemetry). Identity weaknesses were material in nearly 90% of Unit 42's investigations and 65% of initial access was identity-driven (GIRR 2026). Cloud accounts (T1078.004) led Red Canary's technique list again (TDR 2026). An endpoint-only rule program covers the minority case.

**Attackers move at machine speed.** Mandiant measured the median hand-off from initial access to a second actor at 22 seconds in 2025, down from more than eight hours in 2022 (M-Trends 2026). CrowdStrike claims a 29-minute average breakout with a 27-second fastest case (GTR 2026). Google's threat intelligence group documented an actor that compromised a cloud resource, then planned, built, and ran an agent-enabled credential-harvesting campaign in under six hours. Rules that need a human to chain three low alerts are too slow; composites, building blocks, and precomputed entity context have to be first-class.

**AI is being sold as the answer and trusted as the risk.** 94% of organizations use LLMs; 14% have made AI central to security strategy; 53% trust AI even for narrow actions; 35% name AI itself their top risk (Arctic Wolf 2026 Trends Report, survey of 1,350 leaders). Only 37% of SANS AI Survey respondents trust AI's detection and response ability, and governance is "recognized as important far more often than it's actually formalized" (2026-08-17). The practitioners who have run it in production say the same thing from different angles: investigation, triage, and hunting are the right targets for autonomy and enforcement is not (Florian Roth, 2026-08-12); bolting AI onto a legacy SOC yields marginal gains because organization design is the bottleneck (Anton Chuvakin, 2026-06); claims must be proven with full attack-to-alert evaluations, not demos (Zack Allen, 2026-09-03); detections have to be re-authored so agents can consume them (Jack Naglieri, 2026-05-12).

The blocks below are the answer to all three at once. Each one is mostly deterministic. The AI contribution is named precisely, and it is never the foundation.

---

## The Ten Blocks at a Glance

| # | Block | Deterministic core | Where AI adds value | Start here |
|---|---|---|---|---|
| 1 | Telemetry and data foundations | Parsing, normalization, field population, retention, cost tiering | Parser and mapping generation for new sources; drift diagnosis | [Pillar 1](../prerequisites/01-data-foundations.md), [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md), [UC-29](../use-cases/strategic/29-siem-cost-data-tiering.md) |
| 2 | Identity and entity resolution | Canonical key, account typing, enrichment at ingest, entity store | Adjudicating ambiguous links; classifying account type; agent identity mapping | [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md), [identity resolution pattern](../correlation-rules/identity-resolution-pattern.md) |
| 3 | Content lifecycle (detection-as-code) | Repository, CI validation, tests, provenance, ATT&CK mapping | Corpus-grounded drafting, semantic review, guide generation, re-mapping | [Pillar 4](../prerequisites/04-technology-stack.md), [UC-34](../use-cases/rule-content-engineering/34-corpus-grounded-detection-engineering.md), [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-31](../use-cases/rule-content-engineering/31-detection-content-provenance.md) |
| 4 | Coverage model and threat-informed roadmap | Rule-to-technique joins, scoring math, corpus and coverage queries | Reading the landscape; ranking with evidence; narrative | [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md), [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), [threat priorities](threat-priorities-2026-2027.md) |
| 5 | Signal layering: building blocks, correlation, risk | Two-layer rule architecture, risk accumulation, six correlation tiers | Narrating clusters; none in the join itself | [Alert correlation patterns](../concepts/alert-correlation-patterns.md), [correlation catalog](../correlation-rules/correlation-rule-catalog.md) |
| 6 | Alert handling: context, triage, investigation | Precomputed entity profiles, enrichment, routing | Verdicts on the ambiguous middle; dynamic investigation; narrative | [UC-32](../use-cases/ai-assisted-triage/32-entity-behavior-profile.md), [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [UC-14](../use-cases/ai-assisted-triage/14-agentic-investigation-execution.md) |
| 7 | Feedback and tuning loop | Structured dispositions, metrics, cardinality proxies | Contextual tuning proposals; drift diagnosis; closed loop with guardrails | [Pillar 5](../prerequisites/05-metrics-and-feedback.md), [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md), [UC-30](../use-cases/alert-analysis/30-self-optimizing-tuning.md) |
| 8 | Validation and testing | Golden sets, regression gates, emulation, benign sets | Test selection, failure diagnosis, synthetic data, evasion variants | [Validation harness](../concepts/validation-harness.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md), [UC-23](../use-cases/rule-content-engineering/23-synthetic-detection-testing-data.md) |
| 9 | Governance, safety, and provenance | Error budget, artifact set, tool allow-lists, signing | Detecting on the program's own agents; audit narration | [Where AI fails](../concepts/where-ai-fails.md), [Adversarial AI](../concepts/adversarial-ai-considerations.md), [Governance mapping](governance-mapping.md), [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) |
| 10 | People and operating model | Roles, handoffs, training, cadence | None directly; everything above fails without it | [Pillar 2](../prerequisites/02-process-maturity.md), [Pillar 3](../prerequisites/03-human-element.md), [Deployment roadmap](deployment-roadmap.md) |

The order is not arbitrary. Blocks 1 and 2 are the ground everything else stands on. Blocks 3 and 4 decide what gets built. Block 5 turns rules into signal. Block 6 is what most people mean by "AI in the SOC" and is the last thing to build, not the first. Blocks 7 through 10 are what keeps it running.

---

## Block 1: Telemetry and Data Foundations

**What it is.** Every log source parsed into a normalized schema (ECS, CIM, ASIM, OCSF) with the common entity fields populated above 95%, enrichment available at ingest and at alert time, retention that covers the analysis window, and a cost model that decides what is hot, what is cold, and what is dropped. [Pillar 1](../prerequisites/01-data-foundations.md) is the standard; [UC-29](../use-cases/strategic/29-siem-cost-data-tiering.md) is the cost side.

**Why it is first.** Every AI use case in this repository reasons over fields. A field that is populated 60% of the time produces a confident wrong answer 40% of the time. Elastic's own internal SOC states the operating rule in one sentence: "any check that can be resolved by a query should be a query" (2026-07-02), and a query is only as good as the field it filters on.

**What changed in 2026.** The logs to own moved. The [threat priorities](threat-priorities-2026-2027.md) name them per item: identity provider sign-in and audit logs at full fidelity (device-code and ROPC protocol fields, consent grants, federation changes), Microsoft 365 unified audit, SaaS event monitoring (Salesforce, Snowflake, Databricks), GitHub audit and CI runner telemetry, coding-agent and MCP telemetry (Sentinel's CopilotActivity table and Agent 365 connector, Anthropic and OpenAI organization audit logs, Bedrock invocation logs, endpoint process lineage for agent CLIs), driver-load and EDR tamper events, ESXi and vCenter syslog, appliance audit at verbosity. Sysmon became a native optional Windows feature serviced through Windows Update. Vendors shipped the connectors; the team has to turn them on and check field population.

**Where AI adds value.** [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md): generating ingest configurations and schema mappings from vendor documentation and samples, and diagnosing field-population drift. Elastic's Automatic Import (GA since 9.0, analyzing up to 1,000 sample documents in 9.4) is the productized form. Everything else in this block is pipelines.

**Done looks like.** A field-population dashboard per source, an intake process no source bypasses, retention of 90 days hot and 12 months searchable, and a per-source cost line the detection team can see.

---

## Block 2: Identity and Entity Resolution

**What it is.** One canonical key per real-world principal, stamped on every identity-bearing event and alert at ingest; every principal typed as human, service, machine, workload, agent, or shared; asset criticality and privilege as first-class attributes; and the platform's entity store enabled and fed. [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) is the program component; the [identity resolution pattern](../correlation-rules/identity-resolution-pattern.md) is the index and pipeline; the [domain-aware entity framework](../concepts/domain-aware-entity-framework.md) says which field is "the user" per source.

**Why it is second.** Because attackers log in, and because a correlation rule that joins email alerts to endpoint alerts on `user.name` silently emits nothing when the two domains spell the user differently. Every entity-centric use case (UC-02, UC-09, UC-11, UC-32, the whole correlation catalog) inherits the quality of this block.

**What changed in 2026.** The identity market consolidated around detection: Okta acquired Permiso (2026-07-30, about $200M), Cisco acquired Astrix, SailPoint acquired Entro, Cyera signed for Oasis, Palo Alto Networks closed CyberArk, Silverfort bought Fabrix, Snowflake bought Natoma. Microsoft's Entra Agent ID reached general availability by May and Okta's Agent SSO on Cross App Access on 2026-08-24, which means AI agents now have vendor-defined identity objects and no neutral schema. Elastic's entity store and entity resolution shipped in 9.4; Defender for Identity added an NHI inventory with a "Used by AI agents" column. SpecterOps extended BloodHound attack-path management to agentic identities (2026-07-28) and "identity as the new perimeter" was the theme of its 2026 conference. NIST SP 800-63-4, finalized July 2025, still covers humans only.

**Where AI adds value.** Bounded and adjudicative: the ambiguous middle band of probabilistic record linkage (the OpenSanctions Pairs benchmark shows rules over-match and models struggle with transliteration, so hybrid wins), schema mapping for new identity sources, account-type classification with human confirmation, agent identity normalization, and fragmentation narratives for the identity team. Never the merge decision on a privileged account.

**Done looks like.** Resolution rate above 95% on identity-bearing events, a monthly link-precision audit, `identity_class` on every principal, agents in the lookup with an owner and a tool allow-list, and an IAM co-owner with a name.

---

## Block 3: Content Lifecycle (Detection-as-Code)

**What it is.** Rules as code in a repository with CI validation, tests, structured metadata, ATT&CK mapping, provenance, and a review gate. [Pillar 4](../prerequisites/04-technology-stack.md) sets the minimum; [UC-31](../use-cases/rule-content-engineering/31-detection-content-provenance.md) covers signing and attribution; the use-case template's required metadata (title, id, status, description, references, ATT&CK tags, logsource, false positives, level) is the floor for every rule.

**Why it is third.** Because "search before create" and "validate before propose" are only possible against a corpus you can query and a pipeline that rejects what fails. The public corpus is now queryable too: 15,689 rules from 13 repositories behind Detection Explorer's API and 9,753 behind Haag's Security Detections MCP.

**What changed in 2026.** Vendors put the loop in the product: Elastic's AI rule creation previews the generated ES|QL against live data before saving (9.4, ES|QL only), Splunk's Detection Builder agent drafts but cannot save or change status, Panther delivers rules as pull requests with generated tests, Sentinel turns saved KQL into deterministic MCP tools. Community practitioners published the operating rules: Haag's pipeline refuses to open a pull request until atomics ran or telemetry was simulated, the SIEM validated, and the corpus was searched (2026-02-02); LimaCharlie's pipeline puts a validation gate between every stage and a fresh model instance in review. ATT&CK v19 (April 2026) split Defense Evasion into Stealth and Defense Impairment and merged T1562 into T1685; Elastic's detection-rules tooling ships multi-version threat mappings (v18 for stacks through 9.4, v19 for 9.5 and later). Detection Strategy and Analytic objects from v18 are a free catalog of what to write; no public repository maps rules to them yet.

**Where AI adds value.** [UC-34](../use-cases/rule-content-engineering/34-corpus-grounded-detection-engineering.md) is the tool layer: corpus search, overlap verdicts, drafting in the corpus's conventions, validation interpretation, draft pull requests. [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) drafts; [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) reviews semantics the linter cannot; [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) writes the investigation guide that Block 6 will need; [UC-17](../use-cases/rule-content-engineering/17-rule-comparison-and-gap-analysis.md) compares across languages; [UC-24](../use-cases/rule-content-engineering/24-cross-siem-rule-migration.md) migrates corpora; [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) re-maps to v18 and v19 objects. Florian Roth's caution from late 2025 still applies: the easy cases produce false confidence and the hard cases produce subtly broken rules, which is why the review gate is human.

**Done looks like.** No rule reaches production outside the pipeline, every rule has a test or a documented reason it cannot, every rule carries provenance, and the corpus search is a required step in the pull-request checklist.

---

## Block 4: Coverage Model and Threat-Informed Roadmap

**What it is.** A scored view of what the program detects, by technique and by domain, and a quarterly ranking of what to build next, with evidence. [Signal quality scoring](../concepts/signal-quality-scoring.md) and [detection confidence scoring](../concepts/detection-confidence-scoring.md) are the math; [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md) through [UC-09](../use-cases/posture-assessment/09-cross-domain-detection-coverage.md) are the posture use cases; [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md) is the roadmap method and [threat priorities 2026-2027](threat-priorities-2026-2027.md) is its worked example; [UC-28](../use-cases/posture-assessment/28-compliance-detection-mapping.md) is the compliance view.

**Why it matters.** "We have a rule for T1078" is not coverage. The public corpus touches 82% of ATT&CK techniques with at least one rule and the weakest tactics are defense impairment, resource development, and reconnaissance; Cribl's framing of the CardinalOps acquisition claims about 13% of SIEM rules fail silently. A coverage model that counts rules without scoring them is a dashboard, not a model.

**What changed in 2026.** The threat priorities ranked fifteen items from four research tracks and a 14,964-rule corpus export: identity takeover via AiTM and device code, AI agents and MCP as target and attacker, developer and CI supply chain, SaaS-to-SaaS OAuth theft, edge appliances, vishing and help-desk social engineering, RMM as payload, ClickFix and the browser as endpoint, EDR killers, hypervisors and backup, Kubernetes and cloud non-human identities, AD and AD CS, mass web-app exploitation, infostealers and macOS, OT boundary. Public authors shipped composites for almost none of them; the gap is sequences, not primitives.

**Where AI adds value.** Reading forty reports with citations, labelling observed versus predicted, drafting logs-to-own and what-to-build per item, arguing the ranking, and writing the quarterly diff (UC-35). Narrating per-technique health and observable diversity (UC-06). Synthesizing CTI into gap priorities for a named actor (UC-07). The scores stay arithmetic.

**Done looks like.** A per-technique confidence tier that leadership has seen, a ranked backlog with sources that sprint planning consumes, and a quarterly diff that says what shipped against it. This is DEBMM Tier 2: gap analysis as a deliverable.

---

## Block 5: Signal Layering: Building Blocks, Correlation, Risk

**What it is.** A two-layer rule architecture: building blocks that produce signal without paging anyone, and correlation rules that consume them into analyst-facing incidents by entity, kill chain, risk accumulation, and novelty. [Alert correlation patterns](../concepts/alert-correlation-patterns.md) is the survey; the [correlation rule framework](../concepts/correlation-rule-framework.md) and the [55-rule catalog](../correlation-rules/correlation-rule-catalog.md) across six tiers are the implementation; [cross-rule deduplication](../correlation-rules/cross-rule-deduplication.md) keeps overlapping fires from becoming duplicate incidents.

**Why it matters.** This is the block that answers "what do we do with thousands of alerts." High-volume indicator rules become low-weight risk contributors instead of queue items (the Splunk risk-based alerting pattern; Elastic's entity risk engine; Sentinel UEBA). Every top item in the threat priorities is a sequence: device-code grant then inbox rule; connected app consent then bulk export; postinstall then credential read then egress; EDR alert then telemetry loss. Composites are where the 2026 gap is.

**What changed in 2026.** Elastic published thirty-plus "higher-order" ES|QL rules that run over the alerts index (entity correlation, first-seen rule per entity, cross-domain joins) and reported them producing 20 to 30 incidents a day (2026-04-02), which is the same shape as Tiers 1, 4, and 6 of the catalog. ES|QL gained per-aggregation `WHERE`, `LOOKUP JOIN` (GA 9.1), `INLINE STATS` (GA 9.3), `FORK` (GA 9.4), and `FROM` subqueries (GA 9.5). Elastic's own entity store moved from transforms to ES|QL pipelines. ATT&CK v19's Stealth versus Defense Impairment split changes tactic-diversity counts in kill-chain rules.

**Where AI adds value.** Almost nowhere in the join. [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) narrates a cluster the SIEM already correlated. Elastic's `COMPLETION` command puts an LLM verdict inside a higher-order rule (GA 9.3, 100-row cap), which is UC-11 executed by the rule engine; treat it as a triage step, not a correlation step.

**Done looks like.** Every "what to build" idea in the roadmap carries an A, BB, or D label (alert, building block, dashboard or hunt) at ideation; the catalog's Tier 1 and Tier 3 rules are live with tuned thresholds; the deduplication spec runs before anything reaches an analyst or an agent.

---

## Block 6: Alert Handling: Context, Triage, Investigation

**What it is.** The path from a correlated incident to a decision. Precomputed entity context ([UC-32](../use-cases/ai-assisted-triage/32-entity-behavior-profile.md)) in one tool call; deterministic enrichment and routing; an LLM verdict on the ambiguous middle ([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)); natural-language query for analysts ([UC-13](../use-cases/ai-assisted-triage/13-natural-language-alert-query.md)); dynamic investigation when the path is not known in advance ([UC-14](../use-cases/ai-assisted-triage/14-agentic-investigation-execution.md)). The [agentic SOC architecture](../concepts/agentic-soc-architecture.md) sets the four-phase progression from narration to autonomous triage with spot checks.

**Why it is sixth, not first.** Because it consumes everything above it. A verdict without entity context, without a canonical key, without the rule's investigation guide, and without structured prior dispositions is a coin flip in confident prose.

**What changed in 2026.** The evidence arrived. Elastic's internal SOC reported triage accuracy moving from 60% to 92% once agents received the rule's investigation guide and 30 days of closure reasons (2026-08-25); a specialized-agent design at $0.69 per Windows investigation versus $3.42 for a unified agent (2026-07-24); LLM calls per alert cut from 19 to between 7 and 9 with stopping checklists and no-requery rules (2026-07-27). Elastic 9.5 ships Alert Zero: a managed alert-analysis workflow that writes a true-positive, false-positive, or inconclusive note with confidence and rationale onto the alert, with optional auto-close of high-confidence false positives. Florian Roth's line for the whole block: reasoning and enforcement must be architecturally separated, because in enforcement "every wrong assessment can become a production incident" (2026-08-12). Every major vendor now sells a triage agent (Microsoft, Google, Splunk, CrowdStrike, SentinelOne, and the startups); the [deployment roadmap](deployment-roadmap.md) carries the build-versus-buy matrix.

**Where AI adds value.** Weighing ambiguous signals together, refusing the "matches history" shortcut, explaining the verdict with cited fields, and deciding what to look at next. Not enrichment, not routing, not the baseline arithmetic.

**Done looks like.** Every verdict cites profile fields and honors the profile's reliability flags; calibration is measured (expected calibration error per confidence band); spot-check rates on auto-closures are enforced; response actions require a human or a separately approved playbook.

---

## Block 7: Feedback and Tuning Loop

**What it is.** Structured dispositions on every closed alert, metrics with baselines, and a loop that turns triage outcomes into tuning work orders. [Pillar 5](../prerequisites/05-metrics-and-feedback.md) is the standard. [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), [UC-02](../use-cases/alert-analysis/02-entity-cardinality-noise-analysis.md), [UC-04](../use-cases/alert-analysis/04-detection-drift-monitoring.md), and [UC-05](../use-cases/alert-analysis/05-temporal-pattern-detection.md) measure; [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) proposes; [UC-30](../use-cases/alert-analysis/30-self-optimizing-tuning.md) closes the loop with guardrails; [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) looks at the analysts.

**Why it matters.** The disposition field is the most valuable input in the whole program. UC-32's alert history layer, UC-30's closed loop, Elastic's 60-to-92% result, and the entity cardinality proxy that stands in when dispositions are missing all depend on it. If analysts close tickets with "fixed it," none of that works.

**What changed in 2026.** Vendors productized the closed loop (Hunters, Prophet, Intezer, LimaCharlie). Elastic added closing reasons synced to alerts and a rule change history with restore (GA 9.5). The shared daily grain (user x rule x day) lets one transform serve both per-rule tuning and per-entity triage.

**Where AI adds value.** Interpreting entity concentration in the context of rule intent, drafting the tuning change with a safety assessment, diagnosing why a rule went silent, and, in the closed-loop variant, predicting blast radius and deciding when to stop. The counts and the deployment are deterministic.

**Done looks like.** Disposition and closure reason mandatory on every close; a weekly tuning backlog generated from data; revert rate on tuning changes tracked; and a documented false-negative budget for every tightening.

---

## Block 8: Validation and Testing

**What it is.** Golden sets for every AI use case, regression gates in CI, emulation-backed rule validation, and a benign set that has met dangerous-looking benign traffic. The [validation harness](../concepts/validation-harness.md) is the spec; [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md) orchestrates real tests; [UC-23](../use-cases/rule-content-engineering/23-synthetic-detection-testing-data.md) generates events when execution is not possible; the [examples](../examples/) directory holds the runnable shape.

**Why it matters.** Evaluation is the 2026 battleground. Zack Allen: AI SOC claims must be proven with realistic, full attack-to-alert scenarios, not toy tests (2026-09-03). Josh Waldrep: "a detection earns its false-positive rate by staying calm when benign traffic looks like an attack" (2026-07-22). Elastic published its own benchmarking method (three suites, blind scoring, a per-capability model matrix that says any model scoring 5 or below out of 10 is not recommended). Microsoft's CTI-REALM remains the public end-to-end benchmark for rule generation.

**Where AI adds value.** Selecting tests per rule, diagnosing why a rule did not fire, generating evasion variants and realistic false-positive data, and interpreting empty results. Never grading its own homework: the golden set is hand-curated and the gate is deterministic.

**Done looks like.** A golden set per deployed use case with `must_cite` and `must_not_invent` lists, a hard gate on reliability-flag handling, nightly regression against the pinned model, and a benign set sourced from production, not synthesized.

---

## Block 9: Governance, Safety, and Provenance

**What it is.** The error budget, the six-artifact governance set per use case, tool allow-lists and read-only defaults for every agent, signing and attribution for content, and detections on the program's own AI. [Where AI fails](../concepts/where-ai-fails.md) and [adversarial AI considerations](../concepts/adversarial-ai-considerations.md) are the failure and threat models; [governance mapping](governance-mapping.md) covers NIST AI RMF, IR 8596, COSAiS, CSA AICM, ISO 42001, and the EU AI Act; [privacy and data handling](privacy-and-data-handling.md) decides what leaves; [UC-31](../use-cases/rule-content-engineering/31-detection-content-provenance.md) signs content; [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) detects on agents, including yours.

**Why it matters.** The program's own agents are principals with tools. The MCP tool-poisoning benchmark cited by the CSA reports a 36.5% average attack success rate across twenty models; IDE auto-execution bugs across major coding agents were disclosed through mid-2026; a public post-mortem showed a detection-validation agent editing forwarder configuration unprompted. Skills and agent definitions are now a second supply chain (SpecterOps shipped 79 skills and 22 agent definitions on 2026-09-02; CrowdStrike reported 131 poisoned AI framework packages). The EU AI Act's high-risk obligations, originally due 2026-08-02, were pushed to 2027-12-02 for Annex III systems by the June 2026 Digital Omnibus agreement (provisional pending Official Journal publication); the logging and risk-management duties still arrive, later.

**Where AI adds value.** Goal-hijack verdicts over agent traces, audit-trail narration, provenance inference for legacy content. The controls themselves are configuration.

**Done looks like.** A CISO-approved error budget, the governance artifact set on file per use case, MCP configuration reviewed as code, no write tools in CI agents, every skill pinned and inventoried, and the program's agents visible in UC-33's lookup with an owner.

---

## Block 10: People and Operating Model

**What it is.** Codified workflows with explicit AI-to-human handoff criteria ([Pillar 2](../prerequisites/02-process-maturity.md)), redefined roles ([Pillar 3](../prerequisites/03-human-element.md)): detection engineers as AI logic editors and system architects, analysts as agent supervisors, a RACI that names who is accountable when the agent is wrong, and a cadence: weekly tuning, quarterly roadmap, semi-annual research review.

**Why it matters.** Chuvakin's 2026 series says it plainly: adding AI to a 2003-shaped SOC "will produce marginal results at best"; the constraint is organizational. Naglieri's counterpart: detections written as step-by-step human runbooks fail when agents consume them; they need threat-model criteria and judgment logic. John Strand's counterweight: fundamentals first, "successful defenders need more than just AI tools."

**Where AI adds value.** Nowhere directly. This block is what decides whether any of the others produce value.

**Done looks like.** Investigation guides exist for the top rules and are written for both readers; handoff triggers are documented (blast radius, uncertainty, sensitivity); analysts are trained to grade AI output; and leadership has signed the error budget.

---

## Build Order

The [deployment roadmap](deployment-roadmap.md) phases this by SOC size and carries the use-case dependency graph and promotion criteria. At block level, the order that avoids rework:

| Stage | Blocks | What you have at the end | Threat priorities you can now act on |
|---|---|---|---|
| 1. Ground | 1, 2, 10 (roles and handoffs) | Normalized telemetry with population monitoring; canonical identity key and account typing; named owners | Logs-to-own for identity (item 1), agents (2), supply chain (3), SaaS (4) turned on and measured |
| 2. Content | 3, 4, 8 (golden sets) | Detection-as-code with CI, corpus search in the checklist, a scored coverage model, a ranked backlog | Composites for the top five items drafted, validated, and labeled A/BB/D |
| 3. Signal | 5, 7 | Building blocks and Tier 1 and 3 correlation live; dispositions structured; tuning backlog from data | Sequences for device code, OAuth supply chain, EDR-then-telemetry-loss, RMM-then-discovery in production |
| 4. Handling | 6, 9 | Entity profiles feeding triage verdicts with calibration; investigation agent read-only; governance artifacts filed; the program's agents monitored | Triage keeps pace with the composites; AI agent telemetry (item 2) detected on |
| 5. Operate | 7, 8, 10 (cadence) | Closed loop with guardrails; continuous validation; quarterly research and roadmap refresh | Ranking re-run when the Google forecast (Nov) and the Elastic threat report (Oct) land |

A team that starts at stage 4 because a vendor sold it a triage agent will find, three months in, that the agent is aggregating on fragmented identities from unnormalized telemetry with no dispositions to learn from. The [deployment roadmap](deployment-roadmap.md) says the same thing with use-case numbers.

---

## Maturity Mapping

Elastic's DEBMM and Kyle Bailey's Detection Engineering Maturity Matrix remain the reference frames; SANS's 2026 survey frames the profession around accuracy, automation, and AI adoption. Per block:

| Block | DEBMM Tier 1 (Basic) | Tier 2 (Intermediate) | Tier 3+ (Advanced) |
|---|---|---|---|
| 1 Telemetry | Sources parsed; retention set | Field population monitored; intake process | Cost-aware tiering with detection-impact modeling |
| 2 Identity | Lookup exists; humans resolved | NHIs typed; resolution rate measured | Agents typed with owners; link precision audited |
| 3 Content | Rules in Git with metadata | CI validation and tests; provenance | Corpus-grounded drafting; v18/v19 mapping; signed content |
| 4 Coverage | Rule-to-technique map | Scored confidence tiers; quarterly ranked backlog | Actor-driven gap analysis; compliance mapping; external validation |
| 5 Signal | Building blocks separated from alerts | Entity and risk correlation live; dedup | Kill-chain, novelty, and campaign tiers tuned |
| 6 Handling | Enrichment automated; guides for top rules | Entity profiles; verdicts in shadow mode | Calibrated verdicts with spot-checked auto-close; read-only investigation agent |
| 7 Feedback | Dispositions mandatory | Tuning backlog from data; drift monitored | Closed loop with rollback guardrails |
| 8 Validation | Golden set for first use case | Regression gates in CI; emulation-backed | Continuous validation; benign set from production |
| 9 Governance | Error budget; privacy posture | Governance artifact set per use case | Agents monitored as principals; signed supply chain |
| 10 People | Roles named | Handoffs documented; training delivered | Cadence institutionalized; research review feeds roadmap |

---

## Ten Questions to Ask Before Adding AI to a Block

1. Is the field the AI will reason over populated above 95%? (Block 1)
2. Does the entity in the alert resolve to one principal with a known class? (Block 2)
3. Can the rule be found, tested, and traced in the repository? (Block 3)
4. Do we know which technique this closes a gap in, and how well? (Block 4)
5. Is this signal a building block, an alert, or a hunt, and is it labeled? (Block 5)
6. Does the triage step receive precomputed context, or compute it? (Block 6)
7. Will the outcome be recorded as a structured disposition? (Block 7)
8. Is there a golden set, and does it include dangerous-looking benign cases? (Block 8)
9. Which tools can the agent call, with what token, and who reviews its config? (Block 9)
10. Who is accountable when it is wrong, and have they agreed to the error rate? (Block 10)

A "no" on any of them is the next thing to build, and it is not the AI.

---

## References

Industry positions and evidence cited above, all 2026 unless noted:

- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12)
- Anton Chuvakin, [Stop Building a 2003 SOC with AI, Part 1](https://medium.com/anton-on-security/stop-building-a-2003-soc-with-ai-a-modern-people-process-framework-part-1-7220513c9de1) (2026-06) and [Part 3](https://medium.com/anton-on-security/stop-building-a-2003-soc-with-ai-local-context-failure-modes-and-your-path-part-3-bd6e7e7e8751) (2026-08)
- Zack Allen, [Detection Engineering Weekly 169: Realistic AI SOC evaluation scenarios](https://www.detectionengineering.net/p/dew-169-realistic-ai-soc-evaluation) (2026-09-03); Josh Waldrep in [DEW 164: Your benign set stinks](https://www.detectionengineering.net/p/dew-164-your-benign-set-stinks-openai) (2026-07-22)
- Jack Naglieri, [Closing the Alert vs. Closing the Loop](https://www.detectionatscale.com/p/ep-77-how-ai-is-reinventing-the-soc) (2026-05-12)
- SpecterOps, [Demystifying Agent Tradecraft: Introducing SpecterOps Skills](https://specterops.io/blog/2026/09/02/specterops-skills/) (2026-09-02) and [Attack Path Management Across Hybrid and Agentic AI Workflows](https://specterops.io/news/specterops-extends-attack-path-management-across-hybrid-and-agentic-ai-workflows/) (2026-07-28); Jared Atkinson, [Introducing the Funnel of Fidelity](https://posts.specterops.io/introducing-the-funnel-of-fidelity-b1bb59b04036) (2019)
- Justin Elze, [AI Offense is Not Noclip Mode](https://trustedsec.com/blog/ai-offense-is-not-noclip-mode) (2026-08-13)
- John Strand, [SOC Core Skills in the Age of AI](https://www.antisyphontraining.com/product/soc-core-skills-with-john-strand/) (2026)
- Arctic Wolf, [2026 Trends Report: AI trust gap](https://www.globenewswire.com/news-release/2026/07/28/3334357/0/en/Arctic-Wolf-2026-Trends-Report-Reveals-AI-Trust-Gap-as-Organizations-Race-to-Modernize-Security-Operations-for-the-Age-of-AI.html) (2026-07-28)
- SANS, [State of Detection Engineering 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) (2026-06-03); Swimlane, [A SOC Leader's Guide to the 2026 SANS AI Survey](https://swimlane.com/blog/sans-ai-2026-soc-trust/) (2026-08-17)
- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026/); Google Threat Intelligence Group, [From Prompting to Autonomy](https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai/)
- CrowdStrike, [2026 Global Threat Report findings](https://www.crowdstrike.com/en-us/blog/crowdstrike-2026-global-threat-report-findings/) and [2026 Threat Hunting Report](https://www.crowdstrike.com/en-us/blog/crowdstrike-2026-threat-hunting-report/) (2026-08-03); Unit 42, [Global Incident Response Report 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/); Red Canary, [2026 Threat Detection Report](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/)
- Elastic Security Labs, [How we took AI alert triage from 60% to 92% accuracy](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) (2026-08-25), [Inside Elastic InfoSec's agentic SOC](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-elastic-workflows) (2026-07-02), [5x cost reduction](https://www.elastic.co/security-labs/blog/agentic-soc-token-budget-architecture) (2026-07-24), [60% fewer LLM calls](https://www.elastic.co/security-labs/blog/ai-agent-optimization-production-scale) (2026-07-27), [Higher-order detection rules](https://www.elastic.co/security-labs/blog/higher-order-detection-rules) (2026-04-02), [Alert Zero](https://www.elastic.co/security-labs/blog/agentic-soc-alert-triage-alertzero) (2026-07-31), [Benchmarking the agentic SOC](https://www.elastic.co/security-labs/threat-command/llm-benchmarking-agentic-soc) (2026-08-04)
- Elastic, [DEBMM](https://www.elastic.co/security-labs/elastic-releases-debmm); Kyle Bailey, [Detection Engineering Maturity Matrix](https://github.com/k-bailey/detection-engineering-maturity-matrix)
- Cribl, [What the CardinalOps acquisition means](https://cribl.io/blog/what-the-cardinalops-acquisition-means-for-you/) (2026-07); CSA, [MCP tool poisoning and auto-execution](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-auto-execution-20260701/) (2026-07-01); Kyrre Wahl Kongsgard, [End-to-end detection validation](https://blog.cauchy.org/blog/detection-validation/) (2026-07)
- Michael Haag, [Security Detections MCP workflow lessons](https://raw.githubusercontent.com/MHaggis/Security-Detections-MCP/main/.cursor/agents/WORKFLOW-LESSONS.md) (2026-02-02); Detection Explorer, [API](https://detectionexplorer.io/api/docs)
