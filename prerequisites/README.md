# Prerequisites: The Six Pillars of an AI-Ready Detection Program

## Why This Section Exists

Before an agent triages alerts, drafts rules, or recommends containment, a harder question needs an answer: **is the detection program ready for AI at all, and for how much of it?**

The [2027 Maturity Model](../maturity-model/README.md) answers with two axes and one gating rule. Axis 1 is the DEBMM tier (0 Foundation to 4 Expert): what the detection practice can do. Axis 2 is the AI delegation level (A0 Manual, A1 Assist, A2 Propose, A3 Act within guardrails, A4 Delegated): how much of a behavior AI performs. The gating rule:

> The AI delegation level of a behavior may not exceed what the underlying DEBMM behavior supports, and any action that changes production is capped by its reversibility.

The six pillars below are the concrete things that "supports" means. Each item is tagged with the DEBMM tier at which it becomes a **hard gate** (without it, AI output is untrustworthy or unsafe) and the tiers at which it is **nice to have** (it accelerates, but its absence does not make AI unsafe). The [Readiness Checklist](readiness-checklist.md) turns them into per-tier gates; the [Self-Assessment](../maturity-model/self-assessment.md) scores them alongside DEBMM behaviors.

---

## The Six Pillars

| # | Pillar | Core question | Hard from | Gates delegation |
|---|---|---|---|---|
| 1 | [Data Foundations](01-data-foundations.md) | Can machines query complete, normalized, timely security data, including AI and agent telemetry? | Tier 0 | Every level above A0 |
| 2 | [Process Maturity](02-process-maturity.md) | Are workflows, dispositions, and the response-autonomy policy codified? | Tier 1 | A2 (structured dispositions), A3 (response policy) |
| 3 | [Human Element](03-human-element.md) | Are reviewers trained, accountable, and resourced for the volume AI produces? | Tier 1 | A2 (reviewer capacity), A3 (error budget) |
| 4 | [Technology Stack](04-technology-stack.md) | Is detection content code, are tools API-driven, and is commodity AI bought rather than rebuilt? | Tier 0 | A2 (detection-as-code for any AI-authored content) |
| 5 | [Metrics and Feedback](05-metrics-and-feedback.md) | Can you measure what got better, including false negatives and validation speed? | Tier 1 | A2 (baselines), A3 (evidence for promotion) |
| 6 | [Agent Infrastructure](06-agent-infrastructure.md) | Does each agent have an identity, a scoped credential, an enforced gate, an immutable audit trail, and an eval it must pass? | Tier 0 (policy), Tier 1 (credentials) | A2 (read-only scope), A3 (gates, audit, eval) |

Pillar 6 is new for 2027. The original five predate agents that act; the controls that keep an acting agent safe (identity, approval gates outside the prompt, audit, eval gates, securing the AI stack itself) are now the gating prerequisites in CISA's agentic guidance, the UK NCSC's position, and Florian Roth's reasoner/actuator argument (sources in the pillar).

---

## Delegation Levels and What They Require

Use this table to answer "may we run this behavior at this level yet?" Each row assumes the rows above it.

| Delegation | Minimum DEBMM support | Pillar items that must be in place |
|---|---|---|
| A0 Manual | -- | None |
| A1 Assist | Tier 0 | AI use and data-handling policy; sanctioned tool inventory; AI stack in the threat model (P6); normalized schema (P1); rules in version control (P4) |
| A2 Propose | Tier 1 for the behavior | Read-only scoped agent credentials and versioned prompts (P6); detection-as-code with parse and test CI (P4); structured dispositions (P2); baselines (P5); trained reviewers with planned capacity (P3); field-population monitoring and identity resolution (P1) |
| A3 Act within guardrails | Tier 2 for the behavior | Per-agent identity and NHI registry; approval gates in the integration layer; immutable audit log; eval harness as release gate; kill switch (P6); error budget (P3); FP reduction measured with no coverage loss (P5); bounded, reversible, test-covered action class |
| A3 for containment | Tier 4 | Response policy classifying actions by reversibility and blast radius; pre-authorized playbooks with post-review (P2); latency SLO (P1); over-containment rate tracked (P5); self-hosted IR model (P6) |
| A4 Delegated | Tier 4 | PREDICTED for 2027. Investigation and evidence collection only, never production changes. Independent audit of agent decisions and an evidence-driven promotion and demotion log |

The behavior-level ceilings for each use case are in its Maturity Placement section; the promotion gates and demotion triggers are in the [Roadmap](../maturity-model/roadmap.md).

---

## Hard vs Nice-to-Have Matrix

"H" = hard gate at that tier. "N" = nice to have. "--" = not yet relevant. Detail and examples are in each pillar document.

| Pillar | Item | T0 | T1 | T2 | T3 | T4 |
|---|---|---|---|---|---|---|
| 1 Data | Normalized schema (ECS in the Elastic example); process ancestry and command lines; cloud audit; identity logs | H | H | H | H | H |
| 1 Data | Field-population monitoring; canonical identity key; mapping tests; asset and identity context at query time | N | H | H | H | H |
| 1 Data | Agent-descendant flag; AI platform audit logs; rule dependency map; retention floor for 30-day accumulation | -- | N | H | H | H |
| 1 Data | Event-to-alert latency SLO; agent hooks, AI gateway, and MCP telemetry; lake or pipeline tiering | -- | -- | N | H | H |
| 2 Process | Structured triage runbooks; structured dispositions with reason codes, including agent closures | N | H | H | H | H |
| 2 Process | AI-human handoff criteria per workflow; verification process for AI-produced artifacts; rule signing | -- | N | H | H | H |
| 2 Process | VulnOps interface (exposure and KEV feed to detection engineering); FN triage process | -- | -- | N | H | H |
| 2 Process | Response-autonomy policy by reversibility and blast radius; pre-authorized containment playbooks | -- | -- | -- | N | H |
| 3 Human | Analysts trained to review AI output, not just accept it; named owner per AI workflow | N | H | H | H | H |
| 3 Human | Reviewer capacity planned against AI output volume; AI error budget approved | -- | N | H | H | H |
| 3 Human | Junior development path that is not review-only; agent supervision and trajectory review skills | -- | -- | N | H | H |
| 4 Stack | Rules in version control with metadata and schema validation | H | H | H | H | H |
| 4 Stack | Parse-and-test CI; documented APIs with known rate limits; deterministic correlation and enrichment in the SIEM | N | H | H | H | H |
| 4 Stack | Per-PR emulation with run markers; commodity AI evaluated rather than rebuilt | -- | N | H | H | H |
| 5 Metrics | Baselines per rule (volume, TP/FP, time to triage) | N | H | H | H | H |
| 5 Metrics | Golden set per AI use case; agent KPIs incl. false escalation and false closure; documented FP reduction | -- | N | H | H | H |
| 5 Metrics | Validation speed; exposure-to-compensating-detection time; trajectory grading; correlation false-merge rate | -- | -- | N | H | H |
| 5 Metrics | Over-containment rate; promotion and demotion evidence | -- | -- | -- | N | H |
| 6 Agents | AI use and data-handling policy; AI tool and MCP inventory; AI stack in threat model | H | H | H | H | H |
| 6 Agents | Read-only scoped credential per agent; prompts and agent configs versioned | N | H | H | H | H |
| 6 Agents | Per-agent identity and NHI registry; gates in the integration layer; immutable audit log; eval gate; kill switch | -- | N | H | H | H |
| 6 Agents | Trajectory evals; agent-plane detection coverage; self-hosted IR model | -- | -- | N | H | H |
| 6 Agents | Independent audit of agent decisions | -- | -- | N | N | H |

Two rules of thumb for reading the matrix:

- **The lowest unmet hard gate sets your ceiling.** A program with Tier 3 detection behaviors but no agent audit log runs AI at A2 at most, everywhere.
- **Pillar 1 and Pillar 6 fail loudest.** In practice, most AI failures trace to missing or broken data (Pillar 1) or to an agent with more access than anyone realized (Pillar 6).

---

## What AI Is Not

This repository's position: **AI is applied only where deterministic tooling cannot do the job.** The following are SIEM, SOAR, and data engineering problems:

| Task | Correct tool (Elastic example) | Why not AI |
|---|---|---|
| Field parsing and normalization | Ingest pipelines and Fleet integrations mapping to ECS | Deterministic parsers are faster, cheaper, and testable |
| Enrichment (asset, identity, geo-IP, threat intel) | Enrich processors, `LOOKUP JOIN`, entity store, playbook steps | A lookup returns the exact answer; a model may invent one |
| Correlation on shared fields | EQL sequences, ES\|QL aggregations, building block rules, entity risk scoring | Pattern matching on structured fields is what query engines do |
| Asset and identity lookups | CMDB and directory APIs via automation | A lookup table is right every time |
| Rule format conversion | Sigma CLI and pySigma backends; vendor migration tools | Known grammars; models introduce subtle errors |
| Telemetry tiering and retention | Dependency map, source classification, replay against history ([Pillar 1](01-data-foundations.md#16-telemetry-tiering-retention-and-cost)) | Counting rules per source is arithmetic |
| Agent identity, approval gates, audit | IAM, API key role descriptors, workflow approval steps, append-only data streams ([Pillar 6](06-agent-infrastructure.md)) | Controls the model can talk its way past are not controls |

If you are reaching for an LLM to do any of the above, you have a tooling gap, not an AI gap. See [Where AI Fits and Doesn't](../concepts/where-ai-fits-and-doesnt.md).

---

## How to Use This Section

**Starting from scratch:** read Pillars 1, 4, and 6 (policy and inventory parts) first; those carry the Tier 0 hard gates. Then work the [Readiness Checklist](readiness-checklist.md) tier by tier.

**Think you are ready:** go straight to the checklist and find the lowest tier with an unmet hard gate. That tier, not your best one, sets your delegation ceiling.

**Already running agents:** use Pillar 6 to audit what each agent can actually touch, and Pillar 5 to check whether you can show what got better. Most production surprises trace to Pillar 1 (bad or missing data) or Pillar 6 (an agent with more access than anyone realized).

---

## The Perspective Behind This Repository

This repository is written from the perspective of a lead detection engineer managing thousands of rules across dozens of data source domains. That scale changes what matters:

- One misconfigured log source can silently break hundreds of rules.
- Tribal knowledge about triaging an alert type does not survive turnover.
- Detection-as-code is the only way to maintain thousands of rules, and the only safe substrate for AI-authored ones.
- AI that works on ten demo rules can collapse at thousands if the data foundations are weak.

Elastic is the reference SIEM for every example and the EDR is generic. The principles are portable: other platforms have equivalent schemas, pipelines, and correlation engines, and the hard gates do not change.

---

## Credits and Related Frameworks

- **Anton Chuvakin's AI-ready SOC pillars** are where this section started. His 2025-12 agentic SOC post names five pillars: unified telemetry, process maturity, detection engineering as code, identity-centricity, and human-on-the-loop governance, and argues that most organizations should buy the AI SOC engine rather than build it (PRACTITIONER-OPINION, 2025-12-03, [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)). His earlier AI-ready SOC series (2025-10 and 2026-01, [part 1](https://medium.com/anton-on-security/simple-to-ask-is-your-soc-ai-ready-not-simple-to-answer), [part 2](https://medium.com/anton-on-security/beyond-is-your-soc-ai-ready-plan-the-journey)) supplied the original five-pillar layout used here. We have adapted, extended, and re-keyed his pillars to DEBMM tiers; errors and strong opinions are ours.
- **DEBMM** (Elastic, 2024-09-06, [elastic.co](https://www.elastic.co/security-labs/elastic-releases-debmm)) supplies the tiers and behaviors.
- **The community Detection Engineering AI Maturity Framework** (PRACTITIONER-OPINION, updated 2026-12-23, [infosecb.github.io](https://infosecb.github.io/detection-engineering-ai-maturity/levels/)) is the closest peer. It shares the core claim that AI maturity must trail detection engineering maturity. The difference: this repository anchors prerequisites to DEBMM behaviors and scores AI delegation per behavior rather than per organization.
- **CISA and partners, Careful Adoption of Agentic AI Services** (STANDARD, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)) shapes Pillar 6.
