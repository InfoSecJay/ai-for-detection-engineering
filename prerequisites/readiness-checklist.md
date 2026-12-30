# AI-Ready Detection Program: Readiness Checklist

This checklist turns the [six pillars](README.md) into **per-tier hard gates**. It replaces the single score threshold of earlier versions: a program is not "68% ready", it is ready for a specific DEBMM tier and therefore for a specific maximum AI delegation level. The tiers and delegation levels are defined in the [2027 Maturity Model](../maturity-model/README.md); the full scoring sheet, which adds DEBMM behavior levels and the five cross-cutting dimensions, is the [Self-Assessment](../maturity-model/self-assessment.md).

**How to use it:**

- Work tier by tier, starting at Tier 0. A tier is **met** only when every hard gate (marked **[H]**) at that tier and every tier below is checked.
- Nice-to-have items (marked [N]) do not block a tier. Count them as the backlog for the next one.
- A checked box means "in place and actively maintained", with evidence you could show an auditor, not "we did this once".
- Each item names its pillar (P1-P6) so you can find the detail.
- Re-run quarterly, and immediately after a model change, a new agent deployment, or a major platform upgrade.

---

## Tier 0 -- Foundation

Ceiling if met: **A1 Assist** (AI explains, summarizes, drafts; humans decide and act).

- [ ] **[H]** P4 -- Every production rule is in version control with metadata (ATT&CK mapping, severity, owner, provenance) and passes a schema validator.
- [ ] **[H]** P1 -- Log sources are parsed into one normalized schema (ECS in the Elastic example); endpoint telemetry includes process ancestry and command lines; cloud audit and identity provider logs are ingested.
- [ ] **[H]** P6 -- An AI use and data-handling policy is published: which data may go to which model, hosted or self-hosted, with what redaction.
- [ ] **[H]** P6 -- A sanctioned inventory lists every AI assistant, coding agent, MCP server, AI gateway, and model provider used by the SOC and detection teams, each with an owner.
- [ ] **[H]** P6 -- The threat model includes the AI stack itself (OWASP Top 10 for Agentic Applications, MITRE ATLAS).
- [ ] [N] P1 -- Field population is spot-checked for critical fields.
- [ ] [N] P5 -- A plan exists for golden sets per intended AI use case.

## Tier 1 -- Basic

Ceiling if met: **A2 Propose** (AI produces artifacts; a human approves each one).

- [ ] **[H]** P1 -- Critical entity fields are above 95% populated per dataset, monitored on a schedule, with an alert on degradation.
- [ ] **[H]** P1 -- A canonical identity key (including service accounts and AI agents) resolves above 95% of identity-bearing events.
- [ ] **[H]** P1 -- Asset criticality and identity context are joined automatically at ingest or query time, not looked up by hand.
- [ ] **[H]** P1 -- Every ingest pipeline has a mapping document and a test fixture that runs in CI.
- [ ] **[H]** P2 -- Alert closure uses structured fields: disposition, reason code, technique, affected entities, root cause, and who closed it (human, or agent and version).
- [ ] **[H]** P2 -- Triage procedures for high-volume alert types are structured decision trees, not prose.
- [ ] **[H]** P3 -- Analysts who review AI output are trained to verify it (recognize confabulation, check evidence, override), and every AI workflow has a named accountable owner.
- [ ] **[H]** P4 -- Rule changes run parse-and-test CI; AI-authored content is tagged and passes the same gate as human content.
- [ ] **[H]** P4 -- SIEM, case management, EDR, and enrichment tools expose documented APIs with known rate limits.
- [ ] **[H]** P5 -- Baselines exist per rule for at least 90 days: alert volume, TP/FP rate, time to triage.
- [ ] **[H]** P6 -- Every agent uses its own read-only scoped credential; investigation toolsets contain no write tools.
- [ ] **[H]** P6 -- Prompts, tool definitions, skills, and agent configurations are in version control and change through review.
- [ ] [N] P1 -- Agent-descendant flag on endpoint events; AI platform audit logs ingested.
- [ ] [N] P3 -- Reviewer capacity is estimated against expected AI output.
- [ ] [N] P5 -- A golden set exists for the first AI use case.
- [ ] [N] P6 -- Agent actions are logged, even if not yet immutable.

## Tier 2 -- Intermediate

Ceiling if met: **A2 broadly; A3 for read-only investigation and for narrow exclusion classes proven safe by the harness.**

- [ ] **[H]** P1 -- A rule dependency map (rule to data streams and fields) is generated from the rule repository and consulted before any retention, tiering, or filtering change.
- [ ] **[H]** P1 -- Cloud control-plane and identity logs are searchable long enough for 30-day accumulation windows.
- [ ] **[H]** P1 -- Endpoint events carry an agent-descendant flag; AI platform audit logs are ingested; agent-spawned activity is tuned by known-good signature, never exempted by parent.
- [ ] **[H]** P2 -- AI-human handoff criteria are written per workflow: confidence thresholds, mandatory-escalation conditions, and the point where the agent stops.
- [ ] **[H]** P2 -- AI-produced artifacts (rules, tuning diffs, verdicts) go through a defined verification process with an owner and a capacity budget.
- [ ] **[H]** P3 -- Leadership has approved an AI error budget with numbers: acceptable false closure, false escalation, and auto-action accuracy per use case.
- [ ] **[H]** P3 -- Reviewer capacity is planned and tracked against AI output volume.
- [ ] **[H]** P4 -- Rule PRs run a documented positive test (emulation or replay) with a unique run marker searched in results.
- [ ] **[H]** P5 -- Every AI use case in production has a golden set, and agent KPIs (precision, recall, false escalation, false closure, override rate) are tracked against it.
- [ ] **[H]** P5 -- FP reductions from tuning are documented with evidence of no coverage loss.
- [ ] **[H]** P6 -- Each agent has its own identity with a named owner, an expiry, a tested revocation path, and an NHI registry entry.
- [ ] **[H]** P6 -- Approval gates for suppression writes, alert closure, and any containment are enforced in the integration layer (workflow, API, IAM), not in the prompt; log and alert fields are handled as untrusted input.
- [ ] **[H]** P6 -- An immutable agent audit log records every query, tool call, parameter, verdict, model version, config version, and approver; the agent cannot alter it.
- [ ] **[H]** P6 -- The eval harness is a release gate: no prompt, model, or tool change ships without passing it.
- [ ] **[H]** P6 -- A kill switch that disables every agent write path has been tested.
- [ ] [N] P1 -- Ingest and event-to-alert latency measured per source and rule.
- [ ] [N] P1 -- Agent hooks and AI gateway logs collected; silent-host monitoring in place.
- [ ] [N] P2 -- Exposure and KEV feed wired to detection engineering (VulnOps interface).
- [ ] [N] P5 -- Trajectory grading in the harness; validation speed measured.
- [ ] [N] P6 -- Self-hosted model for incident response staged.

## Tier 3 -- Advanced

Ceiling if met: **A2 for content and verdicts; A3 for test execution in isolated environments and for investigation.**

- [ ] **[H]** P1 -- A latency SLO per response class is defined and met (p95 event-to-alert), and tiering decisions are keyed to it.
- [ ] **[H]** P1 -- Agent hooks or session logs, AI gateway logs, and MCP tool-call telemetry reach the SIEM; silent hosts alert.
- [ ] **[H]** P1 -- Lake or pipeline tiering is in place for bulk telemetry, and cuts are replayed against 90 days of history before approval.
- [ ] **[H]** P2 -- A false-negative triage process feeds incidents and purple-team misses back into content.
- [ ] **[H]** P2 -- Detection engineering receives exposure and KEV data and owns compensating detections for exposures that cannot be patched in time.
- [ ] **[H]** P3 -- A junior development path exists that is not review-only; staff are trained in agent supervision and trajectory review.
- [ ] **[H]** P5 -- Time from exposure disclosure to compensating detection is measured (target: hours).
- [ ] **[H]** P5 -- Agent evaluation grades trajectories, and AI correlation is measured for false merges on a correlation golden set.
- [ ] **[H]** P6 -- Agent-plane detections (correlation Tier 8, UC-25) cover the SOC's own AI stack: config file tampering, permission-bypass invocation, API key misuse, tool-call rate deviation.
- [ ] **[H]** P6 -- A self-hosted analysis model is staged and tested for incident response.
- [ ] **[H]** P6 -- Model API keys are vaulted, scoped per agent, rotated, and covered by usage anomaly alerts; agent configuration files are integrity-monitored.
- [ ] [N] P2 -- Response-autonomy policy drafted, classifying actions by potency, scope, criticality, rollout confidence, and recoverability.
- [ ] [N] P6 -- Independent review of a sample of agent decisions each month.

## Tier 4 -- Expert

Ceiling if met: **A3 for pre-authorized, reversible containment on ordinary assets when several independent signals agree; A4 only for investigation and evidence collection (PREDICTED).**

- [ ] **[H]** P2 -- A response-autonomy policy classifies every response action by reversibility and blast radius; high-blast-radius actions (domain controllers, identity provider, privileged accounts, production servers) always require human approval.
- [ ] **[H]** P2 -- Pre-authorized containment playbooks exist with kill switches and mandatory human post-review.
- [ ] **[H]** P5 -- Over-containment rate is tracked for every automated action class, with a demotion threshold.
- [ ] **[H]** P5 -- Every autonomy promotion and demotion is evidence-driven and logged.
- [ ] **[H]** P6 -- Agent decisions are independently audited on a schedule by someone outside the team that operates the agent.
- [ ] **[H]** P1 -- Hunting data is queryable in a lake or frozen tier for the full hunt lookback.

---

## Reading the Result

| Result | Meaning | Next step |
|---|---|---|
| Tier 0 not met | No AI beyond personal, unsanctioned use. Any AI output in production is unreviewed by definition. | Close Tier 0 gates: version control, schema, AI policy, inventory. |
| Tier N met, Tier N+1 not met | AI delegation is capped at the Tier N ceiling for every behavior, regardless of how mature individual behaviors look. | Work the unmet Tier N+1 hard gates; pick use cases from your met tier in the [Use Case Index](../use-cases/README.md). |
| Hard gates met but many [N] items open | Safe, but slower and costlier than it needs to be. | Treat the [N] items as the next tier's backlog. |
| Agents already running above the ceiling | The most common finding. | Demote to the ceiling now (the [Roadmap](../maturity-model/roadmap.md) defines demotion), then close the gates. |

A per-behavior view is often more useful than a per-program one. A program can have Tier 2 tuning behavior and Tier 1 triage behavior; the gating rule applies per behavior, so tuning may run at A3 for a proven exclusion class while triage stays at A2. Record that in the Self-Assessment.

Review this checklist quarterly. Readiness moves as the environment, the team, the platform, and the models change.

---

## References

- [Pillar 1: Data Foundations](01-data-foundations.md)
- [Pillar 2: Process Maturity](02-process-maturity.md)
- [Pillar 3: Human Element](03-human-element.md)
- [Pillar 4: Technology Stack](04-technology-stack.md)
- [Pillar 5: Metrics and Feedback](05-metrics-and-feedback.md)
- [Pillar 6: Agent Infrastructure](06-agent-infrastructure.md)
- [2027 Maturity Model](../maturity-model/README.md), [Roadmap](../maturity-model/roadmap.md), [Self-Assessment](../maturity-model/self-assessment.md)
- Elastic, [Detection Engineering Behavior Maturity Model](https://www.elastic.co/security-labs/elastic-releases-debmm) (2024-09-06)
- CISA and partners, Careful Adoption of Agentic AI Services, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (2026-04/05)
- Anton Chuvakin, [The Agentic SOC: Humans, Agents, and the Future of Defense](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (2025-12-03)
