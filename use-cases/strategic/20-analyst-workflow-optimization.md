# UC-20: SOC Agent Oversight and Autonomy Calibration

## Category

Strategic

## Summary

Triage, investigation, and response agents now make most first-pass decisions in many SOCs. This use case is the oversight loop around them: audit agent decisions against human overrides and later outcomes, watch for verdict drift after model, prompt, or skill changes, cluster AI-versus-analyst disagreement into named failure modes, track over-containment, and assemble the evidence that moves each action class up or down the A0-A4 delegation scale. The SIEM computes the rates; the AI reads the trajectories and override rationales that explain them; humans own every autonomy decision.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 3 -- Triaging false negatives (an agent's wrong closure is a false negative the program must find and feed back); Tier 4 -- Continuous improvement and potential enhancements (evidence-driven promotion and demotion of delegation levels) |
| AI delegation ceiling (2027) | A1 Assist. The AI clusters, explains, and drafts proposals; humans decide every promotion, demotion, and guardrail change. An agent never changes its own delegation level, and the oversight function is never delegated to the system it oversees. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | Not applicable above A1 by design. For trusting the A1 output itself: failure-mode clusters reproduce on a re-run over the same window, and a sampled set of cluster assignments is confirmed by two reviewers at an agreed rate before clusters drive any proposal |
| Demotion trigger | Back to A0 (manual review of raw logs) if a proposal or report cites a decision, case, or trajectory ID that does not exist in the audit log, or if the oversight model shares a model, prompt, or skill version with the agent being audited and no independent check is in place |
| Commodity check | Platforms ship agent activity logs, approval steps, and version rollback; for example, Elastic Workflows gained human-in-the-loop approval, version history, and rollback (VENDOR-CLAIM, 2026-07-31, [Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)), and vendors report their own agent accuracy. What remains to build: calibration against your own outcomes rather than vendor-graded numbers, a delegation register with promotion and demotion rules, cross-vendor normalization, and the human review board that uses them |

## Problem Statement

Every major platform now ships triage agents (see the [Vendor Landscape](../../references/vendor-landscape.md)). Gartner expects most large SOCs to pilot them but only a minority to see measurable improvement without structured evaluation, and lists autonomy bounds, analyst development, and transparency/audit trail among its seven evaluation axes (PREDICTED, analyst, 2026-09-09, via a vendor-sponsored article, [Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/)). Vendors publish capability, not independent calibration.

The failure modes are quiet:

- **Verdict drift.** A model upgrade, prompt edit, or new skill shifts the share of alerts closed as benign. Nobody notices until an incident review finds the closed alert.
- **Verdicts without evidence.** The agent closes an alert without making the tool calls its guide requires. Elastic's agentic SOC benchmark caps answers that lack the required tool evidence for exactly this reason (VENDOR-CLAIM, 2026-08-05, [Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)).
- **Over-containment.** In one preprint, a frontier incident-response agent contained 100% of true threats with an 82.5% false-positive rate (OBSERVED research, 2026-01, [arXiv 2601.21083](https://arxiv.org/html/2601.21083)).
- **Poisoned ground truth.** Agent dispositions feed tuning ([UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md)) and coverage scoring. Wrong closures become training data for suppressing true positives.
- **Steering by attacker content.** Research shows prompt injection through a log field such as User-Agent can steer a SOC agent (OBSERVED in research, claim from a search snippet, paper not readable on fetch, 2026, [NDSS WOSOC 2026](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf)).
- **Rubber-stamp review.** Hallucination turns analysts from operators into reviewers, which is harder for juniors (Anton Chuvakin, PRACTITIONER-OPINION, 2025-12-03, [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)). Approval queues degrade into clicking "approve".

Dashboards can count overrides. They cannot say why the agent was wrong, whether twenty overrides are one failure mode or twenty, or what evidence would justify giving an action class more or less autonomy. And the classic metrics stop meaning much: a Google Cloud Security Podcast episode asked whether MTTD and MTTR become vanity metrics once agents triage (PRACTITIONER-OPINION, 2026-02-23, [podcast](https://cloudsecuritypodcast.libsyn.com/2026/02)).

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **An agent decision audit log.** Every alert an agent touches: the queries and tool calls it made with parameters, the verdict, confidence, any action taken or proposed, the approver, and the model, prompt, and skill versions. Enforced and written by the integration layer, not by the agent's own narrative. For example, in Elastic, Agent Builder tool-call records plus case and alert audit data shipped to a dedicated audit index; the schema is yours to define, since OpenTelemetry GenAI agent conventions are still in Development status (STANDARD, [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)).
- **Structured override capture.** When a human reverses or edits an agent verdict or action: a reason code from a fixed list plus free text. Without the reason code there is nothing to aggregate; without the free text there is nothing for the AI to read.
- **Outcome linkage.** Case closure, incident confirmation, and false negatives discovered later (by [UC-26](../rule-content-engineering/26-continuous-detection-validation.md) validation, hunting, or incident review) joined back to the agent decisions they contradict.
- **Stratified sampled audit of agent closures.** Closed alerts are not looked at again unless someone samples them. A fixed-rate random sample per action class, reviewed blind to the agent's verdict, is the only unbiased estimate of false closure.
- **A golden set and regression harness per agent use case**, with trajectory grading and a tool-call-evidence cap ([Validation Harness](../../concepts/validation-harness.md)). Every model, prompt, or skill change runs it before deployment.
- **A delegation register.** Each action class (for example "close benign: known admin tool", "isolate ordinary workstation", "run read-only enrichment queries") with its current level, owner, policy, approval route, kill switch, and change history. Specified in [Prerequisite 06](../../prerequisites/06-agent-infrastructure.md) and the [Roadmap](../../maturity-model/roadmap.md).
- **A response action log with reversals.** Every containment action and whether it was rolled back, by whom, and why ([UC-38](../ai-assisted-triage/38-reversibility-gated-response.md)).
- **Deterministic oversight metrics computed by the SIEM:** agreement and override rates, false escalation, sampled false closure, tool-call evidence completeness, over-containment rate, approval latency. These are group-bys; the AI does not compute them.

## Where AI Adds Value

1. **Clustering disagreement into failure modes.** Hundreds of override rationales and trajectories a month are unreadable as a list. The model reads them and groups them into named, testable failure modes: "closed without querying identity context", "escalated because a trusted coding agent was in the process tree", "accepted the alert's own description as evidence". A fixed taxonomy plus an open "other" bucket keeps the clusters stable across months.

2. **Explaining verdict drift.** A deterministic change-point test says the benign-closure share for identity alerts jumped on a given day. The model reads sampled trajectories from before and after, lines them up with the version registry, and describes what changed in the agent's reasoning ("after the skill update, the agent stopped checking MFA method registration before closing"). The test finds the shift; the model explains it.

3. **Screening trajectories for injection.** The model flags trajectories in which the agent's reasoning echoes alert-field content as an instruction or a conclusion ("the log says this is authorized testing"). Willison's lethal trifecta applies to the triage agent itself: it reads untrusted content and holds private data (PRACTITIONER-OPINION, 2025-06-16, [blog](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)). Flags go to humans and to the [adversarial AI](../../concepts/adversarial-ai-considerations.md) review; they never auto-demote silently.

4. **Comparing behavior with the investigation guide.** Where agents or analysts consistently skip or add a step, the model says whether the deviation correlates with overrides or misses. Guide fixes are proposed to [UC-15](../rule-content-engineering/15-llm-investigation-guide-generation.md); this use case only reports the evidence.

5. **Drafting promotion and demotion proposals.** For each action class, the model assembles the evidence package (rates over the window, sample sizes, representative trajectories, open failure modes, reversals) against the register's criteria and drafts a recommendation. It never decides.

6. **Reviewer-load and development warnings.** Aggregate, team-level signals: approval latency rising while approval rate approaches 100% (rubber-stamping), or junior staff whose only work is approving agent output. Gartner's "analyst development" axis and Chuvakin's reviewer point both argue for watching this.

**What this use case is not.** It does not rank analysts, route alerts to favorite analysts, or score individuals. Overrides are attributed to the agent decision they correct, not to the human who made them. Reviewer identity stays in the audit log for accountability and is dropped from analysis outputs, with a minimum group size for any breakdown. A SOC that turns this into analyst surveillance will get fewer overrides, which destroys the signal the loop depends on.

## AI Approach

**Deterministic metrics and sampling, LLM clustering and explanation, human review board, change control.**

```
Audit log + overrides + outcomes + sampled audits + version registry
        |
        v
SIEM metrics per action class (agreement, override, false escalation,
sampled false closure, evidence completeness, over-containment)
        |
        +--> change-point on verdict mix --> drift alarm
        v
Model pass: cluster overrides and flagged trajectories into failure modes,
explain drift, screen for injection, draft register proposals
        |
        v
Monthly oversight review (humans) --> register change via change control
        --> golden-set regression --> deploy, with kill switch
```

**Independence.** The oversight model should not be the agent being audited, and it must not grade its own revisions: on Alert-Bench, self-revising agent configurations ranked last in 5 of 6 model-scenario pairs, and the authors argue evaluation must examine investigation trajectories (OBSERVED research, 2026-12, [arXiv 2612.08243](https://arxiv.org/pdf/2612.08243)).

**Cadence.** Drift check weekly. Calibration review monthly. Event-driven review after any model, prompt, skill, or tool change, gated by the golden-set regression before deployment.

**Promotion and demotion rules per action class** (illustrative; thresholds are local hypotheses to be set by the review board, not recommended values):

| Action class | Typical 2027 level | Promote when | Demote automatically when |
|---|---|---|---|
| Read-only investigation and enrichment queries | A3 | Evidence completeness on the golden set at target; no write tools in scope; no confirmed injection-steered trajectories in the window | A confirmed injection-steered trajectory; a query outside the declared tool scope |
| Close as benign, one narrow alert class | A2 | Sampled false closure below the agreed bound over a minimum number of blind-audited closures; zero confirmed true positives among closures; no open failure mode for the class | Any confirmed missed true positive in the class; a drift alarm on the class's verdict mix; evidence completeness below target |
| Pre-authorized reversible containment, ordinary workstations | A2, A3 only per [UC-38](../ai-assisted-triage/38-reversibility-gated-response.md) | Over-containment rate below bound over the window; every action reversible within the defined time; several independent signals required | Over-containment above bound; any reversal for business impact; a containment on an asset class outside policy |
| Production changes (rules, exclusions, suppressions) | A2 | Not promoted here; [UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md) owns the bounded exclusion-class A3 path | Any suppression later linked to a missed true positive |

The gating rule from the [maturity model](../../maturity-model/README.md) applies: no action class goes above what the underlying DEBMM behavior supports, and actions that change production are capped by reversibility. Florian Roth's framing is the reason: "The central problem is an asymmetry in the cost of being wrong"; investigation and evidence collection are better targets for broad autonomy than anything that changes production (PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)). The UK NCSC rates each automated action on potency, scope, criticality, rollout confidence, and recoverability (PRACTITIONER-OPINION, 2026-09-21, [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)), and joint CISA guidance says to expand autonomy gradually and require human approval for high-impact or irreversible actions (STANDARD, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)). Those dimensions belong in the register for each action class.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Agent decision audit log | Audit index (illustrative schema, not ECS) | `agent.skill`, `agent.verdict`, `agent.confidence`, `agent.tool_calls.count`, `agent.tool_calls.names`, `agent.model_version`, `agent.prompt_version`, `kibana.alert.rule.uuid`, `case.id` |
| Overrides | Case management | `human.verdict`, `override.reason_code`, `override.text`, `case.id` |
| Outcomes | Cases, incident records, UC-26 results | Confirmed TP/FP, late-discovered FN linked to the original alert |
| Sampled audits | Audit queue export | Blind reviewer verdict, action class, sample stratum |
| Golden-set runs | Harness output | Per-version scores, trajectory grades, evidence-cap hits |
| Delegation register | YAML in version control | Action class, level, criteria, owner, kill switch, history |
| Response action log | Workflow engine | Action, target asset class, reversible flag, reversal time and reason |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

**Example deterministic metrics in Elastic** (the audit index name and fields are illustrative; adapt to your schema):

```esql
// Override and unsupported-verdict rates per skill and rule, last 30 days
FROM soc-agent-decisions-*
| WHERE @timestamp >= NOW() - 30 days
| EVAL overridden = CASE(human.verdict IS NOT NULL AND human.verdict != agent.verdict, 1, 0),
       unsupported = CASE(agent.verdict == "benign" AND agent.tool_calls.count == 0, 1, 0)
| STATS decisions = COUNT(*),
        override_rate = AVG(overridden),
        unsupported_closures = SUM(unsupported)
    BY agent.skill, kibana.alert.rule.uuid
| WHERE decisions >= 20
| SORT override_rate DESC
```

```esql
// Daily benign share for one skill, then a change-point test
FROM soc-agent-decisions-*
| WHERE agent.skill == "triage.identity"
| EVAL benign = CASE(agent.verdict == "benign", 1.0, 0.0)
| STATS benign_share = AVG(benign) BY day = BUCKET(@timestamp, 1 day)
| SORT day
| CHANGE_POINT benign_share ON day
```

`CHANGE_POINT` was a preview feature as of 9.1 and needs a minimum number of values; verify its status against release notes. Without it, compare the trailing seven-day share with the prior 28-day share in a scheduled query.

### Outputs

Illustrative monthly oversight report (fictional environment and numbers):

```
Agent oversight review -- December 2026 (illustrative)

Action classes reviewed: 6   Decisions: 41,200   Blind-audited closures: 600

Drift
- triage.identity: benign share rose from 0.61 to 0.78 on 2026-12-09, the day
  the identity skill moved to prompt v14. Sampled trajectories after the change
  skip the MFA-method-registration check in 23 of 40 benign closures.
  Proposal: demote "close benign: impossible-travel" from A2 to A1 (agent
  summarizes, analyst decides the verdict) pending a fix and a passing
  golden-set run. Owner: SOC lead. Decision: pending review.

Failure modes (overrides n=312)
1. Closed without identity context (118) -- concentrated in identity rules
   after 2026-12-09; same root cause as the drift above.
2. Escalated activity under a sanctioned coding agent (74) -- agent treats
   the coding agent parent as suspicious by itself. Guide fix proposed to
   UC-15; tuning question for UC-25. Do not exempt by parent: credential
   access under the agent still escalates.
3. Accepted alert-supplied text as evidence (9) -- 3 trajectories quote a
   User-Agent string that reads as an instruction. Sent to adversarial review
   as injection candidates.

Containment (UC-38)
- 41 workstation isolations, 6 reversed within 1h for business impact.
  Over-containment above the agreed bound for the second month.
  Proposal: keep at A2; require a second independent signal class.

Sampled false closure
- 2 confirmed true positives among 600 blind-audited closures, both in
  "close benign: impossible-travel". Feeds the demotion above. Both alerts
  were re-opened and their rules are counted as firing in correlation.

Reviewer load (team level)
- Median approval time fell from 4m to 40s while approval rate reached 99.6%.
  Rubber-stamp risk. Suggest rotating reviewers and seeding known-bad items
  into the queue to measure attention.

No promotions proposed this month.
```

## Implementation Notes

- **Version-tag every decision.** Drift that cannot be attributed to a model, prompt, skill, or tool version cannot be fixed. The version registry is part of the audit log, not a wiki page.
- **Agent closures still count.** Alerts closed by agents remain inputs to correlation, coverage, and tuning statistics. A correlation rule that filters on open alerts only goes blind exactly where agents are most active.
- **Sample blind.** Reviewers in the audit sample do not see the agent's verdict or reasoning until after they record their own.
- **Measure correlation agents too.** For grouping and session reconstruction ([UC-12](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)), track false-merge and over-split rates on a correlation golden set. Machine-speed bursts (Elastic saw peaks of 33 alerts per minute on one host, OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)) are where autonomy is most tempting and where a false merge hides an intrusion.
- **Benign coding agents are a standing disagreement source.** Sophos found legitimate coding agents tripping adversary-built endpoint rules, with credential-access rules making up 56.2% of blocking hits (OBSERVED, telemetry 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Expect a failure-mode cluster here and route it to [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md); the fix is tuning known-good signatures, never exempting risky behavior because of the parent.
- **Kill switches are tested, not documented.** The review includes a quarterly drill that demotes an action class and confirms the agent stops acting.
- **Pre-aggregate before the model.** The model reads metrics, sampled trajectories, and override text, not raw audit logs.
- **Agent identities are entities.** Each agent's identity, owner, and scope come from [UC-33](../ai-assisted-triage/33-identity-nhi-resolution.md), so oversight findings can be tied to the credential that acted.

## Dependencies

- [UC-11: AI Triage and Investigation](../ai-assisted-triage/11-llm-triage-verdicts.md) -- the primary agent under oversight; its golden set is reused here.
- [UC-38: Reversibility-Gated Response Recommendation](../ai-assisted-triage/38-reversibility-gated-response.md) -- source of containment actions and reversals.
- [Prerequisite 06: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md) -- audit log, scoped identities, approval gates, kill switches.
- [Validation Harness](../../concepts/validation-harness.md) -- trajectory grading and regression gate.
- [Roadmap](../../maturity-model/roadmap.md) -- program-wide promotion gates and demotion triggers that the register implements.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium-High | The audit log, override capture, outcome linkage, and blind sampling are the real work, and most of it is process, not code. |
| AI/ML complexity | Low-Medium | Clustering and explanation over pre-aggregated data with a fixed taxonomy. Independence from the audited agent is the design constraint. |
| Integration effort | Medium | Reads from the agent platform, case management, workflow engine, and harness. Writes only proposals. |
| Overall | **Medium** | Cheap AI, expensive discipline. Without blind sampling and outcome linkage, the loop measures agreement with tired reviewers, not correctness. |

## Real-World Considerations

**The analyst is accountable.** Allie Mellen: "the analyst is the one responsible for the actions they take, not the AI" (PRACTITIONER-OPINION, 2025-05-21, [Tines Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/)). The oversight loop is how that accountability stays real when the analyst did not take the first-pass action.

**Defensive problems are political.** NCSC's Dave Chismon: "All defensive problems are political problems" (2026-09-21, NCSC above). Promotion decisions need a named owner with authority, or the register becomes a wish list and the agents' effective autonomy drifts upward by default.

**Vendor-graded metrics are not calibration.** Accuracy numbers from the agent's vendor describe the vendor's test set. Your blind-sampled false-closure rate on your alerts is the number that matters.

**Small numbers.** Narrow action classes produce few decisions. State sample sizes on every rate, and do not promote on a handful of clean weeks.

**Automation complacency.** As agent agreement rises, reviewers stop looking. Seeding known-bad items into review queues and tracking catch rate is the cheapest guard.

**Junior development.** If juniors only approve agent output, nobody learns to investigate. Chuvakin's reviewer point and Gartner's analyst-development axis both argue for keeping some investigation work human-first by design.

**Faster is not better by itself.** Rob T. Lee frames the problem as attack velocity versus detection velocity (PRACTITIONER-OPINION, 2025-12-19, [SANS](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense)). Speed matters, but a fast wrong closure is worse than a slow right one. Report oversight metrics next to speed metrics in [UC-22](22-detection-program-health-reporting.md), never speed alone.

## Related Use Cases

- [UC-11: AI Triage and Investigation](../ai-assisted-triage/11-llm-triage-verdicts.md) -- the decisions audited here.
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) -- false-merge and over-split measurement.
- [UC-38: Reversibility-Gated Response Recommendation](../ai-assisted-triage/38-reversibility-gated-response.md) -- over-containment tracking.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- consumes agent dispositions; needs the false-closure rate before trusting them.
- [UC-15: Investigation Guide Generation](../rule-content-engineering/15-llm-investigation-guide-generation.md) -- receives guide-deviation evidence.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- coding-agent disagreement cluster.
- [UC-22: Detection Program Maturity Assessment and Reporting](22-detection-program-health-reporting.md) -- reports delegation levels per behavior and the evidence behind them.
- [Agentic SOC Architecture](../../concepts/agentic-soc-architecture.md) -- reasoner/actuator split and policy layer this loop governs.

## References

- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (PRACTITIONER-OPINION, 2026-08-12)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (PRACTITIONER-OPINION, 2026-09-21)
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (STANDARD, 2026-04/05)
- Anton Chuvakin, [Building the Foundation for the Agentic SOC](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (PRACTITIONER-OPINION, 2025-12-03)
- Gartner via Help Net Security, [evaluating AI SOC agents](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/) (PREDICTED, analyst, vendor-sponsored article, 2026-09-09)
- Elastic Security Labs, [LLM benchmarking for the agentic SOC](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) (VENDOR-CLAIM, 2026-08-05)
- Alert-Bench, [arXiv 2612.08243](https://arxiv.org/pdf/2612.08243) (OBSERVED research, 2026-12)
- Over-containment preprint, [arXiv 2601.21083](https://arxiv.org/html/2601.21083) (OBSERVED research, 2026-01)
- NDSS WOSOC 2026, [log-field prompt injection against SOC agents](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf) (OBSERVED in research; content not verified on fetch)
- Simon Willison, [The lethal trifecta](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/) (PRACTITIONER-OPINION, 2025-06-16)
- Allie Mellen, [Forrester Q&A on the autonomous SOC](https://www.tines.com/blog/autonomous-soc-forrester-q-a/) (PRACTITIONER-OPINION, 2025-05-21)
- Sophos X-Ops, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (OBSERVED, telemetry 2026-06)

## Changelog

- 2026-12-30: Rewritten from "Analyst Workflow Optimization" to "SOC Agent Oversight and Autonomy Calibration". Scope moved from human analyst click paths to oversight of triage, investigation, and response agents: decision audit, verdict drift monitoring, AI-versus-analyst disagreement clustering, over-containment tracking, and evidence-driven promotion and demotion on the A0-A4 scale. Absorbed the verdict-drift proposal from the 2027 review. Deleted the analyst-affinity report, analyst routing recommendations, and per-analyst effectiveness matrix. Guide-deviation evidence now routes to UC-15; automation-candidate analysis was dropped (agentic investigation lives in UC-11). Examples converted to Elastic ES|QL with a generic EDR; references replaced with dated, labelled sources.
