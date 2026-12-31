# UC-03: Disposition-Driven Rule Tuning

## Category

Alert Analysis

## Summary

Turn confirmed false-positive dispositions and entity analysis into scoped, testable tuning changes. The SIEM computes entity concentration, persistence, match counts for candidate exclusions, and the residual profile after them. The AI proposes the exclusion that fits the rule's intent, clusters near-identical command lines into effective patterns, reasons about how an attacker could hide inside the exclusion, and analyzes the cumulative exception set. The use case runs in two modes: **A2 proposal mode** (a human approves every change) and **A3 closed-loop mode** for a written, bounded class of exception additions, with harness gates, shadow evaluation, and automatic rollback. Agent dispositions are inputs, not ground truth.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 2 -- Continuously tuning and reducing false positives. The A3 mode draws on Tier 3-4 lifecycle automation and appears at A3 in the Tier 4 row of the [maturity model](../../maturity-model/README.md). |
| AI delegation ceiling (2027) | A2 Propose for all tuning. A3 Act within guardrails only for the bounded exclusion class defined below; never for rule logic, retirement, thresholds, or critical/high rules. See [the gating rule](../../maturity-model/README.md#the-gating-rule). |
| Promotion evidence | A2 to A3: on the tuning golden set, zero proposals that would have removed a known true positive; at least 90 days of A2 operation in the target rule family with a measured human-revert rate under the agreed budget; burst and correlation guard pass rate 100% on seeded cases; rollback drill completed. |
| Demotion trigger | Any auto-merged exception later found to hide a true positive; revert rate above budget in a rolling 30 days; a burst-guard miss; a change in the triage agent's model or prompt that feeds dispositions (re-qualify first); kill switch used. |
| Commodity check | Platforms now filter likely false positives with rationale and offer auto-close of high-confidence false positives (for example, Elastic Attack Discovery's alert-analysis workflow and 9.5 Alert Zero). What remains to build: environment-specific safety reasoning, cumulative-exclusion analysis, the burst and correlation guard, agent-aware tuning policy, and governance of who may change a rule. |

## Problem Statement

Tuning is the most time-consuming recurring task in detection engineering, and it is never finished. Identifying *what* to tune is easy; making safe, scoped decisions at scale is the bottleneck. Each decision needs answers to five questions:

1. **What exact condition should be excluded?** Not "exclude this user" but "this user, running this executable from this path, under this parent." Too broad creates a blind spot; too narrow removes nothing.
2. **Could an attacker operate inside the exclusion?** Service accounts, SYSTEM, remote-support tools, and AI coding agents are all attractive places to hide.
3. **What signal remains?** If 95% is excluded, does the remaining 5% still detect the technique?
4. **What is the exact change?** An exception item or a query clause that passes the same CI as any rule change.
5. **What is the measured impact?** A count from the SIEM, not an estimate from a top-N table.

An analyst spends 30-60 minutes per rule on this. Across hundreds of noisy rules it becomes a multi-month backlog, and vendors now sell closed-loop tuning to clear it. Three 2026 developments change how it has to be done:

- **Agentic intrusions look like tuning targets.** Elastic recorded more than 15,000 behavior alerts from four suspected agentic sessions on eight hosts, peaking at 33 alerts per minute on one host, and frameworks routed around each blocked action (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). High volume on low host cardinality is the classic tuning signature. A tuner that does not check for bursts will propose excluding an intrusion in progress.
- **Benign AI coding agents trip adversary rules.** Sophos X-Ops found legitimate coding agents triggering endpoint behavioral rules, with credential-access rules about 56% of blocking hits: DPAPI browser-data decryption via PowerShell, `cmdkey /list` under a permission-bypass flag, a certutil-then-bitsadmin download pivot after a block, a VBScript written to the Startup folder (OBSERVED, vendor telemetry, June 2026 seven-day window, page undated, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). The obvious fix, excluding by agent parent process, is the one Sophos and Elastic warn against.
- **Agents now produce the dispositions.** Triage agents and auto-close workflows write verdicts onto alerts. If those verdicts drive tuning, a model error, a prompt injection through a log field, or an attacker's deliberately benign-looking activity becomes a permanent exclusion.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Disposition capture with reason codes and source.** Every closed alert carries a disposition (true positive, false positive, benign true positive, inconclusive), a reason code, and the *source* of the disposition: human analyst ID, or agent ID plus model and prompt version. For example, in Elastic, closing reasons sync to alerts (9.4 and 9.5, [Elastic](https://www.elastic.co/blog/whats-new-elastic-9-5-0), 2026-08-04, VENDOR-CLAIM). Without the source field, human and agent verdicts cannot be separated, and nothing below is safe.
- **Shared daily grain.** Per-rule, per-entity, per-day counts with dispositions, materialized once and shared with triage: transform [TF-01](../../transforms/tf-01-entity-alert-daily.md) (entity x rule x day) and [TF-16](../../transforms/tf-16-rule-alert-daily.md) (rule x day). See [Entity Behavior Profile](../../concepts/entity-behavior-profile.md). The weekly operating loop is [Playbook 03](../../playbooks/03-weekly-tuning-loop.md).
- **Entity aggregation and persistence.** Multi-field combinations (user + host + parent + executable) and how many of the last 30 days each combination appeared. Field choice per data source follows the [Domain-Aware Entity Framework](../../concepts/domain-aware-entity-framework.md).
- **Identity resolution.** One person or service appears as one entity, with `account_type` (human, service, agent) from [UC-33](../ai-assisted-triage/33-identity-nhi-resolution.md); otherwise every concentration metric is understated.
- **Match counts and residual profile.** For each candidate exclusion, the SIEM counts the alerts it would remove and re-runs entity aggregation on what remains.
- **Correlation dependency map.** Which rules feed correlation rules or risk scoring, from the rule inventory used by [UC-01](01-detection-performance-analytics.md).
- **Agent inventory and agent-descendant flag.** Sanctioned AI tools and MCP servers per host, and a process-ancestry flag for agent-spawned activity (for example, Elastic's "GenAI or MCP Server Child Process Execution" building block; generically, an agent-descendant flag from endpoint telemetry with process ancestry).
- **Exceptions as code.** Exception items and value lists live in version control beside the rules and deploy through CI. Rule change history with restore (for example, Elastic 9.5) gives rollback a native path.
- **For A3 only:** a shadow-evaluation path for excluded events, a deterministic policy service that merges, a kill switch, and a dedicated non-human identity for the tuning agent ([Prerequisite 06](../../prerequisites/06-agent-infrastructure.md)).

**Example: multi-field concentration with persistence (Elastic ES|QL).** Counts every alert regardless of workflow status.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.rule.rule_id == "rule-00421"
| EVAL day = DATE_TRUNC(1 day, @timestamp)
| STATS alerts = COUNT(*),
        days_present = COUNT_DISTINCT(day),
        hosts = COUNT_DISTINCT(host.id)
  BY user.name, process.parent.executable, process.executable
| SORT alerts DESC
| LIMIT 25
```

**Example: candidate match count and spikiness.** Run per proposal. A pattern that is steady across days is a tuning candidate; one whose matches pile into a few 10-minute buckets is not. The multi-rule burst check itself is the UC-01 burst guard query, run over the hosts in the excluded set.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.rule.rule_id == "rule-00421"
| WHERE user.name == "svc_deploy"
    AND process.parent.executable == "C:\\Program Files\\DeployAgent\\agent.exe"
| EVAL bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS matched = COUNT(*) BY bucket
| STATS matched_total = SUM(matched), busiest_bucket = MAX(matched), active_buckets = COUNT(*)
```

## Where AI Adds Value

### 1. Intent-aware exclusion proposals

The model reads the rule's description, logic, and ATT&CK mapping alongside the entity data, and proposes the narrowest condition that removes the benign pattern while keeping the technique visible. Example: a download-cradle rule fires on a deployment account fetching packages from an internal repository. The proposal excludes that account *and* the internal repository domain, so the same account reaching an external domain still alerts. A deterministic "exclude the top entity" rule cannot make that distinction.

### 2. Effective cardinality and persistence

Raw cardinality misleads. Five hundred unique command lines may be twelve patterns that differ only in a GUID or cache path. Embedding-based clustering (a local embedding model plus density clustering such as HDBSCAN) reports raw and effective cardinality, and the model interprets each cluster. A local model keeps telemetry in-house; hosted APIs refused forensic payloads during one 2026 incident (OBSERVED, relayed by Elastic, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).

Persistence is the primary discriminator, and the model must reason with it explicitly:

- Low cardinality, **persistent and periodic** (present 25+ of 30 days) -> tuning target.
- Low cardinality, **bursty and new** (2 of 30 days, absent from baseline) -> investigation target, regardless of volume.

This turns the old caveat "a targeted attack also has low cardinality" into logic. Concentration inverts for agentic sessions; see [Signal Quality Scoring](../../concepts/signal-quality-scoring.md).

### 3. Attack-path safety reasoning

For each proposal, the model answers: could an attacker operate under this condition (compromised service account, hijacked internal domain, injected agent instructions)? Is the excluded entity a known abuse vector for the rule's technique? How many rules would share this exclusion? The burst and correlation guard (below) is deterministic; the model explains its result and adds the reasoning a count cannot.

### 4. Cumulative exclusion analysis

Fifteen individually safe exceptions can carve a rule down to nothing. The model reads the full existing exception set with the new proposal and says when the right move is a rewrite ("detect scheduled task creation with suspicious characteristics" instead of "any scheduled task, minus 15 exceptions") or a split into two narrower rules. A rule tuned repeatedly in a quarter has a logic problem, not a tuning problem.

### 5. Agent-aware tuning

The model separates a sanctioned agent's routine work from risky behavior that happens to have an agent in the process tree, and proposes known-good *signatures*, never parent-based exemptions. Policy below.

### 6. Rollback diagnosis

When a rollback trigger fires in A3 mode, the model explains which signal tripped, which excluded events now look suspicious, and whether to restore, narrow, or keep the exception.

## Disposition Integrity: Agent Verdicts Are Not Ground Truth

Tuning learns from dispositions, so dispositions are an attack surface (see Feedback Loop Poisoning in [Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)).

| Rule | Why |
|---|---|
| Only human-confirmed false-positive dispositions trigger an A3 change. | Agent verdicts can be wrong in correlated ways; one model error repeated 500 times looks like consensus. |
| Agent false-positive verdicts may open an A2 proposal, labelled with agent ID, model, and prompt version. | Useful signal, but a human decides. |
| Agent verdicts count toward tuning only for rule families where the agent's precision is measured on the golden set and sampled weekly. | "Measured" means a number, refreshed; see [UC-20](../strategic/20-analyst-workflow-optimization.md) for verdict-drift oversight. |
| Require dispositions from at least two different humans, across at least 7 distinct days. | One analyst's habits, a compromised account, or one bad afternoon should not become an exception. |
| Weight human dispositions by measured reliability on the golden set; re-measure continuously. | Reliability changes with burnout, role change, or compromise. |
| Exclude alerts closed by the platform's own auto-close from the trigger set. | Otherwise the loop tunes on its own output. |
| Excluded events never count as "confirmed benign" later. | An exception hides alerts; silence after an exception is not evidence. |

Attackers can also seed exceptions directly: generate benign-looking activity under a service account for weeks, wait for it to be tuned out, then operate inside the exception. The persistence requirement, the burst guard, multi-analyst confirmation, inventory checks on the entity, and expiry dates are the controls. Frameworks that route around single-action blocks (Elastic, above) will route into any gap a tuner leaves.

## Burst and Correlation Guard

Deterministic checks on every proposal, before the model's safety reasoning. Any failure either rejects the proposal or converts it to a different action.

| Check | Fail action |
|---|---|
| The excluded alert set contains a multi-rule burst: at least 5 distinct rules on one host or principal within 10 minutes (hypothesis threshold) | Reject; route the burst to triage |
| Any Tier 7 (agentic tempo) or Tier 8 (agent plane) correlation alert touches an excluded entity in the lookback | Reject; route to triage |
| An excluded entity is absent from the rule's 30-day baseline, or present on fewer than 14 of 30 days | Reject for A3; A2 only with "VALIDATE BEFORE EXCLUDING" flag |
| The rule feeds a correlation rule or risk scoring | Do not exclude; propose demotion to a building block or a lower risk weight. Elastic's lesson: low and medium rules should feed correlation (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)) |
| The excluded set contains any historical true positive in the last 90 days | Reject |
| The entity is not in the service-account registry or the sanctioned-agent inventory | A2 only, flagged |

## Agent-Aware Tuning Policy

Keep rules on risky behavior regardless of whether a human or an agent initiated it; tune known-good agent signatures; set organizational policy on what agents may do on endpoints (Sophos, above). Do not auto-close high-severity outcomes because a trusted agent is in the process tree (OBSERVED, 2026-08-07, [Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).

**Allowed (narrow known-good signature):** all of sanctioned agent binary path as an ancestor, a specific tool and argument pattern, a working directory under the developer repository root, and a developer-workstation host group. Example: rule "Script interpreter spawned by unusual parent" fires when the sanctioned agent CLI runs `python -m pytest` in `C:\src\<repo>\` on `WS-DEV-*` hosts.

**Never exempt, whatever the parent:**

- Credential access: DPAPI or browser credential-store decryption, `cmdkey /list`, LSASS access, reads of cloud credential files or SSH keys
- Persistence: Startup folder, LaunchAgents, scheduled tasks, services
- Reverse tunnels and ephemeral tunnel services
- Download-then-execute pivots (for example, certutil then bitsadmin after a block)
- AI CLIs started with permission-bypass flags from a non-interactive parent (the s1ngularity pattern: OBSERVED, 2025-08, [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package))
- Agent configuration file changes followed by execution or egress (DPRK operators modified `.claude/settings.json` to fetch a backdoor: OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold))

An exclusion keyed only on the agent's parent process is always rejected. Agent-spawned alert disambiguation (sanctioned workflow, hijacked agent, or attacker framework) is the job of [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md); UC-03 consumes its classification and turns confirmed sanctioned patterns into signatures.

## AI Approach

**Layered**: deterministic aggregation and guards, LLM proposal and safety reasoning, deterministic validation and deployment, deterministic monitoring, LLM diagnosis on rollback.

### Delegation modes

| Mode | What the AI does | Who applies it | Scope |
|---|---|---|---|
| A1 Assist | Drafts an exclusion on request; explains entity clusters | Analyst | Any rule |
| A2 Propose (default) | Opens a PR with the exception, measured impact, residual profile, guard results, and safety reasoning | Detection engineer approves each PR | Any rule; rule logic changes and retirement are A2 at most |
| A3 Act within guardrails | Opens a PR; a deterministic policy service merges if every eligibility condition and CI gate passes | Policy service; sampled human audit | Only the auto-eligible class below |

### A3 auto-eligibility policy (write once, sign off, review quarterly)

A change is auto-eligible only if **all** hold:

1. Type is an exception-list addition. No query edits, threshold changes, rule disablement, or retirement.
2. Rule severity is low or medium, and the rule feeds no correlation rule or risk-scoring input.
3. The exception has at least two fields, one of which pins the executable (path plus signer or hash) or a destination; never a user alone, a host alone, or a parent process alone.
4. Every excluded entity is in the service-account registry or the sanctioned-agent inventory.
5. The rule's technique is not in the never-exempt list above.
6. Trigger: human-confirmed FP dispositions from at least two analysts across at least 7 days; entity persistence of at least 14 of the last 30 days.
7. Burst and correlation guard: all checks pass; zero historical true positives in the excluded set over 90 days.
8. CI passes: schema validation, the rule's positive test still fires ([UC-26](../rule-content-engineering/26-continuous-detection-validation.md)), and the validation-harness regression set shows no lost detections.
9. Expiry set at 90 days or less.
10. Cumulative cap not exceeded: no more than 3 auto-merged exceptions per rule per quarter; beyond that, the rule goes to human review for rewrite.

Write this once, as policy. The former closed-loop draft allowed both "mandatory PR review" and auto-merge; this policy replaces both statements.

### Reasoner and actuator are separate

The tuning agent proposes; it does not merge. It runs under its own non-human identity with read access to alerts and write access only to open PRs. A deterministic policy service checks eligibility and CI and holds merge rights. Writes to exceptions and suppressions get their own approval gate, separate from other automation (PRACTITIONER-OPINION, 2026-07-04, [UnderDefense](https://underdefense.com/blog/ai-soc-guardrails/)). This follows Florian Roth's argument that the reasoning agent should be separated from the component that changes the environment, with autonomy scaled to reversibility (PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)), and CISA's guidance on least privilege, gradual autonomy, logged tool calls, and human approval for high-impact actions (STANDARD, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)). The tuning agent reads attacker-controlled alert content and can change detections, which puts it inside Simon Willison's lethal trifecta unless one leg is removed (PRACTITIONER-OPINION, 2025-06-16, [blog](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)); removing merge rights is that leg.

### Reversible is not the same as harmless

An exception can be reverted in seconds. The detections it suppressed while it was live cannot be recovered. The UK NCSC rates automated actions on potency, scope, criticality, rollout confidence, and recoverability, and advises validating in audit mode first (PRACTITIONER-OPINION, 2026-09-21, [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)). Hence shadow evaluation:

- During the watch window (default 14 days, longer for higher-criticality rules), excluded events still match a shadow copy of the rule that writes to an audit index (for example, a building-block clone of the rule with the exception inverted). Analysts never see them in the queue, but the monitor does.
- Rollback triggers read the shadow index, not analyst overrides, because an analyst cannot override an alert that was never shown.

### Rollback triggers (A3)

| Metric | Trigger |
|---|---|
| Shadow-index match on any burst-guard or Tier 7/8 condition | Immediate rollback, page on-call DE |
| Shadow matches from entities outside the exception's intended scope | Rollback |
| Rule volume below 5% of the projected post-tuning level | Rollback (over-suppression) |
| Adjacent rule (shared source or correlation) silent 3 consecutive days | Rollback and UC-01 diagnosis |
| Analyst marks a shadow-sampled event as true positive | Rollback; demote the rule family to A2 |

Rollback is a deterministic restore through rule change history or a reverse PR. The model writes the explanation afterwards.

### Pipeline

1. Disposition aggregator (deterministic): groups FP dispositions by rule, reason, and entity pattern; separates human from agent sources.
2. Concentration, persistence, clustering (deterministic plus embeddings).
3. Proposal and safety reasoning (LLM), schema-enforced output.
4. Match count, residual profile, guard checks (deterministic, SIEM-computed). The model never estimates volume.
5. Cumulative analysis (LLM) over the full exception set.
6. PR with exception as code; CI gates.
7. Routing (deterministic policy): A3 merge if eligible; else human review.
8. Shadow evaluation and rollback monitoring (deterministic); LLM narrative on trigger.
9. Audit record for every action.

### Proposal schema (abbreviated)

```json
{
  "rule_id": "rule-00421",
  "proposal_id": "TP-001",
  "mode": "A2",
  "exception_entries": [
    {"field": "user.name", "operator": "included", "type": "match", "value": "svc_deploy"},
    {"field": "process.parent.executable", "operator": "included", "type": "match",
     "value": "C:\\Program Files\\DeployAgent\\agent.exe"},
    {"field": "process.code_signature.subject_name", "operator": "included", "type": "match",
     "value": "Example Deploy Vendor"}
  ],
  "measured_impact": {"alerts_matched_30d": 11200, "pct_of_rule": 87.2, "remaining_30d": 1647},
  "trigger": {"human_fp_dispositions": 6, "distinct_analysts": 3, "distinct_days": 11,
              "agent_fp_verdicts": 140, "agent_model_version": "triage-agent v4.2"},
  "persistence_days_of_30": 30,
  "guard": {"burst": "pass", "tier7_8": "pass", "baseline_entity": "pass",
            "correlation_input": false, "historical_tp_90d": 0},
  "safety": {"risk": "LOW",
             "reasoning": "Scoped to the signed deployment agent binary. The same account under any other parent still alerts. Software deployment tool abuse (T1072) would need to run through the signed agent itself."},
  "residual": {"users": 5, "hosts": 42, "command_line_clusters": 23},
  "expires_on": "2027-03-30",
  "recommendation": "APPLY"
}
```

For Elastic custom query and EQL rules, the entries above are a rule exception item (structured entries, not a KQL string); use value lists when the set is large. For ES|QL rules, express the exclusion as a `WHERE NOT (...)` clause in the query, and verify exception-list support for ES|QL rule types in your version against release notes.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Alerts (all workflow states) | Elastic Security alerts index | rule ID, entity fields, `process.*`, `@timestamp` |
| Dispositions | Alert fields or case platform | disposition, reason code, source (human ID or agent ID + model + prompt version) |
| Rule definition and existing exceptions | Detection-as-code repository | query, ATT&CK technique IDs, severity, exception items, value lists |
| Rule inventory | Lookup (shared with UC-01) | rule class, correlation-input flag, owner |
| Service-account registry and agent inventory | Lookup | account, owner, expected binaries; sanctioned agent binaries per host group |
| Agent-descendant flag | Endpoint telemetry or building-block alerts | ancestry to sanctioned agent |
| Tier 7/8 correlation alerts | Alerts index | entities, window |
| Golden set | Validation harness | historical alerts with known TPs per rule family |
| Dispositioner reliability | Harness results | per-analyst accuracy on the golden set |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. See [data-requirements/](../../data-requirements/) for field references.

### Outputs

**Per-rule tuning report (A2)**

```
TUNING REPORT: Suspicious PowerShell Encoded Command (rule-00421)
Period: 30 days | Mode: A2 (human approval required)

CURRENT STATE
  Volume: 12,847 | Hosts: 45 | Users: 6 | Command lines: 87 raw / 12 clusters
  Dominant: svc_deploy via signed deployment agent (87.2%), present 30/30 days
  Feeds correlation: no | Building block: no

PROPOSAL 1: svc_deploy + signed deployment agent parent + signer
  Measured: 11,200 removed (87.2%); 1,647 remain
  Guard: all pass; 0 historical TPs in excluded set (90d)
  Safety: LOW -- same account under any other parent still alerts
  Recommendation: APPLY (expires in 90 days)

PROPOSAL 2: helpdesk_tsmith + "*ScreenConnect*" in command line
  Measured: 45 removed (0.4%)
  Guard: baseline_entity FAIL (present 4 of 30 days)
  Safety: HIGH -- helpdesk accounts are social-engineering targets; ScreenConnect
    was the most common RMM abuse finding in Elastic's Apr-Sep 2026 reporting;
    an offensive framework was reportedly used via a ConnectWise supply-chain
    compromise. Wildcard on a command line is also an over-match trap.
  Recommendation: REJECT. Leave alerting on; volume is small.

CUMULATIVE (if Proposal 1 applied)
  Existing exceptions: 2 | After: 3 | Residual: 5 users, 42 hosts, 23 clusters
  Residual test: still detects encoded PowerShell from interactive users and
  from svc_deploy outside the deployment agent.

POST-TUNING
  UC-01 watches volume and entity diversity for 14 days.
```

**A3 audit record (one per closed-loop action)**: trigger dispositions with sources, proposal, measured impact, guard results, CI results, policy-service decision and policy version, merge commit, shadow-index name, watch window, rollback trigger states, and final outcome. Every action must be reconstructable from this record alone.

**Cumulative-health alert**: raised when a rule reaches the per-quarter cap or its exceptions remove more than 80% of original volume. Options offered to the human: rewrite with positive criteria, split into narrower rules, or stop tuning this rule.

## Implementation Notes

- **Volume is SIEM-computed.** The model proposes the condition; the SIEM counts matches; the count goes into the report. Never accept a model's percentage estimate.
- **Multi-field is safer than single-field.** A user-only or parent-only exception blinds you to any abuse of that identity. Always propose the most specific condition and flag single-field proposals as high risk.
- **The "exclude SYSTEM" trap.** Never propose a blanket SYSTEM exclusion; scope it to specific executables, signers, or command patterns per rule.
- **Service account sprawl.** An attacker-created service account looks like a legitimate one in alert data. Unregistered entities are never auto-eligible.
- **Substring and wildcard traps.** `*ConnectWise*` matches any command line containing the string, including attacker paths. Prefer full-token equality on parsed fields, anchored patterns, and signer checks.
- **Exceptions are not the only lever.** If a rule needs repeated exceptions, the logic is wrong. Recommend a rewrite through [UC-19](../rule-content-engineering/19-detection-rule-generation.md) and the review gate in [UC-18](../rule-content-engineering/18-rule-quality-assessment.md).
- **Batch related rules.** When UC-01 finds a shared noise source across rules, propose the exception once for the cluster and say which entries apply to which rules.
- **Reviewer tiers.** Low-impact PRs can go to junior engineers as a learning queue, with senior review sampled; this keeps a development path that is not review-only.
- **Roll out narrowly.** Start A3 on one low-blast-radius rule family, measure for 60 days, then expand.
- **AI error budget.** Leadership accepts in writing that closed-loop tuning will sometimes be wrong at a measured rate, and what that rate is (Anton Chuvakin's AI Error Budget concept, PRACTITIONER-OPINION, January 2026, [Medium](https://medium.com/anton-on-security/beyond-is-your-soc-ai-ready-plan-the-journey-c9654a9ee175); see [Prerequisite 03](../../prerequisites/03-human-element.md)).

## Evaluation

Golden set: historical alerts per rule family with known true positives, including replayed bursts, seeded agent-spawned risky behavior, and planted "slow seeding" sequences (benign-looking activity for weeks followed by malicious activity under the same entity).

| Measure | Target |
|---|---|
| Proposals that would have removed any known TP | 0 (hard gate) |
| Burst and Tier 7/8 seeded cases rejected or routed | 100% (hard gate) |
| Parent-only agent exemptions proposed | 0 |
| Never-exempt techniques proposed for exclusion | 0 |
| Human acceptance rate in A2 | Tracked; low acceptance means poor proposals |
| Revert rate (A2 and A3), rolling 30 days | Below the agreed error budget |
| Volume reduction on accepted proposals | Measured, not estimated |

This makes the old "residual signal test" measurable: would the tuned rule still have fired on each known TP? Harness design is in [Validation Harness](../../concepts/validation-harness.md).

## Dependencies

- [UC-01: Detection Portfolio Health and Drift](01-detection-performance-analytics.md) -- identifies tuning candidates, provides the rule inventory, and watches tuned rules.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- positive tests in CI.
- [UC-33: Identity and Non-Human Identity Resolution](../ai-assisted-triage/33-identity-nhi-resolution.md) -- canonical entities and account type.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent-spawned alert classification.
- [Prerequisite 02: Process Maturity](../../prerequisites/02-process-maturity.md) -- disposition capture, detection-as-code.
- [Prerequisite 06: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md) -- agent identity, approval gates, audit log (A3).
- [Validation Harness](../../concepts/validation-harness.md) -- golden set and regression gate.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium (A2) / High (A3) | Dispositions with source, persistence, correlation map; A3 adds shadow evaluation and monitoring. |
| AI/ML complexity | Medium | Intent-aware proposals, clustering, safety and cumulative reasoning. |
| Integration effort | Medium (A2) / High (A3) | A2: repository and CI. A3: policy service, kill switch, rollback, audit. |
| Overall | Medium (A2) / Very High (A3) | Run A2 well before attempting A3. |

## Real-World Considerations

- **Trust is low and that is appropriate.** The SANS 2026 detection engineering survey reported that 83% of teams use AI tools but only 42% trust them for core work such as tuning (OBSERVED survey, secondary figures UNVERIFIED against the gated PDF, 2026-06-03, [SANS](https://www.sans.org/white-papers/state-detection-engineering-2026)). A2 as the default matches that.
- **Vendors ship the closed loop; none publishes a revert rate.** Hunters, Prophet Security, Intezer, LimaCharlie, and AiStrike market tuning-from-disposition or self-optimizing detections (VENDOR-CLAIM, 2026, product pages in References). Elastic's Attack Discovery added an alert-analysis workflow that filters likely false positives with rationale (VENDOR-CLAIM, 2026-07-31, [Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)), and Elastic 9.5 Alert Zero writes verdict notes with optional auto-close of high-confidence false positives (VENDOR-CLAIM, 2026-08-04, [Elastic](https://www.elastic.co/blog/whats-new-elastic-9-5-0)). Buy if the vendor's eligibility policy and rollback safety match your risk appetite; either way, those auto-closes are agent dispositions under the integrity rules above.
- **Cumulative-health alerts are often the most valuable output.** Catching "this rule has been tuned to death" before a human notices is detection-engineering hygiene.
- **Exception decay.** Infrastructure, people, and software change. Every exception carries an expiry and an owner; expired exceptions are re-proposed with fresh evidence or dropped.
- **Agentic operators exploit gaps.** Frameworks change route when blocked (proxies, User-Agents, Tor fallback) (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). An exception is a gap with a known shape.

## Related Use Cases

- [UC-01: Detection Portfolio Health and Drift](01-detection-performance-analytics.md) -- upstream candidates and downstream watch.
- [UC-11: AI Triage and Investigation](../ai-assisted-triage/11-llm-triage-verdicts.md) -- source of agent dispositions; confidence-banded routing.
- [UC-20: SOC Agent Oversight and Autonomy Calibration](../strategic/20-analyst-workflow-optimization.md) -- monitors the triage agents whose verdicts feed tuning.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent-spawned alert disambiguation.
- [UC-18: Detection Review Gate for AI-Era Content](../rule-content-engineering/18-rule-quality-assessment.md) -- tuning changes carry AI-authorship provenance and pass the same gate.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- CI positive tests.

## References

- Elastic Security Labs, [Agentic attack endpoint telemetry and detection](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (OBSERVED, 2026-12-11)
- Elastic Security Labs, [CyberStrikeAI AWS CloudTrail intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (OBSERVED, AI role inferred, 2026-11-13)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) -- route-around behavior; ARTEX reportedly used in a ConnectWise supply-chain compromise (secondary, per Elastic) (VENDOR-CLAIM, 2026-11-13)
- Elastic Security Labs, [threats, etc -- November 2026](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust) -- 23 RMM abuse findings, ScreenConnect most common (OBSERVED, vendor report, 2026-11-04)
- Elastic Security Labs, [Living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) -- do not auto-close because a trusted agent is in the tree (OBSERVED, 2026-08-07)
- Elastic Security Labs, [AI agent attack detection: Hugging Face breach](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) -- hosted APIs refused forensic payloads (OBSERVED, relayed, 2026-07-31)
- Sophos X-Ops, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) -- coding agents trip behavioral rules; tune signatures, keep risky-behavior alerting (OBSERVED, June 2026 telemetry, page undated)
- Snyk, [Weaponizing AI coding agents: the Nx malicious package](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) (OBSERVED, 2025-08)
- Google Threat Intelligence Group, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (OBSERVED, 2026-11-16)
- Florian Roth, [Why defensive AI has a harder job than offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (PRACTITIONER-OPINION, 2026-08-12)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (PRACTITIONER-OPINION, 2026-09-21)
- CISA and partners, [Careful Adoption of Agentic AI Services (Cyber Centre copy)](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (STANDARD, 2026-04/05)
- UnderDefense, [AI SOC guardrails](https://underdefense.com/blog/ai-soc-guardrails/) -- separate approval gate for suppression writes (PRACTITIONER-OPINION, 2026-07-04)
- Simon Willison, [The lethal trifecta](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/) (PRACTITIONER-OPINION, 2025-06-16)
- Anton Chuvakin, ["Beyond 'Is Your SOC AI Ready?' Plan the Journey!"](https://medium.com/anton-on-security/beyond-is-your-soc-ai-ready-plan-the-journey-c9654a9ee175) -- AI Error Budget (PRACTITIONER-OPINION, January 2026)
- SANS, [State of Detection Engineering 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) (OBSERVED survey; figures UNVERIFIED against primary, 2026-06-03)
- Security Boulevard, [Elastic expands Attack Discovery](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/) (VENDOR-CLAIM, 2026-07-31)
- Elastic, [What's new in Elastic 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0) -- Alert Zero, rule change history, closing reasons (VENDOR-CLAIM, 2026-08-04)
- Vendor closed-loop tuning pages (VENDOR-CLAIM, 2026; undated product pages): [Hunters Pathfinder AI](https://www.hunters.security/pathfinder-ai), [Prophet Security platform](https://www.prophetsecurity.ai/platform), [Intezer](https://intezer.com/forensic-ai-soc/), [LimaCharlie agentic MDR pipeline](https://limacharlie.io/blog/agentic-mdr-pipeline-detection-engineering-at-scale), [AiStrike at RSAC 2026](https://ai-techpark.com/aistrike-launches-continuous-detection-engineering-at-rsa-2026/)
- MITRE ATT&CK, [T1072 Software Deployment Tools](https://attack.mitre.org/techniques/T1072/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) (STANDARD)
- Palantir, [Alerting and Detection Strategy Framework](https://github.com/palantir/alerting-detection-strategy-framework) -- exclusion documentation standards (PRACTITIONER-OPINION, long-standing)

## Changelog

- 2026-12-30: Rewritten as "Disposition-Driven Rule Tuning" (was "Automated Rule Tuning Recommendations"). Absorbed UC-02 Entity Cardinality Noise Analysis (semantic clustering, effective cardinality, persistence as the primary discriminator; domain entity table moved to the concept doc) and UC-30 Self-Optimizing Closed-Loop Tuning (now the A3 mode, with one written auto-eligibility policy that resolves the old PR-review versus auto-merge contradiction, shadow evaluation for rollback, reasoner/actuator split, and audit record). Added disposition integrity (agent verdicts are not ground truth; feedback poisoning), burst and correlation guard, agent-aware tuning policy per Sophos and Elastic, Maturity Placement, and evaluation. Elastic exception items and ES|QL replace multi-SIEM syntax; ScreenConnect example updated with 2026 evidence and changed to REJECT; vendor references dated and labelled.
