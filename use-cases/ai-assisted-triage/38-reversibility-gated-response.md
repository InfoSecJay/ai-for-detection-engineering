# UC-38: Reversibility-Gated Response Recommendation

## Category

AI-Assisted Triage

## Summary

An AI recommender reads an escalated incident and proposes the smallest containment action that would stop it, with the corroborating evidence and a plain statement of what the action will not undo. A deterministic policy layer, not the AI, then classifies each proposed action by reversibility, blast radius, asset criticality, identity class, and the count of independent corroborating signals, and decides whether it needs human approval (A2, the default), may execute automatically because it falls in a pre-authorized reversible class on an ordinary asset (A3), or is denied. The actuator that executes approved actions is a separate component with its own scoped identity, a kill switch, and an audit trail. This is the response-side application of the repository's design principles 4 and 5: autonomy scales with reversibility, and the reasoner is not the actuator ([maturity model](../../maturity-model/README.md#2-design-principles)).

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 4 -- Continuous improvement and potential enhancements. Response is not itself a DEBMM behavior; it is placed at Tier 4 because containment amplifies every upstream detection error, so it presumes the Tier 3 behaviors (triaging false negatives, external validation, advanced TTP coverage) and the Tier 2 behavior of continuously tuning false positives are already working. See the [Tier 4 row of the matrix](../../maturity-model/README.md#tier-4----expert) |
| AI delegation ceiling (2027) | A2 Propose by default: every containment recommendation is approved by a human before it takes effect. A3 Act within guardrails only for actions the response policy pre-authorizes as reversible, on assets classed ordinary, when at least the policy's minimum number of independent signals agree. Critical servers, identity infrastructure, privileged accounts, and agent identities stay at A2 always. A4 is out of scope for production changes ([Axis 2](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs)) |
| Promotion evidence | Per action class, before any A3 class is enabled: (1) a replay of at least 50 historical escalations through the recommender and policy layer with over-containment rate (contained / contained-and-benign) measured and below the threshold the response owner set; (2) at least 30 days at A2 with every recommendation in the class reviewed, an approval-without-edit rate the owner accepts, and zero recommendations that would have contained a protected-class asset; (3) rollback for the action exercised end to end in a test environment; (4) a kill-switch drill completed and logged |
| Demotion trigger | Automatic drop of the affected class (or all classes) to A2 on: any automatic action against an asset or identity outside the pre-authorized scope; a post-review finding of an unjustified containment; a rollback that failed or took longer than the policy allows; the auto-action rate limit tripping; a model, prompt, or tool-set change that has not been re-evaluated; or `injection_suspected` content found in the evidence behind an executed action |
| Commodity check | Platforms ship response actions, workflow engines, and approval steps (for example, Elastic Workflows with human-in-the-loop approval, version history, and rollback; VENDOR-CLAIM, 2026-07-31, [coverage](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)), and EDRs ship host isolation. What remains to build is environment-specific: the action catalog with reversibility and blast-radius ratings, the corroboration-independence rules, the asset and identity protected classes, the over-containment measurement, and the post-review loop |

## Problem Statement

Machine-speed intrusions put pressure on response autonomy. Elastic Security Labs studied four suspected agentic intrusion sessions across eight hosts: more than 15,000 endpoint behavior alerts, peaks of 33 alerts per minute on one host, and per-operation blocking that did not stop the sessions -- one host logged more than 5,000 denied actions and stayed active for 11 hours, because the frameworks routed around each block (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Average eCrime breakout time was reported at 29 minutes, the fastest at 27 seconds (VENDOR-CLAIM, 2026-02-24, [CrowdStrike](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report)). Rob T. Lee frames the gap as "the ratio of attack velocity to detection velocity" and argues for AI defense at machine speed (PRACTITIONER-OPINION, 2025-12-19, [SANS](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense)). A human approving every isolation one at a time does not keep pace with that.

The opposite failure is just as documented. Florian Roth puts it as "an asymmetry in the cost of being wrong": an attacker who fails retries; a defender whose automated action is wrong causes an outage. He argues that "investigation, threat hunting and evidence collection are much better targets for broad autonomy" and that "defenders need much stronger guarantees before allowing an AI system to change production". His proposed shape is concrete: separate the reasoning agent from the component that changes the environment; put a policy layer between them that checks action type, confidence, asset criticality, scope, reversibility, and corroborating signals; grant narrow, temporary privileges; keep an audit trail; allow temporary containment of ordinary workstations when several independent signals agree; require human approval for critical servers, identity systems, and privileged accounts (PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)). Dave Chismon of the UK NCSC rates each automated defensive action on potency, scope, criticality, rollout confidence, and recoverability, and recommends starting with low-potency advisory AI (PRACTITIONER-OPINION, 2026-09-21, [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)). The CISA-led joint guidance asks for human approval for high-impact or irreversible actions and for expanding agent autonomy gradually (STANDARD, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)).

The measured risk of getting this wrong: in one preprint, a frontier-model incident-response agent contained 100% of true threats but with an 82.5% false-positive rate (OBSERVED research, preprint, 2026-01, [arXiv 2601.21083](https://arxiv.org/html/2601.21083)). An agent that contains everything looks perfect on recall and takes the business offline. And the alerts it would act on are noisy in known ways: Elastic's early agentic-framework rules false-positived on employee IDs, package-manager temp suffixes, and benign AI assistants (same Elastic study), and legitimate coding agents trip credential-access rules often enough that they were 56.2% of blocking hits in one week of vendor telemetry (OBSERVED, vendor telemetry, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)).

Deterministic SOAR already solves part of this: a high-fidelity rule triggers a fixed playbook. That path should stay and should be preferred where it works. It does not solve the cases a playbook was not written for, the choice between several possible actions, or the explanation an approver needs in the 60 seconds they have. Those are reasoning and synthesis tasks; the decision about whether an action may run without a human is not, and stays deterministic.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **A response autonomy policy, written and owned.** Which action classes exist, who may approve each, which are pre-authorized for automatic execution and under what conditions, the rate limits, and the post-review SLA. This is a [Pillar 2 (Process Maturity)](../../prerequisites/02-process-maturity.md) artifact signed off by the asset and identity owners, because "all defensive problems are political problems" (Chismon, above).
- **An action catalog with ratings.** Every response action the actuator can take, each rated for reversibility (how, how fast, by whom), blast radius (one process, one user, one host, many users, a shared service), and the evidence it needs. Example ratings are in AI Approach below.
- **Asset criticality and identity classes on the alert.** For example, in Elastic: asset criticality assigned to hosts and users so it is stamped on alerts at alert time, plus `identity_class`, `is_privileged`, and the agent identity schema from [UC-33](33-identity-nhi-resolution.md). The policy layer cannot protect critical servers or privileged accounts it cannot recognize. Unassigned criticality is treated as critical, not ordinary.
- **High-fidelity deterministic triggers.** Correlation rules that represent several signals agreeing (the catalog's agentic-tempo and agent-plane tiers, kill-chain sequences, risk accumulation) and escalations from [UC-11](11-llm-triage-verdicts.md) and [UC-12](12-alert-cluster-narrative-synthesis.md). Low and medium single alerts feed correlation; they do not trigger containment (Elastic's CyberStrikeAI lesson: "high-fidelity rules should drive automated response, low/medium should feed correlation"; OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
- **Signal provenance for independence checks.** Each alert carries its data source and sensor (`event.dataset`, `event.module`, the rule's tags) and the source event IDs it was built from, so the policy layer can tell two rules firing on one process event from two sensors seeing the same behavior.
- **A workflow engine with approval routing, rollback, and audit.** For example, Elastic Workflows. Every action has a paired undo step, approval routing by action class and asset owner, and an immutable log.
- **Response integrations with scoped credentials.** EDR host isolation and process kill APIs, IdP session and token revocation, account disable, cloud access-key deactivation and session-deny policies, egress block lists. The actuator holds these credentials; the recommender never does. Each is an `agent` or `service` principal in the identity registry with an owner, an expiry, and a revocation path ([Prerequisite 06](../../prerequisites/06-agent-infrastructure.md)).
- **A kill switch outside the model.** A flag in the policy layer that forces every action class to A2 (and, separately, halts the actuator) without a deployment. Tested.
- **Case management.** Every recommendation, decision, and action lands in the case for the incident.

## Where AI Adds Value

1. **Assembling the corroboration argument.** Given the incident, the AI gathers the signals that support containment and says which are independent: an EDR behavior alert, an identity-provider sign-in anomaly, and a cloud API burst from the same source are three; two rules matching the same process event are one. It cites alert IDs and source event IDs. The policy layer then counts only signals that pass deterministic independence checks (distinct data source, distinct source event, rule not a building block of another counted rule). The AI can lower the count by flagging dependence it notices; it cannot raise it.

2. **Proposing the minimal effective action.** The right action depends on what the evidence shows, and the obvious action is often wrong. For stolen cloud credentials, an IP block does not stop the attacker, who rotates sources; key deactivation plus a deny policy on tokens issued before the incident does, which is the containment Elastic prototyped for the CyberStrikeAI case (`iam:UpdateAccessKey` and a token-issue-time deny policy, run from a Lambda function; OBSERVED, 2026-11-13, Elastic above). For an identity compromise, session and token revocation comes before account disable. For a workstation with an agentic framework running, host isolation; for a server running the same, the AI recommends isolation and routes it to the service owner, and proposes process-level actions that can run meanwhile. The AI ranks candidate actions by the catalog's reversibility and blast-radius ratings and explains the choice.

3. **Stating what the action will not undo.** Isolation stops further actions; it does not undo actions already executed, recover exfiltrated data, or invalidate credentials already harvested. Entra access tokens can live 60-90 minutes without Continuous Access Evaluation, and AWS role-session revocation does not affect IAM long-term access keys (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). The recommendation lists these residual risks and the follow-up actions they imply, so the approver does not mistake containment for remediation.

4. **Writing the approval and post-review packet.** One screen for the approver: what happened (citing the cluster from UC-12), what will be done, why this action and not a larger one, what it will not fix, how to roll it back, and who is affected (from asset and identity context). For A3 actions, the same packet is the input to post-review.

5. **Flagging collateral and conflicts.** The account to be disabled is a service principal that a payroll integration uses; the host to be isolated runs a coding agent whose credential access was task-consistent per the session hook log ([UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md)); the identity is the SOC's own triage agent. These are judgment calls over context the policy layer passes through but does not interpret.

What stays deterministic: the trigger, the action catalog and its ratings, the asset and identity protected classes, the independence checks and the count, the decision to require approval, the rate limits, the kill switch, the execution, the verification, and the rollback.

## AI Approach

**Reasoner and actuator separated by a deterministic policy layer.** The recommender is an LLM agent with read-only tools (the same tool set as [UC-11](11-llm-triage-verdicts.md): alert, cluster, entity context, asset and identity lookup, action catalog). It emits a structured proposal. It has no response credentials.

```
High-fidelity trigger (correlation rule, UC-11/UC-12 escalation)
        |
        v
+--------------------------+      read-only tools: alerts, cluster (UC-12),
| Recommender (LLM agent)  |<---  entity profile, asset criticality,
| proposes actions,        |      identity record (UC-33), action catalog
| cites evidence           |
+--------------------------+
        |  proposal JSON (actions[], evidence[], residual_risk[], rollback[])
        v
+--------------------------------------------------------------+
| Policy layer (deterministic, versioned, no model calls)      |
|  1. action in catalog?               no  -> deny             |
|  2. target protected class?          yes -> A2 (owner route) |
|     (critical asset, identity infra, privileged, agent,      |
|      unassigned criticality)                                 |
|  3. action pre-authorized for A3?    no  -> A2               |
|  4. independent signals >= minimum?  no  -> A2               |
|  5. blast radius <= class limit?     no  -> A2               |
|  6. auto-action rate under limit?    no  -> A2 + page        |
|  7. kill switch off?                 no  -> A2               |
|  all pass -> A3: execute, then post-review                   |
+--------------------------------------------------------------+
        |                               |
        v                               v
  Human approval (A2)             Actuator (workflow, scoped creds)
        |                               |
        +---------------> execute <-----+
                             |
                             v
               verify effect, log, open or update case,
               schedule post-review, keep rollback ready
```

**Example action catalog (starting point; the response owner sets the real values).**

| Action | Reversibility | Blast radius | Ordinary asset or user | Protected class |
|---|---|---|---|---|
| Collect evidence (process tree, triage package, memory) | No production change | None | A3 | A3 |
| Kill process, quarantine file | High (file restorable; process can be restarted) | One process | A3 if pre-authorized | A2 |
| Isolate workstation via the EDR | High (release from isolation) | One user | A3 if pre-authorized and signals agree | n/a |
| Revoke user sessions and refresh tokens | High (user signs in again) | One user | A3 if pre-authorized and signals agree | A2 |
| Isolate server | Technically high, operationally low | Many users or a service | A2 | A2 with service owner |
| Deactivate cloud access key; deny tokens issued before T | High (reactivate key, remove policy) | Every workload using the key or role | A2 | A2 |
| Disable account | Medium (dependent integrations break) | One user plus dependents | A2 | A2 |
| Block IP or domain at egress | High, but shared infrastructure | Potentially many | A2 | A2 |
| Rotate or delete secrets, reset credentials | Low (breaks consumers) | All consumers | A2 | A2 |
| Reimage, delete mailbox rules, remove persistence | Low | Varies | A2 | A2 |
| Any action on domain controllers, the IdP, PAM, the SIEM, or the SOC's own agents | -- | Environment-wide | A2 | A2, never A3 |

The last row mirrors the maturity model's gating rule: no agent isolates a domain controller at A3, regardless of tier.

**Proposal contract.** Output fields: `incident_id`; `actions[]` each with `action_id` (from the catalog), `target` (canonical host or identity ID), `rationale`, `evidence[]` (alert IDs and source event IDs), `independent_signal_claims[]`, `residual_risk[]` (what the action will not undo), `rollback` (the catalog's undo step, parameterized), and `alternatives_considered[]`; plus `injection_suspected` and `confidence_band`. The runner rejects any proposal whose evidence IDs do not exist or whose `action_id` is not in the catalog.

**Worked example: the deterministic path first.** Elastic's remedy for the agentic endpoint sessions was entirely deterministic: an ES|QL rule over endpoint alerts and an Elastic Workflow that ran every five minutes, isolated a matching host in about three seconds, and opened a case (OBSERVED, 2026-12-11, Elastic above). If a rule like that is precise enough in your environment, run it as a pre-authorized playbook with no AI in the loop. UC-38 adds value around it: the recommender handles escalations that do not match a playbook, proposes the identity and cloud actions the host playbook does not take, and writes the post-review packet for every automatic isolation.

A trigger in the same spirit, for example in Elastic ES|QL. Unvalidated design; thresholds are hypotheses to tune against your own alert history before production:

```esql
// Host alert burst with cross-source corroboration: candidate containment trigger.
// Counts closed alerts too: a triage agent closing alerts must not hide a burst.
FROM .alerts-security.alerts-default
| WHERE @timestamp >= NOW() - 10 minutes
    AND host.id IS NOT NULL
    AND kibana.alert.rule.building_block_type IS NULL
| STATS
    Esql.alert_count      = COUNT(*),
    Esql.rule_dc          = COUNT_DISTINCT(kibana.alert.rule.uuid),
    Esql.dataset_dc       = COUNT_DISTINCT(event.dataset),
    Esql.technique_values = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.criticality      = VALUES(host.asset.criticality),
    Esql.first_seen       = MIN(@timestamp),
    Esql.last_seen        = MAX(@timestamp)
  BY host.id, host.name
| WHERE Esql.rule_dc >= 5 AND Esql.dataset_dc >= 2
| SORT Esql.rule_dc DESC
| LIMIT 100
```

The rule emits facts (distinct rules, distinct data sources, criticality); it does not decide. `host.asset.criticality` is populated on alerts by Elastic asset criticality when assigned -- verify the field name in your version, and treat a missing value as protected. The policy layer reads the result: `Esql.dataset_dc` is the floor for independent signals, and a host whose criticality is missing or not in the ordinary set routes to A2.

**Workflow shape (illustrative; this is not the Elastic Workflows schema -- verify against the Workflows documentation for your version):**

```yaml
name: contain-workstation-on-policy-pass
trigger: policy_decision            # emitted by the policy layer, never by the recommender
steps:
  - check_kill_switch               # halt if engaged
  - check_rate_limit:               # e.g. max 5 automatic isolations per hour environment-wide
      on_exceed: route_to_approval_and_page
  - edr_isolate_host:
      host_id: "{{ decision.target }}"
      credential: soc-actuator-edr  # scoped, expiring, registered in the identity lookup
  - verify_isolation:               # poll EDR status; fail -> page on-call
      timeout: 60s
  - case_update:
      attach: [proposal, policy_decision, verification]
  - schedule_post_review:
      within: 24h
rollback:
  - edr_release_host: { host_id: "{{ decision.target }}" }
```

**Post-review and audit.** Every A3 action is reviewed by a human within the policy's SLA (24 hours is a reasonable start), and a sample of A2 approvals is re-reviewed to catch rubber-stamping. Each review records justified, unjustified, or justified-but-oversized. The log keeps the proposal, the policy inputs and decision, the approver, the actuator call, verification, and any rollback, so a decision can be replayed. Unjustified containments are the over-containment numerator; they also feed [UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md) when the root cause is a noisy trigger.

**Model choice.** Use the model your evaluation harness has qualified for this task; the recommender's job is bounded reasoning over structured inputs, and the policy layer, not the model, is the safety control. Keep a self-hosted model path: hosted frontier APIs refused forensic payload analysis during the 2026 Hugging Face incident (OBSERVED, relayed by Elastic, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)), and a containment recommendation is exactly when that matters.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Escalated incident or cluster | Alerts index, UC-12 cluster output | alert IDs, `kibana.alert.rule.uuid`, `event.dataset`, source event IDs, `host.id`, `user.id`, timestamps |
| Asset context | Asset criticality, CMDB or entity store | `host.asset.criticality`, owner, business service, server or workstation |
| Identity context | `lookup-identity-resolution` (UC-33) | `canonical_user_id`, `identity_class`, `is_privileged`, agent identity fields |
| Entity profile | [Entity behavior profile](../../concepts/entity-behavior-profile.md) | risk, alert history, flags |
| Action catalog | Versioned file in the detection-as-code repository | `action_id`, reversibility, blast radius, pre-authorization conditions, rollback step |
| Response policy | Versioned file | protected classes, minimum independent signals per class, rate limits, approver routing, kill-switch state |
| Coding-agent session context (optional) | Agent hook logs, agent-descendant flag (UC-25) | tool calls, shell commands, MCP calls per session |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for field references.

### Outputs

**A containment proposal and its policy decision:**

```json
{
  "incident_id": "case-2026-12-20-0117",
  "actions": [
    {
      "action_id": "edr.isolate_host",
      "target": "host:WS-FINANCE-04",
      "rationale": "Agentic-framework burst on a workstation: 14 distinct behavior rules in 9 minutes, intent-ID naming in scratch paths, LSASS access via comsvcs.dll.",
      "evidence": ["alert:9f1c...", "alert:a27d...", "alert:c03e..."],
      "independent_signal_claims": [
        {"source": "endpoint", "alerts": ["alert:9f1c...", "alert:a27d..."], "note": "two rules on two different process events"},
        {"source": "idp", "alerts": ["alert:c03e..."], "note": "sign-in for CORP\\jsmith from a new ASN 6 minutes earlier"}
      ],
      "residual_risk": [
        "Isolation does not undo the LSASS read; credentials cached on the host must be treated as exposed.",
        "Access tokens already issued to CORP\\jsmith can remain valid until expiry unless sessions are revoked."
      ],
      "rollback": "edr.release_host host:WS-FINANCE-04",
      "alternatives_considered": ["edr.kill_process only -- rejected: the framework re-spawned after two prior blocks"]
    },
    {
      "action_id": "idp.revoke_sessions",
      "target": "user:u-104872",
      "rationale": "Follows from residual risk above.",
      "evidence": ["alert:c03e..."],
      "rollback": "none required; user re-authenticates"
    }
  ],
  "injection_suspected": false,
  "confidence_band": "high",
  "policy_decision": [
    {"action_id": "edr.isolate_host", "independent_signals_counted": 2, "minimum": 2, "protected_class": false, "decision": "A3_execute"},
    {"action_id": "idp.revoke_sessions", "protected_class": false, "decision": "A3_execute"}
  ]
}
```

Other outputs: the approval packet rendered into the case; the post-review record; and a monthly report per action class (recommendations, approvals, edits, automatic executions, unjustified containments, rollbacks, median time from trigger to containment).

## Implementation Notes

**Start with evidence collection and A2 for everything else.** The first production deployment should execute nothing automatically except evidence collection. Promote one action class at a time (workstation isolation is the usual first) after its promotion evidence is in. NCSC's advice to start low-potency and validate in audit mode applies directly: run the policy layer in shadow mode against live escalations and compare its decisions with what humans approved.

**Define "independent" in code, not in the prompt.** A workable starting rule: two signals are independent if they come from different `event.dataset` values, or from the same dataset but different source events and different rule families, and neither is a building block of the other. Store the rule with the policy; the AI's independence claims are advisory input to a human, never to the counter.

**Rate limits are a detection.** If the actuator is asked for more automatic actions than the limit allows, either a real outbreak is under way or something upstream (a bad rule, an injected prompt, a model regression) is wrong. Both justify stopping automatic execution and paging a human.

**The response system is an attack surface.** An adversary who can write text into fields the recommender reads (command lines, User-Agents, file names) can try to steer it into recommending containment of a critical server -- a denial-of-service carried out by your own tooling. Agentic frameworks already put prompt-injection phrasing in command lines (Elastic ships a rule for shells spawned with such phrasing; see [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md)), and log-field injection against SOC agents has been shown in research (OBSERVED in research, 2026, [NDSS WOSOC](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf), claim from abstract only). The defense is structural: the policy layer's protected classes and rate limits do not read model output as authority, and the recommender has no actuator credentials. The recommender reads untrusted content and sees private data, so it must not also have an outbound channel: remove that leg of the lethal trifecta (Simon Willison, PRACTITIONER-OPINION, 2025-06-16, [blog](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)).

**Coding agents on developer workstations.** A developer endpoint where a sanctioned coding agent tripped credential-access rules is the most likely over-containment case. The recommender should read the session hook log and agent-descendant flag and say whether the behavior was task-consistent; the policy should require a human for isolation of hosts with an active sanctioned agent session until your own over-containment data says otherwise. Never treat "a trusted agent is in the process tree" as a reason not to escalate (Elastic, OBSERVED, 2026-08-07, [coding agent LaunchAgent and tunnel](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)); treat it as a reason for a person to decide.

**Cloud containment needs two actions.** For stolen cloud credentials, pair key deactivation with a deny on tokens issued before the containment time, and verify both took effect. An IP block alone does not stop stolen credentials (Elastic CyberStrikeAI lessons, above).

**Measure time, not just correctness.** Track trigger-to-recommendation and recommendation-to-decision latency per class. If A2 approvals routinely take longer than the attacker's observed tempo for that class, that is the evidence for promoting the class to A3 -- or for a better deterministic playbook.

## Dependencies

- [Prerequisite 02: Process Maturity](../../prerequisites/02-process-maturity.md) -- response autonomy policy and approver roles.
- [Prerequisite 06: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md) -- scoped identities for recommender and actuator, approval gates, audit log, evaluation harness.
- [UC-33: Identity and Non-Human Identity Resolution](33-identity-nhi-resolution.md) -- identity classes, privileged flag, agent identity schema.
- [UC-11: AI Triage and Investigation](11-llm-triage-verdicts.md) and [UC-12: Correlated Incident and Agentic Session Reconstruction](12-alert-cluster-narrative-synthesis.md) -- escalations and clusters that feed the recommender.
- [Correlation Rule Catalog](../../correlation-rules/correlation-rule-catalog.md) -- high-fidelity triggers.
- [Validation Harness](../../concepts/validation-harness.md) -- replay and over-containment measurement.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium | Asset criticality and identity classes on alerts, signal provenance, action catalog as code. |
| AI/ML complexity | Medium | Bounded recommendation over structured inputs; the hard part is the evaluation (replay set, over-containment labels), not the prompt. |
| Integration effort | High | Response integrations with scoped credentials, workflow approval routing, rollback for every action, kill switch, and sign-off from asset and identity owners. |
| Overall | **High** | The organizational agreement on the policy is usually the longest pole. |

## Real-World Considerations

**Political before technical.** The action catalog and protected classes are negotiated with the owners of the assets and identities being contained. Without their sign-off, A3 will be switched off after the first wrong isolation, and rightly.

**Recall is not the metric.** An agent that contains everything has perfect recall. Report over-containment rate, rollback count, and time to contain together, per action class, and gate promotion on the first.

**Containment is not remediation.** Every packet says what the action will not undo. Post-review checks that the follow-up (credential rotation, persistence removal, reimaging) was actually scheduled.

**Stealthier frameworks are coming.** GTIG notes current agentic frameworks "trade stealth for speed" and expects that to change (PREDICTED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Burst-based triggers will lose recall; the policy layer and the corroboration requirement should not be tied to tempo alone.

**Autonomy and severity are separate.** A slow, human-directed intrusion against a critical server is more dangerous than a loud agentic one against a workstation, and it lands in the A2 path by design (Anthropic, OBSERVED, vendor-reported, 2026-09, [report](https://www.anthropic.com/threat-intelligence-report-september-2026)). Do not let tempo raise an action's automatic eligibility.

**Accountability stays with people.** "The analyst is the one responsible for the actions they take, not the AI" (Allie Mellen, PRACTITIONER-OPINION, 2025-05-21, [Tines Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/)). For A3 classes, the response owner who signed the pre-authorization is accountable; post-review is how they exercise it.

## Related Use Cases

- [UC-11: AI Triage and Investigation](11-llm-triage-verdicts.md) -- verdicts and investigation output feed the recommender; UC-11 never actuates.
- [UC-12: Correlated Incident and Agentic Session Reconstruction](12-alert-cluster-narrative-synthesis.md) -- the session view the recommender reasons over.
- [UC-20: SOC Agent Oversight and Autonomy Calibration](../strategic/20-analyst-workflow-optimization.md) -- owns promotion and demotion decisions across agents, including this one.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent-spawned alert disambiguation before containment.
- [UC-33: Identity and Non-Human Identity Resolution](33-identity-nhi-resolution.md) -- protected identity classes.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- unjustified containments caused by noisy triggers become tuning input.
- [Agentic SOC Architecture](../../concepts/agentic-soc-architecture.md) -- the reasoner, policy layer, and actuator in the wider architecture.

## References

- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (Nextron, 2026-08-12) (PRACTITIONER-OPINION)
- Dave Chismon, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (UK NCSC, 2026-09-21) (PRACTITIONER-OPINION)
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (2026-04/05; Cyber Centre copy modified 2026-09-10) (STANDARD)
- Elastic Security Labs, [Agentic attack endpoint telemetry detection](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11) -- 15,000+ alerts, blocking did not stop sessions, ES|QL rule plus Workflow isolation in about 3 seconds (OBSERVED)
- Elastic Security Labs, [CyberStrikeAI AWS CloudTrail intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13) -- key deactivation and token-issue-time deny containment; IP blocks do not stop stolen credentials (OBSERVED, AI role inferred)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13) -- pre-decided containment; token lifetime and role-session revocation limits (VENDOR-CLAIM)
- Elastic Security Labs, [Coding agent LaunchAgent and tunnel detection](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (2026-08-07) -- do not auto-close because a trusted agent is in the tree (OBSERVED)
- Elastic Security Labs, [AI agent attack detection: Hugging Face breach](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) (2026-07-31) -- hosted APIs refused forensic analysis (OBSERVED, relayed)
- Security Boulevard, [Elastic expands Attack Discovery toward Alert Zero](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/) (2026-08, announcement 2026-07-31) -- Workflows approval, version history, rollback (VENDOR-CLAIM)
- arXiv, [2601.21083](https://arxiv.org/html/2601.21083) (2026-01, preprint) -- frontier IR agent: 100% containment of true threats, 82.5% false-positive rate (OBSERVED research)
- Sophos X-Ops, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (telemetry 2026-06) -- coding agents trip credential-access rules (OBSERVED, vendor telemetry)
- CrowdStrike, [2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report) (2026-02-24) -- breakout times (VENDOR-CLAIM)
- Rob T. Lee, [AI-powered attack that breaks the detection model](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense) (SANS, 2025-12-19) (PRACTITIONER-OPINION)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16) (OBSERVED and PREDICTED)
- Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026) (2026-09) -- autonomy and severity are separate (OBSERVED, vendor-reported)
- Simon Willison, [The lethal trifecta](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/) (2025-06-16) (PRACTITIONER-OPINION)
- Allie Mellen, [Autonomous SOC: Forrester Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/) (2025-05-21) (PRACTITIONER-OPINION)
- NDSS WOSOC 2026, [workshop paper on log-field prompt injection against SOC agents](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf) (2026; content not readable on fetch, claim from search snippet) (OBSERVED in research)

## Changelog

- 2026-12-30: New use case. Reasoner/policy/actuator split with a deterministic action catalog rated by reversibility and blast radius, protected classes, and an independent-signal count; A2 default, A3 only for pre-authorized reversible actions on ordinary assets; Elastic Workflows isolation and CyberStrikeAI key-deactivation examples; over-containment evidence, kill switch, rate limits, and post-review.
