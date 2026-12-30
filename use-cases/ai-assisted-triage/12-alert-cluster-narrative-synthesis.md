# UC-12: Correlated Incident and Agentic Session Reconstruction

## Category

AI-Assisted Triage

## Summary

Deterministic correlation groups alerts by entity, kill-chain stage, risk, and tempo. The AI then reconstructs what the group actually is: one incident or several, one operator or a coincidence, an agentic framework, a benign coding agent, or a human-paced intruder. It proposes merges and splits the fixed rules cannot make (a return after a 14-day gap, identity variants across cloud accounts, two unrelated events on one host), labels attack stages, names the stages with no alert, and hands a cited timeline to analysts and to the response policy. It is graded on a correlation golden set for false merges and over-splits, because a wrong merge is as harmful as a missed link.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 3 -- Advanced TTP coverage (correlation-first coverage of machine-speed and multi-identity intrusions); feeds Tier 3 -- Triaging false negatives (stages with no alert). |
| AI delegation ceiling (2027) | A2 Propose -- merges, splits, stage labels, and operator-mode hypotheses are proposals a human approves before cases are merged or closed. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs). The investigation queries it runs may use the A3 read-only tool layer from [UC-11](11-llm-triage-verdicts.md). |
| Promotion evidence | A1 to A2: on the correlation golden set, pairwise false-merge and over-split rates inside agreed limits, 100% citation validity, stage-label accuracy measured, and no "agentic" label on any human-paced decoy scored as lowering severity. |
| Demotion trigger | A production false merge that hid or delayed an incident; golden-set regression after a model, prompt, or correlation-rule change; any citation to an alert ID that does not exist (fail closed); reconstruction latency above the SLO. |
| Commodity check | LLM alert grouping with narratives ships in platforms (for example, Elastic Attack Discovery, which verifies every cited alert ID before publishing). Build the deterministic Tier 7 tempo layer, adaptive windows, boundary adjudication, the correlation golden set, and the handoff to response. |

## Problem Statement

The defender-relevant change in agentic intrusions is tempo and volume, not new techniques. The existing behavior rules mostly fire; what fails is linking them fast enough.

- **Thousands of alerts, few sessions.** Elastic studied four suspected agentic sessions on eight hosts over 30 days: more than 15,000 endpoint behavior alerts, a peak of 33 alerts per minute on one host, ordinary post-exploitation (SAM hive saves, LSASS dumps via comsvcs.dll, DCSync-style replication, base64 staging), and numbered "intent IDs" in task names, scratch directories, and script names. 1,092 of 1,992 peak-hour alerts carried an intent ID, so the marker is useful but partial. Blocking individual actions did not stop the sessions; one host logged more than 5,000 denied alerts and the operator stayed active for 11 hours. The fix was correlation over many alerts plus automated isolation (OBSERVED, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
- **Many low alerts, one operator, long gaps.** In a cloud case an operator using the open-source CyberStrikeAI platform used eight identities across four AWS accounts over 16 days: 56 DescribeInstanceAttribute calls in 141 ms, three GetCallerIdentity calls in the same second across three accounts, an SSM SendCommand 29 seconds after a SecureString read, then a 14-day gap and a return. All 78 alerts were medium or low; six rules each caught part of it; only source-IP correlation tied it together, and the return fell outside any fixed window (OBSERVED, AI role inferred from tool attribution and machine speed, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
- **Frameworks route around blocks.** Elastic's review of five agentic offensive frameworks found bursts of 2-25 seconds, human approval off by default in three, and route changes (proxies, User-Agents, Tor fallback) when blocked; one actor cluster averaged about 23 hours per successful project (VENDOR-CLAIM, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).

Deterministic grouping makes two opposite errors here. A fixed host-and-window rule over-merges (an admin's patching run lands in the same cluster as the intrusion on the same host) and over-splits (the operator's return after 14 days, or the same actor behind three identities, becomes a new cluster). Writing a deterministic rule for every boundary case does not scale. Judging whether two clusters are one story, from process lineage, markers, tempo, and identity links, is a reasoning task.

Narration alone is not the use case. Summarizing a cluster is a platform feature in 2027. The value is reconstruction that is measured: how often it merges what should be apart and splits what should be together.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **The correlation catalog, deployed.** From the [catalog](../../correlation-rules/correlation-rule-catalog.md): Tier 1 entity-centric rules (user, host, source IP, cloud resource), Tier 2 kill-chain progression, Tier 3 risk accumulation, Tier 7 [agentic operator tempo](../../correlation-rules/tier7-agentic-tempo/) (host alert burst, intent-ID and marker recurrence, cloud API burst and bulk read per principal, multiple identities from one source, short-lived service-account churn, dormant return of a previously alerted source), and Tier 8 [agent plane](../../correlation-rules/tier8-agent-plane/) rules for activity under AI-agent ancestry. These are deterministic ES|QL rules over the alerts index; design principles are in [Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md).
- **Cluster assembly.** Overlapping correlation fires are merged into candidate clusters per [Cross-Rule Deduplication](../../correlation-rules/cross-rule-deduplication.md), with tier priority and parent-child links for campaign-level fires.
- **Correlation that counts closed alerts.** Rules must not filter only on `kibana.alert.workflow_status == "open"`: triage agents close alerts, and a closed alert is still evidence. Match tactics by technique ID or tag, not tactic display names, and rules by rule ID or tag, not `rule.name` substrings.
- **Adaptive windows.** Dormant-return logic keyed on the entity's last alert, not only a fixed clock window, so a 14-day return re-attaches to its earlier activity as a candidate.
- **Identity stitching.** Canonical identities and cross-account links from [UC-33](33-identity-nhi-resolution.md) and the [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md), including session issuer, source IP and ASN, and credential lineage.
- **Entity context.** The [entity behavior profile](../../concepts/entity-behavior-profile.md) per principal in the cluster, so the reconstruction can say what is unusual for each entity.
- **Reliable time and lineage.** Synchronized clocks; `process.entity_id` or PID and parent PID lineage from the EDR so causal chains can be separated from temporal coincidence.
- **Deterministic containment that does not wait for a narrative.** High-fidelity correlations trigger pre-authorized, reversible actions through the response policy ([UC-38](38-reversibility-gated-response.md)); low and medium alerts feed correlation. That was Elastic's conclusion in both cases above.
- **A correlation golden set** (see Real-World Considerations) and the evaluation contract in the [Validation Harness](../../concepts/validation-harness.md).

## Where AI Adds Value

1. **Reconstructing the session.** It compresses hundreds or thousands of deduplicated alerts into an ordered timeline of operator actions per host and identity, separating confirmed causal links (shared process lineage, same credential) from temporal coincidence.
2. **Adjudicating boundaries.** For each candidate merge or split the deterministic layer flags, it decides and says why: the dormant return reuses the same scratch-directory scheme and intent-ID numbering, so merge; the patching run on the same host has its own signed parent, change window, and no shared lineage, so split. These are the decisions fixed rules either over-merge or over-split.
3. **Forming an operator-mode hypothesis.** Single operator, several operators, benign automation, benign coding agent, or an attacker driving an agent, with the evidence for each: intent IDs, echo banners, 2-25 second bursts, route-around-block behavior, tempo across identities. It is a hypothesis with confidence, never a verdict on severity. None of these markers is uniquely agentic, and current frameworks "trade stealth for speed", a window Google expects to close (OBSERVED and PREDICTED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
4. **Labelling stages and naming gaps.** It maps the reconstructed actions to ATT&CK tactics and techniques and lists stages that must have happened but produced no alert (initial access with no web-shell alert, credential use with no logon anomaly). Those gaps are false-negative triage input for [UC-35](../strategic/35-threat-landscape-to-detection-backlog.md) and [UC-19](../rule-content-engineering/19-detection-rule-generation.md).
5. **Handing off.** It writes the cited timeline for the case and the corroboration argument for any recommended action, which [UC-38](38-reversibility-gated-response.md) evaluates. It does not actuate.

## AI Approach

**Deterministic candidate assembly, then bounded reasoning over a compressed view.**

1. **Assemble candidates (deterministic).** Clusters from the catalog plus boundary candidates: adjacent clusters that share an entity, identity link, source, or marker within the adaptive window.
2. **Compress (deterministic).** Deduplicate alerts by rule and entity with counts and first/last seen; keep every distinct rule; sample representative alerts per rule with full source fields; build a per-minute alert-rate series per host and identity; extract markers (intent-ID patterns, banner strings, scratch paths) with fixed regexes. A session of 5,000 alerts becomes a few hundred lines of structured input. Do not send raw alert floods to a model.
3. **Reconstruct (AI).** For large sessions, summarize per host or identity first, then reason across them (map-reduce). Output is schema-constrained: timeline, stage labels, merge and split proposals with reasons, operator-mode hypothesis, missing stages, recommended actions, and an alert-ID citation for every claim.
4. **Verify (deterministic, fail closed).** Every cited alert ID must exist and belong to the input set; every merge must name the linking evidence; unresolved citations block publication. Elastic Attack Discovery applies the same gate to its narratives ([What's new in 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0), 2026-08-04).
5. **Update incrementally.** Re-run on new alerts for an open session every few minutes rather than once at the end. The session view must be current while the operator is active.

All alert content is untrusted input, as in [UC-11](11-llm-triage-verdicts.md): command lines, banners, and file names are delimited as data, and text that addresses the model is flagged.

A model call inside a detection rule is a different pattern: Elastic ships ES|QL `COMPLETION` rules such as "LLM-Based Attack Chain Triage by Host" that ask a model for a verdict over correlated alerts (OBSERVED, public ruleset snapshot 2026-12-30 via the [Security Detections MCP](https://github.com/MHaggis/Security-Detections-MCP) index). That pattern, with its determinism, cost, and injection controls, is [UC-39](../rule-content-engineering/39-llm-in-the-rule.md). This use case runs outside the rule engine, over cases.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Candidate clusters | Correlation alerts and dedup output | Cluster ID, tier, headline rule, member alert IDs, linking entity, window |
| Boundary candidates | Correlation output | Adjacent cluster IDs, shared entity, identity link, or marker; gap duration |
| Member alerts (compressed) | Elastic Security alerts | `kibana.alert.rule.rule_id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `host.id`, `user.id`, `source.ip`, `source.as.number`, `cloud.account.id`, `process.entity_id`, `process.parent.entity_id`, `process.command_line`, `file.path`, `event.action`, `@timestamp` |
| Rate series | ES\|QL aggregation | Alerts and distinct rules per minute per host and identity |
| Extracted markers | Deterministic regex output | Intent-ID tokens, banner strings, scratch paths, agent-descendant flag |
| Identity links | [UC-33](33-identity-nhi-resolution.md) | Canonical identity, linked accounts, credential lineage |
| Entity profiles | [Concept](../../concepts/entity-behavior-profile.md) | Baseline deviation and prior dispositions per principal |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for field references.

A boundary-candidate query in the CyberStrikeAI shape, for example in Elastic: one source touching several identities or accounts over a long lookback, at any severity, closed alerts included. Unvalidated design -- test before production; thresholds are hypotheses. The 30-day lookback is deliberate (the observed return came after 14 days) and is affordable because it runs over the alerts index, not raw events. Replace `user.name` with your canonical identity field from UC-33 if you have one.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= NOW() - 30 days AND source.ip IS NOT NULL
| STATS alerts = COUNT(*),
        rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
        identities = COUNT_DISTINCT(user.name),
        accounts = COUNT_DISTINCT(cloud.account.id),
        first_seen = MIN(@timestamp),
        last_seen = MAX(@timestamp)
  BY source.ip
| WHERE identities >= 3 OR accounts >= 2
| EVAL span_days = DATE_DIFF("day", first_seen, last_seen)
| SORT alerts DESC
| LIMIT 50
```

For entity enrichment of the result, `LOOKUP JOIN` against an asset-criticality or identity lookup index is GA from 8.19/9.1. `CHANGE_POINT` and `INLINE STATS` are useful for rate shifts but were preview features as of the latest research pass: verify against release notes.

### Outputs

**Agentic session reconstruction** (fictional environment, abbreviated):

```
Session S-2026-1214-03 | proposed by UC-12 | status: awaiting analyst approval
Scope: WEB-IIS-02, SQL-DB-01 | 1,240 alerts (47 distinct rules) | 3 visits over 11 days

Operator-mode hypothesis: single automated operator, consistent with an agentic
framework. Confidence: medium. Evidence: intent-ID tokens (i48211_*) in task names
and scratch paths on both hosts [a-0192, a-0877, a-1203]; banner delimiters in
command output [a-0215]; bursts of 4-18 s; after EDR blocks of certutil at 02:14
the operator switched to PowerShell download within 40 s [a-0301..a-0309].
Not a severity input: the session is critical because of what it did (below).

Timeline (stage labels by technique ID)
 Visit 1  2026-12-03 01:58-04:40
  - Execution: w3wp.exe -> cmd.exe -> powershell -EncodedCommand [a-0101]   T1059.001
  - Credential access: reg save of SAM/SECURITY/SYSTEM [a-0188]            T1003.002
  - Credential access: LSASS MiniDump via comsvcs.dll [a-0190]             T1003.001
 Visit 2  2026-12-04 22:10-23:05
  - Lateral movement to SQL-DB-01 with a harvested local admin [a-0640]    T1021.002
 Visit 3  2026-12-14 03:02-05:51   (11-day gap; dormant-return candidate)
  - DCSync-style replication from SQL-DB-01 [a-1130]                       T1003.006
  - SYSVOL search for cpassword [a-1188]                                   T1552.006

Boundary decisions
 MERGE  Visit 3 into this session: same intent-ID numbering scheme continues
        (i48211 -> i48219), same scratch path C:\ProgramData\t\, same harvested
        account [a-1130, a-0640]. Confidence: medium-high.
 SPLIT  Cluster C-7781 (SQL-DB-01, 2026-12-04 23:30, 63 alerts) out of this session:
        signed patch-management parent, inside the approved change window, no shared
        lineage or account with the session [a-0702, a-0710]. Route to normal triage.

Missing stages (false-negative triage input)
 - No alert for initial access on WEB-IIS-02 (first alert is w3wp.exe spawning
   cmd.exe; no web-shell write or exploit alert). Candidate gap: T1505.003.
 - No alert for the harvested account's first network logon to SQL-DB-01.

Response context (for UC-38; not executed here)
 - WEB-IIS-02 was isolated at 03:06 on 2026-12-14 by the pre-authorized burst Workflow.
 - Recommend: rotate local admin and the replicated domain credentials; isolate
   SQL-DB-01 after owner approval (database server, higher criticality).
Unknown: how the operator returned on 2026-12-14 (no alert covers the re-entry).
```

**Benign-agent burst, partially split** (replaces the old blanket parent-exclusion advice):

```
Cluster C-7902 | WS-DEV-11 | 46 alerts, 6 rules, 12 minutes | coding agent in ancestry

Assessment (proposal):
 - 44 alerts: benign coding-agent build and test activity. Package install scripts,
   test runners, and encoded build commands under the sanctioned agent, inside the
   project workspace, matching the user's ticketed task [a-01..a-44].
 - 2 alerts: NOT covered by that explanation. PowerShell decrypting browser data via
   DPAPI under the agent [a-45, a-46]. Split into a new case for UC-11 investigation.
   Agent ancestry is not a reason to close credential access.

Tuning proposal for the 44 (to UC-03, as a narrow composite exception):
 signed agent binary AND process.working_directory under the project workspace
 AND command-line shape of the package manager's install step.
 Rejected alternative: excluding by process.parent.name of the agent (would also
 hide prompt-injected or attacker-driven agent activity).
```

## Implementation Notes

**Latency is part of correctness.** CrowdStrike reported an average eCrime breakout time of 29 minutes in 2025, with the fastest at 27 seconds (VENDOR-CLAIM, 2026-02-24, [CrowdStrike](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report)), and a vendor-sponsored piece described a SIEM taking about 15 minutes to surface alerts during an attack every 8 seconds (VENDOR-CLAIM, 2026-12-07, [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)). Set an event-to-alert and alert-to-reconstruction SLO per tier. Containment for high-fidelity correlations runs deterministically and in parallel; the reconstruction explains and extends it.

**Compression decides quality and cost.** Most of the engineering is in step 2: dedup keys, representative sampling, marker extraction, and the rate series. Measure reconstruction quality against compression settings on the golden set; aggressive sampling can drop the one alert that links two visits.

**Causal versus temporal.** Instruct and check that the output distinguishes links backed by shared lineage, credential, or marker from links backed only by time and entity. A merge supported only by "same host, same hour" is a candidate for split, not merge.

**Cross-domain identity.** Endpoint `user.name`, IdP actor IDs, and cloud principals differ. Feed the UC-33 canonical identity, not raw names, or the AI will either miss links or invent them from similar strings.

**Cache benign recurrences carefully.** A recurring benign cluster (nightly builds) can reuse its assessment only while its composition is unchanged; any new rule or new destination forces a fresh reconstruction.

**Elastic worked example.** Tier 1, 2, 7, and 8 rules are ES|QL rules over the alerts index; an Elastic Workflow gathers candidate and boundary clusters, runs the compression queries, calls an Agent Builder agent with read-only ES|QL tools, writes the proposal to a case, and asks an analyst to approve merges and splits. Attack Discovery can run alongside as the platform's own grouping; grade both on the same golden set.

## Dependencies

- Correlation Tiers 1, 2, 3, 7, and 8 in the [catalog](../../correlation-rules/correlation-rule-catalog.md) and [Cross-Rule Deduplication](../../correlation-rules/cross-rule-deduplication.md).
- [UC-33](33-identity-nhi-resolution.md) identity stitching and the [entity behavior profile](../../concepts/entity-behavior-profile.md).
- [UC-11](11-llm-triage-verdicts.md) tool layer, untrusted-input contract, and audit logging.
- [UC-26](../rule-content-engineering/26-continuous-detection-validation.md) emulation runs with run markers, to seed the correlation golden set.
- [Prerequisite 06: Agent Infrastructure](../../prerequisites/06-agent-infrastructure.md) for agent identity, approval gates, and the evaluation harness.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Tier 7 rules, adaptive windows, identity stitching, compression pipeline, rate series, and lineage fields across endpoint and cloud. |
| AI/ML complexity | Medium-High | Map-reduce reconstruction with schema-constrained boundary decisions; the hard part is the golden set and grading. |
| Integration effort | Medium | Correlation output to Workflow to agent to case, with approval for merges and splits and a handoff to UC-38. |
| Overall | **High** | Without the deterministic correlation and the golden set, this collapses into a commodity narrative. |

## Real-World Considerations

**Grade grouping, not prose.** Build a correlation golden set of labelled multi-alert incidents: emulation runs with run markers, reconstructed past incidents, and decoys designed to trap both errors (benign automation on the same host as an intrusion, two intrusions on one host, one actor across identity variants and accounts, a long-gap return, a slow human-paced intrusion). Score:

| Metric | Definition |
|---|---|
| False-merge rate | Share of alert pairs the AI put in one session that the key says belong to different incidents (1 - pairwise precision) |
| Over-split rate | Share of alert pairs the key puts in one incident that the AI separated (1 - pairwise recall) |
| Boundary decision accuracy | Correct merge and split calls on the flagged boundary candidates |
| Stage label accuracy | Technique and tactic labels versus the key |
| Operator-mode accuracy | Including false "agentic" labels on human-paced decoys |
| Citation validity | Must be 100%; any failure blocks publication |
| Missing-stage recall | Seeded detection gaps the AI correctly names |

Elastic grades Attack Discovery in its benchmark on whether all eight seeded intrusions are found without merging or over-splitting (VENDOR-CLAIM, 2026-08-05, [Elastic Security Labs](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)). No published false-merge rates for LLM alert grouping exist, and practitioners warn that aggressive grouping on weak signals can fold a real incident into the wrong cluster (PRACTITIONER-OPINION, 2026, [arXiv 2509.12923](https://arxiv.org/html/2509.12923v2), [Xurrent](https://www.xurrent.com/blog/your-alerts-know-theyre-related-they-still-cant-tell-you-why)). Measure your own before trusting anyone's.

**Autonomy is not severity.** "Autonomy and severity are separate" (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). A slow, human-directed intrusion is often the more serious one. Never let the operator-mode label down-rank a cluster, and do not tune only for machine tempo: GTIG expects the frameworks to get stealthier (PREDICTED, 2026-11-16, link above). Behavior chains and false-negative triage stay primary.

**Benign agents look like operators.** Coding agents produce bursts, encoded commands, and credential-file reads; Elastic's early agentic-framework rules false-positived on employee IDs, package-manager temp suffixes, and benign AI assistants (OBSERVED, 2026-12-11, Elastic link above), and coding agents trip adversary credential-access rules at scale (OBSERVED vendor telemetry, 2026-06, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Split, do not dismiss: explain the benign part, isolate the part the explanation does not cover, and send narrow composite exceptions to [UC-03](../alert-analysis/03-automated-rule-tuning-recommendations.md), never a parent-name exclusion (OBSERVED, 2026-08-07, [Elastic Security Labs](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).

**IP blocking does not end a credential-based session.** Elastic notes that blocking a source does not stop stolen credentials and recommends pairing it with key deactivation and token or session revocation (OBSERVED, 2026-11-13, CyberStrikeAI link above). The handoff to UC-38 should say what an action will not undo.

**False narratives.** A fluent timeline can assert causality that is only coincidence. Keep raw alert links beside every claim, mark inferred links as inferred, and let analysts reject individual merges without rejecting the whole proposal.

**Model refusals during incidents.** Hosted models may refuse to process malicious payloads (OBSERVED, relayed by Elastic, 2026-07-31, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). Keep a self-hosted model path for reconstruction during active incidents.

## Related Use Cases

- [UC-11: AI Triage and Investigation](11-llm-triage-verdicts.md) -- the per-alert path; bursts and correlated clusters come here instead; split-out alerts go back to it.
- [UC-38: Reversibility-Gated Response Recommendation](38-reversibility-gated-response.md) -- evaluates the response context this use case writes.
- [UC-33: Identity and Non-Human Identity Resolution](33-identity-nhi-resolution.md) -- cross-account and cross-identity stitching.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent-plane detections and agent-spawned alert disambiguation.
- [UC-39: LLM-in-the-Rule](../rule-content-engineering/39-llm-in-the-rule.md) -- model verdicts inside correlation rules, with their own gates.
- [UC-35: Threat-Informed Detection Backlog](../strategic/35-threat-landscape-to-detection-backlog.md) and [UC-19: Grounded Detection Authoring](../rule-content-engineering/19-detection-rule-generation.md) -- consume the missing-stage findings.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- receives narrow exception proposals for benign recurrences.
- [Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md), [Agentic Offense for Detection Engineers](../../concepts/agentic-offense-for-detection-engineers.md), [Validation Harness](../../concepts/validation-harness.md).

## References

- Elastic Security Labs, [Agentic attack endpoint telemetry and detection](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11)
- Elastic Security Labs, [CyberStrikeAI in AWS CloudTrail](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13)
- Elastic Security Labs, [Detecting agentic offensive frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13)
- Elastic Security Labs, [Benchmarking the agentic SOC](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) (2026-08-05)
- Elastic Security Labs, [Higher-order detection rules](https://www.elastic.co/security-labs/blog/higher-order-detection-rules) (2026-04-02); [ES|QL COMPLETION in rules](https://www.elastic.co/security-labs/threat-command/beyond-behaviors-ai-augmented-detection-engineering-with-esql-completion)
- Elastic, [What's new in 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0) (2026-08-04) -- Attack Discovery 2.0 citation gate
- Elastic Security Labs, [Living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (2026-08-07); Sophos X-Ops, [agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (telemetry 2026-06)
- Google GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16)
- Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026)
- CrowdStrike, [2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report) (2026-02-24, vendor claims)
- The Hacker News (Corelight-sponsored), [The detection gap](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html) (2026-12-07, vendor claims)
- arXiv, [2509.12923](https://arxiv.org/html/2509.12923v2); Xurrent, [Your alerts know they're related](https://www.xurrent.com/blog/your-alerts-know-theyre-related-they-still-cant-tell-you-why) -- correlation grouping risks
- Elastic, [LOOKUP JOIN](https://www.elastic.co/blog/esql-lookup-join-elasticsearch); [CHANGE_POINT reference](https://www.elastic.co/docs/reference/query-languages/esql/commands/change-point)

## Changelog

- 2026-12-30: Rewritten as "Correlated Incident and Agentic Session Reconstruction" for the 2027 maturity model. Narrative-only synthesis reclassified as commodity; the use case now owns boundary adjudication (merge and split), operator-mode hypotheses, stage labelling with missing-stage output for false-negative triage, and grading on a correlation golden set for false merges and over-splits. Absorbed the "agentic operator session triage" proposal from the 2026-12 review. Added Maturity Placement, Tier 7 and Tier 8 prerequisites, closed-alert counting, adaptive windows, latency SLO, and Elastic examples. Replaced Splunk and Sentinel correlation examples with Elastic, replaced the parent-name exclusion advice with a narrow composite exception, refreshed example dates, and removed the unsourced "15-30 minutes" reconstruction estimate.
