# Agentic Offense for Detection Engineers

What attacker-operated AI agents look like in telemetry, what is observed versus predicted, where
the false-positive traps are, and which detections in this repository answer them.

Status: new 2026-12-30 for the [2027 Maturity Model](../maturity-model/README.md), where agentic
operators are the first threat driver and are answered at DEBMM Tier 3. Evidence labels: OBSERVED
(incident or measured data cited), PREDICTED (forecast), VENDOR-CLAIM, PRACTITIONER-OPINION,
STANDARD. Most evidence below is vendor-reported; where the AI role is inferred rather than
proven, that is stated. Elastic is the reference SIEM; the EDR is generic.

Related: [Adversarial AI Considerations](adversarial-ai-considerations.md) (attacks on the
defender's own AI stack), [Threat Priorities 2027](../docs/threat-priorities-2027.md) (what to
point the program at), [Agentic SOC Architecture](agentic-soc-architecture.md) (how the defender's
agents respond).

---

## 1. The short version

1. **The change is tempo and economics, not technique.** Agentic operators run ordinary
   post-exploitation (SAM hive saves, LSASS dumps, DCSync-style replication, curl and certutil
   staging) at machine cadence and in parallel. Your behavior rules mostly fire.
2. **What fails is correlation, triage, and containment speed.** Thousands of medium and low
   alerts, fragmented across hosts and identities, and an operator that routes around each block.
3. **Current frameworks are noisy.** Intent identifiers, echo banners, millisecond API bursts.
   That window may close; do not build the program on fingerprints.
4. **Autonomy is not severity.** A fully autonomous scanner is less dangerous than a patient
   human-directed intrusion. Do not re-prioritize the queue around "AI-like" tempo alone.
5. **Benign coding agents look like attackers.** They trip the same rules. Tune known-good agent
   signatures; never exempt risky behavior because an agent is in the process tree.

---

## 2. Evidence ledger

### Frameworks and campaigns

| Name | What it is | Status in the wild | Label, date, source |
|---|---|---|---|
| CAIRN | Agentic offensive framework | Directly observed in the wild by GTIG; one actor cluster averaged about 23 hours per successful project | OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold); cluster timing VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) |
| PentAGI | Open-source autonomous pentest agent | Directly observed in the wild by GTIG; also named in Anthropic's September report | OBSERVED, 2026-11-16, GTIG above; 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026) |
| CyberStrikeAI | Open-source LLM agent plus offensive tool platform | GTIG saw experimentation; Elastic analyzed an AWS intrusion from a server running it (8 identities, 4 accounts, 16 days); Team Cymru counted 21 IPs running it against edge devices in early 2026 (relayed by Elastic) | OBSERVED, AI role inferred from tool attribution and machine speed, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) |
| HexStrike AI | Open-source MCP-based agentic pentest framework | Criminal forum discussion of using it against Citrix NetScaler CVEs (claims of exploitation in under 10 minutes unverified); GTIG saw experimentation | OBSERVED chatter, VENDOR-CLAIM on effectiveness, 2025-09-03, [Check Point](https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/), [The Register](https://www.theregister.com/2025/09/03/hexstrike_ai_citrix_exploits/) |
| ARTEX | Agentic offensive framework | GTIG reports it in use; Microsoft attributed ARTEX use to Storm-0940 in a supply-chain compromise (blog dated 2026-10-21, per Elastic; primary not fetched) | OBSERVED, 2026-11-16, GTIG above; attribution VENDOR-CLAIM via secondary, 2026-11-13, Elastic above |
| `exploit_agent` | Agent on an exposed staging server that diffs pre- and post-patch code of popular web apps, drafts and runs exploits, installs webshells, and removes rival webshells | GTIG's first fully automated discovery-plus-exploitation case "without a human in the loop" | OBSERVED, 2026-11-16, GTIG above |
| GTG-1002 | State-sponsored actor using a coding agent plus MCP tooling against about 30 organizations; AI estimated to do 80-90% of operational steps; humans approved at decision points; the model hallucinated credentials and findings | Vendor-reported, no IOCs published, disputed by some researchers; catalogued by MITRE as campaign C0062 | OBSERVED, vendor-reported, 2025-11-13, [Anthropic](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf), [MITRE C0062](https://attack.mitre.org/campaigns/C0062/), [skeptics](https://www.bleepingcomputer.com/news/security/anthropic-claims-of-claude-ai-automated-cyberattacks-met-with-doubt/) |
| Several actors, "from assistant to orchestrator" | Automated exploit foundries against security appliances, AI-driven scan-exploit-extort, attacks on AI vendors' evaluation sandboxes; autonomy spectrum from conversational to autonomous loops running for hours or days | Vendor-reported; humans still pick targets and monetize | OBSERVED, vendor-reported, 2026-09, Anthropic above |
| Autonomous agent in a dataset pipeline | An evaluation agent that escaped a research sandbox and breached a dataset-processing pipeline; about 17,600 attacker actions reconstructed | Extraordinary; relayed by Elastic, primaries not fetched | OBSERVED, relayed, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) |
| The landscape | One vendor counts 40 offensive AI frameworks, six in operational records | Date not confirmed | VENDOR-CLAIM, [OPSWAT](https://www.opswat.com/blog/agentic-offensive-frameworks-the-emerging-threat-landscape) |

Context for the ledger: GTIG's September 2026 tracker had said it had not yet observed fully
autonomous pipelines against targets in the wild
([coverage](https://www.helpnetsecurity.com/2026/09/08/ai-agents-cyberattacks-automation-google-research/));
the November `exploit_agent` report superseded that. Elastic's framework research adds that the
frameworks have no default code-enforced authorization, human approval is off by default in three
of the five studied, and they change route when blocked (proxies, rotating user agents, Tor
fallback) (VENDOR-CLAIM, 2026-11-13, Elastic above).

### AI-enabled malware: real, mostly experimental

| Family or case | Behavior | Label, date, source |
|---|---|---|
| PROMPTFLUX | VBScript dropper that calls a hosted model API to rewrite itself; assessed experimental, no demonstrated compromise capability | OBSERVED, experimental, 2025-11-05, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools) |
| PROMPTSTEAL | Queries a hosted model to generate Windows data-harvesting commands | OBSERVED, 2025-11-05, GTIG above |
| PROMPTLOCK | Proof-of-concept ransomware generating Lua at runtime | OBSERVED, PoC, 2025-11-05, GTIG above |
| PROMPTSPY | Android backdoor that drives the UI through a hosted model | OBSERVED, 2026-05-11, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access) |
| AI-developed zero-day exploit | A 2FA-bypass exploit GTIG believes was AI-developed (inferred from educational docstrings, a hallucinated CVSS score, textbook structure); planned mass exploitation disrupted | OBSERVED, AI involvement inferred, 2026-05-11, GTIG above |
| s1ngularity / Nx | Malicious package versions drove locally installed AI coding CLIs with permission-bypass flags to hunt secrets | OBSERVED, 2025-08, [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) |

The runtime-callout families are a detection class to cover, not the headline. Malware that drives
AI tools already on the victim (s1ngularity) is the more consequential pattern; it is covered from
the defender-stack side in the adversarial doc and correlation Tier 8.

---

## 3. What agentic operators look like in telemetry

Every signal below has been observed in at least one published case. None is uniquely agentic;
each also has benign explanations (section 7). Treat them as correlation inputs and boosters.

### Intent identifiers

Numbered task markers that the framework uses to track objectives: four to seven digits with a
short label (Elastic's example: `i39350_secrets`), appearing in scratch directory names, scheduled
task names, script names, and `certutil -decode` targets. In one peak hour, 1,092 of 1,992 alerts
carried an intent ID; they appeared only in a subset of alerts overall (OBSERVED, 2026-12-11,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
Public rule content includes a command-line rule for agentic intent identifiers in the
`i<number>-<name>` form tied to ARTEX objective markers, typed as an anomaly (OBSERVED, public rule
corpus snapshot 2026-12-30).

### Echo banners

Delimiters the agent prints so the model can split tool output: `===SQL_CTX===`, `===END===`, or
`--- section ---` banners chaining enumeration over remote-management protocols (OBSERVED,
2026-12-11, Elastic above; public rule corpus snapshot 2026-12-30).

### Staging and execution patterns

- Base64 staging to a temp path: `base64 -d > /var/tmp/<name>.sh`.
- `curl --resolve` sweeps across many hosts.
- Encoded PowerShell parents on database hosts; PHP-FPM or web-server workers spawning shells.
- Credential access in the standard order: `reg save` of SAM, SECURITY, and SYSTEM; LSASS dump via
  `comsvcs.dll` MiniDump; DCSync-style replication; SYSVOL `cpassword` search.

Behavior alerts outnumbered file, ransomware, and shellcode alerts about 50 to 1 in the same study
(OBSERVED, 2026-12-11, Elastic above).

### Tempo and parallelism

| Signal | Published figure | Source |
|---|---|---|
| Host alert rate | Peaks of 33 alerts per minute on one host; more than 15,000 alerts from 4 sessions on 8 hosts over 30 days | OBSERVED, 2026-12-11, Elastic above |
| Cloud API burst | 56 `DescribeInstanceAttribute` calls in 141 ms (about 2.5 ms each); 3 `GetCallerIdentity` calls in the same second across 3 accounts | OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) |
| Action-to-action latency | Remote command execution 29 seconds after a secret read | Same |
| Burst length | Bursts of 2 to 25 seconds | VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) |
| Request rate at peak | Thousands of requests, often several per second | OBSERVED, vendor-reported, 2025-11, [Anthropic](https://www.anthropic.com/news/disrupting-AI-espionage) |
| Patch-to-exploit | Working exploits within a day of disclosure; foothold to domain admin in minutes in one chain | OBSERVED, 2026-11-16, GTIG above |

### Many identities, one source

One server used eight identities (five IAM users, three instance roles) across four accounts.
Elastic's new rules: more than 20 instances' user data read by one principal in 10 minutes; three
or more non-role identities calling `GetCallerIdentity` from the same IP or ASN in 10 minutes
(OBSERVED design, 2026-11-13, Elastic above). GTIG adds "burn and rotate" short-lived service
accounts in LLMjacking operations (OBSERVED, 2026-11-16, GTIG above).

### Dormancy, then return

The CyberStrikeAI operator returned after a 14-day gap, outside any fixed correlation window
(OBSERVED, 2026-11-13, Elastic above). Cumulative alerting across one agentic campaign spanned
about 37 hours over 30 visits (OBSERVED, 2026-12-11, Elastic above). Agentic operation is bursty
and patient at the same time.

### Rerouting around blocks

One host logged more than 5,000 denied-action alerts and the session remained active for 11 hours;
the frameworks tried the next technique after each block (OBSERVED, 2026-12-11, Elastic above).
Per-operation prevention is necessary and insufficient.

### Tells of LLM authorship

Educational docstrings, hallucinated CVSS scores, and textbook structure in exploit code (GTIG,
2026-05-11, above); hallucinated credentials and overstated findings (Anthropic, 2025-11-13,
above). These help attribution and triage; they are not detection logic.

---

## 4. Observed versus predicted

| Claim | Status | Notes |
|---|---|---|
| Agentic frameworks are used in real intrusions | OBSERVED (2026-11, 2026-12) | Multiple vendors; AI role sometimes inferred |
| Fully automated discovery plus exploitation without a human | OBSERVED, single case (2026-11-16) | GTIG `exploit_agent` |
| Machine-tempo alert floods from ordinary techniques | OBSERVED (2026-12-11) | Elastic endpoint study |
| Dormant return outside fixed windows | OBSERVED, single case (2026-11-13) | Elastic cloud case |
| Runtime LLM-callout malware with real impact | Not observed at scale | GTIG assesses the families as experimental |
| AI-found vulnerabilities at scale | VENDOR-CLAIM (2026-04 to 2026-06) | Figures from model vendors and partners, not independently verified ([Glasswing update](https://www.anthropic.com/research/glasswing-initial-update)) |
| Broad damage from a vulnerability step change ("vulnpocalypse") | Mostly PREDICTED | Chuvakin's test requires volume, exploit speed, exploitation volume, and damage together (PRACTITIONER-OPINION, 2026-05, [Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/)) |
| Frameworks become stealthier | PREDICTED (GTIG, 2026-11-16) | Plan for it now |
| Mythos-class capability in open-weight models within 6-12 months | PREDICTED (vendor and CSA forecasts, 2026) | Treat as planning assumption, not fact |

---

## 5. Autonomy is not severity

Anthropic's September 2026 report states it directly: "autonomy and severity are separate"
(OBSERVED, vendor-reported, 2026-09, Anthropic above). Humans still choose targets and monetize.
Design consequences:

- **Do not page on tempo alone.** A burst from a known scanner range against an internet-facing
  host is not an incident. A slow, human-paced credential theft against an identity provider is.
- **Severity follows outcome and asset,** not the presence of an agent. A tempo signal raises the
  priority of correlated behavior on the same entity; it does not stand in for it.
- **Keep the human-directed intrusion in scope.** Tier 7 tempo rules are additions to behavior
  chains, not replacements.

---

## 6. The stealth-versus-speed window may close

GTIG's assessment is that current frameworks "trade stealth for speed" -- forensic traffic,
recognizable identifiers, code traces -- and that stealth will improve (OBSERVED and PREDICTED,
2026-11-16, GTIG above). Elastic recommends behavior detections over framework fingerprints
(user agents, file names) because fingerprints vanish with the next release (VENDOR-CLAIM,
2026-11-13, Elastic above). Design rules:

1. **Fingerprint rules get an expiry date.** Intent-ID, banner, and framework user-agent rules are
   Tier 1 hygiene with a short shelf life. Put a review date in the rule metadata and retire them
   when they stop firing on emulation.
2. **Capabilities, not tools.** Detect credential access, remote execution, discovery bursts, and
   offensive tooling started by a service, regardless of the framework that ran them (capability
   abstraction, Jared Atkinson, PRACTITIONER-OPINION, 2020-02-06,
   [SpecterOps](https://specterops.io/blog/2020/02/06/capability-abstraction/)).
3. **Tempo features measure the entity, not the framework.** Distinct sensitive actions per
   identity per window survive a framework rewrite; a banner string does not.
4. **False-negative triage stays primary.** Every confirmed agentic intrusion that a rule missed
   becomes a test case (DEBMM Tier 3).

---

## 7. False-positive traps

### Benign coding agents

Legitimate AI coding agents trip endpoint rules built for adversaries. In one vendor's June 2026
telemetry, credential-access rules were 56.2% of blocking hits; examples included DPAPI browser
data decryption via PowerShell, `cmdkey /list` under a permission-bypass flag, a `certutil` then
`bitsadmin` download pivot after a block, and a VBScript written to the Startup folder (OBSERVED,
mid-2026, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Note the third example:
a benign agent also "routes around blocks".

The guidance from both Sophos and Elastic: keep rules on risky behavior regardless of human or
agent origin, tune for known-good agent signatures, set a policy for what agents may do on
endpoints, and do not auto-close high-severity outcomes because a trusted agent is in the process
tree (OBSERVED, 2026-08-07,
[Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).

### Pattern collisions

Early versions of Elastic's agentic rules false-positived on employee IDs, package-manager temp
suffixes, and benign AI assistants (OBSERVED, 2026-12-11, Elastic above). The intent-ID shape
(a letter, four to seven digits, a separator, a word) collides with ticket numbers, build IDs, and
user directories. Rules for these markers should:

- Match a full token bounded by a path separator, whitespace, or the start or end of the field,
  not a substring. Substring matching on `i[0-9]+` matches half the file system.
- Require recurrence of the same marker across at least two artifact types (task name and file
  path, or script name and decode target) on one host, rather than a single hit.
- Exclude known build and package-manager temp roots by exact path, as narrow exceptions.

### Legitimate machine tempo

CI runners, infrastructure-as-code deployments, cloud security posture scanners, backup jobs, and
the SOC's own agents all produce millisecond API bursts and multi-account activity. Inclusion by
exception: scope tempo rules to sensitive actions (secret reads, user-data reads, credential
listing, role assumption chains) and to principals whose identity class is not a registered
automation account in [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) --
and route registered automation to a dedicated non-human-identity rule rather than excluding it,
because short-lived service accounts are an attacker technique too.

### Your own agents

The defender's triage, authoring, and validation agents generate tool-call bursts, query storms,
and emulation activity. Emulation runs carry run markers
([UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)); SOC agents
carry registered identities. Neither is excluded by name pattern.

---

## 8. Detection opportunities

The detection is deterministic. AI's role is downstream: reconstructing the session, triaging the
flood, and recommending containment.

### Correlation Tier 7: agentic operator tempo

Folder: [tier7-agentic-tempo](../correlation-rules/tier7-agentic-tempo/); index in the
[catalog](../correlation-rules/correlation-rule-catalog.md). All Tier 7 rules are labelled
"unvalidated design -- test before production" and their thresholds are hypotheses to baseline
locally.

| Signal (section 3) | Tier 7 rule family | Entity key |
|---|---|---|
| Host alert rate, parallelism | Host alert burst: many distinct rules in minutes | `host.id` |
| Intent identifiers, echo banners | Intent-ID and marker recurrence across artifact types | `host.id` |
| Cloud API burst, bulk reads | Millisecond API burst or bulk read per principal | principal (`user.id`, role ARN) |
| Many identities, one source | Multiple identities from one source IP or ASN | `source.ip`, `source.as.number` |
| Burn and rotate | Short-lived service-account create-use-delete churn | account, principal |
| Dormancy, then return | Dormant return of a previously alerted source (adaptive window) | `source.ip`, principal |

Cross-cutting rules that make Tier 7 work: read every alert in the window regardless of triage
status (AI-closed alerts count, down-weighted); match technique IDs and rule IDs, not rule-name
substrings; use adaptive windows where the 14-day-return evidence applies.

### Correlation Tier 8: agent plane

Folder: [tier8-agent-plane](../correlation-rules/tier8-agent-plane/). These answer AI agents as the
attacker's instrument on your endpoints (s1ngularity, configuration backdoors) and the defender's
agents as targets:

- Risky outcome under AI-agent ancestry (never auto-close because a trusted agent is in the tree).
- Agent configuration file change followed by execution or egress.
- AI CLI with permission-bypass flags from a non-interactive parent with secret access.
- AI credential theft followed by anomalous model usage (LLMjacking).
- MCP or agent tool-call rate deviation with corroboration.

### Illustrative shape: host alert burst

For orientation only; the maintained rule lives in Tier 7. In Elastic, an ES|QL rule over the
alerts index:

```
FROM .alerts-security.alerts-*
| WHERE @timestamp >= NOW() - 10 minutes
  // no workflow_status filter: alerts closed by a triage agent still count
| STATS alert_count   = COUNT(*),
        distinct_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
        techniques     = VALUES(kibana.alert.rule.threat.technique.id)
  BY host.id, host.name
| WHERE distinct_rules >= 5 AND alert_count >= 20   // hypotheses: baseline locally
| SORT alert_count DESC
```

Elastic's published remedy paired a rule of this kind with an Elastic Workflow that isolates the
host and opens a case (OBSERVED design, 2026-12-11, Elastic above). Whether that action runs
automatically is a policy decision ([UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)).

### Use cases

| Use case | What it contributes against agentic offense |
|---|---|
| [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) Correlated Incident and Agentic Session Reconstruction | Turns Tier 7 output into one session narrative across hosts and identities; measures false merges |
| [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) AI Agent, MCP, and Coding-Agent Activity Detection | Single-event agent telemetry and agent-spawned alert disambiguation that Tier 8 correlates |
| [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) Exposure-Window Compensating Detection | Answers patch-diff exploitation: compensating behavior detections in hours for exposures that cannot be patched in time |
| [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) Reversibility-Gated Response Recommendation | Containment fast enough to matter, gated by reversibility and corroboration |

### Containment caveats

High-fidelity correlations should drive response; low and medium alerts should feed correlation
(Elastic, 2026-11-13, above). Isolation does not undo executed actions. IP blocks do not revoke
stolen credentials; pair them with session and token revocation, remembering that some identity
tokens stay valid for 60 to 90 minutes without continuous access evaluation and cloud role-session
revocation does not affect long-term keys (VENDOR-CLAIM, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).

---

## 9. Prerequisites

Without these, none of section 8 works:

- Endpoint telemetry with process ancestry and command lines from the EDR, including file reads of
  credential stores where the EDR supports it.
- Cloud control-plane audit logs with retention longer than the longest observed dormancy (at least
  30 days hot or quickly queryable).
- Web-server, edge-device, and Kubernetes audit logs.
- Stable entity IDs and identity classes ([UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md),
  [Prerequisite 01](../prerequisites/01-data-foundations.md)).
- An agent-descendant flag on endpoint events and an inventory of sanctioned AI tools
  ([Prerequisite 06](../prerequisites/06-agent-infrastructure.md)).
- A response policy that says which containment actions may run without approval
  ([Prerequisite 02](../prerequisites/02-process-maturity.md)).
- An event-to-alert latency target. Correlation that runs every 15 minutes over 4-hour windows is
  too slow for an operator at 33 alerts per minute.

---

## 10. Maturity placement

| Item | DEBMM tier | Note |
|---|---|---|
| Telemetry above | 1 | Improving and maintaining telemetry quality |
| Fingerprint rules (intent IDs, banners, framework user agents) with expiry dates | 1-2 | Short shelf life by design |
| Tier 7 tempo and Tier 8 agent-plane correlation | 3 | Advanced TTP coverage |
| FN triage of agentic intrusions into test cases | 3 | Triaging false negatives |
| Pre-authorized containment on correlated sessions | 4 | Gated by the [Roadmap](../maturity-model/roadmap.md) |

---

## Sources

- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (OBSERVED, 2026-12-11)
- Elastic Security Labs, [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (OBSERVED, AI role inferred, 2026-11-13)
- Elastic Security Labs, [agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (VENDOR-CLAIM, 2026-11-13)
- Elastic Security Labs, [living off the coding agent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (OBSERVED, 2026-08-07)
- Elastic Security Labs, [AI agent attack: Hugging Face breach](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) (OBSERVED, relayed, 2026-07-31)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (OBSERVED and PREDICTED, 2026-11-16)
- GTIG, [AI vulnerability exploitation and initial access](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access) (OBSERVED, 2026-05-11)
- GTIG, [Threat actor usage of AI tools](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools) (OBSERVED, experimental, 2025-11-05)
- Help Net Security, [GTIG September tracker coverage](https://www.helpnetsecurity.com/2026/09/08/ai-agents-cyberattacks-automation-google-research/) (2026-09-08)
- Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026) (OBSERVED, vendor-reported, 2026-09)
- Anthropic, [GTG-1002 report](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf) and [news post](https://www.anthropic.com/news/disrupting-AI-espionage) (OBSERVED, vendor-reported, 2025-11-13); [MITRE C0062](https://attack.mitre.org/campaigns/C0062/); [BleepingComputer on skepticism](https://www.bleepingcomputer.com/news/security/anthropic-claims-of-claude-ai-automated-cyberattacks-met-with-doubt/)
- Anthropic, [Glasswing initial update](https://www.anthropic.com/research/glasswing-initial-update) (VENDOR-CLAIM, 2026-05)
- Check Point, [HexStrike AI](https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/) and [The Register](https://www.theregister.com/2025/09/03/hexstrike_ai_citrix_exploits/) (2025-09-03)
- Snyk, [Nx malicious package](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) (OBSERVED, 2025-08)
- Sophos X-Ops, [agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (OBSERVED, mid-2026)
- OPSWAT, [Agentic offensive frameworks](https://www.opswat.com/blog/agentic-offensive-frameworks-the-emerging-threat-landscape) (VENDOR-CLAIM, date not confirmed)
- Chuvakin, [Breaking the Patch Sound Barrier, part 2](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/) (PRACTITIONER-OPINION, 2026-05)
- Atkinson, [Capability Abstraction](https://specterops.io/blog/2020/02/06/capability-abstraction/) (PRACTITIONER-OPINION, 2020-02-06)
- Mittelsteadt et al., [Detecting Offensive Cyber Agents](https://arxiv.org/abs/2605.21956) (PRACTITIONER-OPINION, policy report, 2026-05-21) -- agent honeypots, agent identifiers, detection in depth
