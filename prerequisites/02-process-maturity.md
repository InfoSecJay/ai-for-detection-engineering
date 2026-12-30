# Pillar 2: SOC Process Framework and Maturity

> **Core principle:** "Common SOC workflows do NOT rely on human-to-human communication." (Chuvakin's AI-ready SOC framing; see the [Prerequisites overview](README.md).)

You can have pristine data foundations and still fail at AI if your processes are trapped in people's heads. When an analyst triages an alert, are they following a documented, structured workflow, or relying on experience, gut feel, and chat messages to the senior analyst? If the latter, you have tribal knowledge, not process, and AI cannot execute tribal knowledge. Automating a broken process "means you will be generating chaos at machine speed" (Anton Chuvakin, PRACTITIONER-OPINION, 2025-12-03, [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)).

In the [2027 Maturity Model](../maturity-model/README.md) this pillar is hard from Tier 1. It carries the DEBMM behaviors "Structured approach to rule development and management" (Tier 0), "Managing and maintaining rulesets" (Tier 1), and "Triaging false negatives" (Tier 3), and it holds the policy artifacts that cap AI delegation: structured dispositions gate A2, and the response-autonomy policy gates A3 for anything that changes production.

What changed for 2027:

- **Validation is the bottleneck, so verification is a process** (section 2.5). AI made plausible artifacts cheap; review capacity did not scale with it.
- **Detection content is a supply chain.** Rules come from people, vendors, the community, and AI. Signing, attribution, and deploy-time verification are deterministic process controls (section 2.6, ported from former UC-31).
- **Exposure feeds detection.** Exploitation now often precedes the patch, so detection engineering needs a defined interface with vulnerability operations (section 2.7).
- **Response autonomy is a written policy, not an agent setting** (section 2.9). Every automated action is classified by reversibility and blast radius before any agent is allowed near it.

---

## 2.1 Codify Tribal Knowledge

### The Problem

Every SOC has knowledge that lives exclusively in senior analysts' heads:

- "When you see this alert from the mail server, check if the user is in the service accounts list -- those are always false positives"
- "Alerts from the remote office during its business hours are usually OK, but the same activity at 3 AM local time is suspicious"
- "That detection rule fires on the build servers every Tuesday night during patch cycles -- just close it as benign"
- "If the user is in the finance department and the alert involves PowerShell, escalate immediately regardless of the rule severity"

This knowledge is operationally critical and invisible to any AI agent. When the analyst who holds it is on vacation or leaves, it disappears.

### The Solution: Document in Structured, Machine-Readable Formats

**1. Alert-specific triage procedures (runbooks).** For example, in Elastic the human-readable version lives in the rule's `note` field (the investigation guide, [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md)); the machine-readable version below sits next to the rule in the detection repository:

```yaml
# Example: structured triage runbook stored beside the rule in version control
rule_id: "a1b2c3d4-0000-4000-8000-000000000001"
rule_name: "PowerShell Execution with Encoded Command"
triage_steps:
  - step: 1
    action: "Check if the host is a known admin workstation"
    query: "host.name in admin_workstations lookup"
    if_true: "Proceed to step 2"
    if_false: "Escalate -- unexpected PowerShell from non-admin host"

  - step: 2
    action: "Check if the user is a member of IT Operations"
    query: "user.id in it_operations group (identity lookup)"
    if_true: "Proceed to step 3"
    if_false: "Escalate -- non-IT user running encoded PowerShell"

  - step: 3
    action: "Check the decoded command content"
    query: "Decode base64 from process.command_line"
    if_contains: ["Install-Module", "Update-Help", "Set-ExecutionPolicy"]
    then: "Close as benign -- routine admin activity"
    otherwise: "Escalate -- unusual encoded command from IT user"

known_false_positives:
  - description: "Configuration management client health check scripts"
    pattern: "process.parent.name == 'ccmexec.exe'"
    disposition: "benign_true_positive"
  - description: "Tuesday night patch cycle on build servers"
    pattern: "host.group == 'build_servers' AND day_of_week == 'Tuesday' AND hour >= 22"
    disposition: "benign_true_positive"
```

A vague runbook that says "investigate the alert and determine if it's malicious" is useless to both junior analysts and AI.

**2. Known false positive libraries.** Every rule carries its known FP patterns with the field conditions, the business justification, who approved the exception and when, and an expiry or review date. Exceptions are inclusion-by-exception: narrow, named, and expiring.

**3. Escalation criteria.** Explicit, conditional escalation rules:

- If asset criticality is "crown jewel" AND alert severity >= "high" -- escalate to senior response
- If the user is flagged as "terminated" in the HR system -- escalate to the insider-risk process
- If threat intel matches a tracked threat actor -- escalate to threat intelligence

These are not guidelines. They are branching logic that a machine can execute.

---

## 2.2 Define Machine-Intelligible Workflows

A machine-intelligible workflow has:

1. **Explicit inputs:** alert fields, enrichment, historical context.
2. **Defined decision points:** the conditions that determine the next action at each step.
3. **Clear outputs:** disposition, escalation, enrichment request, next investigation step.
4. **Handoff criteria between AI and human:** written down, not left to the AI's judgment.

### Designing AI-Human Handoff Points

This is where most AI deployments go wrong. The handoff is part of the process definition and is enforced in the integration layer, not in the prompt ([Pillar 6](06-agent-infrastructure.md)). Each branch names its delegation level from the [maturity model](../maturity-model/README.md):

```
AI Agent Scope (read-only investigation, A3):
  - Collect enrichment for the alert
  - Check alert fields against the known false positive library
  - Pull the entity behavior profile and related alerts
  - Produce a triage summary with evidence, the tool calls behind it, and a recommendation

  IF disposition == "known_false_positive" AND the match is an exact library pattern:
    -> Deterministic close by the playbook (no AI decision needed)

  IF confidence >= threshold_A AND disposition == "likely_benign"
     AND the rule class is approved for agent closure:
    -> Agent proposes closure; analyst approves with one click (A2)
       Alert stays visible to correlation, flagged as agent-closed

  OTHERWISE:
    -> Full analyst review with the AI-generated summary (A1)

  ALWAYS escalate to a human if:
    -> Asset is "crown_jewel" tier, identity infrastructure, or a privileged account
    -> Alert maps to an active campaign or a correlation alert
    -> The process tree includes an AI agent and the outcome is risky
       (credential access, persistence, tunnel or egress); never close because
       a trusted agent is the parent
    -> The agent made no tool call for a claim in its summary
```

Thresholds are set from your golden set ([Validation Harness](../concepts/validation-harness.md)), not copied from a vendor default. Agent-closed alerts must still feed correlation: the agentic intrusions documented in late 2026 were piles of medium and low alerts that only correlation tied together (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).

**Bad handoff design:** "The AI will handle routine alerts and escalate anything suspicious to an analyst." What is routine? Who decides? At what confidence? This is how AI auto-closes real incidents or floods analysts with alerts it should have handled.

### Workflow Documentation Standards

Every workflow an AI agent will touch is documented with:

| Component | Description |
|-----------|-------------|
| **Trigger** | What initiates the workflow (alert type, rule category, data source) |
| **Inputs** | Required alert fields, enrichment, historical context |
| **Decision logic** | Explicit branching conditions at each step |
| **AI scope and delegation level** | Exactly what the agent may do, at A1, A2, or A3 |
| **Human scope** | What requires human judgment and why |
| **Handoff criteria** | Conditions that transfer control between AI and human |
| **Outputs** | Disposition, case, escalation, report |
| **SLA** | Expected completion time per phase |
| **Fallback** | What happens when the AI fails, times out, refuses, or returns low confidence |
| **Demotion trigger** | The measured condition that drops the workflow to a lower delegation level ([Roadmap](../maturity-model/roadmap.md)) |

---

## 2.3 Structured Case Management

### The Problem with Freeform Text

**What analysts write:**
> "Checked the user's recent activity and this looks like a normal login from a new device. User confirmed via chat that they got a new laptop. Closing as FP."

**What machines can parse from that:** almost nothing. The disposition is buried in prose, the steps are not structured, the evidence is not linked.

### Move to Structured Fields

```yaml
# Example: structured alert closure
alert_id: "alert-2026-12345"
rule_id: "a1b2c3d4-0000-4000-8000-000000000002"
rule_name: "Login from Unusual Location"

disposition: "benign_true_positive"   # enum: true_positive, false_positive, benign_true_positive
reason_code: "user_relocation"        # enum from a controlled list
confidence: "high"                    # enum: high, medium, low
closed_by:
  type: "human"                       # enum: human, agent, playbook
  id: "CORP\\jsmith"
  approved_agent_proposal: "agent-0007/inv-2026-1115-0042"   # when an agent proposed it

investigation_summary:
  steps_taken:
    - action: "Checked user's login history for last 30 days"
      finding: "First login from this geographic region"
    - action: "Queried HR system for user's office location"
      finding: "User relocated to a new office last week"
    - action: "Confirmed with user's manager"
      finding: "Manager confirmed relocation"

  mitre_technique: "T1078"
  affected_assets: ["WS-FINANCE-04"]
  affected_users: ["jsmith@corp.example"]
  root_cause: "Legitimate user relocation -- rule lacks location update logic"

  recommended_tuning:
    action: "Add user location change as a suppression condition"
    priority: "medium"
    assigned_to: "detection-engineering"

time_to_resolve_minutes: 12
closed_at: "2026-11-15T14:32:00Z"
```

This structure lets agents learn from past dispositions, computes per-rule FP rates and triage times automatically, drives the tuning loop ([UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md), [Pillar 5](05-metrics-and-feedback.md)), and lets you audit agent closures separately from human ones.

### Minimum Required Structured Fields

| Field | Type | Purpose |
|-------|------|---------|
| `disposition` | Enum (TP / FP / BTP) | Was the alert valid? |
| `reason_code` | Enum | Why; the input to tuning and FN analysis |
| `confidence` | Enum (high / medium / low) | How sure the closer is |
| `closed_by.type` and `closed_by.id` | Enum plus identity | Human, agent, or playbook; agent closures are audited and sampled |
| `mitre_technique` | String (technique ID) | What technique was involved |
| `affected_assets` / `affected_users` | Lists | What and who |
| `root_cause` | Freeform | Why it happened (this one can be prose) |
| `time_to_resolve` | Integer (minutes) | Triage cost |
| `escalated` | Boolean | Was it escalated |

For example, in Elastic, closing reasons and case custom fields carry these values; an agent writes them through a scoped API key so its closures are attributable ([Pillar 6](06-agent-infrastructure.md)). If your case system cannot hold structured fields, fix that before deploying AI.

---

## 2.4 Target Specific Workflows for AI

### Don't "AI All the Things"

1. **Each workflow needs its own evaluation criteria.** "Did the AI triage this alert correctly?" is a different question from "Did the AI write a good rule?"
2. **Data quality varies by workflow.** Phishing data might be excellent while cloud IAM data is a mess.
3. **Change management capacity is finite.** Analysts absorb one new AI-assisted workflow at a time.

Allie Mellen's advice for triage is the same: task-oriented AI, "one agent doing one specific task very well" (PRACTITIONER-OPINION, 2025-05-21, [Tines Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/)).

### Selecting Your First AI Workflow

Pick the workflow with high volume and low complexity, good data, documented process, measurable outcomes, and a low blast radius when the AI is wrong.

| Workflow | Volume | Data Quality | Process Maturity | Measurability | Blast Radius | AI Readiness |
|----------|--------|-------------|-----------------|---------------|-------------|-------------|
| Investigation guide backfill | Low | Good | High | Medium | Low | Ready (A2) |
| Phishing triage | High | Good | High | High | Low | Ready (A2) |
| Endpoint alert triage | High | Good | Medium | High | Medium | Almost ready (A1-A2) |
| Rule authoring from threat reports | Low | Good | High | Medium | Medium | Ready at A2 if detection-as-code and tests exist |
| Cloud IAM anomaly review | Medium | Poor | Low | Low | High | Not ready |
| Containment of any kind | Low | -- | Needs section 2.9 | Medium | High | Tier 4 only |

Start with one. Prove value. Expand.

---

## 2.5 Verification Process for AI-Produced Artifacts

AI lowers the cost of producing plausible artifacts and raises the cost of checking them. curl ended its paid bug bounty at the end of January 2026 because AI-generated reports swamped triage; its maintainer later estimated about one in six reports was a real flaw, while acknowledging that some AI-assisted reports are genuinely good (OBSERVED, 2026-01, [The Register](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/); [FOSDEM 2026 slides](https://daniel.haxx.se/media/FOSDEM%202026%20OSS%20security%20in%20spite%20of%20AI.pdf)). LLM-generated Sigma shows the same gap inside detection engineering: reported 95.9% syntax validity but 8.9% exclusion parity (OBSERVED research, 2025, [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). A vendor framing of the same point: the bottleneck shifts "from finding to validating" (VENDOR-CLAIM, 2026-06-11, [Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html)).

The process requirements:

1. **One gate for all content.** AI-authored rules, tuning diffs, and guides pass the same schema check, positive and negative test, and FP review as human ones. No "AI fast lane" ([UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)).
2. **Authorship is recorded.** Every artifact carries `human`, `ai_assisted`, or `ai_generated`, plus model, prompt version, and reviewer (section 2.6).
3. **The submitter proves it works.** An AI-drafted rule arrives with its test evidence (emulation run marker or replay result), not with a request that the reviewer find out.
4. **Review capacity is planned.** Each AI workflow states how many artifacts per week it may open and who reviews them. When the queue exceeds capacity, generation is throttled, not review ([Pillar 3](03-human-element.md)).
5. **PoCs are verified before they drive content.** After one 2026 disclosure, GTIG saw hundreds of non-functional LLM-generated PoCs (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). A detection built on a fake PoC is a detection of nothing.

---

## 2.6 Detection Content Signing and Provenance

Detection content is an attack surface. A rule quietly modified to suppress alerts on an attacker's tools is persistence that no endpoint sensor sees (ATT&CK [T1562 Impair Defenses](https://attack.mitre.org/techniques/T1562/) covers the broader class). Rules also arrive from vendors, the community, AI pipelines, and analysts editing in the SIEM console during an investigation, and attribution is lost in each hop. The controls below are deterministic cryptography and version control; the AI-authorship review that consumes them is [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md).

### Prerequisites

- **Detection-as-code with full Git history** and CI/CD deployment ([Pillar 4](04-technology-stack.md)). Rules authored directly in the console have no provenance; fix that first.
- **Verified author identities.** Signed commits or verified forge accounts; anonymous commits are not provenance.
- **Enforced review.** Required-reviewer settings on the detection repository. Without enforced review, "human-approved" is a fiction.
- **A signing service.** For example, Sigstore keyless signing with OIDC and cosign ([Sigstore](https://www.sigstore.dev/), [cosign](https://github.com/sigstore/cosign)), or an existing code-signing PKI.

### Provenance metadata in the rule file

Embed provenance in the rule itself so the file is self-describing. For example, in an Elastic TOML rule managed by detection-as-code tooling, add a provenance block in the metadata section (field names illustrative; keep them stable once chosen):

```toml
[metadata]
creation_date = "2026/11/02"
updated_date = "2026/12/14"
provenance_origin = "ai_generated"        # human | ai_assisted | ai_generated | vendor | community
provenance_source = "UC-19 pipeline v3.2 from threat report TR-2026-0412"
provenance_model = "provider/model-id"     # only when AI was involved
provenance_prompt_version = "v3.2"
provenance_reviewers = ["CORP\\jsmith"]
provenance_upstream_url = ""               # set for vendor or community rules
provenance_validation = "run-marker 7f3c9a, positive and negative pass"
```

### Sign at the artifact, verify at deploy

1. **Sign in CI.** After review and tests pass, CI signs the deployable rule artifact (the exact TOML or NDJSON that will reach the SIEM), not only the commit. The signature binds the commit hash, author, reviewers, validation run, and model identity when AI was involved. A signed commit proves who committed; a signed artifact proves what was deployed.
2. **Verify at deploy.** The deploy step verifies the signature before calling the SIEM API. Unsigned or invalidly signed rules are rejected.
3. **Verify in production, continuously.** A scheduled job pulls the running rule definitions from the SIEM (for example, the Kibana detection rules export API) and compares each against the signed artifact. Any mismatch is console drift or tampering and opens a case.
4. **Gate AI-authored content.** CI fails any rule with `provenance_origin` of `ai_generated` or `ai_assisted` that lacks a human reviewer and a validation record.
5. **Intake for external content.** When adopting a community, vendor, or partner rule: record the upstream URL and author, sign the local copy, and document local modifications. Retroactive attribution is much harder than capturing it at adoption.
6. **Extend to agent dependencies.** Skills, agent definitions, and MCP server configurations are executable instructions consumed by the same agents that draft detections. Pin versions, review changes as code, and treat a tool-description change as a dependency update ([Pillar 6](06-agent-infrastructure.md)).

### Detecting tampering

Rule-change events are rare and high-consequence, which makes them good detection material. Deterministic rules to keep in the detection repository:

- A rule changed in the SIEM without a matching signed artifact.
- A change that weakens a critical rule (new exclusion, raised threshold, disabled rule) without a linked disposition or ticket.
- Bulk changes across many rules in one action, or metadata stripped (ATT&CK tags or description removed).

```esql
// For example, in Elastic: detection rule updates or disables outside the CI identity.
// Expected result: zero rows when every change flows through the pipeline.
// The CI service account name is an example; scope it to your deploy identity.
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours
  AND event.dataset == "kibana.audit"
  AND event.action IN ("rule_update", "rule_disable", "rule_delete")
  AND user.name != "svc-detection-ci"
| KEEP @timestamp, user.name, event.action, kibana.saved_object.id, source.ip
| SORT @timestamp DESC
```

Audit event names vary by version; check your Kibana audit log before relying on this query. An LLM can narrate a change history for an auditor or rank anomalous modifications for review, but those are A1 helpers on top of this foundation, not substitutes for it.

---

## 2.7 VulnOps Interface: Exposure Feeds into Detection Engineering

Exploitation now routinely precedes the patch. Mandiant measured a mean time-to-exploit of about -7 days, with exploits the top initial access vector at 32% (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). GTIG reported an agent that diffs pre- and post-patch code of popular web applications, then drafts and runs exploits with no human in the loop (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Rich Mogull's counterpoint stands: the real exposure is the deployment gap (inventory, patch velocity, segmentation), so detection is a bridge, not a substitute for remediation (PRACTITIONER-OPINION, 2026-04-08, [CSA](https://cloudsecurityalliance.org/articles/anthropic-s-mythos-is-here-defending-from-the-vulnpocalypse)). Whether this adds up to a "vulnpocalypse" depends on Chuvakin's four conditions -- volume, exploit speed, exploitation volume, and damage -- of which the first two are well evidenced and damage is mostly PREDICTED (PRACTITIONER-OPINION, 2026-05, [Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/)).

The process interface between vulnerability operations and detection engineering:

| Element | Owner | Definition |
|---|---|---|
| Exposure feed | Vulnerability operations | Newly disclosed and known-exploited vulnerabilities (for example the CISA KEV catalog and vendor advisories) joined to the asset inventory: which assets, internet-facing or not, patch ETA |
| Trigger | Shared | A disclosure that hits an internet-facing or critical asset and cannot be patched within the exploit window you assume |
| Compensating detection | Detection engineering | Exposure-scoped behavior rules (post-exploit chains on the affected asset class), drafted within hours, tested, deployed with an expiry tied to patch status ([UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md)) |
| Expiry | Shared | The rule is retired or generalized when the asset is patched; the patch status field drives it, not memory |
| Metric | Detection engineering | Time from disclosure to compensating detection in production ([Pillar 5](05-metrics-and-feedback.md)) |

For example, in Elastic, keep the exposure data in a lookup index and scope rules with `LOOKUP JOIN` so the same behavior rule fires only on exposed assets until they are patched. Prefer behavior chains (web server spawning a shell, credential access on the exposed host) over per-CVE signatures, which usually arrive after exploitation. The exploit-to-post-exploit chain in the [correlation catalog](../correlation-rules/correlation-rule-catalog.md) (CORR-5O) is the standing version of this rule.

---

## 2.8 False-Negative Triage

DEBMM places "Triaging false negatives" at Tier 3. False positives announce themselves in the queue; false negatives surface only through incidents, purple-team results, external validation, and hunting. The process:

1. **Every miss becomes a record.** Incident post-reviews, purple-team gaps, and threat-hunt findings that no rule caught are logged with technique, data source, and why the rule missed (no telemetry, rule absent, rule present but excluded, rule present but too slow).
2. **Every record gets an owner and a due date** in the detection backlog ([UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md)).
3. **Exclusions are suspects.** When a miss traces to an exception or an agent closure, the tuning that caused it is reviewed and the auto-tuning class is demoted if needed ([UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)).
4. **The loop closes in content.** A miss is closed when a rule, tested against the scenario, is in production ([UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)).

---

## 2.9 Response Autonomy Policy

Before any agent recommends or takes a response action, a written policy classifies every action the SOC can take. Florian Roth's framing is the reason: "The central problem is an asymmetry in the cost of being wrong." An attacker's failed action costs a retry; a defender's wrong action causes an outage. He argues autonomy should scale with reversibility, that "Investigation, threat hunting and evidence collection are much better targets for broad autonomy", and that "Defenders need much stronger guarantees before allowing an AI system to change production" (PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)). The UK NCSC rates each automated defensive action on potency, scope, criticality, rollout confidence, and recoverability, and recommends starting with low-potency advisory AI (PRACTITIONER-OPINION, 2026-09-21, [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)). CISA and partners ask for human approval for high-impact or irreversible actions (STANDARD, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)).

### Classify every action

For each action, record the five NCSC factors plus the corroboration required. A worked example:

| Action | Potency | Scope | Asset criticality | Rollout confidence | Recoverability | Class |
|---|---|---|---|---|---|---|
| Collect process tree, memory triage, logs | None | One host | Any | High | N/A (read-only) | Investigate |
| Revoke a user session token | Low | One identity | Ordinary user | High | Full (user signs in again) | Contain, reversible |
| Isolate an ordinary workstation | Medium | One host | Ordinary | High | Full (release isolation) | Contain, reversible |
| Deactivate a cloud access key | Medium | One principal | Depends on workload | Medium | Partial (dependent jobs fail) | Contain, reversible if not production workload; otherwise high blast radius |
| Disable a privileged or service account | High | Many dependents | High | Medium | Partial | Contain, high blast radius |
| Isolate a domain controller, IdP, or production server | High | Enterprise | Critical | Low | Partial, with outage | Contain, high blast radius |
| Block an IP range at the perimeter | Medium-high | Many users | Varies | Low | Full but noisy | Contain, high blast radius |

### Map classes to delegation

The class sets the maximum delegation; the maturity model's gating rule applies on top. The enforcement gate table is in [Pillar 6, section 6.4](06-agent-infrastructure.md#64-approval-gates-in-the-integration-layer-not-the-prompt-tier-2-hard).

| Class | Delegation ceiling (2027) | Conditions |
|---|---|---|
| Investigate | A3; A4 PREDICTED | Read-only scope, rate limit, logged trajectory |
| Contain, reversible | A3 at Tier 4 only, otherwise A2 | Pre-authorized playbook; several independent signals agree (Roth); ordinary assets only; kill switch; human post-review of every action |
| Contain, high blast radius | A2 always | A human approves each action; the agent may prepare it |
| Delete or alter logs | A0-A1 | Human approval always (CISA) |

### Policy rules

1. **The reasoner is not the actuator.** The agent that decides does not hold the credential that acts. A policy layer between them checks action type, confidence, asset criticality, scope, reversibility, and corroboration (Roth, above). Architecture in [Agentic SOC Architecture](../concepts/agentic-soc-architecture.md); the use case is [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md).
2. **Pre-authorized playbooks are written before the incident.** Elastic contained suspected agentic sessions with a workflow that grouped alerts, opened a case, and isolated the host, because blocking individual actions did not stop the framework (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). The playbook, its trigger, and its rollback are reviewed and versioned like rules.
3. **Containment does not undo.** Isolation does not reverse executed actions, and IP blocks do not revoke stolen credentials (OBSERVED, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). Each playbook names its follow-up (credential rotation, token revocation, forensic collection).
4. **Measure over-containment.** Every automated containment is reviewed and labelled necessary or unnecessary; the rate is a demotion trigger ([Pillar 5](05-metrics-and-feedback.md)). In one preprint a frontier IR agent contained 100% of true threats with an 82.5% false-positive rate (OBSERVED research, 2026-01, [arXiv 2601.21083](https://arxiv.org/html/2601.21083)).
5. **Political sign-off.** "All defensive problems are political problems" (Dave Chismon, NCSC, above). Business owners of the affected systems sign the policy, not just the SOC.

---

## 2.10 Hard vs Nice-to-Have by Tier

| Item | Tier 0 | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---|---|---|---|---|
| Structured triage runbooks and known-FP libraries | Nice | Hard | Hard | Hard | Hard |
| Structured dispositions with reason codes and `closed_by`, including agent closures | Nice | Hard | Hard | Hard | Hard |
| AI-human handoff criteria per workflow, with demotion triggers | -- | Nice | Hard | Hard | Hard |
| Verification process and planned review capacity for AI-produced artifacts | -- | Nice | Hard | Hard | Hard |
| Provenance metadata in every rule; AI-authored content gated in CI | -- | Nice | Hard | Hard | Hard |
| Artifact signing, deploy-time verification, production drift check | -- | -- | Nice | Hard | Hard |
| VulnOps interface (exposure and KEV feed, compensating detection with expiry) | -- | -- | Nice | Hard | Hard |
| False-negative triage process | -- | -- | Nice | Hard | Hard |
| Response-autonomy policy by reversibility and blast radius; pre-authorized playbooks | -- | -- | -- | Nice | Hard |

The [Prerequisites overview](README.md) matrix summarizes these rows; the [Readiness Checklist](readiness-checklist.md) turns them into tier gates.

---

## 2.11 Self-Assessment Questions

1. **Are triage procedures structured and machine-readable?** Is the runbook for your highest-volume alert a decision tree with explicit conditions, or a paragraph of prose?
2. **Are AI-human handoff criteria written, approved, and enforced outside the prompt?**
3. **Is case management structured?** Of the last 20 closed alerts, how many have a disposition, a reason code, and `closed_by`? Below 80% is a case management problem.
4. **Can you tell, for every production rule, who or what authored it, who reviewed it, and whether the running version matches the signed one?**
5. **When a vulnerability on an internet-facing asset is disclosed, does detection engineering hear about it, and how long until a compensating detection is live?**
6. **Is every false negative from incidents and purple-team exercises logged, owned, and closed in content?**
7. **Is there a signed response-autonomy policy that classifies each action by reversibility and blast radius before any agent recommends it?**
8. **Does your process documentation survive turnover?** If your two most experienced analysts left tomorrow, could the team keep current triage quality?

**Scoring:** questions 1-3 and 8 are hard at Tier 1; 4 at Tier 2-3; 5 and 6 at Tier 3; 7 at Tier 4 (see 2.10).

---

## Key Takeaway

Process maturity is the difference between AI-assisted triage and AI-generated confusion. If analysts cannot state their triage logic in explicit, conditional terms, an agent cannot execute it or be evaluated against it. In 2027 the process layer also has to hold the controls that make AI safe to scale: a verification gate that does not bend for AI output, signed and attributable detection content, an exposure feed that turns disclosures into compensating detections within hours, and a written policy that decides which actions any machine may take before an incident forces the question.

No structured process, no AI. Full stop.

---

## References

- Anton Chuvakin, [The Agentic SOC: Humans, Agents, and the Future of Defense](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (2025-12-03); [Breaking the Patch Sound Barrier, part 2](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/) (2026-05)
- Florian Roth, [Why Defensive AI Has a Harder Job Than Offensive AI](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (2026-09-21)
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (2026-04/05; Canadian Centre for Cyber Security copy)
- Rich Mogull, [Anthropic's Mythos is here: defending from the vulnpocalypse](https://cloudsecurityalliance.org/articles/anthropic-s-mythos-is-here-defending-from-the-vulnpocalypse) (2026-04-08)
- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) (2026-03-24)
- Google Threat Intelligence Group, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16)
- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11); [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13)
- The Register, [curl ends bug bounty](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/) (2026-01-21); Daniel Stenberg, [FOSDEM 2026 slides](https://daniel.haxx.se/media/FOSDEM%202026%20OSS%20security%20in%20spite%20of%20AI.pdf)
- CTID, [SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) (APAC 2025)
- Splunk, [Defending in the post-Mythos era](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html) (2026-06-11, vendor view)
- Allie Mellen, [Forrester Q&A on the autonomous SOC](https://www.tines.com/blog/autonomous-soc-forrester-q-a/) (2025-05-21)
- arXiv, [2601.21083](https://arxiv.org/html/2601.21083) (2026-01, preprint)
- OpenSSF, [Sigstore](https://www.sigstore.dev/); [cosign](https://github.com/sigstore/cosign)
- MITRE ATT&CK, [T1562 Impair Defenses](https://attack.mitre.org/techniques/T1562/)
