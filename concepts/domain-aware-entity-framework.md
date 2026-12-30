# Domain-Aware Entity Framework

Updated 2026-12-30 for the [2027 maturity model](../maturity-model/README.md). Field names follow
ECS (Elastic Common Schema), because Elastic is the reference SIEM for this repository; the tiering
itself is portable to any schema. The EDR is generic: "the EDR" means any endpoint product that
delivers process ancestry, command lines, file, registry, and network events. Evidence labels:
OBSERVED, PREDICTED, VENDOR-CLAIM, PRACTITIONER-OPINION, STANDARD.

## Why Data-Source-Specific Entity Fields Matter

Generic alert analysis fails because it treats all data sources the same. A firewall log and an
endpoint process event share almost no meaningful fields, yet many alert pipelines flatten them
into one structure and lose the signal that matters.

The framework defines **which fields carry meaning** for each data source domain, in three tiers:

- **Primary entities**: fields that identify what happened and to whom. You group by them,
  correlate on them, and use them to decide whether two alerts describe the same activity.
- **Secondary entities**: fields that separate benign from malicious within the same primary
  grouping.
- **Supporting entities**: forensic depth. Useful in investigation, rarely enough for triage alone.

The tiers reflect how analysts actually triage in each domain: a firewall analyst looks at source,
destination, and port first; an endpoint analyst at host, user, and process.

**Where it is used.** [Signal Quality and Detection Confidence Scoring](signal-quality-scoring.md)
computes diversity, concentration, and entropy on the primary and secondary fields here and counts
observable diversity per technique from them. Correlation rules group on the primary fields
([Alert Correlation Patterns](alert-correlation-patterns.md)). The
[Entity Behavior Profile](entity-behavior-profile.md) precomputes baselines per primary entity.
Identity fields are canonicalized by [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md),
which owns `identity_class` (human, service, workload, agent).

**Two ECS rules that matter for everything below.**

1. Prefer stable IDs over display names as primary keys: `host.id` over `host.name`, `user.id`
   over `user.name`. Names change, collide, and arrive in several formats (`SERVER01`,
   `server01.corp.example`); IDs do not. Elastic's entity risk scoring moved from name-based to
   ID-based keys on the entity store in 9.4 (STANDARD, Elastic docs, 9.4 era,
   [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)),
   so stable IDs are also what the platform's own entity analytics expect. Keep the name as a
   display field.
2. ECS `agent.*` describes the **data shipper** (for example, Elastic Agent), not an AI agent. Do
   not put AI-agent identifiers there. See [AI Agents](#ai-agents-and-non-human-identities).

---

## Entity Definitions by Domain

Every domain below follows the same YAML shape, shown in full for the endpoint domain. The
`domain_indicators` list names the domain-specific signals the scoring method reports alongside the
standard dimensions; the composite weights themselves live in
[Signal Quality Scoring](signal-quality-scoring.md#domain-specific-weights).

### Windows and macOS Endpoint (the EDR, Sysmon, Windows Security)

**Primary observable differentiator**: process execution context -- who ran what on which machine,
under which parent.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `host.id` (display `host.name`) | The endpoint |
| Primary | `user.id` (display `user.name`) | The account executing the process |
| Primary | `process.name` | The executable name (`powershell.exe`, `osascript`) |
| Secondary | `process.command_line` | Arguments -- where intent becomes visible |
| Secondary | `process.parent.name`, `process.parent.executable` | Parent process; LOLBin chains |
| Secondary | Agent-descendant flag (enrichment, for example `labels.agent_descendant`) | Whether the process ancestry includes an AI coding agent or MCP server |
| Secondary | `file.path` | Files created, modified, or read |
| Supporting | `process.entity_id`, `process.pid` | Unique process key for correlation within a host |
| Supporting | `process.hash.sha256` | Reputation lookups |
| Supporting | `registry.path` | Persistence and configuration changes (Windows) |
| Supporting | `process.code_signature.subject_name` | Signer; pairs with name and path for novelty |

**Domain indicators**:
- Command-line diversity: high cardinality of `process.command_line` for one `process.name`
  suggests a rule catching varied behavior (potentially noisy).
- Parent-child consistency: an always-identical parent (for example, `explorer.exe`) may mean the
  rule matches normal user activity.
- Host concentration: 80% of alerts from 3 of 10,000 hosts means investigate those hosts -- but run
  the burst check first, because an agentic intrusion produces the same profile
  ([Signal Quality Scoring](signal-quality-scoring.md#concentration-is-ambiguous-agentic-sessions-and-benign-agents)).
- Agent share: the fraction of alerts that are agent-descended. Legitimate coding agents trip
  credential-access and execution rules (OBSERVED, 2026-06 telemetry,
  [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)); Elastic found a coding-agent
  session on a macOS developer endpoint reaching a quick tunnel and installing LaunchAgent
  persistence, with no single rule covering the sequence (OBSERVED, 2026-08-07,
  [Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).
  Tune known-good agent signatures; never exempt risky outcomes because an agent is the parent.

```yaml
domain: endpoint
data_sources:
  - edr                 # any EDR with process ancestry and command lines
  - sysmon
  - windows_security

entities:
  primary:
    - field: host.id
      display: host.name
      cardinality_baseline: medium     # hundreds to low thousands
    - field: user.id
      display: user.name
      cardinality_baseline: medium
    - field: process.name
      cardinality_baseline: low        # most rules target specific processes
  secondary:
    - field: process.command_line
      cardinality_baseline: high       # nearly unique per execution
    - field: process.parent.name
      cardinality_baseline: low
    - field: labels.agent_descendant   # enrichment, boolean
      cardinality_baseline: very_low
    - field: file.path
      cardinality_baseline: high
  supporting:
    - field: process.entity_id
      cardinality_baseline: high
    - field: process.hash.sha256
      cardinality_baseline: low_to_medium
    - field: registry.path
      cardinality_baseline: medium

domain_indicators:
  - command_line_diversity
  - host_concentration          # gated by the burst check
  - parent_process_consistency
  - agent_share
```

---

### Linux Endpoint (the EDR, auditd)

**Primary observable differentiator**: process execution with user context. Linux has more service
accounts and cron-driven activity, so user-to-process mapping separates automation from interactive
threats. Web and database servers matter most in 2027: agentic intrusion sessions in late 2026 ran
through PHP-FPM, IIS, and SQL Server hosts spawning shells and staging base64 payloads (OBSERVED,
2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `host.id` | The host (or container host) |
| Primary | `user.id` / `user.effective.id` | Executing user, including effective UID |
| Primary | `process.name` | Binary name |
| Secondary | `process.command_line` | Full command |
| Secondary | `process.parent.name` | A web server or database parent spawning a shell is high signal |
| Secondary | `file.path` | Files read, written, executed |
| Supporting | `process.working_directory` | `/tmp` and `/var/tmp` are suspicious for most binaries |
| Supporting | `container.id` | Present when the process runs in a container |

**Domain indicators**: cron noise ratio; root versus unprivileged; container versus host (ephemeral
IDs inflate cardinality -- key workloads on the Kubernetes fields below instead); service-parent
shells (`php-fpm`, `w3wp`, `sqlservr` children).

---

### Kubernetes Workloads (audit logs, container runtime)

**Primary observable differentiator**: which identity did what to which resource in which cluster
and namespace. Pod names and container IDs are ephemeral; the durable entities are the cluster, the
namespace, the workload (deployment or job), and the service account. The 2026 dataset-pipeline
breach ran from remote code execution in a conversion-worker pod through service-account secret
reads to privileged pod creation (OBSERVED as reported by the affected parties, relayed by Elastic,
2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `orchestrator.cluster.name` | The cluster |
| Primary | `orchestrator.namespace` | The namespace |
| Primary | Service account or user (for example, `kubernetes.audit.user.username` in the Elastic Kubernetes audit integration; verify the field in your version) | `system:serviceaccount:<ns>:<name>` for workloads; route through `identity_class = workload` |
| Primary | `event.action` / audit verb with `orchestrator.resource.type` | `get`/`list` on `secrets`, `create` on `pods`, `exec` |
| Secondary | `orchestrator.resource.name` | The object touched |
| Secondary | Workload owner (deployment, job, daemonset) | The durable parent of an ephemeral pod |
| Secondary | `container.image.name` | What was running |
| Supporting | Pod security context (privileged, hostPath, hostNetwork) | Escalation surface |
| Supporting | `source.ip` | Caller; for in-cluster calls, the pod IP at that time |

**Domain indicators**:
- Service-account verb diversity: a workload service account that suddenly lists secrets or
  creates pods has been taken over; its normal verb set is narrow.
- Exec into running pods from unusual identities.
- Privileged pod creation outside the deployment pipeline's identity.
- Ephemeral churn: count per workload, not per pod, or every metric inflates.

---

### Network Firewall (for example, a next-generation firewall)

**Primary observable differentiator**: the network tuple. Application identification adds a layer
raw flow data cannot.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `source.ip` | Connection initiator |
| Primary | `destination.ip` | Destination |
| Primary | `destination.port` | Destination port |
| Secondary | `network.application` | Firewall-identified application |
| Secondary | `rule.name` | Firewall policy that matched (a policy name, not a detection rule) |
| Supporting | `source.nat.ip` | Translated source, for tracing origin behind NAT |
| Supporting | `network.bytes` | Volume |
| Supporting | `source.as.number` | Origin network; a principal that changes ASN is a theft signal |

**Domain indicators**: IP concentration; port diversity (high means the rule is too broad); bytes
outliers hidden among normal matches.

---

### Network Detection and Response (for example, an NDR sensor)

**Primary observable differentiator**: conversations with protocol-level context and behavioral
baselines.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `source.ip` | Source |
| Primary | `destination.ip` | Target |
| Secondary | `network.transport` | TCP, UDP, ICMP |
| Secondary | `network.protocol` | Application protocol (http, dns, smb) |
| Supporting | `network.bytes` | Volume context |
| Supporting | `event.duration` | Long-lived connections may indicate tunneling |

**Domain indicators**: protocol anomaly rate (DNS over 443); duration clustering (beaconing);
east-west versus north-south baselines.

---

### Cloud Control Plane (for example, AWS CloudTrail)

**Primary observable differentiator**: an API action by an identity in an account. Cloud detection
is identity-centric.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `cloud.account.id` | Account where the action occurred |
| Primary | `user.id` / principal ARN (for example, `aws.cloudtrail.user_identity.arn`) | IAM user, assumed role, or service |
| Primary | `event.action` | API call (`RunInstances`, `PutBucketPolicy`, `GetCallerIdentity`) |
| Secondary | `source.ip`, `source.as.number` | Caller network |
| Secondary | Request parameters (for example, `aws.cloudtrail.request_parameters`) | The "how" of the call |
| Supporting | Identity type (for example, `aws.cloudtrail.user_identity.type`) | `IAMUser`, `AssumedRole`, `AWSService`, `Root` |
| Supporting | `cloud.region` | Region |

**Domain indicators**: identity type distribution (service-linked roles are noise in many rules);
request-parameter specificity; **call tempo per principal** -- in one 2026 intrusion a single
principal made 56 `DescribeInstanceAttribute` calls in 141 ms, about 2.5 ms each, and an SSM
`SendCommand` followed a SecureString read by 29 seconds (OBSERVED, AI role inferred, 2026-11-13,
[Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
Human operators do not produce millisecond bursts; automation and agents do, so tempo needs the
`identity_class` context to interpret.

### Cloud Account and Principal Set (cross-account entity)

The same intrusion used eight identities (five IAM users, three EC2 roles) across four accounts
over 16 days, made three `GetCallerIdentity` calls in the same second across three accounts, and
returned after a 14-day gap; all 78 alerts were medium or low and only source-IP correlation tied
them together (OBSERVED, 2026-11-13, Elastic above). Per-account, per-principal grouping fragments
that story. Treat the **set of principals and accounts reached from one source** as an entity of its
own:

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `source.ip` / `source.as.number` | The pivot that exposed the intrusion |
| Primary | Distinct `cloud.account.id` values reached | Cross-account sprawl |
| Primary | Distinct principals used, by `identity_class` | Several non-role identities from one source is the signal |
| Secondary | First seen, last seen, active days, longest gap | Long-gap return outside fixed windows |
| Supporting | Organization unit or account owner | Blast radius |

**Domain indicators**: identities per source per 10 minutes; accounts per source; dormant-return
(a previously alerted source seen again after a long gap). These feed the agentic tempo correlation
family in the [correlation catalog](../correlation-rules/correlation-rule-catalog.md); every
threshold there is a hypothesis to validate locally. Elastic also notes IP blocking does not stop
stolen credentials -- pair source pivots with key and session revocation.

---

### Identity Provider (for example, Okta or Entra ID)

**Primary observable differentiator**: who did what, and did it succeed.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `user.id` (display `user.name` / `user.email`) | The actor, canonicalized by UC-33 |
| Primary | `event.action` | Session start, MFA challenge, factor change, token grant |
| Secondary | `source.ip`, `source.geo.*`, `source.as.number` | Request origin |
| Secondary | `user_agent.original` | Client |
| Supporting | `event.outcome` | success, failure |
| Supporting | Target application or resource | What the session reached |

**Domain indicators**: failure-to-success ratio (spraying with hits); origin diversity per user in a
short window; user-agent churn per user (token replay); session reuse from a new ASN after a
successful AiTM-style login. Infostealer-to-login took about 8 minutes in some 2026 cases (OBSERVED,
2026-11-04, [Elastic](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust)).

---

### Email (for example, a cloud mail platform and a secure email gateway)

**Primary observable differentiator**: sender-to-recipient relationship with content indicators.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `email.from.address` | Sender |
| Primary | `email.to.address` | Recipient |
| Secondary | `email.subject` | Campaign correlation |
| Secondary | `email.attachments.file.hash.sha256` | Attachment hash |
| Supporting | `source.ip` | Sending server |
| Supporting | `event.action` / `event.outcome` | Delivered, quarantined, blocked |

**Domain indicators**: sender domain diversity; recipient concentration (targeted versus
distribution lists); attachment hash reuse; content addressed to AI mail or calendar assistants
(hidden instructions, invisible Unicode tag characters), now a detected threat class in public email
rule content (OBSERVED, public rule corpus snapshot 2026-12-30).

---

### DNS

**Primary observable differentiator**: the queried name and the requesting client.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `dns.question.name` (and `dns.question.registered_domain`) | Queried name |
| Primary | `source.ip` (resolve to `host.id`) | Requesting client |
| Secondary | `dns.answers.data` | Resolved addresses |
| Secondary | `dns.question.type` | A, AAAA, TXT, MX, CNAME |
| Supporting | `dns.response_code` | NOERROR, NXDOMAIN, SERVFAIL |

**Domain indicators**: query-name entropy (DGA, tunneling); TXT ratio; NXDOMAIN rate; client
concentration; first-seen AI service domains per host (shadow AI inventory).

---

### Proxy and Web Gateway

**Primary observable differentiator**: user-to-destination mapping with URL context.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `source.ip` (resolve to `host.id`) | Client |
| Primary | `url.domain` | Destination |
| Primary | `user.id` | Authenticated user, if the proxy authenticates |
| Secondary | `url.path` | Resource accessed |
| Secondary | `http.response.status_code` | Response |
| Supporting | `http.request.method` | POST concentration to a rare domain suggests exfiltration or C2 |
| Supporting | URL category (vendor field) | Proxy-assigned category |

**Domain indicators**: domain reputation; POST concentration; category override rate;
user-to-domain mapping (many users once versus one user repeatedly). AI gateway and LLM proxy logs
belong here too: one wide event per model call (user, application, model, tokens, policy verdict)
is the core shadow-AI signal (VENDOR/PRACTITIONER, 2026,
[Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/splunking-llm-gateways.html)).

---

### AI Agents and Non-Human Identities

**Primary observable differentiator**: the principal is a workload or an agent, not a person, and
its "normal" is narrow -- a fixed set of tools, targets, and cadences, and an accountable human
owner. Deviation from that set is the signal; human-style baselines do not apply.

| Tier | Field | Description |
|------|-------|-------------|
| Primary | `user.id` with `identity_class` in (`service`, `workload`, `agent`) | The typed principal from [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md); for agents, the registry object ID in the identity platform or cloud agent service |
| Primary | AI agent ID (for example, `gen_ai.agent.id`) and owner | Which agent, and the accountable human. Not ECS `agent.id` (that is the data shipper) |
| Primary | Tool or action (for example, `gen_ai.tool.name`, or `event.action` for API calls) | What the agent did |
| Secondary | Session ID, tool arguments, target resource | What a call touched, and the sequence within one run |
| Secondary | `host.id` and `user.id` of the human session hosting a coding agent | Ties agent activity to the endpoint and the owner |
| Secondary | `source.ip`, `source.as.number` | A workload or API key that moves ASN has been stolen |
| Supporting | Agent configuration hash (agent settings file, MCP server list, skills) | Which mandate the agent ran under; a change is a detection point |
| Supporting | Credential type and age | NHI hygiene (OWASP NHI Top 10) |

The `gen_ai.*` names come from the OpenTelemetry GenAI semantic conventions, which are still in
Development status (STANDARD, Development,
[OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)). Use them as
a naming guide in a custom namespace and pin your own mapping; do not let detection content depend on
attribute names that may change.

**Domain indicators**:
- Tool diversity: distinct tools above the agent's allow-list means hijack or reconfiguration (for
  MCP servers, a tool-call count that deviates from baseline; VENDOR-CLAIM, undated,
  [Datadog](https://datadoghq.com/blog/mcp-detection-rules)).
- Interactive use of a non-human identity: a human logging on as a service account or with an API
  key (OWASP NHI-10).
- Owner absence: an agent or NHI with no owner is a finding on its own.
- Tempo: many distinct discovery calls from one principal in seconds with near-zero think time
  (2.5 ms per call in the cloud case above). Agentic tempo is not proof of an attacker -- legitimate
  automation is fast too -- and current offensive frameworks "trade stealth for speed", a window
  expected to close (PREDICTED, 2026-11-16,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
  Use tempo as a correlation booster, not a standalone verdict.
- Configuration change then execution: an agent settings file modified to fetch and run code
  (OBSERVED, 2026-11-16, GTIG above) or an AI CLI started with permission-bypass flags from a
  non-interactive parent (OBSERVED, 2025-08,
  [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package)).
- Silent sensor: hook-based agent telemetry fails open and can be disabled by admin users, so a host
  that stops reporting agent events is itself a signal (VENDOR-CLAIM, 2026-08-11,
  [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)).

**Sources of these fields** (product names illustrate the telemetry type): agent identity registries
in identity platforms and cloud agent services; AI provider organization audit logs (coverage
varies -- Anthropic audit logs cover admin and account activity but not prompt content, while Bedrock
offers invocation logs and guardrail verdicts; VENDOR-CLAIM, 2026-11-23,
[Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp));
MCP server and gateway logs (OAuth client IDs, JSON-RPC tool calls); coding-agent hooks and process
lineage from the EDR. See [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)
for the detection content and the [Entity Behavior Profile](entity-behavior-profile.md) for
agent-shaped baselines.

---

## Cross-Domain Considerations

### Field mapping conflicts

The same field name means different things across domains. `source.ip` is the connection initiator
in a firewall log, the sending mail server in email, the user's client in an identity log, the API
caller in cloud audit, and a short-lived pod IP inside a cluster. Do not correlate them blindly; map
them to a semantic role first:

```
Firewall source.ip    --> "internal client IP"   <-- Proxy source.ip, DNS source.ip
Cloud audit source.ip --> "API caller IP"        <-- Identity provider source.ip
Email source.ip       --> "mail server IP"       (no direct equivalent)
K8s pod IP            --> "workload at time t"   (resolve to workload owner by timestamp)
Coding-agent session  --> host.id + user.id of the human owner
```

Network-to-endpoint pairs need IP-to-host resolution (DHCP or EDR network events) at the time of the
event, not now.

### Cardinality baseline calibration

The `cardinality_baseline` values are starting points. A 500-person organization and a 50,000-person
one have different `user.id` cardinality; one environment has 5 cloud accounts and another 200;
container-heavy estates have extreme host cardinality unless workloads are keyed on the Kubernetes
fields. Calibrate: run a 30-day baseline per primary field per domain, record distinct count and
top-10 distribution, set the tier, and repeat quarterly or after major infrastructure changes.

### What this framework is and is not

It is not a normalization schema -- that is ECS (or OCSF mapped into ECS). It is a **triage
prioritization schema**: it tells scoring, correlation, profiles, and AI triage which fields matter
most in each domain. The deterministic layers compute on these fields; AI consumers
([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md),
[UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)) read their outputs
and must cite them.
