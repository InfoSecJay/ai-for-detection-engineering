# Domain Entity Mapping

Quick reference mapping which normalized and vendor-specific fields are meaningful entity fields per data source domain. Entity concepts — host, user, process, network tuple, cloud API action — are universal across platforms even though field names differ.

This document is a companion to the [Domain-Aware Entity Framework](../concepts/domain-aware-entity-framework.md) concept doc, which explains the reasoning behind domain-specific entity analysis. This page focuses on the practical field mappings. ECS (Elastic) is the reference schema; the EDR is generic -- any EDR mapped to ECS fills the endpoint fields. Last refreshed 2026-12-30: generic EDR fields, Kubernetes and CI/CD domains, and an expanded AI agent domain.

---

## Windows Endpoint

| Attribute | Value |
|---|---|
| **Primary Entities** | Process, User, Host, File |
| **What makes this domain unique** | Deep process lineage (parent-child chains), command-line visibility, registry and service manipulation, lateral movement artifacts. Process tree context is critical — a process in isolation tells you little. |

**Key Normalized Fields (ECS):**
- `process.name`, `process.command_line`, `process.pid`, `process.executable`
- `process.parent.name`, `process.parent.command_line`, `process.parent.pid`
- `user.name`, `user.domain`, `user.id`
- `host.name`, `host.os.name`, `host.os.version`
- `file.path`, `file.name`, `file.hash.sha256`, `file.hash.md5`
- `registry.path`, `registry.value`, `registry.data.strings`
- `event.action`, `event.category`, `event.provider`

**Key Vendor-Specific Fields:**
- Sysmon: `winlog.event_id`, `winlog.event_data.TargetFilename`, `winlog.event_data.GrantedAccess`
- The EDR (generic): grandparent or full ancestry command lines, the EDR's own detection name and prevention disposition, process unique IDs. Map what rules need into ECS (`process.parent.*`, `process.entity_id`) so content stays EDR-agnostic; keep the vendor namespace only for fields with no ECS home.
- Process ancestry beyond one parent level is what agent-descendant detection and agentic-session reconstruction depend on; confirm your EDR provides it.

---

## Linux Endpoint

| Attribute | Value |
|---|---|
| **Primary Entities** | Process, User, Host, File |
| **What makes this domain unique** | Shell-centric execution (bash, sh, python interpreters), cron/systemd persistence, SSH-based access, container/pod context when containerized. User context often maps to service accounts. |

**Key Normalized Fields (ECS):**
- `process.name`, `process.command_line`, `process.executable`, `process.working_directory`
- `process.parent.name`, `process.parent.command_line`
- `user.name`, `user.id`, `user.effective.id`
- `host.name`, `host.os.type` (`linux`), `host.os.platform`
- `file.path`, `file.owner`, `file.mode`
- `event.action`, `event.module`

**Key Vendor-Specific Fields:**
- Auditd: `auditd.log.syscall`, `auditd.log.key`, `auditd.log.exe`
- The EDR (generic, Linux sensor): process ancestry, file read events (not only writes -- needed for secret-file-access rules; not every sensor emits them)
- Container context: `container.id`, `container.name`, `container.image.name`, `orchestrator.namespace`

---

## Network Firewall

| Attribute | Value |
|---|---|
| **Primary Entities** | Network Tuple (src/dst IP + port + protocol), Zone |
| **What makes this domain unique** | No process or user context — analysis is purely network-level. Entity analysis centers on traffic patterns, connection volumes, blocked vs. allowed actions, and zone-to-zone flows. |

**Key Normalized Fields (ECS):**
- `source.ip`, `source.port`, `source.nat.ip`
- `destination.ip`, `destination.port`, `destination.nat.ip`
- `network.transport` (tcp, udp), `network.protocol`, `network.direction`
- `event.action` (allowed, denied, dropped)
- `observer.name` (firewall hostname), `observer.type` (`firewall`)
- `rule.name` (firewall rule that matched)

**Key Vendor-Specific Fields:**
- Palo Alto: `panw.panos.action`, `panw.panos.rule_name`, `panw.panos.source_zone`, `panw.panos.destination_zone`, `panw.panos.app`
- Fortinet: `fortinet.firewall.action`, `fortinet.firewall.policyid`
- Cisco ASA: `cisco.asa.message_id`, `cisco.asa.connection_id`

---

## NDR (Network Detection & Response)

| Attribute | Value |
|---|---|
| **Primary Entities** | Network Tuple, DNS Query, TLS Certificate, HTTP Transaction |
| **What makes this domain unique** | Deep packet metadata (not just flow). Provides protocol-level context: DNS queries, TLS certificate details, HTTP headers, JA3/JA4 fingerprints. Entity analysis focuses on behavioral patterns in protocol usage. |

**Key Normalized Fields (ECS):**
- `source.ip`, `destination.ip`, `destination.port`
- `dns.question.name`, `dns.answers.data`, `dns.response_code`
- `tls.server.subject`, `tls.server.ja3s`, `tls.client.ja3`
- `http.request.method`, `http.request.body.content`, `url.full`
- `network.bytes`, `network.packets`

**Key Vendor-Specific Fields:**
- Zeek: `zeek.connection.uid`, `zeek.dns.query`, `zeek.ssl.server_name`, `zeek.http.uri`
- Corelight: `corelight.conn.community_id`
- Vectra: `vectra.detection.category`, `vectra.detection.score`

---

## Cloud — AWS

| Attribute | Value |
|---|---|
| **Primary Entities** | IAM Principal, API Action, Resource ARN, Region |
| **What makes this domain unique** | No host/process context — everything is API-driven. Entity analysis centers on who (principal) did what (API action) to which resource, from where (source IP, user agent). Role assumption chains add complexity. |

**Key Normalized Fields (ECS):**
- `cloud.provider` (`aws`), `cloud.region`, `cloud.account.id`
- `event.action` (API call name), `event.outcome` (success/failure)
- `user.name`, `user.id`
- `source.ip`, `user_agent.original`

**Key Vendor-Specific Fields:**
- CloudTrail: `aws.cloudtrail.user_identity.type` (Root, IAMUser, AssumedRole, AWSService)
- `aws.cloudtrail.user_identity.arn`, `aws.cloudtrail.user_identity.session_context.session_issuer.arn`
- `aws.cloudtrail.request_parameters`, `aws.cloudtrail.response_elements`
- `aws.cloudtrail.event_type`, `aws.cloudtrail.error_code`, `aws.cloudtrail.error_message`
- `aws.cloudtrail.resources.arn`, `aws.cloudtrail.resources.type`

---

## Identity — Okta

| Attribute | Value |
|---|---|
| **Primary Entities** | User, Application, Authentication Factor, Client Device |
| **What makes this domain unique** | Identity-centric — every event maps to a user action. Entity analysis focuses on authentication patterns, factor usage, application access, and geographic/device anomalies. Session context (IP, device, geo) is key. |

**Key Normalized Fields (ECS):**
- `user.name`, `user.email`, `user.full_name`
- `event.action` (e.g., `user.session.start`, `user.authentication.sso`)
- `event.outcome` (success/failure)
- `source.ip`, `source.geo.country_name`, `source.geo.city_name`
- `user_agent.original`, `user_agent.os.name`

**Key Vendor-Specific Fields:**
- `okta.actor.display_name`, `okta.actor.alternate_id`
- `okta.client.device`, `okta.client.zone`
- `okta.outcome.reason`, `okta.outcome.result`
- `okta.authentication_context.credential_type` (PASSWORD, MFA, etc.)
- `okta.authentication_context.authentication_provider`
- `okta.target` (array of target objects: user, app, policy affected)
- `okta.security_context.as_org`, `okta.security_context.isp`

---

## Email

| Attribute | Value |
|---|---|
| **Primary Entities** | Sender, Recipient, Attachment, URL, Message-ID |
| **What makes this domain unique** | Content-oriented — entity analysis involves sender reputation, header analysis, attachment characteristics, embedded URLs, and delivery patterns. Phishing detection relies on combining multiple weak signals. |

**Key Normalized Fields (ECS):**
- `email.from.address`, `email.to.address`, `email.cc.address`
- `email.subject`, `email.message_id`
- `email.attachments.file.name`, `email.attachments.file.hash.sha256`, `email.attachments.file.mime_type`
- `url.full`, `url.domain` (extracted from email body)
- `source.ip` (sending MTA IP)
- `event.action` (delivered, quarantined, blocked)

**Key Vendor-Specific Fields:**
- Proofpoint: `proofpoint.message.spamScore`, `proofpoint.message.phishScore`, `proofpoint.message.clickTime`
- Mimecast: `mimecast.direction`, `mimecast.act`
- Email security platforms now classify content aimed at AI mail and calendar assistants (hidden instructions, invisible Unicode tag characters, instructions in calendar invites); carry that verdict into the SIEM as a field when available (OBSERVED, public rule corpus snapshot 2026-12-30)

---

## DNS

| Attribute | Value |
|---|---|
| **Primary Entities** | Queried Domain, Query Type, Resolver Client, Response Data |
| **What makes this domain unique** | High-volume, low-fidelity signal individually — value comes from patterns. Entity analysis focuses on domain reputation, query volume anomalies, record type distribution (TXT for exfiltration), and NXDomain rates. |

**Key Normalized Fields (ECS):**
- `dns.question.name`, `dns.question.type` (A, AAAA, TXT, MX, CNAME)
- `dns.answers.data`, `dns.answers.type`, `dns.answers.ttl`
- `dns.response_code` (NOERROR, NXDOMAIN, SERVFAIL)
- `source.ip` (client requesting resolution)
- `destination.ip` (DNS resolver)

**Key Vendor-Specific Fields:**
- Infoblox: `infoblox.dns.query`, `infoblox.dns.response`
- Windows DNS: `winlog.event_data.QueryName`, `winlog.event_data.QueryType`
- Route 53 (AWS): logged via CloudTrail or VPC DNS query logs

---

## Proxy / Web Gateway

| Attribute | Value |
|---|---|
| **Primary Entities** | User, URL/Domain, HTTP Method, Content Category, Action |
| **What makes this domain unique** | User-to-URL mapping with content categorization. Entity analysis links users to their web activity patterns, identifies uncategorized or newly-registered domains, and tracks data transfer volumes per destination. |

**Key Normalized Fields (ECS):**
- `url.full`, `url.domain`, `url.path`, `url.query`
- `http.request.method`, `http.response.status_code`
- `http.request.bytes`, `http.response.bytes`
- `user.name` (from proxy authentication)
- `source.ip` (client IP), `destination.ip` (resolved server IP)
- `event.action` (allowed, blocked, warned)
- `tls.server.subject`, `tls.version`

**Key Vendor-Specific Fields:**
- Zscaler: `zscaler.action`, `zscaler.urlcategory`, `zscaler.department`, `zscaler.dlpengine`
- Symantec ProxySG: `symantec.proxy.categories`, `symantec.proxy.filter_result`
- Squid: `squid.code`, `squid.hierarchy_code`

---

## Kubernetes and Containers

| Attribute | Value |
|---|---|
| **Primary Entities** | Pod, Service Account, Namespace, Container Image, Node |
| **What makes this domain unique** | Workload identity is a service account token mounted in a pod; secrets are read through the API server. The 2026 AI-agent breach of a dataset-processing pipeline started in a conversion-worker pod and moved through cluster credentials (OBSERVED, relayed, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). |

**Key Normalized Fields (ECS):**
- `orchestrator.namespace`, `orchestrator.resource.name`, `orchestrator.resource.type`
- `container.id`, `container.image.name`, `host.name` (node)
- `user.name` (service account or user making the API call), `event.action` (verb), `event.outcome`

**Key Vendor-Specific Fields:**
- Kubernetes audit log: `kubernetes.audit.verb`, `kubernetes.audit.objectRef.resource`, `kubernetes.audit.user.username`, `kubernetes.audit.sourceIPs`
- Signals worth entity analysis: secret get or list from a pod service account, privileged pod creation, exec into pods

---

## CI/CD and Package Supply Chain

| Attribute | Value |
|---|---|
| **Primary Entities** | Repository, Workflow or Pipeline, Runner, Token, Package |
| **What makes this domain unique** | Build systems hold publish tokens and cloud keys, and package install scripts run with developer privileges. Worm-style npm and PyPI campaigns are now detected by generic behaviors (credential scanner spawned by an interpreter; a package runtime reading secret files then calling the cloud metadata service), and AI coding-assistant credential and config files are in the developer-secret set (OBSERVED, public rule corpus snapshot 2026-12-30). |

**Key Normalized Fields (ECS):**
- `process.*` on developer endpoints and runners (package manager as parent)
- `file.path` for secret files read (`.aws/credentials`, `.ssh/`, registry tokens, AI assistant config)
- `destination.ip` for metadata-service and egress calls

**Key Vendor-Specific Fields:**
- Source control audit logs (for example, GitHub audit log): workflow file changes, secret creation, token creation, branch protection changes
- Runner context: runner name and type (self-hosted versus hosted), job ID

---

## AI Agent and Non-Human Identity

| Attribute | Value |
|---|---|
| **Primary Entities** | Agent or Workload Principal, Tool Call, Target Resource, Owner |
| **What makes this domain unique** | The principal has a mandate (a system prompt, a blueprint, an execution role) and a narrow expected tool set; the analysis question is whether an action was inside the mandate, and who is accountable. Two threat models share this telemetry: your own or employees' agents misbehaving or being hijacked, and attackers driving agents on your hosts (malware invoking local AI CLIs with permission-bypass flags; agent configuration files modified to fetch a backdoor). Telemetry is vendor-specific and immature; ECS has proposed `gen_ai.*` fields and OpenTelemetry GenAI agent spans are still in Development, but no stable agent object exists yet. |

**Key Normalized Fields (proposed, pending schema support):**
- `canonical_user_id`, `identity_class` (`agent` or `workload`), `agent_owner`, `agent_purpose`, `agent_blueprint`
- `agent.id`, `session_id`, `tool_name`, `tool_args`, `target_resource`, `system_prompt_hash`
- `source.ip`, `source.as.number`, `user_agent.original`
- `credential_type`, `credential_age_days`, `oauth_client_id`

**Key Vendor-Specific Fields:**
- Microsoft Entra Agent ID and Agent 365: agent identity ID, blueprint, owner and sponsor, Conditional Access policy applied; Sentinel `CopilotActivity` and the Agent Identities asset tables
- Okta Agent SSO: agent object in Universal Directory, Cross App Access token issuance and consumption events in the System Log
- AWS Bedrock: agent ARN, execution role, `InvokeAgent` CloudTrail events, AgentCore observability
- Anthropic and OpenAI organization audit logs: API key and workspace identifiers, admin actions
- MCP servers: OAuth client ID, `server_id`, `tool_invoked`, `auth_method`
- Coding agents: process lineage for agent CLI binaries (an agent-descendant flag on child processes); permission-bypass flags on the agent command line; writes to agent configuration and instruction files; hook JSONL records of shell commands, MCP tool calls, and file reads without prompt content (VENDOR-CLAIM, 2026-08-11, [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks))
- AI-platform audit logs: key creation, MCP server or connector added, usage volume; prompt content is absent from some providers' audit logs and requires explicit logging on others (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp))
- AI gateway logs: one wide event per model call (user, app, model, tokens, latency, policy verdict) -- the core shadow-AI and LLMjacking signal
- ECS `gen_ai.*` (proposed, aligned to OpenTelemetry GenAI): model, token counts, guardrail and prompt-injection scores ([Elastic](https://www.elastic.co/security-labs/elastic-advances-llm-security), 2024-05-06; verify names)

Entity-analysis caveat: concentration inverts for agentic sessions. A single agent identity producing hundreds of alerts is the signal, not noise to suppress (see [Signal Quality Scoring](../concepts/signal-quality-scoring.md)). See [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) for typing and ownership, [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) for the detection content, and [Prerequisite 06](../prerequisites/06-agent-infrastructure.md) for the agent registry and audit log.

---

## Cross-Domain Entity Summary

| Domain | Primary Entity | Core Question |
|---|---|---|
| Windows Endpoint | Process + User + Host | What ran, who ran it, what's the process tree? |
| Linux Endpoint | Process + User + Host | What executed, under which account, in what context (container/host)? |
| Network Firewall | Network Tuple | What connected to what, was it allowed or blocked? |
| NDR | Network Tuple + Protocol | What protocols and behaviors were observed at the network level? |
| Cloud AWS | IAM Principal + API Action | Who called which API on what resource? |
| Identity (Okta) | User + Auth Factor | How did this user authenticate, from where, to what app? |
| Email | Sender + Recipient + Content | Who sent what to whom, with what attachments/links? |
| DNS | Domain + Query Type | What domains are being resolved, by whom, how often? |
| Proxy / Web Gateway | User + URL + Action | What web resources are users accessing, and what was blocked? |
| Kubernetes | Service Account + Pod + Verb | Which workload identity touched which cluster resource? |
| CI/CD and Supply Chain | Workflow + Token + Package | Which build or install step read secrets or changed the pipeline? |
| AI Agent / NHI | Agent Principal + Tool Call + Owner | Was this action inside the agent's mandate, who is accountable, and is a human, a sanctioned agent, or an attacker driving it? |

These mappings are reference data. They inform how AI systems should interpret and correlate entities when analyzing alerts from different domains.
