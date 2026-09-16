# Threat-Informed Detection Priorities: Late 2026 and 2027

Research date: 2026-08-27, with the public-corpus numbers refreshed on
2026-09-15 from the Detection Explorer API. Type: strategy and roadmap
input for a detection engineering program, not a rule pack. Scope: what a
SIEM/EDR detection team should spend rule-writing effort on through Q4
2026 and calendar 2027, ranked, with the evidence behind each item. Every
claim is dated and linked; TTPs are marked **observed** (incident cited)
or **predicted** (source forecast).

This document is the worked example behind
[UC-35 Threat Landscape to Detection Backlog](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md):
the method is repeatable, the ranking is a snapshot. Re-run it when the
Google Cloud Cybersecurity Forecast 2027 (expected Nov 2026) and the
Elastic Global Threat Report 2026 (expected Oct 2026) land.

Inputs:

1. Web research across four tracks (vendor telemetry, threat landscape,
   industry authorities, detection-community output). Sources in section 7.
2. A 14,964-rule public detection corpus export (12 sources: Sigma,
   Sentinel, Splunk ESCU, Elastic, Elastic protections, Sublime, Panther,
   LOLRMM, Google SecOps, Elastic hunting, Auth0, Okta) pulled 2026-08-26
   from [Detection Explorer](https://detectionexplorer.io/), used to measure
   what public authors shipped in 2026 and where they did not. Numbers in
   Appendix A; the same counts can be regenerated from the public API
   (`/api/v1/trending/*`, `/api/v1/export`).
3. The MITRE ATT&CK coverage view from Michael Haag's
   [Security Detections MCP](https://detect.michaelhaag.org/) (9,651 rules
   at research time, 82% of ATT&CK techniques touched; weakest tactics:
   defense-impairment, resource-development, reconnaissance).

Verdict labels used in "What to build": **A** = alert (pages an analyst),
**BB** = building block (feeds correlation or risk, never pages alone),
**D** = dashboard or hunt (too slow or too broad to alert on; be honest
and label it). The model is described in
[Alert Correlation Patterns](../concepts/alert-correlation-patterns.md).

---

## 0. The short answer

Fifteen priorities, ranked. Rank is a blend of four scores (section 5):
incident evidence in the last 12 months, vendor telemetry investment in
2026, public-coverage gap, and 2027 trajectory.

| # | Priority | Domain | Age | Public coverage (2026) |
|---|---|---|---|---|
| 1 | Identity takeover via AiTM, device-code and OAuth token abuse | Identity / SaaS | old technique, new scale | partial (Elastic M365, some Sigma) |
| 2 | AI agents, coding agents, MCP and LLM gateways as attack surface and as attacker | AI runtime | new | thin and fragmented |
| 3 | Developer and CI supply chain: package worms, GitHub Actions, IDE extensions | Dev / SaaS | old, escalating | IOC-only per campaign |
| 4 | SaaS-to-SaaS OAuth supply chain and CRM/data-platform theft | SaaS | new (2025-26) | greenfield |
| 5 | Edge appliance exploitation and living-in-the-device | Network | old, #1 vector | vendor-specific islands |
| 6 | Vishing, help-desk social engineering and deepfake identity resets | Identity / people | old, AI-scaled | greenfield (T1566.004 = 0 rules) |
| 7 | RMM and tunneling tools as the payload | Endpoint / network | old, persistent | IOC-heavy (LOLRMM) |
| 8 | ClickFix/FileFix paste-and-run and the browser as the endpoint | Endpoint / browser | 2024+, mutating | partial, Windows-centric |
| 9 | EDR killers, BYOVD and defense impairment | Endpoint | old, industrialised | weakest tactic in corpus |
| 10 | Hypervisor and backup infrastructure (ESXi, vCenter, Hyper-V, Veeam) | Infrastructure | old, 2027 rising | greenfield (1 rule in 2026) |
| 11 | Kubernetes runtime plus cloud non-human identities | Cloud / containers | current | K8s audit now well covered; NHI composites are not |
| 12 | Active Directory, AD CS and Kerberos (Certighost class) | Identity / Windows | old, still the crown-jewel path | good, keep current |
| 13 | Mass exploitation of enterprise web apps for extortion-only theft | Web / app | old, recurring | app-specific |
| 14 | Infostealers, session theft and macOS as a first-class target | Endpoint | old, growing on macOS | improving fast (Elastic, Splunk) |
| 15 | OT/ICS and the IT-to-OT boundary | OT | old threat, new intent | out of most SIEM scope |

The two structural shifts every item sits on:

- **Attackers log in, they do not break in.** Malware-free intrusions are
  82% (CrowdStrike GTR 2026), identity is material in ~90% of IR cases
  (Unit 42 GIRR 2026), 67% of incidents are identity-rooted (Sophos AAR
  2026). Endpoint-only rule programs are now covering the minority case.
- **Machine speed.** Median initial-access-to-handoff fell from 8 hours
  (2022) to 22 seconds (2025) (M-Trends 2026); fastest quartile reaches
  exfiltration in 72 minutes (Unit 42); scanning starts 15 minutes after a
  CVE drops. Rules that need a human to chain three low alerts are too slow;
  composites and building blocks must be first-class.

---

## 1. The top 15 in detail

Each entry: what it is, why now (evidence), the logs to own, what to
build, existing coverage, and the repo topic it maps to.

### 1. Identity takeover via AiTM, device-code and OAuth token abuse

**What.** Adversary-in-the-middle phishing kits (Tycoon 2FA, EvilTokens,
Sneaky2FA), OAuth 2.0 device authorization grant phishing, ROPC and legacy
auth clients, consent phishing, refresh-token replay, session cookie replay.
Target platforms: Entra ID / M365, Okta, Google Workspace.

**Why now (observed).**
- Device-code phishing pages up 37.5x by 2026-04-04 after the EvilTokens
  PhaaS launch; 15x more device-code attacks on M365 since January 2026
  (Push Security, Apr 2026).
- One AiTM campaign compromised 35,000 users across 13,000 organisations in
  three days in April 2026 (Microsoft).
- Tycoon 2FA accounted for ~62% of phishing blocked by Microsoft at peak and
  reached 500k organisations a month; after the March 2026 Microsoft and
  Europol takedown its operators re-emerged with a device-code flow added
  (Microsoft, Mar 2026; eSentire, 2026).
- AiTM incidents up 146% year over year, ~40,000 per day (Dark Reading, 2026).
- Cloud Accounts (T1078.004) is the #1 Red Canary technique for the second
  year; identity threats "more than ever" (TDR 2026).

**Predicted.** Over 90% of credential-compromise attacks will involve
automated phishing kits by end of 2026 (industry estimate cited by
Dark Reading). Google Forecast 2026: AI-scaled social engineering is
standard practice.

**Logs to own.** Entra sign-in logs (interactive and non-interactive:
`authenticationProtocol` = deviceCode / ropc, `clientAppUsed`,
`riskDetail`), Entra audit (consent grants, app registration, redirect URI
changes, federation settings), M365 Unified Audit Log (UserLoggedIn with
Office-app user agents, inbox rules, MFA email deletion), Okta System Log
(session impersonation, policy changes, AiTM cookie replay), Google
Workspace login and OAuth token events.

**What to build.**
- Device-code grant by an unusual user from an unusual ASN / non-compliant
  device (BB), then composite: device-code grant followed by new inbox rule,
  MFA method registration, or OAuth app consent within 1 hour (A).
- AiTM kit fingerprinting on the sign-in chain: Office-app UserLoggedIn
  followed by an interactive session from a different ASN within minutes
  (Elastic published this pattern for Tycoon 2FA in 2026; port and extend).
- ROPC / legacy-auth client grants; redirect-URI modification on
  high-privilege apps; federation trust changes (Sigma and Elastic have
  singles; write the composites).
- Consent-phishing: first-time-seen multi-tenant app granted mail/files
  scopes by a non-admin.

**Existing public coverage.** Elastic shipped a dense M365 identity set
May-Jul 2026 (device code by unusual user, ROPC, Tycoon2FA AiTM, obfuscated
inbox rule, Kali365 UA, AiTM phishing-kit chain). Sigma and Sentinel have
singles. The gap is composites and Okta/Google parity, not primitives.

Sources: [Push Security](https://pushsecurity.com/blog/device-code-phishing),
[Microsoft Tycoon2FA](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/),
[eSentire](https://www.esentire.com/blog/tycoon-2fa-operators-adopt-oauth-device-code-phishing),
[Elastic Labs Tycoon 2FA](https://www.elastic.co/security-labs/tycoon-2fa-aitm-detection-engineering),
[Dark Reading](https://www.darkreading.com/cybersecurity-analytics/device-code-phishing-vishing-doubles),
[Red Canary TDR 2026](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/),
[CrowdStrike GTR 2026](https://www.crowdstrike.com/en-us/global-threat-report/),
[Sophos AAR 2026](https://www.sophos.com/en-us/blog/2026-sophos-active-adversary-report).

### 2. AI agents, coding agents, MCP and LLM gateways: attack surface and attacker

**What.** Two halves. (a) Enterprise AI runtime as a target: coding agents
(Claude Code, Cursor, Copilot, Codex, OpenClaw), MCP servers, LLM gateways
(LiteLLM), agent frameworks (Dify, Langflow, n8n, Ollama), cloud model
services (Bedrock, Azure OpenAI, Vertex), M365 Copilot. (b) AI as the
operator: autonomous or near-autonomous intrusions.

**Why now (observed).**
- GTG-1002 (Nov 2025): Chinese state-sponsored group used Claude Code to
  execute 80-90% of tactical steps autonomously across 13 ATT&CK tactics.
  Anthropic's 12-month review (832 banned accounts, Mar 2025-Mar 2026):
  67% used AI for malware development; account discovery and lateral
  movement rising, phishing falling; medium/high-risk actors 33% -> 56%.
- Sysdig (Jun 2026): fully automated "agentic threat actor" exploited
  marimo CVE-2026-39987, created privileged containers, escaped, replayed
  Kubernetes service-account tokens and dumped secrets, choosing escape
  primitives in real time. Also: hijacked Ollama server used to build an
  offensive tool (LLMjacking as offensive infrastructure).
- Wiz H1 2026: AI-infrastructure targeting doubled vs H2 2025; LiteLLM had
  four security events in six months and is present in one third of cloud
  environments; unauthenticated MCP endpoints in hundreds of environments,
  a third returning real data; coding agents on CI processing untrusted PR
  content with production write access; miners hidden in `.claude/`
  paths on model-serving hosts.
- OpenClaw (Jan-Feb 2026): 512 vulnerabilities in one audit, ClawJacked
  local hijack, 12% of the ClawHub skill registry malicious.
- EchoLeak CVE-2025-32711: zero-click indirect prompt injection in M365
  Copilot (server-side fix; the class persists for any RAG assistant).
- CrowdStrike: attacks involving AI up 89%; 90+ organisations had
  legitimate AI tools exploited to generate commands and steal data.
- SANS RSAC 2026: for the first time all five "most dangerous new attack
  techniques" carry an AI dimension (AI-generated zero-days; AI agents
  finishing intrusions in minutes).

**Predicted.** Google Forecast 2026: prompt injection attacks rise sharply;
AI agents must be treated as managed identities. Gartner: 15% of GenAI apps
will have a major incident per year by 2029 (3% in 2025). Black Hat USA
2026: 29% of briefings on AI security; DEF CON 34 track on agent identity
boundaries, coding-agent blind spots, sandbox escapes.

**Logs to own.** New in 2026 and worth onboarding: Sentinel `CopilotActivity`
table (M365 Copilot audit, preview Feb 2026), Agent 365 connector and the
Agent Identities asset tables, Entra Agent ID; Anthropic and OpenAI
organisation audit logs (Panther shipped 22 Anthropic and 8 OpenAI rules in
2026); AWS Bedrock CloudTrail and model-invocation logs (Elastic shipped 23
Bedrock rules Jun-Jul 2026 including AgentCore, API-key phantom users,
knowledge-base tampering); LLM gateway logs (LiteLLM), MCP server logs;
endpoint telemetry for agent CLIs (`claude`, `cursor`, `codex`, `openclaw`
process trees, `--dangerously-skip-permissions` style flags, tool calls
that spawn shells).

**What to build.**
- Coding-agent process lineage on the endpoint: agent CLI spawning
  credential readers, IMDS requests, `kubectl`/cloud CLIs, reverse shells;
  agent started with permission bypass (Elastic has "GenAI CLI Started with
  Unsafe Permission Bypass", Jun 2026; extend to S1 and Sigma).
- MCP: first-seen MCP server registration, filesystem/GitHub/Postgres tool
  calls touching secrets, prompt-injection markers in tool output (Splunk
  "Suspicious MCP Activities", Feb 2026, is a start).
- Cloud model services: invocation logging disabled, guardrail removal,
  untrusted model import, long-term key enumeration then invocation,
  credentials in prompts or completions (Elastic Bedrock pack is the
  reference; port to Azure OpenAI diagnostics and Vertex AI audit, which
  have no public rules).
- Copilot/agent audit: agent created with broad Graph scopes, agent
  invoked by unusual principal, high-volume retrieval by one agent.
- Agentic-actor tempo signatures: many distinct discovery API calls from
  one principal in seconds with near-zero think time (Anthropic recommends
  monitoring "sequential chaining with minimal input").
- LLMjacking: model invocation from a principal that has never invoked,
  from an unusual ASN, at high frequency.

**Existing public coverage.** 55 `llm` rules in 2026 across Panther,
Elastic, Splunk; concentrated on Bedrock and vendor admin audit. Nothing
public for Azure OpenAI, Vertex, LiteLLM, CopilotActivity, Agent 365.
Greenfield for the composites.

Sources: [Anthropic espionage disclosure](https://www.anthropic.com/news/disrupting-AI-espionage),
[Anthropic ATT&CK mapping](https://www.anthropic.com/news/AI-enabled-cyber-threats-mitre-attack),
[Sysdig Jun 2026](https://webflow.sysdig.com/blog/security-briefing-june-2026),
[Wiz H1 2026](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026),
[IBM X-Force on OpenClaw](https://www.ibm.com/think/x-force/what-openclaw-reveals-about-agentic-ai-security-risks),
[EchoLeak](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability),
[SANS RSAC 2026](https://www.sans.org/press/announcements/rsac-2026-sans-institute-top-5-most-dangerous-new-attack-techniques),
[Sentinel Copilot connector](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/the-microsoft-copilot-data-connector-for-microsoft-sentinel-is-now-in-public-pre/4491986),
[Sentinel Agent 365](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/agent-365-connector-monitor-hunt-and-investigate-ai-agent-activity-in-microsoft-/4520836),
[Google Forecast 2026](https://cloud.google.com/blog/topics/threat-intelligence/cybersecurity-forecast-2026/),
[DEF CON 34](https://www.techtimes.com/articles/323346/20260806/def-con-34-opens-today-ai-agents-graduate-novelty-standard-hacking-weapon.htm).

### 3. Developer and CI supply chain: package worms, GitHub Actions, IDE extensions

**What.** Self-propagating credential-stealing worms in npm/PyPI, CI
pipeline hijack (GitHub Actions vulnerability chains, OIDC token theft from
runner memory), poisoned VS Code extensions and agent "skills", DPRK
developer-targeting (Contagious Interview), maintainer account takeover.

**Why now (observed).**
- TeamPCP, Jan-Jun 2026: Trivy (Mar), LiteLLM PyPI (Mar), Bitwarden CLI
  (Apr), SAP npm (Apr), TanStack (May 11: 42 packages via three chained
  GitHub Actions flaws, valid SLSA L3 provenance; Mini Shai-Hulud worm
  reached 170+ packages / 400 versions in five hours). ~4,000 stolen private
  repositories offered for sale; credentials reused weeks later in separate
  intrusions (Wiz).
- Shai-Hulud open-sourced May 12 2026; variants within days (Megalodon,
  Miasma with GCP/Azure metadata collectors, Hades, IronWorm with a Rust
  binary and eBPF rootkit over Tor).
- DPRK: axios npm compromise (Mar 2026, UNC1069 / Midnight Neptune) and
  140+ `@mastra` packages (Jun 17 2026); Contagious Interview linked to
  1,700+ malicious packages across five ecosystems (Jan 2025-Apr 2026),
  $12M crypto stolen in Q1 2026.
- Supply-chain share of significant cloud incidents doubled from 10% to 25%
  (Wiz H1 2026). Third-party involvement in 48% of breaches (DBIR 2026).
  SANS RSAC 2026 technique #2.

**Logs to own.** GitHub audit log (org and enterprise: token creation,
workflow changes, branch-protection removal, secret access, OIDC token
issuance), CI runner process telemetry, endpoint process/file events on
developer workstations (node, bun, python child processes; `postinstall`
scripts; `.npmrc`/`~/.aws`/`~/.kube` reads), egress DNS/proxy from build
agents, package-registry allow-lists.

**What to build.**
- Postinstall lifecycle: `npm`/`pnpm`/`yarn`/`pip` spawning a shell that
  reads cloud credential files or hits IMDS, then network egress (Elastic
  has "Potential Cloud Credential Harvesting via Bun", Aug 2026; generalise).
- GitHub: workflow file modified plus branch protection weakened plus new
  PAT within one session; OIDC token minted from an unusual workflow;
  first-seen publisher token used from a new ASN.
- Developer-workstation credential sweep: one process reading three or
  more of `.npmrc`, `.aws/credentials`, `.kube/config`, `.ssh/id_*`,
  `.git-credentials` within a minute.
- IDE and agent extensions: VS Code / Cursor extension install from
  non-marketplace source; OpenClaw skill install.

**Existing public coverage.** Sigma shipped per-campaign IOC packs (Axios,
TanStack, LiteLLM, QUIETVAULT). Behaviour-based rules are sparse. ATT&CK
T1195.002 has 16 corpus rules in 2026, nearly all IOC.

Sources: [Wiz H1 2026](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026),
[Zscaler Mar 2026](https://www.zscaler.com/blogs/security-research/supply-chain-attacks-surge-march-2026),
[StepSecurity TanStack](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem),
[Orca TanStack](https://orca.security/resources/blog/tanstack-npm-supply-chain-worm/),
[Unit 42 npm landscape](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/),
[Socket Contagious Interview](https://socket.dev/supply-chain-attacks/north-korea-s-contagious-interview-campaign),
[Verizon DBIR 2026](https://www.helpnetsecurity.com/2026/05/20/verizon-2026-dbir-findings/).

### 4. SaaS-to-SaaS OAuth supply chain and CRM/data-platform theft

**What.** Compromise of an integration vendor (Salesloft Drift, Gainsight,
Anodot, Klue) yields OAuth refresh tokens for hundreds of downstream
Salesforce / HubSpot / Zendesk tenants; bulk API export of CRM data;
extortion without encryption. Adjacent: Snowflake, Databricks, Workday,
NetSuite session theft.

**Why now (observed).**
- ShinyHunters / Scattered LAPSUS$ Hunters: 1,000+ organisations, 1.5
  billion records claimed; Gainsight-linked tokens reached 200-285
  Salesforce instances (Nov 2025); Anodot supply chain (Apr 2026: Rockstar
  78.6M records, Vimeo, Zara); Instructure/Canvas (Sep 2025 -> May 2026,
  275M individuals). Microsoft published SaaS defence guidance on Jul 13
  2026; CSA research note Jul 16 2026.
- Unit 42 GIRR 2026: APIs and OAuth tokens are common lateral-movement
  vectors in SaaS supply-chain breaches; 87% of intrusions span multiple
  surfaces.
- Early 2026: five Chrome extensions harvested Workday/NetSuite/
  SuccessFactors session cookies every 60 seconds and replayed them.
- JINX-0163 (Wiz 2026): cloud-native extortion via over-privileged
  non-human identities across AWS/Azure/GCP/Okta/Snowflake.

**Logs to own.** Salesforce Event Monitoring (Login, API, Bulk API, Report
Export, Connected App install/consent, refresh-token issuance), Snowflake
`LOGIN_HISTORY`/`ACCESS_HISTORY`/`QUERY_HISTORY`, Databricks audit (Panther
shipped 37 rules Mar 2026), Workday/NetSuite sign-in and integration logs,
HubSpot/Zendesk audit, IdP OAuth grant events.

**What to build.**
- Connected app installed or consented by a non-admin, then Bulk API /
  report export above baseline within 24 hours (A).
- Refresh token used from a new ASN or from a vendor integration's IP range
  changing (BB), and API call volume per connected app vs 30-day baseline
  (threshold).
- Session token replay: same session ID from two client fingerprints.
- Snowflake: login without SSO from a new ASN then `COPY INTO` external
  stage or large `SELECT` on sensitive tables.

**Existing public coverage.** Salesforce: 4 rules in 2026; Snowflake: 1;
ATT&CK T1213.004 (CRM) and T1213.005 (messaging apps) are corpus gaps.
Greenfield.

Sources: [Push Security](https://pushsecurity.com/blog/analyzing-the-instructure-breach),
[Microsoft Jul 2026](https://www.microsoft.com/en-us/security/blog/2026/07/13/defending-saas-based-applications-against-shinyhunters-oauth-abuse/),
[CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-shinyhunters-oauth-saas-abuse-20260716-csa/),
[CSO Online Gainsight](https://www.csoonline.com/article/4094506/oauth-token-compromise-hits-salesforce-ecosystem-again-gainsight-impacted.html),
[Reco extensions](https://www.reco.ai/blog/malicious-extensions-that-lock-you-out-while-they-steal-your-session),
[Unit 42 GIRR 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/).

### 5. Edge appliance exploitation and living-in-the-device

**What.** N-day and zero-day exploitation of firewalls, VPNs, ADCs, MDM
and remote-support servers (Cisco ASA/FTD/IOS XE, Fortinet, Citrix
NetScaler, Ivanti, SonicWall, SimpleHelp), followed by persistence on the
device itself (local admin creation, config export, tunnel interfaces, log
clearing, guest shell).

**Why now (observed).**
- Vulnerability exploitation is the #1 initial access vector in DBIR 2026
  (31%, first time over credentials in 19 years) and M-Trends 2026 (32%,
  sixth year running).
- 2026 cases: FortiClient EMS CVE-2026-35616 exploited before the advisory
  (Mar 31); Citrix NetScaler CVE-2026-8451 exploited within 24 hours of the
  Jun 30 patch, CVE-2026-3055 large-scale; Ivanti Sentry CVE-2026-10520;
  SimpleHelp zero-day (Jul); Cisco ASA/FTD CVE-2026-20349 in KEV.
- Salt Typhoon still breaching telecoms via IOS XE CVE-2023-20198/20273
  (create local user, then root); Volt Typhoon intensified since mid-2025,
  CISA supplementary advisory Feb 2026 ("pre-conflict positioning").
- VulnCheck 2026: 42.5% of exploited vulns are on EOL devices; only 23.7%
  of exploited edge vulns appear in KEV; CISA BOD 26-02 (EOL edge devices)
  and BOD 26-04 (risk-based patching).
- Counter-signal: Wiz saw internet-facing appliance exploitation fall from
  30% to 17% of cloud incidents in H1 2026 as supply chain rose. Edge is
  still the top on-prem vector.

**Predicted.** Google Forecast 2026: China prioritises edge devices and
zero-days. SANS #1: AI-generated zero-days move from scarcity to surplus,
so n-day-within-hours becomes the norm for this device class.

**Logs to own.** Appliance syslog/audit at full verbosity (admin login,
account creation, config change/export, CLI/shell, web UI access, VPN
session), NetFlow/firewall logs for device-originated egress, and the
Elastic FortiGate, Cisco ASA/FTD/IOS, Citrix, Palo Alto integrations.

**What to build.** Post-exploitation behaviour that generalises across
vendors: first-time admin login source, admin account creation from a
non-management network, config download, SSO login followed by admin
creation, overly permissive policy created, tunnel/loopback interface
added, log clearing sequence, device initiating outbound to a new
destination. Elastic's FortiGate set (Jan 2026) and Splunk's IOS XE / SD-WAN
sets (Mar-Jun 2026) are the templates; write the vendor-neutral versions.

**Existing public coverage.** 85 `network_appliance` rules in 2026, but
each is vendor-specific and most are CVE signatures.

Sources: [DBIR 2026](https://www.securityweek.com/verizon-dbir-2026-vulnerability-exploitation-overtakes-credential-theft-as-top-breach-vector/),
[M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026/),
[VulnCheck](https://www.vulncheck.com/blog/network-edge-device-report-2026),
[watchTowr FortiClient EMS](https://watchtowr.com/resources/fortinet-forticlient-ems-zero-day-cve-2026-35616-active-exploitation-underway/),
[NetScaler CVE-2026-3055](https://threat-modeling.com/citrix-netscaler-saml-idp-cve-2026-3055/),
[CyberScoop Salt Typhoon](https://cyberscoop.com/salt-typhoon-china-ongoing-telecom-attack-spree/),
[CISA directives](https://www.cisa.gov/news-events/directives).

### 6. Vishing, help-desk social engineering and deepfake identity resets

**What.** Phone-based impersonation of IT or of employees to reset MFA,
enrol new devices, approve pushes, or approve a malicious connected app;
AI voice cloning; Teams chats posing as help desk.

**Why now (observed).**
- Voice phishing is the #2 initial infection vector in M-Trends 2026 (11%).
- Scattered LAPSUS$ Hunters recruiting callers (Feb 2026, $500-1,000 per
  call, scripted); ShinyHunters vishing breached Charter Communications
  (4.9M records, Apr 2026).
- Gartner 2026 CISO survey: 41% of organisations experienced a deepfake
  combined with social engineering on an audio call, 35% on video.
- Push Security: all three ShinyHunters 2026 vectors start with a phone
  call (vishing + AiTM, vishing + device code, OAuth supply chain).

**Predicted.** Google Forecast 2026: AI-driven vishing with voice cloning
of executives and IT staff accelerates.

**Logs to own.** IdP MFA lifecycle (factor reset, enrolment, push approval
after failures), help-desk ticketing audit (ServiceNow, Jira SM: password
and MFA reset tickets, who actioned), Teams/Slack external chat creation,
telephony/contact-centre logs where available, HR joiner/mover feeds.

**What to build.**
- Composite: MFA factor reset by help desk, then new device enrolment, then
  device-code or unusual-ASN sign-in within 2 hours (A).
- Password/MFA reset ticket closed by an agent for a user in a privileged
  group outside business hours (BB).
- Teams external one-to-one chat from a newly created tenant using
  help-desk vocabulary (Elastic "Teams Rogue Help Desk Chat", Jun 2026).
- Push approval after N failures from a new location.

**Existing public coverage.** ATT&CK T1566.004 Spearphishing Voice has zero
rules in the corpus. Greenfield; the telemetry is the blocker, not the
logic.

Sources: [M-Trends 2026](https://www.securityweek.com/m-trends-2026-initial-access-handoff-shrinks-from-hours-to-22-seconds/),
[Dataminr SLH](https://www.dataminr.com/resources/intel-brief/slh-recruiting-women-for-vishing/),
[Keepnet vishing stats](https://keepnetlabs.com/blog/vishing-statistics-unmasking-the-voice-phishing-threat),
[StationX deepfake stats](https://app.stationx.net/articles/deepfake-statistics).

### 7. RMM and tunneling tools as the payload

**What.** Legitimate remote monitoring and management software
(ScreenConnect, NetSupport, AnyDesk, Atera, SimpleHelp, Quick Assist,
TrustConnect) and tunnels (Cloudflared, ngrok, Tailscale, QEMU, SSH reverse
forwarding) delivered as the first payload of a ClickFix, phishing or
vishing chain, or abused post-exploitation.

**Why now (observed).**
- Huntress 2026: RMM abuse up 277% year over year, 24% of all incidents.
- Red Canary: RMM is "the payload of choice"; ScreenConnect and NetSupport
  topped January 2026.
- SimpleHelp zero-day exploited Jul 2026; ScreenConnect abuse continuous.
- LOLRMM project added 155 rules in 2026; the corpus has 166 T1219 rules in
  2026, the single most-written technique.

**Logs to own.** Endpoint process, service and signer telemetry; DNS and
proxy egress to RMM relay domains; software inventory.

**What to build.** The IOC layer exists (LOLRMM). Build the behaviour layer:
first-time-seen RMM signer in the environment (Elastic, Jul 2026), RMM
installed by a browser or script-interpreter parent, RMM installed outside
the sanctioned tool list (environment input), RMM session followed by
discovery or credential access within 10 minutes, Quick Assist full-control
mode, second RMM on a host that already has the sanctioned one, tunnel
binary with a first-seen hash.

**Existing public coverage.** Saturated at the IOC level; thin at the
sequence level.

Sources: [Huntress 2026](https://www.huntress.com/resources/2026-cyber-threat-report),
[Red Canary Jan 2026](https://redcanary.com/resources/videos/red-canary-office-hours-ep52-top-threats-january-2026/),
[LOLRMM](https://lolrmm.io/).

### 8. ClickFix/FileFix paste-and-run and the browser as the endpoint

**What.** Fake CAPTCHA / error pages instructing the user to paste a
command into Run, Windows Terminal (Win+X, I), Explorer address bar
(FileFix, no Mark-of-the-Web), macOS Terminal or `applescript://`; plus
malicious browser extensions, trojanised "AI helper" apps (JustAskJacky,
Tampered Chef), Node.js/Bun malware, and cookie theft.

**Why now (observed).**
- ClickFix variants account for 53.2% of loader activity (Huntress 2026).
- Windows Terminal variant observed by Microsoft (Feb 2026); macOS variant
  delivering Infinity Stealer; Apple mitigation Mar 2026 bypassed via
  `applescript://` in Apr 2026; ClickFix builders sold as kits.
- Red Canary TDR 2026: half of the top-10 threats are new and most execute
  from or steal from the browser; Malicious Copy and Paste is a top-10
  technique; Node.js malware rising.
- Unit 42: 48% of incidents involve browser-based activity.
- Elastic GTR 2025: infostealers over 25% of malware; AI-built generic
  loaders up 15.5%.

**Logs to own.** Endpoint process lineage with parent chain and command
line (explorer.exe, WindowsTerminal.exe, Terminal, osascript parents);
clipboard-adjacent signals where the EDR exposes them; browser extension
inventory and permissions (Chrome enterprise reporting, Island Browser
integration new in Elastic Q1 2026); proxy/DNS for extension C2.

**What to build.** Parent-chain rules per launch vector (Run, Terminal,
Explorer bar, Finder, `applescript://`), `mshta`/`powershell -enc`/`curl |
sh` spawned within seconds of a browser navigation, node/bun spawned from
user download paths making DNS, extension installed with `cookies` +
`scripting` + `declarativeNetRequest` permissions for finance/HR domains,
browser launched with `--load-extension` or logging disabled.

**Existing public coverage.** Windows Run-dialog variants are covered;
Elastic added Windows Terminal ClickFix (Aug 2026); macOS and extension
telemetry rules are thin. ATT&CK T1027.017 SVG Smuggling, T1606.001 Web
Cookies and T1176 extension sub-techniques are corpus gaps.

Sources: [Huntress ClickFix](https://www.huntress.com/blog/dont-sweat-clickfix-techniques),
[HKCERT Mar 2026](https://www.hkcert.org/security-bulletin/phishing-alert-clickfix-tactics-evolve-now-attacking-both-windows-and-macos_20260331),
[Red Canary TDR 2026](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/),
[Red Canary Tampered Chef](https://redcanary.com/threat-detection-report/threats/tampered-chef/),
[Elastic GTR 2025](https://www.elastic.co/security-labs/elastic-publishes-2025-global-threat-report).

### 9. EDR killers, BYOVD and defense impairment

**What.** Affiliate-grade tooling that disables EDR before encryption:
signed vulnerable drivers (BYOVD), driverless techniques (EDR-Freeze via
WerFaultSecure, EDRSilencer WFP filters), sensor-tampering, and telemetry
loss.

**Why now (observed).**
- ESET (Mar 2026): ~90 EDR killers tracked in the wild; 54 use BYOVD across
  35 drivers; standard equipment in RaaS kits.
- The Gentlemen (late 2025 -> #1 by victims in Jun 2026, 90% affiliate
  cut): in-house GentleKiller framework with 8+ variants, weaponises new
  BYOVD PoCs within days, impersonates security vendors with copied
  certificates.
- ATT&CK v19 (Apr 2026) split Defense Evasion into Stealth (TA0005) and
  Defense Impairment (TA0112), signalling how central this became.
- Corpus: defense-impairment is the weakest tactic (56 rules).

**Logs to own.** Driver load events (Sysmon 6, now a native optional
Windows feature serviced via Windows Update; Elastic Defend/S1 driver
telemetry), service creation, WFP filter changes, EDR sensor heartbeat and
tamper-protection events, `WerFaultSecure`/`MiniDumpWriteDump` targets.

**What to build.** Driver loaded whose hash is in LOLDrivers or whose
signer is revoked; service created pointing to a driver in a user-writable
path; process suspending or dumping the EDR service; WFP filter added
against a security product binary; and the composite Elastic already
shipped in Feb 2026: EDR alert followed by telemetry loss from the same
host within 30 minutes. Add "first-seen driver signer across the
environment".

**Existing public coverage.** Primitives exist (Sigma, Elastic); the
LOLDrivers-fed and sequence rules are the gap.

Sources: [ESET EDR killers](https://www.welivesecurity.com/en/eset-research/edr-killers-explained-beyond-the-drivers/),
[ESET Gentlemen](https://www.welivesecurity.com/en/eset-research/killing-me-gently-inside-gentlemens-edr-killer-framework/),
[THN 54 killers](https://thehackernews.com/2026/03/54-edr-killers-use-byovd-to-exploit-34.html),
[ATT&CK v19](https://medium.com/mitre-attack/att-ck-v19-the-defense-evasion-split-ics-sub-techniques-new-ai-social-engineering-coverage-ff329cb65d66),
[Native Sysmon](https://www.bleepingcomputer.com/news/microsoft/microsoft-to-integrate-sysmon-directly-into-windows-11-server-2025/).

### 10. Hypervisor and backup infrastructure

**What.** ESXi/vCenter as the target of both ransomware (encrypt every VM
from the host) and espionage (VM-escape zero-days, AD-integrated vSphere
abuse); Hyper-V, Proxmox; backup appliances (Veeam) destroyed or
credential-harvested before encryption.

**Why now (observed).**
- VMSA-2026-0006 (Jul 29 2026): CVE-2026-59310 (CVSS 9.8) exploited within
  five days by a suspected China-nexus actor, 361 IPs across 47 countries,
  Babuk-derived ransomware written straight to ESXi.
- 2025 ESXi zero-day chain (CVE-2025-22224/22225/22226) for VM escape.
- Akira (22% of Sophos cases) and Qilin both ship ESXi encryptors; Google
  Forecast 2026 names virtualization as "a critical blind spot"; CrowdStrike
  notes adversaries moving into virtual environments to avoid monitored
  endpoints.

**Logs to own.** ESXi syslog forwarded (hostd, vpxa, shell.log, auth.log:
SSH enable, shell access, `esxcli` usage, account creation, lockdown
disable), vCenter events (SSO group membership, permission changes, AD
identity source changes, VM snapshot/delete storms, datastore browsing),
Veeam audit (job disable, repository delete, credential export), Hyper-V
operational logs.

**What to build.** SSH/shell enabled on ESXi from a non-management source;
`esxcli` process kill or firewall disable; new local user or role on ESXi;
vCenter "ESX Admins"-style group creation or membership change (CVE-2024-
37085 pattern); mass VM power-off / snapshot deletion within minutes;
Veeam job disable then repository deletion; vCenter administrator login
from a workstation VLAN.

**Existing public coverage.** One corpus rule mentions ESXi in 2026; Splunk
has 2024-era CVE rules. Greenfield; Google's 2025 vSphere hardening research
is the design input.

Sources: [VMSA-2026-0006](https://hard2bit.com/en/blog/vmware-vcenter-esxi-vmsa-2026-0006-critical-flaws-patch/),
[CVE-2026-59310 exploitation](https://thecybersecguru.com/news/vmware-vcenter-cve-2026-59310-babuk-esxi-ransomware/),
[Google vSphere AD risks](https://cloud.google.com/blog/topics/threat-intelligence/vsphere-active-directory-integration-risks),
[Google Forecast 2026](https://cloud.google.com/blog/topics/threat-intelligence/cybersecurity-forecast-2026/),
[SRA ESXi hunting](https://sra.io/blog/single-point-of-failure-threat-hunting-and-defending-esxi-attacks/).

### 11. Kubernetes runtime plus cloud non-human identities

**What.** Container escape and service-account token replay, secrets
enumeration, cloud-native Linux implants, IAM lateral movement via keys on
existing principals, long-lived credentials, instance-role credential
theft, org-policy manipulation, LLMjacking.

**Why now (observed).**
- Sysdig agentic threat actor (Jun 2026) went application -> privileged
  container -> escape -> service-account token replay -> cluster secrets.
- VoidLink (Check Point Dec 2025, in the wild per Talos 2026): cloud-aware
  Linux implant harvesting metadata, API creds and git tokens with
  LD_PRELOAD/LKM/eBPF stealth and DNS/ICMP/P2P C2; IronWorm (Jun 2026)
  Rust plus eBPF rootkit.
- Wiz H1 2026: JINX-0163 targets service accounts and IAM roles; incidents
  up 60% vs H2 2025; concrete near-zero-FP signals published (CloudTrail
  user-agent OS mismatch plus boto `m/e` flag for stolen instance creds;
  `CreateAccessKey` by a principal other than the owner; Azure VM Run
  Command used for node escape; GCP `SetOrgPolicy` on
  `allowedPolicyMemberDomains` followed by `SetIamPolicy`).
- Datadog 2025: 46% of orgs still run unmanaged users with long-lived
  credentials; 60% of AWS IAM users have keys older than a year.
- Elastic GTR 2025: 60% of cloud events reduce to initial access,
  persistence and credential access.

**Logs to own.** Kubernetes audit (EKS/GKE/AKS; Sentinel added a GKE
connector 2026), Falco/Tetragon/Elastic Cloud Defend runtime, CloudTrail,
Azure Activity, GCP Admin Activity and Data Access, IMDS access from
endpoint telemetry.

**What to build.** The Kubernetes audit primitives are now well covered
(Panther 40 rules Feb 2026; Elastic secrets/exec/RBAC sequences Feb-Apr
2026). Spend on: runtime-plus-audit composites (pod exec then secret list
then external egress), the four Wiz signals above, access key created on a
principal that already has one, IAM key age plus first-use-from-new-ASN,
model-invocation by a never-invoked principal, eBPF program load or
LD_PRELOAD write on a container host.

**Existing public coverage.** Kubernetes audit: good and recent. NHI
composites and the Wiz-published cloud signals: thin.

Sources: [Wiz H1 2026](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026),
[Sysdig Jun 2026](https://webflow.sysdig.com/blog/security-briefing-june-2026),
[Cisco VoidLink](https://blogs.cisco.com/security/voidlink-ai-built-malware-and-the-future-of-workload-security),
[Datadog 2025](https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/),
[Elastic Linux rootkits](https://www.elastic.co/security-labs/linux-rootkits-2-caught-in-the-act).

### 12. Active Directory, AD CS and Kerberos

**What.** The on-prem privilege path that every ransomware affiliate still
takes: AD CS misconfiguration and bugs, PKINIT/U2U tricks, RC4 downgrade,
DCSync, Netlogon bugs, shadow credentials.

**Why now (observed).**
- Certighost CVE-2026-54121 (patched Jul 2026, PoC Jul 24): a low-privilege
  user makes the CA "chase" an attacker-controlled DC and obtain a
  certificate for any machine account including DCs, then PKINIT and
  DCSync. Microsoft published Defender detection guidance; Sigma and
  Elastic shipped rules within three weeks.
- Netlogon CVE-2026-41089 (LSASS crash) in Jun 2026.
- Sophos: attackers reach AD within hours of entry; ransomware median dwell
  three days; deployment concentrated outside business hours.

**Logs to own.** Windows Security on DCs and CAs (4768/4769/4770 with
encryption type and PA-DATA, 4886/4887/4898/4899 certificate events,
4662 for DCSync, 5136 attribute changes), AD CS audit enabled, Defender for
Identity where present.

**What to build.** Machine-identity mismatch on issued certificate
(Elastic Aug 2026), PKINIT followed by U2U for the same principal, newly
observed RC4 service ticket, DCSync from non-DC, machine account attribute
change (`dNSHostName`, SPN) followed by certificate request, computer
account changed to DC (Splunk May 2026). This is maintenance and currency
work, not greenfield.

**Existing public coverage.** Good and current across Sigma, Elastic,
Splunk. Keep it that way; the payoff is high because this is where
extortion actors converge.

Sources: [Help Net Certighost](https://www.helpnetsecurity.com/2026/07/27/certighost-cve-2026-54121-poc-exploit-released/),
[Microsoft Defender detection](https://techcommunity.microsoft.com/blog/MicrosoftThreatProtectionBlog/detecting-cve-2026-54121-certighost-with-microsoft-defender/4542861),
[Sophos AAR 2026](https://www.sophos.com/en-us/blog/2026-sophos-active-adversary-report).

### 13. Mass exploitation of enterprise web apps for extortion-only theft

**What.** The Cl0p model: buy or find a zero-day in a widely deployed
internet-facing application (file transfer, ERP, collaboration, SIEM,
hosting panels), exploit every instance in days, exfiltrate, extort each
downstream party, never encrypt.

**Why now (observed).**
- Cl0p Oracle E-Business Suite zero-day campaign (Q4 2025), 682 US attacks
  in Q1 2026, then quiet; the cycle recurs every 6-12 months (MOVEit,
  GoAnywhere, Cleo, EBS).
- Encryption-based incidents fell from 92% to 78% of Unit 42 cases as
  actors move to pure theft; Cl0p, ShinyHunters and JINX-0163 are all
  extortion-without-encryption.
- 2026 app-layer CVEs with public rules: Splunk Enterprise PostgreSQL
  restore RCE, cPanel WHM CRLF bypass (CVE-2026-41940), Redis RediShell
  (CVE-2025-49844), PTC Windchill, WordPress wp2shell, SolarWinds Web Help
  Desk, Snipping Tool URI NTLM coercion (CVE-2026-33829).

**Logs to own.** Web server access logs (IIS, Apache, nginx), WAF, the
application's own audit log, reverse-proxy logs, egress from the app tier.

**What to build.** App-agnostic post-exploitation on the web tier: web
server process spawning a shell or interpreter, new file in web root with
executable extension then HTTP access to it, SSRF to IMDS from the web
process, large outbound transfer from the app host to a new destination,
authentication bypass patterns (CRLF, path traversal) at the access-log
level. Extend existing web-tier content with the 2026 CVE classes and an
"app host exfil" composite.

**Existing public coverage.** Per-CVE rules appear within days; generic web
tier behaviour is under-written.

Sources: [Cl0p profile](https://www.threatintelreport.com/2026/02/20/threat_actor_profiles/threat-actor-profile-cl0p-cl0p-extortion-led-mass-compromise/),
[Unit 42 GIRR 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/),
[Check Point Q1 2026](https://research.checkpoint.com/2026/the-state-of-ransomware-q1-2026/).

### 14. Infostealers, session theft and macOS as a first-class target

**What.** Commodity stealers (Lumma, Vidar, StealC v2, ACR, Remus,
Rhadamanthys) feeding the access-broker economy; macOS stealers (AMOS,
MacSync, Infinity) delivered by ClickFix and fake installers; DPRK
developer-targeting on macOS; browser credential and cookie exfil.

**Why now (observed).**
- Lumma survived two takedowns (394k infected hosts by 2026); Rhadamanthys
  taken down Nov 2025; Vidar leads; Remus took 36% share in May 2026.
- AMOS returned Feb 2026 after a pause; MacSync became the primary
  commodity macOS stealer.
- M-Trends: 22-second handoff from initial access to secondary actor is the
  stealer-to-broker pipeline automated.
- Vendor investment: Elastic "macOS Security Events" integration (Q1
  2026), Elastic shipped ~45 macOS rules on Jan 30 2026 alone, Splunk added
  three macOS stories (Apr 2026), Jamf Protect content in the corpus.

**Logs to own.** macOS Security Events / Elastic Defend / Jamf Protect
(process, file, TCC, keychain, launch agents), Windows and macOS browser
profile file access, DNS/proxy to stealer C2 and to legitimate exfil
(Telegram, Discord, S3).

**What to build.** Keychain or browser-profile read by an unsigned or
newly-signed binary followed by network egress; `osascript` password
prompts; Gatekeeper override then execution; `curl | sh` from Terminal
with a browser parent; TCC grant to user folders for a new app; sensitive
file access followed by compression then upload (Elastic has most of these;
EDR-native query equivalents for other platforms are the gap).

**Existing public coverage.** Improving fast on Elastic; thin on S1 and
Sigma for macOS.

Sources: [Lumma resurgence](https://tech-insider.org/lumma-stealer-resurgence-2026/),
[May 2026 stealer trends](https://radar.offseq.com/threat/may-2026-infostealer-trend-report-1c95dbd7c22c3b9d),
[Elastic Q1 2026 integrations](https://www.elastic.co/security-labs/elastic-security-integrations-roundup-q1-2026),
[Splunk ESCU 5.26](https://help.splunk.com/en/splunk-enterprise-security-7/security-content-update/release-notes/5.26/splunk-security-content-release-notes/whats-new).

### 15. OT/ICS and the IT-to-OT boundary

**What.** Exploitation of internet-facing PLCs and cellular gateways;
engineering-workstation compromise; initial-access brokers feeding
state actors; ransomware spreading into industrial networks.

**Why now (observed).**
- CISA AA26-097A (Apr 7 2026, six agencies): IRGC-affiliated actors
  exploiting internet-facing Rockwell/Allen-Bradley PLCs in water, energy
  and government with "intent to cause disruption", following the
  Feb 28 2026 US-Israel military operation; CyberAv3ngers suspected in
  Minnesota water attacks (Jul 2026).
- Dragos 2026: three new groups (AZURITE on engineering workstations,
  PYROXENE on IT-to-OT pathways, SYLVANITE as access broker for
  VOLTZITE); VOLTZITE reached Stage 2 via Sierra Wireless AirLink gateways
  into pipeline operations; KAMACITE mapped control loops across US
  infrastructure; ransomware against industrial orgs up 64%, 119 groups.
- SANS RSAC 2026 technique #3: OT complexity and root-cause crisis.

**Logs to own.** For a SIEM team without OT sensors, the realistic scope is
the boundary: VPN and jump-host authentication into OT zones, remote access
gateways (cellular routers, vendor support tunnels), engineering-workstation
endpoint telemetry, historian and HMI Windows hosts, firewall logs between
IT and OT. Dragos/Claroty/Nozomi alerts as a signal source if present.

**What to build.** New account or MFA reset on the OT VPN; jump-host login
from a non-engineering workstation; engineering software (Studio 5000, TIA
Portal) launched on a host that never ran it; file transfer into the OT
zone outside change windows; internet-facing PLC ports observed in
firewall logs at all (that is a finding, not an alert).

**Existing public coverage.** Almost none in SIEM corpora; MITRE ATT&CK ICS
v19 added sub-techniques and 97 detection strategies.

Sources: [CISA AA26-097A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a),
[Dragos 2026 YIR](https://www.dragos.com/blog/dragos-2026-ot-cybersecurity-year-in-review),
[SANS on Dragos](https://www.sans.org/blog/top-takeaways-from-the-dragos-ot-cybersecurity-report-2026),
[The Register CyberAv3ngers](https://www.theregister.com/security/2026/07/29/iran-linked-cyberav3ngers-suspected-in-attacks-on-minnesota-water-systems/5280357).

---

## 2. Log sources gaining vendor investment in 2026

This is the "where the vendors are pointing" signal, independent of threat
reports. If a vendor built a connector and shipped rules in 2026, the
telemetry is real and the field names are documented.

| Vendor | New in 2026 (as of Aug 2026) | Priority items served |
|---|---|---|
| Microsoft Sentinel | M365 Copilot connector -> `CopilotActivity`; Agent 365 connector; Agent Identities asset tables (agents, owners, blueprints, service principals); GKE connector; Security Copilot partner agents | 2, 11 |
| Elastic | Q1 roundup: macOS Security Events, Island Browser, AWS Security Hub (OCSF), Proofpoint Essentials, Ironscales, Airlock Digital, JupiterOne, Cyera; rule packs for FortiGate (Jan), M365 identity (Feb-Jul), Kubernetes (Feb-Apr), Bedrock and AgentCore (Jun-Jul), AD CS (Aug) | 1, 2, 5, 8, 11, 12, 14 |
| Splunk ESCU | QUIETVAULT, Cisco SD-WAN and IOS XE, Cisco Isovalent (Tetragon), macOS x3 stories, AWS Bedrock Claude, Suspicious MCP Activities, Salt Typhoon story | 2, 5, 11, 14 |
| Panther | Anthropic (22 rules), OpenAI (8), Databricks (37), Kubernetes (40), Upwind, GreyNoise/OTX/GTI enrichment | 2, 4, 11 |
| Okta | ITP session-hijack and risk detections; "Identity Security Fabric" for agent identities (Mar 2026) | 1, 2 |
| Microsoft Windows | Sysmon as a native optional feature on Windows 11 and Server 2025, serviced via Windows Update (early 2026) | 8, 9 |
| MITRE | ATT&CK v18 Detection Strategies and Analytics (Oct 2025); v19 Stealth/Defense Impairment split, AI and social-engineering techniques (Apr 2026) | all; use DETxxxx IDs in rule metadata |
| Sublime | 312 new email rules in 2026: PDF/HTML attachments, callback phishing, calendar-invite lures, AI-generated invoice artifacts | 6, 8 |

Not found: an Elastic Q2 2026 integrations roundup, a 2026 Datadog State
of Cloud Security, a Google Forecast 2027 (expected Nov 2026), a SigmaHQ
2026 logsource taxonomy change.

---

## 3. What the public corpus says (and does not)

From the 2,071 rules created since 2026-01-01 in the export:

- Windows still dominates by count (425), then email (312), Linux (260),
  AWS (107), macOS (100), Azure (69), network appliances (65), GCP (54),
  LLM (40), Kubernetes (38), Databricks (37).
- Bursts tell you what vendors reacted to: Kubernetes in Feb (37), Databricks
  in Mar (37), Windows/Linux privilege escalation in May (196 Windows),
  LLM/Bedrock in Jun-Jul, network appliances Jan/May/Jun, macOS Jan and Jul.
- Most-written techniques: T1219 remote access software (166), T1059
  (102), T1098 account manipulation (94), T1078 valid accounts (91), T1562
  impair defenses (79), T1071, T1068, T1552 unsecured credentials, T1190,
  T1078.004 cloud accounts.
- Emerging-threat rules in 2026 are almost all supply-chain and CVE IOC
  packs: Axios, TanStack, LiteLLM/TeamPCP, Certighost, RedSun, Netlogon,
  Snipping Tool, wp2shell, EvilTokens, Copy Fail.
- Keyword absence is informative: `esxi` 1, `snowflake` 1, `salesforce` 4,
  `clickfix` 4, `help desk` 4, `citrix` 1, `deepfake` 0, `passkey` 0,
  `vishing` 0 across all 2026 rules.
- MCP coverage view: ransomware-profile coverage 96%, APT 94%,
  initial-access 82%; the un-covered techniques are the social and
  browser ones (T1566.004 voice, T1027.017 SVG smuggling, T1606.001 web
  cookies, T1219.001 IDE tunneling, T1213.004 CRM, T1213.005 messaging
  apps, T1556.001 DC authentication).

Read together: public corpora are strong on Windows execution and
defense-evasion primitives, catching up on Kubernetes and cloud AI, and
weak on SaaS data platforms, hypervisors, voice/social vectors, browser
telemetry and sequences. That is the shape of the list above.

---

## 4. Cross-cutting recommendations

1. **Build composites, not more primitives.** Every top-5 item is a
   sequence (device code -> inbox rule; connected app -> bulk export;
   postinstall -> credential read -> egress; EDR alert -> telemetry loss).
   Adopt the A / BB / D verdict model and Elastic's `new_terms`, `threshold`
   and `eql` sequence types where ES|QL cannot express the window.
2. **Adopt ATT&CK v19 now.** Re-tag defense-evasion rules into Stealth
   (TA0005) vs Defense Impairment (TA0112) and reference Detection Strategy
   IDs; the Detection Strategies and Analytics objects are a free, current
   catalogue of what to write.
3. **Treat agents as principals.** Whatever the platform, add agent
   identity (Entra Agent ID, Okta agent identities, Bedrock agent ARNs,
   Anthropic/OpenAI service keys) to entity analytics and risk scoring so
   agent behaviour can be baselined like a user.
4. **Speed budget.** With 22-second handoffs and 27-second breakouts, rules
   that run every hour on a 24-hour window are hunts, not detections. Mark
   them D and be honest about it.
5. **AI-assisted authoring with human validation.** SANS 2026: 78% of
   practitioners use GenAI, 63% report significant shortcomings, false
   positives are the top pain. Use it for drafts and test cases; keep the
   FP review human (SANS RSAC #4).
6. **Deprioritise** (relative to the above): new generic Windows LOLBin
   singles (saturated), ML rule types, per-CVE IOC packs beyond a 30-day
   emergency window, email content rules if you do not own the mail
   gateway, and reconnaissance/resource-development techniques (low signal
   in enterprise telemetry despite being "gaps").

---

## 5. Scoring

Each item scored 1-5 on four criteria; rank follows the sum, ties broken
by coverage gap.

| # | Item | Incident evidence | Vendor investment | Coverage gap | 2027 trajectory | Sum |
|---|---|---|---|---|---|---|
| 1 | Identity AiTM / device code / OAuth | 5 | 5 | 3 | 5 | 18 |
| 2 | AI agents, MCP, LLM gateways | 4 | 5 | 4 | 5 | 18 |
| 3 | Dev / CI supply chain | 5 | 3 | 4 | 5 | 17 |
| 4 | SaaS OAuth supply chain, CRM | 5 | 3 | 5 | 4 | 17 |
| 5 | Edge appliances | 5 | 4 | 3 | 4 | 16 |
| 6 | Vishing / help desk / deepfake | 4 | 2 | 5 | 5 | 16 |
| 7 | RMM and tunnels | 5 | 4 | 2 | 4 | 15 |
| 8 | ClickFix / browser endpoint | 5 | 3 | 3 | 4 | 15 |
| 9 | EDR killers / defense impairment | 4 | 3 | 4 | 4 | 15 |
| 10 | Hypervisor and backup | 4 | 2 | 5 | 4 | 15 |
| 11 | Kubernetes runtime and cloud NHI | 4 | 5 | 2 | 4 | 15 |
| 12 | AD, AD CS, Kerberos | 4 | 4 | 1 | 3 | 12 |
| 13 | Web-app mass exploitation | 4 | 3 | 2 | 3 | 12 |
| 14 | Infostealers and macOS | 4 | 4 | 2 | 3 | 13 |
| 15 | OT / IT-to-OT boundary | 4 | 2 | 4 | 4 | 14 |

Items 12-15 are ordered by judgement rather than strictly by sum: AD stays
above web apps because the payoff per rule is higher; OT sits last because
most SIEM teams cannot act on it without OT-zone telemetry.

---

## 6. Watch list (not top 15, revisit Q1 2027)

- On-chain C2 and EtherHiding (Google Forecast 2026 "on-chain cybercrime
  economy"; Elastic has one macOS rule).
- Linux rootkits via eBPF and LKM on cloud hosts (VoidLink, IronWorm, Koske)
  - folded into item 11; Elastic Labs published a two-part detection series.
- Rust/Go/Nim malware and stripped binaries (T1027.008 gap).
- Passkey and FIDO downgrade attacks (no public rules; watch for kit support).
- Post-quantum migration noise in TLS logs (not a threat, a tuning problem).
- Iran hacktivist-fronted destructive operations against Western targets
  after the Feb 2026 conflict (Trellix, LRQA 2026 assessments).
- Google Cloud Cybersecurity Forecast 2027 (expected Nov 2026) and Elastic
  Global Threat Report 2026 (expected Oct 2026): re-run this ranking when
  they land.

---

## 7. Sources

Threat reports (2026 editions unless noted):
[M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026/) |
[CrowdStrike GTR 2026](https://www.crowdstrike.com/en-us/global-threat-report/) |
[Verizon DBIR 2026](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds) |
[Unit 42 GIRR 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) |
[Red Canary TDR 2026](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/) |
[Huntress CTR 2026](https://www.huntress.com/resources/2026-cyber-threat-report) |
[Sophos AAR 2026](https://www.sophos.com/en-us/blog/2026-sophos-active-adversary-report) |
[Microsoft DDR 2025](https://blogs.microsoft.com/on-the-issues/2025/10/16/mddr-2025/) |
[Elastic GTR 2025](https://www.elastic.co/security-labs/elastic-publishes-2025-global-threat-report) |
[Google Forecast 2026](https://cloud.google.com/blog/topics/threat-intelligence/cybersecurity-forecast-2026/) |
[Dragos YIR 2026](https://www.dragos.com/blog/dragos-2026-ot-cybersecurity-year-in-review) |
[Wiz Cloud Threat Highlights H1 2026](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026) |
[Check Point Ransomware Q1 2026](https://research.checkpoint.com/2026/the-state-of-ransomware-q1-2026/) |
[Comparitech H1 2026](https://www.comparitech.com/news/ransomware-roundup-h1-2026-stats-on-attacks-ransoms-and-active-gangs/) |
[ESET EDR killers](https://www.welivesecurity.com/en/eset-research/edr-killers-explained-beyond-the-drivers/) |
[VulnCheck edge 2026](https://www.vulncheck.com/blog/network-edge-device-report-2026)

Authorities:
[SANS RSAC 2026 top 5](https://www.sans.org/press/announcements/rsac-2026-sans-institute-top-5-most-dangerous-new-attack-techniques) |
[SANS State of Detection Engineering 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) |
[MITRE ATT&CK v19](https://attack.mitre.org/resources/updates/updates-april-2026/) |
[MITRE ATT&CK v18](https://medium.com/mitre-attack/att-ck-v18-detection-strategies-more-adversary-insights-8f82d839ee9e) |
[CISA AA26-097A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a) |
[CISA directives](https://www.cisa.gov/news-events/directives) |
[Black Hat USA 2026](https://cybersecuritytimes.com/black-hat-usa-2026-ai-security/) |
[DEF CON 34](https://www.techtimes.com/articles/323346/20260806/def-con-34-opens-today-ai-agents-graduate-novelty-standard-hacking-weapon.htm)

AI threat:
[Anthropic espionage](https://www.anthropic.com/news/disrupting-AI-espionage) |
[Anthropic ATT&CK year](https://www.anthropic.com/news/AI-enabled-cyber-threats-mitre-attack) |
[Sysdig Jun 2026](https://webflow.sysdig.com/blog/security-briefing-june-2026) |
[CSA LLMjacking](https://labs.cloudsecurityalliance.org/research/csa-research-note-llmjacking-evolved-offensive-agentic-20260/) |
[IBM OpenClaw](https://www.ibm.com/think/x-force/what-openclaw-reveals-about-agentic-ai-security-risks) |
[Checkmarx MCP incidents](https://checkmarx.com/learn/mcp-security-risks-real-world-incidents-and-security-controls/) |
[EchoLeak](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability) |
[Okta agent identity](https://www.okta.com/newsroom/articles/ai-agents-at-work-2026-agentic-enterprise-security/)

Vendor telemetry:
[Elastic integrations Q1 2026](https://www.elastic.co/security-labs/elastic-security-integrations-roundup-q1-2026) |
[Sentinel Copilot connector](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/the-microsoft-copilot-data-connector-for-microsoft-sentinel-is-now-in-public-pre/4491986) |
[Sentinel Agent 365](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/agent-365-connector-monitor-hunt-and-investigate-ai-agent-activity-in-microsoft-/4520836) |
[Sentinel Agent Identities](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/announcing-public-preview-agent-identities-asset-connector-for-microsoft-sentine/4527960) |
[Sentinel June 2026](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/what%E2%80%99s-new-in-microsoft-sentinel-june-2026/4531902) |
[Splunk ESCU 6.2](https://help.splunk.com/en/splunk-enterprise-security-7/security-content-update/release-notes/6.2/splunk-security-content-release-notes/whats-new) |
[Splunk March recap](https://www.splunk.com/en_us/blog/security/splunk-security-content-for-threat-detection-response-march-recap.html) |
[Native Sysmon](https://www.bleepingcomputer.com/news/microsoft/microsoft-to-integrate-sysmon-directly-into-windows-11-server-2025/)

Campaign and actor research:
[Push device code](https://pushsecurity.com/blog/device-code-phishing) |
[Push Instructure](https://pushsecurity.com/blog/analyzing-the-instructure-breach) |
[Microsoft Tycoon2FA](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/) |
[eSentire Tycoon device code](https://www.esentire.com/blog/tycoon-2fa-operators-adopt-oauth-device-code-phishing) |
[Elastic Tycoon 2FA detection](https://www.elastic.co/security-labs/tycoon-2fa-aitm-detection-engineering) |
[Microsoft SaaS OAuth defence](https://www.microsoft.com/en-us/security/blog/2026/07/13/defending-saas-based-applications-against-shinyhunters-oauth-abuse/) |
[StepSecurity TanStack](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |
[Zscaler supply chain Mar 2026](https://www.zscaler.com/blogs/security-research/supply-chain-attacks-surge-march-2026) |
[Socket Contagious Interview](https://socket.dev/supply-chain-attacks/north-korea-s-contagious-interview-campaign) |
[Huntress ClickFix](https://www.huntress.com/blog/dont-sweat-clickfix-techniques) |
[Reco extensions](https://www.reco.ai/blog/malicious-extensions-that-lock-you-out-while-they-steal-your-session) |
[ESET Gentlemen](https://www.welivesecurity.com/en/eset-research/killing-me-gently-inside-gentlemens-edr-killer-framework/) |
[Certighost](https://www.helpnetsecurity.com/2026/07/27/certighost-cve-2026-54121-poc-exploit-released/) |
[VMSA-2026-0006 exploitation](https://thecybersecguru.com/news/vmware-vcenter-cve-2026-59310-babuk-esxi-ransomware/) |
[Salt Typhoon](https://cyberscoop.com/salt-typhoon-china-ongoing-telecom-attack-spree/) |
[Cisco VoidLink](https://blogs.cisco.com/security/voidlink-ai-built-malware-and-the-future-of-workload-security) |
[Cl0p profile](https://www.threatintelreport.com/2026/02/20/threat_actor_profiles/threat-actor-profile-cl0p-cl0p-extortion-led-mass-compromise/) |
[Lumma 2026](https://tech-insider.org/lumma-stealer-resurgence-2026/) |
[Datadog cloud security 2025](https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/)

---

## Appendix A. Corpus analysis: public detection rules shipped in 2026 (as of 2026-08-26)

Source: a full JSON export from [Detection Explorer](https://detectionexplorer.io/)
pulled 2026-08-26. 14,964 rules across 12 sources. All counts below
are computed from `rule_created_date`; "2026" means created on or after
2026-01-01 (2,071 rules), "recent" means on or after 2026-03-01 (1,581).
Script: the inline Python used is reproduced at the bottom.

### Sources

| Source | Total | Created 2026 |
|---|---|---|
| sigma | 3,783 | 99 |
| sentinel | 2,351 | 307 |
| splunk | 2,156 | 197 |
| elastic | 2,069 | 494 |
| elastic_protections | 1,314 | 176 |
| sublime | 1,196 | 386 |
| panther | 877 | 220 |
| lolrmm | 631 | 155 |
| google_secops | 379 | 31 |
| elastic_hunting | 140 | 2 |
| auth0 | 34 | 1 |
| okta | 34 | 3 |

Elastic (prebuilt plus protections) is the most active public author in
2026 by a wide margin; Sublime is second (email); Sigma community output is
mostly emergency-threat IOC packs.

### Platforms, 2026 rules (a rule can list several)

windows 425 | email 312 | linux 260 | unknown 238 | aws 107 | macos 100 |
azure 69 | network_appliance 65 | gcp 54 | llm 40 | kubernetes 38 |
cross_platform 37 | databricks 37 | microsoft_365 15 | google_workspace 9 |
okta 7 | upwind 5 | asana/atlassian/box/cloudflare/crowdstrike/notion/
onelogin/onepassword/zendesk/zoom 3 each | auth0 1 | snowflake 1

### Month by month (top platforms)

| Month | Top platforms (count) |
|---|---|
| 2026-01 | azure 68, linux 45, windows 44, macos 44, email 42, network_appliance 18, gcp 16, kubernetes 10 |
| 2026-02 | email 38, kubernetes 37, aws 36, azure 35, linux 32, gcp 28, windows 26, microsoft_365 13, llm 9 |
| 2026-03 | email 52, databricks 37, windows 36, linux 30, macos 15, upwind 5 |
| 2026-04 | email 54, windows 43, linux 39, aws 39, cross_platform 31, kubernetes 12 |
| 2026-05 | windows 196, unknown 147, linux 82, email 26, macos 25, azure 21, llm 17, network_appliance 13 |
| 2026-06 | email 77, aws 34, windows 29, azure 21, network_appliance 21, linux 19, gcp 14, llm 14 |
| 2026-07 | windows 89, linux 78, email 52, gcp 32, macos 31, aws 24, network_appliance 19, kubernetes 12, llm 8 |
| 2026-08 (to 26th) | email 51, windows 32, linux 12, macos 6 |

### Data sources, recent rules (top 30)

email_message_metadata 312 | windows_security_event_log 306 |
elastic_defend 301 | sysmon 295 | siem_alert 226 | aws_cloudtrail 102 |
crowdstrike_fdr 91 | carbon_black 57 | gcp_audit 54 | azure_activity 52 |
kubernetes_audit 38 | databricks_audit 37 | auditd 36 | application_logs 32 |
network_traffic_logs 29 | sentinelone 26 | entra_id_signin 26 |
llm_service_logs 22 | entra_id_audit 22 | elastic_endgame 21 |
cisco_firewall 20 | anthropic_activity 17 | windows_powershell 15 |
m365_defender 12 | zeek 11 | osquery 10 | google_workspace_audit 9 |
linux_syslog 8 | m365_audit 8 | palo_alto_firewall 7 | okta_system_log 7

### ATT&CK, recent rules

Tactics: TA0002 execution 330 | TA0005 defense evasion 214 | TA0003
persistence 175 | TA0001 initial access 162 | TA0004 privilege escalation
160 | TA0006 credential access 144 | TA0011 C2 115 | TA0040 impact 83 |
TA0007 discovery 82 | TA0008 lateral movement 51 | TA0010 exfiltration 48 |
TA0009 collection 42 | TA0043 recon 15 | TA0042 resource dev 6

Techniques (top 20): T1219 166 | T1059 102 | T1098 94 | T1078 91 | T1562 79
| T1071 58 | T1068 57 | T1059.004 47 | T1552 47 | T1190 47 | T1078.004 47 |
T1548 40 | T1566 31 | T1059.001 26 | T1055 26 | T1562.001 25 | T1021 25 |
T1105 23 | T1611 23 | T1059.006 22

`mitre_groups` and `mitre_software` are empty for every 2026 rule in the
export; actor attribution lives in Splunk story names (Salt Typhoon 14,
Flax Typhoon 1, Sandworm 1, Lotus Blossom 4) rather than structured fields.

### Named stories and campaigns, 2026 (Splunk unless noted)

Linux Privilege Escalation 28 | Linux Post-Exploitation 20 | Linux
Persistence 20 | Windows Privilege Escalation 18 | Salt Typhoon 14 | Cisco
Isovalent 10 | Browser Hijacking 8 | RoguePlanet 7 | Suspicious AWS Bedrock
Claude Activities 7 | BlueHammer 7 | Cisco Catalyst SD-WAN 6 | RedSun 6 |
Suspicious MCP Activities 5 | BlankGrabber Stealer 5 | Cisco Secure Firewall
5 | VoidLink Cloud-Native Linux Malware 4 | VIP Keylogger 4 | Lotus Blossom
Chrysalis 4 | Reverse Network Proxy 4 | RMM Software 4 | Salat Stealer 3 |
Phantom Stealer 2 | PTC Windchill 2 | Windows BootKits 2 | Gh0st RAT 2 |
SesameOp, Brute Ratel C4, Tuoni, Sliver, KrbRelayUp, BlackSuit, Cactus,
Lumma, Meduza, RedLine, XML Runner Loader 1 each

Sigma `detection.emerging-threats` rules created in 2026, in order:
SolarWinds Web Help Desk (Feb); LiteLLM / TeamPCP (Mar 30); Axios npm x7
(Apr 1); RedSun x4 (Apr 17); EvilTokens PhaaS, Snipping Tool CVE-2026-33829,
CVE-2025-5054/4598 (Apr 28); RedTail miner, AF_ALG kernel crypto (Apr 30);
Authencesn Copy-Fail (May 9); TanStack x5 (May 12); Netlogon CVE-2026-41089
(Jun 2); wp2shell x3 (Jul 19); Certighost x3 (Jul 27-30).

### Keyword frequency in 2026 rule titles and descriptions

rmm 163 | token 137 | kubernetes 112 | container 91 | agent 87 | rust 84 |
signed 64 | entra 59 | edr 57 | llm 37 | ai 34 | cisco 34 | certificate 33 |
extension 32 | bedrock 32 | oauth 32 | browser 29 | tunnel 29 | ssh 20 |
npm 18 | backup 17 | nim 15 | teams 14 | exchange 13 | okta 13 | stealer 12 |
claude 12 | sharepoint 12 | openai 11 | github 11 | qr 10 | cron 9 |
docker 9 | device code 9 | ldap 8 | driver 8 | mcp 7 | kerberos 6 | saml 6 |
svg 5 | copilot 5 | clickfix 4 | adcs 4 | screenconnect 4 | cloudflared 4 |
salesforce 4 | help desk 4 | ngrok 2 | pypi 2 | citrix 1 | snowflake 1 |
esxi 1 | rclone 1 | mega 1 | deepfake 0 | vishing 0 | passkey 0

(`rust` and `nim` are inflated by substring matches such as "trust" and
"minimum"; treat as noise.)

### Email (Sublime), 2026 themes

312 rules. Keyword hits: attachment 91 | pdf 63 | html 42 | callback 25 |
invoice 20 | calendar 15 | bec 12 | qr 9 | svg 5 | open redirect 6. The
August 2026 batch is dominated by PDF/JavaScript attachments, ICS
calendar-invite lures (RFP, financial), URL-shortener chains to
`workers.dev`, RTL/zero-width obfuscation and "AI-generated invoice
template artifacts".

### LLM / AI rules, 2026 (55)

Panther: OpenAI admin/API-key/SCIM/IP-allowlist (Jan, Apr), Anthropic
admin API keys, MCP server create/delete, SSO, spend limits, artifact
sharing (May 12, 17 rules). Splunk: MCP filesystem/GitHub/Postgres/prompt
injection (Feb 17), AWS Bedrock Claude (Jul). Elastic: LLM-based triage
rules (Feb, Jul), Ollama exposure (Jan), OpenClaw agent execution (Feb),
GenAI CLI unsafe permission bypass (Jun), Bedrock agents/guardrails/
knowledge bases/API-key phantom users/AgentCore (Jun 4-Jul 27, 23 rules).

### Reproduction

Pull the corpus through the public API (`POST /api/v1/export` with
`{"format": "json"}`; see `/api/docs` for the body schema and current
rate limits), then:

```python
import json, collections
d = json.load(open("detections_export.json", encoding="utf-8"))
rec = [x for x in d if (x.get("rule_created_date") or "") >= "2026-01-01"]
print(len(d), len(rec))
print(collections.Counter(x["source"] for x in rec).most_common())
plat = collections.Counter(p for x in rec for p in (x.get("platforms") or ["unknown"]))
print(plat.most_common(40))
```
