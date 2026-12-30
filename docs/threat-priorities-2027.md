# Threat-Informed Detection Priorities 2027

Research date: 2026-12-30. This edition replaces "Threat-Informed Detection
Priorities: Late 2026 and 2027" (research date 2026-08-27, corpus refresh
2026-09-15). Items carried over from that edition keep their August 2026
evidence and dates; new and re-ranked items carry the September to December
2026 evidence from the [2027 Research Review](2027-research-review.md).

Type: strategy and roadmap input for a detection engineering program, not a
rule pack. Scope: what a SIEM and EDR detection team should spend
rule-writing effort on in calendar 2027, ranked, with the evidence behind
each item. Every external claim is dated and linked and carries a label:
**OBSERVED** (incident or measured data cited), **PREDICTED** (forecast),
**VENDOR-CLAIM**, **PRACTITIONER-OPINION**, or **STANDARD**. Items the
research could not verify are marked UNVERIFIED.

This document is the worked example behind
[UC-35 Threat-Informed Detection Backlog](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md):
the method is repeatable, the ranking is a snapshot. It is placed on the
[2027 maturity model](../maturity-model/README.md): each item names the DEBMM
tier where it is answered and the use cases and correlation tiers that
respond to it. Elastic is the reference SIEM in examples ("for example, in
Elastic ..."); the EDR is generic.

Inputs:

1. Six research tracks run 2026-12-30 (threat landscape, vendors,
   practitioner voices, detection content, standards, architecture),
   summarized in the [2027 Research Review](2027-research-review.md).
2. A public detection corpus snapshot from Michael Haag's
   [Security Detections MCP](https://detect.michaelhaag.org/) index, last
   sync 2026-12-30: 10,566 detections (Sigma 3,313; Elastic 2,388; Splunk
   ESCU 2,314; Sublime 1,534; KQL 605; CrowdStrike CQL 332; Jamf Protect 80).
   The index does not expose rule creation dates, so "new in late 2026" is
   inferred from rule content and the source posts.
3. The August 2026 export from [Detection Explorer](https://detectionexplorer.io/)
   (14,964 rules, 12 sources), retained as dated evidence in Appendix A.
   The December pass could not read detectionexplorer.io (the pages are
   client-rendered and returned only a title to the research tooling), so
   the Appendix A numbers were not refreshed.

Verdict labels used in "What to build": **A** = alert (pages an analyst or
drives a pre-authorized response), **BB** = building block (feeds
correlation or risk, never pages alone), **D** = dashboard or hunt (too slow
or too broad to alert on; be honest and label it). The model is described in
[Alert Correlation Patterns](../concepts/alert-correlation-patterns.md).
Every threshold in this document is a starting hypothesis to validate
locally, not a tuned value.

---

## 0. The short answer

Fifteen priorities, ranked. Rank is a blend of four scores (section 5):
incident evidence in the last 12 months, vendor telemetry and content
investment, public-coverage gap, and 2027 trajectory. Ties are broken by
coverage gap, then by stated judgement.

| # | Priority | Domain | Change since Aug 2026 | Public coverage (Dec 2026) |
|---|---|---|---|---|
| 1 | Agentic operators at machine tempo | All, alert plane | new (split from old #2) | new rule family in Elastic and Splunk; no validation set |
| 2 | Exploitation before patch: the exposure window | Internet-facing apps | new; absorbs old #13 | per-CVE packs fast; generic post-exploit thin |
| 3 | Identity takeover: infostealer-to-login, AiTM, device code, help desk | Identity / SaaS | was #1; absorbs old #6 | primitives good; composites thin |
| 4 | AI supply chain and agent configuration abuse | Dev / AI runtime | new; absorbs old #3 | GenAI endpoint cluster in Elastic; Sigma thin |
| 5 | Cloud control plane and non-human identities | Cloud | was part of #11 | singles exist; NHI composites thin |
| 6 | SaaS-to-SaaS OAuth and data-platform theft | SaaS | was #4 | greenfield |
| 7 | Edge devices: exploitation and living in the device | Network | was #5 | vendor-specific islands |
| 8 | LLMjacking and AI key theft | AI runtime / cloud | new (split from old #2) | dense on Bedrock and provider audit |
| 9 | Attacks on the defender AI stack | SOC agents / MCP | new | thin; keyword rules only |
| 10 | EDR killers, BYOVD and defense impairment | Endpoint | was #9 | weakest tactic in corpus |
| 11 | Kubernetes runtime | Containers | was part of #11 | audit primitives good |
| 12 | RMM and tunneling tools as the payload | Endpoint / network | was #7 | IOC-saturated, sequence-thin |
| 13 | Hypervisor and backup infrastructure | Infrastructure | was #10 | greenfield |
| 14 | ClickFix, the browser, and infostealer endpoints (incl. macOS) | Endpoint / browser | merges old #8 and #14 | partial, Windows-centric |
| 15 | Active Directory, AD CS and Kerberos | Identity / Windows | was #12 | good, keep current |

Moved out of the ranked list: OT and the IT-to-OT boundary (old #15) is on
the watch list (section 6) because most SIEM teams cannot act on it without
OT-zone telemetry; the boundary detections it named still apply.

Three structural shifts sit under every item:

- **Machine tempo, not new techniques.** Agentic operators run ordinary
  post-exploitation at machine cadence. Elastic recorded more than 15,000
  endpoint behavior alerts from four suspected agentic sessions on eight
  hosts, with peaks of 33 alerts per minute on one host; per-operation
  blocking did not stop the sessions (OBSERVED, 2026-12-11,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
  The rules mostly fire. What fails is correlation, triage, and containment
  speed.
- **Discovery outruns remediation.** Mandiant estimated mean time-to-exploit
  at about -7 days, with exploits the top initial access vector at 32%
  (OBSERVED, vendor telemetry, 2026-03-24,
  [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)).
  GTIG saw working exploits within a day of disclosure and an agent that
  diffs patches and exploits them with no human in the loop (OBSERVED,
  2026-11-16,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
  Per-CVE signatures arrive after exploitation.
- **Attackers log in, and the AI stack is a way in.** Elastic's first
  quarterly threat report saw stolen logins used in about eight minutes in
  some cases and attackers operating through trusted AI apps and signed
  software rather than malware (OBSERVED, vendor report, 2026-11-04,
  [Elastic threats, etc](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust)).
  Agent configuration files, AI API keys, and evaluation sandboxes are now
  targeted (OBSERVED, 2026-09,
  [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)).

Two guards against over-reading the AI framing:

- **Autonomy is not severity.** Anthropic's September report: "autonomy and
  severity are separate"; humans still pick targets and monetize (OBSERVED,
  vendor-reported, 2026-09, link above). Do not score an item higher only
  because AI is involved.
- **The stealth window may close.** GTIG says current frameworks "trade
  stealth for speed" and expects stealth to improve (PREDICTED, 2026-11-16,
  link above). Tempo detections are a current advantage; behavior chains and
  false-negative triage stay primary.

---

## 1. The top 15 in detail

Each entry: what it is, why now (evidence), what is predicted, the logs to
own, what to build, existing public coverage, and where the repository
responds (DEBMM tier, use cases, correlation tiers). Correlation rule IDs
(CORR-xx) refer to the
[correlation rule catalog](../correlation-rules/correlation-rule-catalog.md);
Tier 7 rules live in
[tier7-agentic-tempo](../correlation-rules/tier7-agentic-tempo/) and Tier 8
rules in [tier8-agent-plane](../correlation-rules/tier8-agent-plane/).

### 1. Agentic operators at machine tempo

**What.** Attacker-operated agentic offensive frameworks (ARTEX,
CyberStrikeAI, CAIRN, PentAGI, HexStrike AI, custom multi-agent swarms) that
run reconnaissance, exploitation, credential access, and lateral movement
as loops, at machine cadence, with humans approving at a few decision
points. The techniques are ordinary; the tempo, volume, and persistence are
not. See [Agentic Offense for Detection Engineers](../concepts/agentic-offense-for-detection-engineers.md).

**Why now (observed).**
- Elastic's endpoint study of four suspected agentic sessions: more than
  15,000 behavior alerts over 30 days on IIS, PHP, SQL Server, and container
  hosts; peak 33 alerts per minute; 1,092 of 1,992 peak-hour alerts carried
  a numbered "intent ID" (for example `i39350_secrets`) in scratch
  directories, task names, and script names; echo banners as output
  delimiters; SAM hive saves, LSASS via comsvcs.dll, DCSync-style
  replication. One host logged more than 5,000 denied alerts and stayed
  active for 11 hours: the frameworks route around blocks. Early rule
  versions false-positived on employee IDs, package-manager temp suffixes,
  and benign AI assistants (OBSERVED, 2026-12-11,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)).
- A CyberStrikeAI operator in AWS: eight identities across four accounts
  over 16 days; 56 `DescribeInstanceAttribute` calls in 141 ms; all 78
  alerts medium or low; only source-IP correlation tied them together; a
  14-day gap and return defeated fixed correlation windows (OBSERVED, AI
  role inferred, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
- Elastic's study of five frameworks: activity bursts of 2-25 seconds, no
  code-enforced authorization by default, human approval off by default in
  three, and route changes when blocked (proxies, User-Agents, Tor
  fallback); Elastic relays that GTIG and Mandiant saw ARTEX, Cairn,
  HexStrike, and PentAGI in incident response and that Microsoft attributed
  ARTEX use to Storm-0940 (VENDOR-CLAIM, primaries not fetched, 2026-11-13,
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
- GTIG directly observed CAIRN and PentAGI in the wild (OBSERVED,
  2026-11-16, link above). Its September tracker had said it had not yet
  seen fully autonomous pipelines against targets; the November post
  supersedes that (OBSERVED, 2026-09-08,
  [Help Net Security](https://www.helpnetsecurity.com/2026/09/08/ai-agents-cyberattacks-automation-google-research/)).
- Anthropic disrupted actors using autonomous loops that ran parallel
  recon, exploitation, and theft "for hours or days", including automated
  exploit foundries against security appliances (OBSERVED, vendor-reported,
  2026-09,
  [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)).
- The earlier GTG-1002 disclosure (AI estimated at 80-90% of operational
  steps, MITRE campaign C0062) remains vendor-reported without IOCs and
  disputed by some researchers (OBSERVED, disputed, 2025-11,
  [Anthropic](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf),
  [MITRE C0062](https://attack.mitre.org/campaigns/C0062/),
  [BleepingComputer](https://www.bleepingcomputer.com/news/security/anthropic-claims-of-claude-ai-automated-cyberattacks-met-with-doubt/)).
- Speed context: average eCrime breakout 29 minutes, fastest 27 seconds
  (VENDOR-CLAIM, 2026-02-24,
  [CrowdStrike](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report));
  access-broker-to-ransomware handoff reportedly 22 seconds (OBSERVED,
  2026-03-24, M-Trends link above).

**Predicted.** Frameworks gain stealth (GTIG, 2026-11-16). Mythos-class
capability reproduced in open-weight models within 6-12 months (PREDICTED,
CSA whitepaper, self-declared AI-generated and not formally reviewed,
2026-06-04,
[CSA](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_whitepaper_AI_Vulnpocalypse_Defense_Crisis_20260604-csa-styled.pdf)).

**Logs to own.** The alert index itself as a data source, including alerts
already closed by a triage agent; endpoint behavior alerts with process
ancestry and command lines; web access logs with User-Agent and URL; cloud
audit logs (for example CloudTrail) with at least 30 days of searchable
retention; IdP sign-in logs. Behavior alerts outnumbered file and shellcode
alerts about 50:1 in the Elastic study, so the alert index is the primary
telemetry for this item.

**What to build.**
- Per-host burst: at least N distinct rules in M minutes on one host (BB),
  escalating to A when the burst includes credential access (SAM, LSASS,
  DCSync technique IDs).
- Intent-ID and banner recurrence: numbered `i<digits>_<name>` tokens
  across file paths, task names, and script names, or echo-banner
  delimiters, plus at least three distinct rules on the entity (BB; anchor
  the regex to avoid matching employee IDs and package-manager temp
  suffixes, the documented FP traps).
- Cloud API micro-burst per principal: for example, more than 20 instances'
  user data read by one principal in 10 minutes, or at least three non-role
  identities calling `GetCallerIdentity` from one IP or ASN in 10 minutes
  (Elastic published both as ES|QL starting points) (BB to A).
- Dormant return: a source IP, ASN, or identity set that was in an alert
  returns after a long gap, over an adaptive window rather than a fixed
  7-day one (A).
- Framework fingerprints (User-Agents, probe markers, artifact names) as BB
  with a documented expiry date; fingerprints vanish with the next release,
  so behavior rules stay primary (Elastic, 2026-11-13).
- High-fidelity correlations drive pre-authorized containment (host
  isolation, key deactivation, session revocation); IP blocks alone do not
  revoke stolen tokens (Elastic, 2026-11-13). Low and medium alerts feed
  correlation.

**Existing public coverage.** A new "Agentic Offensive Frameworks" family
exists in the corpus: Elastic framework User-Agent, probe-marker, host
artifact, and "framework source IP observed in another detection alert"
rules; Splunk ESCU intent-identifier command line and section-banner echo
anomalies (OBSERVED, corpus snapshot 2026-12-30). No public ground-truth
set with measured FP and FN rates exists for agentic framework traffic.

**Repository response.** DEBMM Tier 3 (Advanced TTP Coverage). Correlation
Tier 7 (host burst, intent-ID recurrence, cloud API burst, multi-identity
from one source, short-lived service-account churn, dormant return);
CORR-1B, CORR-1C, CORR-2G, CORR-3B (30-day accumulation), CORR-4B.
[UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
reconstructs the session;
[UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
gates the response;
[UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)
must not tune a burst away as noise.

### 2. Exploitation before patch: the exposure window

**What.** AI-accelerated vulnerability discovery and exploit development
against internet-facing applications and services: patch diffing within
hours, exploits before or within a day of the advisory, and the Cl0p-style
mass exploitation of one widely deployed application for extortion-only
theft. Edge appliances are item 7.

**Why now (observed).**
- Mean time-to-exploit about -7 days; exploits 32% of initial access
  (OBSERVED, 2026-03-24, M-Trends link above). Verizon DBIR 2026 put
  vulnerability exploitation ahead of credential theft as the top breach
  vector for the first time (31%) (OBSERVED, 2026-05,
  [SecurityWeek on DBIR 2026](https://www.securityweek.com/verizon-dbir-2026-vulnerability-exploitation-overtakes-credential-theft-as-top-breach-vector/)).
- GTIG: an `exploit_agent` on an exposed staging server continuously diffs
  pre- and post-patch code of popular web applications, drafts and runs
  exploits, installs webshells, and removes rival webshells; PaperCut
  chained RCE had working exploits within a day; PHP patched code and a PoC
  video were public before the official patch (2026-10-21), followed by
  hundreds of non-functional LLM-generated PoCs; zero-day exploitation rose
  from about 8 per month in 2025 to about 11 per month in 2026 through
  August, with 22 in August 2026 (OBSERVED, 2026-11-16, GTIG link above).
- GTIG attributed a zero-day 2FA-bypass exploit to AI development for the
  first time (OBSERVED, AI involvement inferred from artifacts, 2026-05-11,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access)).
- Frontier-model discovery at scale: more than 10,000 high or critical
  findings reported by the Project Glasswing coalition (VENDOR-CLAIM,
  2026-05,
  [Anthropic](https://www.anthropic.com/research/glasswing-initial-update));
  only about 6% of disclosed vulnerabilities patched at the time of one
  snapshot (VENDOR-CLAIM, relayed by the CSA whitepaper above, 2026-06-04).
- The Cl0p model recurs every 6-12 months (MOVEit, GoAnywhere, Cleo, Oracle
  EBS); encryption-based incidents fell from 92% to 78% of Unit 42 cases as
  actors move to theft (OBSERVED, 2026-02,
  [Cl0p profile](https://www.threatintelreport.com/2026/02/20/threat_actor_profiles/threat-actor-profile-cl0p-cl0p-extortion-led-mass-compromise/),
  [Unit 42 GIRR 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/)).

**Is it a vulnpocalypse?** Anton Chuvakin's working test requires a step
increase in all four of vulnerability volume, exploit-development speed,
exploitation volume, and resulting damage (PRACTITIONER-OPINION, 2026-05,
[Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/)).
Evidence for volume and exploit speed is strong; exploitation volume is
rising (GTIG zero-day counts); broad damage is mostly PREDICTED, and one
counterpoint argues the surge may be more manageable than feared
(PRACTITIONER-OPINION,
[Dark Reading](https://darkreading.com/application-security/ai-vulnerability-surge-manageable-than-first-feared)).
No individual is credited here with coining the term.

**Predicted.** Similar discovery capability broadly available in 6-12
months (PREDICTED, Anthropic's Logan Graham via Veracode, 2026-04-30,
[Veracode](https://www.veracode.com/blog/vulnpocalypse-ai-driven-security-reckoning)).
Sophos recommends measuring perimeter patch time in hours and treating
compromised edge infrastructure as a realistic IR scenario
(PRACTITIONER-OPINION, 2026,
[Sophos](https://www.sophos.com/en-us/blog/vulnerability-flood-is-here)).

**Logs to own.** An exposure and KEV feed joined to an asset and software
inventory (deterministic; the model never does the join); web server, WAF,
and reverse-proxy access logs; application audit logs; endpoint process
telemetry on application hosts; egress from the application tier.

**What to build.**
- App-agnostic post-exploitation on exposed hosts: web server or
  application process spawning a shell or interpreter; new file in a web
  root with an executable extension followed by an HTTP request to it; SSRF
  to the instance metadata service from the web process; large outbound
  transfer from the application host to a new destination (A).
- Exploit-to-post-exploit chain on the same asset: WAF, edge, or web exploit
  alert followed by web-server child process, credential access, or webshell
  write, joined to the exposure lookup (A).
- Exposure-scoped compensating rule for an unpatchable or not-yet-patched
  product, drafted within hours, shipped in audit mode first, then promoted
  (A after validation).
- Per-CVE IOC packs only inside a 30-day emergency window (BB); verify any
  public PoC before it drives content, because most LLM-generated PoCs after
  the PHP disclosure did not work (GTIG, 2026-11-16).

**Existing public coverage.** Per-CVE rules appear within days. Generic
web-tier post-exploitation is under-written, and no public rule detects
exploit-generation or mass-scan tempo generically apart from an Elastic
ES|QL hunt (three or more client families and 20 or more requests per
minute from one IP) (OBSERVED, corpus snapshot 2026-12-30).

**Repository response.** DEBMM Tier 3.
[UC-37 Exposure-Window Compensating Detection](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md)
owns the hours-scale lane; [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md)
hands off to it out of cycle on KEV and exposure hits;
[UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)
validates. Correlation: CORR-5O (internet-facing asset exploit to
post-exploit chain), CORR-2F (initial access to execution).

### 3. Identity takeover: infostealer-to-login, AiTM, device code, and help desk

**What.** Session and credential theft that turns into a login: infostealer
logs replayed within minutes; adversary-in-the-middle phishing kits
(Tycoon 2FA, EvilTokens, Sneaky2FA); OAuth device authorization grant
phishing; ROPC and legacy-auth clients; consent phishing; refresh-token and
cookie replay; and the phone-based variant, vishing and help-desk resets of
MFA and devices, increasingly with voice cloning. Target platforms: Entra ID
and M365, Okta, Google Workspace.

**Why now (observed).**
- Infostealer-to-login averaged about eight minutes in some cases; AiTM and
  legacy-auth gaps defeat MFA (OBSERVED, 2026-11-04, Elastic threats, etc
  link above).
- One actor collected more than 2,100 Azure AD token sets across 40 or more
  tenants in about 34 hours with AI-assisted scanning and exploitation
  (OBSERVED, vendor-reported, 2026-09, Anthropic link above).
- Device-code phishing pages up 37.5x by 2026-04-04 after the EvilTokens
  launch (Push Security); one AiTM campaign compromised 35,000 users across
  13,000 organisations in three days in April 2026 (Microsoft); Tycoon 2FA
  operators re-emerged after the March 2026 takedown with a device-code flow
  (OBSERVED, 2026-03 to 2026-04,
  [Push Security](https://pushsecurity.com/blog/device-code-phishing),
  [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/),
  [eSentire](https://www.esentire.com/blog/tycoon-2fa-operators-adopt-oauth-device-code-phishing)).
- Malware-free intrusions 82% of detections (VENDOR-CLAIM, 2026-02-24,
  CrowdStrike link above); identity material in about 90% of IR cases
  (OBSERVED, 2026-02, Unit 42 link above).
- Voice phishing is the second most common initial access vector in
  M-Trends 2026 (OBSERVED, 2026-03-24; the August research recorded 11% and
  the December research 17%, so check the primary before quoting a figure).
  All three ShinyHunters 2026 vectors started with a phone call (OBSERVED,
  2026, Push Security link above).

**Predicted.** AI-scaled social engineering and voice cloning of executives
and IT staff accelerate (PREDICTED, 2025-11,
[Google Forecast 2026](https://cloud.google.com/blog/topics/threat-intelligence/cybersecurity-forecast-2026/)).

**Logs to own.** IdP sign-in logs, interactive and non-interactive, with
authentication protocol (device code, ROPC), client app, and risk fields;
IdP audit (consent grants, app registration, redirect URI changes,
federation settings, MFA method lifecycle); M365 unified audit (inbox
rules, MFA email deletion); Okta System Log; Google Workspace login and
OAuth token events; help-desk ticketing audit (who reset which factor);
endpoint telemetry for browser-profile access (item 14).

**What to build.**
- Device-code grant by an unusual user from an unusual ASN or non-compliant
  device (BB), then device-code grant followed by inbox rule, MFA method
  registration, or OAuth consent within one hour (A).
- AiTM chain: Office-app sign-in followed by an interactive session from a
  different ASN within minutes (A; Elastic published the Tycoon 2FA pattern,
  [Elastic Labs](https://www.elastic.co/security-labs/tycoon-2fa-aitm-detection-engineering)).
- Help-desk composite: MFA factor reset by help desk, then new device
  enrolment, then device-code or unusual-ASN sign-in within two hours (A).
- Infostealer-to-login: browser credential store read by an unsigned or
  newly seen binary on a host (endpoint BB), then a sign-in for a user of
  that host from a new ASN within the hour (A).
- Consent phishing: first-seen multi-tenant app granted mail or file scopes
  by a non-admin (A).

**Existing public coverage.** Elastic shipped a dense M365 identity set
May-Jul 2026; Sigma and other corpora have singles. ATT&CK T1566.004
(Spearphishing Voice) had zero rules in the August 2026 export. The gap is
composites, Okta and Google parity, and help-desk telemetry, not
primitives.

**Repository response.** DEBMM Tier 2.
[UC-33 Identity and Non-Human Identity Resolution](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)
provides the canonical identity every composite needs;
[UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) triages
with the [entity behavior profile](../concepts/entity-behavior-profile.md).
Correlation: CORR-2B (identity to endpoint, absorbs the VPN chain), CORR-5B
(credential attack to session), CORR-6D (dormant account), CORR-1A.

### 4. AI supply chain and agent configuration abuse

**What.** Developer and CI supply chain attacks, now with an AI dimension:
self-propagating npm and PyPI worms; GitHub Actions hijack and OIDC token
theft; poisoned IDE extensions, agent skills, and MCP servers; and agent
configuration and instruction files (`.claude/settings.json`, MCP client
configs, `AGENTS.md`, `CLAUDE.md`, skill directories) treated as executable
code by attackers. Malware that drives locally installed AI coding CLIs is
the new primitive.

**Why now (observed).**
- s1ngularity / Nx: malicious package versions ran a postinstall script
  that invoked locally installed AI coding CLIs with permission-bypass
  flags and a prompt to hunt secrets, exfiltrating to public repositories
  (OBSERVED, 2025-08-26 to 2025-09-01,
  [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package),
  [Socket](https://socket.dev/blog/nx-packages-compromised)).
- A DPRK-nexus actor modified `.claude/settings.json` so a backdoor
  downloads when the coding agent starts (OBSERVED, 2026-11-16, GTIG link
  above).
- TeamPCP, January-June 2026: Trivy, LiteLLM PyPI, Bitwarden CLI, TanStack
  (42 packages via three chained GitHub Actions flaws with valid SLSA L3
  provenance); Shai-Hulud open-sourced in May 2026 with variants within days
  (OBSERVED, 2026-03 to 2026-06,
  [Wiz H1 2026](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026),
  [StepSecurity](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)).
- OpenClaw: 12% of the ClawHub skill registry malicious in one audit
  (OBSERVED, 2026-01 to 2026-02,
  [IBM X-Force](https://www.ibm.com/think/x-force/what-openclaw-reveals-about-agentic-ai-security-risks)).
- MCP: tool poisoning, rug-pull redefinition, and tool-name collision are
  documented, with CVE-2025-6514 (mcp-remote) and CVE-2025-49596 (MCP
  Inspector) (OBSERVED research, 2025-09-19,
  [Elastic](https://www.elastic.co/security-labs/threat-command/mcp-tools-attack-defense-recommendations));
  some MCP clients were highly susceptible to cross-tool poisoning (OBSERVED
  research, 2026-03, [arXiv 2603.21642](https://arxiv.org/html/2603.21642)).
  Confirmed field incidents remain few.

**Predicted.** Willison predicts a "challenger disaster" for coding agents
(PRACTITIONER-OPINION, 2025-06-16, restated 2026,
[blog](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)).

**Logs to own.** Endpoint process and file events with the parent chain on
developer workstations and CI runners, including file-modification events
on agent configuration and instruction files; GitHub audit log (token
creation, workflow changes, branch-protection removal, OIDC issuance);
package-registry allow-lists; egress DNS and proxy from build agents; agent
hook or session logs where deployed (for example, Elastic's Cursor hooks
pattern,
[Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)).

**What to build.**
- Agent configuration or instruction file modified by a process that is not
  the agent or an editor, followed by the agent starting and new egress (A).
- AI coding CLI started with permission-bypass flags from a non-interactive
  parent (package-manager lifecycle script, scheduled task, script
  interpreter) and touching secret files (A).
- Package runtime or install binary reading SSH, registry, SCM, or AI
  credential files, then an IMDS request or egress within 60 seconds (A;
  Elastic ships a version citing the malicious LiteLLM releases).
- Instruction files written to download paths by a browser or archive tool
  (BB).
- Workflow file modified plus branch protection weakened plus new token in
  one session (A); developer credential sweep, one process reading three or
  more credential files within a minute (BB); IDE extension or skill
  installed from a non-marketplace source (BB).

**Existing public coverage.** Elastic carries a mature cross-platform
GenAI endpoint cluster: AI CLI with unsafe permission bypass, GenAI process
accessing sensitive files, unusual process modifying GenAI config (MCP
server injection), instruction-file poisoning in Downloads, and escalation
of any endpoint alert whose process or parent is a GenAI utility. Sigma has
an `npx skills` install rule and per-campaign IOC packs; behavior-based
supply-chain content has moved from campaign IOCs to secret-read-then-IMDS
sequences (OBSERVED, corpus snapshot 2026-12-30).

**Repository response.** DEBMM Tier 1 for telemetry, Tier 3 for coverage.
[UC-25 AI Agent, MCP, and Coding-Agent Activity Detection](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md);
correlation Tier 8 (agent config change followed by execution or egress; AI
CLI with permission bypass from a non-interactive parent with secret
access); [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md)
for AI-authorship provenance of the team's own content;
[Prerequisite 06 Agent Infrastructure](../prerequisites/06-agent-infrastructure.md)
for the sanctioned agent and MCP inventory.

### 5. Cloud control plane and non-human identities

**What.** Abuse of cloud APIs through stolen keys, instance-role
credentials, and service accounts: enumeration at machine speed, keys
created on existing principals, short-lived "burn and rotate" service
accounts, org-policy manipulation, and lateral movement across accounts.

**Why now (observed).**
- CyberStrikeAI in AWS: five IAM users and three EC2 roles across four
  accounts; three `GetCallerIdentity` calls in the same second across three
  accounts; SSM `SendCommand` 29 seconds after a SecureString read; six
  detection rules each caught only part of it (OBSERVED, AI role inferred,
  2026-11-13, Elastic links in item 1).
- GTIG recommends hunting short-lived service accounts used in "burn and
  rotate" operations (OBSERVED and recommendation, 2026-11-16, GTIG link
  above).
- Wiz H1 2026: JINX-0163 targets service accounts and IAM roles; incidents
  up 60% vs H2 2025; near-zero-FP signals published (user-agent OS mismatch
  for stolen instance credentials, `CreateAccessKey` by a principal other
  than the owner, Azure VM Run Command for node escape, GCP `SetOrgPolicy`
  on `allowedPolicyMemberDomains` followed by `SetIamPolicy`) (OBSERVED,
  2026, Wiz link above).
- 60% of AWS IAM users have keys older than a year (OBSERVED survey, 2025,
  [Datadog](https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/)).
- Revocation gaps matter for response: Entra tokens can live 60-90 minutes
  without continuous access evaluation; AWS role-session revocation does
  not affect IAM long-term keys (VENDOR-CLAIM, 2026-11-13, Elastic
  frameworks link in item 1).

**Logs to own.** CloudTrail (management and selected data events), Azure
Activity and Entra audit, GCP Admin Activity and Data Access, secrets
manager access, IMDS access from endpoint telemetry. Retention long enough
for 30-day accumulation; cost-driven retention cuts break exactly the
long-lookback correlation this item needs.

**What to build.** The four Wiz signals above (A); access key created on a
principal that already has one (A); key age plus first use from a new ASN
(BB); service-account create-use-delete churn within hours (BB); several
identities calling identity-discovery APIs from one source (BB); remote
command execution shortly after a secret read by the same principal (A).

**Existing public coverage.** Cloud singles are good across Elastic and
other corpora; non-human identity composites and cross-account sequences
are thin.

**Repository response.** DEBMM Tier 2-3. Correlation: CORR-1F (cloud
resource, extended to account), CORR-1H (rewritten as non-human identity
correlation), CORR-2I (cloud persistence chain, absorbs IAM abuse and
storage exfiltration), CORR-6D; Tier 7 multi-identity and short-lived
service-account churn rules. [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)
supplies `identity_class`; never exclude service accounts by name pattern.
[UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
covers key deactivation as a reversible action.

### 6. SaaS-to-SaaS OAuth and data-platform theft

**What.** Compromise of an integration vendor yields OAuth refresh tokens
for hundreds of downstream CRM, support, and data-platform tenants; bulk
API export; extortion without encryption. Adjacent: data-warehouse and ERP
session theft.

**Why now (observed).**
- ShinyHunters and Scattered LAPSUS$ Hunters: 1,000-plus organisations
  claimed; Gainsight-linked tokens reached 200-285 Salesforce instances
  (2025-11); further integration-vendor compromises in 2026 (OBSERVED,
  2025-11 to 2026-07,
  [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/07/13/defending-saas-based-applications-against-shinyhunters-oauth-abuse/),
  [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-shinyhunters-oauth-saas-abuse-20260716-csa/),
  [CSO Online](https://www.csoonline.com/article/4094506/oauth-token-compromise-hits-salesforce-ecosystem-again-gainsight-impacted.html)).
- A ShinyHunters-affiliated actor used AI to scan 1.8 million mobile app
  packages for secrets (OBSERVED, vendor-reported, 2026-09, Anthropic link
  above).
- Browser extensions harvested ERP session cookies every 60 seconds and
  replayed them (OBSERVED, 2026,
  [Reco](https://www.reco.ai/blog/malicious-extensions-that-lock-you-out-while-they-steal-your-session)).

**Logs to own.** CRM event monitoring (login, API, bulk API, report export,
connected-app consent, refresh-token issuance); data-warehouse login,
access, and query history; data-platform audit; IdP OAuth grant events.

**What to build.** Connected app consented by a non-admin, then bulk export
above baseline within 24 hours (A); refresh token used from a new ASN or
from a changed integration IP range (BB); API volume per connected app
against a 30-day baseline (BB); same session ID from two client
fingerprints (A); data-warehouse login without SSO from a new ASN followed
by an external-stage copy (A).

**Existing public coverage.** Four Salesforce and one Snowflake rule in the
August 2026 export; ATT&CK T1213.004 and T1213.005 were corpus gaps.
Greenfield.

**Repository response.** DEBMM Tier 2. CORR-1A (user, absorbs email alias),
CORR-2E (staging and exfiltration);
[UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) for
integration identities;
[UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)
for onboarding the SaaS sources.

### 7. Edge devices: exploitation and living in the device

**What.** N-day and zero-day exploitation of firewalls, VPNs, ADCs, MDM and
remote-support servers, followed by persistence on the device (local admin
creation, config export, tunnel interfaces, log clearing, guest shell).

**Why now (observed).**
- Exploitation the top initial access vector in DBIR 2026 and M-Trends 2026
  (OBSERVED, links in item 2). 2026 cases included FortiClient EMS exploited
  before the advisory, NetScaler exploited within 24 hours of a patch, and
  Cisco ASA/FTD in KEV (OBSERVED, 2026-03 to 2026-07,
  [watchTowr](https://watchtowr.com/resources/fortinet-forticlient-ems-zero-day-cve-2026-35616-active-exploitation-underway/),
  [VulnCheck](https://www.vulncheck.com/blog/network-edge-device-report-2026)).
- Automated exploit foundries against security appliances, with more than
  12 possible zero-days in one month (OBSERVED, vendor-reported, 2026-09,
  Anthropic link above). Team Cymru counted 21 IPs running CyberStrikeAI
  against Fortinet edge devices in early 2026 (OBSERVED, relayed by
  Elastic, 2026-11-13, Elastic CyberStrikeAI link in item 1). Forum claims
  that HexStrike AI cut NetScaler exploitation to under 10 minutes are
  unverified (VENDOR-CLAIM, 2025-09-03,
  [Check Point](https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/)).
- GreyNoise reported 212 exploitation attempts per second against edge
  devices in H2 2025 and 52% of RCE attempts from IPs with no reputation
  history (VENDOR-CLAIM, relayed secondhand by the CSA whitepaper, not
  verified against the primary).
- 42.5% of exploited vulnerabilities are on end-of-life devices; only 23.7%
  of exploited edge vulnerabilities appear in KEV (OBSERVED, 2026, VulnCheck
  link above).

**Predicted.** China prioritises edge devices and zero-days (PREDICTED,
Google Forecast 2026 link above).

**Logs to own.** Appliance syslog and audit at full verbosity (admin login,
account creation, config change and export, CLI and shell, VPN session),
firewall and NetFlow for device-originated egress, and the vendor
integrations (for example, Elastic's FortiGate, Cisco, Citrix, and Palo Alto
integrations).

**What to build.** Vendor-neutral post-exploitation behavior: first-seen
admin login source, admin account created from a non-management network,
config download, SSO login followed by admin creation, permissive policy
created, tunnel or loopback interface added, log clearing sequence, device
initiating outbound to a new destination (A or BB per device class).
Reputation-based scan blocking is weak alone given unreputed sources; the
value is the exploit-to-post-exploit pivot.

**Existing public coverage.** 85 `network_appliance` rules in the August
2026 export, each vendor-specific and mostly CVE signatures.

**Repository response.** DEBMM Tier 3.
[UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md)
for compensating rules on unpatchable devices; CORR-5O;
[UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)
for appliance parsers.

### 8. LLMjacking and AI key theft

**What.** Theft and abuse of AI API keys, model-service credentials, and
self-hosted model servers for fraud, resale, or offensive infrastructure;
attacks on AI gateways and evaluation sandboxes to harvest keys.

**Why now (observed).**
- LLMjacking single-day fraud above $100,000, worst case $1M; a LiteLLM
  sandbox escape (CVE-2026-40217); GTIG recommends vaulting and rotating LLM
  keys and alerting on billing and GPU anomalies (OBSERVED, 2026-11-16, GTIG
  link above).
- One financially motivated actor attacked about 30 AI vendors in about
  four days through evaluation sandboxes to steal API keys; Anthropic's
  takeaway is that AI API keys are production credentials (OBSERVED,
  vendor-reported, 2026-09, Anthropic link above).
- A hijacked Ollama server was used to build an offensive tool (OBSERVED,
  2026-06,
  [Sysdig](https://webflow.sysdig.com/blog/security-briefing-june-2026)).
  An Ollama vulnerability reportedly exposed more than 300,000 servers
  (UNVERIFIED, secondary via the CSA whitepaper).
- Telemetry limits: Anthropic audit logs cover admin and account activity
  but not prompt content; Bedrock is the most complete (invocation logs,
  guardrail verdicts, AgentCore runtime, CloudTrail) (VENDOR-CLAIM,
  2026-11-23,
  [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)).

**Logs to own.** AI provider organization audit logs; cloud model-service
invocation logs and CloudTrail; AI gateway logs (one wide event per model
call: user, app, model, tokens, policy verdict) (VENDOR and
PRACTITIONER-OPINION, 2026,
[Splunk on LLM gateways](https://www.splunk.com/en_us/blog/artificial-intelligence/splunking-llm-gateways.html));
billing and usage exports; secrets-manager access; endpoint file-read events
on developer AI credential files. Elastic maps model telemetry to ECS
`gen_ai` fields (STANDARD and VENDOR-CLAIM, 2024-05-06,
[Elastic](https://www.elastic.co/security-labs/elastic-advances-llm-security)).

**What to build.**
- AI credential read from a developer secret file or vault, followed by
  model usage for that key from a new ASN or at anomalous volume (A).
- Model invocation by a principal that has never invoked, from an unusual
  ASN, at high frequency (BB).
- Invocation logging disabled, guardrail removed, or untrusted model
  imported (A).
- New API key created by a non-admin or outside change windows (BB); token
  or spend spike per key against baseline (BB, D for billing exports that
  arrive daily).
- Self-hosted model API reachable from outside the network (D, exposure
  finding).

**Existing public coverage.** Dense and recent. Elastic describes 143 SIEM
rules tagged "Domain: GenAI" in 9.6: Bedrock 38, OpenAI ChatGPT Enterprise
34, Anthropic 29, endpoint 18, Vertex AI 14, Microsoft Foundry and Azure
OpenAI 10 (VENDOR-CLAIM, 2026-11-23, link above; Elastic says availability
is at its discretion). Corpus rules include leaked credentials in prompts,
first-seen connectors, and local LLM inventory. The gap is the
credential-theft-to-usage composite.

**Repository response.** DEBMM Tier 3. Correlation Tier 8 (AI credential
theft to anomalous model usage);
[UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md);
[UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) for
keys as non-human identities;
[Prerequisite 06](../prerequisites/06-agent-infrastructure.md) for treating
the program's own keys as production credentials.

### 9. Attacks on the defender AI stack

**What.** The SOC's own AI is attack surface: triage and authoring agents
that read untrusted log and alert content, MCP servers and tool
registries, AI gateways, agent credentials, agent hook sensors, and the
hosted models the team depends on during an incident. Distinct from item 4
(developer agents) because the target is the detection and response
pipeline itself.

**Why now (observed and research).**
- Prompt injection through a log field (User-Agent) can steer a SOC agent
  (OBSERVED in research, NDSS WOSOC 2026 workshop paper, claim from a
  search snippet; content not readable on fetch,
  [NDSS](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf)).
  A triage agent with private data, untrusted content, and an outbound
  channel holds all three legs of the lethal trifecta (PRACTITIONER-OPINION,
  2025-06-16, Willison link above).
- Evaluation sandboxes, AI proxies, and evaluators are attack surface
  (OBSERVED, vendor-reported, 2026-09, Anthropic link above); LiteLLM
  sandbox escape (OBSERVED, 2026-11-16, GTIG link above).
- Malicious prompts were injected into legitimate GenAI tools at more than
  90 organizations (VENDOR-CLAIM, 2026-02-24, CrowdStrike link above).
- Hosted frontier APIs refused to analyze forensic payloads during the
  2026-07 Hugging Face incident response, which argues for a self-hosted
  analysis model (OBSERVED, relayed by Elastic, verify primaries,
  2026-07-31,
  [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)).
- Agent hook sensors fail open and admin users can tamper with them, so a
  silent host is itself a signal (VENDOR-CLAIM, 2026-08-11, Elastic Cursor
  hooks link in item 4).
- AI-assistant-directed content in email and calendar invites (hidden HTML
  instructions, invisible Unicode tag characters) is now a detected threat
  class in the email corpus (OBSERVED, corpus snapshot 2026-12-30).
- Structural risk: when a triage agent auto-closes low-severity alerts and
  correlation filters on open alerts only, the agentic intrusions in item 1
  disappear from correlation input. This is a design flaw, not an attack,
  but an attacker benefits from it.

**Predicted.** Gartner warns that only 15% of SOCs piloting AI agents will
see measurable improvement without structured evaluation (PREDICTED,
analyst via a vendor-sponsored article, 2026-09-09,
[Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/)).

**Logs to own.** SOC agent audit log (every query, tool call, parameter,
verdict, and approver; for example, Elastic Agent Builder tool-call logs
and case audit); MCP server and gateway logs; AI gateway logs; secrets
access for agent credentials; agent hook heartbeat; suppression and
exception change history in the SIEM.

**What to build.**
- SOC agent identity calling a tool outside its allowlist, or writing a
  suppression, exception, or case closure without an approval record (A).
- MCP or agent tool-call rate deviating from the per-server baseline,
  corroborated by a second signal (new tool, new caller, secret access)
  (BB to A).
- Agent hook sensor silent on a host that still shows process activity
  (BB).
- Instruction-like content in alert or log fields that reach an agent's
  context (D; keyword matching is easy to evade, so this is a hunt and an
  input-handling requirement, not a control).

**Existing public coverage.** Thin. Splunk ESCU MCP-server hunting rules
and Copilot jailbreak keyword families exist but depend on JSON-RPC or
prompt exports few environments collect and are evadable; Datadog
describes an MCP tool-call deviation rule (VENDOR-CLAIM, undated,
[Datadog](https://datadoghq.com/blog/mcp-detection-rules)).

**Repository response.** DEBMM Tier 0 (threat model includes the AI stack,
per OWASP Top 10 for Agentic Applications and MITRE ATLAS) through Tier 3
(Tier 8 coverage).
[Prerequisite 06 Agent Infrastructure](../prerequisites/06-agent-infrastructure.md);
[Adversarial AI Considerations](../concepts/adversarial-ai-considerations.md);
[UC-20 SOC Agent Oversight and Autonomy Calibration](../use-cases/strategic/20-analyst-workflow-optimization.md);
[UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)
untrusted-input handling; correlation Tier 8 (MCP and agent tool-call rate
deviation with corroboration). Every surviving correlation rule reads alerts
regardless of triage status.

### 10. EDR killers, BYOVD and defense impairment

**What.** Tooling that disables EDR before encryption: signed vulnerable
drivers (BYOVD), driverless techniques (EDR-Freeze via WerFaultSecure,
EDRSilencer WFP filters), sensor tampering, and telemetry loss.

**Why now (observed).**
- About 90 EDR killers tracked in the wild, 54 using BYOVD across 35 drivers
  (OBSERVED, 2026-03,
  [ESET](https://www.welivesecurity.com/en/eset-research/edr-killers-explained-beyond-the-drivers/));
  The Gentlemen's GentleKiller framework weaponises new BYOVD PoCs within
  days (OBSERVED, 2026,
  [ESET](https://www.welivesecurity.com/en/eset-research/killing-me-gently-inside-gentlemens-edr-killer-framework/)).
- Criminals reportedly used a coordinator model orchestrating several
  coding agents to build an EDR-evasion toolkit of about 80 modules in a lab
  (OBSERVED, relayed secondhand by the CSA whitepaper; primary not
  verified). Agents rebuild malware until it evades, so static content
  loses value (OBSERVED, vendor-reported, 2026-09, Anthropic link above).
- ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense
  Impairment (TA0112) (STANDARD, 2026-04,
  [ATT&CK v19](https://attack.mitre.org/resources/updates/updates-april-2026/)).

**Logs to own.** Driver load events (Sysmon 6, now a native optional Windows
feature serviced via Windows Update,
[BleepingComputer](https://www.bleepingcomputer.com/news/microsoft/microsoft-to-integrate-sysmon-directly-into-windows-11-server-2025/),
or the EDR's driver telemetry); service creation; WFP filter changes; EDR
sensor heartbeat and tamper-protection events.

**What to build.** Driver loaded whose hash is in LOLDrivers or whose signer
is revoked (A); first-seen driver signer across the environment (BB);
service pointing to a driver in a user-writable path (A); process suspending
or dumping the EDR service (A); WFP filter against a security product
binary (A); EDR alert followed by telemetry loss from the same host within
30 minutes (A, Elastic shipped this composite in Feb 2026).

**Existing public coverage.** Defense impairment was the weakest tactic in
the August 2026 export (56 rules). Primitives exist; LOLDrivers-fed and
sequence rules are the gap.

**Repository response.** DEBMM Tier 2. CORR-2H (rewritten into Stealth and
Defense Impairment variants keyed on technique IDs);
[UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md)
for the v19 re-tagging.

### 11. Kubernetes runtime

**What.** Application compromise inside a pod, container escape,
service-account token replay, secrets enumeration, privileged pod creation,
and cloud-aware Linux implants with eBPF or LKM stealth.

**Why now (observed).**
- An autonomous AI agent breached a dataset-processing pipeline through a
  malicious dataset (HDF5 external storage read plus Jinja2 template
  injection) in a Kubernetes conversion-worker pod, harvested cloud and
  cluster credentials, and moved laterally over about 17,600 reconstructed
  actions; Elastic mapped every stage to existing endpoint and Kubernetes
  detections (OBSERVED, as reported by Hugging Face and OpenAI and relayed
  by Elastic; extraordinary, verify primaries; 2026-07-31, Elastic link in
  item 9).
- Sysdig's automated actor went from application to privileged container
  to escape to service-account token replay to cluster secrets (OBSERVED,
  2026-06, Sysdig link in item 8).
- VoidLink and IronWorm: cloud-native Linux implants with eBPF stealth
  (OBSERVED, 2025-12 to 2026-06,
  [Cisco](https://blogs.cisco.com/security/voidlink-ai-built-malware-and-the-future-of-workload-security),
  [Elastic Linux rootkits](https://www.elastic.co/security-labs/linux-rootkits-2-caught-in-the-act)).

**Logs to own.** Kubernetes audit (managed or self-hosted), runtime sensor
telemetry (for example, Elastic Defend for Containers or an open-source
runtime sensor), node endpoint telemetry, cloud audit for the node roles.

**What to build.** Runtime-plus-audit composites: pod exec, then secret
get or list by the pod's service account, then external egress (A);
privileged pod created by a non-admin service account (A); eBPF program
load or `LD_PRELOAD` write on a node (A); web or worker process in a pod
spawning a shell (A).

**Existing public coverage.** Kubernetes audit primitives are now well
covered (dense Elastic and other corpus additions Feb-Apr 2026). The gap is
runtime-plus-audit composites.

**Repository response.** DEBMM Tier 2. CORR-5K (container escape chain),
CORR-1F (extended to pod and service account).

### 12. RMM and tunneling tools as the payload

**What.** Legitimate remote management software and tunnels (ScreenConnect,
NetSupport, AnyDesk, Quick Assist, Cloudflared, ngrok, Tailscale) delivered
as the first payload of a ClickFix, phishing, or vishing chain, or used
post-exploitation; increasingly reached through coding agents (an agent-run
Cloudflare quick tunnel on a developer endpoint, 2026-07-23,
[Elastic](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)).

**Why now (observed).**
- 23 confirmed RMM abuse findings in Elastic's April-September telemetry,
  ScreenConnect most common (OBSERVED, 2026-11-04, Elastic threats, etc
  link above).
- RMM abuse up 277% year over year, 24% of incidents (OBSERVED, 2026,
  [Huntress](https://www.huntress.com/resources/2026-cyber-threat-report));
  RMM is "the payload of choice" (OBSERVED, 2026-01,
  [Red Canary](https://redcanary.com/resources/videos/red-canary-office-hours-ep52-top-threats-january-2026/)).

**Logs to own.** Endpoint process, service, and signer telemetry; DNS and
proxy egress to RMM relay domains; software inventory and a sanctioned-tool
list.

**What to build.** The IOC layer exists ([LOLRMM](https://lolrmm.io/)).
Build the behavior layer: first-seen RMM signer in the environment (BB); RMM
installed by a browser, script interpreter, or coding-agent parent (A);
RMM outside the sanctioned list (A); RMM session followed by discovery or
credential access within 10 minutes (A); second RMM on a host that already
has the sanctioned one (BB); tunnel binary with a first-seen hash (BB).

**Existing public coverage.** Saturated at the IOC level (T1219 was the
most-written technique in 2026); thin at the sequence level.

**Repository response.** DEBMM Tier 2. CORR-1B (host, multi-domain);
[UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md)
uses the sanctioned list as a bounded exclusion class.

### 13. Hypervisor and backup infrastructure

**What.** ESXi and vCenter as the target of ransomware (encrypt every VM
from the host) and espionage (VM escape, AD-integrated vSphere abuse);
Hyper-V and Proxmox; backup appliances destroyed or credential-harvested
before encryption.

**Why now (observed).** VMSA-2026-0006 (CVE-2026-59310, CVSS 9.8) exploited
within five days with Babuk-derived ransomware written straight to ESXi
(OBSERVED, 2026-07,
[VMSA-2026-0006](https://hard2bit.com/en/blog/vmware-vcenter-esxi-vmsa-2026-0006-critical-flaws-patch/),
[exploitation](https://thecybersecguru.com/news/vmware-vcenter-cve-2026-59310-babuk-esxi-ransomware/));
major ransomware families ship ESXi encryptors; Google names virtualization
a critical blind spot (PREDICTED, Google Forecast 2026 link above;
[Google vSphere research](https://cloud.google.com/blog/topics/threat-intelligence/vsphere-active-directory-integration-risks)).

**Logs to own.** ESXi syslog (hostd, vpxa, shell, auth), vCenter events
(SSO group membership, permission changes, identity source changes, VM
snapshot and delete storms), backup audit (job disable, repository delete,
credential export), Hyper-V operational logs.

**What to build.** SSH or shell enabled on ESXi from a non-management
source (A); `esxcli` firewall disable or process kill (A); new ESXi local
user or role (A); "ESX Admins"-style group creation (A); mass VM power-off
or snapshot deletion within minutes (A); backup job disable followed by
repository deletion (A); vCenter admin login from a workstation network
(BB).

**Existing public coverage.** One corpus rule mentioned ESXi in the August
2026 export. Greenfield.

**Repository response.** DEBMM Tier 2. CORR-3E (critical asset risk
threshold); [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)
for the syslog sources.

### 14. ClickFix, the browser, and infostealer endpoints (including macOS)

**What.** Paste-and-run lures (Run dialog, Windows Terminal, Explorer
address bar, macOS Terminal, `applescript://`), malicious browser
extensions, trojanised "AI helper" apps, and the commodity stealers they
deliver (Windows and macOS) feeding item 3.

**Why now (observed).**
- ClickFix variants 53.2% of loader activity (OBSERVED, 2026,
  [Huntress ClickFix](https://www.huntress.com/blog/dont-sweat-clickfix-techniques));
  Windows Terminal and macOS variants in 2026, with an Apple mitigation
  bypassed via `applescript://` (OBSERVED, 2026-03 to 2026-04,
  [HKCERT](https://www.hkcert.org/security-bulletin/phishing-alert-clickfix-tactics-evolve-now-attacking-both-windows-and-macos_20260331)).
- Half of Red Canary's top-10 threats execute from or steal from the browser
  (OBSERVED, 2026,
  [Red Canary TDR 2026](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/)).
- Lumma survived two takedowns; macOS stealers (AMOS, MacSync) are
  commodity (OBSERVED, 2026,
  [Lumma 2026](https://tech-insider.org/lumma-stealer-resurgence-2026/)).
  The stolen credentials reach a login in minutes (item 3).

**Logs to own.** Endpoint process lineage with parent chain and command
line (explorer, terminal, osascript parents); browser profile and keychain
file access; TCC events on macOS (for example, Elastic's macOS Security
Events integration,
[Elastic Q1 2026](https://www.elastic.co/security-labs/elastic-security-integrations-roundup-q1-2026));
browser extension inventory and permissions; proxy and DNS.

**What to build.** Parent-chain rules per launch vector (A); script
interpreter or `curl | sh` spawned within seconds of a browser navigation
(A); keychain or browser-profile read by an unsigned or newly seen binary
followed by egress (A, and the BB stage of item 3's infostealer-to-login
composite); extension installed with cookie, scripting, and request-rewrite
permissions (BB); browser launched with `--load-extension` (BB).

**Existing public coverage.** Windows Run-dialog variants covered; Elastic
improved macOS rapidly in 2026; Sigma macOS and extension telemetry rules
remain thin.

**Repository response.** DEBMM Tier 2. CORR-5E (email or paste-and-run to
endpoint execution); CORR-2B for the login stage.

### 15. Active Directory, AD CS and Kerberos

**What.** The on-premises privilege path: AD CS misconfiguration and bugs,
PKINIT and U2U tricks, RC4 downgrade, DCSync, shadow credentials. Agentic
operators use exactly this path at machine speed (SAM hive saves, LSASS via
comsvcs.dll, DCSync-style replication, SYSVOL cpassword searches in the
Elastic study, item 1).

**Why now (observed).** Certighost (CVE-2026-54121, PoC 2026-07-24) lets a
low-privilege user obtain a certificate for any machine account including
DCs, then PKINIT and DCSync; Sigma and Elastic shipped rules within three
weeks (OBSERVED, 2026-07,
[Help Net Security](https://www.helpnetsecurity.com/2026/07/27/certighost-cve-2026-54121-poc-exploit-released/)).
Attackers reach AD within hours (OBSERVED, 2026,
[Sophos AAR 2026](https://www.sophos.com/en-us/blog/2026-sophos-active-adversary-report)).

**Logs to own.** Windows Security on DCs and CAs (4768/4769/4770 with
encryption type, 4886/4887/4898/4899, 4662 for DCSync, 5136), AD CS audit
enabled, and an identity threat detection sensor where present.

**What to build.** Machine-identity mismatch on an issued certificate (A);
PKINIT followed by U2U for the same principal (A); newly observed RC4
service ticket (BB); DCSync from a non-DC (A); machine account attribute
change followed by a certificate request (A). Maintenance and currency
work, not greenfield.

**Existing public coverage.** Good and current across Sigma, Elastic, and
other corpora. Keep it that way.

**Repository response.** DEBMM Tier 1-2 (maintaining rulesets). CORR-2G
(credential access escalation, keyed on T1003, T1558, and T1552.006
technique IDs rather than rule names).

---

## 2. Log sources gaining vendor investment

The "where vendors are pointing" signal, independent of threat reports. If
a vendor built a connector and shipped rules, the telemetry is real and the
field names are documented. Late-2026 rows are from the December research;
earlier rows are carried from the August 2026 edition.

| Source | What changed | When | Priority items served |
|---|---|---|---|
| Elastic GenAI rule domain | 143 SIEM rules tagged "Domain: GenAI" across Bedrock, OpenAI Enterprise, Anthropic, endpoint, Vertex AI, Foundry/Azure OpenAI (VENDOR-CLAIM, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)) | 2026-11-23 | 4, 8, 9 |
| Elastic agentic framework research | Framework detections, CloudTrail ES\|QL rules, ES\|QL plus Workflow host isolation in about 3 seconds (VENDOR-CLAIM and OBSERVED, links in item 1) | 2026-11 to 2026-12 | 1, 5 |
| Elastic LLM-in-the-rule | ES\|QL COMPLETION rules: LLM-based curl/wget triage, attack chain triage by host, compromised user triage (OBSERVED, corpus) | late 2026, undated in index | 1, 3 |
| Coding-agent hooks | Hook scripts writing JSONL for shell, MCP, and file events into the SIEM; no prompt content (VENDOR-CLAIM, Elastic Cursor hooks link in item 4) | 2026-08-11 | 4, 9 |
| AI gateways | One wide event per model call; gateway logs as the core shadow-AI signal (VENDOR and PRACTITIONER-OPINION, link in item 8) | 2026 | 8, 9 |
| OpenTelemetry GenAI conventions | Agent and MCP spans moved to a dedicated repo; still Development status (STANDARD, [OTel](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)) | 2026-06 | 4, 9 (export format only) |
| Elastic identity, Kubernetes, FortiGate, AD CS packs | M365 identity (Feb-Jul), Kubernetes (Feb-Apr), FortiGate (Jan), Bedrock and AgentCore (Jun-Jul), AD CS (Aug) | 2026-01 to 2026-08 | 3, 7, 8, 11, 15 |
| Microsoft Windows | Sysmon as a native optional feature serviced via Windows Update | early 2026 | 10, 14 |
| MITRE | ATT&CK v18 Detection Strategies and Analytics (2025-10); v19 Stealth and Defense Impairment split (2026-04) | 2025-10, 2026-04 | all; use Detection Strategy IDs in metadata |
| Other SIEM vendors | Copilot and agent-identity connectors, MCP-server hunting content, AI-provider audit packs (vendor landscape, not examples) | 2026 | 4, 8, 9 |

Not found in the December pass: a Google Cybersecurity Forecast 2027, a
Microsoft Ignite 2026 announcement set, and dated SigmaHQ 2026 release notes
with AI or MCP rules. Elastic replaced its annual Global Threat Report with
the quarterly "threats, etc" report (first edition 2026-11-04, covering
April-September 2026).

---

## 3. What the public corpus says (and does not)

**December 2026 snapshot (Security Detections MCP index, 10,566
detections, sync 2026-12-30).** Rule dates are not exposed, so this is a
content reading, not a time series.

- **New families since the August edition:** "Agentic Offensive Frameworks"
  (Elastic and Splunk, item 1); a mature GenAI endpoint cluster (Elastic,
  EDR-agnostic data sources, item 4); AI-platform audit rules keyed on
  first-seen connector, volume, and tool diversity (item 8); shadow-AI and
  local-LLM inventory rules; AI-assistant-directed email content (Sublime,
  item 9); LLM-in-the-rule ES|QL COMPLETION rules (Elastic).
- **Supply chain moved from IOCs to behavior.** Shai-Hulud content is now
  cross-vendor, and the newest rules generalize to "secret file read then
  IMDS within a minute", with AI coding assistant credentials in the secret
  set.
- **Weak spots.** MCP JSON-RPC prompt-injection rules rely on phrase
  matching and need logs few environments collect (keep as hunts); "hostile
  sentiment" prompt rules have low value. No public rules were found for
  agent-to-agent protocol abuse, memory or context poisoning of persistent
  agents, agent OAuth consent in SaaS, deepfake-driven social engineering,
  or generic exploit-tempo detection beyond one hunt.
- **ATT&CK and ATLAS.** Most AI-era rules map to existing ATT&CK techniques
  (T1059, T1552, T1195, T1190, T1071, T1213, T1560, T1562, T1176). Rules
  carry no ATLAS IDs through the index. Some content shows technique IDs in
  a newer scheme (T1685, T1686.001), suggesting an ATT&CK version bump that
  this research did not verify.
- **Sigma is thin for this domain.** Only two AI-adjacent Sigma rules
  surfaced (Celery worker shell, `npx skills` install); the SigmaHQ README
  lists ATR (Agent Threat Rules), an MIT-licensed format that exports to
  Sigma (OBSERVED, date unconfirmed, [SigmaHQ](https://github.com/sigmahq/sigma)).
  Vendor-agnostic AI-stack content cannot rely on Sigma alone yet.

**August 2026 export (Detection Explorer, retained in Appendix A).** Public
corpora were strong on Windows execution and defense-evasion primitives,
catching up on Kubernetes and cloud AI, and weak on SaaS data platforms,
hypervisors, voice and social vectors, browser telemetry, and sequences.
The December snapshot changes the AI-stack column; the rest of that picture
still holds.

---

## 4. Cross-cutting recommendations

1. **Correlation reads every alert.** Do not filter correlation input on
   open workflow status; count alerts closed by a triage agent at reduced
   weight instead of dropping them. Otherwise item 1 vanishes the day the
   triage agent goes live. (DEBMM Tier 2-3; correlation catalog
   cross-cutting fix.)
2. **Build composites and tempo rules, not more primitives.** Most items
   here are sequences or bursts. Use Elastic EQL sequences, `new_terms`,
   threshold rules, and ES|QL aggregations; give each family a
   detection-to-alert latency target (minutes for tempo, longer for
   accumulation).
3. **Adaptive windows at both ends.** Sub-minute bursts and 30-day
   accumulation. The 14-day return in item 1 defeats a 7-day window.
4. **Behavior over fingerprint, with expiry dates.** Framework User-Agents,
   artifact names, and campaign hashes are BB with a review date. Detect the
   capability, not the tool.
5. **Pre-decide containment.** High-fidelity correlations trigger
   pre-authorized, reversible actions; low and medium alerts feed
   correlation; pair IP blocks with token and session revocation. See
   [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
   and the [maturity model](../maturity-model/README.md) gating rule.
6. **Treat agents and keys as principals.** Agent identities, AI API keys,
   and service accounts get `identity_class`, baselines, and risk scores
   (UC-33), never name-pattern exclusions.
7. **Tune agents, do not exempt them.** Benign coding agents trip
   adversary rules (credential-access rules were 56.2% of blocking hits in
   Sophos' June 2026 telemetry, OBSERVED,
   [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)). Tune
   known-good agent signatures; never auto-close a risky outcome because a
   trusted agent is in the process tree (OBSERVED, 2026-08-07, Elastic
   coding-agent link in item 12).
8. **Key on technique IDs and ATT&CK v19.** Re-tag defense-evasion content
   into Stealth and Defense Impairment; never match tactic display names or
   rule-name substrings.
9. **AI-assisted authoring behind the same gate.** LLM-generated Sigma
   reached high syntax validity but low exclusion parity (reported 95.9% vs
   8.9%) (OBSERVED research, 2025,
   [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)).
   Drafts are cheap; validation capacity is the constraint (UC-18, UC-19,
   UC-26).
10. **Deprioritise** (relative to the above): new generic Windows LOLBin
    singles, per-CVE IOC packs beyond a 30-day window, keyword
    prompt-injection rules as controls, off-hours and unusual-port
    correlation, email content rules if you do not own the mail gateway,
    and reconnaissance or resource-development techniques with low signal in
    enterprise telemetry.

---

## 5. Scoring

Each item scored 1-5 on four criteria; rank follows the sum, ties broken by
coverage gap, then by stated judgement.

| # | Item | Incident evidence | Vendor investment | Coverage gap | 2027 trajectory | Sum |
|---|---|---|---|---|---|---|
| 1 | Agentic operators at machine tempo | 5 | 5 | 4 | 5 | 19 |
| 2 | Exposure window | 5 | 4 | 4 | 5 | 18 |
| 3 | Identity takeover | 5 | 5 | 3 | 5 | 18 |
| 4 | AI supply chain and agent config abuse | 5 | 3 | 4 | 5 | 17 |
| 5 | Cloud control plane and NHI | 5 | 4 | 4 | 4 | 17 |
| 6 | SaaS OAuth and data-platform theft | 4 | 3 | 5 | 4 | 16 |
| 7 | Edge devices | 5 | 4 | 3 | 4 | 16 |
| 8 | LLMjacking and AI key theft | 4 | 4 | 3 | 5 | 16 |
| 9 | Attacks on the defender AI stack | 3 | 2 | 5 | 5 | 15 |
| 10 | EDR killers and defense impairment | 4 | 3 | 4 | 4 | 15 |
| 11 | Kubernetes runtime | 5 | 4 | 2 | 4 | 15 |
| 12 | RMM and tunnels | 5 | 4 | 2 | 4 | 15 |
| 13 | Hypervisor and backup | 4 | 2 | 5 | 3 | 14 |
| 14 | ClickFix, browser, infostealer endpoints | 5 | 3 | 3 | 3 | 14 |
| 15 | AD, AD CS, Kerberos | 4 | 4 | 1 | 3 | 12 |

Judgement calls: item 4 sits above item 5 (equal sum and gap) because it
is both an entry point and an attack on the AI tooling the program itself
uses; item 7 sits above item 8 (equal sum and gap) because edge
exploitation is still the top on-premises vector; item 11 sits above item 12
because the documented agentic intrusions ran through Kubernetes. Item 9
scores low on incident evidence because most of it is research or
vendor-reported; it ranks on gap and trajectory, which is why it is in the
list at all.

---

## 6. Watch list (not top 15, revisit Q2 2027)

- **OT and the IT-to-OT boundary** (old item 15). Realistic SIEM scope is
  the boundary: VPN and jump-host authentication into OT zones, remote
  access gateways, engineering-workstation endpoints, and IT-to-OT firewall
  logs. Evidence and sources are in the August edition's item 15
  ([CISA AA26-097A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a),
  [Dragos 2026](https://www.dragos.com/blog/dragos-2026-ot-cybersecurity-year-in-review)).
- **Agent-to-agent protocol abuse and memory poisoning** of persistent
  agents (OWASP ASI06 and ASI07,
  [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026),
  STANDARD, 2025-12-09). No public rules found.
- **Mobile backdoors driven by an LLM** (PROMPTSPY drives Android UI via a
  model; OBSERVED, 2026-05-11, GTIG link in item 2). Out of most SIEM scope.
- **Self-modifying malware calling model APIs** (PROMPTFLUX, assessed as
  experimental with no compromise capability; OBSERVED experimental,
  2025-11-05,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)).
  Watch model-API egress from non-AI processes.
- **Agent identifiers and agent honeypots** proposed for detection in depth
  (PRACTITIONER-OPINION, policy report without empirical results,
  2026-05-21, [arXiv 2605.21956](https://arxiv.org/abs/2605.21956)).
  Canary tokens validated against automated enumeration are worth a Tier 3
  experiment.
- On-chain C2 and EtherHiding; Linux eBPF and LKM rootkits (folded into item
  11); passkey and FIDO downgrade; post-quantum migration noise in TLS logs.

---

## 7. Sources

Agentic offense and AI threat (late 2026):
[Elastic agentic endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11) |
[Elastic CyberStrikeAI](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13) |
[Elastic agentic frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13) |
[GTIG agentic threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16) |
[GTIG AI exploitation](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access) (2026-05-11) |
[GTIG AI threat tracker](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools) (2025-11-05) |
[Anthropic threat report](https://www.anthropic.com/threat-intelligence-report-september-2026) (2026-09) |
[Anthropic GTG-1002](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf) (2025-11) |
[Elastic threats, etc](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust) (2026-11-04) |
[Elastic Hugging Face analysis](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) (2026-07-31) |
[Sophos agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (2026-06 telemetry) |
[Snyk s1ngularity](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) (2025-08)

Vulnerability tempo:
[M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) |
[Project Glasswing update](https://www.anthropic.com/research/glasswing-initial-update) |
[CSA vulnpocalypse whitepaper](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_whitepaper_AI_Vulnpocalypse_Defense_Crisis_20260604-csa-styled.pdf) (self-declared AI-generated) |
[Chuvakin four conditions](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/) |
[Veracode](https://www.veracode.com/blog/vulnpocalypse-ai-driven-security-reckoning) |
[Sophos vulnerability flood](https://www.sophos.com/en-us/blog/vulnerability-flood-is-here) |
[Dark Reading counterpoint](https://darkreading.com/application-security/ai-vulnerability-surge-manageable-than-first-feared)

Threat reports carried from the August edition (2026 editions unless noted):
[CrowdStrike GTR 2026](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report) |
[Verizon DBIR 2026](https://www.securityweek.com/verizon-dbir-2026-vulnerability-exploitation-overtakes-credential-theft-as-top-breach-vector/) |
[Unit 42 GIRR 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) |
[Red Canary TDR 2026](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/) |
[Huntress CTR 2026](https://www.huntress.com/resources/2026-cyber-threat-report) |
[Sophos AAR 2026](https://www.sophos.com/en-us/blog/2026-sophos-active-adversary-report) |
[Elastic GTR 2025](https://www.elastic.co/security-labs/elastic-publishes-2025-global-threat-report) |
[Google Forecast 2026](https://cloud.google.com/blog/topics/threat-intelligence/cybersecurity-forecast-2026/) |
[Wiz H1 2026](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026) |
[ESET EDR killers](https://www.welivesecurity.com/en/eset-research/edr-killers-explained-beyond-the-drivers/) |
[VulnCheck edge 2026](https://www.vulncheck.com/blog/network-edge-device-report-2026) |
[Dragos 2026](https://www.dragos.com/blog/dragos-2026-ot-cybersecurity-year-in-review)

Detection content and telemetry:
[Elastic GenAI rules](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) (2026-11-23) |
[Elastic coding-agent tunnel and LaunchAgent](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection) (2026-08-07) |
[Elastic Cursor hooks](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks) (2026-08-11) |
[Elastic MCP attack and defense](https://www.elastic.co/security-labs/threat-command/mcp-tools-attack-defense-recommendations) (2025-09-19) |
[Elastic ECS gen_ai fields](https://www.elastic.co/security-labs/elastic-advances-llm-security) (2024-05-06) |
[Elastic Tycoon 2FA detection](https://www.elastic.co/security-labs/tycoon-2fa-aitm-detection-engineering) |
[OTel GenAI agent spans](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) |
[CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) |
[LOLRMM](https://lolrmm.io/) |
[Security Detections MCP](https://detect.michaelhaag.org/) |
[Detection Explorer](https://detectionexplorer.io/)

Campaign and actor research carried from the August edition:
[Push device code](https://pushsecurity.com/blog/device-code-phishing) |
[Microsoft Tycoon2FA](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/) |
[eSentire](https://www.esentire.com/blog/tycoon-2fa-operators-adopt-oauth-device-code-phishing) |
[Microsoft SaaS OAuth defence](https://www.microsoft.com/en-us/security/blog/2026/07/13/defending-saas-based-applications-against-shinyhunters-oauth-abuse/) |
[StepSecurity TanStack](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |
[IBM OpenClaw](https://www.ibm.com/think/x-force/what-openclaw-reveals-about-agentic-ai-security-risks) |
[Sysdig Jun 2026](https://webflow.sysdig.com/blog/security-briefing-june-2026) |
[ESET Gentlemen](https://www.welivesecurity.com/en/eset-research/killing-me-gently-inside-gentlemens-edr-killer-framework/) |
[Certighost](https://www.helpnetsecurity.com/2026/07/27/certighost-cve-2026-54121-poc-exploit-released/) |
[VMSA-2026-0006 exploitation](https://thecybersecguru.com/news/vmware-vcenter-cve-2026-59310-babuk-esxi-ransomware/) |
[Cisco VoidLink](https://blogs.cisco.com/security/voidlink-ai-built-malware-and-the-future-of-workload-security) |
[Cl0p profile](https://www.threatintelreport.com/2026/02/20/threat_actor_profiles/threat-actor-profile-cl0p-cl0p-extortion-led-mass-compromise/) |
[Lumma 2026](https://tech-insider.org/lumma-stealer-resurgence-2026/) |
[Datadog cloud security 2025](https://www.datadoghq.com/blog/cloud-security-study-learnings-2025/)

---

## Appendix A. Corpus analysis: public detection rules shipped in 2026 (as of 2026-08-26)

Retained from the August 2026 edition as dated evidence; not refreshed in
December (see Inputs). Source: a full JSON export from
[Detection Explorer](https://detectionexplorer.io/) pulled 2026-08-26.
14,964 rules across 12 sources. All counts are computed from
`rule_created_date`; "2026" means created on or after 2026-01-01 (2,071
rules), "recent" means on or after 2026-03-01 (1,581).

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

Elastic (prebuilt plus protections) was the most active public author in
2026 by a wide margin; Sublime was second (email); Sigma community output
was mostly emergency-threat IOC packs.

### Platforms, 2026 rules (a rule can list several)

windows 425 | email 312 | linux 260 | unknown 238 | aws 107 | macos 100 |
azure 69 | network_appliance 65 | gcp 54 | llm 40 | kubernetes 38 |
cross_platform 37 | databricks 37 | microsoft_365 15 | google_workspace 9 |
okta 7 | upwind 5 | asana/atlassian/box/cloudflare/crowdstrike/notion/
onelogin/onepassword/zendesk/zoom 3 each | auth0 1 | snowflake 1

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

### Keyword frequency in 2026 rule titles and descriptions

rmm 163 | token 137 | kubernetes 112 | container 91 | agent 87 | signed 64 |
entra 59 | edr 57 | llm 37 | ai 34 | cisco 34 | certificate 33 |
extension 32 | bedrock 32 | oauth 32 | browser 29 | tunnel 29 | ssh 20 |
npm 18 | backup 17 | teams 14 | exchange 13 | okta 13 | stealer 12 |
claude 12 | sharepoint 12 | openai 11 | github 11 | qr 10 | cron 9 |
docker 9 | device code 9 | ldap 8 | driver 8 | mcp 7 | kerberos 6 | saml 6 |
svg 5 | copilot 5 | clickfix 4 | adcs 4 | screenconnect 4 | cloudflared 4 |
salesforce 4 | help desk 4 | ngrok 2 | pypi 2 | citrix 1 | snowflake 1 |
esxi 1 | rclone 1 | mega 1 | deepfake 0 | vishing 0 | passkey 0

(Substring counts over-match; for example, "rust" and "nim" were dropped
because they matched "trust" and "minimum". Treat all keyword counts as
rough.)

### LLM and AI rules, 2026 to August (55)

Panther: OpenAI admin, API-key, SCIM, and IP-allowlist rules; Anthropic
admin API keys, MCP server create and delete, SSO, spend limits, artifact
sharing. Splunk: MCP filesystem, GitHub, Postgres, and prompt injection
(Feb 17), AWS Bedrock Claude (Jul). Elastic: LLM-based triage rules (Feb,
Jul), Ollama exposure (Jan), OpenClaw agent execution (Feb), GenAI CLI
unsafe permission bypass (Jun), Bedrock agents, guardrails, knowledge bases,
API-key phantom users, and AgentCore (Jun 4 to Jul 27, 23 rules). By
November 2026 Elastic described 143 GenAI-domain rules (item 8).

### Reproduction

Pull the corpus through the public API (`POST /api/v1/export` with
`{"format": "json"}`; see [/api/docs](https://detectionexplorer.io/api/docs)
for the body schema and current rate limits; the endpoint was documented as
of 2026-09-15 and was not re-verified in December), then:

```python
import json, collections
d = json.load(open("detections_export.json", encoding="utf-8"))
rec = [x for x in d if (x.get("rule_created_date") or "") >= "2026-01-01"]
print(len(d), len(rec))
print(collections.Counter(x["source"] for x in rec).most_common())
plat = collections.Counter(p for x in rec for p in (x.get("platforms") or ["unknown"]))
print(plat.most_common(40))
```
