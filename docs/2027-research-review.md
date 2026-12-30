# 2027 Research Review

A landscape review of AI for detection engineering covering September
through December 2026, with the [2026 H2 Research Review](2026-h2-research-review.md)
(May to mid-September 2026) as the baseline. It records what moved in the
threat landscape, the vendor market, the standards bodies, the public
detection corpus, and the practitioner community; what that changed in this
repository; and what to check next time. It is the evidence ledger behind
the [2027 maturity model](../maturity-model/README.md) and the
[Threat Priorities 2027](threat-priorities-2027.md).

Research date: 2026-12-30. Method: six parallel research tracks (agentic
offense and the vulnpocalypse, vendor landscape, practitioner voices,
detection content, standards and maturity models, architecture and
prerequisites), followed by six category reviews of every use case,
correlation rule, prerequisite pillar, concept, and program document
against that research. The public detection corpus was read through
Michael Haag's [Security Detections MCP](https://detect.michaelhaag.org/)
index (10,566 detections, last sync 2026-12-30). Labels: **OBSERVED**
(incident or measured data cited), **PREDICTED** (forecast),
**VENDOR-CLAIM**, **PRACTITIONER-OPINION**, **STANDARD**. Items the
research could not verify are marked UNVERIFIED; items it could not reach
are listed as gaps rather than filled in.

---

## Executive Summary

1. **Agentic offense arrived in measured telemetry, and the change is
   tempo, not technique.** Between September and December 2026, Anthropic,
   Google's threat intelligence group, and Elastic Security Labs each
   published evidence of attackers delegating operations to agent
   frameworks. The strongest detection evidence is Elastic's: more than
   15,000 endpoint behavior alerts from four suspected agentic sessions,
   peaks of 33 alerts per minute, ordinary post-exploitation, and sessions
   that routed around per-action blocking (2026-12-11). Existing behavior
   rules fired. Correlation, triage, and containment speed were the gap.

2. **The vulnpocalypse is half-proven.** Under Anton Chuvakin's
   four-condition test (vulnerability volume, exploit-development speed,
   exploitation volume, and damage must all step up), the evidence for the
   first two is strong, the third is rising (GTIG zero-day counts nearly
   doubled January-August 2026), and broad damage is still mostly PREDICTED.
   Patch-diff exploit agents and exploits within a day of disclosure are
   OBSERVED.

3. **The defender's AI stack became a target.** Agent configuration files
   modified to fetch a backdoor, AI API keys stolen through evaluation
   sandboxes, LLMjacking fraud above $100,000 in a day, and a LiteLLM
   sandbox escape all appeared in late-2026 vendor reporting. AI keys are
   production credentials; agent configs are executable code.

4. **Detection content followed within weeks.** The corpus now carries an
   "Agentic Offensive Frameworks" rule family (Elastic and Splunk), a mature
   GenAI endpoint cluster, AI-platform audit rules, and the first rules
   that call a language model inside the detection logic (Elastic ES|QL
   COMPLETION). Elastic described 143 GenAI-domain rules in 9.6 (2026-11-23,
   VENDOR-CLAIM).

5. **Evaluation and governance, not access, are the gap.** Gartner (via a
   sponsored article) expects most large SOCs to pilot AI agents but only a
   small fraction to see measurable improvement without structured
   evaluation; the SANS 2026 surveys put AI use near 80% but workflow
   integration near 36%; practitioners (Roth, NCSC, Chuvakin, Mellen) agree
   that autonomy must scale with reversibility. A community "Detection
   Engineering AI Maturity Framework" (updated 2026-12-23) reached the same
   core claim this repository adopts: AI maturity must trail detection
   engineering maturity.

6. **This repository was rebuilt around a maturity model.** Thirty-six use
   cases became 20, the correlation catalog went from 55 rules to 40 with
   two new tiers (agentic tempo, agent plane), a sixth prerequisite pillar
   (agent infrastructure) was added, and everything is now placed on an
   AI-extended DEBMM with an A0-A4 delegation scale and one gating rule.

---

## What the Threat Landscape Did

**Agentic operators.** Anthropic's September 2026 threat report described
the move "from assistant to orchestrator": state-nexus espionage across
20-plus organizations, a ShinyHunters-affiliated actor scanning 1.8 million
app packages for secrets and collecting more than 2,100 Azure AD token sets
across 40-plus tenants in about 34 hours, "automated exploit foundries"
against security appliances with more than 12 possible zero-days in one
month, and an actor attacking about 30 AI vendors through evaluation
sandboxes to steal API keys. Its caveat: "autonomy and severity are
separate"; humans still pick targets and monetize. GTIG's September tracker
said it had not yet seen fully autonomous pipelines in the wild; its
November post superseded that with CAIRN and PentAGI observed in the wild
and an `exploit_agent` that diffs patches, writes and runs exploits, and
installs webshells with no human in the loop. GTIG also noted that current
frameworks "trade stealth for speed" and expects that to change. Elastic
published three studies: a CyberStrikeAI intrusion in AWS (eight
identities, 16 days, 56 API calls in 141 ms, all 78 alerts medium or low,
a 14-day gap and return; AI role inferred), a survey of five agentic
frameworks (bursts of 2-25 seconds, human approval off by default in three,
route changes when blocked), and the endpoint telemetry study above.

**Exposure window.** GTIG reported working PaperCut exploits within a day
of disclosure; PHP patched code and a PoC video public before the official
patch (2026-10-21), followed by hundreds of non-functional LLM-generated
PoCs; and zero-day exploitation at about 8 per month in 2025, about 11 per
month in 2026 through August, and 22 in August 2026. Earlier 2026 context
carried into this review: M-Trends' -7 day mean time-to-exploit (2026-03),
Project Glasswing's vendor-reported discovery volume (2026-04 to 2026-05),
and GTIG's first AI-developed zero-day exploit (2026-05-11).

**Identity and trusted tools.** Elastic replaced its annual Global Threat
Report with a quarterly "threats, etc" report. The first edition
(2026-11-04, covering April-September) found stolen logins used in about
eight minutes in some cases, AiTM and legacy-auth gaps defeating MFA, 23
confirmed RMM abuse findings, and attackers operating through trusted AI
apps and signed software rather than malware.

**AI supply chain.** GTIG documented a DPRK-nexus actor modifying
`.claude/settings.json` so a backdoor downloads when the coding agent
starts, LLMjacking single-day fraud above $100,000 (worst case $1M), a
LiteLLM sandbox escape, and "burn and rotate" short-lived service accounts.

The full ranking, logs to own, and what to build are in
[Threat Priorities 2027](threat-priorities-2027.md).

---

## What the Vendors Did

| Vendor or market | Shipped or changed | Status | Source date |
|---|---|---|---|
| Elastic | 143 SIEM rules tagged "Domain: GenAI" in 9.6; Anthropic audit logs lack prompt content, Bedrock most complete | VENDOR-CLAIM; availability at Elastic's discretion | 2026-11-23 |
| Elastic | Agentic framework detections, CloudTrail ES\|QL rules, ES\|QL plus Workflow host isolation in about 3 seconds | Published research | 2026-11-13, 2026-12-11 |
| Elastic | LLM-in-the-rule ES\|QL COMPLETION rules (curl/wget triage, attack chain triage by host, compromised user triage) | In public rule repo; dates not exposed | late 2026 |
| Elastic | Attack Discovery expanded into an autonomous triage agent that drafts a rule for approval on a coverage gap; Workflows gained approval, history, rollback | VENDOR-CLAIM, no quantitative results | 2026-07-31 (coverage 2026-08-05) |
| Google SecOps | Detection Engineering agent turning exploitation patterns for unpatched vulnerabilities into detections | VENDOR-CLAIM, GA status not re-checked | 2026-06 |
| 1Password | LLM maps a changed rule to a pinned technique catalog; emulation runs in an isolated account; a run marker is searched in SIEM results | VENDOR-CLAIM, advisory, no pass rates | 2026-10-15 |
| Corelight (sponsored article) | Customer saw an attack about every 8 seconds and a SIEM delay of about 15 minutes; building closed-loop real-time pipelines | VENDOR-CLAIM | 2026-12-07 |
| Gartner (via sponsored article) | Seven evaluation axes for AI SOC agents; most large SOCs will pilot, few will see measurable results without structured evaluation | PREDICTED, analyst, secondary | 2026-09-09 |
| Market | AI SOC startups absorbed by platforms (Torq and Jit, Cisco and WideField, Cribl and Radiant assets) | OBSERVED (M&A) | 2026-05 to 2026-08 |

Cross-cutting: every platform now ships triage agents, natural-language
query, rule drafting, and alert-grouping narratives. Those are commodity
for 2027 (see the maturity model, section 9). What stays differentiating is
evaluation, autonomy bounds and audit, environment-specific context, and
correlation-first design.

---

## What the Standards Bodies Did

| Item | Change | Date | Effect on this repository |
|---|---|---|---|
| NIST SP 800-53 AI overlays | NIST's project page says COSAiS was renamed "SP 800-53 Control Overlays for Super Intelligence Systems (COSIS)" on 2026-10-20 after a 2026-09-29 executive order; drafts NISTIR 8605 and 8605A released 2026-12-11, comments to 2027-02-12; an agentic-systems volume planned for 2027 | UNVERIFIED rename (one page fetch, not corroborated) | Governance mapping; cite as "COSAiS, reportedly renamed COSIS" |
| NIST IR 8596 Cyber AI Profile | Still a preliminary draft; Secure / Defend / Thwart focus areas | 2025-12-16, unchanged | Crosswalk in the maturity model |
| CISA and partners, Careful Adoption of Agentic AI Services | partner-agency copy modified; low-risk first, gradual autonomy, human approval for irreversible actions | 2026-04/05; copy modified 2026-09-10 | Gating rule and roadmap promotion gates |
| MITRE ATLAS | Agentic techniques added through 2026; one vendor post claims v2026.09 with 120 techniques; counts conflict | UNVERIFIED counts | UC-06 and UC-25 coverage axis |
| OWASP Top 10 for Agentic Applications | ASI01-ASI10 | 2025-12-09 | Tier 0 threat model; Tier 8 correlation |
| OpenTelemetry GenAI conventions | Moved to a dedicated repo; still Development status | 2026-06-12 | Export format only, not a dependency |
| EU AI Act | Digital Omnibus deferral of high-risk obligations; formal adoption not confirmed in this pass | provisional | Governance mapping |
| Community DE AI Maturity Framework | L0-L3 across ten dimensions; AI maturity should trail DE maturity | updated 2026-12-23 | Closest peer; crosswalked in the maturity model |

---

## What the Detection Content Did

Read from the Security Detections MCP index (snapshot 2026-12-30); rule
creation dates are not exposed, so "new" is inferred from content and the
source posts.

- **Agentic Offensive Frameworks family.** Elastic: framework User-Agent,
  probe marker in web request, host artifacts, and "framework source IP
  observed in another detection alert". Splunk ESCU: intent-identifier
  command lines and section-banner echo patterns (Anomaly).
- **GenAI tool as attack surface.** Elastic endpoint rules with EDR-agnostic
  data sources: AI CLI with permission bypass, GenAI process reading
  sensitive files or reaching unusual domains, unusual process modifying a
  GenAI config file, instruction-file poisoning, and escalation of any
  alert whose process or parent is a GenAI utility.
- **AI-platform audit.** First-seen MCP server or connector, tool diversity,
  leaked credentials in prompts; Copilot and MCP keyword rules that are
  easy to evade (keep as hunts).
- **Supply chain.** Shai-Hulud content is cross-vendor; the newest rules
  generalize to "secret read then IMDS within a minute".
- **Email.** Sublime detects content addressed to AI mail and calendar
  assistants (hidden instructions, Unicode tag characters).
- **AI inside the rule.** Elastic's COMPLETION rules pre-filter, redact,
  and aggregate deterministically, then ask a model for a verdict and alert
  only above a confidence threshold. This is the first public evidence of
  AI as a rule-engine component; this repository gates it in
  [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md).
- **Sigma** carries only two AI-adjacent rules in the index; the SigmaHQ
  README lists ATR (Agent Threat Rules) as an exportable format.
- **Not found:** agent-to-agent protocol abuse, memory poisoning, agent
  OAuth consent in SaaS, generic exploit-tempo detection beyond one Elastic
  hunt, and any public validation set with measured FP and FN for agentic
  framework traffic.

---

## What the Practitioners Said

| Voice | Position | Date and label |
|---|---|---|
| Florian Roth (Nextron, Sigma) | "The central problem is an asymmetry in the cost of being wrong"; broad autonomy for investigation and evidence collection, strong guarantees before changing production; separate the reasoning agent from the actuator with a policy layer | 2026-08-12, PRACTITIONER-OPINION |
| Dave Chismon (UK NCSC) | "All defensive problems are political problems"; rate each automated action on potency, scope, criticality, rollout confidence, recoverability; validate in audit mode first | 2026-09-21, PRACTITIONER-OPINION |
| Anton Chuvakin (Google Cloud) | Five agentic-SOC pillars first; automating broken process generates "chaos at machine speed"; buy the AI SOC engine; four-condition vulnpocalypse test | 2025-12-03 and 2026-05, PRACTITIONER-OPINION |
| David Kennedy (Binary Defense, TrustedSec) | AI gives attackers speed and defenders clarity; data quality decides AI quality; behavior and deception beat automation (publisher summary only); company repositioned around an agentic SOC platform | 2025-11-13 PRACTITIONER-OPINION; 2026-05-14 VENDOR-CLAIM |
| Allie Mellen (Forrester) | Task-oriented AI over general agents; the analyst stays accountable | 2025-05-21, PRACTITIONER-OPINION |
| Rob T. Lee (Dragos) | "The ratio of attack velocity to detection velocity is the problem" | 2025-12-19, PRACTITIONER-OPINION |
| Rich Mogull (CSA) | The vulnpocalypse exposure is the deployment gap: inventory, patch velocity, segmentation | 2026-04-08, PRACTITIONER-OPINION |
| David Dalling (Splunk) | The bottleneck shifts "from finding to validating"; measure validation speed | 2026-06-11, VENDOR-CLAIM |
| Simon Willison | Lethal trifecta: private data, untrusted content, external communication; remove a leg | 2025-06-16, PRACTITIONER-OPINION |
| Juan Pablo Castro | Credits Chuvakin with coining "vulnpocalypse" and adds patching friction; this repository does not credit any individual with coining the term | 2026-07-18, PRACTITIONER-OPINION |

Consensus: fundamentals and data quality first; a human stays accountable
for consequential actions; behavior beats IOCs because variants are cheap;
validation is the bottleneck; detection-as-code is the substrate for safe
AI authoring. Disagreement: pace of autonomy (Lee and most vendors versus
Mellen, NCSC, Roth, Chuvakin), build versus buy, and whether detection or
remediation answers the vulnpocalypse. The maturity model's positions on
each are in its section 8.

---

## Evidence Ledger

| Claim | Label | Date | Source |
|---|---|---|---|
| More than 15,000 behavior alerts from 4 suspected agentic sessions on 8 hosts; peak 33 alerts/min; per-operation blocking did not stop sessions | OBSERVED | 2026-12-11 | [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) |
| CyberStrikeAI in AWS: 8 identities, 4 accounts, 16 days; 56 calls in 141 ms; all 78 alerts medium or low; 14-day return | OBSERVED (AI role inferred) | 2026-11-13 | [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) |
| Five agentic frameworks: 2-25 s bursts; human approval off by default in three; route changes when blocked; Storm-0940 attribution relayed | VENDOR-CLAIM (primaries not fetched) | 2026-11-13 | [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) |
| CAIRN and PentAGI in the wild; `exploit_agent` diffs patches and exploits with no human in the loop; frameworks "trade stealth for speed" | OBSERVED and PREDICTED | 2026-11-16 | [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) |
| Zero-days about 8/month (2025), about 11/month (2026 to Aug), 22 in Aug 2026; hundreds of non-functional LLM PoCs after the PHP disclosure | OBSERVED | 2026-11-16 | GTIG, above |
| DPRK actor modified `.claude/settings.json` to fetch a backdoor; LLMjacking fraud above $100k in a day; LiteLLM CVE-2026-40217 | OBSERVED | 2026-11-16 | GTIG, above |
| GTIG had not yet seen fully autonomous pipelines in the wild (superseded in November) | OBSERVED (secondary) | 2026-09-08 | [Help Net Security](https://www.helpnetsecurity.com/2026/09/08/ai-agents-cyberattacks-automation-google-research/) |
| "From assistant to orchestrator"; exploit foundries; ~30 AI vendors attacked via eval sandboxes; "autonomy and severity are separate" | OBSERVED (vendor-reported) | 2026-09 | [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026) |
| Infostealer-to-login about 8 minutes in some cases; 23 RMM abuse findings; attackers operate through trusted AI apps | OBSERVED (vendor report) | 2026-11-04 | [Elastic threats, etc](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust) |
| Autonomous agent breached a dataset pipeline in about 17,600 actions; hosted APIs refused forensic payload analysis | OBSERVED (relayed; verify primaries) | 2026-07-31 | [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) |
| Benign coding agents trip adversary rules; credential access 56.2% of blocking hits | OBSERVED (short window) | 2026-06 telemetry | [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry) |
| Mean time-to-exploit about -7 days; exploits 32% of initial access | OBSERVED (vendor telemetry) | 2026-03-24 | [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) |
| More than 10,000 high or critical findings from frontier-model discovery | VENDOR-CLAIM | 2026-05 | [Anthropic Glasswing](https://www.anthropic.com/research/glasswing-initial-update) |
| Vulnpocalypse needs all four: volume, exploit speed, exploitation volume, damage | PRACTITIONER-OPINION | 2026-05 | [Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/) |
| VulnOps as a standing function; open-weight Mythos-class capability in 6-12 months | VENDOR-CLAIM and PREDICTED (self-declared AI-generated, unreviewed) | 2026-06-04 | [CSA whitepaper](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_whitepaper_AI_Vulnpocalypse_Defense_Crisis_20260604-csa-styled.pdf) |
| 143 GenAI-domain SIEM rules in Elastic 9.6 | VENDOR-CLAIM | 2026-11-23 | [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) |
| Agentic SOC benchmark caps answers without required tool evidence | VENDOR-CLAIM | 2026-08-05 | [Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) |
| Evaluation must examine investigation trajectories; self-revising configs ranked last in 5 of 6 pairs | OBSERVED (research) | 2026-12 | [Alert-Bench, arXiv 2612.08243](https://arxiv.org/pdf/2612.08243) |
| LLM-generated Sigma: 95.9% syntax validity vs 8.9% exclusion parity | OBSERVED (research) | 2025 | [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) |
| SOC agents: evaluate on seven axes; most pilot, few see results without structured evaluation | PREDICTED (analyst, sponsored secondary) | 2026-09-09 | [Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/) |
| SOCs will have 50% more engineers than analysts by 2028 | PREDICTED (analyst) | 2026 | [BleepingComputer](https://bleepingcomputer.com/news/security/gartner-predicts-socs-will-have-50-percent-more-engineers-than-analysts-by-2028) |
| About 10% of SOCs say AI delivered excellent value | OBSERVED (survey, secondary) | 2026-06 | [The Hacker News on SOC-CMM](https://thehackernews.com/2026/06/only-10-of-socs-say-theyre-getting.html) |
| 83% use AI tools, 42% trust them for tuning; 42% run full CI/CD for detections | OBSERVED (survey; UNVERIFIED against the gated PDF) | 2026-06-03 | [SANS State of DE 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) |
| SIEM took about 15 minutes to surface alerts against an attack every 8 seconds | VENDOR-CLAIM (sponsored) | 2026-12-07 | [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html) |
| Per-PR emulation with a run marker searched in SIEM results | VENDOR-CLAIM | 2026-10-15 | [1Password](https://1password.com/blog/ai-driven-adversary-emulation) |
| Defensive AI's harder job: autonomy scales with reversibility | PRACTITIONER-OPINION | 2026-08-12 | [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) |
| Rate automated actions on five factors; validate in audit mode | PRACTITIONER-OPINION | 2026-09-21 | [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) |
| Agentic SOC needs five pillars; buy, do not build, the engine | PRACTITIONER-OPINION | 2025-12-03 | [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) |
| AI speed for attackers, clarity for defenders; behavior and deception | PRACTITIONER-OPINION (publisher summary) | 2025-11-13 | [Abnormal podcast](https://abnormal.ai/resources/podcasts/ai-future-of-cyber-defense-dave-kennedy) |
| Binary Defense repositions around an agentic SOC platform | VENDOR-CLAIM | 2026-05-14 | [BusinessWire](https://www.businesswire.com/news/home/20260514274972/en/) |
| COSAiS reportedly renamed COSIS; NISTIR 8605 and 8605A drafts | STANDARD (UNVERIFIED rename) | 2026-10-20, 2026-12-11 | [NIST](https://csrc.nist.gov/projects/cosais) |
| Community DE AI maturity framework: AI maturity trails DE maturity | PRACTITIONER-OPINION | 2026-12-23 | [infosecb.github.io](https://infosecb.github.io/detection-engineering-ai-maturity/levels/) |
| Prompt injection via a log field can steer a SOC agent | OBSERVED in research (snippet; paper unreadable on fetch) | 2026 | [NDSS WOSOC](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf) |
| OTel GenAI agent and MCP spans still Development status | STANDARD | 2026-06 | [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) |

---

## Weak Evidence and Not Researched

Weak or secondhand:

- **Florian Roth on LLM-written Sigma.** Only one Roth post on AI was found
  (2026-08-12). Nothing was found on LLM-written Sigma rules or SigmaHQ
  policy toward AI-authored pull requests.
- **David Kennedy** is represented only through a podcast publisher summary
  (2025-11-13, no first-person quote retrieved) and a company press release
  (2026-05-14). No direct statement on agentic offense was found.
- **Chuvakin's** primary vulnpocalypse post and his co-authored "When
  Marketing Fails" piece were not retrieved (one source returned 403); the
  four-condition definition is cited from a syndicated copy.
- **Coinage of "vulnpocalypse"** is not established; one commentator credits
  Chuvakin, CSA cites its own April 2026 briefing. No individual is credited
  here.
- **NIST overlay rename** (COSAiS to COSIS) and the referenced executive
  order come from one NIST page fetch and are UNVERIFIED.
- **ATLAS release numbers and technique counts** conflict across sources.
- **CSA vulnpocalypse whitepaper** is self-declared AI-generated and not
  formally reviewed; the DBIR, GreyNoise, NVD backlog, Sophos CTU, Big
  Sleep, AIxCC, and XBOW figures relayed through it were not verified
  against primaries.
- **GTG-1002** autonomy estimate is vendor-only, without IOCs, and disputed.
- **The Hugging Face / OpenAI sandbox-escape incident** is relayed by
  Elastic; the primaries were not fetched.
- **Agentic framework attributions** (Storm-0940 using ARTEX; GTIG IR
  sightings of four frameworks) come via Elastic.
- **Gartner and SANS figures** are from secondary or vendor-hosted
  summaries; the primaries are gated.
- **Vendor research file gap:** the vendor track's findings 8-22 were lost
  in the research run; only findings 1-7 and its implications survived.
- **Arctic Wolf's announced intent to acquire RAD Security** (2026-12) was
  seen in search results only; no source link was retained, so it is not in
  the vendor table.
- **ES|QL feature status** (CHANGE_POINT, INLINE STATS, FORK, COMPLETION,
  RERANK) conflicts between documentation snippets and earlier repository
  text; every status in this repository says "verify against release
  notes".
- **Machine-speed thresholds** (burst sizes, windows) have no tuned public
  evidence; every Tier 7 threshold is a hypothesis.

Not researched in this pass:

- **ATT&CK v19 and later releases.** v19 facts (Stealth and Defense
  Impairment split, Detection Strategy counts) come from the 2026 H2
  review, not this pass. Corpus content shows technique IDs in a newer
  scheme (T1685, T1686.001) that suggest a further version change; not
  verified.
- **detectionexplorer.io.** The detections page and API docs are
  client-rendered and returned only a title to the research tooling, so the
  public-corpus numbers were read from the Security Detections MCP index
  instead, and the August 2026 Detection Explorer counts were not
  refreshed.
- Google Cybersecurity Forecast 2027 (not found), Microsoft Ignite 2026
  announcements, Google SecOps 2026 release notes, OpenAI threat reports,
  Microsoft and Unit 42 late-2026 reports, OWASP LLM Top 10 revisions since
  August, SOC-CMM's own AI additions, SigmaHQ 2026 release notes, the
  Forrester Wave, and git-log dating of the public rule repositories.
- Practitioners not found at all: Olaf Hartong, David French, Alex
  Teixeira, Kostas Tsale, Jake Williams, Daniel Miessler, and a primary text
  from Zack Allen for this window.

---

## What Changed in This Repository

**The maturity model.** New [maturity-model/](../maturity-model/README.md)
directory: the AI-Extended DEBMM spine (DEBMM Tier 0-4 behaviors unchanged,
an A0-A4 AI delegation scale per behavior, and the gating rule that
delegation may not exceed what the underlying DEBMM behavior supports, with
production changes capped by reversibility), a
[reference architecture](../maturity-model/reference-architecture.md) with
Elastic as the worked example, a [roadmap](../maturity-model/roadmap.md)
with promotion gates and demotion triggers, and a self-assessment sheet.
The roadmap replaces the former deployment roadmap and the build order of
the former detection program building blocks guide.

**Use cases: 36 to 20.** Seventeen use cases survive (most rewritten, with
new titles and a Maturity Placement section), three are new, and nineteen
were merged or retired. Numbers are never reused. The full mapping table
lives in the [use case index](../use-cases/README.md).

| Survivor | Absorbed |
|---|---|
| UC-01 Detection Portfolio Health and Drift | UC-04 (rule side), UC-05; CORR-4D, 4E, 6G |
| UC-03 Disposition-Driven Rule Tuning | UC-02, UC-30 (as the A3 mode) |
| UC-06 Detection Coverage Confidence | UC-09; AI-stack coverage axis |
| UC-11 AI Triage and Investigation | UC-14; tool governance from UC-13 (retired) |
| UC-12 Correlated Incident and Agentic Session Reconstruction | agentic-session triage |
| UC-18 Detection Review Gate for AI-Era Content | UC-16, UC-31 (AI provenance) |
| UC-19 Grounded Detection Authoring | UC-17, UC-34; note from UC-24 (retired as commodity) |
| UC-20 SOC Agent Oversight and Autonomy Calibration | verdict-drift proposal |
| UC-22 Detection Program Maturity Assessment and Reporting | UC-10 |
| UC-25 AI Agent, MCP, and Coding-Agent Activity Detection | agent-spawned alert disambiguation |
| UC-26 Continuous Detection Validation | UC-23 |
| UC-27 Log Source Onboarding and Field Drift | parser side of UC-04 |
| UC-35 Threat-Informed Detection Backlog | UC-07, UC-08, UC-21 |
| UC-15, UC-28, UC-33, UC-36 | updated in place |
| **New:** UC-37 Exposure-Window Compensating Detection; UC-38 Reversibility-Gated Response Recommendation; UC-39 LLM-in-the-Rule | -- |

UC-29 (SIEM cost and data tiering) moved to the data foundations
prerequisite and the cost models because it failed the honest boundary;
UC-32 (entity behavior profile) became the
[entity behavior profile concept](../concepts/entity-behavior-profile.md)
because its core is deterministic and AI is its consumer.

**Correlation catalog: 55 to 40 rules.** Twenty-nine rules survive (26 were
merged into survivors, moved to UC-01 or the entity profile concept, or
retired as noise generators: off-hours, unusual ports, proxy policy
violations, the insider composite). Two new tiers add eleven rules, all
ES|QL and all labelled "unvalidated design -- test before production":
[Tier 7 agentic operator tempo](../correlation-rules/tier7-agentic-tempo/)
(host alert burst, intent-ID recurrence, cloud API burst and bulk read per
principal, multi-identity from one source, short-lived service-account
churn, dormant return over an adaptive window) and
[Tier 8 agent plane](../correlation-rules/tier8-agent-plane/) (risky outcome
under AI-agent ancestry that is never auto-closed for a trusted parent,
agent config change followed by execution or egress, AI CLI with
permission-bypass flags from a non-interactive parent, AI credential theft
to anomalous model usage, MCP tool-call rate deviation with corroboration).
Cross-cutting fixes in every survivor: alerts closed by triage agents still
count, tactic logic keyed to technique IDs and ATT&CK v19, no rule-name
substring matching, generic EDR, and adaptive windows where the 14-day
return evidence applies. See the
[catalog](../correlation-rules/correlation-rule-catalog.md).

**Prerequisites: a sixth pillar.**
[Pillar 06 Agent Infrastructure](../prerequisites/06-agent-infrastructure.md)
covers agent identity, scoped credentials, approval gates, the agent audit
log, the evaluation harness, securing the defender AI stack, and a
self-hosted model for incident response. The other pillars were re-keyed to
DEBMM tiers and delegation levels; the readiness checklist became per-tier
gates.

**Concepts.** New
[Agentic Offense for Detection Engineers](../concepts/agentic-offense-for-detection-engineers.md);
correlation guidance consolidated into
[Alert Correlation Patterns](../concepts/alert-correlation-patterns.md);
scoring docs consolidated into
[Signal Quality Scoring](../concepts/signal-quality-scoring.md); the
adversarial AI doc gained attacks on the defender AI stack and a corrected
PROMPTFLUX attribution (GTIG, 2025-11, experimental).

**Docs.** [Threat Priorities 2027](threat-priorities-2027.md) replaces the
late-2026 edition (re-ranked, new agentic, exposure-window, AI supply chain,
LLMjacking, and defender-stack items). The
[2026 H2 Research Review](2026-h2-research-review.md) stays as a historical
record. The entity context example moved to
[examples/entity-behavior-profile](../examples/entity-behavior-profile/).
Examples throughout are Elastic-first with a generic EDR.

---

## When to Refresh in 2027

- **On publication:** each Elastic "threats, etc" quarterly report (next
  expected around Q1 2027); GTIG AI threat tracker updates; Anthropic threat
  intelligence reports. Re-score Threat Priorities items 1, 2, 4, 8, and 9.
- **On any major release:** ATT&CK (verify v19 and whatever the T1685-style
  IDs indicate), ATLAS calendar releases, OWASP agentic guidance, MCP
  specification revisions, OpenTelemetry GenAI conventions reaching stable,
  Elastic minor releases (ES|QL feature status for COMPLETION, FORK,
  CHANGE_POINT, INLINE STATS).
- **Regulatory dates:** NIST SP 800-53 AI overlay comment close
  (2027-02-12) and any agentic-systems volume; NIST IR 8596 public draft; EU
  AI Act omnibus adoption and the 2027-12-02 high-risk date.
- **Evidence that would change the model:** a public validation set for
  agentic framework traffic with measured FP and FN; published false-merge
  rates for LLM alert grouping; independent measurement of AI SOC
  false-negative rates; evidence that agentic frameworks have gained stealth
  (which would demote Tier 7 fingerprint and tempo rules relative to
  behavior chains); broad damage that satisfies the fourth vulnpocalypse
  condition.
- **First searches next time:** Roth and Kennedy primary statements;
  Chuvakin's primary posts; detectionexplorer.io through a real browser or
  an export; Google Forecast 2027; Microsoft and Google late-2026 releases;
  SANS and Gartner primaries.
- **At minimum:** quarterly re-scoring of the threat priorities and a full
  review by mid-2027.
