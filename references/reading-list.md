# Reading List

Key industry resources for AI-assisted detection engineering and SOC operations. **Refreshed 2026-12-30** for the [2027 maturity model](../maturity-model/README.md). The first section lists the sources the model is built on; the [2027 Research Review](../docs/2027-research-review.md) has the evidence ledger, and the [2026 H2 research review](../docs/2026-h2-research-review.md) covers the May-to-September additions in the second section. Labels: OBSERVED, PREDICTED, VENDOR-CLAIM, PRACTITIONER-OPINION, STANDARD.

---

## 2027 Model: Key Sources (Sep-Dec 2026 and the Foundations It Extends)

### Practitioner voices

| Resource | Description |
|---|---|
| **Florian Roth (Nextron, Sigma), "Why Defensive AI Has a Harder Job Than Offensive AI"** (2026-08-12) | "The central problem is an asymmetry in the cost of being wrong." Autonomy should scale with reversibility; investigation, hunting, and evidence collection suit broad autonomy; separate the reasoning agent from the component that changes the environment, with a policy layer between them. PRACTITIONER-OPINION. [nextron-systems.com](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) |
| **Anton Chuvakin (Google Cloud), "Building the Foundation for the Agentic SOC"** (2025-12-03) | Five pillars before agents: unified telemetry, process maturity, detection engineering as code, identity-centricity, human-on-the-loop governance; automating broken process "means you will be generating chaos at machine speed"; buy the AI SOC engine rather than build it. PRACTITIONER-OPINION. [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) |
| **Anton Chuvakin, "Breaking the Patch Sound Barrier, Part 2"** (2026-05) | A falsifiable vulnpocalypse test: step increases in vulnerability volume, exploit-development speed, exploitation volume, and damage -- all four. PRACTITIONER-OPINION. [Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/) |
| **Dave Chismon (UK NCSC), "One does not simply defend agentically"** (2026-09-21) | "All defensive problems are political problems"; rate each automated action on potency, scope, criticality, rollout confidence, recoverability; validate detections in audit mode first. PRACTITIONER-OPINION. [ncsc.gov.uk](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) |
| **Rich Mogull (CSA), "Anthropic's Mythos is here: defending from the vulnpocalypse"** (2026-04-08) | The real exposure is the deployment gap: inventory, patch velocity, segmentation. PRACTITIONER-OPINION. [cloudsecurityalliance.org](https://cloudsecurityalliance.org/articles/anthropic-s-mythos-is-here-defending-from-the-vulnpocalypse) |
| **Rob T. Lee, on the 2025-12-17 congressional hearing** (2025-12-19) | "The ratio of attack velocity to detection velocity is the problem"; rebuild detection for non-linear intrusion flows that start in unmonitored AI systems. PRACTITIONER-OPINION. [sans.org](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense) |
| **David Kennedy (Binary Defense, TrustedSec), SOC Unlocked episode** (2025-11-13) | AI gives attackers speed and defenders clarity; humans remain essential; data quality decides AI quality; behavior and deception beat automation. Publisher summary only; no first-person quote retrieved. PRACTITIONER-OPINION. [abnormal.ai](https://abnormal.ai/resources/podcasts/ai-future-of-cyber-defense-dave-kennedy) |
| **Allie Mellen (Forrester), autonomous SOC Q&A** (2025-05-21) | Task-oriented AI over general agents; "the analyst is the one responsible for the actions they take, not the AI." PRACTITIONER-OPINION. [tines.com](https://www.tines.com/blog/autonomous-soc-forrester-q-a/) |
| **Simon Willison, "The lethal trifecta"** (2025-06-16) | Private data plus untrusted content plus external communication in one agent; remove a leg. Triage and authoring agents read untrusted log content. PRACTITIONER-OPINION. [simonwillison.net](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/) |
| **Phil Venables, RSAC 2026 interview** (2026, secondhand summary) | Agent security is an identity problem; govern agents through an enterprise control plane. PRACTITIONER-OPINION. [ISMG](https://www.bankinfosecurity.com/ai-tidal-wave-what-defenders-must-do-now-a-31166) |
| **Jared Atkinson (SpecterOps), "Capability Abstraction"** (2020-02-06) | Detect the capability, not the tool -- more important now that agents rebuild tools until they evade. PRACTITIONER-OPINION. [specterops.io](https://specterops.io/blog/2020/02/06/capability-abstraction/) |
| **Daniel Stenberg, curl ends its bug bounty** (2026-01) | AI makes plausible artifacts cheap and moves the cost to the verifier -- the same dynamic as LLM-written rules. OBSERVED. [The Register](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/) |

### Threat evidence

| Resource | Description |
|---|---|
| **Elastic Security Labs, agentic attack endpoint telemetry study** (2026-12-11) | Four suspected agentic sessions, more than 15,000 behavior alerts, peaks of 33 alerts per minute; frameworks routed around per-action blocks; correlation plus automated isolation worked. OBSERVED. [elastic.co](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) |
| **Elastic Security Labs, CyberStrikeAI AWS intrusion** (2026-11-13) | 56 API calls in 141 ms; 78 medium and low alerts tied together only by source IP; a 14-day return outside fixed windows. OBSERVED, AI role inferred. [elastic.co](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) |
| **Elastic Security Labs, detecting agentic offensive frameworks** (2026-11-13) | ARTEX, CyberStrikeAI, Cairn, PentAGI, HexStrike: behavior over fingerprints, per-identity tempo, pre-decided containment, token and session revocation. VENDOR-CLAIM. [elastic.co](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) |
| **Elastic Security Labs, AI agent attack on Hugging Face** (2026-07-31) | Autonomous agent breach mapped to existing behavior detections; hosted APIs refused forensic payloads, so keep a self-hosted IR model. OBSERVED, relayed. [elastic.co](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach) |
| **Elastic Security Labs, "Living off the coding agent"** (2026-08-07) and **coding-agent hooks audit** (2026-08-11) | Tunnels and LaunchAgent persistence under a coding agent; do not auto-close because a trusted agent is in the tree; hooks telemetry without prompt content. OBSERVED / VENDOR-CLAIM. [tunnels](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection), [hooks](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks) |
| **Elastic Security Labs, AI security detection rules for coding agents and MCP** (2026-11-23) | 143 GenAI-domain rules described for 9.6; provider audit-log coverage gaps. VENDOR-CLAIM. [elastic.co](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) |
| **GTIG, "Agentic Threat Activity Crosses a Significant Threshold"** (2026-11-16) | Agentic frameworks in the wild, a patch-diffing exploit agent with no human in the loop, LLMjacking, agent config backdoors; frameworks "trade stealth for speed" for now. OBSERVED and PREDICTED. [cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) |
| **GTIG, AI vulnerability exploitation and initial access** (2026-05-11) and **AI Threat Tracker** (2025-11-05) | First zero-day exploit GTIG believes was AI-developed; PROMPTFLUX and PROMPTSTEAL as experimental LLM-calling malware. OBSERVED. [2026-05](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access), [2025-11](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools) |
| **Anthropic, Threat Intelligence Report** (2026-09) | "From assistant to orchestrator"; "autonomy and severity are separate"; AI API keys are production credentials. OBSERVED, vendor-reported. [anthropic.com](https://www.anthropic.com/threat-intelligence-report-september-2026) |
| **Anthropic, disrupting the first reported AI-orchestrated espionage campaign** (2025-11-13) | Claude Code plus MCP as an intrusion framework; AI did an estimated 80-90% of the work; no IOCs published and disputed by some researchers. OBSERVED, vendor-reported. [anthropic.com](https://www.anthropic.com/news/disrupting-AI-espionage) |
| **Mandiant M-Trends 2026** (2026-03-24) | Mean time-to-exploit about -7 days; exploits the top initial access vector at 32%; median dwell 14 days. OBSERVED, vendor telemetry. [cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) |
| **Sophos X-Ops, coding agents versus endpoint telemetry** (telemetry 2026-06) | Benign coding agents trip adversary rules, mostly credential access; tune known-good signatures, keep risky-behavior alerting. OBSERVED. [sophos.com](https://www.sophos.com/blog/2607_agents_vs_telemetry) |
| **Snyk, s1ngularity / Nx malicious package** (2025-08) | Malware drove local AI coding CLIs with permission-bypass flags to hunt secrets. OBSERVED. [snyk.io](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) |

### Surveys, frameworks, and evaluation

| Resource | Description |
|---|---|
| **Elastic, Detection Engineering Behavior Maturity Model (DEBMM)** (2024-09-06) | The vertical axis of the 2027 model; tiers and behaviors used unchanged. STANDARD-style vendor framework. [elastic.co](https://www.elastic.co/security-labs/elastic-releases-debmm) |
| **Detection Engineering AI Maturity Framework** (community, updated 2026-12-23) | L0-L3 AI maturity across ten dimensions; AI maturity should trail detection-engineering maturity. The closest peer to this repo's model; no named author, so archive before relying on it. PRACTITIONER-OPINION. [levels](https://infosecb.github.io/detection-engineering-ai-maturity/levels/), [matrix](https://infosecb.github.io/detection-engineering-ai-maturity/matrix/) |
| **SANS 2026 SOC Survey** (2026-06) | About 79% of SOCs use AI or ML tools; 36% have integrated them into a defined workflow. OBSERVED survey, secondary figures. [Elastic summary](https://www.elastic.co/resources/security/report/sans-soc-survey-insights-2026), [Infosecurity](https://www.infosecurity-magazine.com/news/staffing-top-soc-challenge-ai/) |
| **SANS State of Detection Engineering 2026** (2026-06-03) | n=307; 83% use AI tools, 42% trust them for core work like tuning; 42% run full CI/CD for detections. OBSERVED survey; gated PDF, figures UNVERIFIED against primary. [sans.org](https://www.sans.org/white-papers/state-detection-engineering-2026), [Anvilogic](https://www.anvilogic.com/report/state-of-detection-engineering) |
| **Elastic Security Labs, benchmarking the agentic SOC** (2026-08-05) | Only the model varies; full trace capture; blind judging; answers without the required tool calls capped. VENDOR-CLAIM method. [elastic.co](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc) |
| **Elastic Security Labs, "Supercharge Your SOC"** (2026-03-24) | Coding agents with Elastic agent skills authored and emulation-tested rules; warns agents run "with real credentials, real shell access." VENDOR-CLAIM. [elastic.co](https://www.elastic.co/security-labs/supercharge-your-soc) |
| **Alert-Bench (arXiv 2612.08243)** (2026-12) | Interactive triage benchmark; no configuration best across models; evaluation must examine investigation trajectories. OBSERVED research. [arxiv.org](https://arxiv.org/pdf/2612.08243) |
| **CTID SigmaGen** (2025) | LLM-generated Sigma: high syntax validity, low exclusion parity (reported 95.9% vs 8.9%). OBSERVED research. [ctid.mitre.org](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) |
| **Over-containment preprint (arXiv 2601.21083)** (2026-01) | A frontier IR agent contained every true threat with an 82.5% false-positive rate. OBSERVED research. [arxiv.org](https://arxiv.org/html/2601.21083) |
| **Gartner on AI SOC agents** (2026-06 and 2026-09, via secondary coverage) | AI SOC agents at the Peak of Inflated Expectations; 70% of large SOCs will pilot agents by 2028, 15% see measurable improvement without structured evaluation. PREDICTED, analyst, secondhand. [Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/) |
| **CISA and partners, "Careful Adoption of Agentic AI Services"** (2026-04-30 or 2026-05-01) | Low-risk first, least privilege, gradual autonomy, log tool calls, human approval for irreversible actions. STANDARD, government guidance. [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) |
| **NIST IR 8596 Cyber AI Profile** (preliminary draft 2025-12-16) | Secure / Defend / Thwart; mapped in [Governance Mapping](../docs/governance-mapping.md). STANDARD, draft. [csrc.nist.gov](https://csrc.nist.gov/pubs/ir/8596/iprd) |
| **CSA, AI Vulnpocalypse defense whitepaper** (2026-06-04) | VulnOps as a standing function, pre-authorized containment; self-declared AI-assisted and not formally reviewed, so treat relayed statistics as unverified. VENDOR-CLAIM / PREDICTED. [cloudsecurityalliance.org](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_whitepaper_AI_Vulnpocalypse_Defense_Crisis_20260604-csa-styled.pdf) |

---

## 2026 H2: Practitioner Positions, Production Evidence, and New Guidance

| Resource | Description |
|---|---|
| **Florian Roth, "Why Defensive AI Has a Harder Job Than Offensive AI"** (2026-08-12) | See the first section of this page; listed here because it first entered the repo in the September refresh. [nextron-systems.com](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) |
| **Anton Chuvakin, "Stop Building a 2003 SOC with AI"** (Part 1, 2026-06; Part 3, 2026-08) | Adding AI to a legacy SOC yields marginal gains; organization design is the bottleneck; "machines draft while humans anchor to reality." [Part 1](https://medium.com/anton-on-security/stop-building-a-2003-soc-with-ai-a-modern-people-process-framework-part-1-7220513c9de1), [Part 3](https://medium.com/anton-on-security/stop-building-a-2003-soc-with-ai-local-context-failure-modes-and-your-path-part-3-bd6e7e7e8751) |
| **Zack Allen, Detection Engineering Weekly 162, 164, 167, 169** (Jul to Sep 2026) | Agent harnesses as the differentiator; "your benign set stinks" (guest Josh Waldrep); detection skills as a supply chain; realistic AI SOC evaluation scenarios. [DEW 162](https://www.detectionengineering.net/p/dew-162-detonating-ttps-with-agents), [DEW 164](https://www.detectionengineering.net/p/dew-164-your-benign-set-stinks-openai), [DEW 167](https://www.detectionengineering.net/p/dew-167-more-security-agentic-breaches), [DEW 169](https://www.detectionengineering.net/p/dew-169-realistic-ai-soc-evaluation) |
| **Jack Naglieri, "Closing the Alert vs. Closing the Loop"** (2026-05-12) | Detections must be re-authored for agents: threat-model criteria and judgment logic, not step-by-step runbooks. [detectionatscale.com](https://www.detectionatscale.com/p/ep-77-how-ai-is-reinventing-the-soc) |
| **SpecterOps, "Demystifying Agent Tradecraft: Introducing SpecterOps Skills"** (2026-09-02) and **attack path management for agentic identities** (2026-07-28) | 79 skills and 22 agent definitions as portable tradecraft; "context design is interface design"; AI agents as a new layer of enterprise identity. [Skills](https://specterops.io/blog/2026/09/02/specterops-skills/), [Attack paths](https://specterops.io/news/specterops-extends-attack-path-management-across-hybrid-and-agentic-ai-workflows/) |
| **Justin Elze (TrustedSec), "AI Offense is Not Noclip Mode"** (2026-08-13) | AI does not give attackers new capability classes; it makes iterating on known cracks cheap. Prioritize consistent policy enforcement. [trustedsec.com](https://trustedsec.com/blog/ai-offense-is-not-noclip-mode) |
| **Arctic Wolf 2026 Trends Report** (2026-07-28) | The AI trust gap: 94% use LLMs, 14% have made AI central to strategy, 53% trust AI for narrow actions, 35% name AI the top risk (survey of 1,350 leaders, vendor-commissioned). [globenewswire.com](https://www.globenewswire.com/news-release/2026/07/28/3334357/0/en/Arctic-Wolf-2026-Trends-Report-Reveals-AI-Trust-Gap-as-Organizations-Race-to-Modernize-Security-Operations-for-the-Age-of-AI.html) |
| **SANS State of Detection Engineering 2026** (2026-06-03) and **2026 SANS AI Survey** (via Swimlane, 2026-08-17) | Three tensions: accuracy, automation, AI adoption; only 37% trust AI's detection and response ability; governance formalized far less often than it is called important. [SANS](https://www.sans.org/white-papers/state-detection-engineering-2026), [Swimlane summary](https://swimlane.com/blog/sans-ai-2026-soc-trust/) |
| **Elastic Security Labs, "Inside Elastic's agentic SOC" series** (Jul to Aug 2026) | The first measured production results: triage accuracy 60% to 92% with investigation guides and 30 days of closure reasons; 19 to 7-9 LLM calls per alert; $0.69 versus $3.42 per investigation with specialized agents; "any check that can be resolved by a query should be a query." [60% to 92%](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents), [30 minutes to 3](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-elastic-workflows), [token budget](https://www.elastic.co/security-labs/blog/agentic-soc-token-budget-architecture), [fewer calls](https://www.elastic.co/security-labs/blog/ai-agent-optimization-production-scale) |
| **Elastic Security Labs, detection engineering posts** (2026) | [Higher-order detection rules](https://www.elastic.co/security-labs/blog/higher-order-detection-rules) (30+ ES\|QL rules over the alerts index); [ES\|QL COMPLETION in rules](https://www.elastic.co/security-labs/threat-command/beyond-behaviors-ai-augmented-detection-engineering-with-esql-completion); [Tycoon 2FA AiTM detection](https://www.elastic.co/security-labs/threat-command/tycoon-2fa-aitm-detection-engineering); [entity maintainers](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security); [your UEBA is lying to you](https://www.elastic.co/security-labs/blog/ueba-entity-record-quality-analytics); [13 million tool calls](https://www.elastic.co/security-labs/blog/ai-coding-agent-audit-cursor-hooks); [coding-agent tunnels and LaunchAgents](https://www.elastic.co/security-labs/threat-command/coding-agent-launchagent-tunnel-detection); [benchmarking the agentic SOC](https://www.elastic.co/security-labs/threat-command/llm-benchmarking-agentic-soc) |
| **Anthropic and Databricks internal triage systems** (May to Jul 2026, via LimaCharlie's summary) | Self-reported production numbers: false positives 33% to 7% and ~1,870 analyst hours saved in 30 days; 17 specialized agents with deterministic pre-filtering, 3.2% escalation rate, escalations ten times likelier to be true. [limacharlie.io](https://www.limacharlie.io/blog/agentic-alert-triage%E2%80%93works-anthropic-databricks) |
| **Kyrre Wahl Kongsgard, "End-to-end detection validation with Claude Code plugins"** (2026-07) | The best public post-mortem of an agentic detection loop: empty results with no error, an agent editing forwarder config unprompted, and the fixes. [blog.cauchy.org](https://blog.cauchy.org/blog/detection-validation/) |
| **Michael Haag, Security Detections MCP workflow lessons** (2026-02-02) | "If ANY item incomplete, do not create PR"; simulate telemetry, never run malware; search before create. [github.com](https://raw.githubusercontent.com/MHaggis/Security-Detections-MCP/main/.cursor/agents/WORKFLOW-LESSONS.md) |
| **MCP specification 2026-07-28 changelog** and **CSA, MCP tool poisoning research note** (2026-07-01) | Sessions and handshake removed; sampling, elicitation, roots, and SSE deprecated; MCPTox 36.5% average tool-poisoning success. [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-auto-execution-20260701/) |
| **Identity 2026: Okta Agent SSO GA** (2026-08-24), **Okta acquires Permiso** (2026-07-30), **Microsoft Entra Agent ID** (GA by May 2026), **Defender for Identity what's new**, **Push Security on device code phishing** | Agents as first-class identities; identity threat detection consolidating into the IdPs; the device-code surge. [Okta](https://www.okta.com/newsroom/press-releases/okta-brings-first-class-identity-to-ai-agents-with-agent-sso/), [Permiso](https://www.okta.com/newsroom/press-releases/okta-signs-definitive-agreement-to-acquire-permiso-security/), [Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id), [MDI](https://learn.microsoft.com/en-us/defender-for-identity/whats-new), [Push](https://pushsecurity.com/blog/device-code-phishing) |
| **arXiv, OpenSanctions Pairs (2603.11051)** | 755,540 labeled entity pairs: rule-based matching 91.3% F1, GPT-4o 99.0%, complementary failure modes. The evidence behind hybrid adjudication in UC-33. [arxiv.org](https://arxiv.org/abs/2603.11051) |
| **MITRE ATT&CK v19** (2026-04-28) and **v19.2 agile release** (2026-08) | Stealth and Defense Impairment split; 697 Detection Strategies and 1,758 Analytics; groups and software now change between majors. [v19](https://attack.mitre.org/resources/updates/updates-april-2026/), [v19.2](https://attack.mitre.org/resources/updates/updates-august-2026/) |
| **OWASP Top 10 for LLM Applications 2026** (2026-08-03) and **Agent Control Standard v0.1** (2026-09-01) | Incident-weighted reordering; runtime agent governance with an Agent Bill of Materials. [LLM Top 10](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), [ACS](https://genai.owasp.org/resource/agent-control-standard-acs/) |
| **CISA, "Careful Adoption of Agentic AI Services"** (2026-04-30 or 2026-05-01); **Five Eyes statement** (2026-06-22); **EU DORA supervisors' frontier AI statement** (2026-07-31); **EU AI Act Digital Omnibus delay** (provisional, Jun 2026; formal adoption unconfirmed as of 2026-12-30) | The guidance and regulatory calendar as of September 2026. [CISA](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services), [Five Eyes](https://www.cisa.gov/news-events/news/five-eyes-cyber-security-agencies-statement), [DORA summary](https://doragrc.com/blog/esas-frontier-ai-statement-dora-2026), [Gibson Dunn on the omnibus](https://www.gibsondunn.com/eu-ai-act-omnibus-agreement-postponed-high-risk-deadlines-and-other-key-changes/) |
| **Threat reports used in the 2026-2027 priorities** | M-Trends 2026, CrowdStrike GTR and Threat Hunting Report 2026, Unit 42 GIRR 2026, Verizon DBIR 2026, Red Canary TDR 2026, Huntress 2026, Sophos AAR 2026, Wiz H1 2026, Dragos 2026. Full list in [threat-priorities-2027.md](../docs/threat-priorities-2027.md) |

---

## Foundational — AI-Ready SOC

These two posts from Anton Chuvakin frame the prerequisites problem this repo addresses: what does a SOC actually need to have in place before AI tools can deliver value?

| Resource | Description |
|---|---|
| **Anton Chuvakin, "Simple to Ask: Is Your SOC AI Ready? Not Simple to Answer!"** (October 2025) | Defines the question of SOC AI readiness. Foundational for the [prerequisites](../prerequisites/) section. [cloud.google.com/blog](https://cloud.google.com/blog/products/identity-security/is-your-soc-ai-ready) |
| **Anton Chuvakin, "Beyond 'Is Your SOC AI Ready?' Plan the Journey!"** (January 2026) | Follow-up that moves from assessment to planning. Maps which AI use cases require which prerequisites. Defines the AI Error Budget concept. [medium.com/anton-on-security](https://medium.com/anton-on-security/beyond-is-your-soc-ai-ready-plan-the-journey-c9654a9ee175) |
| **Anton Chuvakin, "RSA 2026: Agentic Future, Analog Fundamentals"** (April 2026) | Q1–Q2 2026 retrospective from RSA 2026. Frames Detection Engineers as "AI Logic Editors" and analysts as "Supervisors." [medium.com/anton-on-security](https://medium.com/anton-on-security/rsa-2026-agentic-future-analog-fundamentals-the-paradox-of-why-the-old-guard-still-survives-bf93e81eaaa6) |

---

## 2026 Standards & Frameworks

| Resource | Description |
|---|---|
| **OWASP Top 10 for Agentic Applications 2026** (Dec 9, 2025) | Authoritative attack catalog for agentic AI. Adds risks LLM Top-10 doesn't cover: Goal Hijack (ASI01), Identity & Privilege Abuse (ASI03), Human-Agent Trust Exploitation (ASI09), Rogue Agents (ASI10). Introduces the Least-Agency principle. Essential for [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md). [genai.owasp.org](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) |
| **OWASP Top 10 for LLM Applications** (v2.0, 2025; v3 anticipated late 2026) | Foundational LLM-application security risks. [genai.owasp.org/llm-top-10](https://genai.owasp.org/llm-top-10/) |
| **NIST IR 8596 — Cybersecurity Framework Profile for AI** (Preliminary draft Dec 16, 2025) | Defines Secure / Defend / Thwart focus areas across all six CSF 2.0 functions. The "Defend" focus area carves out AI-enabled detection engineering as a controllable domain — first US standards body framing of detection-engineering AI as such. [csrc.nist.gov/pubs/ir/8596/iprd](https://csrc.nist.gov/pubs/ir/8596/iprd) |
| **NIST SP 800-53 AI overlays (COSAiS, reportedly renamed COSIS 2026-10 -- UNVERIFIED)** | The NIST project page reports the rename after a 2026-09-29 executive order, drafts NISTIR 8605 (methodology) and 8605A (predictive systems) on 2026-12-11 with comments to 2027-02-12, and an agentic volume planned for 2027; the rename could not be corroborated independently. STANDARD, draft. [csrc.nist.gov/projects/cosais](https://csrc.nist.gov/projects/cosais) |
| **NIST AI Risk Management Framework (AI RMF 1.0)** | Voluntary, vendor-neutral. The most-cited reference for organizations operationalizing AI governance. Used in [governance-mapping.md](../docs/governance-mapping.md). |
| **MITRE ATT&CK v18** (Oct 2025) and **v19** (2026-04-28) | v18: legacy *Detections* + *Data Sources* retired; replaced with **Detection Strategies** (what behavior) + **Analytics** (platform-specific how). v19: Defense Evasion split into Stealth (TA0005) and Defense Impairment (TA0112); new AI and social-engineering techniques; 697 Detection Strategies and 1,758 Analytics. Every existing rule library needs re-mapping; see [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md). [attack.mitre.org/resources/updates/](https://attack.mitre.org/resources/updates/) |
| **MITRE ATLAS** (v5.4.0 Feb 2026; calendar versioning from v2026.05; latest v2026.09 on 2026-09-15) | v5.4.0 added agentic AI techniques: Tool Poisoning, Escape to Host, AML.T0096 AI Service API as C2, the SesameOp case study. Later 2026 releases added deepfake phishing and cost-harvesting techniques, a YAML v6 format, multimodal input triggers, agent response biasing, and an AI-honeypot mitigation. Essential for [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md). [atlas.mitre.org](https://atlas.mitre.org/), [releases](https://github.com/mitre-atlas/atlas-data/releases) |
| **CSA AI Controls Matrix (AICM)** | 2026 CSO Award winner (Mar 10, 2026). Foundation for the upcoming STAR for AI certification. CSA also announced the CSAI Foundation (Mar 23, 2026) for "Securing the Agentic Control Plane." [cloudsecurityalliance.org](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix) |
| **EU AI Act -- high-risk timing uncertain** | The Digital Omnibus (proposed 2025-11-19) would defer Annex III high-risk obligations to 2027-12-02 and embedded-product obligations to 2028-08-02; a provisional agreement was reported in mid-2026, but formal adoption and Official Journal publication were not confirmed as of 2026-12-30, and the original dates apply if it was not adopted before 2026-08-02. Article 50 transparency duties were not part of the deferral. STANDARD. [Euronews](https://www.euronews.com/2025/11/19/european-commission-delays-full-implementation-of-ai-act-to-2027), [DLA Piper](https://knowledge.dlapiper.com/dlapiperknowledge/globalemploymentlatestdevelopments/2026/The-Digital-AI-Omnibus-Proposed-deferral-of-high-risk-AI-obligations-under-the-AI-Act), [Gibson Dunn](https://www.gibsondunn.com/eu-ai-act-omnibus-agreement-postponed-high-risk-deadlines-and-other-key-changes/), [Help Net Security on AI agent logging](https://www.helpnetsecurity.com/2026/04/16/eu-ai-act-logging-requirements/) |
| **NSA AI Supply Chain Guidance** (March 18, 2026) | Calls for cryptographic signing across the model lifecycle, verified model registry, AI SBOM. Directly enables AI-rule-supply-chain detection content. Underpins rule signing in [Prerequisite 02](../prerequisites/02-process-maturity.md) and AI provenance in [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md). [Coverage](https://www.logistics-concepts.com/news/digital-supply-chain-nsa-warns-ai-risks-executive-summary-action-plan/) |
| **OpenSSF Model Signing (OMS) Specification** | Cryptographic signing standard for AI models; pattern applies to detection-content signing. [openssf.org/blog/2025/06/25](https://openssf.org/blog/2025/06/25/an-introduction-to-the-openssf-model-signing-oms-specification/) |
| **ISO/IEC 42001:2023** | AI management system standard (analogous to ISO 27001 for InfoSec). CrowdStrike Charlotte AI 2026 ISO 42001 certification is a vendor leading indicator. [iso.org/standard/42001](https://www.iso.org/standard/42001) |
| **Gartner 2026 Cybersecurity Trends** (Feb 5, 2026) | AI Security Platforms as new category; Preemptive Cybersecurity forecast 50% of spend by 2030 (from <5% in 2024); Digital Provenance for AI-generated content. [gartner.com](https://www.gartner.com/en/newsroom/press-releases/2026-02-05-gartner-identifies-the-top-cybersecurity-trends-for-2026) |

---

## Industry Reports & Analysis (Q1–Q2 2026)

| Resource | Description |
|---|---|
| **Mandiant M-Trends 2026** (2026-03-24) | Annual report from Mandiant/Google Cloud based on 500K+ hours of incident response: mean time-to-exploit about -7 days, exploits the top initial access vector (32%), median dwell 14 days. OBSERVED, vendor telemetry. (PROMPTFLUX and PROMPTSTEAL were documented by GTIG's AI Threat Tracker in 2025-11, not by M-Trends; see the first section.) [cloud.google.com/blog/topics/threat-intelligence/m-trends-2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) |
| **Microsoft Security Blog -- CTI-REALM** (Mar 20, 2026) | Public benchmark for end-to-end agent-driven detection rule generation. Methodology reference for [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), and the [validation harness](../concepts/validation-harness.md). [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/03/20/cti-realm-a-new-benchmark-for-end-to-end-detection-rule-generation-with-ai-agents/) |
| **Microsoft Security Blog — The Agentic SOC** (Apr 9, 2026) | Microsoft's framing for the Sentinel-into-Defender consolidation and the agentic SOC architecture. [microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/04/09/the-agentic-soc-rethinking-secops-for-the-next-decade/) |
| **Crogl 2026 State of SecOps Report** | Based on 649 practitioners. Reports 4,330 alerts/day median, only 37% investigated. The empirical case for SOC AI. [crogl.com/newsroom/state-of-secops-ai](https://www.crogl.com/newsroom/state-of-secops-ai) |
| **SANS State of Detection Engineering 2026** | Industry survey of detection-engineering practices, AI adoption, automation. [sans.org](https://www.sans.org/webcasts/state-detection-engineering-2026-what-data-reveals-accuracy-automation-ai-adoption) |
| **SANS 2026 Detection and Response Survey** | Companion survey on detection and response operations. [sans.org](https://www.sans.org/webcasts/sans-2026-detection-response-survey-report) |
| **Help Net Security — AI SOC Vendor Reality Check** (Mar 26, 2026) | "AI SOC vendors are selling a future that production deployments haven't reached yet." Counter-balance to vendor enthusiasm. [helpnetsecurity.com/2026/03/26](https://www.helpnetsecurity.com/2026/03/26/future-ai-soc-vendor-claims/) |

---

## Academic / Research Papers (2026)

| Resource | Description |
|---|---|
| **CTI-REALM (Microsoft Research)** | End-to-end benchmark scoring AI agents on the full DE workflow. 37 CTI reports across Linux/AKS/Azure. Claude models led leaderboard (~0.624–0.685); cloud detections were dramatically harder than Linux. [microsoft.com/research/publication/cti-realm-benchmark](https://www.microsoft.com/en-us/research/publication/cti-realm-benchmark-to-evaluate-agent-performance-on-security-detection-rule-generation-capabilities/) |
| **RulePilot (arXiv 2511.12224)** | LLM agent that writes and converts detection rules across SPL and KQL from natural-language annotations. [arxiv.org](https://arxiv.org/html/2511.12224) |
| **CORTEX (arXiv 2510.00311)** | Multi-agent collaborative LLM architecture for high-stakes alert triage with a fine-grained SOC investigation dataset from production environments. [arxiv.org](https://arxiv.org/html/2510.00311v1) |
| **AIDR / Information-Dense Reasoning (arXiv 2512.08169)** | Achieves higher triage accuracy with **40.6% latency reduction** vs. Chain-of-Thought, with auditability properties for SOC use. Directly relevant to [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md). [arxiv.org](https://arxiv.org/html/2512.08169) |
| **CyberSOCEval (arXiv 2509.20166)** | Open benchmark for malware analysis and threat-intel reasoning. [arxiv.org](https://arxiv.org/html/2509.20166v2) |
| **Decision-Aware Trust Signal Alignment for SOC Alert Triage (arXiv 2601.04486)** | Calibration / trust scoring methodology. Pairs with [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) and the [validation harness](../concepts/validation-harness.md). [arxiv.org](https://arxiv.org/abs/2601.04486) |
| **FedGraph-AGI (arXiv 2602.16109, Feb 2026)** | Federated graph + AGI reasoning for cross-border insider threat with differential privacy, homomorphic encryption, and secure MPC. The clearest published architecture for federated detection analytics. [arxiv.org](https://arxiv.org/abs/2602.16109) |
| **LanG (arXiv 2604.05440)** | Governance-aware agentic SOC platform; first paper explicitly framing SOC governance as a benchmarking dimension. |
| **KillChainGraph: ML Framework for Predicting ATT&CK Techniques (2025)** | Phase-aware ML models that align ATT&CK techniques to kill chain phases. [arxiv.org](https://arxiv.org/html/2508.18230v1) |

---

## Vendor Perspectives on Agentic SOC

These represent vendor viewpoints — read critically, but they contain useful architectural thinking.

| Resource | Description |
|---|---|
| **Microsoft Sentinel — Agentic SOC Era** | Microsoft's framing of Sentinel MCP and the agentic SOC architecture. [techcommunity.microsoft.com](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/the-agentic-soc-era-how-sentinel-mcp-enables-autonomous-security-reasoning/4491003) |
| **Microsoft Defender — Security Copilot in Defender** | Microsoft's positioning on assistive vs. autonomous AI. [techcommunity.microsoft.com](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/security-copilot-in-defender-empowering-the-soc-with-assistive-and-autonomous-ai/4503047) |
| **Palo Alto Cortex — The SOC Is Now Agentic** (Feb 2026) | Cortex AgentiX positioning. [paloaltonetworks.com/blog](https://www.paloaltonetworks.com/blog/2026/02/soc-agentic-next-evolution-cortex/) |
| **Splunk — From Reactive to Agentic with Enterprise Security at RSAC 2026** | Splunk's RSAC 2026 messaging on Detection Studio and the agent fleet. [splunk.com/blog](https://www.splunk.com/en_us/blog/security/from-reactive-to-agentic-with-enterprise-security-at-rsac-2026.html) |
| **Elastic Security Labs — Why 2026 is the Year for Agentic AI SOC** | Elastic's perspective on 2026 SOC AI adoption and Attack Discovery / agentic ES\|QL. [elastic.co/security-labs](https://www.elastic.co/security-labs/why-2026-is-the-year-to-upgrade-to-an-agentic-ai-soc) |
| **CrowdStrike — Charlotte AI AgentWorks Press Release** | RSA 2026 launch of the AgentWorks ecosystem. [crowdstrike.com](https://www.crowdstrike.com/en-us/press-releases/crowdstrike-launches-charlotte-ai-agentworks-ecosystem-for-building-secure-agents/) |
| **Prophet Security — RSA 2026 Recap** | "What RSA 2026 confirmed: the agentic SOC is here." [prophetsecurity.ai/blog](https://www.prophetsecurity.ai/blog/what-rsa-2026-confirmed-the-agentic-soc-is-here) |
| **Detection at Scale — The AI-Powered Detection Engineer (Naglieri)** | Practitioner take on the role evolution. [detectionatscale.com](https://www.detectionatscale.com/p/the-ai-powered-detection-engineer) |
| **Detect FYI — Agentic Detection Creation: Sigma to Splunk** | Hands-on community walkthrough. [detect.fyi](https://detect.fyi/agentic-detection-creation-from-sigma-to-splunk-rules-or-any-platform-4697e13d9ee3) |

---

## Detection Engineering

| Resource | Description |
|---|---|
| **Elastic Detection Rules Documentation** | Documentation for Elastic's detection rule format and detection engine. [elastic.co/guide/en/security](https://www.elastic.co/guide/en/security/current/detection-engine-overview.html) |
| **Sigma Specification and pySigma Documentation** | The Sigma rule specification and pySigma's conversion framework. [sigmahq.io](https://sigmahq.io/) |
| **MITRE ATT&CK Framework** | The standard taxonomy for adversary behavior. [attack.mitre.org](https://attack.mitre.org/) |
| **Elastic Common Schema (ECS)** | Field naming and normalization standard used by Elastic. [elastic.co/guide/en/ecs](https://www.elastic.co/guide/en/ecs/current/index.html) |
| **Splunk Common Information Model (CIM)** | Splunk's data normalization framework. [docs.splunk.com/Documentation/CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Overview) |
| **Microsoft ASIM** | Sentinel's normalization schema. [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/sentinel/normalization) |

---

## Alert Correlation & Risk-Based Alerting

| Resource | Description |
|---|---|
| **Splunk Guide to Risk-Based Alerting** | The definitive guide to Splunk's RBA architecture. [splunk.com/blog](https://www.splunk.com/en_us/blog/security/the-new-improved-splunk-guide-to-risk-based-alerting.html) |
| **Splunk RBA: How Risk Scores Work** | Technical documentation on risk score calculation. [help.splunk.com](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/how-risk-scores-work-in-splunk-enterprise-security) |
| **Correlation-Based Detection Rules in Cybersecurity (Andrey Pautov)** | Practitioner analysis of correlation rule types — atomic to behavioral. [medium.com](https://medium.com/@1200km/correlation-based-detection-rules-in-cybersecurity-from-atomic-events-to-behavioral-insight-1b3df31597bb) |
| **Unraveling SIEM Correlation Techniques (Jack Naglieri / Panther)** | Comprehensive breakdown of SIEM correlation patterns. [panther.com/blog](https://panther.com/blog/unraveling-siem-correlation-techniques) |
| **Microsoft Sentinel Fusion Engine Documentation** | Technical reference for Sentinel's ML-based multi-stage attack detection. [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/sentinel/fusion) |
| **Elastic ES\|QL New Features** | LOOKUP JOIN (GA), Cross-Cluster Search, INLINE STATS for correlation rules. [elastic.co/search-labs](https://www.elastic.co/search-labs/blog/esql-elasticsearch-8-19-9-1) |
| **Anvilogic Correlated Threat Scenarios** | Visual correlation rule building threading signals across kill chain stages. [anvilogic.com](https://www.anvilogic.com/correlated-threat-scenarios) |
| **Panther pypanther Framework** | Python-based detection framework with class inheritance and `MinMatchCount`. [panther.com/blog](https://panther.com/blog/introducing-pypanther-the-future-of-code-driven-detection-and-response) |
| **Anvilogic 2025 State of Detection Engineering Report** | Industry survey on DE maturity and AI adoption. [anvilogic.com/report](https://www.anvilogic.com/report/2025-state-of-detection-engineering) |
| **Elastic 2025 State of Detection Engineering** | DaC adoption, CI/CD validation, cross-integration correlation. [elastic.co/security-labs](https://www.elastic.co/security-labs/state-of-detection-engineering-at-elastic-2025) |

---

## Data Quality & SOC Process

| Resource | Description |
|---|---|
| **Anton Chuvakin's Blog (Google Cloud Security)** | Ongoing commentary on SOC operations and AI readiness. The most grounded perspective on what matters. [medium.com/anton-on-security](https://medium.com/anton-on-security/) |
| **Elastic Blog — Detection Engineering** | Technical posts on detection rule development and DaC. [elastic.co/blog](https://www.elastic.co/blog/category/security) |
| **Splunk Blog — Security** | Technical posts on SPL-based detections and security content. [splunk.com/blog](https://www.splunk.com/en_us/blog/security.html) |
| **Microsoft Security Blog** | Defender and Sentinel posts; primary source for Microsoft's AI-in-SOC direction. [microsoft.com/security/blog](https://www.microsoft.com/en-us/security/blog/) |
| **Google Cloud Security Blog (Chronicle, Mandiant)** | Chronicle / SecOps posts and Mandiant threat intelligence. [cloud.google.com/blog](https://cloud.google.com/blog/products/identity-security/) |

---

## Conferences & Events

| Event | Notes |
|---|---|
| **RSA Conference 2026** (Mar–Apr 2026) | Largest single source of 2026 AI SOC product announcements. |
| **DEATHCon 2026** | Detection Engineering and Threat Hunting Conference. Practitioner-focused. [deathcon.io](https://deathcon.io/) |
| **SANS SEC598 — AI and Security Automation for Red, Blue, Purple Teams** | Detection-engineering pedagogy for continuous validation. Anchor reference for [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md). [sans.org](https://www.sans.org/cyber-security-courses/ai-security-automation) |
| **Black Hat / DEF CON 2026** | Standard tracks; check schedules for AI-focused content. |
| **FIRST Conference 2026** | Annual conference of the Forum of Incident Response and Security Teams. |
| **BSides events** | Local practitioner gatherings; often the best signal on what real teams are actually doing. |

---

## How to Use This List

- **Starting point**: Begin with the two Anton Chuvakin posts and his 2026 "2003 SOC" series. They frame the entire problem space. Then read the [2027 maturity model](../maturity-model/README.md) for how this repository turns them into a program, and Roth and Chismon for where autonomy should stop.
- **For prerequisites**: OWASP Top 10 + NIST AI RMF + NIST IR 8596 address risk and governance.
- **For detection engineering**: Sigma specification, Elastic detection rules docs, ECS/CIM/ASIM references are the operational foundations.
- **For alert correlation and risk-based alerting**: Start with Elastic's higher-order detection rules post and the Splunk RBA Guide, then the Elastic agentic attack telemetry study for why correlation matters at machine speed, then [Alert Correlation Patterns](../concepts/alert-correlation-patterns.md) for the cross-platform synthesis.
- **For vendor context**: Read the vendor perspectives critically; compare against the prerequisites and data requirements documented in this repo.
- **For AI risk and adversarial AI**: MITRE ATLAS, OWASP Agentic Top 10, GTIG's 2025-11 and 2026-11 threat posts, Anthropic's 2026-09 report, and [adversarial-ai-considerations.md](../concepts/adversarial-ai-considerations.md).
- **For research methodology**: CTI-REALM (Microsoft) and CyberSOCEval are the public benchmarks; AIDR and Decision-Aware Trust papers cover calibration; CORTEX covers multi-agent triage.
- **For governance**: NIST IR 8596, the CISA agentic AI guidance, NIST SP 800-53 AI overlays (COSAiS / COSIS, rename UNVERIFIED), CSA AICM, EU AI Act Article 15, ISO 42001, NSA AI Supply Chain Guidance.
