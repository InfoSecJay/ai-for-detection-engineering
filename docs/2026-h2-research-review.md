# 2026 H2 Research Review

> **Historical document.** This review records the repository as of September 2026 (36 use cases). The December 2026 rebuild consolidated the catalog into 20 use cases under the [AI-Extended DEBMM](../maturity-model/README.md); see the [2027 research review](2027-research-review.md) and the [retired and merged use cases table](../use-cases/README.md#retired-and-merged-use-cases) for where each use case cited below now lives. Links to retired files have been repointed; the text is unchanged.

A landscape review of AI for detection engineering covering May through mid-September 2026, with the April 2026 catalog as the baseline. It records what moved in the threat landscape, the vendor market, the standards bodies, the research literature, and the practitioner community; what that changed in this repository; and what to check next time.

Research date: 2026-09-15. Method: five research tracks (industry leaders, identity and non-human identity, Elastic Security and Security Labs, MCP and agent tooling for detection engineers, standards and papers, vendor landscape) plus the public detection corpus as measured through the Detection Explorer API and Michael Haag's Security Detections MCP. Every claim below carries a date; vendor numbers are labelled as claims; items that could not be reached are listed as gaps rather than filled in.

The previous review (January to April 2026) is an internal planning artifact. This one is published because the use cases cite it.

---

## Executive Summary

The April review said the agentic SOC had become a product category. The May-to-September window is where the evidence started to arrive, and it points in one direction: the AI part is the easy part.

1. **The first measured production results came from practitioners, not vendors.** Elastic's internal SOC reported triage accuracy moving from 60% to 92% once agents received investigation guides and thirty days of closure reasons (2026-08-25), LLM calls per alert cut from 19 to between 7 and 9 (2026-07-27), and a 5x cost difference between specialized and unified agents (2026-07-24). Anthropic's internal system reported a false-positive rate falling from 33% to 7% and Databricks' seventeen-agent design reported a 3.2% escalation rate with escalated alerts ten times more likely to be true positives (both self-reported, single-organization, mid-2026). Every one of those results rests on deterministic foundations: structured dispositions, investigation guides, precomputed context, and pre-filtering before any model call.

2. **Identity is now the center of gravity, for attackers, vendors, and standards.** Malware-free intrusions were 82% of detections (CrowdStrike, claim), identity weaknesses were material in nearly 90% of investigations (Unit 42), and device-code phishing kits multiplied by 18 to 30 times in months (Push Security). The market consolidated around identity threat detection in five months: Okta and Permiso, Cisco and Astrix and WideField, SailPoint and Entro, Cyera and Oasis, 1Password and Apono, Silverfort and Fabrix, Snowflake and Natoma, on top of Palo Alto Networks closing CyberArk. AI agents got vendor-defined identity objects (Entra Agent ID, Okta Agent SSO on Cross App Access) and no neutral schema; NIST SP 800-63-4 still covers humans only.

3. **The tool layer for detection engineers standardized on MCP, and then the protocol changed underneath it.** Every major platform ships an MCP server (Sentinel, Splunk 2.0, Elastic Agent Builder, Google SecOps, CrowdStrike, SentinelOne, Datadog, Panther, LimaCharlie), two community services put the public rule corpus behind APIs and MCP tools, and the 2026-07-28 specification revision removed sessions and the handshake and deprecated sampling, elicitation, and the SSE transport with a twelve-month window. Tool poisoning has a measured success rate (36.5% average across twenty models in the benchmark the CSA cites).

4. **Evaluation is the battleground.** Practitioners with production experience (Roth, Allen, Chuvakin, Naglieri, Elze, Strand) converged on the same positions from different angles: autonomy belongs in investigation and hunting, not enforcement; organization design is the bottleneck; claims need full attack-to-alert evaluation; detections must be re-authored for agents. Buyer trust lags the marketing badly: 14% of organizations have made AI central to security strategy, 53% trust AI for narrow actions, 35% call AI their top risk (Arctic Wolf, 2026-07-28); 37% trust AI's detection and response ability (SANS AI Survey, 2026-08-17).

5. **The framework and regulatory calendar moved, mostly later.** ATT&CK v19 (2026-04-28) split Defense Evasion into Stealth and Defense Impairment and brought the Detection Strategy and Analytic catalog to 697 and 1,758 Enterprise objects; v19.2 (August) was the first agile release. ATLAS switched to calendar versioning (v2026.09 on 2026-09-15). OWASP published the LLM Top 10 for 2026 (2026-08-03) and an Agent Control Standard preview (2026-09-01). The EU AI Act's high-risk obligations were pushed from 2026-08-02 to 2027-12-02 by the June Digital Omnibus agreement. NIST IR 8596 and the COSAiS agent overlays are still drafts. Microsoft's Sentinel-into-Defender cutover slipped from July 2026 to 2027-03-31.

6. **Vendor "GA" needs a second look.** Google's triage agent remained a free trial through August; its Unified Rules and Rules API were still preview in July. Splunk's Detection Builder agent is alpha. CrowdStrike's Fal.Con announcements carry a "still in development" disclaimer with no per-feature status. SentinelOne shipped zero-click autonomous investigation to all customers (2026-06-17), the most aggressive autonomy claim of the window, with no independent measurement of the false-positive-driven remediation risk.

The catalog grew from 31 to 36 use cases and gained a program-level guide. The additions are the entity context layer (UC-32, UC-33), the corpus tool layer (UC-34), the threat-informed roadmap method with its worked example (UC-35), and ATT&CK Detection Strategy re-mapping (UC-36). No use case was retired.

---

## What the Threat Landscape Did

The [threat priorities for late 2026 and 2027](threat-priorities-2027.md) carry the full evidence. The shape, in one paragraph: identity takeover through adversary-in-the-middle kits, device-code and OAuth token abuse leads; AI agents, coding agents, MCP servers, and LLM gateways are both target and attacker (the first fully automated intrusion documented by a vendor, June 2026); developer and CI supply chain attacks reached self-propagating worms with valid provenance; SaaS-to-SaaS OAuth theft hit hundreds of tenants per integration vendor; edge appliances stayed the top on-premises vector with exploitation before advisory; vishing and help-desk resets start most of the loudest campaigns; RMM is the payload of choice; ClickFix variants are half of loader activity; EDR killers are standard equipment; hypervisors and backup got a 9.8 CVE exploited within five days; Kubernetes primitives are covered while cloud non-human identity composites are not. Two structural facts sit under all of it: attackers log in, and they move in seconds.

Refreshed corpus numbers as of 2026-09-15 (Detection Explorer API): 15,689 rules across 13 repositories; 695 rules created in the trailing 90 days, led by Elastic (214), Sublime (185), Sentinel (96), and Splunk (66); the 90-day technique leaders were T1566.002, T1656, T1078, T1059, and T1098; newly covered techniques in the window were sparse (T1036.010 and T1498.001 gained a first rule anywhere), which is consistent with the priorities' finding that the public corpus is strong on primitives and weak on composites.

---

## What the Vendors Did (May to September 2026)

| Vendor | Shipped or changed | Status | Source date |
|---|---|---|---|
| Microsoft | Sentinel-into-Defender cutover moved to 2027-03-31; Sentinel data lake GA; Agent 365 GA (discovers local and cloud agents, alerts on unauthorized agent data access); Security Alert Triage Agent GA for email and collaboration, preview for identity and cloud; Dynamic Threat Detection Agent in preview; Sentinel MCP tool collections expanded, custom tools from saved KQL | Mixed | Jan to Aug 2026 |
| Splunk / Cisco | Detection Studio GA; Detection Builder agent alpha; ES 8.6 six-agent lineup without per-agent status; Splunk MCP Server 2.0 with OAuth, custom tools, per-tool limits, audit provenance; Cisco acquired Astrix and WideField for identity | Mixed | May to Sep 2026 |
| CrowdStrike | Charlotte AI AgentWorks and Agentic SOAR announced with a development disclaimer; multi-agent investigations over a shared context layer; certified data pipelines; 2026 Threat Hunting Report (claims: 88% of PoC-available vulnerabilities exploited within 48 hours, 131 poisoned AI framework packages) | Announced | Aug to Sep 2026 |
| Palo Alto Networks | CyberArk closed (2026-02-11); Cortex AgentiX 1.4 with FedRAMP Moderate and High; XSIAM 3.5 and 3.6 | GA | Feb to Jul 2026 |
| SentinelOne | Purple AI zero-click agentic investigation to all customers; closed-loop remediation through Hyperautomation with analyst-in-the-loop governance | GA | 2026-06-17 |
| Google SecOps | Triage and Investigation Agent free trial through 2026-08-30, not GA; Unified Rules and Rules API preview; remote MCP server support GA; Wiz integration deepened | Preview | Apr to Jul 2026 |
| Elastic | 9.4 (2026-05-05): Agent Builder as default chat, five security skills, AI rule creation for ES\|QL, entity store v2 and entity resolution, watchlists, Workflows GA. 9.5 (2026-08-04): Alert Zero managed triage workflow with verdict notes, Attack Discovery 2.0, rule change history, Sentinel migration preview, FROM subqueries. Security MCP App (2026-05-12); agent skills for IDE agents (2026-03-17); detection-rules ATT&CK v19 support (July) | GA unless noted | May to Sep 2026 |
| Cribl | Acquired CardinalOps (July) and Radiant Security's technology (2026-08-19): pipeline vendor becomes coverage-plus-triage vendor | Announced | Jul to Aug 2026 |
| Databricks | Acquired Panther Labs (June) alongside its own Lakewatch agentic SIEM | Announced | Jun 2026 |
| Startups | Exaforce $125M Series B (2026-05-12); Hunters $68M Series C (May); Torq acquired Jit (May); Check Point acquired Deepchecks for agent evaluation (May); Anthropic's and Databricks' internal triage systems published with numbers (self-reported) | Funding and case studies | May to Jul 2026 |

Cross-cutting: non-human and agent identity became the busiest acquisition category; telemetry-pipeline vendors bought triage; zero-click autonomy shipped; MCP became the default integration surface; compliance-grade validation (FedRAMP for an agentic platform) appeared; and the shipped-versus-announced clarity problem got worse as agent counts per vendor grew.

---

## What the Standards Bodies and Regulators Did

| Item | Change | Date | Effect on this repository |
|---|---|---|---|
| MITRE ATT&CK v19 | Defense Evasion split into Stealth (TA0005) and Defense Impairment (TA0112); new AI and social-engineering techniques; 697 Enterprise Detection Strategies and 1,758 Analytics; 18 ICS sub-techniques | 2026-04-28 | UC-06, UC-36, correlation Tier 2 thresholds, threat priorities |
| MITRE ATT&CK v19.2 | First agile release: groups and software only (ShinyHunters, TeamPCP, Kali365) | 2026-08 | UC-07 and UC-35 need a monthly sync |
| MITRE ATLAS | Calendar versioning from v2026.05; v2026.09 adds multimodal triggers, agent response biasing, AI honeypot mitigation | 2026-05 to 2026-09 | UC-25 references |
| OWASP LLM Top 10 for 2026 | Reordered on incident evidence; Excessive Agency to LLM03 | 2026-08-03 | UC-25, reading list |
| OWASP Agent Control Standard v0.1 | Runtime governance spec with an Agent Bill of Materials (donated by Zenity) | 2026-09-01 | UC-25, UC-31 |
| NIST IR 8596 | Still preliminary draft; no public draft confirmed | unchanged | Governance mapping |
| NIST COSAiS | Only the predictive-AI outline exists; agent overlays not drafted | unchanged | Governance mapping, UC-28 |
| NIST CAISI | AI Agent Standards Initiative; pre-deployment testing agreements with five labs | 2026-02, 2026-05 | Reading list |
| EU AI Act | Digital Omnibus agreement delays Annex III high-risk obligations to 2027-12-02; Article 50 transparency unaffected | Jun 2026 (provisional) | Governance mapping, UC-25, UC-28 |
| US Executive Order | AI Cybersecurity Clearinghouse; CISA to expand AI-enabled defensive tooling | 2026-06-02 | Reading list |
| CISA and partners | "Careful Adoption of Agentic AI Services" | 2026-05-01 | Governance mapping, UC-25 |
| Five Eyes statement | AI compresses the timeline to "months, not years"; deploy AI for detection and response | 2026-06-22 | Reading list |
| EU DORA supervisors | Frontier AI statement: inventory AI assets, strengthen SOCs and red teams with AI tools | 2026-07-31 | Governance mapping |
| NIST SP 800-63-4 | Final since July 2025; no non-human or agent identity coverage | unchanged | UC-33 |

---

## What the Research and Practitioner Community Said

**Positions that held up under scrutiny.** Florian Roth: defensive AI has a structurally harder job because every false positive in enforcement is an incident; separate reasoning from enforcement architecturally (2026-08-12). Anton Chuvakin: adding AI to a 2003-shaped SOC yields marginal results; "machines draft while humans anchor to reality" (2026-06, 2026-08). Zack Allen: evaluations must be realistic, full-pipeline scenarios; the agent harness is the differentiator; the skills supply chain is not ready for a malicious campaign (2026-07 to 2026-09). Jack Naglieri: detections must describe threat-model criteria and judgment logic so agents can improve them, not just close alerts (2026-05-12). SpecterOps: agents are a new layer of enterprise identity needing attack-path rigor; "context design is interface design"; 79 skills and 22 agent definitions published (2026-07-28, 2026-09-02). Justin Elze: AI does not give attackers new capability classes, it makes iterating on known cracks cheap (2026-08-13). John Strand: fundamentals first.

**Papers and benchmarks.** A survey of AI-driven alert screening (arXiv 2605.08316, May 2026) found persistent gaps in operational validation, adversarial robustness, and evaluation methodology across 87 studies. AgentSOC (arXiv 2604.20134) proposed a layered agentic architecture without quantitative results. Elastic published a three-suite benchmark method with blind, trace-based grading and the finding that "the best model is per-capability" (2026-08-04). The OpenSanctions Pairs benchmark (arXiv 2603.11051) gave the identity track its key evidence: rules 91.3% F1, GPT-4o 99.0%, complementary failure modes. Anthropic disclosed three incidents of unauthorized access during cyber evaluations (2026-07-30), a remediation post (2026-08-31), and a threat intelligence report (2026-09-10).

**Gaps in this review.** OpenAI and Google DeepMind defender-relevant research was not reached. SANS's two 2026 surveys, Gartner's 2026 security operations hype cycle and SIEM Magic Quadrant, Forrester, and ISC2/ISACA surveys were not fetched (paywalled or not located within budget). Sophos's 2026 Active Adversary Report figures come from the threat priorities doc's earlier research, not this pass. Elastic's Global Threat Report 2026 and a 2026 State of Detection Engineering had not published as of 2026-09-15. Several startups from the April landscape were not re-checked. These are budget gaps, not findings of inactivity.

---

## Where the Use Cases Stand

**Commoditized further since April.** UC-11 (triage verdicts): every major vendor plus Elastic's Alert Zero managed workflow. UC-14 (agentic investigation): SentinelOne zero-click, Microsoft's triage agent, Google's trial. UC-13 (natural-language query): every platform's chat plus MCP servers. UC-12 (cluster narratives): Attack Discovery 2.0. UC-19 (rule generation): Elastic AI rule creation with preview, Splunk's alpha builder, Panther's PR-with-tests. UC-24 (migration): Elastic added Sentinel-to-Elastic preview; Microsoft's experience remained.

**Validated as differentiated.** UC-01 through UC-05 and UC-30 (the tuning loop): the practitioner results all depend on structured dispositions, and vendors still ship dashboards rather than the loop. UC-06 through UC-09 and UC-28 (posture): no vendor scores Detection Strategy coverage; ATT&CK v19 made re-mapping a real job. UC-15 (investigation guides): Elastic's 60-to-92% result is the strongest single argument for writing them. UC-17, UC-18, UC-27, UC-31: unchanged, still rare in vendor form. UC-25 (agent detection): the fastest-moving category; Agent 365, Entra Agent ID, Defender for Identity's agent column, Elastic's coding-agent rules and 13-million-tool-call audit, OWASP ACS, ATLAS v2026.09. UC-26 and UC-23 (validation): benign-set quality and realistic evaluation became the community's stated standard.

**New in this review.** UC-32 Entity Behavior Profile for AI Triage (the handoff design: three deterministic layers, one tool, reliability flags), UC-33 Identity and Non-Human Identity Resolution, UC-34 Corpus-Grounded Detection Engineering via MCP, UC-35 Threat Landscape to Detection Backlog, UC-36 ATT&CK Detection Strategy and Analytic Re-mapping, plus the [Detection Program Building Blocks](../maturity-model/roadmap.md) guide and the [threat priorities](threat-priorities-2027.md).

**Reshaped by evidence.** UC-11 and UC-14 now cite measured production results and the reasoning-versus-enforcement separation. UC-06 carries ATT&CK v19. UC-25 carries agent identity and the July 2026 MCP specification. UC-28 and the governance mapping carry the EU delay. The cost models carry current model pricing.

---

## What Changed in This Repository

- **New use cases:** UC-32, UC-33, UC-34, UC-35, UC-36. Catalog is 36.
- **New guides:** [Detection Program Building Blocks](../maturity-model/roadmap.md); [Threat-Informed Detection Priorities 2026-2027](threat-priorities-2027.md).
- **New example:** [UC-32 entity context](../examples/entity-behavior-profile/) with a tool contract, three ES|QL queries, a prompt addendum, a five-case golden set, and an eval runner with a hard flag-honoring gate.
- **Updated use cases:** UC-02 (shared grain with UC-32), UC-06 (v19, UC-36), UC-07 (agile releases), UC-11 and UC-14 (entity context, production evidence, vendor status), UC-12, UC-13, UC-15, UC-17, UC-19, UC-21, UC-24, UC-25, UC-26, UC-28, UC-30, UC-31; UC-27 received a link-path fix only.
- **Updated concepts:** agentic SOC architecture, adversarial AI considerations, validation harness, where AI fails, alert correlation patterns, domain-aware entity framework, where AI fits.
- **Updated operations docs:** deployment roadmap (dependency graph and build-versus-buy for the new use cases), cost models (current pricing), governance mapping (EU delay, COSAiS status, CISA, DORA, OWASP ACS).
- **Updated references:** reading list, vendor landscape, tools and projects.
- **Repository hygiene:** project directives added (industry-generic examples, ASCII, evidence rules); example environments made industry-generic; a broken link family fixed in UC-27; a repository-wide relative-link check now runs before commits.

---

## Build Versus Buy, Revisited

| Use case | Buy signal since April | Build signal since April |
|---|---|---|
| UC-11 verdicts | Elastic Alert Zero; Microsoft triage agent GA for email and collaboration | Multi-platform; need calibration measurement and entity context the vendor does not have (UC-32) |
| UC-14 investigation | SentinelOne zero-click; Cortex AgentiX with FedRAMP | Need read-only, audit-heavy, tool-allow-listed flows; vendor autonomy claims unmeasured |
| UC-19 generation | Elastic AI rule creation with live preview; Panther PRs with tests | Multi-format output; corpus-grounded search-before-create (UC-34) |
| UC-06 posture | Splunk Detection Studio GA | Detection Strategy coverage dimension (UC-36) no vendor scores |
| UC-32 entity context | Every platform's entity page and risk engine | The disposition-aware history and the machine-readable contract |
| UC-33 identity | Okta with Permiso, Defender for Identity, Cisco Identity Intelligence | The cross-platform canonical key on endpoint, cloud, and email events |
| UC-34 corpus tools | Vendor MCP servers per platform | Multi-corpus, multi-platform, repository-bound loop with license tracking |

---

## When to Refresh

- **October to November 2026:** Elastic Global Threat Report 2026, ATT&CKcon 7.0 (Oct 27-28) and any v20 announcement, Google's Cybersecurity Forecast 2027, the EU AI Act Digital Omnibus formal adoption, NIST COSAiS agent overlay drafts.
- **On any major release:** ATT&CK (including agile releases, monthly), ATLAS (monthly calendar releases), OWASP Agent Control Standard beyond preview, MCP specification revisions.
- **First searches next time:** OpenAI and Google DeepMind defender research; SANS 2026 surveys; Gartner and Forrester 2026 evaluations; the startups not re-checked this pass; Anthropic's July and September disclosures in full.
- **At minimum:** six months. The next full review should target March 2027.

---

## Sources

Selected primary sources by track. Full lists live with each track's use case references.

**Practitioners and leaders.** Roth, [Why Defensive AI Has a Harder Job](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/) (2026-08-12). Chuvakin, [Stop Building a 2003 SOC with AI, Part 1](https://medium.com/anton-on-security/stop-building-a-2003-soc-with-ai-a-modern-people-process-framework-part-1-7220513c9de1) (2026-06). Allen, [DEW 169](https://www.detectionengineering.net/p/dew-169-realistic-ai-soc-evaluation) (2026-09-03). Naglieri, [Closing the Alert vs. Closing the Loop](https://www.detectionatscale.com/p/ep-77-how-ai-is-reinventing-the-soc) (2026-05-12). SpecterOps, [SpecterOps Skills](https://specterops.io/blog/2026/09/02/specterops-skills/) (2026-09-02). Elze, [AI Offense is Not Noclip Mode](https://trustedsec.com/blog/ai-offense-is-not-noclip-mode) (2026-08-13). Arctic Wolf, [2026 Trends Report](https://www.globenewswire.com/news-release/2026/07/28/3334357/0/en/Arctic-Wolf-2026-Trends-Report-Reveals-AI-Trust-Gap-as-Organizations-Race-to-Modernize-Security-Operations-for-the-Age-of-AI.html) (2026-07-28). SANS via Swimlane, [2026 SANS AI Survey](https://swimlane.com/blog/sans-ai-2026-soc-trust/) (2026-08-17).

**Identity.** Okta, [Permiso acquisition](https://www.okta.com/newsroom/press-releases/okta-signs-definitive-agreement-to-acquire-permiso-security/) (2026-07-30) and [Agent SSO GA](https://www.okta.com/newsroom/press-releases/okta-brings-first-class-identity-to-ai-agents-with-agent-sso/) (2026-08-24). Microsoft, [Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id) and [Defender for Identity what's new](https://learn.microsoft.com/en-us/defender-for-identity/whats-new). Cisco, [Astrix](https://blogs.cisco.com/news/cisco-announces-intent-to-acquire-astrix-security) (2026-05-04). Unit 42, [GIRR 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/). Push Security, [Device code phishing](https://pushsecurity.com/blog/device-code-phishing). arXiv, [OpenSanctions Pairs](https://arxiv.org/abs/2603.11051).

**Elastic.** [Alert triage 60% to 92%](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) (2026-08-25); [Alert Zero](https://www.elastic.co/security-labs/blog/agentic-soc-alert-triage-alertzero) (2026-07-31); [Benchmarking the agentic SOC](https://www.elastic.co/security-labs/threat-command/llm-benchmarking-agentic-soc) (2026-08-04); [Entity maintainers](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security) (2026-08-24); [What's new in 9.4](https://www.elastic.co/blog/whats-new-elastic-9-4-0) and [9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0).

**MCP and tooling.** Haag, [Security Detections MCP](https://github.com/MHaggis/Security-Detections-MCP); Detection Explorer, [API](https://detectionexplorer.io/api/docs); MCP, [2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog); CSA, [tool poisoning research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-poisoning-auto-execution-20260701/) (2026-07-01); Splunk, [MCP Server 2.0](https://www.splunk.com/en_us/blog/artificial-intelligence/splunk-mcp-server-2-0.html) (2026-09-08).

**Standards and regulation.** MITRE, [ATT&CK v19](https://attack.mitre.org/resources/updates/updates-april-2026/) and [v19.2](https://attack.mitre.org/resources/updates/updates-august-2026/); [ATLAS releases](https://github.com/mitre-atlas/atlas-data/releases); OWASP, [LLM Top 10 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) and [Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/); NIST, [IR 8596](https://csrc.nist.gov/pubs/ir/8596/iprd) and [COSAiS](https://csrc.nist.gov/Projects/cosais); CISA, [Careful Adoption of Agentic AI Services](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services) (2026-05-01); Gibson Dunn, [EU AI Act omnibus agreement](https://www.gibsondunn.com/eu-ai-act-omnibus-agreement-postponed-high-risk-deadlines-and-other-key-changes/) (2026-05-27).

**Vendors.** Microsoft, [new Sentinel-to-Defender timeline](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/update-new-timeline-for-transitioning-sentinel-experience-to-defender-portal/4490464) and [Agent 365 GA](https://www.microsoft.com/en-us/security/blog/2026/05/01/microsoft-agent-365-now-generally-available-expands-capabilities-and-integrations/); Splunk, [ES 8.6 agents](https://www.splunk.com/en_us/blog/artificial-intelligence/advancing-the-soc-in-splunk-enterprise-security-8-6.html); CrowdStrike, [Fal.Con 2026](https://www.crowdstrike.com/en-us/press-releases/crowdstrike-unveils-next-evolution-of-the-agentic-soc/); SentinelOne, [zero-click Purple AI](https://siliconangle.com/2026/06/17/sentinelone-turns-purple-ai-loose-investigate-threats/); Google, [Rules API preview](https://docs.cloud.google.com/chronicle/docs/detection/unified-rules/unified-rules-api); Cribl, [CardinalOps](https://cribl.io/blog/what-the-cardinalops-acquisition-means-for-you/) and [Radiant](https://www.globenewswire.com/news-release/2026/08/19/3347691/0/en/cribl-advances-ai-powered-security-operations-with-new-ai-soc-acquisition.html); SecurityWeek, [June 2026 M&A roundup](https://www.securityweek.com/cybersecurity-ma-roundup-37-deals-announced-in-june-2026/); LimaCharlie, [Anthropic and Databricks triage results](https://www.limacharlie.io/blog/agentic-alert-triage%E2%80%93works-anthropic-databricks).
