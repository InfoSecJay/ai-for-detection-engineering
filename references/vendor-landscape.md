# Vendor Landscape

Commercial products and platforms relevant to AI-assisted detection engineering and SOC operations. Inclusion is not endorsement. This page exists to map the landscape, not recommend products. Elastic is the reference SIEM for examples elsewhere in this repository; this page describes all vendors factually.

**Last refreshed: 2026-12-30.** The April and September 2026 baselines are retained and annotated with what shipped, slipped, or was acquired through December; the [2027 Research Review](../docs/2027-research-review.md) has the narrative, and the [2026 H2 review](../docs/2026-h2-research-review.md) the earlier one. Refresh quarterly. Status words matter: GA means shipped, preview means limited, announced means not yet. **Every capability and number in the platform tables is VENDOR-CLAIM unless labelled otherwise** -- nobody outside the vendor has checked it.

---

## The 2027 Read in Five Points

1. **AI SOC agents are at peak hype.** Gartner's Hype Cycle for Security Operations 2026 reportedly placed AI SOC agents at the Peak of Inflated Expectations with 1-5% market penetration, with AI assistants sliding toward the trough, and warned of agent-washing (analyst, via secondary coverage by a named sample vendor, 2026-06; details not verified against the report, [Dropzone summary](https://www.dropzone.ai/blog/gartner-hype-cycle-security-operations-2026)).
2. **Evaluation is the differentiator, not access.** Gartner predicts that by 2028, 70% of large SOCs will pilot AI agents for Tier 1/2 work but only 15% will see measurable improvement without structured evaluation, and lists seven evaluation axes: workload, outcomes, vendor durability, analyst development, autonomy bounds, integration, transparency and audit trail (PREDICTED, analyst, via a vendor-sponsored article, 2026-09-09, [Help Net Security](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/)). The SOC-CMM 2026 survey found only about 10% of roughly 200 SOCs saying AI delivered excellent value (OBSERVED survey, via coverage, 2026-06, [The Hacker News](https://thehackernews.com/2026/06/only-10-of-socs-say-theyre-getting.html)).
3. **The market is consolidating into platforms.** Torq acquired Jit (2026-05); Cisco/Splunk bought Crimson Ray and announced WideField Security for the Splunk agentic SOC (2026-06); Cribl acquired Radiant Security's technology assets (2026-08) after CardinalOps (2026-07); Databricks took Panther (2026-06); Arctic Wolf announced intent to acquire RAD Security (2026-12) (OBSERVED, M&A, [SecurityWeek](https://www.securityweek.com/cisco-to-acquire-widefield-security-to-boost-splunks-agentic-soc/), [Channel Insider](https://channelinsider.com/channel-business/mergers-and-acquisitions/torq-acquires-jit-ai-soc-context/), [BigDATAwire](https://www.hpcwire.com/bigdatawire/this-just-in/cribl-expands-security-portfolio-with-radiant-ai-soc-acquisition/), [Infosecurity](https://www.infosecurity-magazine.com/news-features/cybersecurity-ma-roundup-may-2026/)). Vendor durability is now an evaluation criterion in its own right.
4. **Detection of AI itself became a content category.** Elastic describes 143 SIEM rules tagged "Domain: GenAI" in 9.6 across AI-provider audit logs, cloud AI services, and endpoint behavior of agent processes, with availability at Elastic's discretion (VENDOR-CLAIM, 2026-11-23, [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)), and published detection research on five agentic offensive frameworks (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).
5. **No independent false-negative data exists.** No independent, production-scale study of AI SOC false-negative rates was found; the closest evidence is single-organization self-reports and preprints on synthetic scenarios. Treat every accuracy and time-saving number on this page accordingly.

---

## What Is Commodity in 2027

Do not build these as standalone projects. Evaluate, bound, and govern the platform feature instead. This table backs section 9 of the [maturity model](../maturity-model/README.md).

| Capability | Shipping from (examples) | What stays yours |
|---|---|---|
| Alert summarization, enrichment, first-pass investigation narrative | Every platform in this survey | Deterministic context the agent reads ([entity behavior profile](../concepts/entity-behavior-profile.md)), field quality |
| Natural language to query (ES\|QL, SPL, KQL, YARA-L, CQL) | Every major SIEM | Tool governance and query guardrails ([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)) |
| Tier 1 alert triage agents | Elastic, Google, Microsoft, CrowdStrike, Palo Alto, Splunk, SentinelOne, and most AI SOC startups | Golden sets, trajectory grading, calibration, autonomy bounds ([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md)) |
| LLM alert grouping into attack narratives | For example, Elastic Attack Discovery; Microsoft and Splunk equivalents | False-merge and over-split measurement; agentic session reconstruction ([UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)) |
| Natural language to detection-rule draft | Elastic, Google, CrowdStrike, Splunk, Panther, several startups | Grounding, backtesting, FP documentation, review gate ([UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md)) |
| Cross-SIEM rule migration | For example, Elastic Automatic Migration; Microsoft SIEM migration; SOC Prime Uncoder | A golden set for the migration and semantic overlap judgment inside authoring ([UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md)) |
| Prebuilt GenAI and AI-agent detection rules | Elastic GenAI rule pack, Splunk ESCU, Exabeam ABA, others | Agent-spawned alert disambiguation and environment-specific agent policy ([UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)) |
| MCP servers for the SIEM | Every major SIEM | Scoped credentials, read-only default, approval gates ([Prerequisite 06](../prerequisites/06-agent-infrastructure.md)) |

What is **not** commodity: evaluation and calibration of agents, the detection lifecycle with AI in the loop and human gates, the organization-specific context layer, governance of agents (autonomy levels, audit, rollback), and detection content for your own AI stack. SACR's analyst view, via a vendor-hosted summary, is the same: investigation and summarization are table stakes, differentiation is governed action and verified outcomes (PRACTITIONER-OPINION, secondhand, 2026).

---

## AI-Augmented SIEM / XDR

| Platform | 2026 Notable | Detection-Engineering-Specific Capabilities |
|---|---|---|
| **Elastic Security** (reference SIEM in this repo) | H1: agentic ES\|QL self-validation; Attack Discovery with persistence, scheduled scans, automated response; Automatic Migration for Splunk; AI Assistant globally (8.19/9.1). **9.4** (2026-05-05): Agent Builder as default chat, security skills, AI rule creation for ES\|QL with live preview, entity store v2 and ID-based entity risk scoring, watchlists, Workflows GA. **Security MCP App** (2026-05-12): triage, Attack Discovery, cases, rules, and ES\|QL hunt views inside MCP hosts, using the analyst's own API key so RBAC applies, with human approval before cases are created or alerts closed ([Elastic](https://www.elastic.co/security-labs/elastic-security-mcp-app)). **9.5** (2026-08-04): Alert Zero managed triage workflow, Attack Discovery 2.0, rule change history, Sentinel migration preview. **2026-07-31**: Attack Discovery expanded into a triage agent that hunts raw events, checks entity risk, and drafts a new rule for analyst approval when it finds a gap; Workflows gained plain-language generation, version history, rollback, and human-in-the-loop approval; no quantitative results published ([Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)). **9.6** (described 2026-11-23): 143 GenAI-domain rules. Published internal SOC results (triage accuracy 60% to 92%, single organization) and an agentic SOC benchmark method with trajectory grading ([Elastic](https://www.elastic.co/security-labs/llm-benchmarking-agentic-soc)) | ES\|QL rules, building blocks, EQL sequences, entity risk scoring, Attack Discovery, Workflows, Agent Builder MCP endpoint, ES\|QL COMPLETION for model calls inside rules (verify GA status against release notes) |
| **Google SecOps (Chronicle + Gemini)** | Triage and Investigation agent (verdict + explanation; marketing claims 30 min to 60 s), not GA as of September; a **Detection Engineering agent** that assesses coverage against new threats, drafts YARA-L via MCP tools, validates with synthetic events, and turns exploitation patterns for unpatched vulnerabilities into custom detections (docs undated; 2026-06 blog; GA status to re-check) ([Google Cloud](https://cloud.google.com/solutions/agentic-soc), [blog](https://cloud.google.com/blog/products/identity-security/detecting-and-containing-powered-threats-with-google-security-operations-agents)); Unified Rules and Rules API in preview as of July; remote MCP server support GA (2026-04-22) | Programmatic rule deployment once the API leaves preview; entity risk weighting in YARA-L; detection agent pattern is the closest vendor analogue to [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) |
| **Microsoft Sentinel + Defender XDR + Security Copilot** | Late-2025 base (Ignite 2025-11): Sentinel data lake GA, Sentinel graph and managed Sentinel MCP server in preview, 12+ Security Copilot agents ([Microsoft Learn](https://learn.microsoft.com/azure/sentinel/datalake/sentinel-mcp-overview)). 2026: Sentinel-into-Defender portal cutover moved to 2027-03-31; Agent 365 GA (2026-05-01) discovers local and cloud agents; Security Alert Triage Agent GA for email and collaboration, preview elsewhere (2026-08); Security Copilot in E5. **Dynamic Threat Detection Agent** generates explainable detections from attack-story gaps; Microsoft Research states confirmation still depends on testing with real telemetry and simulation (2026-05, [arXiv 2605.20896](https://arxiv.org/html/2605.20896v1)). 2026 Ignite announcements not reviewed for this refresh | Migration to KQL; coverage via MCP graph tool; agentic investigation; data lake tiering |
| **Splunk + Cisco** | RSAC 2026: Detection Studio GA with MITRE coverage and quality metrics; Detection Builder Agent still alpha at .conf26; ES 8.6 six-agent lineup without per-agent GA labels; Splunk MCP Server 2.0 (2026-09-08) with OAuth, per-tool rate limits, audit provenance; Cisco acquisitions for identity context (Astrix, WideField) and Crimson Ray (2026). Splunk's "post-Mythos" post argues the bottleneck moved "from finding to validating" and to measure validation speed (VENDOR-CLAIM / PREDICTED, 2026-06-11, [Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html)) | Detection Studio overlaps [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md); Detection Builder overlaps [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) |
| **Palo Alto Cortex XSIAM + AgentiX** | AgentiX (next-gen XSOAR) GA; Case Investigation, Cloud Posture, and Automation Engineer agents (2026-02); CyberArk acquisition closed (2026-02-11); AgentiX FedRAMP Moderate and High (2026-07) | Native MCP; no-code agent builder with guardrails |
| **CrowdStrike Falcon** | Charlotte AI AgentWorks and Agentic SOAR (RSAC 2026); Fal.Con 2026 multi-agent investigations over a shared context layer and an "agentic identity provider", under a "still in development" disclaimer; Charlotte AI ISO 42001 certification. 2026 Global Threat Report: eCrime breakout 29 minutes average, 89% increase in attacks by AI-enabled adversaries, malicious prompts injected into GenAI tools at more than 90 organizations (VENDOR-CLAIM, 2026-02-24, [CrowdStrike](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report)) | AgentWorks agent SDK; query translation |
| **SentinelOne Purple AI** | Auto Investigations GA; zero-click agentic investigation to all customers (2026-06-17) that can drive closed-loop remediation -- the most aggressive autonomy claim of the year, with no independent measurement of false-positive-driven containment. Its own autonomous SOC maturity model retrospective says most teams lack the data foundation and workflow architecture for its Level 3 ([SentinelOne](https://www.sentinelone.com/blog/the-autonomous-soc-revisited-what-18-months-on-the-road-has-taught-us/)) | Prompt AI Agent Security overlaps the governance side of [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) |
| **Exabeam New-Scale** | Agent Behavior Analytics (UEBA for AI agents, 2026-01), expanded to major assistants with OWASP Agentic Top 10 coverage (2026-04) | Commercial UEBA-for-agents reference; relates to UC-25 and Tier 8 correlation |
| **Databricks Lakewatch** | Launched 2026-03-24 as an "open agentic SIEM"; acquired Panther (2026-06); 80% TCO claim | Detection-as-code with automated test and deploy; watch whether Panther's PR-with-tests model survives |
| **Sumo Logic, Devo** | Sumo Mo Copilot and Query Agent; Devo quiet in 2026 | Analyst-facing; thinner on detection engineering |

---

## Agentic SOC Platforms

Startups and products building autonomous or semi-autonomous SOC agents. Funding was heavy through 2026 and consolidation started in the second half; check ownership before you buy.

| Vendor | 2026 Notable | Approach |
|---|---|---|
| **Binary Defense (NightBeacon)** | David Kennedy returned as CEO to lead an "Agentic AI Security Operations Era" with the NightBeacon agentic SOC platform (2026-05-14, [Business Wire](https://www.businesswire.com/news/home/20260514274972/en/)) | MDR heritage repositioned around agents |
| **Torq** | $140M Series D (2026-01); Agentic Builder; acquired Jit for its AI context graph (2026-05) | Agentic workflow generation; "SOAR is dead" framing |
| **Tines** | AI Interaction Layer with MCP server authoring and private MCP tunnels (2026-01) | Orchestration substrate for other vendors' agents |
| **Prophet Security** | $30M Series A (2026-02); sponsor of the Gartner evaluation write-up above | Closed-loop tuning from triage data; autonomous hunts. Marketing claims "98.5% fewer false positives" |
| **Dropzone AI** | $37M Series B; AI Threat Hunter with MITRE-mapped hunt packs; flat-rate pricing | Autonomous analyst + hunting |
| **Qevlar AI** | $30M raise (2026-03) | Deterministic graph orchestration as anti-hallucination scaffolding; claims 99.8% accuracy |
| **Conifers (CognitiveSOC)** | Evidence-based investigations + governed AI operations (2026-03) | MSSP focus |
| **Intezer** | AI-Driven Detection Engineering (2026-03); "Detection in the AI era" post argues technique-level coverage hides gaps and LLM-cheap variants demand permutation testing (VENDOR-CLAIM, 2026-07-09, [Intezer](https://intezer.com/blog/detection-engineering-in-ai-era)) | Forensic-depth investigation |
| **D3 Security (Morpheus)** | Purpose-built cybersecurity LLM; self-healing integrations | "No per-alert, no token fees" pricing |
| **Simbian** | Three-agent platform (SOC, pentest, hunt) at RSAC 2026 | Claims 92% auto-resolution |
| **7AI** | $130M Series A | "Dynamic Reasoning" without playbooks |
| **Exaforce** | $125M Series B (2026-05) | Multi-model architecture |
| **Andesite** | FedRAMP High Authorized (2026-03), first agentic SOC vendor to claim it | "Bionic SOC" human-AI collaboration |
| **Stellar Cyber, Crogl, Salem Cyber** | Incremental releases; Crogl's State of SecOps survey (4,330 alerts/day median, 37% investigated) | -- |
| **Radiant Security** | Technology assets acquired by Cribl (2026-08) | Absorbed into a pipeline vendor |
| **RAD Security** | Arctic Wolf announced intent to acquire (2026-12) | -- |
| **Tracecat** | Open-source AI-native SOAR with sandboxed agent runtime | Build-vs-buy option for teams that want to own the harness |
| **AiStrike** | "Continuous Detection Engineering" framing (RSAC 2026) | Productized tuning + validation loop (relates to [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)) |
| **Sublime Security** | Autonomous Detection Engineer for email (2026) | Agent writes deterministic MQL detections; also ships detections for prompt injection aimed at AI mail and calendar assistants |
| **Adversa AI** | Red-teams AI agents themselves | Not a SOC vendor; relevant as your SOC fills with agents |

---

## Detection Content Platforms

| Platform | 2026 Notable | Focus |
|---|---|---|
| **SOC Prime / Uncoder AI** | Uncoder AI v2; MCP-server pattern for agentic detection workflows | Cross-SIEM translation (commodity; see the note in [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md)) |
| **Anvilogic** | Blueprints (NL workflow agents); co-produced the SANS State of Detection Engineering 2026 survey | Detection-as-code for multi-SIEM; cross-SIEM correlation |
| **CardinalOps** | Acquired by Cribl (2026-07) | Coverage gap analysis, tuning recommendations; claims ~13% of SIEM rules fail silently |
| **Panther** | AI Detection Builder generates Python detections as PRs with auto-generated tests and mandatory human review; acquired by Databricks (2026-06). Panther's position: AI works best inside a detection-as-code pipeline, humans approve production deploys (VENDOR-CLAIM, 2026-05-27 byline, [Panther](https://panther.com/blog/ai-detection-engineering)) | The cleanest rule-with-tests-via-PR pattern |
| **Hunters Pathfinder AI** | $68M Series C (2026-05) | Self-optimizing detections from analyst dispositions (relates to UC-03 at A3) |
| **LimaCharlie** | Agentic MDR pipeline writing rules, unit tests, and retroactive hunts daily | API-first, audit-logged agentic detection engineering |
| **Datadog Cloud SIEM** | Bits AI Security Analyst GA (2026-03); MCP anomaly rule that signals when an MCP server's tool-call count deviates from baseline ([Datadog](https://datadoghq.com/blog/mcp-detection-rules)) | Cloud-native SIEM with MCP abuse content |
| **Axoflow, Bronto** | AI-classified ingest pipelines; AI log parsing | Relates to [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) |
| **SigmaHQ** | Sigma Assistant for titles and descriptions; README lists ATR (Agent Threat Rules), an open rule format for AI agent threats that exports to Sigma (date unconfirmed, [SigmaHQ](https://github.com/sigmahq/sigma)) | Open-source backbone; AI-agent coverage is thin compared with vendor packs |

---

## Threat Intelligence + AI

| Platform or report | Focus |
|---|---|
| **Google Threat Intelligence Group (GTIG) and Mandiant** | M-Trends 2026: mean time-to-exploit about -7 days, exploits the top initial access vector at 32%, median dwell 14 days (OBSERVED, vendor telemetry, 2026-03-24, [Google Cloud](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). GTIG AI Threat Tracker documented PROMPTFLUX and PROMPTSTEAL as experimental LLM-calling malware (OBSERVED, 2025-11-05, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)) and reported agentic frameworks in the wild (2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)) |
| **Anthropic Threat Intelligence** | "From assistant to orchestrator" report on disrupted AI-orchestrated operations (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)) |
| **Elastic Security Labs** | Agentic attack endpoint telemetry and cloud intrusion studies (2026-11/12); quarterly "threats, etc" report replaced the annual global threat report (2026-11-04, [Elastic](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust)) |
| **Recorded Future, SOCRadar** | Intelligence platforms with ML-assisted analysis and external attack surface monitoring |

---

## Frameworks & Standards

| Framework | Status (checked 2026-12-30) | Link |
|---|---|---|
| **DEBMM (Elastic)** | Published 2024-09-06; no AI content and no revision found; the vertical axis of this repo's maturity model | [elastic.co](https://www.elastic.co/security-labs/elastic-releases-debmm) |
| **OWASP Top 10 for Agentic Applications** | Published 2025-12-09 (ASI01 Agent Goal Hijack through ASI10 Rogue Agents) | [genai.owasp.org](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026) |
| **OWASP Top 10 for LLM Applications 2026** and **Agent Control Standard v0.1** | 2026-08-03 and 2026-09-01 (preview) | [LLM Top 10](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), [ACS](https://genai.owasp.org/resource/agent-control-standard-acs/) |
| **NIST IR 8596 Cyber AI Profile** | Preliminary draft 2025-12-16; comments closed 2026-01-30; no initial public draft found. Secure / Defend / Thwart | [csrc.nist.gov](https://csrc.nist.gov/pubs/ir/8596/iprd) |
| **NIST SP 800-53 AI overlays (COSAiS, reportedly renamed COSIS 2026-10 -- UNVERIFIED)** | NISTIR 8605 and 8605A drafts 2026-12-11, comments to 2027-02-12; agentic volume planned for 2027 | [csrc.nist.gov/projects/cosais](https://csrc.nist.gov/projects/cosais) |
| **CISA and partners, Careful Adoption of Agentic AI Services** | 2026-04-30 or 2026-05-01 (sources disagree) | [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) |
| **NIST AI Risk Management Framework** | Active; sector profiles in development | [nist.gov](https://www.nist.gov/itl/ai-risk-management-framework) |
| **EU AI Act** | Digital Omnibus deferral of high-risk obligations to 2027-12-02 / 2028-08-02 proposed 2025-11-19 and provisionally agreed by mid-2026; formal adoption not confirmed as of 2026-12-30. See [Governance Mapping](../docs/governance-mapping.md) | [DLA Piper update](https://knowledge.dlapiper.com/dlapiperknowledge/globalemploymentlatestdevelopments/2026/The-Digital-AI-Omnibus-Proposed-deferral-of-high-risk-AI-obligations-under-the-AI-Act) |
| **MITRE ATT&CK** | v18 (2025-10) replaced Detections and Data Sources with Detection Strategies and Analytics; v19 (2026-04-28) split Defense Evasion into Stealth and Defense Impairment; v19.2 (2026-08) first agile release (existing repo references). Some public content shows newer technique IDs; verify before citing | [attack.mitre.org](https://attack.mitre.org/) |
| **MITRE ATLAS** | Agentic techniques added from 2025-10 onward; release numbers and technique counts conflict across sources -- UNVERIFIED | [atlas.mitre.org](https://atlas.mitre.org/), [CTID Secure AI v2](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release) |
| **OpenTelemetry GenAI and agent semantic conventions** | Development status; moved to a dedicated repository in 2026; no stabilization timeline | [opentelemetry.io](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) |
| **CSA AI Controls Matrix (AICM)** | Foundation for STAR for AI certification | [cloudsecurityalliance.org](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix) |
| **ISO/IEC 42001** | AI management system standard | [iso.org](https://www.iso.org/standard/42001) |
| **Autonomy models (vendor and academic)** | arXiv 2505.23397 (SAE-style L0-L4); CSA / Darktrace AI Maturity Model (2026-01-08); SentinelOne Autonomous SOC Maturity Model; community Detection Engineering AI Maturity Framework (updated 2026-12-23). Crosswalk in the [maturity model](../maturity-model/README.md) section 7 | [arXiv](https://arxiv.org/html/2505.23397v2), [CSA](https://cloudsecurityalliance.org/blog/2026/01/08/introducing-the-ai-maturity-model-for-cybersecurity), [community framework](https://infosecb.github.io/detection-engineering-ai-maturity/levels/) |

---

## Alert Correlation Capabilities by Platform

How major platforms implement alert correlation, risk scoring, and multi-signal detection. Design principles are in [Alert Correlation Patterns](../concepts/alert-correlation-patterns.md); the rules are in the [correlation catalog](../correlation-rules/correlation-rule-catalog.md).

| Platform | Correlation Architecture | Key Differentiator |
|---|---|---|
| **Elastic Security** | Building block rules + EQL sequences (`maxspan`) + ES\|QL rules over the alerts index (higher-order rules) + entity risk scoring (ID-based on the entity store from 9.4) + Attack Discovery as an LLM overlay. LOOKUP JOIN GA in 8.19/9.1; CHANGE_POINT, INLINE STATS, FORK, COMPLETION at varying preview/GA status -- verify against release notes ([Elastic](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)) | Most expressive deterministic sequence correlation; public higher-order and LLM-in-the-rule content |
| **Splunk Enterprise Security (RBA)** | Risk rules write to a risk index; risk incident rules aggregate per entity; Detection Studio adds coverage scoring | Most mature weighted scoring model in production |
| **Microsoft Sentinel** | Fusion ML + UEBA behaviors + Sentinel graph + MCP; Defender consolidation (cutover 2027-03) | Most ML-driven correlation; lowest manual effort |
| **Google SecOps** | Risk Analytics + YARA-L multi-event rules + entity context graph over UDM | Google-scale infrastructure |
| **Panther / Databricks** | pypanther with `MinMatchCount`; AI Detection Builder PRs with tests | Full Python expressiveness |
| **Anvilogic** | Threat Scenario canvas across SIEMs | Visual cross-SIEM correlation authoring |
| **CrowdStrike Next-Gen SIEM** | Correlation rule templates; AgentWorks | Tight EDR + SIEM correlation |

No vendor has published false-merge or over-split rates for LLM alert grouping; one vendor shipped deterministic correlation first and kept AI grouping in beta (PRACTITIONER-OPINION, 2026, [Xurrent](https://www.xurrent.com/blog/your-alerts-know-theyre-related-they-still-cant-tell-you-why)). Measure it yourself with a correlation golden set ([validation harness](../concepts/validation-harness.md)).

---

## 2026 Cross-Platform Themes

1. **MCP is table stakes.** Every major SIEM ships an MCP server or MCP-aware capability; the 2026-07-28 MCP specification revision means most servers need migration.
2. **Triage agents shipped everywhere; evaluation did not.** Vendors publish capability, not independent calibration.
3. **Drafting is commodity; validation is not.** Every platform drafts rules from natural language; few publish backtesting or exclusion-parity evidence.
4. **Closed-loop tuning is productized** (Hunters, Prophet, AiStrike, LimaCharlie) -- with the poisoned-ground-truth risk the [maturity model](../maturity-model/README.md) names at Tier 2.
5. **Detection of AI itself is the fastest-growing content category** -- endpoint behavior of agent processes, AI-platform audit logs, MCP server logs, and email content aimed at AI assistants.
6. **AI inside the rule engine arrived.** Elastic's public corpus includes ES\|QL rules that call a model on pre-aggregated residuals and alert only on high-confidence verdicts (OBSERVED, public rule corpus, snapshot 2026-12-30); see [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md).
7. **Non-human and agent identity was the busiest acquisition category**, and identity threat detection is consolidating into the identity providers; the SIEM still owns the cross-domain key ([UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)).
8. **Telemetry-pipeline vendors bought triage** (Cribl, Databricks, SentinelOne/Observo). Expect detection and triage logic closer to the pipe.
9. **Zero-click autonomy shipped** without published false-positive-driven containment rates.
10. **Practitioner evidence appeared**: Elastic, Anthropic, and Databricks published internal triage numbers -- single-organization and self-reported, but a different evidence class from marketing.
11. **Shipped versus announced got harder to read.** Multi-agent press releases rarely label per-agent status.

---

## Landscape Observations

- **Agentic SOC is a product category; the differentiator is safety and evidence.** Transparency of reasoning, approval gates, audit trails, and rollback separate products more than model choice.
- **"Autonomous" claims need interrogating.** Read-only autonomy is common; write-action autonomy without human approval is rare in production. The vendor's auto-eligibility policy is the operative artifact, not the marketing copy.
- **Use the Gartner axes as a buying checklist**: workload, outcomes, vendor durability, analyst development, autonomy bounds, integration, transparency and audit trail. Add one: can you run your own golden set against it?
- **Consolidation risk is real.** Several products in this survey changed owner in 2026. Prefer platforms whose agents consume your detection-as-code repository and your context, so a vendor exit does not take your logic with it.
- **Pricing is moving away from per-alert.** Per-alert pricing perversely rewards suppression.
- **The real differentiator is still data quality.** Every product here depends on parsed logs, normalized fields, stable entity IDs, and complete telemetry. Most "data first" critiques come from data and detection vendors, so the argument is self-interested, but the prerequisites in this repository apply regardless of which vendor you deploy.
