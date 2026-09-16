# Tools & Projects

Open source tools and projects relevant to AI-assisted detection engineering, organized by category. **Refreshed September 2026.**

---

## Detection Rule Repositories

| Project | Description | Link |
|---|---|---|
| **SigmaHQ/sigma** | Platform-agnostic detection rules in Sigma YAML format. The largest community-maintained detection rule repository. Rules map to MITRE ATT&CK and cover Windows, Linux, cloud, and application log sources. 2026: Sigma Assistant uses OpenAI to auto-generate Title and Description from Detection block. | [github.com/SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) |
| **elastic/detection-rules** | Elastic Security detection rules in TOML format. Includes KQL, EQL, and ES\|QL queries with MITRE mappings. Maintained by Elastic's Threat Research team. About 1,990 active rules plus 129 building blocks and 141 hunts (Sep 2026); ATT&CK v19 support and multi-version threat mappings from dev-v2.0.0 (Jul 2026); ES\|QL COMPLETION rules for LLM triage inside the rule engine. | [github.com/elastic/detection-rules](https://github.com/elastic/detection-rules) |
| **splunk/security_content** | Splunk Security Content — detection rules (SPL), analytic stories, playbooks, and macros for Splunk Enterprise Security. Organized by MITRE ATT&CK and analytic story. ESCU 5.22 (2026) added MCP detection content. | [github.com/splunk/security_content](https://github.com/splunk/security_content) |
| **agentshield-ai/sigma-ai** | **2026 — community starter content for AI-agent attacks.** Sigma rules with `product: ai_agent` covering prompt injection, MCP tool poisoning, agent identity abuse, credential access via agents. Reference content for [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md). | [github.com/agentshield-ai/sigma-ai](https://github.com/agentshield-ai/sigma-ai) |

---

## Detection Engineering Tools

| Project | Description | Link |
|---|---|---|
| **SigmaHQ/pySigma** | Python library for processing and converting Sigma rules to platform-specific queries (Elastic, Splunk, Sentinel, etc.). Backend plugin architecture supports custom target platforms. The deterministic floor that any AI translation must beat. | [github.com/SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma) |
| **AttackIQ/SigmAIQ** | **LangChain + pySigma + LLM toolkit.** Vector embeddings of Sigma rules for similarity search; LLM agents for translation and reverse-translation (backend query → Sigma). Most mature open-source pySigma+LLM project. | [github.com/AttackIQ/SigmAIQ](https://github.com/AttackIQ/SigmAIQ) |
| **LOLRMM** | Living Off the Land RMM — reference of legitimate Remote Monitoring and Management tools abused by attackers. Useful for building detection rules targeting dual-use RMM software. | [lolrmm.io](https://lolrmm.io/) |
| **LOLBAS** | Living Off the Land Binaries and Scripts — companion reference for legitimate Windows binaries abused by attackers. | [lolbas-project.github.io](https://lolbas-project.github.io/) |
| **SOC Prime Sigma Rules / Uncoder.IO** | Community-contributed detection rules in Sigma format on the Threat Detection Marketplace; Uncoder.IO open-source IDE for cross-SIEM detection translation (10+ source / 21+ target). | [socprime.com](https://socprime.com/) / [uncoder.io](https://uncoder.io/) / [github.com/UncoderIO/Uncoder_IO](https://github.com/UncoderIO/Uncoder_IO) |
| **TracecatHQ/tracecat** | **Open-source AI-native SOAR.** Python-based detection logic, sandboxed agent execution (nsjail), prompt-to-automation generation. Build-vs-buy alternative for teams that want detection-as-code with agent execution they own. | [github.com/TracecatHQ/tracecat](https://github.com/TracecatHQ/tracecat) |

---

## ATT&CK Mapping & Visualization

| Project | Description | Link |
|---|---|---|
| **MITRE ATT&CK** | The ATT&CK knowledge base. v18 (Oct 2025) introduced Detection Strategies + Analytics, replacing legacy Detections + Data Sources; v19 (Apr 2026) split Defense Evasion into Stealth and Defense Impairment; v19.2 (Aug 2026) was the first agile release. See [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md). | [attack.mitre.org](https://attack.mitre.org/) |
| **MITRE ATT&CK Navigator** | Web application for visualizing ATT&CK technique coverage. Create layers showing detection coverage, red team activity, or gap analysis. | [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/) |
| **MITRE ATLAS** | **Adversarial Threat Landscape for AI Systems.** v5.4.0 (Feb 2026) added agentic AI techniques: Tool Poisoning, Escape to Host, AI Service API as C2 (AML.T0096), SesameOp case study (AML.CS0042); calendar versioning from v2026.05 with a YAML v6 format; v2026.09 (Sep 2026) adds multimodal triggers, agent response biasing, and an AI-honeypot mitigation. Essential for [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md). | [atlas.mitre.org](https://atlas.mitre.org/), [releases](https://github.com/mitre-atlas/atlas-data/releases) |
| **DeTT&CT** | Detection and Technique Tracking — framework for scoring detection quality and visibility per ATT&CK technique. Generates Navigator layers from YAML data source and detection scoring files. Inspirational reference for [UC-06](../use-cases/posture-assessment/06-mitre-attack-posture-scoring.md). | [github.com/rabobank-cdc/DeTTECT](https://github.com/rabobank-cdc/DeTTECT) |
| **MITRE ATT&CK STIX Data** | Machine-readable ATT&CK data for technique descriptions and procedure examples. | [github.com/mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) |

---

## AI-Assisted Detection Projects

| Project | Description | Link |
|---|---|---|
| **CTI-REALM (Microsoft)** | **Open-source benchmark for end-to-end agent-driven detection rule generation** (Mar 2026). Read CTI → identify techniques → explore telemetry → iterate KQL → emit Sigma + KQL. 37 reports across Linux/AKS/Azure scenarios. Reference methodology for [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-21](../use-cases/strategic/21-threat-intelligence-synthesis.md), [validation harness](../concepts/validation-harness.md). | [microsoft.com/en-us/security/blog/2026/03/20](https://www.microsoft.com/en-us/security/blog/2026/03/20/cti-realm-a-new-benchmark-for-end-to-end-detection-rule-generation-with-ai-agents/) |
| **InfoSecJay/sigma-llm-doc** | LLM-generated investigation guides for Sigma rules. Uses Claude to produce structured investigation and triage documentation for each detection rule. | [github.com/InfoSecJay/sigma-llm-doc](https://github.com/InfoSecJay/sigma-llm-doc) |
| **InfoSecJay/sigma-rules-enriched** | Enriched Sigma rule dataset — Sigma rules augmented with additional context, investigation guidance, and metadata using LLM processing. | [github.com/InfoSecJay/sigma-rules-enriched](https://github.com/InfoSecJay/sigma-rules-enriched) |
| **InfoSecJay/threat-detection-explorer (Detection Explorer)** | 15,689 rules from 13 repositories (Sigma, Elastic and Elastic protections and hunting, Splunk ESCU, Sentinel, Google SecOps, Panther and PyPanther, Sublime, LOLRMM, Okta, Auth0) normalized into one schema with a per-rule quality score, rule modality, extracted observables, and provenance. Public read-only REST API (no auth, 40 requests per 10 seconds): detections, compare and coverage-gap, MITRE coverage matrices, actors, trending techniques and data sources, newly covered techniques, weekly digest and RSS, export. Nightly commit-pinned sync with a reproducible methodology endpoint that publishes per-source licenses. The facts layer for [UC-34](../use-cases/rule-content-engineering/34-corpus-grounded-detection-engineering.md) and [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md). | [detectionexplorer.io](https://detectionexplorer.io/), [API docs](https://detectionexplorer.io/api/docs), [github.com/InfoSecJay/threat-detection-explorer](https://github.com/InfoSecJay/threat-detection-explorer) |
| **elastic/agent-skills** | Open-source skills that give Cursor, Claude Code, Copilot, Windsurf, Cline, OpenCode, and Gemini CLI the ability to provision Elastic, load sample data, triage alerts, manage detection rules, and work cases (Mar 2026). | [github.com/elastic/agent-skills](https://github.com/elastic/agent-skills) |
| **SpecterOps Skills** | 26 plugin families, 79 skills, and 22 agent definitions packaging security tradecraft for AI agents; "context design is interface design" (Sep 2026). A second supply chain to pin and review. | [specterops.io](https://specterops.io/blog/2026/09/02/specterops-skills/) |
| **CDESpace/Detection-Skills (Vega Threat Research OpenSpec)** | Portable triage, investigation, and tuning knowledge as SKILL.md packages so a deterministic detection can hand off to an agentic triage skill (Aug 2026). | [github.com/CDESpace/Detection-Skills](https://github.com/CDESpace/Detection-Skills) |
| **elastic/cicd-abuse-detector** | 50+ regex signals plus an LLM verdict for GitHub Actions, GitLab CI, and Azure DevOps pipeline abuse; results indexed to Elasticsearch (Apr 2026). Pattern reference for deterministic-first, LLM-second detection. | [elastic.co/security-labs](https://www.elastic.co/security-labs/threat-command/detecting-cicd-pipeline-abuse-with-llm-augmented-analysis) |
| **WRG-11/wrg-sigma-rules** | Claude Code plugin with `draft_rule`, `validate_rule` (pySigma plus linter), `convert_rule`, and writer, reviewer, and gap-analyzer skills over a 296-rule corpus. | [github.com/WRG-11/wrg-sigma-rules](https://github.com/WRG-11/wrg-sigma-rules) |

---

## MCP Servers for SOC Workflows

The Model Context Protocol (MCP) standardized in 2025 became table-stakes for AI-augmented SOC tooling in 2026. The 2026-07-28 specification revision removed sessions and the initialize handshake and deprecated sampling, elicitation, roots, and the SSE transport with a twelve-month window; most servers below predate it and will need migration. Governance, licensing, and tool-poisoning risk for this layer are covered in [UC-34](../use-cases/rule-content-engineering/34-corpus-grounded-detection-engineering.md). Notable published MCP servers:

| Server | Description | Link |
|---|---|---|
| **MHaggis/Security-Detections-MCP** | Michael Haag's corpus server: 9,753 rules from Sigma, Splunk ESCU, Elastic, Sublime, community KQL, CrowdStrike CQL, and Jamf Protect, plus 176 ATT&CK actors and 8,833 extracted procedures. Hosted at detect.michaelhaag.org with 25 read-only tools (search, filters, coverage, gaps, actors, Navigator) and 200 free calls per day; local build with 81 tools adding pattern learning, templates, a knowledge graph, and a LangGraph CTI-to-draft-PR pipeline; 11 expert prompts; 14 Claude Code skills; 15 Cursor agents. The reasoning and workflow layer for [UC-34](../use-cases/rule-content-engineering/34-corpus-grounded-detection-engineering.md); companion [mitre-attack-mcp](https://github.com/MHaggis/mitre-attack-mcp) tracks ATT&CK v19. | [github.com/MHaggis/Security-Detections-MCP](https://github.com/MHaggis/Security-Detections-MCP), [detect.michaelhaag.org](https://detect.michaelhaag.org/) |
| **Microsoft Sentinel MCP Server** | GA 2026 with tool collections for data exploration (table search, data lake KQL, entity analysis), triage (incidents, alerts, advanced hunting, Defender actions), and Security Copilot agent creation; saved KQL can be turned into custom tools with `{Parameter}` placeholders. Hosted only, Entra-authenticated. | [learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-overview](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-overview) |
| **Elastic Agent Builder MCP server** | Built into Kibana (`/api/agent_builder/mcp`, GA 9.3): exposes built-in and custom ES\|QL tools, `security.create_detection_rule`, and rule preview; Agent Builder also consumes external MCP servers (preview 9.3+). The older `mcp-server-elasticsearch` is deprecated. The Elastic Security MCP App (May 2026) adds interactive triage, attack discovery, cases, and rule tools for Claude, VS Code, and Cursor. | [elastic.co/docs](https://www.elastic.co/docs/explore-analyze/ai-features/agent-builder/mcp-server), [example-mcp-app-security](https://github.com/elastic/example-mcp-app-security) |
| **Splunk MCP Server 2.0** | Official, runs inside Splunk (preinstalled in Cloud 10.6); SPL and SPL2 generation and execution, saved searches, read-only alert tools, custom tools, SPL allow-list, per-tool rate limits, OAuth, provenance in `_audit` (Sep 8, 2026). | [github.com/CiscoDevNet/Splunk-MCP-Server-official](https://github.com/CiscoDevNet/Splunk-MCP-Server-official) |
| **google/mcp-security** | Google's SecOps, Google Threat Intelligence, Security Command Center, and SOAR servers: rules, retrohunts, exclusions, entity lookup, IOC enrichment. | [github.com/google/mcp-security](https://github.com/google/mcp-security) |
| **CrowdStrike/falcon-mcp** | Community-supported Falcon server with 30+ modules including NG-SIEM CQL queries, detections, intel, hosts, identity. | [github.com/CrowdStrike/falcon-mcp](https://github.com/CrowdStrike/falcon-mcp) |
| **Sentinel-One/purple-mcp** | Read-only Purple AI and PowerQuery access; "you cannot make changes to your account or any objects." | [github.com/Sentinel-One/purple-mcp](https://github.com/Sentinel-One/purple-mcp) |
| **Datadog MCP Server (security toolset)** | Hosted; signals, findings, and full detection-rule and suppression CRUD under Datadog RBAC (write tools; scope carefully). | [docs.datadoghq.com](https://docs.datadoghq.com/security/mcp_server/) |
| **SigmaHQ/sigma-mcp-server, timescale/rsigma** | Sigma validation, linting (85 checks), conversion (30+ pySigma backends), and evaluation against sample events, as MCP tools for the authoring loop. | [sigma-mcp-server](https://github.com/sigmahq/sigma-mcp-server), [rsigma](https://github.com/timescale/rsigma) |
| **cyberbuff/atomic-red-team-mcp, sect0r-cybersec/claudera** | Query and validate Atomic Red Team tests (execution disabled unless enabled); Caldera operations over MCP with hashed payload allow-lists. Lab only. | [atomic-red-team-mcp](https://github.com/cyberbuff/atomic-red-team-mcp), [claudera](https://github.com/sect0r-cybersec/claudera) |
| **Panther MCP Server** | Detection rule writing, alert triage, pattern analysis. One of the more mature implementations. | [panther.com/blog/10-your-detection-engineering-workflows-with-mcp](https://panther.com/blog/10-your-detection-engineering-workflows-with-mcp) |
| **LimaCharlie MCP Server** | Documented MCP server for SecOps agentic workflows; powers their daily MDR pipeline. | [docs.limacharlie.io/docs/mcp-server](https://docs.limacharlie.io/docs/mcp-server) |
| **SOC Prime Uncoder MCP** | MCP-server pattern for agentic detection workflows; integrates with Uncoder AI translation. | [socprime.com/uncoder-ai/](https://socprime.com/uncoder-ai/) |
| **Tines MCP** | Tines AI Interaction Layer (Jan 2026): build MCP servers in Tines, AI Agent actions connect to remote MCP servers, tunnel support for private MCP. | [tines.com/docs/actions/templates/mcp-server](https://www.tines.com/docs/actions/templates/mcp-server/) |
| **Wazuh + Jetbalsa OpenSearch MCP** | OpenSearch MCP server for AI-driven hunts; pairs with Wazuh local-LLM threat hunting. | [wazuh.com/blog/leveraging-artificial-intelligence-for-threat-hunting-in-wazuh](https://wazuh.com/blog/leveraging-artificial-intelligence-for-threat-hunting-in-wazuh/) |
| **Anthropic MCP Specification** | The protocol itself. | [modelcontextprotocol.io](https://modelcontextprotocol.io/) |

---

## Threat Modeling for AI Systems

| Tool | Description | Link |
|---|---|---|
| **STRIDE-GPT** | LLM-assisted threat modeling using STRIDE methodology. Active 2026. | [github.com/mrwadams/stride-gpt](https://github.com/mrwadams/stride-gpt) |
| **ASTRIDE** | Agent-aware STRIDE variant for AI systems. Emerging 2026 tooling. | Various community implementations |

---

## Detection-as-Code Pipelines

| Project | Description | Link |
|---|---|---|
| **infosecB/detection-as-code** | Reference Sigma-to-Splunk DaC pipeline; useful template even as ecosystem matures. | [github.com/infosecB/detection-as-code](https://github.com/infosecB/detection-as-code) |
| **Chainguard Actions** | Secure-by-default GitHub Actions catalog with AI agents detecting unsafe patterns; relevant for [UC-31](../use-cases/rule-content-engineering/31-detection-content-provenance.md) detection-as-code repo security. | [chainguard.dev](https://chainguard.dev/) |
| **Sigstore / cosign** | OpenSSF keyless signing infrastructure. Reference signing platform for [UC-31](../use-cases/rule-content-engineering/31-detection-content-provenance.md). | [sigstore.dev](https://www.sigstore.dev/) / [github.com/sigstore/cosign](https://github.com/sigstore/cosign) |

---

## Adversary Emulation & Validation

| Project | Description | Link |
|---|---|---|
| **MITRE CALDERA** | Adversary emulation platform — automates ATT&CK-based adversary behavior for testing detections. Foundation for [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md). | [github.com/mitre/caldera](https://github.com/mitre/caldera) |
| **Atomic Red Team** | Library of small, portable detection tests mapped to ATT&CK. The canonical test library for [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md). 1,000+ tests across 200+ techniques. | [github.com/redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) |
| **DataDog/stratus-red-team** | Cloud-native attack simulation. Coverage for AWS, Azure, GCP, Kubernetes. | [github.com/DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team) |
| **Elastic Detection Rules RTA** | Red Team Automation scripts for Elastic rule testing. | [github.com/elastic/detection-rules/tree/main/rta](https://github.com/elastic/detection-rules/tree/main/rta) |
| **Splunk contentctl** | Splunk's detection content management tool with built-in test capabilities. | [github.com/splunk/contentctl](https://github.com/splunk/contentctl) |

---

## Forensics & Hunting

| Tool | Description | Link |
|---|---|---|
| **Chainsaw** | Fast Windows event log analysis tool. Parses EVTX files against Sigma rules for rapid triage. | [github.com/WithSecureLabs/chainsaw](https://github.com/WithSecureLabs/chainsaw) |
| **Hayabusa** | Windows event log fast forensics timeline generator. Supports Sigma rules and produces MITRE ATT&CK-mapped timelines. | [github.com/Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa) |
| **BloodHound 9.x** | SpecterOps identity attack-path analysis. April 2026: BloodHound 9.0 + OpenGraph extensions for Okta / GitHub / Jamf + BloodHound Scentry (Feb 2026); 9.0 introduced structured graphs via extension schemas so pathfinding and findings work over arbitrary identity sources; July 2026 extended attack-path management to AI-agent identities (Entra Agent ID, Copilot agents, AWS agentic identities). Identity-attack-path data feeding [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md). | [github.com/SpecterOps/BloodHound](https://github.com/SpecterOps/BloodHound), [OpenGraph](https://bloodhound.specterops.io/opengraph/overview) |

---

## Schema References

| Reference | Description | Link |
|---|---|---|
| **Elastic Common Schema (ECS)** | Field naming and normalization standard used by Elastic. | [elastic.co/guide/en/ecs](https://www.elastic.co/guide/en/ecs/current/index.html) |
| **Splunk Common Information Model (CIM)** | Splunk's data normalization framework. | [docs.splunk.com/Documentation/CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Overview) |
| **Microsoft ASIM** | Advanced Security Information Model — Sentinel's normalization schema. | [learn.microsoft.com/en-us/azure/sentinel/normalization](https://learn.microsoft.com/en-us/azure/sentinel/normalization) |
| **OCSF** | Open Cybersecurity Schema Framework — emerging cross-platform schema. | [schema.ocsf.io](https://schema.ocsf.io/) |

---

## Data Science / ML Libraries

| Library | Use Case | Link |
|---|---|---|
| **Pandas** | Dataframe manipulation for alert data, rule metadata, and analysis results. | [pandas.pydata.org](https://pandas.pydata.org/) |
| **NumPy** | Numerical operations for scoring, statistical analysis, and array manipulation. | [numpy.org](https://numpy.org/) |
| **SciPy** | Statistical functions for anomaly detection, clustering analysis, and threshold calculations. | [scipy.org](https://scipy.org/) |
| **scikit-learn** | Machine learning algorithms — clustering (DBSCAN, K-Means), classification, dimensionality reduction. | [scikit-learn.org](https://scikit-learn.org/) |
| **Anthropic SDK** | Python SDK for the Claude API. Used for LLM-based rule enrichment, alert summarization, and investigation guide generation. | [github.com/anthropics/anthropic-sdk-python](https://github.com/anthropics/anthropic-sdk-python) |
| **OpenAI SDK** | Python SDK for the OpenAI API. | [github.com/openai/openai-python](https://github.com/openai/openai-python) |
| **elasticsearch-py** | Official Python client for Elasticsearch. Used for querying alert indices, rule metadata, and detection results. | [github.com/elastic/elasticsearch-py](https://github.com/elastic/elasticsearch-py) |
| **splunk-sdk** | Splunk SDK for Python. Used for running SPL queries, managing saved searches, and extracting notable events. | [github.com/splunk/splunk-sdk-python](https://github.com/splunk/splunk-sdk-python) |
| **mitreattack-python** | Python library for working with ATT&CK STIX data. | [github.com/mitre-attack/mitreattack-python](https://github.com/mitre-attack/mitreattack-python) |
| **Splink** | Fellegi-Sunter probabilistic record linkage in Python; trains without labels; term-frequency adjustment and fuzzy matching. The deterministic backbone of [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md). | [moj-analytical-services.github.io/splink](https://moj-analytical-services.github.io/splink/) |
| **Zingg** | Spark-scale entity resolution with active learning; deterministic plus probabilistic matching for large identity sources. | [github.com/zinggAI/zingg](https://github.com/zinggAI/zingg) |

---

## Eval Frameworks for AI-DE

| Framework | Description | Link |
|---|---|---|
| **promptfoo** | Open-source LLM eval framework with CI integration. Reference framework for [validation harness](../concepts/validation-harness.md). | [promptfoo.dev](https://www.promptfoo.dev/) |
| **LangSmith** | LangChain's observability + eval platform. | [smith.langchain.com](https://smith.langchain.com/) |
| **Braintrust** | LLM evaluation platform with golden-set management. | [braintrust.dev](https://www.braintrust.dev/) |
| **Inspect AI** | UK AISI eval framework; CTI-REALM benchmark uses Inspect-AI. | [inspect.aisi.org.uk](https://inspect.aisi.org.uk/) |
| **Elastic LLM performance matrix and benchmark method** | Three suites (Agent Builder capabilities, Attack Discovery, Automatic Migration), trace-based grading, blind per-model judging; the published matrix scores models per capability and recommends against any scoring 5 or below (Aug 2026). | [benchmark](https://www.elastic.co/security-labs/threat-command/llm-benchmarking-agentic-soc), [matrix](https://www.elastic.co/docs/solutions/security/ai/large-language-model-performance-matrix) |
| **OpenAI Evals** | OpenAI's eval framework. | [github.com/openai/evals](https://github.com/openai/evals) |
