# Rule File Formats

Structure reference for common detection rule formats used in detection engineering. These are the file formats that detection rules are authored, stored, and managed in -- distinct from the runtime alert schemas covered in [Alert Log Fields](alert-log-fields.md).

Elastic Security rule files are the reference format in this repository, with Sigma as the portable source format; Splunk's YAML is described so public corpora that include it can be read. Last refreshed 2026-12-30: adds required metadata for review gates, an ES|QL rule shape, and AI-authorship provenance fields.

---

## Elastic Security TOML

Elastic detection rules are stored as TOML files in the [elastic/detection-rules](https://github.com/elastic/detection-rules) repository, and the same structure is used by teams managing custom rules as code with that repository's tooling.

### Structure

The `[metadata]` block carries lifecycle data; the `[rule]` block contains rule metadata and logic:

| Field | Description |
|---|---|
| `[metadata] creation_date`, `updated_date`, `maturity` | Lifecycle: `development`, `production`, `deprecated` |
| `rule_id` | Stable UUID; survives import and export (appears in alerts as `kibana.alert.rule.rule_id`) |
| `name` | Rule name |
| `description` | Rule description, including assumed scope |
| `author`, `license` | Authorship |
| `severity` | low, medium, high, critical |
| `risk_score` | Numeric risk score (0-100) |
| `type` | Rule type: `query`, `eql`, `esql`, `threshold`, `machine_learning`, `new_terms`, `threat_match` |
| `language` | Query language: `kuery`, `lucene`, `eql`, `esql` |
| `query` | Detection query |
| `index` | Index patterns to query (not used by `esql`, which names sources in the query) |
| `tags` | Array of tags including domain, tactic, data source, and provenance |
| `references` | Threat intel and research the rule is built on |
| `false_positives` | Named benign scenarios |
| `note` | Investigation guide in Markdown ([UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md) drafts these) |
| `setup` | Data and integration prerequisites |
| `building_block_type` | `default` for building blocks that feed correlation and risk rather than the analyst queue |

MITRE ATT&CK mappings use `[[rule.threat]]` blocks. Threshold rules add `[rule.threshold]`; new-terms rules add `[rule.new_terms]`.

### Example: EQL behavior rule

```toml
[metadata]
creation_date = "2025/01/15"
updated_date = "2026/12/30"
maturity = "production"

[rule]
rule_id = "0b3f7c1e-6a2d-4e8f-9c1a-5d7e2b4f8a10"
author = ["Detection Engineering Team"]
name = "Suspicious PowerShell Encoded Command"
description = """
Detects PowerShell started with an encoded-command argument, a common way to
obfuscate commands. Scope: Windows endpoints with EDR process telemetry mapped
to ECS. Known FN: encoded commands passed through a renamed interpreter.
"""
severity = "medium"
risk_score = 47
type = "eql"
language = "eql"
# Exact token match on process.args avoids substring over-match on
# process.command_line (for example, "-enc" inside an unrelated path).
query = '''
process where host.os.type == "windows" and event.type == "start" and
  process.name : ("powershell.exe", "pwsh.exe") and
  process.args : ("-enc", "-ec", "-e", "-EncodedCommand")
'''
# Illustrative pattern; point it at wherever your EDR's ECS-mapped process events land.
index = ["logs-edr.process-*"]
references = ["https://attack.mitre.org/techniques/T1059/001/"]
false_positives = [
    "Configuration management agents that launch PowerShell with encoded bootstrap scripts",
]
note = """## Triage
1. Decode the argument and review the decoded script.
2. Check the parent process and whether it is a sanctioned management agent.
"""
tags = [
    "Domain: Endpoint",
    "OS: Windows",
    "Use Case: Threat Detection",
    "Tactic: Execution",
    "Data Source: EDR",
    "Provenance: Human",
]

[[rule.threat]]
framework = "MITRE ATT&CK"

[[rule.threat.technique]]
id = "T1059"
name = "Command and Scripting Interpreter"

[[rule.threat.technique.subtechnique]]
id = "T1059.001"
name = "PowerShell"

[rule.threat.tactic]
id = "TA0002"
name = "Execution"
```

### Example: ES|QL higher-order rule (shape only)

Correlation over the alerts index is written as an ES|QL rule. The query below illustrates the shape of a host alert-burst rule of the kind the Tier 7 catalog uses; thresholds are hypotheses -- unvalidated design, test before production.

```toml
[rule]
rule_id = "5c2a9e4d-1f7b-4a3c-8e6d-2b9f0a7c4e11"
name = "Host Alert Burst Across Distinct Rules"
type = "esql"
language = "esql"
severity = "high"
risk_score = 73
building_block_type = "default"   # feed risk and correlation; promote after validation
query = '''
FROM .alerts-security.alerts-default
| WHERE @timestamp >= NOW() - 10 minutes
    AND kibana.alert.rule.rule_id != "5c2a9e4d-1f7b-4a3c-8e6d-2b9f0a7c4e11"   // exclude this rule's own alerts
| STATS rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
        alerts = COUNT(*)
        BY host.id, host.name
| WHERE rules >= 5 AND alerts >= 20
'''
# No workflow_status filter on purpose: alerts closed by a triage agent still count.
```

ES|QL feature status differs by version (LOOKUP JOIN GA in 8.19/9.1; CHANGE_POINT, INLINE STATS, FORK, and COMPLETION at varying preview or GA status) -- verify against release notes before depending on a command ([Elastic](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)). Rules that call a model through `COMPLETION` are covered in [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md).

---

## Sigma YAML

[Sigma](https://github.com/SigmaHQ/sigma) is a platform-agnostic detection rule format. Rules are written in YAML and converted to platform-specific queries using [pySigma](https://github.com/SigmaHQ/pySigma) backends. Sigma v2 adds correlation rules (event count, value count, temporal) and filters as separate documents.

### Structure

| Field | Description |
|---|---|
| `title` | Rule title |
| `id` | Unique UUID |
| `status` | test, experimental, stable, deprecated, unsupported |
| `description` | Rule description |
| `references` | Research the rule is built on |
| `author` | Rule author |
| `date` | Creation date |
| `modified` | Last modification date |
| `logsource` | Log source definition: `category`, `product`, `service` |
| `detection` | Detection logic: selection conditions, filters, condition expression |
| `tags` | MITRE ATT&CK tags (format: `attack.t1059.001`) |
| `level` | Severity: informational, low, medium, high, critical |
| `falsepositives` | Known false positive scenarios |

### Detection Logic

The `detection` block uses named selection and filter conditions combined with a `condition` expression:

- **Selection**: field-value mappings that define what to match
- **Filter**: field-value mappings that define what to exclude
- **Condition**: Boolean logic combining selections and filters (`selection and not filter`)

### Example

```yaml
title: Suspicious PowerShell Encoded Command
id: f3a1b2c4-5d6e-4f8a-9b0c-1d2e3f4a5b6c
status: stable
description: |
    Detects PowerShell started with an encoded-command argument, commonly used
    to obfuscate malicious commands. Scope: Windows process creation from the EDR.
references:
    - https://attack.mitre.org/techniques/T1059/001/
author: Detection Engineering Team
date: 2025-01-15
modified: 2026-12-30
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
    selection_flag:
        CommandLine|contains:
            - ' -enc '
            - ' -ec '
            - ' -EncodedCommand '
    filter_config_mgmt:
        ParentImage|endswith: '\ccmexec.exe'
        User|endswith: '\SYSTEM'
    condition: all of selection_* and not filter_config_mgmt
falsepositives:
    - Configuration management agent launching encoded bootstrap scripts as SYSTEM
tags:
    - attack.execution
    - attack.t1059.001
level: medium
```

The leading and trailing spaces in the `contains` values are deliberate: they reduce over-match on paths or arguments that merely contain the substring. Test the rule against a small fixture of tricky command lines before trusting it.

### Platform Conversion

Sigma rules are converted to platform-specific queries via pySigma. For the Elastic reference stack, the Elasticsearch backend emits Lucene, EQL, or ES|QL; the ECS pipelines map Sigma field names to ECS:

```bash
# ES|QL, Windows field names mapped to ECS
sigma convert -t esql -p ecs_windows rules/suspicious_powershell_encoded.yml

# EQL for an Elastic EQL rule
sigma convert -t eql -p ecs_windows rules/suspicious_powershell_encoded.yml
```

Other backends exist for other SIEMs; the conversion output is a starting point that still goes through the same review and test gate as hand-written content. Backend and pipeline names change between pySigma releases -- check `sigma list targets` and `sigma list pipelines`.

Sigma's coverage of AI-agent threats is thin compared with vendor rule packs; the ATR (Agent Threat Rules) format, listed in the SigmaHQ README, exports to Sigma for that domain (date unconfirmed, [SigmaHQ](https://github.com/sigmahq/sigma)).

---

## Splunk Security Content YAML

[Splunk Security Content](https://github.com/splunk/security_content) stores detection rules as YAML files with SPL queries. It is one of the largest public corpora, so grounded authoring ([UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md)) and corpus services read it even when the target SIEM is Elastic.

### Structure

| Field | Description |
|---|---|
| `name` | Detection name |
| `id` | Unique UUID |
| `description` | Detection description |
| `search` | SPL query |
| `type` | Detection type: `TTP`, `Anomaly`, `Hunting`, `Correlation` |
| `how_to_implement` | Implementation requirements |
| `known_false_positives` | Known false positive scenarios |
| `tags` | Metadata block containing MITRE mappings, analytic story, kill chain phases, confidence and impact |

The `tags` sub-block carries `mitre_attack_id`, `analytic_story`, `asset_type`, `security_domain`, and numeric `confidence` and `impact` used to compute risk. When reusing Splunk content as a reference for an Elastic rule, carry over the logic idea, the false-positive notes, and the ATT&CK mapping -- not the SPL.

---

## AI-Authorship Provenance (proposed)

AI-drafted rules go through the same gate as human rules, and the gate needs to know which is which. [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) owns the provenance record; the minimum to carry in the rule file:

| Field | Where | Values |
|---|---|---|
| Provenance tag | `tags` (Elastic) or `tags` (Sigma, custom namespace) | `Provenance: Human`, `Provenance: AI-assisted`, `Provenance: AI-generated` |
| Generator and version | Custom metadata field or PR description | Model or agent identity, skill or prompt version |
| Grounding references | `references` | The corpus rules, CTI, and telemetry samples the draft relied on |
| Test evidence | CI artifact linked from the PR | Positive and negative test results, emulation run ID |
| Human approver | Commit or merge record | The reviewer who approved, never the generating agent |

Signing of rule content in the pipeline is covered in [Prerequisite 02](../prerequisites/02-process-maturity.md).

---

## Format Comparison

| Attribute | Elastic TOML | Sigma YAML | Splunk YAML |
|---|---|---|---|
| Query language | KQL, Lucene, EQL, ES\|QL | Platform-agnostic (Sigma syntax) | SPL |
| Platform binding | Elastic Security | None (converted via pySigma) | Splunk Enterprise Security |
| Stable identifier | `rule_id` | `id` | `id` |
| MITRE mapping format | Nested TOML blocks | Tags (`attack.t1059.001`) | Tags (`mitre_attack_id`) |
| Severity representation | `severity` + `risk_score` | `level` | `confidence` + `impact` = risk |
| False positives | Dedicated `false_positives` field | Dedicated `falsepositives` field | Dedicated `known_false_positives` field |
| Investigation guide | `note` | Not in spec (external) | Analytic story / external |
| Correlation | ES\|QL over alerts, EQL sequences, building blocks | Sigma correlation documents | Correlation searches, RBA |
| Detection type taxonomy | Rule `type` (query, eql, esql, threshold, new_terms) | Implicit in logsource + detection | Explicit `type` (TTP, Anomaly, Hunting) |

Understanding these formats is necessary for any workflow that reads, validates, converts, or enriches detection rules -- whether manually or with AI assistance.
