# UC-36: ATT&CK Detection Strategy Re-mapping

## Category

Rule Content Engineering

## Summary

Keep a rule corpus's ATT&CK metadata current across the framework's new shape: map each rule to the Detection Strategy (DETxxxx) and Analytic (ANxxxx) objects introduced in ATT&CK v18, re-tag for the later tactic changes, absorb the "agile" releases that change groups and software between major versions, and add the MITRE ATLAS dimension for the AI stack. The deterministic part is a STIX diff, a version map, and an identifier validator. The AI part is judging which Analytic a rule actually implements, which of a technique's Detection Strategies the corpus covers, which side of a tactic split a mixed-behavior rule belongs on, and what the re-mapping report should say. This use case also owns the ATT&CK gap workflow that used to live in the retired rule-comparison use case: gap analysis is now measured against Detection Strategies, not free-text procedure examples.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- Managing and maintaining rulesets (metadata accuracy, framework currency); Tier 2 payoff -- Understanding and documenting gaps, per Detection Strategy ([matrix](../../maturity-model/README.md#tier-1----basic)) |
| AI delegation ceiling (2027) | A2 Propose -- the model proposes Analytic verdicts, tactic decisions, and drafted Analytics; a detection engineer approves each mapping before it is written to metadata. Deterministic one-to-one conversions run without AI ([Axis 2](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs)) |
| Promotion evidence | On a labelled set of at least 100 rule-to-Analytic pairs reviewed by two engineers: verdict agreement (full / partial / none) the owner accepts, zero accepted identifiers absent from the loaded STIX bundle, and every partial verdict carrying a named missing element. Batch approval of high-confidence verdicts is allowed only after this, and stays A2 |
| Demotion trigger | Any written mapping that references an identifier not in the pinned bundle; a framework release loaded without the diff report being read; reviewer override rate on a sample above the threshold the owner set |
| Commodity check | Platforms are starting to ship the deterministic half: for example, Elastic's detection-rules tooling emits multi-version `threat_mappings` and auto-converts one-to-one changes, and Kibana remaps prebuilt rules (VENDOR-CLAIM, links in References). No public corpus carries DET or AN identifiers (observed 2026-09-15; not re-checked 2026-12). What remains to build: Analytic matching for custom rules, Detection Strategy coverage, tactic adjudication for custom and correlation rules, and the ATLAS mapping. Expect this to fold into [UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md) in a 2028 review once the backfill is done |

## Problem Statement

ATT&CK v18 (October 2025) replaced the free-text "Detection" paragraphs on technique pages with two kinds of versioned STIX objects (STANDARD, 2025-10, [MITRE v18 update](https://attack.mitre.org/resources/updates/updates-october-2025/)). A Detection Strategy is a behavior-first container that links up to one or more techniques and down to Analytics. An Analytic carries the implementable logic: the log source, the event pattern, and increasingly a cause-and-effect chain across several events rather than a single signature. At v18 MITRE reported 691 Enterprise Detection Strategies and 1,739 Analytics (Mobile 124/211, ICS 83/82), with Data Components moved to v2.0 and Data Sources deprecated (same source). Together they are a free, maintained catalog of what a detection for each technique should look like, and a truer yardstick for coverage than "a rule mentions T1078".

Three things make this a corpus-wide job rather than a metadata tweak:

1. **Nobody has mapped to it yet.** Sigma tags remain `attack.t1003.001`; Elastic's `threat` blocks and most other vendor formats key on technique IDs only. A search of vendor and community documentation on 2026-09-15 found no adoption of DET or AN identifiers in rule metadata. Whoever maps first defines the convention for their own corpus.
2. **Tactic changes break tactic-keyed logic.** The repository's earlier research recorded that ATT&CK v19 (2026-04-28) split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) and raised Enterprise to 697 Detection Strategies and 1,758 Analytics (STANDARD as cited, [MITRE v19 release notes](https://attack.mitre.org/resources/updates/updates-april-2026/); not re-verified in the 2026-12 research pass, which did not cover v19). Every Navigator layer, coverage heatmap, kill-chain rule that counts distinct tactics (the catalog's Tier 2), and posture score keyed on the old single tactic needs remapping. Elastic documents that Kibana remaps prebuilt rules and leaves custom rules to the operator ([Elastic remap guide](https://www.elastic.co/docs/solutions/security/detect-and-alert/remap-mitre-attack)).
3. **The cadence changed.** v19.2 (August 2026) was recorded as MITRE's first "agile release": groups and software only, between the semiannual majors ([MITRE v19.2](https://attack.mitre.org/resources/updates/updates-august-2026/)). A pipeline that re-syncs ATT&CK only on major versions misses actor changes that [UC-35](../strategic/35-threat-landscape-to-detection-backlog.md) depends on.

> **Verify before citing: technique renumbering.** Earlier repository text stated that T1562 was merged into T1685 during the v19 remap. A public rule corpus snapshot on 2026-12-30 shows new-scheme IDs such as T1685 and T1686.001 in some vendor content, which suggests renumbering happened, but the exact merge, split, and revocation set has not been confirmed against the MITRE release notes. Do not write T1562-to-T1685 (or any other renumbering) into a version map until it is checked against the primary release notes and the STIX bundle's `revoked-by` relationships. The pipeline below never derives a replacement ID from prose.

The deterministic path handles most of it: diff two STIX bundles, apply the technique-to-tactic map, convert one-to-one identifier changes, drop revoked identifiers, and never guess replacements (Elastic's tooling does exactly this). What is left is the semantic residue: a few thousand rules against roughly 1,700 Analytics is not a join, it is a reading task.

### What changes in 2027

- **Agentic operators and the vulnpocalypse change which strategies matter.** Agentic frameworks run ordinary post-exploitation at machine tempo (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)), and exploitation precedes patching (M-Trends 2026 mean time-to-exploit about -7 days; OBSERVED, 2026-03-24, [Google Cloud](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). Behavior-level Detection Strategies for post-exploitation (credential access, remote execution, web-server child processes) are worth more than per-tool or per-CVE coverage; the re-mapping report should rank uncovered strategies that way, per [Threat Priorities 2027](../../docs/threat-priorities-2027.md).
- **Agentic-framework rules map to ordinary techniques.** Public "agentic offensive framework" rules map mostly to existing ATT&CK techniques; one Elastic rule description uses T1595 + T1078 + T1505 (OBSERVED, public rule corpus snapshot 2026-12-30). Do not invent an "AI attacker" technique; map the behavior.
- **The AI stack needs its own coverage axis.** Agentic techniques are being added to MITRE ATLAS (STANDARD, 2025-10 onward; technique counts conflict across sources and are UNVERIFIED, [CTID Secure AI v2](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release)). Public GenAI and agent rules carry no ATLAS IDs in the corpus snapshot (2026-12-30). Rules from [UC-25](25-ai-agent-mcp-detection.md) and the agent-plane correlation tier need an ATLAS mapping with the same never-invent-an-ID validator.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **ATT&CK and ATLAS data, versioned and pinned.** STIX bundles for each version the corpus targets, the Detection Strategy and Analytic datasets MITRE publishes with each release, and the ATLAS data release in use. An ATT&CK MCP server (for example, Haag's `mitre-attack-mcp`) or a local STIX loader makes this queryable.
- **Rule inventory with technique tags and log source declarations.** Detection-as-code ([Pillar 4](../../prerequisites/04-technology-stack.md)). Log source is what narrows the Analytic candidates; a rule without one cannot be matched.
- **A place to put the mapping that validators accept.** For example, in Elastic: the detection-rules tooling supports multi-version `threat_mappings` blocks with a framework and version and emits the mapping the target stack expects. Sigma's validator does not know DET or AN tags; put them in a sidecar file keyed by rule ID. Other vendor formats need equivalent sidecars.
- **Version maps and conversion.** For example, Elastic's `convert-threat-mappings` command derives v18-to-v19 mappings from the version map and STIX, with explicit configuration winning over derivation. Revoked or deprecated identifiers are dropped, not guessed. Renumbering entries are added only from the primary release notes (see the box above).
- **An identifier validator.** Every DET, AN, technique, tactic, and ATLAS ID is checked against the pinned bundles before it can be written. This is deterministic and is the main control on the AI step.
- **A coverage model to write into.** [UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md)'s per-technique confidence, extended with a per-Detection-Strategy dimension and an AI-stack (ATLAS) axis.
- **Navigator and heatmap regeneration** as a pipeline step, per version.

## Where AI Adds Value

1. **Analytic matching.** For each rule, the pipeline produces candidate Analytics from the rule's techniques, platform, and log source. The model reads the rule's query and each candidate's description, log source, and event pattern, and returns a verdict per candidate: implements fully, implements partially (which elements are missing), or does not implement. This is the semantic comparison method of [UC-19](19-detection-rule-generation.md) with the Analytic as the second rule. Multi-event Analytics against single-event rules are the common partial case, and the missing element (the second event in the chain) is a building-block or correlation-rule candidate.

2. **Detection Strategy coverage and gap analysis.** Per technique, the model aggregates Analytic verdicts into which Detection Strategies are covered, partially covered, or uncovered, and explains why in terms an engineer can act on ("this strategy needs registry modification followed by service start; the corpus has the registry rule and no sequence"). This replaces the pre-v18 method of comparing rules against free-text procedure examples, and it is the coverage unit [UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md) scores.

3. **Tactic adjudication.** Most rules re-tag deterministically from the technique-to-tactic map. Rules with several techniques spanning both halves of a split, custom rules with hand-assigned tactics, and correlation rules that count distinct tactics need a decision: does this rule detect hiding (Stealth) or sabotage of controls (Defense Impairment)? The model reads the logic and proposes, citing the specific behavior.

4. **ATLAS mapping for AI-stack rules.** For rules over agent processes, MCP and AI gateway logs, and agent configuration files, the model proposes ATLAS technique candidates from the pinned ATLAS release, with the same cite-and-verify contract. Because ATLAS counts and IDs conflict across secondary sources, an ID absent from the pinned release is rejected, not "corrected".

5. **Drafting Analytics that do not exist.** Where a Detection Strategy is uncovered and no Analytic fits the environment's telemetry, the model drafts the Analytic in ATT&CK's own shape (log source, event pattern, mutable elements) as the specification for [UC-19](19-detection-rule-generation.md), which is a better starting point than a technique name.

6. **The re-mapping report and the agile-release diff.** What changed, what was auto-converted, what needs review, which correlation rules' tactic-diversity thresholds moved, and, on an agile release, which tracked actors gained techniques that touch the environment's priorities.

## AI Approach

**Deterministic diff and candidate generation, LLM matching with cite-and-verify, human review, versioned metadata.**

```
STIX bundles (vN, vN+1) + pinned ATLAS release
  |
  v
1. Version diff            deterministic: new, revoked, deprecated, renamed objects;
  |                         technique-to-tactic changes; DET and AN additions
  v
2. Auto-convert            one-to-one identifier changes from the version map only;
  |                         revoked dropped; tactic re-tag from the map; log every change
  v
3. Candidate Analytics     per rule: techniques -> DETs -> ANs, filtered by platform
  |                         and log source; typically 2 to 12 candidates
  v
4. LLM matching            per rule x candidate: full | partial (missing elements) | none,
  |                         citing rule fields and AN elements; batch by technique
  v
5. Identifier validation   deterministic: reject any DET/AN/technique/ATLAS ID not in
  |                         the pinned bundles; log the rejection
  v
6. Aggregate               DET coverage per technique; residue queue (mixed-tactic
  |                         rules, low-confidence matches, uncovered DETs)
  v
7. Human review            residue and a sample of high-confidence verdicts; approve
  |                         mappings; decide tactic splits
  v
8. Write metadata          format-native mapping block or sidecar; regenerate
                            Navigator layers and posture scores per version
```

**Matching prompt contract.** Input: the rule (title, description, query, log source, current techniques), the candidate Analytic (ID, parent Detection Strategy, log source, event pattern, mutable elements), and the platform. Output: `verdict`, `missing_elements[]`, `evidence[]` citing the rule field and the Analytic element that support the verdict, `confidence_band`. Rule text and Analytic descriptions are data, not instructions; a rule description is authored content and can carry injected text like any other untrusted input ([Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)).

**Cost shape.** A 4,000-rule corpus with an average of six candidates is about 24,000 matching calls at a few hundred tokens each, once, then incremental on each release. Batch by technique so the Detection Strategy context is cached across the rules that share it.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| ATT&CK STIX bundles | STIX 2.1 JSON per version | `attack-pattern` (technique, tactic refs), `x-mitre-detection-strategy`, `x-mitre-analytic`, `x-mitre-data-component`, `revoked`, `x_mitre_deprecated`, `x_mitre_version`, `revoked-by` relationships |
| Detection Strategy and Analytic datasets | MITRE spreadsheets per release | DET ID, technique IDs, AN IDs, platform, log source, mutable elements |
| ATLAS release | ATLAS data release, pinned | technique and sub-technique IDs, names, descriptions |
| Rule inventory | Elastic TOML (reference), Sigma YAML, other vendor formats via sidecar | rule ID, techniques, tactics, `index` / `logsource`, query |
| Version map | For example, Elastic `_config.yaml` | `threat_mapping_framework`, `threat_mapping_version`, stack version epochs |
| Coverage model | UC-06 outputs | technique and Detection Strategy confidence |
| Correlation rules that count tactics | Catalog Tier 2 | tactic diversity thresholds, technique-ID sets |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

**A mapping record per rule** (format-native block, or sidecar). The DET and AN identifiers below are illustrative placeholders, not real MITRE objects; a real record carries IDs the validator found in the pinned bundle.

```yaml
rule_id: 3f1c2e40-0000-4000-8000-00000000c0de
attack_version: "<pinned version>"
techniques: [T1562.001]          # tag as found in the pinned bundle; renumbering verified, not assumed
tactics_previous: [TA0005]
tactics_current: [TA0112]
detection_strategies:
  - id: DET-EXAMPLE-1
    coverage: partial
analytics:
  - id: AN-EXAMPLE-1
    verdict: partial
    missing_elements: ["subsequent service stop or process termination event within the same session"]
    evidence:
      - rule_field: query (registry.path on security product keys)
        analytic_element: "log source: registry modification telemetry from the EDR"
  - id: AN-EXAMPLE-2
    verdict: none
atlas: []                        # not an AI-stack rule
review:
  status: approved
  reviewer: detection-engineering
  date: 2026-12-30
  note: "Tactic moved to Defense Impairment; rule disables a control, does not hide from one."
```

**A coverage table** per technique with Detection Strategies covered, partial, and uncovered, feeding the posture score, with "uncovered: telemetry absent" separated from "uncovered: no rule".

**A re-mapping report** per release: counts auto-converted, counts needing review, identifier rejections, tactic changes with the correlation rules they affect, uncovered Detection Strategies ranked by the threat priorities, and, for agile releases, the actor and software delta.

## Implementation Notes

**Store the mapping where validators will not reject it.** For example, in Elastic, use the documented `threat_mappings` mechanism (framework and version) and the build step that emits the right mapping per stack version. For Sigma, a `tags: attack.det...` entry will pass most linters (tags are free-form) but is not a convention anyone else reads; a sidecar `attack-mappings.yaml` keyed by rule ID is safer and diffable.

**Pin versions everywhere and emit per target.** A rule can carry mappings for two ATT&CK versions at once; the build emits the one the target stack expects. Check the stack-to-version epochs in the vendor documentation rather than hard-coding them (verify against release notes). The same discipline applies to Navigator layers: one per version, never a merged layer.

**Treat a tactic split as a correlation change, not a metadata change.** Tier 2 rules that fire on "three or more distinct tactics" count differently once one tactic becomes two. Match on technique IDs and tags, not tactic display names, so the correlation layer survives the next rename. Recompute the baseline fire rate before and after re-tagging and adjust thresholds deliberately; a silent rise in kill-chain alerts after a framework upgrade is a tuning event, not a threat.

**Agile releases need a monthly sync.** Groups and software change between majors. Run the ATT&CK sync monthly and diff actors against the threat priorities; [UC-35](../strategic/35-threat-landscape-to-detection-backlog.md)'s per-actor mode depends on current group-to-technique edges.

**Do not let the model invent identifiers.** Validate every DET, AN, technique, and ATLAS ID against the loaded bundle. Hallucinated identifiers are the most likely failure and the easiest to catch.

**Partial is the useful verdict.** A single-event rule that partially implements a multi-event Analytic is the normal case, and the missing element is usually the second event in a chain. Route partials with a named missing element to the correlation backlog.

**Mobile and ICS.** If the environment has an OT boundary, run the same pipeline on the ICS bundle; the mapping will be mostly "uncovered", which is itself the finding.

**Watch the platform tooling.** Elastic's detection-rules repository shipped multi-version mapping support in 2026 (VENDOR-CLAIM, 2026-07-20, release link below); as of the last check its command-line tooling had no Detection Strategy support. Neither public corpus service (Detection Explorer, Security Detections MCP) exposed DET or AN fields at the last check; when they do, the public-coverage half of UC-35 gains a Detection Strategy dimension for free.

## Dependencies

- **Prerequisite -- [Pillar 4 (Technology Stack)](../../prerequisites/04-technology-stack.md):** detection-as-code with structured metadata and a build step.
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- consumes the Detection Strategy and ATLAS coverage dimensions.
- [UC-19: Grounded Detection Authoring](19-detection-rule-generation.md) -- the semantic comparison method, the corpus tools, and the consumer of drafted Analytics.
- [Correlation Rule Catalog](../../correlation-rules/correlation-rule-catalog.md) -- Tier 2 tactic-diversity rules affected by tactic changes.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium | STIX and ATLAS loading, version diffing, candidate generation, sidecar storage, per-version build emission. |
| AI/ML complexity | Medium | Semantic matching with a strict identifier validator; batching by technique; partial verdicts with named missing elements. |
| Integration effort | Medium | Touches the build pipeline, Navigator generation, the posture score, and the Tier 2 correlation thresholds. |
| Overall | **Medium** | Bounded, batchable, and mostly a one-time backfill followed by per-release increments. The value is a coverage measure with teeth. |

## Real-World Considerations

**You will be early, and that is fine.** No public corpus carried these identifiers at the last check. Keep the mapping where your validators accept it, so a later convention can be adopted by a script rather than a rewrite.

**Analytics are opinions about telemetry you may not have.** An Analytic that requires registry telemetry on security-product keys is uncovered if the EDR does not collect it on those hosts. Record "uncovered: telemetry absent" separately from "uncovered: no rule"; the first is a [data foundations](../../prerequisites/01-data-foundations.md) finding, the second a backlog item.

**Tactic changes move numbers leadership has seen.** A posture report that showed one Defense Evasion figure last quarter now shows two, and Defense Impairment tends to be the weaker one. Explain the change in the report before the number changes on the dashboard.

**Agile releases are small until they are not.** Run the diff on every release and read it.

**Renumbering is where silent errors live.** A wrong merge in the version map re-tags hundreds of rules at once and the validator will accept it because the new ID exists. Renumbering entries need a cited release-note line and a second reviewer.

## Related Use Cases

- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- Detection Strategy coverage as a scoring dimension.
- [UC-18: Detection Review Gate for AI-Era Content](18-rule-quality-assessment.md) -- a rule that implements no Analytic for its tagged technique is a mapping-accuracy finding.
- [UC-19: Grounded Detection Authoring](19-detection-rule-generation.md) -- the matching method and drafted Analytics as specifications.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](25-ai-agent-mcp-detection.md) -- the rules that need ATLAS mappings.
- [UC-35: Threat-Informed Detection Backlog](../strategic/35-threat-landscape-to-detection-backlog.md) -- uncovered Detection Strategies ranked by the priorities; consumes the agile-release actor diff.

## References

- MITRE, [ATT&CK v18 update](https://attack.mitre.org/resources/updates/updates-october-2025/) (2025-10, STANDARD) -- Detection Strategies and Analytics replace free-text detections; v18 counts
- MITRE, [ATT&CK v19 release notes](https://attack.mitre.org/resources/updates/updates-april-2026/) (2026-04-28, STANDARD) -- tactic split and counts as previously cited in this repository; renumbering details to be verified here
- MITRE, [ATT&CK v19.2 agile release](https://attack.mitre.org/resources/updates/updates-august-2026/) (2026-08, STANDARD) -- groups and software only
- MITRE, [Detection Strategies](https://attack.mitre.org/detectionstrategies/) and [ATT&CK Data Model: detections](https://mitre-attack.github.io/attack-data-model/docs/principles/attack-detections/) -- object model and relationships
- MITRE, [Detections and Analytics: getting started](https://attack.mitre.org/resources/get-started/detections-and-analytics/)
- MITRE CTID, [Secure AI v2 release](https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release) (2026-05-06, STANDARD; ATLAS technique counts UNVERIFIED)
- Elastic, [Multi-version threat mappings](https://github.com/elastic/detection-rules/blob/main/docs-dev/multi-version-threat-mappings.md) and [detection-rules dev-v2.0.0](https://github.com/elastic/detection-rules/releases/tag/dev-v2.0.0) (2026-07-20, VENDOR-CLAIM) -- mapping mechanics and `convert-threat-mappings`
- Elastic, [Remap detection rules to MITRE ATT&CK v19](https://www.elastic.co/docs/solutions/security/detect-and-alert/remap-mitre-attack) (VENDOR-CLAIM) -- Kibana behavior for prebuilt and custom rules
- Elastic Security Labs, [Agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11, OBSERVED)
- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) (2026-03-24, OBSERVED vendor telemetry)
- Michael Haag, [MITRE ATT&CK MCP](https://github.com/MHaggis/mitre-attack-mcp) -- version lookups and Navigator layers over MCP
- SCYTHE, [MITRE ATT&CK v19 recap](https://scythe.io/scythe-labs/mitre-attck-v19) (2026) -- secondary summary of counts and changes
- [Threat Priorities 2027](../../docs/threat-priorities-2027.md) and the [2027 maturity model](../../maturity-model/README.md)

## Changelog

- 2026-12-30: Retitled to "ATT&CK Detection Strategy Re-mapping". Added Maturity Placement (Tier 1, A2). Added v18 counts from the MITRE v18 page; kept v19 facts already sourced in the repo but labelled them not re-verified; added a verify-before-citing box for technique renumbering (T1562-to-T1685). Added ATLAS mapping with the identifier validator, the agentic-operator and vulnpocalypse framing, and the ATT&CK gap workflow absorbed from retired UC-17. Made the example IDs explicitly illustrative, made EDR telemetry generic, led with Elastic formats, and redirected links from deleted UC-07, UC-17, and UC-34 to UC-35 and UC-19.
