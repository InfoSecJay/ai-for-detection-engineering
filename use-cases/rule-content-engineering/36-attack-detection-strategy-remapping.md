# UC-36: ATT&CK Detection Strategy and Analytic Re-mapping

## Category

Rule Content Engineering

## Summary

Keep a rule corpus's ATT&CK metadata current across the framework's new shape: map each rule to the Detection Strategy (DETxxxx) and Analytic (ANxxxx) objects introduced in ATT&CK v18, re-tag for v19's split of Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112), and absorb the new "agile" releases that change groups and software between major versions. The deterministic part is a STIX diff and a version map. The AI part is judging which Analytic a rule actually implements, which of a technique's Detection Strategies the corpus covers, which side of the tactic split a rule with mixed behavior belongs on, and what the re-mapping report should say. No public rule corpus (Sigma, Elastic, Splunk, Sentinel, Google) carries DET or AN identifiers as of September 2026, so any team that does this is early, and the mapping lives in metadata the validators will accept.

## Problem Statement

ATT&CK v18 (October 2025) replaced the free-text "Detection" paragraphs on technique pages with two kinds of versioned STIX objects. A Detection Strategy is a behavior-first container, scoped to a domain, that links up to one or more techniques and down to Analytics. An Analytic carries the implementable logic: the log source, the event pattern, and increasingly a cause-and-effect chain across several events rather than a single signature. After v19 (2026-04-28), Enterprise has 697 Detection Strategies and 1,758 Analytics; MITRE ships them as separate spreadsheets and STIX bundles alongside the technique data. They are, in effect, a free and maintained catalog of what a detection for each technique should look like, and a truer yardstick for coverage than "a rule mentions T1078".

Three things make this a corpus-wide job rather than a metadata tweak:

1. **Nobody has mapped to it yet.** Sigma tags remain `attack.t1003.001`; Elastic's `threat` blocks, Splunk ESCU's `mitre_attack_id`, Sentinel templates, and Google's rule metadata all key on technique IDs only. A search of vendor and community documentation on 2026-09-15 found no adoption of DET or AN identifiers in rule metadata. Whoever maps first defines the convention for their own corpus.
2. **v19 broke tactic-keyed logic.** The Defense Evasion split means some technique-to-tactic pairs now resolve to TA0112 instead of TA0005. Every Navigator layer, coverage heatmap, kill-chain progression rule that counts distinct tactics (the catalog's Tier 2), and posture score keyed on the old single tactic needs remapping. Elastic's Kibana 9.5 remaps prebuilt rules automatically and leaves custom rules to the operator; it also records that T1562 was merged into T1685 in the process.
3. **The cadence changed.** v19.2 (August 2026) was MITRE's first "agile release": groups and software only, between the semiannual majors (ShinyHunters G1057, TeamPCP G1056, the Kali365 phishing-as-a-service platform S9044). A pipeline that re-syncs ATT&CK only on major versions now misses actor changes that UC-07 and UC-35 depend on.

The deterministic path handles most of it: diff two STIX bundles, apply the technique-to-tactic map, convert one-to-one identifier changes, drop revoked identifiers and never guess replacements (Elastic's tooling does exactly this for v18 to v19). What is left is the semantic residue: 4,000 rules against 1,758 Analytics is not a join, it is a reading task.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **ATT&CK data, versioned and pinned.** STIX bundles for each version the corpus targets (v18, v19, v19.2 at minimum), the Detection Strategy and Analytic spreadsheets MITRE publishes with each release, and the ATT&CK data model documentation. An ATT&CK MCP server (Haag's `mitre-attack-mcp` tracks v19) or a local STIX loader makes this queryable.
- **Rule inventory with technique tags and log source declarations.** Detection-as-code (Pillar 4). Log source is what narrows the Analytic candidates; a rule without one cannot be matched.
- **A place to put the mapping that validators accept.** Sigma's validator does not know DET or AN tags; put them in a sidecar file keyed by rule ID, or in a custom field the pipeline tolerates. Elastic's detection-rules tooling already supports multi-version `threat_mappings` blocks with a framework and version, and emits one mapping per stack version (v18 through 9.4, v19 for 9.5 and later). ESCU, Sentinel, and Google content need equivalent sidecars.
- **Version maps and conversion.** Elastic's `convert-threat-mappings` command auto-derives v18 to v19 mappings from the version map and STIX, with explicit configuration winning over derivation; reproduce the same logic for other formats. Revoked or deprecated identifiers are dropped, not guessed.
- **A coverage model to write into.** [UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md)'s per-technique scoring, extended with a per-Detection-Strategy dimension.
- **Navigator and heatmap regeneration** as a pipeline step, per version.

## Where AI Adds Value

1. **Analytic matching.** For each rule, the pipeline produces candidate Analytics from the rule's techniques, platform, and log source. The LLM reads the rule's query and each candidate's description, log source, and event pattern, and returns a verdict per candidate: implements fully, implements partially (which elements are missing), or does not implement. This is the semantic comparison of [UC-17](17-rule-comparison-and-gap-analysis.md) with the Analytic as the second rule. Multi-event Analytics against single-event rules are the common partial case, and the missing element (the second event in the chain) is a building-block or correlation-rule candidate.

2. **Detection Strategy coverage.** Per technique, the model aggregates the Analytic verdicts into which Detection Strategies are covered, partially covered, or uncovered, and explains why in terms an engineer can act on ("DET0412 needs registry modification followed by service start; the corpus has the registry rule and no sequence"). This becomes a dimension in the posture score that "has a rule" cannot provide.

3. **Tactic-split adjudication.** Most rules re-tag deterministically from the v19 technique-to-tactic map. Rules with several techniques spanning both halves, custom rules with hand-assigned tactics, and correlation rules that count distinct tactics need a decision: does this rule detect hiding (Stealth) or sabotage of controls (Defense Impairment)? The model reads the logic and proposes, with the specific behavior cited.

4. **Drafting Analytics that do not exist.** Where a Detection Strategy is uncovered and no Analytic fits the environment's telemetry, the model drafts the Analytic in ATT&CK's own shape (log source, event pattern, mutable elements) as the specification for [UC-19](19-detection-rule-generation.md) and [UC-34](34-corpus-grounded-detection-engineering.md), which is a better starting point than a technique name.

5. **The re-mapping report and the agile-release diff.** What changed, what was auto-converted, what needs review, which correlation rules' tactic-diversity thresholds moved, and, on an agile release, which tracked actors gained techniques that touch the environment's priorities.

## AI Approach

**Deterministic diff and candidate generation, LLM matching with cite-and-verify, human review, versioned metadata.**

```
STIX bundles (vN, vN+1)
  |
  v
1. Version diff            deterministic: new, revoked, deprecated, renamed objects;
  |                         technique-to-tactic changes; DET and AN additions
  v
2. Auto-convert            one-to-one identifier changes applied; revoked dropped;
  |                         tactic re-tag from the map; log every change
  v
3. Candidate Analytics     per rule: techniques -> DETs -> ANs, filtered by platform
  |                         and log source; typically 2 to 12 candidates
  v
4. LLM matching            per rule x candidate: full | partial (missing elements) | none,
  |                         citing rule fields and AN elements; batch by technique
  v
5. Aggregate               DET coverage per technique; residue queue (mixed-tactic
  |                         rules, low-confidence matches, uncovered DETs)
  v
6. Human review            residue only; approve mappings; decide tactic splits
  |
  v
7. Write metadata          sidecar or format-native mapping block; regenerate
                            Navigator layers and posture scores per version
```

**Matching prompt contract.** Input: the rule (title, description, query, log source, current techniques), the candidate Analytic (ID, parent Detection Strategy, log source, event pattern, mutable elements), and the platform. Output: `verdict`, `missing_elements[]`, `evidence[]` citing the rule field and the Analytic element that support the verdict, `confidence_band`. The runner rejects any Analytic or Detection Strategy identifier that does not exist in the loaded STIX bundle; the model never invents an ID.

**Cost shape.** A 4,000-rule corpus with an average of six candidates is 24,000 matching calls at a few hundred tokens each, once, then incremental on each release. Batch by technique so the Detection Strategy context is cached across the rules that share it.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| ATT&CK STIX bundles | STIX 2.1 JSON per version | `attack-pattern` (technique, tactic refs), `x-mitre-detection-strategy`, `x-mitre-analytic`, `x-mitre-data-component`, `revoked`, `x_mitre_deprecated`, `x_mitre_version` |
| Detection Strategy and Analytic datasets | MITRE spreadsheets per release | DET ID, technique IDs, AN IDs, platform, log source, mutable elements |
| Rule inventory | Sigma YAML, Elastic TOML, ESCU YAML, Sentinel YAML, YARA-L | rule ID, techniques, tactics, `logsource` / `index` / data source, query |
| Version map | Elastic `_config.yaml` or equivalent | `threat_mapping_framework`, `threat_mapping_version`, stack version epochs |
| Coverage model | UC-06 outputs | technique confidence tier |
| Correlation rules that count tactics | Catalog Tier 2 | tactic diversity thresholds, tactic field paths |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, Splunk YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

**A mapping record per rule** (sidecar, or embedded where the format allows):

```yaml
rule_id: 3f1c2e40-0000-4000-8000-00000000c0de
attack_version: "19.2"
techniques: [T1562.001]
tactics_v18: [TA0005]
tactics_v19: [TA0112]
detection_strategies:
  - id: DET0301
    coverage: partial
analytics:
  - id: AN0784
    verdict: partial
    missing_elements: ["subsequent service stop or process termination event within the same session"]
    evidence:
      - rule_field: detection.selection.EventID
        analytic_element: "log source: Windows Security 4697 / Sysmon 13 registry set on security product keys"
  - id: AN0791
    verdict: none
review:
  status: approved
  reviewer: detection-engineering
  date: 2026-09-15
  note: "Tactic moved to Defense Impairment; rule disables a control, does not hide from one."
```

**A coverage table** per technique with Detection Strategies covered, partial, and uncovered, feeding the posture score.

**A re-mapping report** per release: counts auto-converted, counts needing review, tactic changes with the correlation rules they affect, uncovered Detection Strategies ranked by the threat priorities, and, for agile releases, the actor and software delta.

## Implementation Notes

**Store the mapping where validators will not reject it.** Sigma's specification has no DET or AN tag today. A `tags: attack.det0301` entry will pass most linters (tags are free-form) but is not a convention anyone else reads; a sidecar `attack-mappings.yaml` keyed by rule ID is safer and diffable. Elastic's format has a documented mechanism (`threat_mappings` with framework and version) and a build step that emits the right mapping per stack version; use it. For ESCU and Sentinel, sidecar until the vendors adopt.

**Pin versions everywhere and emit per target.** A rule can carry v18 and v19 mappings at once; the build emits the one the target platform expects. Kibana 9.5 and later want v19 (and ship v19.1 mappings for prebuilt rules); earlier stacks want v18. The same discipline applies to Navigator layers: one per version, never a merged layer.

**Treat the tactic split as a correlation change, not a metadata change.** Tier 2 rules that fire on "three or more distinct tactics" will count differently once Defense Evasion is two tactics. Recompute the baseline fire rate before and after re-tagging and adjust thresholds deliberately; a silent rise in kill-chain alerts after a framework upgrade is a tuning event, not a threat.

**Agile releases need a monthly sync.** Groups and software now change between majors. Wire the ATT&CK sync to run monthly and diff actors against the threat priorities; UC-07's actor coverage and UC-35's ranking both depend on current group-to-technique edges. The August 2026 release added the two actors behind the top SaaS and supply-chain priorities.

**Do not let the model invent identifiers.** Validate every DET and AN against the loaded bundle. Reject any output that references an identifier absent from the bundle, and log the rejection; hallucinated identifiers are the most likely failure and the easiest to catch.

**Partial is the useful verdict.** A single-event rule that partially implements a multi-event Analytic is the normal case, and the missing element is usually the second event in a chain. Route partials with a named missing element to the correlation backlog; they are the composites the threat priorities say are missing.

**Mobile and ICS.** ICS gained 14 Detection Strategies and 14 Analytics in v19 plus 18 sub-techniques. If the environment has an OT boundary, run the same pipeline on the ICS bundle; the corpus for it is small and the mapping will be mostly "uncovered", which is itself the finding.

**Watch the platform tooling.** Elastic's detection-rules repository shipped ATT&CK v19 support in July 2026 and mapping support in the major line in September; its command-line tooling has no Detection Strategy support. Haag's ATT&CK MCP tracks v19 and produces Navigator layers. Neither corpus service (Detection Explorer, Security Detections MCP) exposes DET or AN fields yet; when they do, the public-coverage half of UC-35 gains a Detection-Strategy dimension for free.

## Dependencies

- **Prerequisite -- Pillar 4 (Technology Stack):** detection-as-code with structured metadata and a build step.
- [UC-06: MITRE ATT&CK Posture Scoring](../posture-assessment/06-mitre-attack-posture-scoring.md) -- consumes the Detection Strategy coverage dimension.
- [UC-17: Rule Comparison and Gap Analysis](17-rule-comparison-and-gap-analysis.md) -- the semantic comparison method, applied rule-to-Analytic.
- [UC-34: Corpus-Grounded Detection Engineering via MCP](34-corpus-grounded-detection-engineering.md) -- ATT&CK and corpus tools; drafting uncovered Analytics.
- [UC-19: Detection Rule Generation](19-detection-rule-generation.md) -- consumes drafted Analytics as specifications.
- [Correlation Rule Catalog](../../correlation-rules/correlation-rule-catalog.md) -- Tier 2 tactic-diversity rules affected by the split.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium | STIX loading, version diffing, candidate generation, sidecar storage, per-version build emission. |
| AI/ML complexity | Medium | Semantic matching with a strict identifier validator; batching by technique; partial verdicts with named missing elements. |
| Integration effort | Medium | Touches the build pipeline, Navigator generation, the posture score, and the Tier 2 correlation thresholds. |
| Overall | **Medium** | Bounded, batchable, and mostly a one-time backfill followed by per-release increments. The value is a coverage measure with teeth. |

## Real-World Considerations

**You will be early, and that is fine.** No vendor or community corpus carries these identifiers yet. Keep the mapping in a sidecar that your validators ignore, so a later convention can be adopted by a script rather than a rewrite.

**Analytics are opinions about telemetry you may not have.** An Analytic that requires Sysmon event 13 on security-product registry keys is uncovered if Sysmon is not deployed on those hosts. Record "uncovered: telemetry absent" separately from "uncovered: no rule"; the first is a Block 1 finding, the second a Block 3 backlog item.

**The split will move numbers leadership has seen.** A posture report that showed a Defense Evasion tier last quarter now shows two tiers, and one of them (Defense Impairment) is the weakest tactic in the public corpus. Explain the change in the report before the number changes on the dashboard.

**Agile releases are small until they are not.** August 2026 added three objects. A future agile release could add a technique. Run the diff on every release and read it.

**This is DEBMM Tier 1 documentation with a Tier 2 payoff:** it turns "coverage" into a claim the corpus can defend, per Detection Strategy, per version, with evidence.

## Related Use Cases

- [UC-06: MITRE ATT&CK Posture Scoring](../posture-assessment/06-mitre-attack-posture-scoring.md) -- Detection Strategy coverage as a scoring dimension.
- [UC-07: Threat-Informed Gap Prioritization](../posture-assessment/07-threat-informed-gap-prioritization.md) -- consumes the agile-release actor diff.
- [UC-17: Rule Comparison and Gap Analysis](17-rule-comparison-and-gap-analysis.md) -- the matching method.
- [UC-18: Rule Quality Assessment](18-rule-quality-assessment.md) -- a rule that implements no Analytic for its tagged technique is a mapping-accuracy finding.
- [UC-19: Detection Rule Generation](19-detection-rule-generation.md) -- drafted Analytics as specifications.
- [UC-34: Corpus-Grounded Detection Engineering via MCP](34-corpus-grounded-detection-engineering.md) -- the tool layer.
- [UC-35: Threat Landscape to Detection Backlog](../strategic/35-threat-landscape-to-detection-backlog.md) -- uncovered Detection Strategies ranked by the priorities.

## References

- MITRE, [ATT&CK v19 release notes](https://attack.mitre.org/resources/updates/updates-april-2026/) (2026-04-28) -- tactic split, new techniques, Detection Strategy and Analytic counts
- MITRE, [ATT&CK v19.2 agile release](https://attack.mitre.org/resources/updates/updates-august-2026/) (2026-08) -- groups and software only
- MITRE, [Detection Strategies](https://attack.mitre.org/detectionstrategies/) and [ATT&CK Data Model: detections](https://mitre-attack.github.io/attack-data-model/docs/principles/attack-detections/) -- object model and relationships
- MITRE, [Detections and Analytics: getting started](https://attack.mitre.org/resources/get-started/detections-and-analytics/)
- Elastic, [Multi-version threat mappings](https://github.com/elastic/detection-rules/blob/main/docs-dev/multi-version-threat-mappings.md) and [detection-rules dev-v2.0.0](https://github.com/elastic/detection-rules/releases/tag/dev-v2.0.0) (2026-07-20) -- v18/v19 mapping mechanics and `convert-threat-mappings`
- Elastic, [Remap detection rules to MITRE ATT&CK v19](https://www.elastic.co/docs/solutions/security/detect-and-alert/remap-mitre-attack) -- Kibana 9.5 behavior for prebuilt and custom rules
- Michael Haag, [MITRE ATT&CK MCP](https://github.com/MHaggis/mitre-attack-mcp) -- v19 lookups and Navigator layers over MCP
- SCYTHE, [MITRE ATT&CK v19 recap](https://scythe.io/scythe-labs/mitre-attck-v19) (2026) -- secondary summary of counts and changes
- [Threat-Informed Detection Priorities 2026-2027](../../docs/threat-priorities-2026-2027.md) -- "adopt ATT&CK v19 now" and the defense-impairment gap
