# UC-28: Compliance Detection Mapping

## Category

Posture Assessment

## Summary

Maps existing detection content to compliance control libraries (for example NIST SP 800-53, ISO/IEC 27001 Annex A, CIS Controls, PCI DSS, and the AI-governance instruments that now carry logging and monitoring expectations) and finds the controls that no working detection satisfies. Distinct from [UC-06](06-mitre-attack-posture-scoring.md): UC-06 is adversary-mapped, this is control-mapped, and it reuses UC-06's coverage confidence as operating-effectiveness evidence. AI interprets control prose, judges whether a rule satisfies the control's intent, finds work that clears several regimes at once, and drafts audit evidence. Compliance and legal teams own every final interpretation.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 2 -- Understanding and documenting gaps (control-mapped view) |
| AI delegation ceiling (2027) | A2 Propose -- the model proposes interpretations, satisfaction labels, and evidence packages; compliance or legal approves each before it is used with an auditor. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | A1 to A2: on a golden set of control-to-rule judgments signed off by compliance, agreement on full / partial / none is measured; every proposed judgment cites control text and rule logic |
| Demotion trigger | An auditor or legal reviewer rejects an AI-drafted interpretation that had been approved; citation checks find a control ID or quote not present in the source library |
| Commodity check | GRC platforms store control libraries and evidence; vendors ship framework dashboards for their own content. What remains to build: judging control intent against rule logic, cross-regime prioritization over your own inventory, and evidence tied to validation results |

## Problem Statement

Compliance and detection engineering work from different lists. The compliance team holds controls (NIST 800-53 AU-2, AU-12, SI-4) and asks "do we satisfy these?" The detection team holds rules and asks "do they fire?" Few programs connect the two with rigor, so audits get answered with policy documents rather than evidence that detection operates.

Two things raise the stakes for 2027:

1. **Longstanding regimes want operating evidence, not policy.** PCI DSS 4.0 (requirements 10, 11.5, 12.10), ISO/IEC 27001:2022 (A.8.15 logging, A.8.16 monitoring activities), SOC 2 continuous-control evidence, and sector regimes where they apply all ask for proof that monitoring works over time.
2. **AI-governance instruments add detection-relevant logging expectations.** The CISA-led joint guidance on agentic AI asks adopters to log agent actions, tool calls, memory use, and inter-agent exchanges, and to hold log-deletion requests for human approval (STANDARD, 2026-04-30/05-01, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)). The NIST Cyber AI Profile splits AI security into Secure, Defend, and Thwart focus areas (STANDARD, preliminary draft 2025-12-16, [NIST IR 8596](https://csrc.nist.gov/pubs/ir/8596/iprd)). NIST's SP 800-53 AI overlays released methodology and predictive-system drafts in December 2026, with an agentic volume planned (STANDARD; project reportedly renamed from COSAiS to COSIS in October 2026, rename UNVERIFIED, [NIST](https://csrc.nist.gov/projects/cosais)). The OWASP Top 10 for Agentic Applications gives a shared risk vocabulary (STANDARD, 2025-12-09, [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)). The current status and deadlines of these instruments and of the EU AI Act are tracked in one place, [Governance Mapping](../../docs/governance-mapping.md); this use case does not restate them.

The deterministic part -- cataloging what each framework requires and querying whether a rule exists -- is structured-data work. The AI-shaped parts are interpreting control prose into an implied detection capability, judging whether a rule satisfies the intent rather than keyword-matching the description, finding work that satisfies several regimes at once, and drafting evidence with full traceability.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Rule inventory accessible programmatically** with name, description, query, ATT&CK mapping, severity, data source, and enabled state. For example, in Elastic, the Detection Rules API or the detection-rules repository.
- **Normalized control library.** NIST 800-53 in OSCAL, CIS Controls with their ATT&CK mappings, PCI DSS, ISO 27001 (licensed; usually normalized internally to YAML or JSON), and the AI-governance instruments above. Normalization is the bulk of the work and is not an AI task.
- **Regulatory scope.** Which frameworks and controls apply to the environment is a legal decision recorded as configuration. Without it, the compliance posture is meaningless.
- **ATT&CK-to-control crosswalks** where published (CIS, NIST). They seed the mapping and reduce the reasoning load.
- **Coverage confidence from [UC-06](06-mitre-attack-posture-scoring.md).** An auditor accepts a validated Functional rule; an Abandoned or unvalidated rule is a finding.
- **Validation evidence from [UC-26](../rule-content-engineering/26-continuous-detection-validation.md).** The strongest evidence that a control operates.
- **Rule provenance and integrity.** Signed commits and an approved change record per rule ([Prerequisite 02](../../prerequisites/02-process-maturity.md)); for AI-drafted rules, the authorship provenance recorded by [UC-18](../rule-content-engineering/18-rule-quality-assessment.md).
- **Retention long enough to show operating effectiveness.** Regulators want evidence over a period, not a snapshot. For agent logging, the telemetry has to exist for the retention period before any deadline, not start on it.

## Where AI Adds Value

### 1. Control text to detection capability

NIST 800-53 SI-4(2) asks for "automated tools to support near real-time analysis of events." The model reads the control and proposes the implied capability (automated alerting on defined event categories, correlation across sources, a latency expectation) and the rule categories in the inventory that could provide it. The same intent appears in different words across frameworks; identifying the operative requirement takes reasoning, not keyword search.

### 2. Coverage judgment, not existence

Given a control's interpreted requirement and a candidate rule, the model proposes full, partial, or no satisfaction with its reasoning:

- Control requires detection of anomalous authentication; rule detects failed-logon thresholds. **Partial**: one form of anomaly, missing new-device, unusual-location, and compromised-credential patterns.
- Control requires audit logging of privileged account use; rule fires on new domain admin group membership. **None**: membership change is not use.

Every judgment cites the control text, the rule logic, and the reasoning chain, so an auditor can challenge it.

### 3. Agent-logging controls mapped to telemetry

The agentic AI guidance above translates into concrete detection prerequisites: tool-call and action logs for every agent, memory-use records, inter-agent message logs, and an alert when an agent attempts to delete or alter logs. The model maps each expectation to the telemetry layers and rules in [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md), the agent audit log in [Prerequisite 06](../../prerequisites/06-agent-infrastructure.md), and the AI-stack axis of [UC-06](06-mitre-attack-posture-scoring.md), and flags expectations with no collected telemetry. This is the fastest-growing part of most control libraries and the least covered.

### 4. Cross-regime prioritization

One well-designed detection often satisfies several controls across several frameworks. The model proposes the controls a candidate detection would satisfy; a deterministic count ranks the backlog. "A privileged-session detection satisfies seven controls across four frameworks; a removable-media detection satisfies two across two."

### 5. Audit evidence packages

Per control: control text, the organization's approved interpretation, satisfying rules, coverage confidence, validation status, sample alerts (redacted), and gaps. The model assembles and drafts; numbers come from the deterministic sources, and every number is reconciled against them before release.

### 6. Compliance drift

When a rule is retired, modified, or drops a tier, the model explains the compliance impact: "Rule `windows-priv-account-use` was disabled on 2027-02-12. It satisfied NIST 800-53 AU-12(1), CIS 8.5, and PCI DSS 10.2.1. No replacement is deployed. Gap open since 2027-02-12." The trigger is deterministic (a CI hook on rule changes); the explanation is drafted.

## AI Approach

Multi-stage reasoning with a full citation chain:

1. **Control interpretation (LLM):** per control, a structured "required detection capability" record citing the control text.
2. **Mapping (embedding retrieval plus LLM judgment):** candidate rules per control with full / partial / none labels and reasoning.
3. **Gap analysis (deterministic):** controls with no rule, only partial coverage, or only Degraded, Abandoned, or unvalidated rules per UC-06.
4. **Cross-regime prioritization (LLM proposes control matches, deterministic ranking).**
5. **Evidence packages (LLM drafts, deterministic number reconciliation).**
6. **Drift (deterministic trigger, LLM explanation).**

Control text and third-party rule descriptions are untrusted input. A citation check rejects any control ID or quote that does not exist in the normalized library; this is how invented identifiers are caught.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Detection rule inventory | Elastic detection rules (TOML or API); Sigma YAML where used | rule_id, name, description, query, ATT&CK tags, severity, data source, enabled |
| NIST SP 800-53 Rev. 5 | OSCAL JSON | control_id, control_text, related_controls, withdrawn flag |
| NIST IR 8596 Cyber AI Profile | Publication text, normalized | Focus area (Secure, Defend, Thwart), CSF 2.0 subcategory |
| NIST SP 800-53 AI overlays | Draft overlay text, normalized (drafts only; re-check status in Governance Mapping) | Overlay scope, control modifications |
| CISA joint agentic AI guidance | Publication text, normalized | Risk category, logging and approval expectations |
| OWASP Top 10 for Agentic Applications | Publication text | ASI01-ASI10 categories |
| CSA AI Controls Matrix | CSA download | Control IDs and text as published (verify each ID against the download) |
| ISO/IEC 27001:2022 Annex A | Internally normalized YAML or JSON | Control IDs and descriptions |
| PCI DSS 4.0 | PCI SSC documents, normalized | Requirement and sub-requirement IDs, testing procedures |
| Sector regimes where in scope | Various | Placeholder `[sector-regime]` in templates |
| Coverage confidence | UC-06 output | rule_id, Strategy, tier, validated flag |
| Validation status | UC-26 output | rule_id, last pass, run marker |
| Regulatory scope | Internal config | Which frameworks and controls apply |
| ATT&CK-to-control crosswalks | CIS and NIST public mappings | Seed mappings |

### Outputs

**Per-control coverage assessment** (illustrative; the CSA control ID is a placeholder, not a real identifier):

```json
{
  "framework": "NIST_SP_800-53_R5",
  "control_id": "AU-2(3)",
  "control_text": "Review and update the event types selected for logging at an organization-defined frequency.",
  "interpreted_capability": "Periodic, documented review of logged event types; alerting when an event type configured for logging stops arriving.",
  "satisfaction_assessment": "partial",
  "satisfying_rules": [
    {
      "rule_id": "telemetry-source-silence",
      "rule_name": "Data Source Silence Detection",
      "satisfaction_level": "partial",
      "coverage_tier": "Functional",
      "validation_status": "PASS_2027-02-15",
      "rationale": "Detects a data source that stops emitting events (the drift portion). Does not cover the periodic review portion."
    }
  ],
  "gap": "Periodic review is procedural. Recommend an annual log-source review owned by detection engineering, recorded in the SIEM-config-as-code repository.",
  "cross_regime_impact": [
    {"framework": "ISO_27001_2022", "control": "A.8.16", "satisfaction_level_inherited": "partial"},
    {"framework": "PCI_DSS_4_0", "control": "10.4.2", "satisfaction_level_inherited": "partial"},
    {"framework": "CSA_AICM", "control": "<control-id>", "satisfaction_level_inherited": "partial"}
  ],
  "evidence_package_path": "compliance/AU-2-3/evidence-2027-Q1.md",
  "approval": {"status": "pending", "required_approver": "compliance"}
}
```

**Cross-regime backlog** (illustrative):

```
COMPLIANCE BACKLOG -- 2027 Q1 PRIORITIZATION (draft, pending compliance approval)

1. Privileged-session detection
   Satisfies: NIST AU-12(1), AU-12(3); ISO A.8.15, A.8.16; PCI DSS 10.2.1, 10.2.2
   Frameworks: 3   Controls: 6   Estimated effort: 5 days
   Clears: 2 prior audit findings

2. AI agent tool-call logging and log-tamper alerting (depends on UC-25 telemetry)
   Satisfies: CISA agentic AI guidance (log actions, tool calls, memory use;
              hold log deletion for approval); NIST IR 8596 Secure focus area
              (crosswalk); EU AI Act record-keeping where in scope
   Deadline: see docs/governance-mapping.md
   Estimated effort: 8 days (telemetry availability is the long pole)
```

**Evidence package (per control)** -- a Markdown file per control with control text, approved interpretation, implementing rules and correlation rules (for example, `correlation-rules/tier1-entity-centric/corr_1a_multi_domain_alert_correlation_by_user.md` and `correlation-rules/tier4-meta-correlation/corr_4a_campaign_detection.md` for AU-12(1) time-correlated audit trail), operating evidence (rules active, alerts in period, last validation pass, coverage tiers), gaps, assessor, reviewer, and next review date. All counts are pulled from the SIEM and CI, never written by the model.

## Implementation Notes

- **Normalize the control library first.** Once normalized, mapping is mechanical. Most teams stall here, not on the AI.
- **Legal sign-off is not optional.** Mapping a control to a capability is a regulatory interpretation. The model drafts; compliance and legal decide.
- **Evidence over claims.** Every assessment traces to rule IDs, control text, and reasoning. The evidence package is what the auditor reads.
- **Crosswalks are seeds.** CIS and NIST ATT&CK mappings reduce the model's workload but must be validated against the environment.
- **Wire drift into detection-as-code.** Disabling or editing a rule in the repository triggers a compliance impact check in CI. In Elastic, rule changes via the detection-rules repository or the Detection Rules API are the trigger point.
- **Do not maintain regulatory dates here.** Link to [Governance Mapping](../../docs/governance-mapping.md); when a date changes it changes in one place.
- **SOC AI is usually not itself a high-risk system** under the EU AI Act's Annex III; the impact on detection teams is mainly vendor obligations and logging expectations (PREDICTED relevance, per the standards research summarized in the [2027 Research Review](../../docs/2027-research-review.md)). Map agent-logging controls anyway: the same telemetry is needed for detection.

## Dependencies

- [Prerequisite 01: Data Foundations](../../prerequisites/01-data-foundations.md) -- missing log sources are missing evidence.
- [Prerequisite 02: Process Maturity](../../prerequisites/02-process-maturity.md) -- rule signing and change records.
- [UC-06: Detection Coverage Confidence](06-mitre-attack-posture-scoring.md) -- operating-effectiveness evidence.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- validation evidence.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent telemetry for AI-governance controls.
- [UC-18: Detection Review Gate for AI-Era Content](../rule-content-engineering/18-rule-quality-assessment.md) -- AI-authorship provenance.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Medium | Normalizing control libraries is most of the work |
| AI/ML complexity | Medium | Structured prompting with citations and a citation checker; no fine-tuning |
| Integration effort | Medium-High | Detection-as-code repository, SIEM rule inventory, GRC tooling, audit workflow; several teams |
| Overall | **Medium-High** | The AI part is straightforward; the organizational integration with compliance and audit is where teams stall |

## Real-World Considerations

- **Two vocabularies.** Compliance teams rarely know ATT&CK; detection teams rarely know AU-12(1). Joint workshops to review the AI mappings are the most valuable soft outcome.
- **GRC platforms consume the output.** Shape evidence packages to the GRC tool's structure from the start.
- **Audit cycles are slow but binding.** A finding written in one quarter drives budget two quarters later. The cross-regime view helps prioritize.
- **Avoid compliance theater.** A rule that satisfies a control on paper but does not fire is worse than none because it creates false assurance. A control is satisfied only by rules that pass UC-26 validation.
- **The AI-governance library will keep growing.** Several instruments are still drafts. Design the normalized library for frequent additions and record the draft or final status of each source.

## Related Use Cases

- [UC-06: Detection Coverage Confidence](06-mitre-attack-posture-scoring.md) -- same evidence, adversary taxonomy.
- [UC-22: Detection Program Maturity Assessment and Reporting](../strategic/22-detection-program-health-reporting.md) -- compliance posture rolls into the leadership report.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- telemetry and rules for agent-logging controls.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- validation underpins audit defensibility.
- [Governance Mapping](../../docs/governance-mapping.md) -- regulatory status, dates, and per-use-case governance artifacts.

## References

- NIST, [SP 800-53 Rev. 5](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final) -- control library. STANDARD
- NIST, [IR 8596 Cyber AI Profile, preliminary draft](https://csrc.nist.gov/pubs/ir/8596/iprd) (2025-12-16). STANDARD
- NIST, [SP 800-53 AI overlays project (COSAiS)](https://csrc.nist.gov/projects/cosais) -- status and reported rename per project page; UNVERIFIED. STANDARD
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (2026-04-30/05-01; Cyber Centre copy). STANDARD
- OWASP, [Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026) (2025-12-09). STANDARD
- Cloud Security Alliance, [AI Controls Matrix](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix)
- ISO/IEC, [27001:2022](https://www.iso.org/standard/27001) and [42001:2023](https://www.iso.org/standard/42001)
- PCI Security Standards Council, [PCI DSS 4.0 document library](https://www.pcisecuritystandards.org/document_library/)
- European Union, [AI Act (Regulation 2024/1689)](https://artificialintelligenceact.eu/) -- status in Governance Mapping
- CIS, [Critical Security Controls](https://www.cisecurity.org/controls/cis-controls-list) -- includes ATT&CK mappings
- NIST, [OSCAL](https://pages.nist.gov/OSCAL/) -- machine-readable control format

## Changelog

- 2026-12-30: Updated for the 2027 model. Added Maturity Placement (Tier 2, A2). Regulatory status and dates moved out to docs/governance-mapping.md (linked, not restated). Added the agent-logging control mapping (CISA joint guidance, NIST IR 8596, SP 800-53 AI overlays, OWASP agentic risks) and a citation check for control IDs. Removed unverified identifiers (NIST IR 8596 "D-2", CSA AICM "AGT-01/AGT-02/LOG-04/AUD-02", "ISO 27001:2026"), vendor award and certification mentions, the sector-implying example backlog, and the claim that SOC AI is likely Annex III high-risk. Provenance now points to Prerequisite 02 (signing) and UC-18 (AI authorship); UC-31 was merged.
