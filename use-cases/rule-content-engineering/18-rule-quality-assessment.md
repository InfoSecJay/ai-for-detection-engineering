# UC-18: Detection Review Gate for AI-Era Content

## Category

Rule Content Engineering

## Summary

AI made plausible detection rules cheap. It did not make them correct, and it did not make review cheaper, so review capacity is now the constraint on a detection program. This use case is the single gate every rule change passes -- human-written, AI-assisted, or AI-generated -- before it reaches production: deterministic lint, observable extraction, and over-match checks first; an LLM semantic rubric second (capability versus tool, exclusion parity, mapping, severity role, agent-originated false positives); permutation testing against AI-generated procedure variants third; and a human merge decision last. Every rule carries a provenance field (human / AI-assisted / AI-generated) so the program can measure whether AI-authored content holds the same bar.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- End-to-end release testing and validation (the diagnostic phase before production); Tier 2 -- Testing and validation (internal) for the permutation step |
| AI delegation ceiling (2027) | A2 Propose -- the AI produces the review report and suggested fixes; a human reviewer approves each merge. An agent may never approve its own output. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs) |
| Promotion evidence | On a labelled set of good and defective rules (including known over-match traps and weakening changes), the rubric's findings agree with senior reviewers at an agreed rate, with false-negative findings tracked separately; FP rate in the first 30 days of AI-generated rules is at parity with human-authored rules |
| Demotion trigger | A rule passes the gate and then floods the queue or misses its test case for a reason a rubric dimension covers; or the AI-generated PR queue exceeds reviewer capacity for two consecutive weeks (throttle generation, do not lower the bar) |
| Commodity check | Linters and schema validators (`sigma check`, the Elastic detection-rules validator) and vendor preview-before-save are shipped. What remains to build: the semantic rubric, the over-match fixture, permutation testing, provenance accounting, and the weakening-change detector |

## Problem Statement

The evidence that generation outran validation is now consistent:

- **Compiling is not detecting.** In CTID's SigmaGen work, LLM-generated Sigma reached 95.9% syntax validity but only 8.9% exclusion parity with reference rules; common errors were wrong ATT&CK mapping, logic errors, and high false positives (OBSERVED research, 2025, [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). Microsoft's CTI-REALM benchmark weights detection specificity at 0.75 and syntax at 0.25 for the same reason (OBSERVED research, 2026-03, [arXiv 2603.13517](https://arxiv.org/pdf/2603.13517)).
- **Cheap plausible artifacts swamp the receiver.** curl ended its paid bug bounty at the end of January 2026 because AI-generated reports overwhelmed triage; Daniel Stenberg later estimated about one in six reports was a real flaw (OBSERVED, 2026-01, [The Register](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/); [FOSDEM 2026 slides](https://daniel.haxx.se/media/FOSDEM%202026%20OSS%20security%20in%20spite%20of%20AI.pdf)). GTIG saw hundreds of non-functional LLM-generated proofs of concept follow one PHP disclosure (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). A detection repository that accepts AI pull requests faces the same economics.
- **The bottleneck moved.** Splunk's post-Mythos guidance: the bottleneck shifts "from finding to validating"; measure validation speed, not alert volume (VENDOR-CLAIM, 2026-06-11, [Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html)).
- **Most teams lack the gate.** Secondary figures from SANS State of Detection Engineering 2026: 83% use AI tools, 42% trust them for core work such as tuning, 42% run full CI/CD for detections (OBSERVED survey, UNVERIFIED against the gated primary, 2026-06-03, [SANS](https://www.sans.org/white-papers/state-detection-engineering-2026)).
- **Variants are cheap on both sides.** Agents rebuild tooling until it evades (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)), and Intezer argues rules should be permutation-tested because LLMs make variants cheap (VENDOR-CLAIM, 2026-07-09, [Intezer](https://intezer.com/blog/detection-engineering-in-ai-era)). Tool-name and fingerprint rules decay faster than before.

The structural checks (does it parse, are fields present, is the ATT&CK ID well formed) are solved. What is not solved is whether the rule detects the capability it claims, whether it over-matches benign activity, whether it survives trivial variation, and whether a change quietly weakens it. Those need security reasoning, plus a deterministic harness to keep that reasoning honest.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Detection-as-code with required review.** Rules live in Git, deploy through CI, and merges require an approver who is not the author. Without enforced review, "human-approved" provenance is fiction. Artifact signing, verification at deploy, and the provenance metadata schema are detection-as-code controls documented in [Pillar 2: Process Maturity](../../prerequisites/02-process-maturity.md); this use case consumes them.
- **Schema and syntax validation.** `sigma check` / pySigma for Sigma; the detection-rules toolkit validator for Elastic TOML; a query parse for ES|QL and EQL. Deterministic, run first.
- **Metadata completeness.** Required fields (title, UUID, description, author, dates, references, ATT&CK tags, logsource or index, false positives, severity) enforced by CI, not a model.
- **Field inventory.** The list of fields actually populated per index, so a rule that references a nonexistent field fails before review ([UC-27](27-log-source-onboarding.md)).
- **Test fixtures.** At least one documented positive and one negative case per rule, executed in CI or the validation lab ([UC-26](26-continuous-detection-validation.md)).
- **A provenance field in the rule schema.** `human`, `ai-assisted`, or `ai-generated`, plus model, prompt version, and generator for AI content. For Sigma, a custom attribute; for Elastic TOML, whose schema rejects unknown fields, a tag (for example `Provenance: AI-Generated`) plus a sidecar or commit trailer for model and prompt version.
- **A written quality rubric.** What your team accepts: tripwire rules, tool-specific indicators, correlation feeders. The LLM assesses against your standard.

## Where AI Adds Value

Steps 0 and 2 are mostly deterministic; step 1 is the AI contribution; step 2 also uses the model to generate variants.

**Step 0 -- deterministic pre-checks (no model).**

- Lint, parse, schema, metadata, field existence.
- **Observable extraction.** Parse the rule into the artifacts it matches (process names, paths, command-line tokens, registry keys, API calls) with a parser. The public corpus services already expose this as data: Detection Explorer returns `extracted_observables` and a `logic_hash` per rule, and Haag's Security Detections MCP exposes extracted procedures ([UC-19](19-detection-rule-generation.md)). The model is called only for queries a parser cannot resolve (multi-stage ES|QL pipelines, EQL sequences with joins), and its extraction is validated against the field inventory. This replaces the former standalone observable-extraction use case.
- **Over-match lint.** Flag the bug class that dominates detection logic: `contains` on short or common tokens (`"-enc"` matching `-Encoding`; `"powershell"` matching `powershell_ise.exe`), unanchored regex, leading-wildcard `LIKE "*x*"` in ES|QL, domain matches without a boundary (`google.com` matching `notgoogle.com.attacker.tld`), and `rule.name` substring matches in correlation rules. Each flag requires a justification or a fix.
- **Weakening-change detector.** On every diff: exclusions added, thresholds loosened, conditions narrowed, ATT&CK tags or description removed, severity lowered, rule disabled, bulk edits across many rules. Deterministic diff classification; flagged changes get an LLM explanation in step 1 and a second reviewer. Rule changes made directly in the SIEM rather than through the repo are a separate deterministic detection over SIEM audit logs (for example, Kibana audit events for rule updates), not an AI task.
- **Provenance check.** The field is present; AI-generated content names its model, prompt version, and generator; the approver is not the generating agent.

**Step 1 -- LLM semantic rubric.** The model receives the rule, step 0 results, the ATT&CK technique and Detection Strategy text, the extracted observables, and your rubric, and returns a structured assessment:

1. **Capability versus tool.** Does the rule detect the capability (reading LSASS memory, decrypting a cloud secret) or one tool that performs it (a binary name)? Detect the capability, not the tool (Jared Atkinson, PRACTITIONER-OPINION, 2020-02-06, [SpecterOps](https://specterops.io/blog/2020/02/06/capability-abstraction/)). Tool-specific rules are allowed but must say so in metadata (`coverage_type: tool_specific`) so coverage reporting does not count them as technique coverage ([UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md)).
2. **Exclusion parity and FP traps.** Compared with the closest corpus reference rules and the over-match flags, which benign populations will this match, and are the exclusions narrow inclusion-by-exception or a growing allowlist? This is the dimension where SigmaGen measured the gap.
3. **Description-to-logic alignment.** Does the name and description promise more than the query delivers?
4. **ATT&CK mapping.** Given the actual logic, is the technique right? A rule matching `reg.exe add ...\Run` is T1547.001, not T1112. Flag only; [UC-36](36-attack-detection-strategy-remapping.md) owns re-mapping.
5. **Severity and role.** Should this alert page someone, or feed correlation? Low and medium rules that fire in bursts during agentic intrusions belong in correlation, with high-fidelity correlations driving response (OBSERVED lesson, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)).
6. **Fingerprint shelf life.** Rules keyed on framework User-Agents, file names, or probe markers vanish with the next release (VENDOR-CLAIM, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). Require a review or expiry date and a behavior-based companion.
7. **Agent-originated false positives.** Will legitimate coding agents trip this? Sophos found coding agents generating credential-access blocking hits (56.2% of blocking hits, June 2026 window) (OBSERVED, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry)); Elastic advises never auto-closing because a trusted agent is in the process tree (OBSERVED, 2026-08-07, [Elastic Security Labs](https://www.elastic.co/security-labs/coding-agent-launchagent-tunnel-detection)). The rubric rejects exclusions by agent parent process on credential-access, persistence, or tunnelling rules and accepts narrow known-good signatures ([UC-25](25-ai-agent-mcp-detection.md)).
8. **Evasion paths.** Well-known bypasses of the procedure the rule covers. Suggestive, not exhaustive; the permutation step tests them.
9. **Weakening-change explanation.** For diffs flagged in step 0: is there a disposition trail or ticket that justifies it, and what coverage is lost?
10. **Defense-in-depth justification.** Overlap with an existing rule is acceptable when it uses different telemetry (process events versus registry events) and survives a data-source failure; the rubric asks for that rationale rather than recommending consolidation by default.

**Step 2 -- permutation testing against AI-generated variants.** The model generates procedure variants of what the rule claims to detect: renamed binaries, argument prefix and order variation, alternate interpreters and LOLBins, encodings, parent changes. Variants are data, not verdicts: they are rendered as synthetic events or emulation steps and executed against the rule in the validation lab ([UC-26](26-continuous-detection-validation.md)). The result is a measured variant-survival count per rule, not a model opinion.

**Step 3 -- human review.** The reviewer sees the step 0-2 report, decides, and owns the merge. Review capacity is planned explicitly: a weekly reviewer budget, a cap on open AI-generated PRs, and review-time tracking by provenance class.

## AI Approach

**Deterministic harness with a structured LLM rubric and model-generated test variants.**

1. Parse and run step 0 checks; produce a JSON findings file.
2. Retrieve context: ATT&CK text, 3-5 closest corpus rules by observable overlap ([UC-19](19-detection-rule-generation.md) supplies the corpus tools), the team rubric, and 2-3 exemplar assessments.
3. Call the model for the rubric with a fixed output schema; require every finding to cite the rule line or field it concerns.
4. Call the model for variants; render them to events; run them through the rule in the lab.
5. Post the combined report as a PR comment; block merge on hard failures (parse, missing tests, missing provenance, unjustified over-match flag); leave rubric findings advisory until the promotion evidence above is met.

Rule text, references, and corpus snippets are untrusted input; the reviewing model has no write tools ([Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)).

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Rule and diff | Elastic TOML, Sigma YAML; Git diff | Query, exceptions, threshold, `threat`, `severity`, `risk_score`, tags, provenance |
| Step 0 results | JSON | Lint, schema, field-existence, over-match, weakening-change, provenance findings |
| Extracted observables | JSON from the parser or the corpus service | Observable type, field, value, specificity |
| Corpus reference rules | Corpus API or MCP | Closest rules by observable overlap, their exclusions, quality score |
| ATT&CK data | STIX 2.1 | Technique, Detection Strategy, Analytic |
| Team rubric | Markdown | Accepted rule roles, severity policy, agent-FP policy |
| Lab results | Validation lab output | Positive, negative, and variant execution results |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for field references.

### Outputs

**Review report on a PR.** Example: an AI-generated Sigma rule submitted as "Suspicious PowerShell Encoded Command" with `Image|contains: 'powershell'` and `CommandLine|contains: '-enc'`.

```json
{
  "rule_id": "9a3c130d-5af1-4728-9eb8-022590ad4fae",
  "provenance": "ai-generated",
  "generator": "authoring-agent, prompt v4",
  "step0": {
    "parse": "pass",
    "metadata": "pass",
    "tests_present": "positive only -- FAIL: negative case required",
    "over_match": [
      {"field": "Image", "pattern": "contains 'powershell'",
       "trap": "matches powershell_ise.exe and any path containing the string",
       "fix": "endswith '\\powershell.exe' or '\\pwsh.exe', or OriginalFileName"},
      {"field": "CommandLine", "pattern": "contains '-enc'",
       "trap": "matches '-Encoding UTF8' on Get-Content and Out-File",
       "fix": "anchored token followed by a long base64 argument"}
    ]
  },
  "step1": {
    "capability_vs_tool": "capability-level intent (encoded command execution); acceptable",
    "exclusion_parity": "no exclusions; closest corpus rules exclude 3 benign software-deployment parents. Expected FP: high.",
    "mitre_mapping": "T1059.001 correct; T1027 tag is defensible only if the decoded payload is inspected",
    "severity_role": "submitted as high; recommend medium and correlation feeder until FP rate is measured",
    "agent_fp": "coding agents frequently run encoded PowerShell during setup scripts; do not exclude by agent parent; add a known-good script-hash exception if observed",
    "evasion": ["-e and -ec prefixes", "pwsh.exe", "renamed binary", "command passed via environment variable"]
  },
  "step2_variants": {"generated": 12, "detected": 7, "missed": ["-e prefix", "-ec prefix", "renamed binary", "pwsh.exe", "env-var indirection"]},
  "decision_required": "human reviewer",
  "blocking": ["negative test missing", "two unjustified over-match flags"]
}
```

The suggested fix the reviewer would accept:

```yaml
detection:
  selection_img:
    - Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  # Any -e* flag (PowerShell accepts unambiguous prefixes of -EncodedCommand)
  # followed by a long base64 argument. Anchored on whitespace to avoid -Encoding UTF8.
  selection_flag:
    CommandLine|re: '(?i)\s[-/]e[a-z]*\s+[a-z0-9+/=]{40,}'
  condition: selection_img and selection_flag
```

Known false negative, documented in the rule: commands passed through environment variables or stdin.

**Weakening-change flag** (deterministic detection, LLM explanation):

```
RULE WEAKENING CHANGE -- second reviewer required
Rule:      Critical Asset Privilege Escalation (severity: critical)
Change:    exclusion added: user.name == "svc_backup_test"
Author:    first change by this author to this rule category
Trail:     no disposition records or ticket reference justify the exclusion
Inventory: account not present in the service-account inventory
Explanation: the exclusion removes coverage for one account on a critical rule with
no supporting dispositions. If the account is new and legitimate, add it to the
inventory and cite the ticket; otherwise revert. Treat an unexplained exclusion on a
critical rule as possible defense impairment.
```

**Program metrics** (weekly): PRs reviewed by provenance class; median review time; first-30-day FP rate and test pass rate by provenance class; variant survival rate; open AI-generated PRs versus reviewer budget.

## Implementation Notes

- **Do not use the model as a linter.** Syntax, metadata, field existence, and over-match patterns are code. The model's job is the semantic dimensions.
- **Build the over-match fixture first.** A small set of tricky inputs per common pattern (`powershell_ise.exe`, `-Encoding`, `notgoogle.com.attacker.tld`, look-alike paths) run against every rule that touches those fields catches more defects than any rubric.
- **Same gate, different accounting.** Human and AI content pass identical checks. Provenance changes the metrics and the sampling rate for post-merge audits, not the bar.
- **Separate generator and reviewer.** The model instance that drafted a rule does not review it; LimaCharlie's published pipeline puts a fresh model instance in review for the same reason (VENDOR-CLAIM, 2026-04-30, [LimaCharlie](https://limacharlie.io/blog/agentic-ai-detection-engineering-threat-intel)). The human approver is never the agent's service identity.
- **Throttle generation to review capacity.** If AI-generated PRs back up, cap the generator. Lowering the bar to clear the queue is the failure this use case exists to prevent.
- **Calibrate with your senior engineers.** Run the first batch against rules they have already judged; adjust the rubric where the model's specificity expectations differ from team policy (some broad tripwire rules are intentional).
- **Track over time.** Store assessments with timestamps; trend quality by rule, author, provenance class, and technique.

## Dependencies

- Detection-as-code, signing, and provenance schema ([Pillar 2](../../prerequisites/02-process-maturity.md)).
- Field inventory ([UC-27](27-log-source-onboarding.md)).
- Validation lab for positive, negative, and variant execution ([UC-26](26-continuous-detection-validation.md)).
- Corpus tools for reference rules and extracted observables ([UC-19](19-detection-rule-generation.md)).
- Reviewer capacity planned in the team model ([Pillar 3](../../prerequisites/03-human-element.md)).

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Low-Medium | Rule parsing, diff classification, field inventory, provenance fields. |
| AI/ML complexity | Medium | Structured rubric with citations; variant generation constrained to renderable events. |
| Integration effort | Medium | CI checks, PR comments, lab execution, metrics by provenance. |
| Overall | **Medium** | The prompts are not hard; the program around them (fixtures, rubric calibration, capacity planning) is. |

## Real-World Considerations

- **Review is a skill, and it is harder for juniors.** Chuvakin warns that hallucination turns analysts from operators into reviewers, which is harder for people without the experience to spot what is wrong (PRACTITIONER-OPINION, 2025-12-03, [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)). Pair junior reviewers with the rubric output and with authoring work, not review-only queues.
- **FP cost usually exceeds FN cost, but document the FN.** Roth's asymmetry argument applies to rules as much as to response (PRACTITIONER-OPINION, 2026-08-12, [Nextron](https://www.nextron-systems.com/2026/08/12/why-defensive-ai-has-a-harder-job-than-offensive-ai/)). Prefer a tighter rule with a named false negative over a noisy one.
- **Community rules score low on specificity by design.** SigmaHQ and vendor rules are written for many environments. Flag them for environment-specific tuning, not rejection.
- **Evasion findings are suggestive.** The model knows well-documented bypasses; permutation results are the evidence.
- **Author sensitivity.** Frame findings around the rule, not the author; aggregate quality by provenance class and team, not by individual.
- **Insider and tampering angle.** A quietly added exclusion on a critical rule is a defense-impairment technique. The weakening-change detector is cheap and high-value; route its high-severity flags to whoever handles insider cases.
- **Measure the gate.** Track whether gated rules actually have lower FP rates and higher test pass rates than the pre-gate baseline. If not, the rubric is measuring the wrong things.

## Related Use Cases

- [UC-19: Grounded Detection Authoring](19-detection-rule-generation.md) -- the main source of AI-generated content; supplies corpus tools and the grounding report.
- [UC-26: Continuous Detection Validation](26-continuous-detection-validation.md) -- executes positive, negative, and variant tests.
- [UC-15: Investigation Guide Generation](15-llm-investigation-guide-generation.md) -- guides are generated after the rule passes; guide provenance uses the same field.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- tuning diffs pass this gate; the weakening-change detector checks them for a disposition trail.
- [UC-36: ATT&CK Detection Strategy Re-mapping](36-attack-detection-strategy-remapping.md) -- owns mapping; this gate only flags.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](25-ai-agent-mcp-detection.md) -- the agent-originated FP policy and agent configuration supply chain.
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- consumes `coverage_type` so tool-specific rules do not inflate coverage.

## References

- CTID, [SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) (APAC 2025) -- 95.9% syntax validity vs 8.9% exclusion parity (OBSERVED research)
- Microsoft, [CTI-REALM](https://www.microsoft.com/en-us/security/blog/2026/03/20/cti-realm-a-new-benchmark-for-end-to-end-detection-rule-generation-with-ai-agents/) (2026-03-20) and [paper](https://arxiv.org/pdf/2603.13517) -- specificity weighted 0.75 vs syntax 0.25 (OBSERVED research)
- The Register, [curl ends bug bounty](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/) (2026-01-21) (OBSERVED)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16) -- non-functional LLM PoCs (OBSERVED)
- Splunk, [Defending in the post-Mythos era](https://www.splunk.com/en_us/blog/artificial-intelligence/defending-in-the-post-mythos-era.html) (2026-06-11) (VENDOR-CLAIM)
- Intezer, [Detection engineering in the AI era](https://intezer.com/blog/detection-engineering-in-ai-era) (2026-07-09) -- permutation testing (VENDOR-CLAIM)
- SANS, [State of Detection Engineering 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) (2026-06-03) (survey; figures secondary, UNVERIFIED)
- Jared Atkinson, [Capability Abstraction](https://specterops.io/blog/2020/02/06/capability-abstraction/) (2020-02-06) (PRACTITIONER-OPINION)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13) -- behavior over fingerprint (VENDOR-CLAIM)
- Sophos X-Ops, [Agents vs telemetry](https://www.sophos.com/blog/2607_agents_vs_telemetry) (telemetry 2026-06) (OBSERVED)
- [Sigma specification](https://sigmahq.io/sigma-specification/); [Elastic detection-rules contribution guide](https://github.com/elastic/detection-rules/blob/main/CONTRIBUTING.md); [SigmaHQ rule creation guide](https://github.com/SigmaHQ/sigma/wiki/Rule-Creation-Guide)

## Changelog

- 2026-12-30: Rewritten and retitled from "Rule Quality Assessment" to a review gate that applies equally to human and AI-authored content. Absorbed UC-16 (Observable Artifact Extraction) as a step 0 deterministic input and UC-31 (Detection Content Provenance) for the AI-authorship provenance field and weakening-change review; signing and the provenance schema moved to [Pillar 2](../../prerequisites/02-process-maturity.md). Added over-match lint, exclusion parity, capability-vs-tool, fingerprint expiry, severity role, agent-originated FP handling, permutation testing, review-capacity accounting, Maturity Placement, and dated evidence. Removed an unverifiable SigmaHQ wiki reference and the Sysmon-specific rewrite example.
