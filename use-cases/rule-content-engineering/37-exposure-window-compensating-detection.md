# UC-37: Exposure-Window Compensating Detection

## Category

Rule Content Engineering

## Summary

When a vulnerability is exploitable before the environment can patch it, detection engineering runs a fast lane: a deterministic join of the advisory, the known-exploited (KEV) feed, and the asset and software inventory selects the exposed assets; an AI step reads the advisory and the patch diff, states what successful exploitation would look like in this environment's telemetry, and drafts behavioral post-exploitation hypotheses and candidate rules scoped to the exposed assets with an expiry date. The drafts go through the normal authoring loop ([UC-19](19-detection-rule-generation.md)), the review gate ([UC-18](18-rule-quality-assessment.md)), and validation ([UC-26](26-continuous-detection-validation.md)), on an hours-scale service level. A compensating detection is a bridge to remediation, not a substitute for it.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 3 -- Advanced TTP coverage, applied to the window between disclosure and patch; depends on Tier 1 "Reviewing threat landscape changes" and Tier 2 "Testing and validation (internal)" ([matrix](../../maturity-model/README.md#tier-3----advanced)) |
| AI delegation ceiling (2027) | A2 Propose -- the model drafts the consequence analysis, hypotheses, candidate rules, and retirement condition; a detection engineer approves every rule before it is deployed. Asset selection is deterministic and never delegated to the model ([Axis 2](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs)) |
| Promotion evidence | Within A2 (there is no A3 for this use case): on at least five past advisories replayed through the lane, every drafted rule parsed, passed a positive test from a verified PoC or emulation, ran in audit mode against at least 7 days of history on the exposed assets with an alert volume the owner accepted, and the median time from advisory to deployed rule met the hours-scale SLO |
| Demotion trigger | A compensating rule found running past its expiry without a recorded review; a rule built on a PoC later shown to be non-functional; asset selection that missed an exposed host later found in an incident; drafts reaching production without the UC-18 gate. Any of these suspends the fast lane back to the normal backlog cadence until reviewed |
| Commodity check | Platforms are starting to ship vulnerability-to-detection agents (for example, a Google Security Operations detection engineering agent that turns exploitation patterns for unpatched vulnerabilities into custom detections; VENDOR-CLAIM, 2026-06, [Google Cloud](https://cloud.google.com/blog/products/identity-security/detecting-and-containing-powered-threats-with-google-security-operations-agents)). Exposure management and KEV tracking are mature product categories. What remains to build: the join to your own asset inventory, the consequence analysis against your telemetry, PoC verification, scoping and expiry, and the hand-off into your own review and validation gates |

## Problem Statement

Exploitation now routinely precedes the patch. Mandiant measured a mean time-to-exploit of about -7 days, with exploits the most common initial access vector at 32% (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). Google's threat intelligence group reported an `exploit_agent` on an exposed staging server that continuously diffs pre- and post-patch code of popular web applications, drafts and runs exploits, installs webshells, and removes rival webshells, which GTIG describes as the first fully automated discovery and exploitation it has seen. In the same report, a chained PaperCut RCE had working exploits within a day of disclosure, with a campaign observed four days after disclosure and foothold to domain admin in minutes (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Secondary figures relayed by the CSA put the median full-patch time at 43 days (VENDOR-CLAIM, Verizon DBIR 2026 as relayed by CSA, secondary, not verified against the primary; 2026-06-04, [CSA whitepaper](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_whitepaper_AI_Vulnpocalypse_Defense_Crisis_20260604-csa-styled.pdf)).

The gap is arithmetic: if exploitation arrives in days and patching takes weeks, something has to cover the weeks. The usual detection response -- wait for a vendor signature for the CVE -- arrives after exploitation, and per-CVE signatures are brittle against an exploit agent that regenerates its payload. What survives is the post-exploitation behavior on the exposed asset: the application's service process spawning a shell, a new executable file in a web root, credential access on the host, outbound staging from the application tier. Those behaviors are generic enough to write in hours and specific enough, once scoped to the exposed assets, to alert at an acceptable rate.

Two cautions shape the use case.

- **Verification is the bottleneck, not drafting.** After the PHP patch and a PoC video went public before the official release (2026-10-21), GTIG saw hundreds of non-functional LLM-generated PoCs follow (OBSERVED, 2026-11-16, GTIG above). A rule written against a fake PoC tests nothing. The CSA whitepaper that names the "VulnOps" function is itself self-declared AI-assisted and not formally reviewed by CSA, so treat its figures as leads, not facts (VENDOR-CLAIM, 2026-06-04, CSA above).
- **Detection is not the remedy.** Rich Mogull's position is that the real exposure is the deployment gap -- not knowing what you run, slow patch velocity, flat networks -- and his article does not discuss detection (PRACTITIONER-OPINION, 2026-04-08, [CSA](https://cloudsecurityalliance.org/articles/anthropic-s-mythos-is-here-defending-from-the-vulnpocalypse)). This use case accepts that: every compensating rule carries a retirement condition tied to patch or mitigation status, and the lane's output includes the exposed-asset list remediation owners need.

**Is this the vulnpocalypse?** Anton Chuvakin's working definition requires a rapid step increase in all four of vulnerability volume, exploit-development speed, exploitation volume, and resulting damage; a CVE spike without widespread damage is not one (PRACTITIONER-OPINION, 2026-05, [Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/)). Evidence for volume and exploit speed is strong; broad damage is mostly PREDICTED. This use case does not depend on the answer: a negative time-to-exploit is enough to justify a fast lane. No individual is credited here with coining the term.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

These are deterministic and come first. Without them, the AI step drafts rules for assets nobody can find.

- **Asset and software inventory with versions.** Hostname, stable entity ID, internet-facing flag, installed product and version, owner, and criticality, from the CMDB, EDR agent inventory, cloud metadata, and attack-surface scans. This is the dependency Mogull names; if it is missing, fix it before anything else ([Pillar 1](../../prerequisites/01-data-foundations.md)).
- **Advisory and KEV feeds, joined deterministically.** The KEV catalog, vendor advisories, and exposure-management output joined to the inventory by product and version. The join produces the exposed-asset list and an exposure lookup. For example, in Elastic, a `lookup-exposure` index keyed on `entity_name` with `exposure.internet_facing`, `exposure.open_kev_count`, and `exposure.cves`, shared with CORR-5O and built by transform [TF-14](../../transforms/tf-14-exposure.md). The operating procedure when a new KEV entry lands is [Playbook 06](../../playbooks/06-kev-drop-to-compensating-detection.md). The model never performs or corrects this join.
- **A VulnOps interface.** Agreed ownership between vulnerability management, infrastructure, and detection engineering: who declares an exposure "cannot patch within the window", who owns mitigation, who owns compensating detection, and how patch status flows back ([Pillar 2, section 2.7](../../prerequisites/02-process-maturity.md)). The CSA whitepaper proposes VulnOps as a standing function (VENDOR-CLAIM, AI-generated and unreviewed, 2026-06-04, CSA above).
- **Standing post-exploitation coverage on exposed asset classes.** Behavior rules for web-server and application-service child processes, webshell writes, credential access, and staging on internet-facing hosts, plus the exploit-to-post-exploit chain [CORR-5O](../../correlation-rules/tier5-domain-specific/corr_5o_web_server_attack_chain.md). The fast lane adds product-specific scoping on top of these; it does not replace them.
- **Endpoint telemetry on the exposed hosts.** Process ancestry and command lines from the EDR, file events in application directories, and egress from the application tier. Edge appliances without telemetry are a finding to report, not a reason to skip.
- **Detection-as-code with expiry metadata.** Rules carry an expiry date and a linked exposure record, and CI fails the build when a rule is past expiry without a recorded review ([Pillar 4](../../prerequisites/04-technology-stack.md)).
- **A validation path that can run in hours.** An isolated test host with the vulnerable product version where feasible, an emulation or replay harness, and audit-mode deployment ([UC-26](26-continuous-detection-validation.md)).

## Where AI Adds Value

The deterministic layer answers "which assets are exposed". The AI layer answers "what would exploitation look like here, and what should we watch for until the patch lands".

1. **Consequence analysis from the advisory and the patch diff.** The model reads the advisory text and, where available, the diff between the vulnerable and fixed versions, and states the vulnerability class, the reachable entry point, the privilege the exploited process runs with, and the observable consequences on this environment's telemetry (which process would spawn what, which files would change, which outbound connection would appear). Attackers do this patch-diffing within a day (GTIG above); reading a diff and reasoning about its runtime consequence is a task deterministic tooling cannot do.

2. **Behavioral hypotheses scoped to the exposed assets.** From the consequence analysis, the model drafts two to five post-exploitation hypotheses, each with the telemetry it needs, the expected benign baseline on those hosts, and the reason it would survive a regenerated payload. It prefers behaviors over exploit-string signatures.

3. **Candidate rules with an expiry.** For each hypothesis, a candidate rule (for example, an Elastic ES|QL or EQL rule) scoped to the exposed-asset lookup, with an expiry date and a retirement condition ("retire when all assets in the exposure record report the fixed version, or on the expiry date, whichever comes first; on expiry, review, do not silently delete"). Drafts are handed to [UC-19](19-detection-rule-generation.md) for grounding (search before create: does standing content already cover this?) and to [UC-18](18-rule-quality-assessment.md) for review.

4. **PoC triage.** Given a public PoC, the model reads it and checks whether it plausibly targets the patched code path, flags signs of a generated non-functional PoC (calls to functions the product does not have, payloads that do not reach the vulnerable parameter, fabricated version strings), and recommends whether it is worth running in the isolated environment. The model does not certify a PoC as working; only execution in the test environment does.

5. **The hand-off note.** A short record for the remediation owner and the SOC: exposed assets, what the compensating rules watch, what they do not cover, the expiry, and what the investigation guide should say ([UC-15](15-llm-investigation-guide-generation.md)).

What the AI does not do: select assets, decide that an exposure cannot be patched, deploy a rule, declare a PoC functional, or extend an expiry.

## AI Approach

**Deterministic exposure join, LLM reading and drafting with cite-and-verify, the standard authoring and review gates, time-boxed deployment.**

```
Advisory / KEV entry / exposure finding
  |
  v
1. Exposure join             deterministic: product+version x inventory -> exposed assets;
  |                           writes lookup-exposure and the exposure record
  v
2. Lane decision             human (VulnOps owner): patchable inside the window? if yes,
  |                           stop; if no, open the fast lane with a target SLO
  v
3. Consequence analysis      LLM: advisory + patch diff -> vuln class, entry point, process
  |                           context, observable consequences; every claim cites the
  |                           advisory or a diff hunk
  v
4. PoC triage                LLM reads public PoCs -> plausible / implausible / unknown;
  |                           isolated execution decides
  v
5. Hypotheses and drafts     LLM: 2-5 behavioral hypotheses, candidate rules scoped to the
  |                           exposure lookup, expiry and retirement condition
  v
6. UC-19 grounding           search before create; overlap with standing content; schema
  |                           and retrospective query against 7-30 days of history
  v
7. UC-18 review gate         lint, over-match traps, FP review, provenance = AI-assisted
  |
  v
8. UC-26 validation          positive test from a verified PoC or emulation; audit mode
  |
  v
9. Deploy with expiry        rule live; CI tracks expiry; patch status closes it
```

**Prompt contract for step 3.** Input: advisory text, CVE and KEV metadata, the patch diff (or the vendor's fixed-version notes when no diff is public), the product's process names and install paths from the inventory, and the telemetry the exposed hosts produce. Output: `vuln_class`, `entry_point`, `process_context`, `observable_consequences[]` each with `telemetry_source` and `evidence` (an advisory quote or diff hunk reference), `unknowns[]`. Advisory text, diffs, and PoCs are untrusted input; a PoC repository's README can carry instructions aimed at the model ([Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)). The drafting agent has no write access to the rule repository; it opens a draft PR through the same path as UC-19.

**SLO.** Set a target in hours from the lane decision to an audit-mode rule, and a second target to a promoted rule. The maturity model's Tier 3 advancement criterion is "time from exposure disclosure to compensating detection measured in hours" ([maturity model](../../maturity-model/README.md#tier-3----advanced)). Sophos recommends measuring perimeter patch time in hours (PRACTITIONER-OPINION, 2026, [Sophos](https://www.sophos.com/en-us/blog/vulnerability-flood-is-here)); the detection lane should be held to the same unit. The specific hour targets are an organizational choice; do not copy a number from a vendor.

### Worked example: compensating rule for an internet-facing application

> Unvalidated design -- parse and test against your own data before production. The product, process names, and advisory ID are fictional. `LOOKUP JOIN` is GA in Elastic 8.19/9.1; verify other features against release notes.

The exposure join has written a per-advisory window record for each exposed host into `lookup-exposure-window` (keyed on `entity_name`, with `window.advisory_id` and `window.expires`). The consequence analysis says: exploitation yields code execution as the application's service process, `exampleappsvc`; a shell or interpreter child of that process is not part of normal operation on these hosts.

```esql
FROM logs-endpoint.events.process-*
| WHERE event.category == "process" AND event.type == "start"
// Scope: only hosts the deterministic join marked exposed to this advisory, inside the window.
| EVAL entity_name = host.name
| LOOKUP JOIN lookup-exposure-window ON entity_name
| WHERE window.advisory_id == "ADV-EXAMPLE-0001" AND window.expires > NOW()
// Behavior: the application's service process starting a shell or interpreter.
// Full-token equality on process.name, not substring, to avoid matching look-alike names.
| WHERE process.parent.name IN ("exampleappsvc", "exampleappsvc.exe")
  AND process.name IN ("sh", "bash", "dash", "cmd.exe", "powershell.exe", "pwsh.exe", "python", "python3", "perl")
| KEEP @timestamp, host.name, user.name, process.parent.name, process.name, process.command_line,
       process.entity_id, window.advisory_id, window.expires
```

In the rule file, the same rule carries metadata the CI job reads, for example in an Elastic TOML rule:

```toml
tags = ["Use Case: Compensating Detection", "Exposure: ADV-EXAMPLE-0001", "Expiry: 2027-01-27"]
note = """Compensating detection for ADV-EXAMPLE-0001 on exposed hosts only.
Retire when every host in the exposure record reports the fixed version, or review on 2027-01-27.
Does not cover: exploitation that does not spawn a child process (in-memory only)."""
```

The `window.expires > NOW()` clause makes the rule stop matching after the window, which is a silent false negative if the patch has not landed. The CI expiry check exists so that expiry triggers a review ticket, not a quiet disarm.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Advisory and KEV entry | Vendor advisory text, KEV catalog record | CVE, product, affected and fixed versions, date added, required action |
| Patch diff | Source diff or vendor fixed-version notes | changed files and functions, input validation added |
| Asset and software inventory | CMDB, EDR agent inventory, cloud metadata | `host.name`, entity ID, product, version, `internet_facing`, owner, criticality |
| Exposure lookup | For example, Elastic lookup index | `entity_name`, `exposure.cves`, `exposure.open_kev_count`, `window.advisory_id`, `window.expires` |
| Public PoCs | Repository or paste | code, README, claimed target version |
| Endpoint telemetry on exposed hosts | ECS process, file, network events from the EDR | `process.parent.name`, `process.name`, `process.command_line`, `file.path`, `destination.ip` |
| Standing rule corpus | Detection-as-code repository | existing coverage for the asset class (for UC-19 overlap) |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

An exposure-window record per advisory:

```yaml
advisory_id: ADV-EXAMPLE-0001
opened: 2026-12-30T09:10:00Z
exposed_assets: [WEB-APP-01, WEB-APP-02]         # from the deterministic join
lane_decision: {by: vulnops-owner, reason: "vendor fix requires maintenance window 2027-01-20"}
consequence_analysis:
  vuln_class: "authentication bypass leading to code execution"
  process_context: "exampleappsvc, service account"
  observable_consequences:
    - {what: "shell child of exampleappsvc", telemetry: "EDR process events", evidence: "diff hunk 3: removed check in request handler"}
  unknowns: ["whether exploitation is possible without a child process"]
poc_triage:
  - {source: "public repository", verdict: implausible, reason: "calls an endpoint absent from the affected version"}
candidate_rules: [draft PR link]
expiry: 2027-01-27
retirement_condition: "all exposed assets report fixed version"
slo: {lane_opened_to_audit_mode_hours: 6, audit_mode_to_promoted_hours: 48}   # example targets, set your own
provenance: {authoring: ai-assisted, reviewer: detection-engineering}
```

## Implementation Notes

**Scope by lookup, not by hostname lists in the query.** Keeping exposed assets in a lookup index means the deterministic join can add and remove hosts as patching progresses without a rule change. The same lookup feeds CORR-5O's severity boost.

**Prefer the standing rule plus scope over a new rule.** Often the right output is "the standing web-server child-process rule already covers this; raise its severity on exposed hosts for the window" rather than a new rule. UC-19's search-before-create step makes that call.

**Verify PoCs in isolation.** Do not run public PoCs against production, and do not run them outside a contained environment at all if the product cannot be stood up safely. When no PoC can be verified, the positive test comes from emulating the post-exploitation behavior (the shell child), which is what the rule detects anyway.

**Audit mode first.** Deploy as a building block or low-severity rule and watch it on the exposed hosts for a short period before promoting. The UK NCSC recommends validating detections in audit mode and against historical logs before relying on them (PRACTITIONER-OPINION, 2026-09-21, [NCSC](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically)).

**Watch for early patch exposure.** GTIG recommends watching for patched code and PoCs that appear before the official advisory (GTIG above). A public commit to an open-source product is an advisory for this lane's purposes.

**Response.** A compensating rule firing on an ordinary exposed host is a candidate trigger for reversible containment under [UC-38](../ai-assisted-triage/38-reversibility-gated-response.md) only if it meets that policy's corroboration rules; it does not bypass them.

## Dependencies

- [Pillar 1 (Data Foundations)](../../prerequisites/01-data-foundations.md) -- asset and software inventory.
- [Pillar 2 (Process Maturity), VulnOps interface](../../prerequisites/02-process-maturity.md) -- ownership and patch-status feedback.
- [UC-19: Grounded Detection Authoring](19-detection-rule-generation.md) -- grounding and draft PR.
- [UC-18: Detection Review Gate for AI-Era Content](18-rule-quality-assessment.md) -- review.
- [UC-26: Continuous Detection Validation](26-continuous-detection-validation.md) -- positive test and audit mode.
- [CORR-5O: Internet-Facing Asset Exploit-to-Post-Exploit Chain](../../correlation-rules/tier5-domain-specific/corr_5o_web_server_attack_chain.md) -- the standing version of this rule.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | The inventory-to-advisory join is the hard part and most environments do not have it with versions. |
| AI/ML complexity | Medium | Reading advisories and diffs and drafting scoped behavior rules; PoC triage is advisory only. |
| Integration effort | High | VulnOps ownership, expiry in CI, audit-mode deployment, and patch-status feedback across teams. |
| Overall | **High** | The model part is the easy part. The lane is only as good as the inventory and the hours-scale review and validation path. |

## Real-World Considerations

**Inventory quality decides everything.** A compensating rule scoped to a lookup that misses half the exposed hosts gives false comfort. Report the inventory's known gaps in every exposure record.

**Expiry discipline is cultural.** Compensating rules that outlive their exposure turn into unowned noise. Track open exposure windows as a metric in [UC-01](../alert-analysis/01-detection-performance-analytics.md) and [UC-22](../strategic/22-detection-program-health-reporting.md).

**Not every advisory deserves the lane.** Use the lane for KEV entries and for internet-facing products in the environment; everything else goes to the normal backlog in [UC-35](../strategic/35-threat-landscape-to-detection-backlog.md). The difference is tempo and scope: one advisory, exposed assets only, hours, with an expiry.

**Some exploitation is invisible to this approach.** In-memory exploitation that never spawns a process, exploitation of edge appliances without telemetry, and data access through the application's own logic will not be caught by child-process rules. Say so in the hand-off note.

**Speed creates review pressure.** An hours-scale SLO is exactly when reviewers are tempted to wave AI drafts through. The UC-18 gate does not get a fast-lane exception; keep candidate rules narrow so review is quick.

**Stealth will improve.** Current agentic frameworks "trade stealth for speed", and GTIG expects that to change (PREDICTED, 2026-11-16, GTIG above). Behavior rules on post-exploitation are the part least dependent on attacker noise.

## Related Use Cases

- [UC-35: Threat-Informed Detection Backlog](../strategic/35-threat-landscape-to-detection-backlog.md) -- the normal cadence; hands KEV and exposure hits to this lane.
- [UC-19: Grounded Detection Authoring](19-detection-rule-generation.md) -- authoring loop.
- [UC-18: Detection Review Gate for AI-Era Content](18-rule-quality-assessment.md) -- review gate.
- [UC-26: Continuous Detection Validation](26-continuous-detection-validation.md) -- validation.
- [UC-15: Investigation Guide Generation](15-llm-investigation-guide-generation.md) -- guide for each compensating rule.
- [UC-38: Reversibility-Gated Response Recommendation](../ai-assisted-triage/38-reversibility-gated-response.md) -- what may happen when a compensating rule fires.
- [Threat Priorities 2027, item 2](../../docs/threat-priorities-2027.md#2-exploitation-before-patch-the-exposure-window) -- exploitation before patch.
- [Agentic Offense for Detection Engineers](../../concepts/agentic-offense-for-detection-engineers.md) -- what exploit agents look like in telemetry.

## References

- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) (2026-03-24, OBSERVED vendor telemetry) -- time-to-exploit about -7 days; exploits 32% of initial access
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16, OBSERVED and PREDICTED) -- `exploit_agent` patch diffing, PaperCut exploits within a day, non-functional LLM PoCs, stealth-for-speed
- Cloud Security Alliance, [AI Vulnpocalypse defense crisis whitepaper](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_whitepaper_AI_Vulnpocalypse_Defense_Crisis_20260604-csa-styled.pdf) (2026-06-04, VENDOR-CLAIM; self-declared AI-assisted and not formally CSA-reviewed; relayed statistics not verified against primaries) -- VulnOps
- Anton Chuvakin, [Breaking the Patch Sound Barrier, part 2](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/) (2026-05, PRACTITIONER-OPINION) -- four-condition definition
- Rich Mogull, [Anthropic's Mythos is here: defending from the vulnpocalypse](https://cloudsecurityalliance.org/articles/anthropic-s-mythos-is-here-defending-from-the-vulnpocalypse) (2026-04-08, PRACTITIONER-OPINION) -- deployment gap
- Google Cloud, [Detecting and containing AI-powered threats with Google Security Operations agents](https://cloud.google.com/blog/products/identity-security/detecting-and-containing-powered-threats-with-google-security-operations-agents) (2026-06, VENDOR-CLAIM)
- Sophos, [The vulnerability flood is here](https://www.sophos.com/en-us/blog/vulnerability-flood-is-here) (2026, PRACTITIONER-OPINION)
- UK NCSC, [One does not simply defend agentically](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) (2026-09-21, PRACTITIONER-OPINION) -- audit mode first
- [2027 maturity model](../../maturity-model/README.md)

## Changelog

- 2026-12-30: New use case. Exposure-window fast lane with deterministic exposure join, AI consequence analysis and scoped drafts with expiry, PoC triage, hand-off to UC-19, UC-18, and UC-26; Maturity Placement Tier 3, A2.
