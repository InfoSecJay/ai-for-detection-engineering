# UC-35: Threat-Informed Detection Backlog

## Category

Strategic

## Summary

Turn threat intelligence into a ranked, evidenced detection backlog. One pipeline, three run modes: **per-report** (a new CTI report or advisory becomes a gap brief with work items), **per-actor** (an adversary's path is traced through your scored coverage to find where detection breaks), and **quarterly** (the season's reports, vendor telemetry, authority advisories, and public detection releases become a ranked program backlog). Deterministic tooling measures what the public corpus shipped and where your own coverage stands; the AI reads, extracts, maps, and drafts with citations; humans decide the ranking. An out-of-cycle fast lane hands exposures that cannot wait for the quarter to [UC-37](../rule-content-engineering/37-exposure-window-compensating-detection.md).

The worked example of the quarterly mode is [Threat Priorities 2027](../../docs/threat-priorities-2027.md).

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- Reviewing threat landscape changes (per-report and quarterly modes); Tier 2 -- Understanding and documenting gaps (per-actor mode and the ranked backlog as a deliverable). Feeds Tier 0 -- Threat modeling performed |
| AI delegation ceiling (2027) | A2 Propose -- the AI produces the brief, the path analysis, and the draft ranking; a detection engineer approves every item before it enters the backlog. See the [maturity model](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs). A3 is not recommended: deciding what the team builds next is a priority call, not a reversible action class |
| Promotion evidence | To run A2 without line-by-line rework: on a held-out set of past reports with engineer-produced technique lists and gap rankings, technique mapping precision and recall measured per run, rank agreement with the engineers' order measured, and 100% of published claims passing the cite-and-verify check in the [validation harness](../../concepts/validation-harness.md) |
| Demotion trigger | Back to A1 (AI summarizes, human extracts and ranks) if any published claim fails cite-and-verify, if a corpus or coverage number cannot be traced to an API call or inventory query, or if a spot-check finds wrong ATT&CK mappings above the agreed rate |
| Commodity check | Prose-to-ATT&CK extraction and "coverage against a new threat" drafting are shipping in platforms: for example, Google SecOps describes a Detection Engineering agent that assesses coverage against new threats and drafts rules (VENDOR-CLAIM, 2026-06, [Google Cloud](https://cloud.google.com/blog/products/identity-security/detecting-and-containing-powered-threats-with-google-security-operations-agents)), and Elastic Attack Discovery drafts a rule for analyst approval when it finds a coverage gap (VENDOR-CLAIM, 2026-07-31, [Security Boulevard](https://securityboulevard.com/2026/08/elastic-expands-attack-discovery-to-push-security-teams-toward-alert-zero/)). What remains to build: the rubric, the observed/predicted discipline, the corpus and coverage joins, per-actor chain analysis against your own scores, and the quarterly diff |

## Problem Statement

Detection teams decide what to build next from a mix of the last incident, the loudest vendor, and the newest CVE. None of those is a roadmap. The information for a roadmap exists, but it arrives as dozens of long reports a quarter (M-Trends, DBIR, vendor threat reports, AI-provider threat intelligence, government advisories, conference talks), plus a stream of public detection releases, plus the team's own coverage data. Nobody reads all of it, and the person who reads most of it cannot show their work.

Three questions have to be answered together, and each has a different best tool:

1. **What are attackers doing, and what will they do next?** Natural-language reports that disagree with each other and mix observed incidents with forecasts. Reconciling them is synthesis work.
2. **What have public detection authors already shipped for it?** A structured question with an exact answer, given a normalized corpus and an API.
3. **Where does our own coverage stand, and where does it break along an attack path?** A join between the rule inventory's ATT&CK metadata and the techniques in question, overlaid with [UC-06](../posture-assessment/06-mitre-attack-posture-scoring.md) confidence scores, then read in sequence.

Two 2026 shifts change the shape of the answer. First, the cadence: Mandiant estimated mean time-to-exploit at about -7 days, with exploits the most common initial access vector at 32% (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)), and GTIG observed an `exploit_agent` diffing pre- and post-patch code and drafting exploits, with working PaperCut exploits within a day of disclosure (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). A quarterly cycle alone is too slow for exposures. Second, the unit: ATT&CK v18 replaced free-text detections with Detection Strategies and Analytics (STANDARD, 2025-10, [MITRE](https://attack.mitre.org/resources/updates/updates-october-2025/)), so "we have a rule tagged T1003" is no longer the right coverage claim.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **A normalized public detection corpus with an API or MCP interface.** For example, [Detection Explorer](https://detectionexplorer.io/) or Michael Haag's [Security Detections MCP](https://github.com/MHaggis/Security-Detections-MCP). Endpoint details and their verification dates are maintained in [UC-19](../rule-content-engineering/19-detection-rule-generation.md) so they do not drift in two places. The corpus answers "what did public authors ship for this technique this quarter" deterministically.
- **Your rule inventory as code with ATT&CK metadata.** Technique, tactic, and ideally Detection Strategy and Analytic mappings, kept current across v19's split of Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) and MITRE's monthly agile releases by [UC-36](../rule-content-engineering/36-attack-detection-strategy-remapping.md). Without it, "our coverage" is a guess.
- **ATT&CK STIX data, pinned and synced monthly.** Actor-to-technique edges now change between major versions; a pipeline that syncs only on majors ranks against stale actor profiles.
- **Posture scores.** UC-06 confidence tiers per technique, including its "mapped but unvalidated" label, turn "we have a rule" into "we have a rule that works".
- **A CTI store with source-trust tiers.** Reports collected in one place with publisher, publisher class (vendor, government, research, community), date, and a trust tier, so the agent reads a curated set rather than whatever a search returns first.
- **An environment profile.** Technology stack (operating systems, cloud providers, identity providers, edge appliances), telemetry actually collected, crown-jewel asset classes, and compensating controls (segmentation, NDR, DLP). Specific enough to discriminate, with no sector or region: "Windows and macOS endpoints with an EDR, two cloud providers, one IdP, internet-facing VPN appliances" prioritizes; "we have users and servers" does not.
- **Exposure and inventory data for the fast lane.** KEV and advisory feeds joined to an asset and software inventory. This join is deterministic and must never be done by the model. For example, in Elastic, an ES|QL `LOOKUP JOIN` of an exposure lookup index against host inventory (LOOKUP JOIN is GA in 8.19/9.1).
- **An agreed scoring rubric, as configuration.** Defined before the research starts (see the quarterly mode below).
- **A planning process that consumes the output.** A ranked list nobody schedules against is a blog post.

## Where AI Adds Value

1. **Extraction from prose with citations.** Reports describe behavior, not IDs: "persistence via a scheduled task running a Base64-encoded PowerShell payload" is T1053.005 plus T1059.001 plus T1027, and no keyword match will say so. The model extracts every described technique, cites the passage that supports it, rates its confidence, and marks it observed (incident cited) or predicted (forecast). The observed/predicted split is the most important editorial act in the exercise and the first one humans skip when tired.

2. **Reconciling disagreement.** DBIR 2026 reports exploitation overtaking credential theft as the top breach vector (VENDOR-CLAIM, 2026-05, [SecurityWeek](https://www.securityweek.com/verizon-dbir-2026-vulnerability-exploitation-overtakes-credential-theft-as-top-breach-vector/)), while Wiz saw internet-facing appliance exploitation fall as a share of the cloud incidents it handled (VENDOR-CLAIM, 2026-H1, [Wiz](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026)). Both can be true at their stated scopes. The model surfaces the counter-signal and states each scope instead of picking the quote that fits.

3. **Feasibility against your telemetry.** For each gap the model checks the environment profile and says "this needs process-access telemetry with target-process and granted-access fields, which the EDR integration does not ship today" instead of producing an infeasible work item.

4. **Path reasoning (per-actor mode).** A deterministic overlay says Lateral Movement averages a low score. The model says what that means operationally: where along this actor's path an investigation will lose the attacker, whether adjacent stages compensate, and whether a tactic average hides a split (LSASS-based credential access Functional, Kerberoasting Blind). This is judgment about impact, not a formula.

5. **Drafting the operational half.** For each item: the logs to own (with the fields that matter), what to build tagged A (alert), BB (building block), or D (dashboard or hunt), and what public content already exists, taken from corpus query results.

6. **Arguing the ranking and writing the diff.** With rubric scores filled from counted evidence, the sum gives an order. The model explains where judgment should override the sum, flags items that should merge or split, and on re-run writes what rose, what fell, and which predictions came true.

## AI Approach

**One pipeline. Agentic reading with structured extraction, deterministic joins and scoring, human-adjusted ranking.**

```
Inputs by mode
  per-report : one report or advisory
  per-actor  : one actor (ATT&CK Group data + that actor's extracted reports)
  quarterly  : four tracks -- vendor telemetry, threat landscape,
               authorities, detection community
        |
        v
Pass 1  Extraction (model): claims, techniques, passages, dates,
        observed/predicted, confidence. Nothing else.
        |
        v
Joins (deterministic): ATT&CK pinned bundle, rule inventory, UC-06 scores,
        public corpus API/MCP, environment profile, exposure feed
        |
        v
Pass 2  Reasoning (model): feasibility, path breakpoints, logs to own,
        what to build (A/BB/D), ranking argument, counter-signals
        |
        v
Rubric scoring (deterministic from counted evidence)
        |
        v
Draft brief / path report / ranked backlog --> engineer review --> backlog
        |
        +--> fast lane: exposure that cannot wait --> UC-37
```

**Two-pass discipline.** Pass one extracts claims with URLs and dates and nothing else. Pass two scores and drafts. Separating them keeps the model from anchoring the evidence to a ranking it has already decided on. Every claim in a published output must trace to a fetched page.

**Deterministic pieces stay deterministic.** Corpus counts come from API calls, never from the model's memory. Coverage comes from the rule inventory and UC-06. Tactic ordering and per-stage score overlays are a group-by. Scores come from the rubric applied to counted evidence. The model writes prose around numbers it did not invent.

**Per-candidate extraction schema (abbreviated, used by all three modes):**

```json
{
  "candidate": "Identity takeover via AiTM, device-code and OAuth token abuse",
  "mode": "quarterly",
  "observed": [
    {"claim": "<claim text>", "source": "https://...", "date": "2026-11", "publisher_class": "vendor", "trust_tier": 1}
  ],
  "predicted": [
    {"claim": "<forecast text>", "source": "https://...", "date": "2026-11", "publisher_class": "government"}
  ],
  "techniques": [
    {"id": "T1528", "attack_version": "19.2", "detection_strategy": "<DET id from pinned bundle>", "passage": "<quoted sentence>", "confidence": "high"}
  ],
  "feasibility": {"telemetry_required": ["IdP sign-in logs with protocol and client app"], "collected": true},
  "logs_to_own": ["IdP sign-in: authentication protocol, client app, risk detail", "mail audit: inbox rule creation"],
  "what_to_build": [
    {"idea": "device-code grant by a user who has never used it, from a new ASN", "verdict": "BB"},
    {"idea": "device-code grant then inbox rule or MFA method registration within 1h", "verdict": "A"}
  ],
  "public_coverage": {"query": "<corpus API or MCP call, see UC-19>", "summary": "primitives exist; composites are the gap"},
  "our_coverage": {"techniques_covered": 4, "techniques_total": 6, "confidence_tiers": {"Functional": 2, "Degraded": 2}},
  "scores": {"incident_evidence": 5, "vendor_investment": 5, "coverage_gap": 3, "trajectory": 5}
}
```

### Mode A -- per-report

Trigger: a new report or advisory from a trusted source. This is what UC-21 used to be.

1. **Relevance filter** (lightweight prompt): does the report touch the environment's technology stack? Not "does it target our sector".
2. **Chunk and extract.** Long reports are chunked by section, extracted per chunk, then deduplicated. Each technique carries a cited passage and a confidence; low-confidence mappings go to a human, not into the join. Structured STIX bundles in the report are parsed deterministically first; the model reads only the prose.
3. **Map against the pinned ATT&CK version** the inventory is tagged with, down to the Detection Strategy where the technique has one.
4. **Join** extracted techniques to the inventory and UC-06 scores (script over the DaC repo). In Elastic, firing evidence for the same techniques comes from the alerts index. Include alerts closed by triage agents; filtering on open alerts only hides exactly the rules agents are closing:

   ```esql
   FROM .alerts-security.alerts-*
   | WHERE @timestamp >= NOW() - 90 days
   | STATS alerts = COUNT(*),
           rules_firing = COUNT_DISTINCT(kibana.alert.rule.uuid),
           last_seen = MAX(@timestamp)
       BY technique = kibana.alert.rule.threat.technique.id
   | SORT technique
   ```

   A technique in the report that is absent from both this result and the inventory is a gap; one present in the inventory but absent here is "mapped, not firing", which UC-06 decides is healthy silence or a broken rule.
5. **Draft the brief** with feasibility checks and work items, then route work items to [UC-19](../rule-content-engineering/19-detection-rule-generation.md).

Illustrative output (fictional actor, fictional publisher, fictional numbers):

```
Gap brief: CINDER-17 intrusion set ("Example Threat Research", published 2026-12-02)
Relevance: matches stack (internet-facing VPN appliance class, Windows servers, one IdP)
Techniques extracted: 9 (7 high confidence, 2 sent to reviewer)

| Technique  | Stage (v19 tactic)  | UC-06 tier          | Passage (abridged)                        |
|------------|---------------------|---------------------|-------------------------------------------|
| T1190      | Initial Access      | Functional          | "exploited the appliance web interface"   |
| T1505.003  | Persistence         | Degraded            | "dropped a web shell on the appliance"    |
| T1003.001  | Credential Access   | Degraded            | "read LSASS memory with a custom loader"  |
| T1047      | Execution           | Blind (noise)       | "WMI to launch payloads on remote hosts"  |
| T1685 (*)  | Defense Impairment  | Functional (unval.) | "stopped the endpoint agent service"      |

(*) v19 identifier; T1562 was merged into T1685 in the v19 re-map (see UC-36).

Gap 1: T1003.001. Existing rules key on a tool name; the report describes custom
  tooling. Work item: behavior rule on any process opening lsass with read access,
  narrow exceptions for named security tooling. Feasibility: needs process-access
  events with granted-access field from the EDR -- collected. Verdict: A.
Gap 2: T1047. One rule, closed as noise by triage for 60 days. Work item: replace
  with "WMI provider host spawning a shell or LOLBin on a server", scoped by asset
  role. Verdict: A. Route the old rule to UC-03 for retirement.
Gap 3: appliance web shell. No appliance file-integrity telemetry. Work item is a
  telemetry request, not a rule. Verdict: D (hunt on appliance logs) until then.
```

### Mode B -- per-actor (kill-chain completeness)

Trigger: an actor enters the quarterly top tier, or leadership asks "would we see them?". This is what UC-07 and UC-08 used to be.

1. **Build the actor path** deterministically from ATT&CK Group data plus the actor's extracted reports (Mode A outputs), ordered by v19 tactics. Keep both the canonical order and the actor-specific order: real intrusions skip, revisit, and run stages in parallel, and agentic operators run them non-linearly at machine tempo (Rob T. Lee, PRACTITIONER-OPINION, 2025-12-19, [SANS](https://www.sans.org/blog/ai-powered-attack-that-breaks-detection-model-december-17-hearing-revealed-about-state-cyber-defense)).
2. **Overlay UC-06 scores per stage** and per technique (tactic averages hide splits, so keep both).
3. **Model reasons about breakpoints** with a red-team framing ("where does this actor stop being seen?"), factoring compensating controls from the environment profile.
4. **Add time.** For each stage, compare expected time-to-alert (rule schedule plus lookback plus ingest lag plus triage time) with how long the actor spends there. A Strong detection that takes four hours to triage is operationally Degraded if the actor moves on in thirty minutes. CrowdStrike reports average eCrime breakout of 29 minutes, fastest 27 seconds (VENDOR-CLAIM, 2026-02-24, [CrowdStrike](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report)).
5. **Use public agentic intrusions as reference paths.** In the CyberStrikeAI AWS case, all 78 alerts were medium or low, only source-IP correlation tied them together, and the operator returned after a 14-day gap outside any fixed window (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). In the Hugging Face agent breach, Elastic mapped each stage to detections that already existed (OBSERVED as relayed by Elastic, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). The lesson for path analysis: per-stage rule presence can look complete while the chain is invisible because nothing links the stages. A path whose stages are covered only by low-severity rules with no correlation rule over them counts as a breakpoint ([correlation catalog](../../correlation-rules/correlation-rule-catalog.md)).

Illustrative output (fictional):

```
Path analysis: CINDER-17, 2026-12-15
Stage                 | Score | Tier       | Time-to-alert vs actor dwell | Breakpoint?
----------------------|-------|------------|------------------------------|-----------------
Initial Access        |  70   | Functional | 10 min vs hours              | No
Execution             |  45   | Degraded   | 10 min, but noisy            | No (risk: fatigue)
Credential Access     |  44   | Degraded   | tool-specific rules only     | Possible
Stealth               |  52   | Degraded   | --                           | No
Defense Impairment    |  61   | Functional | unvalidated (no emulation)   | Verify
Lateral Movement      |  12   | Blind      | none                         | YES -- primary
Collection            |  25   | Abandoned  | none                         | Yes
Exfiltration          |  64   | Functional | 15 min                       | No (too late)

Chain integrity: breaks at Lateral Movement. You see the arrival and the exit;
the middle is dark. The investigation will close on the first host while the
actor works elsewhere. Raising Lateral Movement from Blind to Degraded matters
more than raising Initial Access from Functional to Strong.
Cross-actor note: Lateral Movement is the breakpoint for 3 of 4 actors analyzed
this quarter -- a structural gap, not an actor-specific one.
```

Chain integrity ("where does detection break for the actors we care about") is the headline metric for leadership, not coverage percentage. It flows to [UC-22](22-detection-program-health-reporting.md). Generate an ATT&CK Navigator layer with breakpoint markers for the briefing.

### Mode C -- quarterly program backlog

Trigger: calendar quarter, plus out-of-cycle re-runs when a major annual report lands or ATT&CK ships a version. Corpus queries are cheap to re-run monthly as a leading indicator.

**Rubric** (configuration; 1-5 each): incident evidence in the last 12 months; vendor telemetry investment this year; public coverage gap; trajectory into next year. Score agentic offensive frameworks as a **tempo shift, not a new TTP**: Elastic's study of suspected agentic sessions found ordinary post-exploitation at machine cadence, peaking at 33 alerts per minute on one host (OBSERVED, 2026-12-11, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)), and framework fingerprints vanish with the next release, so behavior detections beat fingerprints (VENDOR-CLAIM, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)). The public corpus now carries an "Agentic Offensive Frameworks" rule family (OBSERVED, corpus snapshot 2026-12-30), which the coverage-gap score should reflect. The item's "what to build" points at correlation (Tier 7 in the catalog) and the [agentic offense concept](../../concepts/agentic-offense-for-detection-engineers.md), not at per-framework signatures.

**Outputs:** the ranked table; a per-item entry with six fixed parts (what, why now with observed evidence, predicted, logs to own, what to build, existing public coverage); the scoring table with a note wherever judgment overrode the sum; a watch list with the trigger that would promote each item; a corpus appendix regenerable from the API; and on re-run, the quarterly diff (rank changes, new and retired entries, predictions that came true or did not). The current ranking lives in the [worked example](../../docs/threat-priorities-2027.md); do not copy it here, where it would go stale.

### Fast lane -- exposures that cannot wait

Triggers: a KEV addition or vendor advisory that matches the asset inventory (deterministic match), an exposure-feed hit on an internet-facing asset, or public patch code or PoC for a product you run. The fast lane does not write rules itself. It produces a one-page hand-off to [UC-37](../rule-content-engineering/37-exposure-window-compensating-detection.md): affected product and assets, the post-exploitation behavior surface the advisory implies, existing rules that already cover that surface, and whether a public PoC has been verified to work. Verification matters: after one PHP disclosure, GTIG saw hundreds of non-functional LLM-generated PoCs (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)); an unverified PoC must not drive a rule. Record lead time from trigger to validated compensating detection as a program metric in UC-22.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Threat reports, advisories, vendor posts | HTML, PDF, STIX | Title, publisher, publisher class, trust tier, date, described behavior, observed incidents, forecasts |
| ATT&CK data | STIX 2.1 bundle, pinned version | Technique, tactic (v19), Detection Strategy and Analytic objects, Group-to-technique edges |
| Public corpus | Corpus API or MCP (see UC-19) | Techniques with new or changed rules, newly covered techniques, data sources, actor coverage |
| Own rule inventory | DaC repo (Elastic TOML, Sigma YAML) | Rule ID, technique/tactic/Detection Strategy mappings, data source, status, provenance |
| Alert firing evidence | `.alerts-security.alerts-*` | `kibana.alert.rule.uuid`, `kibana.alert.rule.threat.technique.id`, `@timestamp`, workflow status (all statuses) |
| Posture scores | UC-06 output | Technique confidence tier, validation status, per-stage scores |
| Environment profile | YAML | Technology stack, telemetry collected, crown-jewel asset classes, compensating controls |
| Exposure feed and inventory (fast lane) | Lookup index or JSON | CVE, product, affected assets, internet-facing flag, patch status |
| Prior outputs | This use case's previous runs | Ranks, scores, predictions, actor path results |
| Scoring rubric | YAML config | Criteria, scale, tie-break rules |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

- **Per-report:** gap brief with cited technique table, feasibility notes, and work items tagged A/BB/D.
- **Per-actor:** path report with per-stage score, time-to-alert versus dwell, breakpoint, chain integrity, cross-actor comparison, Navigator layer.
- **Quarterly:** ranked backlog, per-item entries, scoring table, watch list, corpus appendix, quarterly diff.
- **Fast lane:** UC-37 hand-off page.
- **Machine-readable:** the extraction JSON per candidate, so the next run diffs against it.

## Implementation Notes

**Mode selection is a router decision.** The quarterly ranking decides which actors get a Mode B deep dive; Mode A runs on every trusted report but only the full pipeline for reports that pass the relevance filter; the fast lane runs on triggers. A busy CTI function may see ten to twenty reports a week, so establish criteria for full extraction versus a light technique list.

**Keyword mining needs word boundaries.** A first pass counting `rust` and `nim` in rule titles matches "trust" and "minimum". Use full-token matching or the API's structured filters; label any substring count as such. The same over-match trap appears in [Where AI Fails](../../concepts/where-ai-fails.md).

**Insufficient history is an answer.** Corpus momentum endpoints return `insufficient_history` until enough snapshots exist. Report that; do not fill the gap with the model's impression of momentum.

**Keep the environment generic in anything published.** The output may name the sectors and regions its sources name. The environment being planned for has none in the published document; the overlay of which items apply, given your telemetry, is an internal artifact.

**Verdict labels carry through.** Every "what to build" idea is tagged A, BB, or D at ideation time, so the backlog item already says whether it feeds the queue or the correlation tiers ([Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md)).

**Feed outputs forward.** Work items go to UC-19 for drafting, to [UC-26](../rule-content-engineering/26-continuous-detection-validation.md) for test selection, to the correlation catalog for composites, to UC-37 for exposures, and to UC-22 for program metrics. The backlog is a router, not a terminus.

**Lock down the research agent.** It reads untrusted web content and writes to the backlog, which is two legs of Simon Willison's lethal trifecta (private data, untrusted content, external communication; PRACTITIONER-OPINION, 2025-06-16, [blog](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)). Give it no write access beyond a draft file and no access to internal data it does not need; see [Prerequisite 06](../../prerequisites/06-agent-infrastructure.md).

## Dependencies

- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- per-technique and per-stage scores; without them Mode B reduces to binary presence.
- [UC-36: ATT&CK Detection Strategy Re-mapping](../rule-content-engineering/36-attack-detection-strategy-remapping.md) -- current technique, tactic, and Detection Strategy metadata.
- [UC-19: Grounded Detection Authoring](../rule-content-engineering/19-detection-rule-generation.md) -- corpus tool layer and endpoint details; consumer of work items.
- [Validation Harness](../../concepts/validation-harness.md) -- cite-and-verify gate and the held-out evaluation set.
- [Prerequisite 04: Technology Stack](../../prerequisites/04-technology-stack.md) -- rule inventory as code.
- [Prerequisite 05: Metrics and Feedback](../../prerequisites/05-metrics-and-feedback.md) -- a planning process that consumes the ranking and reports what shipped.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Low-Medium | Corpus and coverage queries are API calls; the inventory join is a script; report preprocessing (PDF to text) is the main chore. |
| AI/ML complexity | Medium | Agentic reading with citations, two-pass discipline, ATT&CK mapping accuracy, path reasoning. Rubric and prompts matter more than the model. |
| Integration effort | Low | Outputs are documents, JSON, and backlog tickets; consumption is a planning meeting. |
| Overall | **Medium** | Cheap to run, expensive to get wrong quietly: a confident ranking built on marketing or on wrong mappings. The two-pass and observed/predicted disciplines are the controls. |

## Real-World Considerations

**Mapping accuracy is the quiet failure.** LLM-generated Sigma reaches high syntax validity but low exclusion parity (reported 95.9% versus 8.9%), and wrong ATT&CK mapping is among the common errors (OBSERVED research, 2025, [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)). Cite the passage for every mapping and spot-check a sample every run.

**Vendor reports carry selection bias in their own favor.** An endpoint vendor over-weights endpoint tradecraft; a cloud vendor over-weights cloud. Record the publisher class on every claim and check that each top item rests on more than one class.

**Autonomy is not severity.** Anthropic's September 2026 report describes the move "from assistant to orchestrator" but notes that "autonomy and severity are separate"; humans still pick targets and monetize (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). Do not let the trajectory score over-reward items because they are AI-framed. GTIG expects today's noisy frameworks to get stealthier (PREDICTED, 2026-11-16, GTIG above), so do not tune only for "AI-like" tempo.

**Gate vulnpocalypse claims.** Anton Chuvakin's working definition needs a step increase in vulnerability volume, exploit-development speed, exploitation volume, and damage -- all four (PRACTITIONER-OPINION, 2026-05, [Security Boulevard](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/)). Evidence for the first two is strong; broad damage is still mostly PREDICTED. Score accordingly, and do not credit anyone with coining the term.

**Verification burden is real.** AI lowers the cost of producing plausible artifacts; curl ended its paid bug bounty because AI-generated reports swamped triage (OBSERVED, 2026-01, [The Register](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/)). The same applies to AI-generated CTI summaries and PoCs feeding this pipeline.

**CTI source poisoning.** An attacker who can publish to or compromise a trusted source can steer detection attention or trigger detections on benign infrastructure ([Adversarial AI Considerations](../../concepts/adversarial-ai-considerations.md)). Mitigations: source-trust tiers, multi-source corroboration for items acted on, and never auto-deploy anything from this pipeline -- it produces backlog items, not deployments.

**Public corpus activity measures author attention, not attacker activity.** Hundreds of new email rules in a quarter say a well-funded email vendor publishes weekly; they do not say email matters more than hypervisors. Use corpus counts for the coverage-gap score only.

**Recency bias runs both ways.** The last big incident inflates its category; a quiet category gets under-weighted until it is the only thing that matters. The trajectory score and the watch list exist to counter this.

**Behavior and deception still win.** David Kennedy's position that defense wins with behavior and deception rather than automation (PRACTITIONER-OPINION via publisher summary, no first-person quote retrieved, 2025-11-13, [Abnormal podcast](https://abnormal.ai/resources/podcasts/ai-future-of-cyber-defense-dave-kennedy)) argues for including canary and deception ideas in "what to build" where per-technique rules are weak.

**Diminishing returns across actors.** After five to ten relevant actor profiles, technique lists converge. The first Mode B run is revealing; the tenth adds little. Track cumulative technique coverage across analyzed actors and spend new runs on actors with novel tradecraft.

**Gap reports are political.** "We are Blind to the primary lateral movement technique of a priority actor" is a strong statement. Frame outputs as detection engineering investment guidance, and track movement over time so the report shows progress, not only failure.

**The ranking will be argued with.** That is the point. Publish the scores and sources so the argument is about evidence, not taste.

## Related Use Cases

- [UC-37: Exposure-Window Compensating Detection](../rule-content-engineering/37-exposure-window-compensating-detection.md) -- receives fast-lane hand-offs.
- [UC-19: Grounded Detection Authoring](../rule-content-engineering/19-detection-rule-generation.md) -- drafts rules from work items; owns corpus endpoint detail.
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- the scores every mode overlays.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- selects tests for priorities that ship.
- [UC-22: Detection Program Maturity Assessment and Reporting](22-detection-program-health-reporting.md) -- consumes chain integrity, fast-lane lead time, and the quarterly diff.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- where AI-stack priorities land.
- [UC-33: Identity and Non-Human Identity Resolution](../ai-assisted-triage/33-identity-nhi-resolution.md) -- identity priorities depend on it.
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) -- when alerts do fire along a path, reconstructs it.

## References

- [Threat Priorities 2027](../../docs/threat-priorities-2027.md) -- the worked example of the quarterly mode
- MITRE, [ATT&CK v18 update](https://attack.mitre.org/resources/updates/updates-october-2025/) (STANDARD, 2025-10) -- Detection Strategies and Analytics
- MITRE, [ATT&CK Groups](https://attack.mitre.org/groups/), [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), [MITRE CTI STIX data](https://github.com/mitre/cti), [Attack Flow](https://center-for-threat-informed-defense.github.io/attack-flow/)
- [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) -- visibility and detection scoring against actor TTPs
- Detection Explorer, [API documentation](https://detectionexplorer.io/api/docs); Michael Haag, [Security Detections MCP](https://github.com/MHaggis/Security-Detections-MCP)
- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) (OBSERVED, 2026-03-24)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (OBSERVED and PREDICTED, 2026-11-16)
- Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026) (OBSERVED, vendor-reported)
- Elastic Security Labs, [agentic attack endpoint telemetry](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection) (2026-12-11), [CyberStrikeAI AWS intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13), [agentic offensive frameworks](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13)
- Anton Chuvakin, [Breaking the Patch Sound Barrier, part 2](https://securityboulevard.com/2026/05/breaking-the-patch-sound-barrier-part-2-so-is-the-apocalypse-coming-and-what-is-it/) (PRACTITIONER-OPINION, 2026-05)
- CTID, [SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) (OBSERVED research, 2025)
- Elastic, [DEBMM](https://www.elastic.co/security-labs/elastic-releases-debmm) (2024-09-06)

## Changelog

- 2026-12-30: Retitled from "Threat Landscape to Detection Backlog". Absorbed UC-07 (Threat-Informed Gap Prioritization), UC-08 (Kill Chain Completeness Analysis, now the per-actor mode with chain integrity and time-to-alert versus dwell), and UC-21 (Threat Intelligence Synthesis, now the per-report mode). Removed UC-21's fabricated vendor report ID and real-actor example; examples now use a fictional actor and publisher. Added the fast lane hand-off to UC-37, Maturity Placement, ATT&CK v18/v19 mapping, agentic tempo scoring, autonomy-is-not-severity and four-condition vulnpocalypse guards, and research-agent lockdown. Moved corpus endpoint detail to UC-19. Converted Sysmon-specific work orders to generic EDR telemetry with an Elastic ES|QL example. Removed sector-based relevance and regulatory examples.
