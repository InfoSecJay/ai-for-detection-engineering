# UC-35: Threat Landscape to Detection Backlog

## Category

Strategic

## Summary

Turn the quarterly threat landscape into a ranked, evidenced detection backlog. Deterministic tooling measures what the public detection corpus shipped and where your own coverage stands. An AI agent reads the season's threat reports, vendor telemetry announcements, authority advisories, and community output, extracts observed and predicted TTPs with citations, scores each candidate against a fixed rubric, and drafts the "logs to own" and "what to build" for each item. The output is the input to sprint planning: fifteen or so priorities a detection team can argue with, each traceable to a dated source.

The worked example is [Threat-Informed Detection Priorities: Late 2026 and 2027](../../docs/threat-priorities-2026-2027.md). This use case documents the method that produced it so it can be re-run every quarter.

## Problem Statement

Detection teams decide what to build next from a mix of the last incident, the loudest vendor, and whatever the newest CVE is. None of those is a roadmap. The information needed for a roadmap exists, but it arrives as forty long documents a quarter (M-Trends, GTR, DBIR, GIRR, TDR, vendor mid-year reports, CISA advisories, Black Hat abstracts, integration roundups) plus a stream of public detection releases from a dozen repositories, plus the team's own coverage data. Nobody reads all of it, and the person who reads most of it cannot show their work.

Three questions need answering together, and each has a different best tool:

1. **What are attackers doing, and what will they do next year?** Natural-language reports, disagreeing with each other, mixing observed incidents with forecasts. Reading and reconciling them is synthesis work.
2. **What have public detection authors already shipped for it?** A structured question with an exact answer, if you have a normalized corpus and an API.
3. **Where does our own coverage stand?** A join between our rule inventory's ATT&CK tags and the techniques in question, plus UC-06's confidence scores if they exist.

UC-07 prioritizes gaps against a scored posture for a given actor or report. UC-21 synthesizes one report into a brief. UC-19 writes rules. None of them produces the quarterly, program-level ranking that decides which of those to point at what. That is the gap this use case fills.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **A normalized public detection corpus with an API or MCP interface.** [Detection Explorer](https://detectionexplorer.io/) exposes trending techniques, data sources, newly covered techniques, source deltas, named threats, and a weekly digest over its REST API; Michael Haag's [Security Detections MCP](https://detect.michaelhaag.org/) exposes coverage, gap, and actor analysis as MCP tools. Either answers "what did public authors ship for T1566.004 this quarter" deterministically. See [UC-34](../rule-content-engineering/34-corpus-grounded-detection-engineering.md).
- **Your own rule inventory with ATT&CK tags in a queryable form.** Detection-as-code repository (Pillar 4). Without it, "our coverage" is a guess.
- **Posture scores where available.** UC-06 confidence tiers per technique turn "we have a rule" into "we have a rule that works".
- **A CTI report store.** The season's reports collected in one place with dates, so the agent reads a curated set rather than whatever a web search returns first.
- **An agreed scoring rubric.** Four criteria, 1 to 5 each, defined before the research starts: incident evidence in the last 12 months, vendor telemetry investment this year, public coverage gap, and trajectory into next year. The rubric is a configuration artifact; the research fills it in.
- **A sprint or roadmap process that consumes the output.** A ranked list nobody schedules against is a blog post.

## Where AI Adds Value

1. **Reading at scale with citations.** Forty reports and a hundred vendor posts per quarter is beyond any one engineer's reading budget. An agent with web access reads them, extracts claims, dates every claim, and marks each TTP as observed (incident cited) or predicted (forecast). The observed-versus-predicted split is the most important editorial act in the whole exercise and is the first thing humans skip when tired.

2. **Reconciling disagreement.** DBIR says vulnerability exploitation overtook credentials as the top initial access vector; Wiz says appliance exploitation fell as a share of cloud incidents. Both are true and both belong in the entry, with the scope of each stated. The agent surfaces the counter-signal instead of picking the quote that fits.

3. **Drafting the operational half.** For each priority, the agent drafts the logs to own (with the specific fields that matter), what to build (as alert, building block, or dashboard candidates), and what public content already exists, from the corpus query results. A human edits; the agent has done the assembly.

4. **Arguing the ranking.** With the rubric scores filled from evidence, the sum produces an order. The agent explains where judgment should override the sum (AD stays above web apps because payoff per rule is higher; OT sits last because most teams cannot act on it) and flags where two items should merge or split.

5. **The quarterly diff.** On re-run, the agent compares against last quarter's ranking: what rose, what fell, what is new, which predictions came true. This is the report leadership actually reads.

## AI Approach

**Agentic research with structured extraction, deterministic scoring, human-adjusted ranking.**

```
Track 1  Vendor telemetry     (what connectors and rule packs shipped this year)
Track 2  Threat landscape     (annual and mid-year reports, incident writeups)
Track 3  Authorities           (CISA/NSA advisories, MITRE releases, SANS, regulators)
Track 4  Detection community  (public corpus deltas, community posts, conference talks)
          |
          v
   Per-candidate extraction (JSON schema, one record per candidate priority)
          |
          v
   Corpus and coverage joins (deterministic: API and MCP calls, rule inventory)
          |
          v
   Rubric scoring (deterministic from extracted evidence counts and coverage numbers)
          |
          v
   Ranked draft + counter-signals + watch list  ->  human review  ->  published priorities
```

**Per-candidate extraction schema (abbreviated):**

```json
{
  "candidate": "Identity takeover via AiTM, device-code and OAuth token abuse",
  "domain": "identity_saas",
  "age": "old technique, new scale",
  "observed": [
    {"claim": "device-code phishing pages up 37.5x by 2026-04-04", "source": "https://...", "date": "2026-04"}
  ],
  "predicted": [
    {"claim": "over 90% of credential-compromise attacks will involve automated kits by end of 2026", "source": "https://...", "date": "2026-05"}
  ],
  "logs_to_own": ["entra_id_signin: authenticationProtocol, clientAppUsed, riskDetail", "m365_audit: UserLoggedIn, inbox rules"],
  "what_to_build": [
    {"idea": "device-code grant by unusual user from unusual ASN", "verdict": "BB"},
    {"idea": "device-code grant then inbox rule or MFA registration within 1h", "verdict": "A"}
  ],
  "public_coverage": {"query": "/api/v1/trending/techniques?days=180", "techniques": ["T1078.004", "T1566.002"], "summary": "primitives exist; composites and Okta/Google parity are the gap"},
  "our_coverage": {"techniques_covered": 4, "techniques_total": 6, "confidence_tiers": {"Functional": 2, "Degraded": 2}},
  "scores": {"incident_evidence": 5, "vendor_investment": 5, "coverage_gap": 3, "trajectory": 5}
}
```

**Two-pass discipline.** Pass one extracts claims with URLs and dates and nothing else. Pass two scores and drafts. Separating them keeps the agent from anchoring the evidence to a ranking it has already decided on. The [validation harness](../../concepts/validation-harness.md) cite-and-verify check applies: every claim in the published doc must trace to a fetched page.

**Deterministic pieces stay deterministic.** Corpus counts come from API calls, never from the model's memory. Coverage joins come from the rule inventory. Scores come from a rubric applied to counted evidence. The model writes prose around numbers it did not invent.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| Threat reports and vendor posts | HTML, PDF | Title, publisher, date, sector scope, observed incidents, forecasts |
| Public corpus trending | Detection Explorer API JSON | `/trending/techniques` (`technique_id`, `new`, `changed`, `sources`), `/trending/data-sources`, `/trending/newly-covered`, `/trending/source-deltas`, `/trending/threats`, `/digest` |
| Public corpus coverage | Security Detections MCP | `get_coverage_summary`, `identify_gaps`, `analyze_actor_coverage`, `list_by_mitre` |
| Own rule inventory | DaC repo (Sigma, TOML, YAML) | Technique tags, data source declarations, status, last modified |
| Posture scores (optional) | UC-06 output | Technique confidence tier |
| Prior quarter's priorities | This use case's previous output | Rank, scores, predictions |
| Scoring rubric | YAML config | Criteria, scale, tie-break rules |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, Splunk YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

**The ranked table** (excerpt from the worked example):

| # | Priority | Domain | Age | Public coverage |
|---|---|---|---|---|
| 1 | Identity takeover via AiTM, device-code and OAuth token abuse | Identity / SaaS | old technique, new scale | partial |
| 2 | AI agents, coding agents, MCP and LLM gateways as attack surface and as attacker | AI runtime | new | thin and fragmented |
| 3 | Developer and CI supply chain: package worms, GitHub Actions, IDE extensions | Dev / SaaS | old, escalating | IOC-only per campaign |

**Per-item entry** with six fixed parts: what, why now (observed), predicted, logs to own, what to build, existing public coverage. Each claim dated and linked.

**Scoring table** showing the four criteria per item and the sum, with a note wherever judgment overrode the sum.

**Watch list** of candidates that did not make the cut, with the trigger that would promote them.

**Corpus appendix** with the counts the ranking relied on, regenerable from the API.

**Quarterly diff** (on re-run): rank changes, new entries, retired entries, predictions that came true or did not.

## Implementation Notes

**Cadence.** Quarterly as a baseline, plus an out-of-cycle re-run when a major annual report lands (M-Trends in April, DBIR in May, GTR in February, the Google forecast in November) or when ATT&CK releases a version. The corpus queries are cheap to re-run monthly and make a good leading indicator between full cycles.

**Corpus queries that do the deterministic work.** With Detection Explorer, the useful calls are `GET /api/v1/trending/techniques?days=90` (which techniques public authors are writing for now), `/trending/newly-covered` (techniques that gained a first rule), `/trending/data-sources` (which telemetry vendors are investing in), `/trending/source-deltas` (which repositories are active), `/trending/threats` (named campaigns and CVEs with fresh rules), and `/digest` for a weekly narrative. With the Security Detections MCP, `identify_gaps` and `analyze_actor_coverage` answer "where is the public corpus thin" for a technique list or an actor. Both are rate-limited and cached; batch the calls.

**Keyword mining needs word boundaries.** A first pass counting `rust` and `nim` in rule titles will match "trust" and "minimum". The worked example flags this in its own appendix. Use full-token matching or the API's structured filters; substring counts are the fallback and must be labelled as such. This is the same over-match trap the [detection engineering rules](../../concepts/where-ai-fails.md) warn about in a different costume.

**Insufficient history is a real answer.** Momentum endpoints (`technique-deltas`, `momentum`) return `insufficient_history` until the corpus has enough snapshots. Report that, do not fill the gap with the model's impression of momentum.

**Keep the environment generic and the citations specific.** The report may name the sectors and regions its sources name. The environment being planned for does not have one in the published document; per this repository's conventions, the priorities are written for "a SIEM/EDR detection team" and the environment-specific overlay (which of the fifteen apply to us, given our telemetry) is a separate, internal artifact.

**Verdict labels carry through.** Every "what to build" idea is tagged A (alert), BB (building block), or D (dashboard or hunt) at ideation time, so the backlog item already says whether it feeds the correlation tiers or the queue. See [Alert Correlation Patterns](../../concepts/alert-correlation-patterns.md).

**Feed the outputs forward.** Items flow to [UC-19](../rule-content-engineering/19-detection-rule-generation.md) for drafting, to [UC-26](../rule-content-engineering/26-continuous-detection-validation.md) for test selection, to the [correlation catalog](../../correlation-rules/correlation-rule-catalog.md) for composites, and to [UC-07](../posture-assessment/07-threat-informed-gap-prioritization.md) for the per-actor deep dive. The ranking is a router, not a terminus.

## Dependencies

- **Prerequisite -- Pillar 4 (Technology Stack):** rule inventory as code with ATT&CK tags.
- **Prerequisite -- Pillar 5 (Metrics and Feedback):** a roadmap process that consumes the ranking and reports back what shipped.
- [UC-34: Corpus-Grounded Detection Engineering via MCP](../rule-content-engineering/34-corpus-grounded-detection-engineering.md) -- the corpus tools this use case queries.
- [UC-06: MITRE ATT&CK Posture Scoring](../posture-assessment/06-mitre-attack-posture-scoring.md) -- supplies "our coverage" quality, not just presence.
- [UC-21: Threat Intelligence Synthesis](21-threat-intelligence-synthesis.md) -- the per-report extraction this use case runs in bulk.
- [Validation Harness](../../concepts/validation-harness.md) -- cite-and-verify gate for every claim.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | Low-Medium | Corpus and coverage queries are API calls; the rule inventory join is a script. |
| AI/ML complexity | Medium | Agentic research with web tools, structured extraction, two-pass discipline, and cite-and-verify. Prompt quality and the rubric matter more than the model. |
| Integration effort | Low | Output is a document and a JSON file; consumption is a planning meeting. |
| Overall | **Medium** | Cheap to run, expensive to get wrong in the quiet way (a confident ranking built on marketing). The two-pass and observed/predicted disciplines are the controls. |

## Real-World Considerations

**Vendor reports have selection bias in their own favor.** An EDR vendor's report over-weights endpoint tradecraft; a cloud security vendor's report over-weights cloud. The four-track structure exists so no single publisher class dominates. Record the publisher class on every claim and check that the top five items each rest on more than one class.

**"AI dimension" is now in every headline.** SANS put an AI angle on all five of its 2026 most dangerous techniques. Some of that is substance (agentic actors finishing intrusions in minutes), some is framing. The observed/predicted split and the requirement for a cited incident keep the ranking honest.

**Recency bias runs both ways.** The last big incident inflates its category; a category with no incident this quarter (OT, hypervisors) gets under-weighted until it is suddenly the only thing that matters. The trajectory score exists to counter this, and the watch list exists so quiet categories do not vanish.

**Public corpus activity measures author attention, not attacker activity.** Five hundred new email rules in a quarter says a well-funded email security vendor publishes weekly; it does not say email is five times more important than hypervisors. Use corpus counts for the coverage-gap score only.

**The ranking will be argued with.** That is the point. Publish the scores and the sources so the argument is about evidence, not taste. Items 12 through 15 in the worked example are explicitly ordered by judgment over sum, and the document says so.

**This is the DEBMM Tier 2 "gap analysis as a deliverable" behavior**, produced on a schedule with evidence, rather than as an aside in a rule review.

## Related Use Cases

- [UC-07: Threat-Informed Gap Prioritization](../posture-assessment/07-threat-informed-gap-prioritization.md) -- per-actor or per-report prioritization against a scored posture; UC-35 decides which actors and reports to run it on.
- [UC-21: Threat Intelligence Synthesis](21-threat-intelligence-synthesis.md) -- single-report extraction; UC-35 is the bulk, scored, ranked version.
- [UC-19: Detection Rule Generation](../rule-content-engineering/19-detection-rule-generation.md) -- consumes the "what to build" items.
- [UC-26: Continuous Detection Validation](../rule-content-engineering/26-continuous-detection-validation.md) -- selects tests for the priorities that ship.
- [UC-34: Corpus-Grounded Detection Engineering via MCP](../rule-content-engineering/34-corpus-grounded-detection-engineering.md) -- the corpus tool layer.
- [UC-25: AI Agent and MCP Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- priority 2 in the worked example.
- [UC-33: Identity and Non-Human Identity Resolution](../ai-assisted-triage/33-identity-nhi-resolution.md) -- priorities 1, 6, and 11 depend on it.
- [UC-22: Detection Program Health Reporting](22-detection-program-health-reporting.md) -- the quarterly diff feeds the program report.

## References

- [Threat-Informed Detection Priorities: Late 2026 and 2027](../../docs/threat-priorities-2026-2027.md) -- the worked example, with its sources and corpus appendix
- Detection Explorer, [API documentation](https://detectionexplorer.io/api/docs) -- trending, coverage, digest, and export endpoints
- Michael Haag, [Security Detections MCP](https://github.com/MHaggis/Security-Detections-MCP) -- coverage and gap tools over MCP
- Mandiant, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026/) -- annual report anchoring the observed evidence
- Verizon, [2026 Data Breach Investigations Report](https://www.verizon.com/business/resources/reports/dbir/) -- initial access vector shares
- Red Canary, [2026 Threat Detection Report](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/) -- technique prevalence from detection telemetry
- SANS, [RSAC 2026 five most dangerous new attack techniques](https://www.sans.org/press/announcements/rsac-2026-sans-institute-top-5-most-dangerous-new-attack-techniques) -- the AI-dimension framing to read critically
- Elastic, [DEBMM](https://www.elastic.co/security-labs/elastic-releases-debmm) -- Tier 2 gap analysis as a deliverable
