# UC-33: Identity and Non-Human Identity Resolution

## Category

AI-Assisted Triage

## Summary

Resolve every identity form the SIEM observes (`jsmith`, `CORP\jsmith`, `jsmith@corp.example`, an Okta user ID, an Entra object ID, an IAM role ARN, a Kubernetes service account, an Entra Agent ID, an MCP OAuth client) to one canonical key per real-world principal, typed by class (`human`, `service`, `machine`, `workload`, `agent`, `shared`), so that correlation rules, risk scoring, entity profiles (UC-32), and triage verdicts (UC-11) attach to the right principal instead of to a fragment of one. Deterministic record linkage does almost all of the work. AI is applied to a bounded long tail: adjudicating the ambiguous middle band of probabilistic matches, mapping a new source's identity fields onto the canonical schema, classifying account type from attributes and behavior, and explaining fragmentation to the identity team. It never merges two records on its own.

This use case promotes the [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md) from a correlation-rules appendix to a first-class program component, and extends it to non-human and AI-agent identities, which in 2026 are where the identity market and the attackers both moved.

## Problem Statement

Attackers log in. The 2026 reports agree on the shape even where the numbers differ: 82% of detections were malware-free (CrowdStrike GTR 2026, vendor telemetry); identity weaknesses were material in nearly 90% of investigations and 65% of initial access was identity-driven (Unit 42 GIRR 2026, 750+ engagements); Cloud Accounts (T1078.004) is the dominant valid-accounts sub-technique for the second year (Red Canary TDR 2026); device-code phishing kits multiplied 18x to 30x and detections rose 37x by April 2026 (Push Security). The DBIR 2026 counter-signal, that vulnerability exploitation overtook stolen credentials as the top initial-access vector for the first time, does not change what happens next: 73% of ransomware victims had an associated infostealer or credential leak in the prior year.

Meanwhile the SIEM sees one person as four or five strings, and a correlation rule joining email-domain alerts to endpoint-domain alerts on `user.name` silently emits nothing for a valid phishing-to-execution chain (the CORR-5E finding that motivated the original pattern). Risk splits across fragments, each below threshold. A behavioral baseline built per fragment is calm four times over.

Non-human identities make the fragment problem bigger and the consequences worse. Palo Alto Networks' claim of an 80:1 machine-to-human identity ratio is marketing, but the direction is right: cloud roles, service principals, API keys, OAuth apps, and Kubernetes service accounts outnumber people, carry the worst credential hygiene (OWASP's NHI Top 10 is a list of exactly those failures: long-lived secrets, human use of NHI, improper offboarding, overprivilege), and appear in telemetry under identifiers no HR system knows. AI agents are the newest class. In 2026 the primitive was defined vendor-first: Microsoft Entra Agent ID reached general availability by May, Okta's Agent SSO built on Cross App Access reached GA on 2026-08-24, Amazon Bedrock agents are IAM-governed resources, and MCP clients authenticate as OAuth 2.1 clients with audience-bound tokens. No neutral schema exists; NIST SP 800-63-4, finalized July 2025, does not cover machines or agents at all.

The market answered by consolidating: Palo Alto Networks closed CyberArk (2026-02-11), Cisco bought Astrix (closed 2026-06-29, about $400M), SailPoint bought Entro (closed 2026-06-29), Cyera signed for Oasis (2026-07-28, about $1B), Snowflake for Natoma (2026-05-28), Silverfort for Fabrix (2026-04-28), and Okta for Permiso (announced 2026-07-30, about $200M, closed 2026-08-26) to extend identity threat detection beyond native identity logs. Every identity provider will ship ITDR. None of that gives the SIEM a canonical key on an endpoint event, a CloudTrail record, or an email log. That is still the detection team's problem, and it is a data engineering problem with a small, well-bounded AI component.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Sources of record, reachable by API.** HR or identity governance for humans (employee ID, status, manager); Active Directory and Entra ID (`objectSid`, `objectId`, UPN, `samAccountName`, group membership, service principals and application objects); Okta Universal Directory (user ID, agents registered through Agent SSO); cloud IAM (AWS IAM users and roles, GCP service accounts, Azure managed identities); Kubernetes service accounts; SaaS admin APIs for OAuth apps and integrations; agent registries (Entra Agent ID and Agent 365, Bedrock agents and AgentCore, Anthropic and OpenAI organization audit logs, the MCP server inventory from UC-25).
- **The lookup index and ingest enrichment.** `lookup-identity-resolution` created with `index.mode: lookup` (Elastic) or the platform equivalent, populated by a scheduled reconciliation job, and applied at ingest by an enrich processor so `canonical_user_id` lands on events and alerts. This is the [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md); this use case extends its schema.
- **Native entity capabilities, enabled.** Elastic's entity store (GA 9.4, ES|QL-based) and entity resolution (9.4; auto-links user records sharing `user.email` every five minutes; excludes shared accounts such as `root` and `jenkins` from the endpoint-observed namespace). Sentinel `IdentityInfo` and UEBA, plus Defender for Identity's custom account correlation rules (April 2026 preview) for linking accounts without shared strong identifiers. Splunk's Asset and Identity framework with an authoritative-source merge on email, and Cisco Identity Intelligence agent discovery. Google SecOps' Entity Context Graph over UDM. Use them for what they resolve; they do not stamp a cross-platform key on endpoint, cloud, and email events.
- **Probabilistic record linkage tooling.** Splink (Fellegi-Sunter, trains without labels) or Zingg for the batch reconciliation of sources that share no exact key. Deterministic exact-key joins first, probabilistic second, and only then the AI adjudication described below.
- **A canonical schema.** ECS `user.id`, `user.name`, `user.email`, `user.domain`, `related.user`; OCSF `user.uid`, `uid_alt`, `type_id` (3 = System) and the `actor` wrapper. Whichever you use, the immutable identifier is the join key and the display name is never one.
- **Data quality monitors.** Resolution rate (share of identity-bearing events that received a canonical key), fragmentation rate, unknown-class rate, and lookup freshness, on a dashboard the detection and IAM teams both see.

## Where AI Adds Value

1. **Adjudicating the ambiguous band.** Probabilistic linkage returns a match probability per candidate pair. Pairs above a high threshold are linked, pairs below a low threshold are rejected, and the middle band (typically a few percent of pairs, but the ones that matter: name changes, contractors converted to employees, rehires, transliterated names) goes to an LLM with both records, the linkage features, and the org's rules. The LLM returns link, no-link, or needs-human, with cited evidence. The best public evidence for the split is the OpenSanctions Pairs benchmark (755,540 expert-labeled pairs): a production rule-based matcher reached 91.3% F1, GPT-4o 99.0%, and an open 14B model 98.2%, with different failure modes. Rules over-match; models struggle with cross-script transliteration. The conclusion is hybrid adjudication, not replacement, and privileged accounts are never auto-linked.

2. **Schema mapping for new identity sources.** Given a new source's field list and sample records, propose which field is the stable identifier, which is the email, which is the display name, and which values indicate account type, then emit the enrich-policy mapping for review. This is the identity-specific instance of [UC-27](../rule-content-engineering/27-log-source-onboarding.md).

3. **Account-type classification.** From attributes (naming convention, password policy, MFA enrollment, owner, group membership) and 30 days of behavior (interactive versus non-interactive logons, cadence, application breadth, source diversity), classify each principal as human, service, machine, workload, agent, or shared, with evidence and a confidence band, for the IAM team to confirm. The classification is stored as `identity_class` and consumed by UC-32 (`account_type`), the correlation catalog (CORR-1H), and risk weighting. No 2026 benchmark for LLM versus statistical account classification was found; the vendor state of the art (Sentinel UEBA peer groups, Elastic watchlists) is statistical, so treat this as assisted labeling, not autonomous scoring.

4. **Agent identity normalization.** Map vendor-specific agent objects (an Entra Agent ID with its blueprint, owner, and sponsor; an Okta agent identity with Cross App Access tokens; a Bedrock agent resource with its execution role; an MCP client with its OAuth client ID; an Anthropic or OpenAI organization key) onto one `agent` entity carrying owner, purpose, and tool allow-list. The LLM proposes the mapping from registry exports; the pipeline applies it. Without this, UC-25's goal-hijack and rogue-agent detections have no principal to attach to.

5. **Explaining fragmentation and hygiene.** Turn the reconciliation job's statistics into a narrative the identity team acts on: which sources fragment, why (a domain suffix, a naming migration, an unsynced SaaS tenant), which NHIs match an OWASP NHI Top 10 failure (human use of NHI, long-lived secrets, improper offboarding), and what to fix first. The narrative cites counts the job computed.

What stays deterministic: every join on an immutable identifier, every enrichment at ingest, the linkage model, the freshness cadence, and the decision to link a privileged account.

## AI Approach

**Batch reconciliation with hybrid adjudication; streaming enrichment; assisted classification.**

```
Sources of record ---> exact-key joins (objectId, SID, UPN, IdP id, ARN, SA name)
                         |
                         v
                       probabilistic linkage (Splink / Zingg) on email, UPN prefix,
                       samAccountName + domain, display name as evidence only
                         |
            +------------+-------------+
            |            |             |
          p >= 0.95    0.60 <= p < 0.95   p < 0.60
          link         LLM adjudication   reject
                       (two-pass: extract
                        evidence, decide;
                        cite fields; never
                        auto-link privileged)
                         |
                         v
                       human review queue (privileged, agent, or low-confidence links)
                         |
                         v
                  lookup-identity-resolution (index.mode: lookup)
                         |
                         v
                  ingest enrich: canonical_user_id, identity_class on events and alerts
```

**Adjudication prompt contract.** Input: the two candidate records (all fields), the linkage features and score, the org's linkage rules (for example, "contractor accounts carry a `-c` suffix"; "UPN suffix changed from corp.example to corp.example.com in 2025"), and the privileged flag. Output: `decision` (link, no_link, needs_human), `confidence_band`, `evidence[]` citing fields from both records, `rule_applied`, and `injection_suspected` (display names and descriptions are user-editable in most directories and therefore untrusted). The runner validates every cited field exists.

**Classification job.** Weekly, over all principals with 30 days of telemetry. Features are computed by query (interactive logon count, non-interactive count, hour-of-day entropy, distinct applications, distinct source ASNs, MFA method count, credential age). The LLM labels the class and explains; the IAM team confirms in bulk; the confirmed label is written to the lookup. Disagreements are the training signal for the next iteration of the deterministic heuristics, so the LLM's share of the work shrinks over time.

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| HR / identity governance | API or CSV | employee ID, status, start and end dates, department, manager, worker type |
| Active Directory | LDAP / directory sync | `objectSid`, `objectGUID`, `samAccountName`, `userPrincipalName`, `mail`, group membership, `servicePrincipalName`, computer accounts (`$`) |
| Entra ID | Graph API, sign-in and audit logs | `id` (object ID), UPN, mail, service principals and app registrations, Agent ID objects (agent identity, blueprint, owner, sponsor), Conditional Access agent policies |
| Okta | Users API, System Log | user ID, login, email, status, agents registered via Agent SSO, `actor.alternateId`, Cross App Access token events |
| Cloud IAM | AWS IAM and CloudTrail, GCP IAM, Azure managed identities | user and role ARNs, `userIdentity.type`, `sessionIssuer.arn`, access key IDs and ages, GCP service account emails, managed identity object IDs |
| Kubernetes | API server audit | `user.username` (`system:serviceaccount:<ns>:<name>`), TokenRequest events, projected token audiences |
| SaaS admin and OAuth | Admin APIs, audit logs | OAuth app IDs, client IDs, granted scopes, integration owners |
| Agent registries | Entra Agent 365, Bedrock agents and AgentCore, Anthropic and OpenAI org audit, MCP server inventory (UC-25) | agent ID, blueprint or definition, owner, execution role, allowed tools, API key or client ID |
| Existing entity store | Elastic entity store export, Sentinel `IdentityInfo`, Splunk identity lookup, SecOps entity graph | resolved groups, aliases, `resolved_to`, peer group |
| Telemetry sample for classification | SIEM query results | 30 days of logon type, cadence, application, source, MFA, credential use per principal |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, Splunk YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for platform-specific field references.

### Outputs

**The canonical identity record.** The [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md) mapping, extended for class, agents, and confidence:

| Field | Type | Notes |
|---|---|---|
| `canonical_user_id` | keyword | HR employee ID for humans; synthetic UUID keyed to the source-of-record object for NHIs and agents. Stable for the principal's lifetime |
| `identity_class` | keyword | `human`, `service`, `machine`, `workload`, `agent`, `shared`, `unknown` |
| `aliases` | keyword[] | Every observed form: `samaccountname`, `upn`, `primary_email`, `okta_user_id`, `azure_object_id`, `aws_user_arn`, `gcp_service_account`, `k8s_service_account`, `oauth_client_id` |
| `is_active`, `is_privileged` | boolean | From HR and directory; privileged from group membership or PAM |
| `credential_type`, `credential_age_days`, `mfa_enrolled`, `last_interactive_login` | mixed | NHI hygiene fields; drive the OWASP NHI findings |
| `agent_owner`, `agent_purpose`, `agent_blueprint`, `agent_tool_allowlist` | mixed | Populated for `identity_class: agent`; consumed by UC-25 and UC-32 |
| `resolution_method` | keyword | `exact_id`, `email`, `upn`, `probabilistic`, `llm_adjudicated`, `manual` |
| `resolution_confidence` | float | 1.0 for exact joins; the linkage probability otherwise |
| `display_name` | text | Untrusted; for readability only |
| `last_updated` | date | Freshness for the `data_stale` flag downstream |

**An adjudication record** (one per LLM decision, retained for audit):

```json
{
  "pair_id": "lnk-2026-09-15-004417",
  "record_a": {"source": "okta", "id": "00u4abcd1234", "login": "j.smith@corp.example", "status": "ACTIVE"},
  "record_b": {"source": "ad", "objectSid": "S-1-5-21-...-1104", "samAccountName": "jsmith", "mail": "jsmith@corp.example", "upn": "jsmith@corp.example.com"},
  "linkage": {"model": "splink", "probability": 0.81, "features": ["email_local_part_similar", "upn_suffix_migration_2025", "display_name_exact"]},
  "decision": "link",
  "confidence_band": "medium",
  "rule_applied": "UPN suffix migration corp.example -> corp.example.com (2025) treats suffixes as equivalent",
  "evidence": [
    {"claim": "email local parts differ only by a dot", "fields": ["record_a.login", "record_b.mail"]},
    {"claim": "neither record is in a privileged group", "fields": ["record_b.memberOf"]}
  ],
  "injection_suspected": false,
  "routed_to_human": false
}
```

**Reports.** A fragmentation report per source (principals with more than one canonical ID, by cause), a classification report (class counts, reclassifications, disagreements), and an NHI hygiene report keyed to the OWASP NHI Top 10 categories (credentials older than 365 days, NHIs used interactively, NHIs with no owner, NHIs still active after owner offboarding).

## Implementation Notes

**Resolution order is a policy, write it down.** Exact immutable identifiers first (directory object ID, SID, IdP user ID, ARN, service-account name plus namespace). Then email and UPN, treating known suffix migrations as equivalences. Then `samAccountName` plus domain. Then probabilistic linkage with display name as a feature, never as a key. Two "J Smith" accounts is the substring over-match trap in a different costume.

**Canonical key choice.** HR employee ID for humans (it survives name changes; email does not). For NHIs, a synthetic UUID bound to the source-of-record object (the ARN, the service principal object ID, the namespace-qualified service account name) so that key rotation does not create a new principal. For agents, the registry's object ID (Entra agent identity ID, Okta agent ID, Bedrock agent ID) with the execution role or client ID as an alias.

**What the platform natives do and do not do.** Elastic 9.4 auto-resolves IdP-backed users sharing `user.email` and keys endpoint-observed users as `user:<name>@<host.id>@local`, which means a local account is never merged with an IdP account by the platform; the docs warn that auto-resolution can false-link non-IdP entities that share an email. Defender for Identity's custom correlation rules link by UPN prefix, suffix, or domain and are admin-authored, which is exactly the deterministic tier above. Splunk merges an enrichment identity dataset into the authoritative one on email. None of these places a cross-platform key on a CloudTrail record or a Proofpoint event; the ingest enrich step does that, and it is why the lookup index exists.

**Agents as principals, concretely.** Entra Agent ID gives an agent identity plus a blueprint, an owner and sponsor, and Conditional Access templates that distinguish autonomous agents from on-behalf-of agents; from May 2026 Copilot Studio creates one per agent automatically. Okta Agent SSO registers agents in Universal Directory and issues short-lived Cross App Access tokens instead of static API keys. Defender for Identity's non-human identity inventory added a "Used by AI agents" column for service principals in June 2026 (preview). Cisco Identity Intelligence surfaces discovered agents into Splunk ES and Duo maps them to accountable humans. The detection consequences: an agent principal acting outside its allow-list, a human logging on interactively as an NHI (OWASP NHI-10), an NHI credential older than a year, an agent with no owner, and an MCP server forwarding a client token unmodified upstream (a specification violation and a confused-deputy path) are all rules you can write once the class and owner fields exist.

**Store decisions, not just results.** Keep every adjudication record. When the IAM team overrides a link, the override and its reason go back into the linkage rules. The goal is that the LLM's share of pairs falls quarter over quarter as the deterministic rules absorb what it learned.

**Measure it like a detection.** Resolution rate by source (target above 95% for identity-bearing events, the same bar Pillar 1 sets for field population), fragmentation rate, unknown-class rate, sampled link precision (a monthly audit of 100 random links), and lookup freshness. A resolution rate that drops after a source upgrade is a detection-drift event (UC-04) for every rule that joins on the key.

**Privacy.** HR fields are the most sensitive data the SOC will hold. Keep the lookup minimal (the fields above, not salary or address), restrict read access to the enrich pipeline and the analyst role, and apply [privacy-and-data-handling.md](../../docs/privacy-and-data-handling.md) before any record reaches an external model. Adjudication can run on redacted records: the LLM needs the identifiers and the linkage features, not the person's home address.

## Dependencies

- **Prerequisite -- Pillar 1 (Data Foundations):** sources of record reachable by API; enrichment at ingest; field-population monitoring extended to `canonical_user_id`.
- **Prerequisite -- Pillar 2 (Process Maturity):** an IAM partnership with named owners for the lookup and for override decisions.
- [Identity Resolution Pattern](../../correlation-rules/identity-resolution-pattern.md) -- the index and pipeline this use case extends.
- [Domain-Aware Entity Framework](../../concepts/domain-aware-entity-framework.md) -- which field is "the user" per data source.
- [UC-27: Log Source Onboarding](../rule-content-engineering/27-log-source-onboarding.md) -- schema-mapping method reused for identity sources.
- [UC-25: AI Agent and MCP Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- supplies the MCP server inventory; consumes `identity_class: agent` and the owner and allow-list fields.
- [UC-32: Entity Behavior Profile](32-entity-behavior-profile.md) -- primary consumer of the canonical key and `identity_class`.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Six or more sources of record, a reconciliation job, a lookup index, ingest enrichment, and freshness monitoring. This is most of the work. |
| AI/ML complexity | Low-Medium | Probabilistic linkage is a library; the LLM adjudication and classification prompts are bounded, cite-and-verify tasks with human review. |
| Integration effort | High | Requires the IAM team as a co-owner, HR data access, and changes to every ingest pipeline that carries identity. |
| Overall | **High** | High because it is foundational, not because the AI is hard. Every entity-centric use case in this repository inherits its quality. |

## Real-World Considerations

**The IdP vendors are shipping detection on identity; you still need the key.** Okta with Permiso, Cisco with Astrix, SailPoint with Entro, Cyera with Oasis, Palo Alto with CyberArk, and Microsoft with Entra Agent ID and Defender for Identity will each detect identity threats inside their own telemetry. The cross-domain join that catches a phishing email, a device-code sign-in, an inbox rule, and an endpoint execution as one story runs in the SIEM, on the canonical key. Buy their detections as risk contributors; build the key.

**Standards lag the market.** NIST SP 800-63-4 (final July 2025) covers human identity only. The OWASP NHI Top 10 is the 2025 list with no confirmed 2026 refresh. No neutral schema for agent identity exists; the working definitions are Entra Agent ID and Okta Cross App Access. Expect to maintain your own agent-entity mapping for years and to re-map when a standard arrives.

**Auto-resolution has false links.** Elastic's docs say so for non-IdP entities sharing an email; MDI's correlation rules link on suffixes an attacker may be able to influence through a self-service profile. Set attributes used for resolution from authoritative sources only, never from user-editable fields, and treat display names and descriptions as data in every prompt.

**Never auto-link privileged accounts or agents.** The blast radius of a wrong merge is that an admin's risk history disappears into a contractor's calm profile, or an agent inherits a human's baseline. Route those to a person. The cost is minutes; the alternative is an invisible false negative.

**Shared accounts exist and will not resolve to a person.** `root`, `jenkins`, `deploy`, the break-glass account. Class them `shared`, exclude them from human baselines, and detect on them with rules built for shared accounts (who checked out the credential, from where) rather than pretending they are people.

**Identity data goes stale in the direction that hurts.** Terminations propagate slowly; a leaver's account looks active in a daily sync for up to a day. Sync `is_active` hourly or from an identity event stream, and treat a resolution against an inactive record as a finding.

**This is DEBMM Tier 1 work with Tier 3 payoff.** It is documentation, data quality, and version-controlled configuration, and it is the difference between a correlation catalog that fires and one that appears to.

## Related Use Cases

- [UC-32: Entity Behavior Profile for AI Triage](32-entity-behavior-profile.md) -- consumes the canonical key, `identity_class`, and freshness.
- [UC-25: AI Agent and MCP Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent identities as typed principals.
- [UC-02: Entity Cardinality Noise Analysis](../alert-analysis/02-entity-cardinality-noise-analysis.md) -- cardinality is only meaningful once fragments are merged.
- [UC-09: Cross-Domain Detection Coverage](../posture-assessment/09-cross-domain-detection-coverage.md) -- cross-domain correlation feasibility depends on entity overlap, which depends on resolution.
- [UC-27: Log Source Onboarding](../rule-content-engineering/27-log-source-onboarding.md) -- schema mapping for new identity sources.
- [UC-04: Detection Drift Monitoring](../alert-analysis/04-detection-drift-monitoring.md) -- a resolution-rate drop is a drift event for every join.
- [Correlation Rule Catalog](../../correlation-rules/correlation-rule-catalog.md) -- CORR-1A, CORR-1G, CORR-1H, CORR-2B, CORR-5B, CORR-5E, CORR-5J all join on the key this use case produces.

## References

- Unit 42, [Global Incident Response Report 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) (2026-02) -- identity in nearly 90% of investigations; 65% identity-driven initial access
- CrowdStrike, [2026 Global Threat Report findings](https://www.crowdstrike.com/en-us/blog/crowdstrike-2026-global-threat-report-findings/) -- 82% malware-free detections
- Red Canary, [2026 Threat Detection Report](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/) -- T1078.004 dominant
- Push Security, [Device code phishing in 2026](https://pushsecurity.com/blog/device-code-phishing) and [DBIR 2026 review](https://pushsecurity.com/blog/verizon-dbir-2026-review)
- Microsoft, [What's new in Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id) and [What are agent identities?](https://learn.microsoft.com/en-us/entra/agent-id/what-are-agent-identities)
- Microsoft, [What's new in Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/whats-new) -- NHI inventory, "Used by AI agents", custom account correlation rules, identity risk score
- Okta, [Agent SSO general availability](https://www.okta.com/newsroom/press-releases/okta-brings-first-class-identity-to-ai-agents-with-agent-sso/) (2026-08-24) and [Permiso acquisition](https://www.okta.com/newsroom/press-releases/okta-signs-definitive-agreement-to-acquire-permiso-security/) (2026-07-30)
- Cisco, [Intent to acquire Astrix Security](https://blogs.cisco.com/news/cisco-announces-intent-to-acquire-astrix-security) (2026-05-04); SailPoint, [Entro acquisition closed](https://www.sailpoint.com/press-releases/sailpoint-closes-entro-security-acquisition) (2026-06-29); TechCrunch, [Cyera to acquire Oasis](https://techcrunch.com/2026/07/28/cyera-agrees-to-acquire-oasis-security-for-1b-to-safeguard-proliferating-ai-agents/) (2026-07-28); Palo Alto Networks, [CyberArk acquisition completed](https://www.paloaltonetworks.com/company/press/2026/palo-alto-networks-completes-acquisition-of-cyberark-to-secure-the-ai-era) (2026-02-11)
- Elastic, [Entity resolution](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-resolution), [Entity store](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-store), and Security Labs, [Your UEBA is lying to you](https://www.elastic.co/security-labs/blog/ueba-entity-record-quality-analytics) (2026-05-05) and [Entity maintainers](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security) (2026-08-24)
- Elastic Security Labs, [Detecting Tycoon 2FA AiTM attacks across Entra ID and Google Workspace](https://www.elastic.co/security-labs/threat-command/tycoon-2fa-aitm-detection-engineering) (2026-05-26) -- identity-side fingerprints and the containment workflow
- Microsoft, [UEBA in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics) -- `IdentityInfo`, `BehaviorAnalytics`, peer groups
- Splunk, [Assets and identities framework](https://lantern.splunk.com/Security_Use_Cases/Assets_and_Identities/Using_the_Splunk_Enterprise_Security_assets_and_identities_framework) and [Cisco Identity Intelligence integration](https://lantern.splunk.com/Security_Use_Cases/Assets_and_Identities/Managing_identity_risk_with_Enterprise_Security_and_Cisco_Identity_Intelligence)
- Google, [Entity Context Graph](https://docs.cloud.google.com/chronicle/docs/event-processing/entity-graph)
- OCSF, [User object v1.5.0](https://schema.ocsf.io/1.5.0/objects/user) -- `uid`, `uid_alt`, `type_id`
- OWASP, [Non-Human Identities Top 10](https://owasp.org/www-project-non-human-identities-top-10/) (2025)
- NIST, [SP 800-63-4 Digital Identity Guidelines](https://pages.nist.gov/800-63-4/) (final July 2025) -- human identity only
- MCP, [Authorization specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization) -- agents as OAuth 2.1 clients; token passthrough forbidden
- Splink, [documentation](https://moj-analytical-services.github.io/splink/) -- Fellegi-Sunter probabilistic linkage
- arXiv, [OpenSanctions Pairs: A Large-Scale Dataset for Pairwise Entity Matching (2603.11051)](https://arxiv.org/abs/2603.11051) -- rules 91.3% F1 versus GPT-4o 99.0%; complementary failure modes
- SpecterOps, [BloodHound OpenGraph](https://bloodhound.specterops.io/opengraph/overview) -- attack-path graphs over arbitrary identity sources (9.x structured graphs)
