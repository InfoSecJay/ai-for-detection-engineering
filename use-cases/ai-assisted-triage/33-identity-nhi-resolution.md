# UC-33: Identity and Non-Human Identity Resolution

## Category

AI-Assisted Triage (foundation use case: every entity-centric use case, correlation rule, and triage verdict in this repository inherits its quality)

## Summary

Resolve every identity form the SIEM observes (`jsmith`, `CORP\jsmith`, `jsmith@corp.example`, an IdP user ID, a directory object ID, a cloud IAM role ARN, a Kubernetes service account, an agent registry ID, an MCP OAuth client, an LLM provider API key) to one canonical key per real-world principal, typed by class (`human`, `service`, `machine`, `workload`, `agent`, `shared`), so that correlation rules, risk scoring, the [entity behavior profile](../../concepts/entity-behavior-profile.md), and triage verdicts ([UC-11](11-llm-triage-verdicts.md)) attach to the right principal instead of to a fragment of one. Deterministic record linkage does almost all of the work. AI is applied to a bounded long tail: adjudicating the ambiguous middle band of probabilistic matches, mapping a new source's identity fields onto the canonical schema, classifying account type, normalizing vendor agent objects onto one agent schema, and explaining fragmentation to the identity team. It never merges two records on its own.

This use case owns the repository's **agent identity schema** (see Outputs). [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md) consumes it for agent-plane detections, [UC-38](38-reversibility-gated-response.md) consumes it to decide which containment actions need human approval, and [Prerequisite 06](../../prerequisites/06-agent-infrastructure.md) uses it to register the SOC's own agents.

## Maturity Placement

| Field | Value |
|---|---|
| DEBMM tier and behavior | Tier 1 -- Improving and maintaining telemetry quality (canonical keys on every identity-bearing event); also the precondition for Tier 1 "Creating a baseline" and Tier 3 "Advanced TTP coverage" through cross-domain correlation. See the [maturity model](../../maturity-model/README.md) |
| AI delegation ceiling (2027) | A2 Propose -- the LLM proposes link, no-link, or needs-human per ambiguous pair, plus class labels and schema mappings; a human or a deterministic rule approves each before it reaches the lookup. Privileged accounts and agents are never linked without a person, at any level ([maturity model, Axis 2](../../maturity-model/README.md#axis-2----ai-delegation-level-how-much-of-a-behavior-ai-performs)) |
| Promotion evidence | To keep A2 (there is no A3 for this use case): monthly audit of 100 random links with sampled precision at or above 0.98; adjudication decisions cite only fields present in both records (cite-and-verify pass rate 1.00); IAM-team override rate falling quarter over quarter as rules absorb the LLM's decisions |
| Demotion trigger | Drop to A1 (explain only, no proposed links) when sampled link precision falls below 0.95, when any privileged or agent link is found that bypassed review, or when an adjudication record shows `injection_suspected` content influencing a decision |
| Commodity check | Platforms ship entity stores with email-based auto-resolution (for example, Elastic entity store and entity resolution in 9.4) and IdPs ship identity threat detection. What remains to build: a cross-domain key stamped on endpoint, cloud, email, and AI-gateway events; NHI and agent typing; the agent identity schema; and the ambiguous-band adjudication |

## Problem Statement

Attackers log in. The 2026 reports agree on the shape even where the numbers differ: 82% of detections were malware-free (VENDOR-CLAIM, 2026-02-24, [CrowdStrike GTR 2026](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report)); identity weaknesses were material in nearly 90% of investigations and 65% of initial access was identity-driven (VENDOR-CLAIM, 2026-02, [Unit 42 GIRR 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/), 750+ engagements); Cloud Accounts (T1078.004) was the dominant valid-accounts sub-technique for a second year (VENDOR-CLAIM, 2026, [Red Canary TDR 2026](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/)); device-code phishing kits multiplied 18x to 30x and detections rose 37x by April 2026 (VENDOR-CLAIM, 2026-04, [Push Security](https://pushsecurity.com/blog/device-code-phishing)). The DBIR 2026 counter-signal, that vulnerability exploitation overtook stolen credentials as the top initial-access vector, does not change what happens next: 73% of ransomware victims had an associated infostealer or credential leak in the prior year (VENDOR-CLAIM, 2026, as summarized by [Push Security](https://pushsecurity.com/blog/verizon-dbir-2026-review)).

Meanwhile the SIEM sees one person as four or five strings, and a correlation rule joining email-domain alerts to endpoint-domain alerts on `user.name` silently emits nothing for a valid phishing-to-execution chain (the CORR-5E finding that motivated the original [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md)). Risk splits across fragments, each below threshold. A behavioral baseline built per fragment is calm four times over.

**Agentic operators make cross-identity stitching the detection.** In the CyberStrikeAI intrusion analyzed by Elastic, one attacker server used eight identities (five IAM users and three EC2 roles) across four AWS accounts over 16 days; all 78 alerts were medium or low severity, six rules each caught only part of it, and only correlation on the source IP tied the identities together. The operator returned after a 14-day gap (OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). Two of the new rules Elastic published are identity-plural by design: three or more non-role identities calling `GetCallerIdentity` from one IP or ASN in ten minutes, and one principal reading user data from more than 20 instances in ten minutes (same source). Rules like these need identity typing (role versus user) and a key that survives across accounts.

**Non-human identities make the fragment problem bigger and the consequences worse.** Published NHI-to-human ratios conflict (45:1 in one CSA paper, 144:1 elsewhere, 80:1 in vendor marketing), so do not quote one (VENDOR-CLAIM, 2026-05, [CSA NHI whitepaper](https://labs.cloudsecurityalliance.org/research/csa-whitepaper-nonhuman-identity-agentic-ai-governance-v1-cs/)). The direction is not in doubt: cloud roles, service principals, API keys, OAuth apps, and Kubernetes service accounts outnumber people, carry the worst credential hygiene ([OWASP NHI Top 10](https://owasp.org/www-project-non-human-identities-top-10/), STANDARD, 2025: long-lived secrets, human use of NHI, improper offboarding, overprivilege), and appear in telemetry under identifiers no HR system knows. Three 2026 developments raise the stakes:

- **Short-lived principals are an attacker technique.** GTIG reports actors that "burn and rotate" short-lived service accounts, and recommends hunting for them (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). A resolver that assumes principals live for months will either miss them or fragment them into hundreds of one-off keys.
- **AI API keys are production credentials.** Anthropic reports an actor attacking about 30 AI vendors in about four days through evaluation sandboxes to steal API keys, and states the lesson plainly (OBSERVED, vendor-reported, 2026-09, [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)). GTIG documents LLMjacking with single-day fraud above $100k (OBSERVED, 2026-11-16, GTIG above). An LLM provider key or an AI-gateway principal that is not in the alias set cannot be attributed, rotated, or alerted on.
- **Agents became a principal class, defined vendor-first.** Microsoft Entra Agent ID reached general availability by May 2026, Okta's Agent SSO (built on Cross App Access) reached GA on 2026-08-24, Amazon Bedrock agents are IAM-governed resources, and MCP clients authenticate as OAuth 2.1 clients with audience-bound tokens (VENDOR-CLAIM and STANDARD, see References). No neutral agent identity schema exists; NIST SP 800-63-4 (final July 2025) covers human identity only. The SOC's own triage and response agents are part of this population: "agent security is an identity problem" (Phil Venables, PRACTITIONER-OPINION, secondhand summary, 2026, [ISMG](https://www.bankinfosecurity.com/ai-tidal-wave-what-defenders-must-do-now-a-31166)), and the CISA-led joint guidance asks for least privilege, logging of agent actions, and monitoring of identity and privilege changes (STANDARD, 2026-04/05, [Cyber Centre copy](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai)).

The identity market consolidated heavily in 2026 (dated list in the [Vendor Landscape](../../references/vendor-landscape.md), item 7), and every identity provider now ships identity threat detection inside its own telemetry. None of that places a canonical key on an endpoint event, a CloudTrail record, an email gateway event, or an AI-gateway log. That is still the detection team's problem, and it is a data engineering problem with a small, well-bounded AI component.

## Prerequisites (What Your SIEM/SOAR Should Already Handle)

- **Sources of record, reachable by API.** HR or identity governance for humans (employee ID, status, manager); the directory and IdP (object IDs, SIDs, UPN, `samAccountName`, group membership, service principals and application objects); cloud IAM (users, roles, session issuers, access key IDs, service account emails, managed identities); Kubernetes service accounts; SaaS admin APIs for OAuth apps and integrations; agent registries and AI platform audit logs (IdP agent objects, cloud agent resources, LLM provider organization audit logs and key inventories, AI gateway principals, and the MCP server inventory from [UC-25](../rule-content-engineering/25-ai-agent-mcp-detection.md)).
- **The lookup index and ingest enrichment.** For example, in Elastic: `lookup-identity-resolution` created with `index.mode: lookup`, populated from the Entity Analytics integrations (Active Directory, Entra ID, Okta) by transform TF-12, and applied at ingest by an enrich processor in each data stream's `@custom` pipeline so `canonical_user_id` and `identity_class` land on events ([integration map](../../transforms/integrations.md)). Alerts copy the field from the source event, but it is not mapped on the alerts index, so rules resolve identity at query time. `LOOKUP JOIN` (GA 8.19/9.1) can join it at query time for rules that need fields not stamped at ingest. This is the [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md); this use case extends its schema. Correlation rules do not join this record directly; they join the `lookup-identity-alias` view derived from it (keyed on a computed `identity_alias`) by transform [TF-12](../../transforms/tf-12-identity-alias.md), per the [catalog conventions](../../correlation-rules/correlation-rule-catalog.md#conventions).
- **Native entity capabilities, enabled.** For example, in Elastic: the entity store and entity resolution (9.4; auto-links IdP-backed user records sharing `user.email` every five minutes; keys endpoint-observed users as `user:<name>@<host.id>@local` and excludes shared accounts such as `root` and `jenkins` from that namespace). Entity risk scoring moved from name-based to ID-based on the entity store in 9.4, and risk history was not migrated (STANDARD, Elastic docs, [entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)) -- plan the cutover so risk history is not silently reset. Other SIEMs have equivalent entity features. Use them for what they resolve; they do not stamp a cross-platform key on endpoint, cloud, email, and AI-gateway events.
- **Probabilistic record linkage tooling.** Splink (Fellegi-Sunter, trains without labels) or Zingg for batch reconciliation of sources that share no exact key. Deterministic exact-key joins first, probabilistic second, and only then the AI adjudication described below.
- **A canonical schema.** ECS `user.id`, `user.name`, `user.email`, `user.domain`, `related.user`, plus the ECS `gen_ai` fields Elastic proposed for model invocations (STANDARD / VENDOR-CLAIM, 2024-05-06, [Elastic](https://www.elastic.co/security-labs/elastic-advances-llm-security)); OCSF `user.uid`, `uid_alt`, `type_id` if OCSF sources are mapped in. The immutable identifier is the join key and the display name is never one.
- **Endpoint telemetry with user context.** The EDR must record the executing user's SID or UID (not only a display name) on process events, so endpoint activity resolves to the same key as identity and cloud activity.
- **Data quality monitors.** Resolution rate (share of identity-bearing events that received a canonical key), fragmentation rate, unknown-class rate, and lookup freshness, on a dashboard the detection and IAM teams both see.

## Where AI Adds Value

1. **Adjudicating the ambiguous band.** Probabilistic linkage returns a match probability per candidate pair. Pairs above a high threshold are linked, pairs below a low threshold are rejected, and the middle band (typically a few percent of pairs, but the ones that matter: name changes, contractors converted to employees, rehires, transliterated names) goes to an LLM with both records, the linkage features, and the environment's linkage rules. The LLM returns link, no-link, or needs-human, with cited evidence. The best public evidence for the split is the OpenSanctions Pairs benchmark (755,540 expert-labeled pairs): a production rule-based matcher reached 91.3% F1, GPT-4o 99.0%, and an open 14B model 98.2%, with different failure modes -- rules over-match, models struggle with cross-script transliteration (OBSERVED research, 2026-03, [arXiv 2603.11051](https://arxiv.org/abs/2603.11051)). The conclusion is hybrid adjudication, not replacement, and privileged accounts are never auto-linked.

2. **Schema mapping for new identity sources.** Given a new source's field list and sample records, propose which field is the stable identifier, which is the email, which is the display name, and which values indicate account type, then emit the enrich-policy mapping for review. This is the identity-specific instance of [UC-27](../rule-content-engineering/27-log-source-onboarding.md). It applies equally to AI platform audit logs and AI gateway logs, whose principal fields differ by provider.

3. **Account-type classification.** From attributes (naming convention, password policy, MFA enrollment, owner, group membership, creator principal, lifetime) and 30 days of behavior (interactive versus non-interactive logons, cadence, application breadth, source diversity), classify each principal as human, service, machine, workload, agent, or shared, with evidence and a confidence band, for the IAM team to confirm. The classification is stored as `identity_class` and consumed by the [entity behavior profile](../../concepts/entity-behavior-profile.md) (`account_type`), the correlation catalog (CORR-1H), and risk weighting. No 2026 benchmark for LLM versus statistical account classification was found; treat this as assisted labeling, not autonomous scoring.

4. **Agent identity normalization.** Map vendor-specific agent objects (an IdP agent identity with its blueprint, owner, and sponsor; a Cross App Access token grant; a cloud agent resource with its execution role; an MCP client with its OAuth client ID; an LLM provider organization key; an AI-gateway virtual key) onto one `agent` record in the schema below. The LLM proposes the mapping from registry exports and inventory output; the pipeline applies it after review. Without this, UC-25's goal-hijack and rogue-agent detections and UC-38's approval routing have no principal to attach to.

5. **Explaining fragmentation and hygiene.** Turn the reconciliation job's statistics into a narrative the identity team acts on: which sources fragment, why (a domain suffix, a naming migration, an unsynced SaaS tenant), which NHIs and agents match an OWASP NHI Top 10 failure (human use of NHI, long-lived secrets, improper offboarding, no owner), which LLM provider keys are unvaulted or unrotated, and what to fix first. The narrative cites counts the job computed.

What stays deterministic: every join on an immutable identifier, every enrichment at ingest, the linkage model, the freshness cadence, short-lived-principal lineage, and the decision to link a privileged account or an agent.

## AI Approach

**Batch reconciliation with hybrid adjudication; streaming enrichment; assisted classification.**

```
Sources of record ---> exact-key joins (object ID, SID, UPN, IdP id, ARN, SA name,
                         agent registry id, OAuth client id, provider key id)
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
                        auto-link privileged
                        or agent records)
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

The thresholds (0.95, 0.60) are starting points; set them from your own labeled sample.

**Adjudication prompt contract.** Input: the two candidate records (all fields), the linkage features and score, the environment's linkage rules (for example, "contractor accounts carry a `-c` suffix"; "UPN suffix changed from corp.example to corp.example.com in 2025"), and the privileged flag. Output: `decision` (link, no_link, needs_human), `confidence_band`, `evidence[]` citing fields from both records, `rule_applied`, and `injection_suspected` (display names and descriptions are user-editable in most directories and therefore untrusted input, the same class of risk as log-field prompt injection against SOC agents; OBSERVED in research, 2026, [NDSS WOSOC](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf), claim from abstract only). The runner validates every cited field exists.

**Classification job.** Weekly, over all principals with 30 days of telemetry. Features are computed by query (interactive logon count, non-interactive count, hour-of-day entropy, distinct applications, distinct source ASNs, MFA method count, credential age, creator principal). The LLM labels the class and explains; the IAM team confirms in bulk; the confirmed label is written to the lookup. Disagreements become new deterministic heuristics, so the LLM's share of the work shrinks over time.

**Short-lived principals: resolve by lineage, not by name.** A cloud service account or role session that lives for minutes gets a canonical record keyed to its source-of-record object, plus a `created_by` link to the principal that created it and a `lifetime_seconds` value written when it is deleted. Resolution then answers "which durable principal is responsible for this ephemeral one". The churn itself (many create/delete cycles by one creator) is a correlation input in the catalog's agentic-tempo tier, not something the resolver suppresses. This is deterministic; no LLM is involved.

**Operator stitching is not identity resolution.** Linking the eight CyberStrikeAI identities to one attacker is a correlation-time grouping on source IP, ASN, session issuer, and credential lineage. It must never be written back to the identity lookup as a merge: five IAM users owned by five different teams do not become one principal because an attacker stole all of them. Keep two structures: the canonical identity record (who owns this principal) and the operator cluster (which principals one source is driving), the latter produced by correlation rules and validated in [UC-12](12-alert-cluster-narrative-synthesis.md).

## Data Requirements

### Inputs

| Input | Format | Key Fields Used |
|---|---|---|
| HR / identity governance | API or CSV | employee ID, status, start and end dates, department, manager, worker type |
| Directory | LDAP / directory sync | `objectSid`, `objectGUID`, `samAccountName`, `userPrincipalName`, `mail`, group membership, `servicePrincipalName`, computer accounts (`$`) |
| IdP | Users API, sign-in and audit logs | user ID, login, email, status, service principals and app registrations, agent identities (blueprint, owner, sponsor), agent access policies, `actor.alternateId` |
| Cloud IAM | IAM APIs, CloudTrail and equivalents | user and role ARNs, `userIdentity.type`, `sessionIssuer.arn`, access key IDs and ages, service account emails and creation/deletion events, managed identity object IDs |
| Kubernetes | API server audit | `user.username` (`system:serviceaccount:<ns>:<name>`), TokenRequest events, projected token audiences |
| SaaS admin and OAuth | Admin APIs, audit logs | OAuth app IDs, client IDs, granted scopes, integration owners |
| Agent registries and AI platforms | IdP agent objects, cloud agent resources, LLM provider organization audit logs, AI gateway logs, MCP server inventory (UC-25) | agent ID, blueprint or definition, owner, execution role, allowed tools, API key ID or virtual key, OAuth client ID |
| Endpoint | EDR process telemetry | `user.id` (SID/UID), `user.name`, `host.id`, agent-descendant flag where available |
| Existing entity store | For example, Elastic entity store export (`entities-latest-<space>`) | resolved groups, aliases, entity ID |
| Telemetry sample for classification | SIEM query results | 30 days of logon type, cadence, application, source, MFA, credential use per principal |

> **Note:** Alert data follows the SIEM's standard alert schema with normalized source event fields. Rule files follow their format's defined schema (Elastic TOML, Sigma YAML, etc.). These are structured, documented formats -- see [data-requirements/](../../data-requirements/) for field references.

### Outputs

**The canonical identity record.** The [identity resolution pattern](../../correlation-rules/identity-resolution-pattern.md) mapping, extended for class, lineage, and confidence:

| Field | Type | Notes |
|---|---|---|
| `canonical_user_id` | keyword | HR employee ID for humans; synthetic UUID keyed to the source-of-record object for NHIs and agents. Stable for the principal's lifetime |
| `identity_class` | keyword | `human`, `service`, `machine`, `workload`, `agent`, `shared`, `unknown` |
| `aliases` | keyword[] | Every observed form: `samaccountname`, `upn`, `primary_email`, `idp_user_id`, `directory_object_id`, `aws_user_arn`, `gcp_service_account`, `k8s_service_account`, `oauth_client_id`, `ai_provider_key_id`, `ai_gateway_principal` |
| `is_active`, `is_privileged` | boolean | From HR and directory; privileged from group membership or PAM |
| `credential_type`, `credential_age_days`, `mfa_enrolled`, `last_interactive_login` | mixed | NHI hygiene fields; drive the OWASP NHI findings |
| `created_by`, `created_at`, `deleted_at`, `lifetime_seconds` | mixed | Lineage for short-lived principals; `created_by` is a `canonical_user_id` |
| `resolution_method` | keyword | `exact_id`, `email`, `upn`, `probabilistic`, `llm_adjudicated`, `manual` |
| `resolution_confidence` | float | 1.0 for exact joins; the linkage probability otherwise |
| `display_name` | text | Untrusted; for readability only |
| `last_updated` | date | Freshness for the `data_stale` flag downstream |

**The agent identity schema (owned here).** Added to the record when `identity_class: agent`. It covers third-party agents, coding agents on endpoints, business agents, and the SOC's own triage and response agents. Consumers: UC-25 (agent-plane detections), UC-38 (approval routing and the actuator's own identity), Prerequisite 06 (registry and lifecycle), and the entity behavior profile (agent metrics).

| Field | Type | Notes |
|---|---|---|
| `agent_kind` | keyword | `soc_agent`, `coding_agent`, `business_agent`, `mcp_client`, `third_party` |
| `agent_owner` | keyword | `canonical_user_id` of the accountable human; required -- an agent with no owner is an NHI hygiene finding |
| `agent_sponsor` | keyword | Approving manager or team where the registry has one |
| `agent_purpose` | text | One sentence from the registry or the owner; reviewed, not generated |
| `agent_blueprint` | keyword | Registry definition or template ID, if any |
| `agent_runtime` | keyword | Where it runs: `host.id`, service name, or SaaS tenant |
| `agent_credentials` | keyword[] | Execution role ARN, OAuth client ID, provider key ID, gateway virtual key, scoped SIEM API key ID |
| `agent_tool_allowlist` | keyword[] | Tools or MCP servers the agent may call; the basis for "agent acting outside its allow-list" rules |
| `agent_write_scope` | keyword | `read_only`, `case_write`, `response_actions`; must agree with the credential's actual privileges |
| `agent_delegation_ceiling` | keyword | `A0`-`A4` per the [maturity model](../../maturity-model/README.md); for SOC agents, the highest level approved for this agent |
| `credential_expires_at` | date | Required for SOC agents; no standing credentials without an expiry |
| `revocation_ref` | keyword | Pointer to the runbook or workflow that revokes every credential in `agent_credentials` |
| `last_access_review` | date | From the access review process |
| `otel_agent_id` | keyword | OTel `gen_ai.agent.id` when emitted. Alias only: the OTel GenAI agent span conventions are still Development status (STANDARD, [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)), so it is not a stable join key in 2027 |

Agent records follow the same rule as privileged accounts: no link, merge, or class change without a person.

**An adjudication record** (one per LLM decision, retained for audit):

```json
{
  "pair_id": "lnk-2026-12-15-004417",
  "record_a": {"source": "idp", "id": "00u4abcd1234", "login": "j.smith@corp.example", "status": "ACTIVE"},
  "record_b": {"source": "directory", "objectSid": "S-1-5-21-...-1104", "samAccountName": "jsmith", "mail": "jsmith@corp.example", "upn": "jsmith@corp.example.com"},
  "linkage": {"model": "splink", "probability": 0.81, "features": ["email_local_part_similar", "upn_suffix_migration_2025", "display_name_exact"]},
  "decision": "link",
  "confidence_band": "medium",
  "rule_applied": "UPN suffix migration corp.example to corp.example.com (2025) treats suffixes as equivalent",
  "evidence": [
    {"claim": "email local parts differ only by a dot", "fields": ["record_a.login", "record_b.mail"]},
    {"claim": "neither record is in a privileged group", "fields": ["record_b.memberOf"]}
  ],
  "injection_suspected": false,
  "routed_to_human": false
}
```

**Reports.** A fragmentation report per source (principals with more than one canonical ID, by cause); a classification report (class counts, reclassifications, disagreements); an NHI hygiene report keyed to the OWASP NHI Top 10 categories (credentials older than 365 days, NHIs used interactively, NHIs with no owner, NHIs still active after owner offboarding); and an agent and AI-credential report (agents with no owner or expiry, SOC agents whose credential privileges exceed `agent_write_scope`, LLM provider keys not in the vault or older than the rotation policy, gateway principals with no mapped owner).

## Implementation Notes

**Resolution order is a policy, write it down.** Exact immutable identifiers first (directory object ID, SID, IdP user ID, ARN, service-account name plus namespace, agent registry ID, provider key ID). Then email and UPN, treating known suffix migrations as equivalences. Then `samAccountName` plus domain. Then probabilistic linkage with display name as a feature, never as a key. Two "J Smith" accounts is the substring over-match trap in a different costume.

**Canonical key choice.** HR employee ID for humans (it survives name changes; email does not). For NHIs, a synthetic UUID bound to the source-of-record object (the ARN, the service principal object ID, the namespace-qualified service account name) so that key rotation does not create a new principal. For agents, the registry's object ID with the execution role, client ID, and provider key IDs as aliases. For an LLM provider key with no registered agent, a synthetic `service` record owned by whoever provisioned the key, until an agent record claims it.

**What the platform natives do and do not do.** For example, Elastic 9.4 auto-resolves IdP-backed users sharing `user.email` and never merges a local endpoint account with an IdP account; its docs warn that auto-resolution can false-link non-IdP entities that share an email. Other platforms link by email or admin-authored UPN rules, which is the deterministic tier above. None of these places a cross-platform key on a CloudTrail record, an email gateway event, or an AI-gateway log; the ingest enrich step does that, and it is why the lookup index exists.

**Agents as principals, concretely.** IdP agent objects carry an owner and sponsor and can distinguish autonomous from on-behalf-of agents; Cross App Access issues short-lived tokens instead of static keys; MCP's authorization specification forbids token passthrough. The detection consequences, all writable once the class, owner, and allow-list fields exist: an agent principal acting outside its allow-list; a human logging on interactively as an NHI (OWASP NHI-10); an NHI credential older than a year; an agent with no owner; an MCP server forwarding a client token unmodified upstream (a specification violation and a confused-deputy path); an LLM provider key used from a source that is not the agent's `agent_runtime` (the LLMjacking pattern GTIG describes); and a SOC agent credential used outside its scheduled workflow.

**Cross-account correlation needs the key and the type.** For example, in Elastic, the GetCallerIdentity rule above counts distinct non-role identities per source IP. With `identity_class` and `canonical_user_id` on the CloudTrail events, the rule can count distinct *owners* rather than distinct ARNs, which removes the FP where one automation account assumes several roles, and keeps the TP where several unrelated users appear from one address. The rule itself lives in the correlation catalog; this use case supplies the fields.

**Store decisions, not just results.** Keep every adjudication record. When the IAM team overrides a link, the override and its reason go back into the linkage rules. The goal is that the LLM's share of pairs falls quarter over quarter as the deterministic rules absorb what it learned.

**Measure it like a detection.** Resolution rate by source (target above 95% for identity-bearing events, the same bar [Pillar 1](../../prerequisites/01-data-foundations.md) sets for field population), fragmentation rate, unknown-class rate, sampled link precision (a monthly audit of 100 random links), and lookup freshness. A resolution rate that drops after a source upgrade is a drift event for every rule that joins on the key; [UC-27](../rule-content-engineering/27-log-source-onboarding.md) owns parser-side drift and [UC-01](../alert-analysis/01-detection-performance-analytics.md) owns rule-side silence.

**Privacy.** HR fields are the most sensitive data the SOC will hold. Keep the lookup minimal (the fields above, not salary or address), restrict read access to the enrich pipeline and the analyst role, and apply [privacy-and-data-handling.md](../../docs/privacy-and-data-handling.md) before any record reaches an external model. Adjudication can run on redacted records: the LLM needs the identifiers and the linkage features, not the person's home address.

## Dependencies

- **Prerequisite -- [Pillar 1 (Data Foundations)](../../prerequisites/01-data-foundations.md):** sources of record reachable by API; enrichment at ingest; field-population monitoring extended to `canonical_user_id`.
- **Prerequisite -- [Pillar 2 (Process Maturity)](../../prerequisites/02-process-maturity.md):** an IAM partnership with named owners for the lookup and for override decisions.
- **Prerequisite -- [Pillar 6 (Agent Infrastructure)](../../prerequisites/06-agent-infrastructure.md):** the agent registry that populates the agent identity schema for the SOC's own agents.
- [Identity Resolution Pattern](../../correlation-rules/identity-resolution-pattern.md) -- the index and pipeline this use case extends.
- [Domain-Aware Entity Framework](../../concepts/domain-aware-entity-framework.md) -- which field is "the user" per data source.
- [UC-27: Log Source Onboarding and Field Drift](../rule-content-engineering/27-log-source-onboarding.md) -- schema-mapping method reused for identity sources.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- supplies the MCP server and agent inventory; consumes the agent identity schema.

## Complexity Assessment

| Dimension | Rating | Notes |
|---|---|---|
| Data engineering | High | Six or more sources of record, a reconciliation job, a lookup index, ingest enrichment, lineage for short-lived principals, and freshness monitoring. This is most of the work. |
| AI/ML complexity | Low-Medium | Probabilistic linkage is a library; the LLM adjudication, classification, and agent-mapping prompts are bounded, cite-and-verify tasks with human review. |
| Integration effort | High | Requires the IAM team as a co-owner, HR data access, AI platform audit access, and changes to every ingest pipeline that carries identity. |
| Overall | **High** | High because it is foundational, not because the AI is hard. Every entity-centric use case in this repository inherits its quality. |

## Real-World Considerations

**Buy the identity provider's detections; build the key.** Each identity provider detects identity threats inside its own telemetry (see the [Vendor Landscape](../../references/vendor-landscape.md)). The cross-domain join that catches a phishing email, a device-code sign-in, an inbox rule, and an endpoint execution as one story runs in the SIEM on the canonical key. Treat their detections as risk contributors.

**Standards lag the market.** NIST SP 800-63-4 covers human identity only. The OWASP NHI Top 10 is the 2025 list with no confirmed 2026 refresh. CSA's agentic identity governance framework recommends an NHI registry, agent lifecycle, zero standing privilege, and rapid revocation (VENDOR-CLAIM, draft 2026-03-27, [CSA](https://labs.cloudsecurityalliance.org/research/agentic-identity-governance-framework-v1/)); a NIST concept paper on agent identity was reported but is UNVERIFIED. Expect to maintain your own agent schema through 2027 and to re-map when a standard arrives; the `otel_agent_id` alias is the hedge.

**Auto-resolution has false links.** Elastic's docs say so for non-IdP entities sharing an email; admin-authored suffix rules can link on values an attacker may influence through a self-service profile. Set attributes used for resolution from authoritative sources only, never from user-editable fields, and treat display names and descriptions as data in every prompt.

**Never auto-link privileged accounts or agents.** The blast radius of a wrong merge is that an admin's risk history disappears into a contractor's calm profile, or an agent inherits a human's baseline (and therefore a human's approval routing in UC-38). Route those to a person. The cost is minutes; the alternative is an invisible false negative.

**Do not let the attacker merge identities for you.** Operator clusters from correlation (one source driving many principals) are evidence, not identity. Writing them into the lookup would hand one stolen-credential campaign control over the risk history of every account it touched.

**Shared accounts exist and will not resolve to a person.** `root`, `jenkins`, `deploy`, the break-glass account. Class them `shared`, exclude them from human baselines, and detect on them with rules built for shared accounts (who checked out the credential, from where) rather than pretending they are people.

**Identity data goes stale in the direction that hurts.** Terminations propagate slowly; a leaver's account looks active in a daily sync for up to a day. Sync `is_active` hourly or from an identity event stream, and treat a resolution against an inactive record as a finding. Short-lived principals are the extreme case: if lineage is written by a daily batch, a principal that lived for ten minutes yesterday is unresolvable in today's alerts until the batch runs. Write lineage from the creation event stream.

**This is DEBMM Tier 1 work with Tier 3 payoff.** It is documentation, data quality, and version-controlled configuration, and it is the difference between a correlation catalog that fires and one that appears to.

## Related Use Cases

- [Entity Behavior Profile](../../concepts/entity-behavior-profile.md) -- consumes the canonical key, `identity_class`, agent fields, and freshness.
- [UC-11: AI Triage and Investigation](11-llm-triage-verdicts.md) -- verdicts attach to canonical principals; the triage agent itself is an `agent` record.
- [UC-12: Correlated Incident and Agentic Session Reconstruction](12-alert-cluster-narrative-synthesis.md) -- operator clusters across identities, kept separate from identity merges.
- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../rule-content-engineering/25-ai-agent-mcp-detection.md) -- agent identities as typed principals.
- [UC-38: Reversibility-Gated Response Recommendation](38-reversibility-gated-response.md) -- uses `identity_class`, `is_privileged`, and the agent schema to decide which containment actions need human approval.
- [UC-03: Disposition-Driven Rule Tuning](../alert-analysis/03-automated-rule-tuning-recommendations.md) -- entity cardinality is only meaningful once fragments are merged.
- [UC-06: Detection Coverage Confidence](../posture-assessment/06-mitre-attack-posture-scoring.md) -- cross-domain correlation feasibility depends on entity overlap, which depends on resolution.
- [UC-27: Log Source Onboarding and Field Drift](../rule-content-engineering/27-log-source-onboarding.md) -- schema mapping for new identity sources; a resolution-rate drop is a drift event.
- [Correlation Rule Catalog](../../correlation-rules/correlation-rule-catalog.md) -- CORR-1A, CORR-1H, CORR-2B, CORR-5B, CORR-5E, CORR-6B, and the Tier 7 multi-identity and short-lived service-account rules join on the key this use case produces.

## References

- Unit 42, [Global Incident Response Report 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) (2026-02) -- identity in nearly 90% of investigations; 65% identity-driven initial access (VENDOR-CLAIM)
- CrowdStrike, [2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report) (2026-02-24) -- 82% malware-free detections (VENDOR-CLAIM)
- Red Canary, [2026 Threat Detection Report](https://redcanary.com/blog/threat-detection/2026-threat-detection-report/) (2026) -- T1078.004 dominant (VENDOR-CLAIM)
- Push Security, [Device code phishing in 2026](https://pushsecurity.com/blog/device-code-phishing) and [DBIR 2026 review](https://pushsecurity.com/blog/verizon-dbir-2026-review) (2026) (VENDOR-CLAIM)
- Elastic Security Labs, [CyberStrikeAI AWS CloudTrail intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (2026-11-13) -- eight identities, four accounts, 16 days; identity-plural rules (OBSERVED, AI role inferred)
- Elastic Security Labs, [Agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) (2026-11-13) -- correlation across identities and accounts; token and session revocation limits (VENDOR-CLAIM)
- GTIG, [Agentic threat activity crosses a significant threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) (2026-11-16) -- burn-and-rotate service accounts, LLMjacking, agent config backdoors (OBSERVED)
- Anthropic, [Threat Intelligence Report, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026) (2026-09) -- AI API keys as production credentials; evaluation sandboxes as attack surface (OBSERVED, vendor-reported)
- Cloud Security Alliance, [NHI and agentic AI governance whitepaper](https://labs.cloudsecurityalliance.org/research/csa-whitepaper-nonhuman-identity-agentic-ai-governance-v1-cs/) (2026-05) and [Agentic identity governance framework](https://labs.cloudsecurityalliance.org/research/agentic-identity-governance-framework-v1/) (draft 2026-03-27) (VENDOR-CLAIM)
- CISA and partners, [Careful Adoption of Agentic AI Services](https://cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) (2026-04/05; Cyber Centre copy modified 2026-09-10) (STANDARD)
- Phil Venables via ISMG, [AI tidal wave: what defenders must do now](https://www.bankinfosecurity.com/ai-tidal-wave-what-defenders-must-do-now-a-31166) (2026, secondhand summary) (PRACTITIONER-OPINION)
- Microsoft, [What's new in Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id) and [What are agent identities?](https://learn.microsoft.com/en-us/entra/agent-id/what-are-agent-identities) (2026) (VENDOR-CLAIM)
- Okta, [Agent SSO general availability](https://www.okta.com/newsroom/press-releases/okta-brings-first-class-identity-to-ai-agents-with-agent-sso/) (2026-08-24) (VENDOR-CLAIM)
- Elastic, [Entity resolution](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-resolution), [Entity store](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-store), [Entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring) (9.4 docs) (STANDARD)
- Elastic Security Labs, [Your UEBA is lying to you](https://www.elastic.co/security-labs/blog/ueba-entity-record-quality-analytics) (2026-05-05) and [Entity maintainers](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security) (2026-08-24) (VENDOR-CLAIM)
- Elastic Security Labs, [Detecting Tycoon 2FA AiTM attacks](https://www.elastic.co/security-labs/threat-command/tycoon-2fa-aitm-detection-engineering) (2026-05-26) -- identity-side fingerprints and the containment workflow (VENDOR-CLAIM)
- Elastic Security Labs, [Elastic advances LLM security](https://www.elastic.co/security-labs/elastic-advances-llm-security) (2024-05-06) -- proposed ECS `gen_ai` fields (STANDARD / VENDOR-CLAIM)
- OpenTelemetry, [GenAI agent span conventions](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/) (Development status) (STANDARD)
- NDSS WOSOC 2026, [workshop paper on log-field prompt injection against SOC agents](https://www.ndss-symposium.org/wp-content/uploads/wosoc26-06.pdf) (2026; content not readable on fetch, claim from search snippet) (OBSERVED in research)
- OCSF, [User object v1.5.0](https://schema.ocsf.io/1.5.0/objects/user) -- `uid`, `uid_alt`, `type_id` (STANDARD)
- OWASP, [Non-Human Identities Top 10](https://owasp.org/www-project-non-human-identities-top-10/) (2025) (STANDARD)
- NIST, [SP 800-63-4 Digital Identity Guidelines](https://pages.nist.gov/800-63-4/) (final July 2025) -- human identity only (STANDARD)
- MCP, [Authorization specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization) (2025-06-18) -- agents as OAuth 2.1 clients; token passthrough forbidden (STANDARD)
- Splink, [documentation](https://moj-analytical-services.github.io/splink/) -- Fellegi-Sunter probabilistic linkage
- arXiv, [OpenSanctions Pairs (2603.11051)](https://arxiv.org/abs/2603.11051) (2026-03) -- rules 91.3% F1 versus GPT-4o 99.0%; complementary failure modes (OBSERVED research)
- SpecterOps, [BloodHound OpenGraph](https://bloodhound.specterops.io/opengraph/overview) -- attack-path graphs over arbitrary identity sources

## Changelog

- 2026-12-30: Added Maturity Placement (Tier 1, A2 ceiling, no A3). Took ownership of the agent identity schema (SOC agents included; owner, expiry, revocation, write scope, delegation ceiling; OTel agent ID as alias only). Added agentic-offense evidence (CyberStrikeAI cross-account identities), short-lived principal lineage, LLM provider keys and AI-gateway principals as aliases, and the rule that operator clusters are never written back as identity merges. Converted platform examples to Elastic (9.4 ID-based risk scoring caveat); removed Sentinel/Splunk/SecOps detail and the M&A and vendor paragraphs (moved to the Vendor Landscape). Labelled and dated every external claim; replaced the 80:1 ratio with the conflicting-figures caveat. Redirected links from retired UC-02, UC-04, UC-09, and UC-32.
