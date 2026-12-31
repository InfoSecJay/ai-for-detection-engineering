# Identity Resolution Pattern

A reference design for the identity lookups that power cross-domain correlation when the same principal appears under different names across data sources. It started as the fix for a CORR-5E blind spot (email and endpoint use incompatible `user.name` formats, so the join fails silently) and is now a dependency of most catalog rules: Tier 1 and Tier 3 key on the canonical principal, and [CORR-1H](tier1-entity-centric/corr_1h_service_account_anomaly_correlation.md) routes non-human and agent identities by `identity_class` instead of by name pattern.

This pattern is the implementation core of [UC-33: Identity and Non-Human Identity Resolution](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md). UC-33 owns the full record schema (including the agent identity schema and resolution confidence) and bounds the AI role to adjudicating ambiguous links and proposing account-type labels. This document specifies the minimum the correlation catalog needs.

> **Changelog: 2026-12-30** -- 2027 rebuild: agent and workload identity sources added; EDR made generic; `identity_class`, `expected_domains`, `nhi_owner` added to the required fields; `lookup-identity-alias` (one row per alias, for query-time `LOOKUP JOIN`) defined alongside the record index; alignment with the Elastic 9.4 entity store; usage table updated to surviving rules; name-pattern service-account classification removed; catalog-wide convention fixed (rules join only `lookup-identity-alias` on `identity_alias`). **Absorbed:** none.

---

## The Problem

Most environments do not normalize identity at ingest. One person, `Jane Smith`, and the automation acting on her behalf appear as:

| Source domain | Field | Example value |
|---|---|---|
| Email security (any gateway) | `user.email` / `email.to.address` | `jane.smith@corp.example` |
| Endpoint EDR (any vendor) | `user.name` (+ `user.domain`) | `CORP\jsmith` |
| Identity provider | `user.name` / `user.id` | `jsmith@corp.example` / `00u4abcd1234` |
| Cloud control plane | `user.name` / `aws.cloudtrail.user_identity.arn` | `arn:aws:iam::111122223333:user/jane.smith` |
| HR / CMDB | `user.id` / `user.full_name` | `EMP-104872` / `Jane Smith` |
| Cloud workload | assumed role session, instance role | `arn:aws:sts::111122223333:assumed-role/app-deploy/i-0abc` |
| Kubernetes | service account | `system:serviceaccount:payments:deployer` |
| IdP agent identity | agent object ID, owner, sponsor | `agent-7f3c` owned by `jsmith` |
| MCP client / AI gateway | OAuth client ID, virtual key | `mcp-client-research-01`, `vk-team-a` |

A join on `user.name` across these silently fails. The rule appears to work and emits nothing for valid chains. The 2026 incidents made the cost concrete: the CyberStrikeAI intrusion moved across 8 identities (5 IAM users, 3 EC2 roles) in 4 accounts, and source IP was the only pivot because nothing tied the identities together (OBSERVED, AI role inferred, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)); GTIG reported attackers burning and rotating cloud service accounts (OBSERVED, 2026-11-16, [Google Cloud](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).

This is a data-engineering problem first. The fix is a deterministic lookup that maps every observed identity form to a canonical principal and a type.

---

## The Indexes

Two indexes, both in lookup index mode (for example, in Elastic, `index.mode: lookup`, which `LOOKUP JOIN` requires; GA in 8.19 and 9.1):

1. **`lookup-identity-resolution`** -- one row per principal. The record of truth, schema owned by UC-33. Used by ingest enrichment and by investigation tools.
2. **`lookup-identity-alias`** -- one row per observed alias, keyed `identity_alias`, carrying the canonical ID and the fields rules need. Derived from the record index by transform [TF-12](../transforms/tf-12-identity-alias.md). This is what catalog rules join at query time:

```esql
| EVAL identity_alias = TO_LOWER(user.name)
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL principal = COALESCE(canonical_user_id, identity_alias)
```

`LOOKUP JOIN` needs an exact key match, so the alias index must contain every observed form (`CORP\jsmith`, `jsmith`, `jsmith@corp.example`, the ARN). Normalizing case at both ends (for example, `TO_LOWER(user.name)` and lowercase aliases) avoids a whole class of misses.

**Catalog convention.** Every catalog rule joins `lookup-identity-alias` on a computed `identity_alias` column (usually `user.name`; CORR-1A, CORR-5E, and CORR-7D coalesce `user.email` and recipient addresses into it) and reads `canonical_user_id`, `identity_class`, `is_privileged`, `expected_domains`, and `nhi_owner` from it. No rule joins `lookup-identity-resolution` directly; that index is the record of truth behind the alias view. Aliases are stored lowercase, so every catalog rule wraps its `identity_alias` EVAL in `TO_LOWER`. See the [catalog conventions](correlation-rule-catalog.md#conventions).

### `lookup-identity-alias` mapping

```json
{
  "settings": { "index.mode": "lookup" },
  "mappings": {
    "properties": {
      "identity_alias":    { "type": "keyword" },
      "alias_source":      { "type": "keyword" },
      "canonical_user_id": { "type": "keyword" },
      "identity_class":    { "type": "keyword" },
      "is_privileged":     { "type": "boolean" },
      "is_active":         { "type": "boolean" },
      "expected_domains":  { "type": "keyword" },
      "nhi_owner":         { "type": "keyword" },
      "resolution_confidence": { "type": "float" },
      "last_updated":      { "type": "date" }
    }
  }
}
```

### Required fields

| Field | Source | Why rules need it |
|---|---|---|
| `canonical_user_id` | Derived (HR ID for humans; registry ID for NHIs and agents) | The single key rules group on |
| `identity_class` | Identity governance, PAM, agent registry; AI-proposed labels confirmed by IAM ([UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)) | `human`, `service`, `machine`, `workload`, `agent`, `shared`, `unknown`. Routes NHIs to CORR-1H; drops `machine` from user tracks |
| `is_privileged` | Directory groups, PAM, cloud IAM policy analysis | Severity scaling (CORR-2D, 3A); scope for CORR-3E |
| `expected_domains` | Owner attestation or 30 days of observed behavior | Pipe-delimited, for example `|cloud|identity|`. CORR-1H fires when an NHI appears outside them |
| `nhi_owner` | Agent registry, IdP sponsor field, service-account owner | Who to page; who approves containment in [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) |
| `is_active` | HR and identity lifecycle | Terminated and decommissioned identities |
| `resolution_confidence` | 1.0 for exact joins; linkage probability otherwise | Rules may require >= 0.9 before merging across domains |

`canonical_user_id` must be stable for the principal's lifetime. Email is a poor key (it changes on name change). For agents, use the registry or IdP agent object ID, not the display name.

**No name-pattern classification.** The 2026 catalog excluded accounts matching `svc-*`, `sa-*`, `bot-*` and similar. That both missed NHIs with ordinary names and handed attackers a naming convention to hide behind. `identity_class` comes from the record, not the name; `unknown` is a data-quality finding to fix, not a reason to exclude.

---

## Population

On Elastic this is integrations plus one transform, not a custom ETL job: the Entity Analytics integrations (Active Directory, Entra ID, Okta) deliver one document per user and device, a `@custom` ingest pipeline normalizes each into the fields below, and [TF-12](../transforms/tf-12-identity-alias.md) writes both lookups. Principals no directory holds (cloud roles, Kubernetes service accounts, agents, MCP clients) are loaded from Git into `identity-extra`, which TF-12 also reads. The data streams and fields are in the [integration map](../transforms/integrations.md). On another platform it is an ETL responsibility with the same sources:

1. **Record of truth for humans**: HR or identity governance (canonical ID, status, manager).
2. **Directory and IdP**: sAMAccountName, UPN, object IDs, groups, service principals, app registrations, IdP agent identities with owner and sponsor (for example, Entra Agent ID or an IdP agent SSO feature; see UC-33 references).
3. **Cloud IAM**: users, roles, instance and workload roles, role-session naming conventions, cross-account trust.
4. **Kubernetes and workload identity**: service accounts per namespace, workload identity bindings to cloud roles.
5. **Agent registries and AI platforms**: MCP server inventory and OAuth client IDs, AI-gateway virtual keys, LLM provider organization keys, the SOC's own agents ([prerequisites/06-agent-infrastructure.md](../prerequisites/06-agent-infrastructure.md)).
6. **Reconciliation** (TF-12 on Elastic): deterministic joins (email to UPN to sAMAccountName; role to owner), then writes the record index with every alias in a multivalued `aliases` field. Transform [TF-12](../transforms/tf-12-identity-alias.md) derives the alias index from it, so the two cannot drift. Ambiguous links go to the UC-33 adjudication queue; they are not guessed into the alias index.

Cadence: hourly for status, class, privilege, and group changes; daily for descriptive fields; event-driven where an identity event stream exists. Short-lived identities (minutes) will not be in an hourly table; CORR-7E handles churn of short-lived service accounts from raw events, see the [catalog](correlation-rule-catalog.md).

---

## Relationship to Native Entity Stores

For example, Elastic 9.4 ships an entity store and entity resolution that auto-link IdP-backed users sharing `user.email`, and moves entity risk scoring to ID-based keys on the entity store without migrating risk history (STANDARD, Elastic docs, 9.4 era, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring); details in [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md)). Use the native store for what it resolves. It does not stamp a cross-platform key on cloud control-plane, email, or AI-gateway events, and it does not type agents and workloads; the lookups above do. Where both exist, seed `lookup-identity-resolution` from the entity store export and keep `canonical_user_id` equal to the entity ID where possible, so CORR-3A and native risk scores refer to the same principal.

---

## Usage in Correlation Rules

Two ways to apply the key; use both.

- **Ingest enrichment** (preferred for hot paths): an enrich processor stamps `canonical_user_id` and `identity_class` on events and therefore on alerts.
- **Query-time `LOOKUP JOIN`** on `lookup-identity-alias` (shown above): works on alerts written before enrichment existed and for fields not stamped at ingest.

| Rule | Join or field used | Why |
|---|---|---|
| [CORR-1A](tier1-entity-centric/corr_1a_multi_domain_alert_correlation_by_user.md) | canonical principal; `identity_class` routing | Cross-domain activity despite naming mismatches; email-only alerts included |
| [CORR-1H](tier1-entity-centric/corr_1h_service_account_anomaly_correlation.md) | `identity_class`, `expected_domains`, `nhi_owner` | NHI and agent activity outside expected domains |
| [CORR-2B](tier2-kill-chain-behavioral/corr_2b_identity_to_endpoint_escalation_chain.md) | canonical principal | IdP uses UPN, endpoint uses sAMAccountName |
| [CORR-2D](tier2-kill-chain-behavioral/corr_2d_privilege_escalation_chain.md) | canonical principal; `is_privileged` | Privilege state from the record, not the name |
| [CORR-2I](tier2-kill-chain-behavioral/corr_2i_cloud_persistence_chain.md) | canonical principal across accounts | Roles and users in several accounts resolve to one owner |
| [CORR-3A](tier3-risk-accumulation/corr_3a_24_hour_entity_risk_score.md), [3B](tier3-risk-accumulation/corr_3b_7_day_entity_risk_accumulation.md), [3C](tier3-risk-accumulation/corr_3c_risk_velocity_spike.md) | canonical principal; `identity_class` | Risk accumulates across all forms; machine accounts move to the host track |
| [CORR-3E](tier3-risk-accumulation/corr_3e_critical_asset_risk_threshold.md) | canonical principal; `is_privileged` | Privileged NHIs in scope without a name list |
| [CORR-5E](tier5-domain-specific/corr_5e_email_phishing_to_endpoint_execution.md) | canonical principal | The original motivating join: email address to endpoint account |
| Tier 7 and Tier 8 rules (see the [catalog](correlation-rule-catalog.md)) | canonical principal; `identity_class = agent` | Multi-identity sources, churn, and agent ancestry |

---

## Deployment Sequence

1. **Build the lookups.** Populate from HR, directory, IdP, cloud IAM, workload, and agent sources; validate coverage (target: 98% of recently active humans and 90% of recently active NHIs have a record with `identity_class` not `unknown`).
2. **Enrich and join alongside.** Add ingest enrichment and the query-time join to a copy of each rule; run in parallel without changing production rules. Track the resolution hit rate.
3. **Switch rules one tier at a time.** Expect Tier 1, 2, and 5 cross-domain rules to fire more often, because previously silent false negatives surface; expect user-track noise to drop as machine accounts move to the host track.

Keep the original `user.name` on alerts for display and for tools that depend on it.

---

## Failure Modes

| Failure | Symptom | Mitigation |
|---|---|---|
| HR or registry data stale | Terminated user or decommissioned agent still active | Reconcile within 24 hours; alert on `last_updated` older than 7 days |
| Shared mailbox or shared account | Several humans behind one alias | `identity_class = shared`; correlate on session context, not the alias |
| NHI classified as human | User-track rules flood with automation | Fix `identity_class` from PAM or registry data; do not add name exclusions |
| Short-lived identity not yet in the table | Alerts carry unresolved aliases | Expected for minutes-lived identities; covered by CORR-7E from raw events |
| Agent without an owner | `nhi_owner` null; no one to page or approve containment | Treat ownerless agents as a finding; UC-33 and Prerequisite 06 own the registry |
| False link across domains | Two principals merged; wrong risk and wrong containment target | Require `resolution_confidence` >= 0.9 for cross-domain merges; send the ambiguous band to adjudication |
| Unresolved rate high | Joins fail silently again | Track unresolved-alias rate per source; alert when above 2% sustained |

---

## Validation

1. **Coverage**: record and class coverage targets above are met.
2. **Hit rate**: 95% of recent user-bearing alerts resolve to a canonical principal through enrichment or the alias join.
3. **Round trip**: for 20 sampled principals (including at least 5 NHIs and 2 agents), generate test alerts in email, endpoint, identity, and cloud domains and confirm CORR-1A, CORR-1H, and CORR-5E group them correctly.
4. **Termination and revocation**: after a known termination or agent decommission, `is_active = false` propagates within the committed SLA.
5. **Privilege**: `is_privileged = true` principals reach CORR-3E and receive the CORR-3A multiplier.

Record results in the detection-engineering runbook before switching rules to the canonical key.

---

## Why This Is in Scope for the Catalog

Identity resolution is an IAM problem, but the catalog cannot ignore it when it directly causes silent false negatives in CORR-1A, CORR-2B, CORR-3A, CORR-5E, and others, and when agents now act under identities that no name convention describes. The minimum specification above is the artifact a detection-engineering team should ask its identity team for. If the identity team cannot deliver it, the cross-domain rules in this catalog will under-perform; say so at architecture review, not after deployment.
