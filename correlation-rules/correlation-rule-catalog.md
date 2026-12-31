# Correlation Rule Catalog (2027)

> **Status: unvalidated design.** Every ES|QL query in this catalog is a design that has not been executed against a live stack. Parse and test each one against your own alert index before production, and treat every threshold as a hypothesis until it is re-baselined on your data. Thresholds for machine-speed windows have no tuned public baseline yet (PRACTITIONER-OPINION, research gap noted 2026-12-30).

## Purpose

This catalog holds 40 deterministic correlation rules for Elastic Security, the reference SIEM in this repo. Each rule queries the security alerts index (`.alerts-security.alerts-*`) or, for a small set of base detections, raw events, and turns many individually weak alerts into one entity-scoped signal. Design principles live in [Alert Correlation Patterns](../concepts/alert-correlation-patterns.md); this file is the index, the conventions every rule follows, the lookup inventory, and the build order.

**These rules are not AI.** Correlating alerts by a shared entity inside a window is a query problem. AI sits on top: [UC-12](../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md) narrates and reconstructs a correlated cluster, [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) triages it, and [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) takes the cluster as the unit of response. One honest amendment for 2027: vendors now ship model calls inside rule logic (for example, Elastic prebuilt rules built on ES|QL `COMPLETION`, such as "LLM-Based Attack Chain Triage by Host"; OBSERVED, public rule corpus snapshot 2026-12-30, per the security-detections index). That is a gated Tier 3 pattern defined in [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md): deterministic prefilter, model on the residual only, logged verdict, eval set, cost cap. No rule in this catalog calls a model.

**Why 2027 needed a rebuild.** The late-2026 agentic intrusions were piles of low and medium alerts that only correlation exposed. In the CyberStrikeAI intrusion one server used 8 identities across 4 cloud accounts over 16 days, all 78 alerts were medium or low, only source-IP correlation tied them together, and the operator returned after a 14-day gap (OBSERVED, AI role inferred, 2026-11-13, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). Elastic counted more than 15,000 behavior alerts from 4 suspected agentic sessions, peaking around 33 alerts per minute (OBSERVED, 2026-12-11, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection)). Three things follow: correlation must read alerts a triage agent already closed, windows must be both faster (tempo) and longer (returns), and the agent plane itself needs correlation.

**Platform floor.** Elastic 9.x. `LOOKUP JOIN` and lookup index mode are GA from 8.19/9.1 (tech preview 8.18) ([Elastic](https://www.elastic.co/blog/esql-lookup-join-elasticsearch)). The catalog uses single-field joins only. Anything newer -- multi-field joins, `INLINE STATS`, `CHANGE_POINT`, `FORK`, `COMPLETION`, FROM subqueries -- is not required by any rule; where a rule mentions one as an option, verify against release notes.

**Placement on the maturity model.** Catalog tiers map to DEBMM tiers as set in the [2027 maturity model](../maturity-model/README.md): Tier 1 entity-centric and Tier 3 risk accumulation at DEBMM Tier 1; Tier 2 kill-chain and Tier 5 domain-specific at DEBMM Tier 2; Tier 4 meta-correlation, Tier 6 novelty, Tier 7 agentic tempo, and Tier 8 agent plane at DEBMM Tier 3. CORR-3B's 30-day return path is a Tier 3 behavior inside a Tier 1 rule.

---

## Catalog Structure

```
correlation-rules/
  correlation-rule-catalog.md        this file: index, conventions, lookups, build order
  cross-rule-deduplication.md        how overlapping fires become clusters (and how to grade them)
  identity-resolution-pattern.md     the identity alias lookup every identity-keyed rule joins
  tier1-entity-centric/              5 rules  (1A, 1B, 1C, 1F, 1H)
  tier2-kill-chain-behavioral/       9 rules  (2A-2I)
  tier3-risk-accumulation/           4 rules  (3A, 3B, 3C, 3E)
  tier4-meta-correlation/            2 rules  (4A, 4B)
  tier5-domain-specific/             4 rules  (5B, 5E, 5K, 5O)
  tier6-novelty-anomaly/             5 rules  (6A, 6B, 6D, 6E, 6I)
  tier7-agentic-tempo/               6 rules  (7A-7F)
  tier8-agent-plane/                 5 rules  (8A-8E)
```

Rule IDs are never reused. Each rule file keeps the same sections: Metadata, Query, Strategy, Severity Logic, Notes, Data Requirements, Dependencies, Validation, and (for most) Elastic Comparison and Changelog. Families (F1-F8) group rules by the question they answer and cut across the folder tiers.

| Family | Question | Rules |
|---|---|---|
| F1 Entity correlation | Is this entity active across several domains? | 1A, 1B, 1C, 1F |
| F2 Identity and NHI | Is an identity, human or not, being abused? | 1H, 2B, 5B, 6D |
| F3 Chains | Is an entity moving through attack stages? | 2A, 2C-2I, 5E, 5K, 5O |
| F4 Risk accumulation | Has risk built up over hours or weeks? | 3A, 3B, 3C, 3E |
| F5 Novelty | Is this new for this entity or environment? | 6A, 6B, 6E, 6I |
| F6 Campaign | Are several entities part of one operation? | 4A, 4B |
| F7 Agentic operator tempo | Is activity running at machine tempo or returning after a gap? | 7A-7F |
| F8 Agent plane | Did a risky outcome happen under an AI agent, its config, or its credentials? | 8A-8E |

---

## Rule Index

Window is the main lookback; variants are listed in each file. DEBMM is the tier the rule is placed at.

### Tier 1: Entity-Centric Correlation (5 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-1A](tier1-entity-centric/corr_1a_multi_domain_alert_correlation_by_user.md) | Multi-Domain Alert Correlation by User | A human principal alerting in 2+ domains; email-only alerts resolve through the recipient alias | canonical principal | 4h | 1 |
| [CORR-1B](tier1-entity-centric/corr_1b_multi_domain_alert_correlation_by_host.md) | Multi-Domain Alert Correlation by Host | A host alerting in 2+ domains, with domain-pair boosters (endpoint plus network, DNS, NDR, firewall) | `host.name` or IP-resolved host | 4h | 1 |
| [CORR-1C](tier1-entity-centric/corr_1c_multi_domain_alert_correlation_by_source_ip.md) | Multi-Domain Alert Correlation by Source IP | An external source in 2+ domains, or touching 3+ identities or 2+ cloud accounts | external `source.ip` (+ ASN) | 4h | 1 |
| [CORR-1F](tier1-entity-centric/corr_1f_multi_domain_alert_correlation_by_cloud_resource.md) | Multi-Domain Alert Correlation by Cloud Resource | A VM, pod, or Kubernetes service account alerting in 2+ domains or across accounts | workload key | 4h | 1 |
| [CORR-1H](tier1-entity-centric/corr_1h_service_account_anomaly_correlation.md) | Non-Human Identity and Agent Correlation | A service, workload, machine, or agent identity alerting outside its expected domains | canonical principal, `identity_class` | 4h | 1 |

### Tier 2: Kill Chain and Behavioral Correlation (9 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-2A](tier2-kill-chain-behavioral/corr_2a_kill_chain_progression_by_host.md) | Kill Chain Progression by Host | Alerts spanning early, mid, and late stages by tactic ID; variants for 4+ tactics in 24h and 3+ endpoint techniques in 2h | `host.name` | 4h (24h, 2h variants) | 2 |
| [CORR-2B](tier2-kill-chain-behavioral/corr_2b_identity_to_endpoint_escalation_chain.md) | Identity-to-Endpoint Escalation Chain | Identity-stage alert (sign-in, MFA, token replay, VPN) followed by endpoint or lateral-movement alerts | canonical principal | 4h | 2 |
| [CORR-2C](tier2-kill-chain-behavioral/corr_2c_lateral_movement_spread.md) | Lateral Movement Spread | One principal alerting on 3+ hosts; 7-day low-and-slow variant | canonical principal | 4h (7d variant) | 2 |
| [CORR-2D](tier2-kill-chain-behavioral/corr_2d_privilege_escalation_chain.md) | Privilege Escalation Chain | An elevation-technique alert after earlier activity, optionally followed by techniques that need elevation | canonical principal | 4h | 2 |
| [CORR-2E](tier2-kill-chain-behavioral/corr_2e_data_staging_and_exfiltration_sequence.md) | Data Staging and Exfiltration Sequence | 2 of 3 data-theft stages (collection, staging, exfiltration) by technique ID | `host.name` | 6h | 2 |
| [CORR-2F](tier2-kill-chain-behavioral/corr_2f_initial_access_to_execution_pipeline.md) | Initial Access to Execution Pipeline | Initial access followed by execution, with exposure and KEV context | `host.name` | 2h | 2 |
| [CORR-2G](tier2-kill-chain-behavioral/corr_2g_credential_access_escalation.md) | Credential Access Escalation | 2+ distinct credential-access technique classes on one host | `host.name` | 4h | 2 |
| [CORR-2H](tier2-kill-chain-behavioral/corr_2h_defense_evasion_cluster.md) | Defense Impairment and Stealth Cluster | 3+ evasion classes, or defense impairment plus any stealth technique (v19-safe) | `host.name` | 1h | 2 |
| [CORR-2I](tier2-kill-chain-behavioral/corr_2i_cloud_persistence_chain.md) | Cloud Control-Plane Attack Chain | 2+ control-plane stages: access, discovery, IAM change, secrets and remote execution, persistence, storage | canonical principal, `cloud.account.id` | 6h | 2 |

### Tier 3: Risk Accumulation (4 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-3A](tier3-risk-accumulation/corr_3a_24_hour_entity_risk_score.md) | 24-Hour Entity Risk Score | Rolling severity-weighted risk with criticality and privilege; low-severity cluster path | principal (A), host (B) | 24h | 1 |
| [CORR-3B](tier3-risk-accumulation/corr_3b_7_day_entity_risk_accumulation.md) | Multi-Day Entity Risk Accumulation (7 to 30 Days) | Sustained 7-day risk, slow 30-day risk, and a dormant-return path | principal (A), host (B) | 30d | 1 (30-day path: 3) |
| [CORR-3C](tier3-risk-accumulation/corr_3c_risk_velocity_spike.md) | Risk Velocity and Volume Anomaly | Current 4h risk or alert count far above the entity's own baseline | principal (A), host (B) | 4h vs baseline | 1 |
| [CORR-3E](tier3-risk-accumulation/corr_3e_critical_asset_risk_threshold.md) | Critical Asset Risk Threshold | Lower thresholds for Tier 0 hosts, AI gateways, MCP servers, and critical identities | principal (A), host (B) | 24h | 1 |

### Tier 4: Meta-Correlation (2 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-4A](tier4-meta-correlation/corr_4a_campaign_detection.md) | Campaign Detection | One typed indicator (hash, destination, external source, DNS, URL) across 3+ entities or 2+ tenants | typed `shared_ioc` | 24h | 3 |
| [CORR-4B](tier4-meta-correlation/corr_4b_coordinated_activity_detection.md) | Coordinated Activity Detection | 3+ entities on 3+ hosts hitting the same tactic in one bucket; 1-minute swarm variant | tactic ID + time bucket | 1h | 3 |

### Tier 5: Domain-Specific Correlation (4 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-5B](tier5-domain-specific/corr_5b_identity_brute_force_to_success.md) | Credential Attack to Session | Spraying, MFA fatigue, AiTM, device-code or cookie theft followed by a session for that identity | canonical principal | 4h | 2 |
| [CORR-5E](tier5-domain-specific/corr_5e_email_phishing_to_endpoint_execution.md) | Email Phishing to Endpoint Execution | Email alert followed by endpoint execution (including paste-and-run) or an AI-assistant action for the same person | canonical principal | 4h | 2 |
| [CORR-5K](tier5-domain-specific/corr_5k_container_escape_chain.md) | Container and Kubernetes Workload Compromise Chain | Pod execution, then credential harvesting, then expansion or escape | cluster/namespace | 4h | 2 |
| [CORR-5O](tier5-domain-specific/corr_5o_web_server_attack_chain.md) | Internet-Facing Asset Exploit-to-Post-Exploit Chain | Post-exploit behavior on an internet-facing asset, with or without a preceding exploit or scan | asset key | 24h | 2 |

### Tier 6: Novelty and Anomaly Detection (5 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-6A](tier6-novelty-anomaly/corr_6a_first_time_rule_trigger_for_entity.md) | First-Time Rule Trigger or Domain for Entity | An established entity hitting a rule or a domain it has never hit, risk-weighted | typed entity | 24h (90d history) | 3 |
| [CORR-6B](tier6-novelty-anomaly/corr_6b_new_source_country_alert_cluster.md) | New Source Country Alert Cluster | Alerts from a country outside the identity's baseline, egress ASNs removed; multi-country booster | canonical principal | 24h | 3 |
| [CORR-6D](tier6-novelty-anomaly/corr_6d_dormant_account_activation.md) | Dormant Account and Credential Activation | Alerts involving an account or long-lived key inactive for 90+ days | principal or credential ID | 24h | 3 |
| [CORR-6E](tier6-novelty-anomaly/corr_6e_new_process_host_combination.md) | New Process-Host Combination | Alerting process never seen on that host by identity (name plus signer) or hash | `host.name` | 24h (30d+ baseline) | 3 |
| [CORR-6I](tier6-novelty-anomaly/corr_6i_rare_tactic_combination.md) | Rare Tactic Combination | A tactic-ID set no entity-day produced in 60 days | sorted tactic set | 62d | 3 |

### Tier 7: Agentic Operator Tempo (6 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-7A](tier7-agentic-tempo/corr_7a_host_alert_burst.md) | Host Alert Burst | Many distinct rules on one host within minutes; 1-minute schedule | `host.name` | 15m | 3 |
| [CORR-7B](tier7-agentic-tempo/corr_7b_intent_marker_recurrence.md) | Intent Marker Recurrence Across Alerts | Numbered intent IDs and echo banners recurring across 3+ rules on a host (fingerprint with a review date) | `host.name`, intent ID | 60m | 3 |
| [CORR-7C](tier7-agentic-tempo/corr_7c_cloud_api_burst_by_principal.md) | Cloud API Burst and Bulk Read by Principal | Base detection: bulk user-data reads or sub-minute bursts of distinct read APIs by one principal | cloud principal | 10m | 3 |
| [CORR-7D](tier7-agentic-tempo/corr_7d_multi_identity_single_source.md) | Multiple Identities From a Single Source | Base detection: 3+ identities checking caller identity or signing in from one IP or ASN | `source.ip` / ASN | 10m | 3 |
| [CORR-7E](tier7-agentic-tempo/corr_7e_short_lived_service_account_churn.md) | Short-Lived Service Account Churn | Base detection: repeated create-and-delete of service accounts, users, or keys (burn and rotate) | creator principal | 7d | 3 |
| [CORR-7F](tier7-agentic-tempo/corr_7f_dormant_source_return.md) | Dormant Source Return (Adaptive Window) | A previously alerted source returning after a gap longer than its own earlier activity | `source.ip` (identity variant) | 30d | 3 |

### Tier 8: Agent Plane (5 rules)

| ID | Rule | Purpose | Key entity | Window | DEBMM |
|---|---|---|---|---|---|
| [CORR-8A](tier8-agent-plane/corr_8a_risky_outcome_under_agent_ancestry.md) | Risky Outcome Under AI-Agent Ancestry | Credential, persistence, tunnel, C2, or exfil outcomes under an agent process tree; never auto-close on a trusted parent | `host.name`, `user.name` | 1h | 3 |
| [CORR-8B](tier8-agent-plane/corr_8b_agent_config_change_then_execution.md) | Agent Configuration Change Followed by Execution or Egress | Unsanctioned write to agent config, hooks, MCP lists, or skills, then agent-descendant execution or egress | `host.id`, `user.name` | 2h (7d variant) | 3 |
| [CORR-8C](tier8-agent-plane/corr_8c_ai_cli_permission_bypass_secret_access.md) | AI CLI Permission Bypass With Secret Access | Base detection: AI CLI with a permission-bypass flag from a non-interactive parent, then secret reads or staging | `host.id`, `user.name` | 15m | 3 |
| [CORR-8D](tier8-agent-plane/corr_8d_ai_credential_theft_to_model_abuse.md) | AI Credential Theft to Anomalous Model Usage | Layer 1 usage anomaly; Layer 2 joins it to an earlier AI-credential exposure (LLMjacking) | credential owner | 1h / 72h | 3 |
| [CORR-8E](tier8-agent-plane/corr_8e_agent_tool_call_rate_deviation.md) | Agent Tool-Call Rate Deviation With Corroboration | Layer 1 MCP or agent tool-call deviation; Layer 2 fires only with an independent corroborating alert | MCP server and user; host or user | 1h / 2h | 3 |

---

## Conventions

Three writers built this catalog with three conventions. These are the harmonized decisions; every rule file, [cross-rule-deduplication.md](cross-rule-deduplication.md), [identity-resolution-pattern.md](identity-resolution-pattern.md), and the snippets in the [reference architecture](../maturity-model/reference-architecture.md) follow them.

### 1. Input: every alert, every status

Correlation rules read all alerts in the window regardless of `kibana.alert.workflow_status`. No rule filters to `open`. Closed alerts contribute at half weight (`status_factor` 0.5); building block alerts at 0.3 (`bbr_factor`). Reason: once a triage agent ([UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md)) or a platform alert-filtering workflow closes low-severity alerts, an open-only filter starves correlation of exactly the alerts that exposed the 2026 agentic intrusions.

```esql
severity_weight = CASE(
    kibana.alert.severity == "critical", 25,
    kibana.alert.severity == "high", 15,
    kibana.alert.severity == "medium", 8,
    kibana.alert.severity == "low", 3, 1),
bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
status_factor = CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0),
alert_risk = severity_weight * bbr_factor * status_factor
```

Severity is read from `kibana.alert.severity`. The legacy `signal.rule.severity` alias is not used.

### 2. Excluding correlation output from correlation input

**Decision: a rule tag, tested multivalue-safely.** Every correlation rule carries the tag `Rule Type: Correlation`; every alert-reading rule drops alerts from rules carrying it:

```esql
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
```

Why not `kibana.alert.rule.tags == "Rule Type: Correlation"`: tags are multivalued, and ES|QL comparisons on a multivalued field return null (with a warning), so the row is silently dropped or kept depending on how the predicate is written. `MV_CONCAT` collapses the tag list into one string; wrapping it in pipes and matching `|<tag>|` gives a full-token test that cannot match a longer tag containing the same words. Why not a `lookup-correlation-rules` index keyed on rule ID: it works, but it is a second artifact to keep in sync and it fails open the same way when a rule is missing from it. The tag travels with the rule file, is visible in review ([UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md)), and a CI check can assert that every file in `tier*/` whose query reads `.alerts-security.alerts-*` carries it. If you enable vendor higher-order rules that also read the alerts index, add their tag to the same `WHERE` after checking what tag they actually carry.

Base detections that read raw events (CORR-7C, 7D, 7E, 8B Variant A, 8C, and the Layer 1 rules of 8D and 8E) are deliberately **not** tagged: their alerts are inputs to correlation.

### 3. Alerts closed by a triage agent

**Decision: the `ai-triage` workflow tag.** The triage agent's closure workflow must add `ai-triage` to `kibana.alert.workflow_tags` on every alert it closes; the policy layer that executes closures enforces this, not the prompt ([Prerequisite 06](../prerequisites/06-agent-infrastructure.md)). Every alert-reading rule emits:

```esql
is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0)
// STATS: Esql.closed_count = SUM(is_closed), Esql.ai_closed_count = SUM(is_ai_closed)
```

Why not a `lookup-soc-agents` join on `kibana.alert.workflow_user`: that field holds whoever last changed the status, its population and format vary by version and by whether the agent acts through an API key, and it needs a second lookup. A workflow tag is explicit, survives reassignment, and reuses the same multivalue-safe test. The same mechanism marks validation runs: `emulation-run` (used by CORR-7A to label, not drop, emulation alerts; see [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)). A high `Esql.ai_closed_count` on a correlation fire is itself evidence for agent oversight in [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md).

### 4. Identity lookup

**Decision: `lookup-identity-alias`, keyed `identity_alias`.** Rules compute `identity_alias` (usually `user.name`; CORR-1A, 5E, and 7D coalesce `user.email` and recipient addresses into it), join, and group on `COALESCE(canonical_user_id, identity_alias)`. Fields read: `canonical_user_id`, `identity_class` (`human`, `service`, `machine`, `workload`, `agent`, `shared`, `unknown`), `is_privileged`, `expected_domains`, `nhi_owner`. `lookup-identity-resolution` is the one-row-per-principal record of truth behind it; no rule joins it directly. Non-human identities are routed by `identity_class`, never excluded by name pattern (`svc-*`, `*$`). Full specification: [identity-resolution-pattern.md](identity-resolution-pattern.md), owned by [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md). Aliases are stored lowercase ([TF-12](../transforms/tf-12-identity-alias.md) builds them from the Entity Analytics integrations), so every rule wraps its `identity_alias` EVAL in `TO_LOWER`. An unresolved principal therefore falls back to the lowercase logged name, which is the same key the alert transforms ([TF-01](../transforms/tf-01-entity-alert-daily.md), [TF-06](../transforms/tf-06-risk-baselines.md)) write.

### 5. Detection domains

**Decision: `lookup-domain-map` keyed `event.dataset`, output `domain_category`, fallback `"unmapped"`.** No rule contains a CASE block naming EDR or other products; domain membership is data, tuned in one place (generic EDR by construction). Value set:

| `domain_category` | Covers (examples, not requirements) |
|---|---|
| `endpoint` | EDR process, file, network, and behavior alerts; host audit logs |
| `identity` | IdP, directory, SSO, MFA |
| `cloud` | Cloud control plane audit (for example, CloudTrail), Kubernetes audit |
| `saas` | SaaS application audit |
| `email` | Email security gateways |
| `web` | WAF and web-attack sources |
| `network_fw` | Firewalls |
| `network_ndr` | NDR and IDS sensors |
| `dns` | DNS query logs |
| `proxy` | Web proxies and secure web gateways |
| `remote_access` | VPN and remote-access gateways |
| `ai_platform` | AI provider audit and invocation logs, AI gateways, MCP gateways, coding-agent hook logs |
| `unmapped` | Fallback when the dataset has no row |

Unmapped datasets collapse into one `unmapped` value so they cannot inflate `domain_count` (falling back to `event.module` counted two endpoint integrations as two domains). Track the share of `unmapped` alerts as a data-quality metric ([UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)).

### 6. ATT&CK matching

**Decision: IDs only, pipe-delimited full tokens.** No rule matches `kibana.alert.rule.name` or tactic display names. Technique, sub-technique, and tactic IDs are collapsed separately and tested with the same pipe-wrapped pattern as tags:

```esql
| EVAL tactics = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.tactic.id, "|"), ""), "|"),
       techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
       subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|")
| EVAL is_cred = CASE(tactics LIKE "*|TA0006|*", 1, 0),
       is_lsass = CASE(subtechniques LIKE "*|T1003.001|*", 1, 0)
```

Parent techniques match on `technique.id`, sub-techniques on `subtechnique.id`, so `|T1003|` never needs a wildcard suffix. Pipes (not commas) because one delimiter serves tags and IDs and pipes do not occur in either. Tactic logic is v19-safe: ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) (STANDARD, 2026-04-28, [MITRE](https://attack.mitre.org/resources/updates/updates-april-2026/)); rules that count tactics must be re-baselined after re-tagging ([UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md)).

### 7. Output contract

Every alert-reading correlation query emits:

| Field | Meaning |
|---|---|
| `entity_type`, `entity_value` | The typed key the fire is about (`user`, `host`, `source_ip`, `ioc`, `k8s_namespace`, ...) |
| `Esql.rule_ids` | Contributing rule IDs |
| `Esql.technique_ids` | Contributing technique IDs |
| `Esql.alert_ids` | Contributing alert UUIDs, capped with `MV_SLICE(..., 0, 49)` |
| `Esql.first_seen`, `Esql.last_seen` | Span of contributing alerts |
| `Esql.closed_count`, `Esql.ai_closed_count` | Closed contributors, and those closed by the triage agent |
| `Esql.correlation_severity`, `Esql.description` | Where the rule computes them |

Base detections over raw events emit at least `entity_type`, `entity_value`, `Esql.first_seen`, `Esql.last_seen`. Abbreviated variant snippets ("prelude as above") inherit the main query's prelude. Dedup, AI consumers, and false-merge grading depend on this contract; see [cross-rule-deduplication.md](cross-rule-deduplication.md). Confirm that ES|QL output columns persist on the alert document in your version; if not, copy them into a mapped field.

### 8. Metadata lines

Every rule file's Metadata carries: Rule ID; Tier (catalog tier, family, DEBMM tier linked to the maturity model); Status (`unvalidated design -- test before production`); Author; Description; Join Key(s); Lookback; Schedule; **Latency SLO** (event to correlation alert, equal to the schedule interval for the main variant, so tempo rules on a 1-2 minute schedule target under 2 minutes); Priority; Rule tags; **Alert suppression** (per entity, so a 10-minute schedule over a 4-hour window does not re-fire one entity 24 times; verify ES|QL rule suppression support in your version); Integration; Language; Absorbed; Changelog. Tier 4-6 files also carry a Maturity line describing the AI layer.

### 9. IP-to-host resolution

**Decision: `lookup-ip-host`, keyed `host_ip` (type ip), returning `resolved_host`.** Used by CORR-1B for network alerts that carry only an internal IP and by CORR-5O for network alerts that name the target by `destination.ip`. Refresh at least hourly, and prefer lease history over current leases for older alerts.

---

## Lookup Indexes

All lookups use lookup index mode (for example, in Elastic, `index.mode: lookup`) and single-field keys. Every allowlist-style row needs an owner and a review or expiry date.

| Lookup | Key | Fields | Used by | Need |
|---|---|---|---|---|
| `lookup-domain-map` | `event.dataset` | `domain_category` (value set above) | 1A, 1B, 1C, 1F, 1H, 2A, 2B, 2I, 3A, 3B, 3C, 3E, 4A, 4B, 5B, 5E, 5K, 5O, 6A, 6D, 6E, 8B, 8C | Required |
| `lookup-identity-alias` | `identity_alias` | `canonical_user_id`, `identity_class`, `is_privileged`, `is_active`, `expected_domains` (pipe-delimited), `nhi_owner`, `resolution_confidence`, `alias_source`, `last_updated` | 1A, 1H, 2B, 2C, 2D, 2I, 3A, 3B, 3C, 3E, 5B, 5E, 6B, 6D, 7C, 7D, 7E | Required for identity rules; fail-open without it |
| `lookup-critical-assets` | `entity_name` | `asset.criticality` (`critical`, `high`, else standard), `asset.environment` | Joined by 1A, 1B, 1F, 2A, 2E, 2G, 3A, 3E, 6A, 6E; referenced for tuning by 3B, 7A, 8A, 8C | Required for 3E; optional elsewhere |
| `lookup-ip-host` | `host_ip` (ip) | `resolved_host` | 1B, 5O | Required for network pairs |
| `lookup-ip-exclusions` | `source.ip` | `exclusion_reason`, `owner`, `expires` | 1C, 7D, 7F | Recommended |
| `lookup-exposure` | `entity_name` | `exposure.internet_facing` (boolean), `exposure.open_kev_count` (integer), `exposure.cves`; shared with [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) | 2F (optional), 5O (required) | See rule |
| `lookup-ioc-context` | typed `shared_ioc` (`sha256:`, `dst:`, `src:`, `dns:`, `url:`) | `ioc.allowlisted`, `ioc.intel_label`, `ioc.expires`, owner, review date | 4A | Required |
| `lookup-risk-scores` | `entity_value` | `baseline_avg_4h_risk`, `baseline_avg_4h_count`, `baseline_stddev_4h_count`, `baseline_days`, `last_updated` | 3C (fed by a 3A-style job or native risk scores) | Required |
| `lookup-entity-history` | `history_key` (`rule|<type>:<value>|<rule_id>`, `domain|...`, `entity|...`) | `history.first_seen` | 6A; optional materialized variant of 7F | Required for 6A |
| `lookup-geo-baselines` | `geo_key` (`<canonical_user_id>|<ISO country>`) | `geo.first_seen` | 6B | Required |
| `lookup-egress-asn` | `source.as.number` | `egress.kind` (`vpn`, `gateway`, `cloud`, `vdi`) | 6B | Required |
| `lookup-dormant-accounts` | `account_key` (canonical identity) | `last_activity_date`, `is_active`, `identity_class` | 6D | Required |
| `lookup-dormant-credentials` | `credential_id` | `credential.last_used`, `credential.identity_class`, `credential.owner` | 6D | Required for the key path |
| `lookup-process-baselines` | `baseline_key` (`proc|<host>|<name>|<signer>`, `hash|<host>|<sha256>`, `host|<host>`) | `baseline.first_seen` | 6E | Required |
| `lookup-agent-config-writers` | `process.name` | `sanctioned_writer`, owner, expiry | 8B | Required |
| `lookup-ai-credentials` | `credential_id` | `credential_owner_id`, `canonical_user_id`, storage location, rotation date | 8D | Required |
| `lookup-marker-exceptions` | path prefix | owner, expiry | 7B | Optional |

**Who fills each lookup.** ES|QL cannot write an index, so every lookup above is either computed by an Elastic transform or loaded from a reviewed file. Computed: `lookup-identity-alias` ([TF-12](../transforms/tf-12-identity-alias.md)), `lookup-risk-scores` ([TF-06](../transforms/tf-06-risk-baselines.md)), `lookup-entity-history` ([TF-07](../transforms/tf-07-entity-history.md)), `lookup-geo-baselines` ([TF-08](../transforms/tf-08-geo-baselines.md)), `lookup-process-baselines` ([TF-09](../transforms/tf-09-process-baselines.md)), `lookup-dormant-accounts` and `lookup-dormant-credentials` ([TF-10](../transforms/tf-10-dormancy.md)), `lookup-ip-host` ([TF-13](../transforms/tf-13-ip-host.md)), `lookup-exposure` ([TF-14](../transforms/tf-14-exposure.md)). `lookup-critical-assets` comes from the ServiceNow CMDB through [TF-19](../transforms/tf-19-asset-inventory.md). Managed from files in Git: `lookup-domain-map`, `lookup-ip-exclusions`, `lookup-egress-asn`, `lookup-ioc-context`, `lookup-agent-config-writers`, `lookup-ai-credentials`, `lookup-marker-exceptions`. The full list, run modes, and nightly job are in [transforms/](../transforms/README.md); the Elastic integration and data stream behind each input is in the [integration map](../transforms/integrations.md).

**Host key form.** `lookup-critical-assets` and the host rows of `lookup-risk-scores` are keyed on the short lowercase host name. The host rules join `host.name` as logged, so either lowercase `host.name` at ingest (a `lowercase` processor in each data stream's `@custom` pipeline, the recommended fix because it also repairs grouping) or wrap the host key in `TO_LOWER` in the rule. A host that never matches is treated as standard criticality, so check coverage with the query in [TF-19](../transforms/tf-19-asset-inventory.md) before trusting CORR-3E.

Retired from the 2026 catalog: `lookup-service-accounts` (replaced by `identity_class`), `lookup-peer-baselines` (moved with CORR-3D to the [entity behavior profile](../concepts/entity-behavior-profile.md)), `lookup-business-hours` (CORR-6C retired), `lookup-rule-baselines` (rule-health analytics moved to UC-01), `lookup-network-baselines` (CORR-6F retired), and the never-adopted `lookup-correlation-rules` and `lookup-soc-agents` (replaced by conventions 2 and 3).

---

## Consolidation: Where the 2026 Rules Went

The 2026 catalog had 55 rules. 29 survive, 11 are new (Tiers 7 and 8), and 26 were merged or retired. Their files are deleted and their IDs are never reused; each survivor's `Absorbed` line names what it took in.

| Old ID | Old title | Went to | Reason |
|---|---|---|---|
| CORR-1D | Multi-Domain Alert Correlation by Destination IP | [CORR-4A](tier4-meta-correlation/corr_4a_campaign_detection.md) (`dst:` indicator) | A destination shared by many hosts is a campaign signal; standalone it was a CDN and SaaS noise generator |
| CORR-1E | Multi-Domain Alert Correlation by Process Hash | [CORR-4A](tier4-meta-correlation/corr_4a_campaign_detection.md) (`sha256:` indicator, down-weighted) | Hashes decay as agents rebuild payloads; kept as one indicator type |
| CORR-1G | Multi-Domain Alert Correlation by Email Address | [CORR-1A](tier1-entity-centric/corr_1a_multi_domain_alert_correlation_by_user.md) | An email address is an identity alias; after canonical resolution it is the same person |
| CORR-2J | Network Beaconing with Endpoint Activity | [CORR-1B](tier1-entity-centric/corr_1b_multi_domain_alert_correlation_by_host.md) (domain-pair booster) | Network plus endpoint on one host is 1B with a pair condition |
| CORR-3D | Peer Group Risk Deviation | [Entity behavior profile](../concepts/entity-behavior-profile.md) | Peer baselines need HR data and belong in the profile precompute, not a rule |
| CORR-4C | Repeated Low-Severity Cluster | [CORR-3A](tier3-risk-accumulation/corr_3a_24_hour_entity_risk_score.md) | Low-severity building block accumulation is 3A's low-severity path |
| CORR-4D | Alert Surge by Rule | [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) | Rule firing-rate anomaly is detection health, not threat correlation |
| CORR-4E | Silent Rule Reactivation | [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) | Rule drift telemetry |
| CORR-4F | Cross-Tenant Correlation | [CORR-4A](tier4-meta-correlation/corr_4a_campaign_detection.md) (tenant dimension) | Tenant is a field on the campaign rule |
| CORR-4G | TTP Diversity Score | [CORR-2A](tier2-kill-chain-behavioral/corr_2a_kill_chain_progression_by_host.md) Variant B | 4+ tactics in 24h is 2A with a longer window |
| CORR-5A | Endpoint Multi-Technique Attack | [CORR-2A](tier2-kill-chain-behavioral/corr_2a_kill_chain_progression_by_host.md) Variant C | 3+ endpoint techniques in 2h duplicated 2A and 1B |
| CORR-5C | Cloud IAM Abuse Chain | [CORR-2I](tier2-kill-chain-behavioral/corr_2i_cloud_persistence_chain.md) (`iam` stage) | One control-plane chain |
| CORR-5D | Network Scan-to-Exploit Sequence | [CORR-5O](tier5-domain-specific/corr_5o_web_server_attack_chain.md) (optional scan stage) | Scanning is constant; the value is the exploit-to-post-exploit pivot on the asset |
| CORR-5F | DNS Tunneling with Endpoint Beacon | [CORR-1B](tier1-entity-centric/corr_1b_multi_domain_alert_correlation_by_host.md) (domain-pair booster) | DNS plus endpoint on one host |
| CORR-5G | Proxy Policy Violation Cluster | Retired | Low-priority noise generator with no 2027 threat driver |
| CORR-5H | VPN Anomaly Chain | [CORR-2B](tier2-kill-chain-behavioral/corr_2b_identity_to_endpoint_escalation_chain.md) (VPN identity stage) | Identity-to-network chain |
| CORR-5I | Cloud Storage Exfiltration | [CORR-2I](tier2-kill-chain-behavioral/corr_2i_cloud_persistence_chain.md) (`storage` stage) | One control-plane chain |
| CORR-5J | SaaS Impossible Travel | [CORR-6B](tier6-novelty-anomaly/corr_6b_new_source_country_alert_cluster.md) (multi-country booster) | Standalone impossible travel ships natively in IdPs and prebuilt rules and is noisy under VPN egress; the corroborated version lives in 6B |
| CORR-5L | Insider Threat Risk Composite | Retired | Built from off-hours and policy signals, low precision, needs an HR and legal process this repo does not define; at most a hunt note |
| CORR-5M | NDR Alert with Endpoint Corroboration | [CORR-1B](tier1-entity-centric/corr_1b_multi_domain_alert_correlation_by_host.md) (domain-pair booster) | NDR plus endpoint on one host |
| CORR-5N | Firewall Deny Surge with Internal Alert | [CORR-1B](tier1-entity-centric/corr_1b_multi_domain_alert_correlation_by_host.md) (domain-pair booster) | Firewall plus endpoint with a volume booster |
| CORR-6C | Off-Hours Activity Correlation | Retired | Noise in distributed workforces; meaningless against agents that run continuously |
| CORR-6F | Unusual Port Usage Cluster | Retired | Modern C2 rides 443 and SaaS; no 2027 driver |
| CORR-6G | Alert Pattern Shift Detection | [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md) | Rule behavior change is detection health |
| CORR-6H | First-Time Cross-Domain Link | [CORR-6A](tier6-novelty-anomaly/corr_6a_first_time_rule_trigger_for_entity.md) (domain novelty) | First-time domain for an entity is a 6A key shape |
| CORR-6J | Anomalous Alert Volume by Entity | [CORR-3C](tier3-risk-accumulation/corr_3c_risk_velocity_spike.md) (z-score path) | Same question as 3C |

Rewritten in place (ID and file name kept, title changed): CORR-1H (Non-Human Identity and Agent Correlation), CORR-2D (substring over-match removed), CORR-2H (Defense Impairment and Stealth Cluster, v19), CORR-2I (Cloud Control-Plane Attack Chain), CORR-5B (Credential Attack to Session), CORR-5K (Kubernetes workload chain), CORR-5O (Internet-Facing Asset Exploit-to-Post-Exploit Chain).

---

## Cross-Cutting Fixes Applied to Every Survivor

| # | Fix | Why |
|---|---|---|
| C1 | No `workflow_status == "open"` filter; closed alerts at half weight; `Esql.closed_count` and `Esql.ai_closed_count` emitted | The 2026 catalog had about 100 open-only filters; AI triage would have starved correlation |
| C2 | Correlation output excluded by the `Rule Type: Correlation` tag (Convention 2) | No 2026 rule excluded its own output; a CORR-1A alert carries `user.name` and was re-counted by the next run |
| C3 | Technique and tactic IDs replace about 223 `rule.name LIKE` clauses | Substring over-match (`*admin*`, `*root*`, `*rar *`) and brittleness to vendor renames |
| C4 | Tactic logic keyed to IDs, v19-safe | 2A, 2H, 4G, and 6I counted tactics by display name; 2H would have gone silent after re-tagging |
| C5 | `lookup-domain-map` replaces a vendor CASE block copied into 35 files | Generic EDR, one tuning point |
| C6 | `identity_class` routing replaces name-pattern exclusions | Burn-and-rotate service accounts and agent identities were the target, not noise (OBSERVED, 2026-11-16, [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)) |
| C7 | `kibana.alert.severity` replaces `signal.rule.severity` | Legacy alias |
| C8 | Platform floor raised to Elastic 9.x; lookup mode dated correctly | The 2026 "8.x+" and "lookup mode 8.11+" claims were wrong |
| C9 | Every feature newer than 9.1 marked "verify against release notes" | Repo and research disagreed on several GA versions |
| C10 | Per-entity alert suppression on every rule | Zero 2026 files configured it |
| C11 | Output contract (Convention 7) | Dedup, UC-12, and false-merge grading need stable fields and alert IDs |
| C12 | Latency SLO per rule | One vendor-cited customer waited about 15 minutes for SIEM alerts against an attack every 8 seconds (VENDOR-CLAIM, 2026-12-07, [The Hacker News](https://thehackernews.com/2026/12/the-detection-gap-ai-driven-attackers.html)) |
| C13 | High-fidelity correlations may drive pre-authorized containment; low and medium feed accumulation | Policy in [UC-38](../use-cases/ai-assisted-triage/38-reversibility-gated-response.md) and the [reference architecture](../maturity-model/reference-architecture.md) |

---

## Agent Plane Alert Tags (Contract With UC-25)

Tier 8 correlations consume alerts by tag, so the base rules in [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) must emit these exact tags (in `kibana.alert.rule.tags`). The tag is the interface; the base rule logic is UC-25's.

| Tag | Emitted by | Consumed by | Meaning |
|---|---|---|---|
| `Agent Plane: Ancestry` | UC-25 building block (for example, in Elastic, the prebuilt "GenAI or MCP Server Child Process Execution" building block, or an equivalent EDR ancestry walk) that also sets `labels.agent_descendant: true` | CORR-8A (excluded as context, never as an outcome) | Process whose ancestry contains an AI coding agent or MCP server |
| `Agent Plane: Config Change` | UC-25 base rule | CORR-8B Variant B | Unsanctioned write to agent settings, hooks, MCP lists, skills, or commands |
| `Agent Plane: Agent Execution` | UC-25 base rule | CORR-8B Variant B | Risky agent-descendant download, interpreter, or egress |
| `Agent Plane: Credential Exposure` | UC-25 base rules (for example, GenAI process reading credential files, leaked key in a prompt) | CORR-8D Layer 2 | AI provider key or agent credential exposed or stolen |
| `Agent Plane: Usage Anomaly` | CORR-8D Layer 1, or provider billing and cost-anomaly alerts ingested as alerts | CORR-8D Layer 2 | Model usage from a new origin or far above baseline |
| `Agent Plane: Tool-Call Deviation` | CORR-8E Layer 1 | CORR-8E Layer 2 | MCP or agent tool-call count or diversity far above its own baseline |

Workflow tags used across the catalog: `ai-triage` (Convention 3) and `emulation-run` (validation runs; labelled, never dropped).

---

## Build Order

Each step assumes the previous one; the order follows the [roadmap](../maturity-model/roadmap.md) and the DEBMM placement above.

| Step | DEBMM | Build | Rules | Exit evidence |
|---|---|---|---|---|
| 0. Foundations | 0-1 | Building block rules for low-fidelity signals; `lookup-domain-map` populated with the unmapped share tracked; `lookup-identity-alias` from [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md); `lookup-critical-assets`; the triage agent writes `ai-triage`; CI asserts the `Rule Type: Correlation` tag | -- | Unmapped share and unresolved-alias rate under target; tag check green |
| 1. Entity and risk | 1 | Entity correlation and risk accumulation | 1A, 1B, 1C, 1H, 3A, 3E, then 1F, 3B (7-day path), 3C | Two weeks of re-baselined thresholds; suppression configured; dedup Layer 1 running |
| 2. Chains | 2 | Known chains, prioritizing exploitation, credential access, identity, and cloud control plane | 2F, 2G, 2I, 5O, 2B, 5B, then 2A, 2C, 2D, 2E, 2H, 5E, 5K | Each rule has a passing positive test ([UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md)); documented FP reduction |
| 3. Tempo and agent plane | 3 | Machine-speed and AI-agent correlation, shadow mode first | 7A, 7D, 7F, 3B (30-day path), 8A, then 7B, 7C, 7E, 8B, 8C, 8D, 8E | Correlation golden set with an agentic session and a long-gap return; latency SLOs measured |
| 4. Campaign and novelty | 3 | Multi-entity and baseline-driven rules | 4A, 4B, 6A, 6D, then 6B, 6E, 6I | History and baseline lookups populated for 30+ days; false-merge rate reported |

**Minimum viable set (8 rules)** for a team starting in 2027: 1A, 1B, 3A, 2F, 2G, 5O, 7A, 8A. It covers the cross-domain view, accumulation, the top initial-access vector (exploitation was the most common initial access vector at 32% in Mandiant's 2025 data; OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)), the credential-access cluster agentic operators run, machine tempo, and the agent plane.

**Performance.** Stagger schedules inside each interval. The 30-day scans (3B, 7F) and the 62-day scan (6I) are the expensive queries; each file states its cost budget. Tempo rules (1-2 minute schedules over 10-15 minute windows) are cheap per run but frequent; keep their prelude filters tight.

---

## What Elastic Ships Natively vs What This Catalog Adds

| Capability | Native in Elastic (verify per version) | This catalog adds |
|---|---|---|
| Entity alert clustering | Prebuilt higher-order rules such as "Alerts From Multiple Integrations by User Name" and "Multiple Alerts Involving a User" | Domain diversity via one domain map, canonical identity, NHI routing, closed-alert handling |
| Risk accumulation | Entity risk scoring, 0-100 from alerts, asset criticality, and privileged-user status; 9.4 moves to ID-based keys on the entity store without migrating history (STANDARD, Elastic docs, 9.4 era, [Elastic](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)) | Transparent, portable scoring (3A-3E) with a 30-day return path; consume the native score where present |
| Ordered sequences | EQL sequences with `maxspan` | Cross-domain, multi-hour chains over alerts (Tier 2, Tier 5) |
| LLM grouping | Attack Discovery, which verifies cited alert IDs before publishing (VENDOR-CLAIM, 2026-08-04, [What's new in 9.5](https://www.elastic.co/blog/whats-new-elastic-9-5-0)) | Deterministic clusters to grade it against for false merges and over-splits |
| LLM inside the rule | ES|QL `COMPLETION` prebuilt rules (verify against release notes) | Nothing: the gate lives in [UC-39](../use-cases/rule-content-engineering/39-llm-in-the-rule.md) |
| Tempo and agent plane | GenAI-domain prebuilt rules and agentic-framework rules are appearing in the public corpus | Tiers 7 and 8 as portable correlations with explicit thresholds and tags |

Keep native ML, indicator-match, new-terms, and EQL rules: their alerts are correlation input. Replace the simple "multiple alerts involving" rules with CORR-1A and 1B only after the replacements pass their tests.

---

## Related

- [Alert Correlation Patterns](../concepts/alert-correlation-patterns.md) -- design principles behind every rule here.
- [Cross-rule deduplication](cross-rule-deduplication.md) -- clusters, parent clusters, boundary candidates, false-merge measurement.
- [Identity resolution pattern](identity-resolution-pattern.md) -- the alias lookup.
- [Reference architecture](../maturity-model/reference-architecture.md) -- where correlation sits in the 2027 stack.
- [Validation harness](../concepts/validation-harness.md) -- correlation golden set and emulation run markers.
