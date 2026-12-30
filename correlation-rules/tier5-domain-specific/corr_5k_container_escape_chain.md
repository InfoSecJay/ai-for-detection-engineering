# Container and Kubernetes Workload Compromise Chain

---

## Metadata

- **Rule ID:** `CORR-5K`
- **Tier:** 5 -- Domain-Specific Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a multi-stage compromise of a Kubernetes workload: code execution inside a pod (exploited service, suspicious child of a web or worker process), followed by credential harvesting (environment-variable secrets, Kubernetes Secret get/list by the pod's service account), followed by expansion (privileged or host-mounted pod creation, escape to the node, or outbound connections to unusual destinations). Escape to the host is one ending, not the only one; in the 2026 cases the attacker more often used the workload's own credentials to move into the cluster and the cloud account.
- **Join Key(s):** `workload_key` = cluster + namespace (from runtime alerts and Kubernetes audit alerts), with `container.id` and `host.name` carried as context
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 2 (kill-chain correlation; requires container runtime and Kubernetes audit telemetry from Tier 1). AI layer: incident reconstruction in [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md), A2.
- **Alert suppression:** per `workload_key` for 2 hours.
- **Latency SLO:** event to correlation alert under 10 minutes.
- **Absorbed:** none.

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Kubernetes field names depend on your integrations; verify them. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    k8s_namespace = COALESCE(orchestrator.namespace, kubernetes.audit.objectRef.namespace, kubernetes.namespace),
    k8s_cluster = COALESCE(orchestrator.cluster.name, "default-cluster")
| WHERE k8s_namespace IS NOT NULL
| EVAL
    workload_key = CONCAT(k8s_cluster, "/", k8s_namespace),
    techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
    subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|"),
    // Stage 1, execution in the workload: T1190 exploit public-facing app, T1203 client exploitation,
    // T1059 interpreter, T1609 container administration command (exec into pod).
    is_exec = CASE((techniques LIKE "*|T1190|*" OR techniques LIKE "*|T1203|*" OR techniques LIKE "*|T1059|*"
            OR techniques LIKE "*|T1609|*"), 1, 0),
    // Stage 2, credentials: T1552 unsecured credentials (env vars, files, T1552.007 container API),
    // T1528 steal application access token (service account token), T1613 container and resource discovery.
    is_cred = CASE((techniques LIKE "*|T1552|*" OR techniques LIKE "*|T1528|*" OR techniques LIKE "*|T1613|*"), 1, 0),
    // Stage 3, expansion: T1610 deploy container (privileged pod), T1611 escape to host,
    // T1068 privilege escalation exploit, T1550.001 application access token use, T1071 C2 over app protocols.
    is_expand = CASE((techniques LIKE "*|T1610|*" OR techniques LIKE "*|T1611|*" OR techniques LIKE "*|T1068|*"
            OR techniques LIKE "*|T1071|*")
        OR subtechniques LIKE "*|T1550.001|*", 1, 0),
    is_escape = CASE(techniques LIKE "*|T1611|*", 1, 0),
    is_genai_process = CASE(domain_category == "ai_platform", 1, 0),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3,
        1
    ),
    bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    status_factor = CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0),
    alert_risk = severity_weight * bbr_factor * status_factor
| STATS
    Esql.alert_count = COUNT(*),
    Esql.has_exec = MAX(is_exec),
    Esql.has_cred = MAX(is_cred),
    Esql.has_expand = MAX(is_expand),
    Esql.has_escape = MAX(is_escape),
    Esql.has_genai = MAX(is_genai_process),
    Esql.technique_count = COUNT_DISTINCT(kibana.alert.rule.threat.technique.id),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.container_ids = VALUES(container.id),
    Esql.container_images = VALUES(container.image.name),
    Esql.pod_names = VALUES(orchestrator.resource.name),
    Esql.audit_users = VALUES(kubernetes.audit.user.username),
    Esql.node_hosts = VALUES(host.name),
    Esql.domain_values = VALUES(domain_category),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY workload_key
| EVAL Esql.stage_count = Esql.has_exec + Esql.has_cred + Esql.has_expand
| WHERE Esql.stage_count >= 2
| EVAL
    entity_type = "k8s_namespace",
    entity_value = workload_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.stage_count == 3 OR Esql.has_escape == 1, "critical",
        Esql.has_cred == 1, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Kubernetes workload compromise chain in ", workload_key,
        " | Exec: ", TO_STRING(Esql.has_exec),
        " | Credentials: ", TO_STRING(Esql.has_cred),
        " | Expansion: ", TO_STRING(Esql.has_expand),
        " | Escape: ", TO_STRING(Esql.has_escape),
        " | ", TO_STRING(Esql.technique_count), " techniques, ", TO_STRING(Esql.alert_count), " alerts",
        " | Risk: ", TO_STRING(Esql.risk_score)
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

The previous version keyed on `container.id` and classified alerts by rule-name substrings such as `"*Privileged*Container*"`. Both fail on the modern chain: Kubernetes audit alerts (Secret list, pod create) carry no container ID, and container IDs churn as pods restart. This version keys on cluster plus namespace, which both runtime alerts and audit alerts carry, and classifies by technique ID into three stages. Two of three stages fire the rule; all three, or any escape to host, is critical.

The chain is built from the Hugging Face dataset-pipeline breach. An autonomous agent gained code execution in a Kubernetes conversion-worker pod through a malicious dataset, harvested cloud and cluster credentials, moved laterally, and ran self-migrating C2; roughly 17,600 attacker actions were reconstructed. Elastic mapped the stages to existing detections: suspicious child of a web server, environment-variable secret collection, GenAI process accessing sensitive files, Kubernetes Secret get/list from a pod service account, privileged pod creation, and a GenAI process connecting to an unusual domain (OBSERVED as reported by Hugging Face and OpenAI, relayed by Elastic, 2026-07-31, [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). The lesson for correlation is that each of those rules fired on its own; the namespace pivot is what turns them into one incident.

`Esql.has_genai` flags when any member alert came from the AI-platform domain, which matters for model-serving and data-processing workloads where the compromised process is itself an AI component.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| All three stages, or any escape-to-host technique (T1611) | Critical |
| Two stages including credential harvesting | High |
| Execution plus expansion without a credential stage | Medium |

## Notes

- **Blind Spots:**
  - **Pod-to-node mapping.** A node-level alert after a successful escape carries `host.name` but no namespace, so it does not join. CORR-1B (per host) and CORR-1F (cloud resource) cover the node; `Esql.node_hosts` lists nodes seen inside the namespace for pivoting.
  - **Namespace granularity.** Busy shared namespaces merge unrelated workloads. Use a finer key (namespace plus workload label) where your telemetry carries it.
  - **Cloud pivot.** Harvested cloud credentials used outside the cluster land in cloud audit alerts with no namespace. CORR-2I (cloud persistence chain) and CORR-4A (shared source indicator) carry that part.
  - **No runtime sensor in the pod.** Without container runtime telemetry, stage 1 is invisible and only audit-log stages remain.

- **False Positives:**
  - **Platform tooling.** Operators, CI runners, and monitoring agents list Secrets and create privileged pods by design. Mitigation: exceptions on the specific service account and image, not on the namespace.
  - **Developers using `kubectl exec`.** T1609 in development namespaces. Mitigation: scope by namespace environment label; keep production strict.
  - **Security scanners.** Cluster scanners enumerate resources. Mitigation: exception on the scanner service account.

- **Tuning:**
  1. **Stage threshold** (default: 2 of 3) -- keep at 2; a single stage is already a base-rule alert.
  2. **Technique sets** -- align with your container and Kubernetes rule packs; document each change.
  3. **Field names** -- replace the COALESCE inputs with the namespace and cluster fields your integrations actually populate.
  4. **Lookback** -- 4 hours covers an automated chain; human-paced chains can take longer. Extend only with a cost note.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `orchestrator.namespace`, `orchestrator.cluster.name`, `orchestrator.resource.name`, `kubernetes.audit.objectRef.namespace`, `kubernetes.audit.user.username`, `container.id`, `container.image.name`, `host.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`, `@timestamp`
- **Minimum data sources**: Kubernetes audit logs and container runtime telemetry with detection rules on both
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1)
- **Minimum volume**: alerts from 2 of 3 stages in the same namespace within 4 hours

## Dependencies

- **Required**: `lookup-domain-map` (schema in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag (catalog Conventions).
- **Upstream**: Kubernetes audit logging at a level that records Secret reads and pod creation; see [Prerequisite 01](../../prerequisites/01-data-foundations.md).

## Validation

In a test cluster namespace `ns-test`:
1. Exec into a pod and run a shell from the web process (stage 1).
2. From the pod, read environment variables containing a canary secret and list Secrets with the pod's service account (stage 2).
3. Create a privileged pod with a host path mount (stage 3).

Expected: one row for `test-cluster/ns-test`, `Esql.stage_count == 3`, severity critical. Run steps 1 and 3 only and expect severity medium.

## Elastic Comparison

Elastic ships individual container and Kubernetes rules (privileged pod creation, Secret access from a pod service account, suspicious child processes in containers) and, per the Hugging Face analysis above, they cover each stage. Elastic does not ship a deterministic rule that joins runtime and audit stages for one workload. CORR-5K provides that join.

## Changelog

Changelog: 2026-12-30 -- Reframed from container escape to Kubernetes workload compromise (execution, credentials, expansion) using the Hugging Face breach chain; key moved from `container.id` to cluster plus namespace so audit alerts join; rule-name LIKE classification replaced by technique-ID sets; closed alerts counted with `Esql.ai_closed_count`; generic domain lookup; `kibana.alert.severity` replaces `signal.rule.severity`; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
