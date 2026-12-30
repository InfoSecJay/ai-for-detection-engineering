# Multi-Domain Alert Correlation by Cloud Resource

---

## Metadata

- **Rule ID:** `CORR-1F`
- **Tier:** 1 -- Entity-Centric Correlation (family F1; DEBMM Tier 1 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a cloud workload -- a VM instance, a Kubernetes pod, or the Kubernetes service account it runs as -- generating alerts across two or more detection domains within a 4-hour window, and flag when the same workload's alerts span more than one cloud account.
- **Join Key(s):** `workload_key` = `COALESCE(cloud.instance.id, orchestrator.resource.name, kubernetes.pod.name)` with `workload_type` recorded; `cloud.account.id` emitted for cross-account sprawl
- **Lookback:** 4 hours
- **Schedule:** Every 10 minutes
- **Latency SLO:** event to correlation alert under 10 minutes
- **Priority:** P2
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F1`
- **Alert suppression:** on `entity_value` for 4 hours (verify ES|QL rule suppression support in your stack version)
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none.
- **Changelog: 2026-12-30** -- 2027 rebuild: extended from VM instance to Kubernetes pod and service account (Hugging Face pipeline breach evidence); cloud account count added; reads closed alerts at half weight; excludes correlation output; `lookup-domain-map` replaces the CASE block; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions (unmapped domain fallback, status and latency SLO lines).

## Query

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
| EVAL
    workload_key = COALESCE(cloud.instance.id, orchestrator.resource.name, kubernetes.pod.name),
    workload_type = CASE(
        cloud.instance.id IS NOT NULL, "vm_instance",
        orchestrator.resource.name IS NOT NULL OR kubernetes.pod.name IS NOT NULL, "k8s_workload",
        "unknown"
    )
| WHERE workload_key IS NOT NULL AND workload_key != ""
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    severity_weight = CASE(
        kibana.alert.severity == "critical", 25,
        kibana.alert.severity == "high", 15,
        kibana.alert.severity == "medium", 8,
        kibana.alert.severity == "low", 3, 1
    ),
    bbr_factor = CASE(kibana.alert.rule.building_block_type == "default", 0.3, 1.0),
    is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
    is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
    alert_risk = severity_weight * bbr_factor * CASE(kibana.alert.workflow_status == "closed", 0.5, 1.0)
| STATS
    Esql.alert_count = COUNT(*),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.total_risk_score = SUM(alert_risk),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.tactic_count = COUNT_DISTINCT(kibana.alert.rule.threat.tactic.id),
    Esql.tactic_ids = VALUES(kibana.alert.rule.threat.tactic.id),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.unique_rules = COUNT_DISTINCT(kibana.alert.rule.rule_id),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.domain_count = COUNT_DISTINCT(domain_category),
    Esql.domain_values = VALUES(domain_category),
    Esql.workload_type = VALUES(workload_type),
    Esql.principals = VALUES(user.name),
    Esql.cloud_account_count = COUNT_DISTINCT(cloud.account.id),
    Esql.cloud_accounts = VALUES(cloud.account.id),
    Esql.cloud_providers = VALUES(cloud.provider),
    Esql.namespaces = VALUES(kubernetes.namespace),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY workload_key
// --- Optional: asset criticality. If the lookup does not exist, replace this block with
// | EVAL criticality_multiplier = 1.0, Esql.asset_criticality = "standard"
| RENAME workload_key AS entity_name
| LOOKUP JOIN lookup-critical-assets ON entity_name
| RENAME entity_name AS workload_key
| EVAL
    criticality_multiplier = CASE(asset.criticality == "critical", 1.5, asset.criticality == "high", 1.2, 1.0),
    Esql.asset_criticality = COALESCE(asset.criticality, "standard")
// --- End optional block ---
| EVAL Esql.total_risk_score = ROUND(Esql.total_risk_score * criticality_multiplier)
| WHERE (Esql.domain_count >= 2 AND Esql.unique_rules >= 2)
    OR (Esql.cloud_account_count >= 2 AND Esql.unique_rules >= 2)
| EVAL
    entity_type = "cloud_workload",
    entity_value = workload_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = CASE(
        Esql.total_risk_score >= 100 OR Esql.domain_count >= 4, "critical",
        Esql.cloud_account_count >= 2 AND Esql.domain_count >= 2, "critical",
        Esql.total_risk_score >= 50 OR Esql.domain_count >= 3 OR Esql.cloud_account_count >= 2, "high",
        "medium"
    ),
    Esql.description = CONCAT(
        "Cloud workload ", workload_key,
        " | Risk: ", TO_STRING(Esql.total_risk_score),
        " | ", TO_STRING(Esql.domain_count), " domains",
        " | ", TO_STRING(Esql.cloud_account_count), " accounts",
        " | ", TO_STRING(Esql.unique_rules), " rules",
        " | ", TO_STRING(Esql.ai_closed_count), " closed by triage agent"
    )
| SORT Esql.total_risk_score DESC
| LIMIT 50
```

## Strategy

Aggregates by the most stable workload identifier available: the VM instance ID, else the orchestrator resource or pod name. Cloud control-plane alerts, runtime (endpoint or container sensor) alerts, and network alerts that share the workload key are counted as one entity.

The Kubernetes extension comes from the 2026 Hugging Face dataset-pipeline breach. An autonomous agent reached a conversion-worker pod through a malicious dataset, harvested cloud and cluster credentials, and moved laterally; Elastic mapped the stages to existing detections such as a suspicious child of a web server, environment-variable secret collection, Kubernetes secret get or list from a pod service account, and privileged pod creation (OBSERVED as reported by Hugging Face and OpenAI, relayed by Elastic, primaries not verified, 2026-07-31, [Elastic](https://www.elastic.co/security-labs/threat-command/ai-agent-attack-detection-hugging-face-breach)). Those alerts span runtime and control-plane domains for one workload, which is exactly what this rule joins. Service-account abuse from the pod is a principal-level question and routes to CORR-1H.

The cross-account path reflects agentic cloud operators that sprawl across accounts (the CyberStrikeAI server worked four AWS accounts; OBSERVED, AI role inferred, 2026-11-13, [Elastic](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)). A workload whose alerts reference two accounts is either a shared image with a cross-account role or an operator pivoting.

### 2027 conventions applied

Closed alerts count at half weight with `Esql.ai_closed_count` exposed; `Rule Type: Correlation` alerts excluded; tactic and rule IDs for diversity; `lookup-domain-map` for domains (generic runtime sensor, no product names); output contract fields emitted.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| risk >= 100, OR 4+ domains, OR 2+ accounts with 2+ domains | Critical |
| risk >= 50, OR 3+ domains, OR 2+ accounts | High |
| Everything else crossing threshold | Medium |

## Notes

- **Blind Spots:**
  - Serverless functions have no instance or pod key; correlate on the execution role (CORR-1H) instead.
  - Account-level control-plane actions carry no resource ID and fall to CORR-2I.
  - Short-lived pods: a new pod name per restart splits the entity. If restarts are frequent, key on the owning deployment (`orchestrator.resource.parent.name` where populated).
- **False Positives:**
  - Auto-scaling bootstrap and IaC applies. Mitigation: deployment-window lookup keyed by account and pipeline identity, with expiry.
  - Shared golden images that legitimately assume roles in several accounts: register them in `lookup-critical-assets` with an `asset.environment` tag and raise the account threshold for that class.
- **Tuning:**
  1. Domain threshold (default 2) and account threshold (default 2).
  2. Add `orchestrator.resource.parent.name` as the key for high-churn clusters.

## Data Requirements

- **Index**: `.alerts-security.alerts-*` (Elastic 9.x)
- **Required fields**: `@timestamp`, `cloud.instance.id`, `orchestrator.resource.name`, `kubernetes.pod.name`, `kubernetes.namespace`, `cloud.account.id`, `cloud.provider`, `user.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.uuid`
- **Minimum data sources**: cloud audit logs, Kubernetes audit logs, and a runtime sensor that tags alerts with the instance or pod
- **Minimum volume**: 2+ alerts from 2+ domains (or 2+ accounts) for one workload in 4h

## Dependencies

- **Required**: `lookup-domain-map`.
- **Optional**: `lookup-critical-assets` with workload keys as `entity_name`.

## Validation

Unvalidated design -- test before production.

1. Kubernetes case: in a test cluster, run a shell from a web-serving pod (runtime alert), read secrets with the pod's service account (Kubernetes audit alert), and create a privileged pod (audit alert). Expect one CORR-1F alert for the pod with `Esql.domain_count >= 2`.
2. VM case: SSM session to a test instance (cloud alert), discovery commands on it (runtime alert), security group change (cloud alert).
3. Negative: a single-domain IaC apply in one account must not fire.

## Elastic Comparison

No Elastic built-in rule correlates alerts per cloud workload across domains. Elastic's prebuilt Kubernetes and cloud rules supply the inputs.
