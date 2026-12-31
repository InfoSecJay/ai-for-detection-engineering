# Integration Map: Where Every Input Comes From

This page names the Elastic integration, data stream, and fields behind every transform, lookup, and playbook step in this repository. If you run these integrations, the transforms deploy as written. If you run a different product for the same job, swap the data stream and keep the ECS fields.

> **Field check before you deploy.** ECS fields (`user.name`, `source.ip`, `event.outcome`, `host.name`, ...) are stable. Integration-specific fields (`okta.*`, `azure.signinlogs.*`, `activedirectory.*`, `servicenow.event.*`) are written here from the integration documentation and can differ by integration version. For each transform, open one source document in Discover and confirm the integration-specific fields it names. The list to confirm is at the [end of this page](#fields-to-confirm-on-your-version).

---

## 1. Identity and sign-in activity

| What | Elastic integration | Data stream | Fields used here |
|---|---|---|---|
| Okta sign-ins and admin actions | Okta | `logs-okta.system-*` | `event.dataset: okta.system`, `event.action` (`user.session.start`, `user.authentication.sso`, `user.authentication.auth_via_mfa`), `event.outcome`, `user.name`, `user.email`, `okta.actor.alternate_id`, `source.ip`, `source.geo.country_iso_code`, `source.as.number`, `okta.client.user_agent.raw_user_agent` |
| Entra ID sign-ins | Azure Logs (Microsoft Entra ID) | `logs-azure.signinlogs-*` | `event.dataset: azure.signinlogs`, `event.outcome`, `user.name`, `user.id`, `azure.signinlogs.properties.user_principal_name`, `azure.signinlogs.properties.app_display_name`, `source.ip`, `source.geo.*`, `source.as.number` |
| Entra ID directory changes | Azure Logs (Microsoft Entra ID) | `logs-azure.auditlogs-*` | `event.action`, `azure.auditlogs.operation_name`, `azure.auditlogs.properties.target_resources.*` |
| Microsoft 365 audit | Microsoft 365 | `logs-o365.audit-*` | `event.action`, `user.id`, `source.ip`, `o365.audit.*` |
| Windows logons (domain and local) | System, or Windows (forwarded events) | `logs-system.security-*`, `logs-windows.forwarded-*` | `event.code` (`4624`, `4625`, `4768`, `4769`), `event.outcome`, `user.name`, `user.domain`, `winlog.logon.type`, `source.ip`, `host.name` |

## 2. Identity inventory (who exists, what they are, what group they are in)

These are the Entity Analytics integrations. They sync the directory itself (users, groups, attributes), not sign-in events. They replace the "HR and directory export" this repository used to assume.

| What | Elastic integration | Data stream | Fields used here |
|---|---|---|---|
| Active Directory users and groups | Active Directory Entity Analytics | `logs-entityanalytics_ad.user-*` | `event.action` (`user-discovered`, `user-modified`), `user.id`, `user.name`, `user.email`, `activedirectory.user.sam_account_name`, `activedirectory.user.user_principal_name`, `activedirectory.user.mail`, `activedirectory.user.member_of`, `activedirectory.user.department`, `activedirectory.user.employee_id`, `activedirectory.user.object_guid`, `activedirectory.user.user_account_control`, `activedirectory.user.service_principal_name`, `activedirectory.user.last_logon_timestamp`, `activedirectory.user.when_created` |
| Entra ID users, groups, devices | Microsoft Entra ID Entity Analytics | `logs-entityanalytics_entra_id.user-*`, `logs-entityanalytics_entra_id.device-*` | `user.id`, `user.name`, `user.email`, `user.full_name`, `user.group.name`, `entityanalytics_entra_id.user.*` (account enabled, employee ID, on-premises immutable ID) |
| Okta users and groups | Okta Entity Analytics | `logs-entityanalytics_okta.user-*` | `user.id`, `user.name`, `user.email`, `entityanalytics_okta.user.status`, `entityanalytics_okta.user.last_login`, `entityanalytics_okta.user.profile.login`, `entityanalytics_okta.user.profile.employee_number`, `entityanalytics_okta.user.profile.department` |

How this repository uses them: a `@custom` ingest pipeline on each of these data streams builds a small `identity.*` block (canonical ID, class, privileged flag, peer group, all aliases). [TF-12](tf-12-identity-alias.md) turns those documents into `lookup-identity-resolution` and `lookup-identity-alias`. No external reconciliation job is required for the directory-backed identities; only non-directory principals (cloud roles, Kubernetes service accounts, AI agents) still come from an export.

## 3. Asset inventory (CMDB)

| What | Elastic integration | Data stream | Fields used here |
|---|---|---|---|
| ServiceNow CMDB configuration items | ServiceNow | `logs-servicenow.event-*` | `servicenow.event.table_name` (`cmdb_ci_server`, `cmdb_ci_computer`, `cmdb_ci_service`), then per column `.value` and `.display_value`: `servicenow.event.name`, `servicenow.event.fqdn`, `servicenow.event.ip_address`, `servicenow.event.sys_class_name`, `servicenow.event.used_for` (environment), `servicenow.event.operational_status`, `servicenow.event.owned_by`, `servicenow.event.support_group`, `servicenow.event.busines_criticality` (the ServiceNow column name is spelled this way), `servicenow.event.sys_id`, `servicenow.event.sys_updated_on` |

Configure the ServiceNow integration to pull the CMDB tables above. [TF-19](tf-19-asset-inventory.md) turns them into `asset-inventory` and `lookup-critical-assets`. The same nightly job can push criticality into the SIEM's native asset criticality feature so entity risk scoring and alert enrichment use it too.

## 4. Cloud control plane

| What | Elastic integration | Data stream | Fields used here |
|---|---|---|---|
| AWS API activity | AWS (CloudTrail) | `logs-aws.cloudtrail-*` | `event.action` (API name), `event.provider`, `event.outcome`, `cloud.account.id`, `user.name`, `aws.cloudtrail.user_identity.arn`, `aws.cloudtrail.user_identity.type`, `aws.cloudtrail.user_identity.access_key_id`, `source.ip` |
| Azure resource operations | Azure Logs (Activity logs) | `logs-azure.activitylogs-*` | `event.action`, `azure.activitylogs.operation_name`, `azure.activitylogs.identity.*`, `source.ip` |
| Google Cloud audit | Google Cloud Platform (Audit) | `logs-gcp.audit-*` | `event.action`, `gcp.audit.method_name`, `client.user.email`, `source.ip` |
| Kubernetes audit | Kubernetes | `logs-kubernetes.audit_logs-*` | `kubernetes.audit.verb`, `kubernetes.audit.user.username`, `kubernetes.audit.objectRef.*` |

## 5. Vulnerability and exposure

| What | Elastic integration | Data stream | Fields used here |
|---|---|---|---|
| Scanner findings (pick the one you run) | Tenable Vulnerability Management; Qualys VMDR | `logs-tenable_io.vulnerability-*`; `logs-qualys_vmdr.asset_host_detection-*` | `vulnerability.id` (CVE), `host.name`, `vulnerability.severity`, finding state (`tenable_io.vulnerability.state`; `qualys_vmdr.asset_host_detection.vulnerability.status`) |
| Known exploited list | CISA Known Exploited Vulnerabilities | `logs-cisa_kevs.vulnerability-*` | `vulnerability.id` (CVE) and the date added |

[TF-14](tf-14-exposure.md) joins these to the CMDB inventory.

## 6. Network, address, and host presence

| What | Elastic integration | Data stream | Fields used here |
|---|---|---|---|
| DHCP leases | Microsoft DHCP | `logs-microsoft_dhcp.log-*` | `host.ip`, `host.hostname`, `host.mac`, `event.action` |
| Agent-managed hosts (name and addresses) | System (shipped with every Elastic Agent) | `metrics-system.uptime-*` | `host.name`, `host.ip`, `host.id` |
| Firewall | Palo Alto Next-Gen Firewall, Fortinet FortiGate, Cisco ASA (pick yours) | `logs-panw.panos-*`, `logs-fortinet_fortigate.log-*`, `logs-cisco_asa.log-*` | ECS `source.*`, `destination.*`, `event.action`, `network.*` |
| DNS, NDR | Zeek, Suricata | `logs-zeek.dns-*`, `logs-suricata.eve-*` | ECS `dns.*`, `source.*`, `destination.*` |

## 7. Endpoint (generic EDR)

The EDR is deliberately not named in this repository. Any EDR integration that writes ECS process events works. The fields used: `event.category: process`, `event.type: start`, `host.name`, `host.id`, `process.name`, `process.command_line`, `process.parent.name`, `process.hash.sha256`, `process.code_signature.subject_name`, `process.code_signature.trusted`, `user.name`. In transform JSON the data stream appears as `logs-edr.process-*`; replace it with your EDR integration's process data stream.

## 8. AI agents and MCP

There is no single prebuilt integration yet for coding-agent hooks and MCP gateways. Ship them with the Custom Logs (Filestream) integration or an OpenTelemetry collector into `logs-ai_hooks-*` and `logs-mcp_gateway-*`, mapped to the schema in [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md). Provider-side audit comes from the cloud integrations above (for example, model invocation logging through the AWS integration) where the provider exposes it.

---

## 9. Alerts: which fields, and which are mapped

Every alert-reading transform and rule uses the Elastic Security alerts index, `.alerts-security.alerts-<space>` (`default` in examples).

| Purpose | Field |
|---|---|
| Rule identity | `kibana.alert.rule.rule_id` (stable across versions and renames), `kibana.alert.rule.uuid` (this installation's object), `kibana.alert.rule.name` (display only; never join or match on it) |
| Rule classification | `kibana.alert.rule.tags`, `kibana.alert.rule.type`, `kibana.alert.rule.building_block_type` |
| ATT&CK | `kibana.alert.rule.threat.tactic.id`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id` |
| Severity and risk | `kibana.alert.severity`, `kibana.alert.risk_score` (the values on the alert, after any severity or risk override). The rule's configured values are `kibana.alert.rule.severity` and `kibana.alert.rule.risk_score` |
| Time | `@timestamp` (alert created), `kibana.alert.original_time` (source event time), `kibana.alert.start` |
| Workflow | `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.workflow_assignee_ids`, and where the version provides them `kibana.alert.workflow_reason` and `kibana.alert.workflow_status_updated_at` |
| Alert identity | `kibana.alert.uuid`, `kibana.alert.ancestors.id` (source document) |
| Entities (copied from the source event) | `user.name`, `user.id`, `host.name`, `host.id`, `source.ip`, `destination.ip`, `process.*`, `event.dataset`, `cloud.account.id` |
| Platform enrichment | `host.asset.criticality`, `user.asset.criticality`, `host.risk.calculated_level`, `user.risk.calculated_level` (when asset criticality and entity risk scoring are enabled) |

**Custom fields are not mapped on the alerts index.** The alerts index maps ECS and `kibana.alert.*`; other fields that ride along from the source event or from an ES|QL rule's output columns (`canonical_user_id`, `entity_type`, `entity_value`) are kept in `_source` but are not searchable or aggregatable there. Two consequences this folder designs around:

1. **Transforms read them with a runtime field over `_source`.** For example `emit(params._source.canonical_user_id)`. Slower than an indexed field, fine at alert volumes. TF-01, TF-06, and TF-15 do this.
2. **ES|QL rules do not read them from alerts at all.** They resolve identity at query time with `LOOKUP JOIN lookup-identity-alias` on `user.name`, which is what the catalog convention already does.

Confirm the mapping behavior on your version (`GET .alerts-security.alerts-default/_mapping/field/canonical_user_id` returns nothing when unmapped).

## 10. Stamping `canonical_user_id` at ingest (the `@custom` pipeline)

Every integration data stream calls an optional `<type>-<dataset>@custom` ingest pipeline. That is the supported place for your own enrichment, and it survives integration upgrades.

```json
PUT _enrich/policy/identity-by-alias
{ "match": { "indices": "lookup-identity-alias", "match_field": "identity_alias",
             "enrich_fields": ["canonical_user_id", "identity_class", "is_privileged"] } }

POST _enrich/policy/identity-by-alias/_execute

PUT _ingest/pipeline/identity-stamp
{ "processors": [
  { "lowercase": { "field": "user.name", "target_field": "_tmp.alias", "ignore_missing": true } },
  { "enrich": { "policy_name": "identity-by-alias", "field": "_tmp.alias", "target_field": "_tmp.id", "ignore_missing": true } },
  { "set": { "field": "canonical_user_id", "copy_from": "_tmp.id.canonical_user_id", "ignore_empty_value": true } },
  { "remove": { "field": "_tmp", "ignore_missing": true } } ] }

PUT _ingest/pipeline/logs-okta.system@custom
{ "processors": [ { "pipeline": { "name": "identity-stamp" } } ] }
```

Create the same one-line `@custom` pipeline for `logs-azure.signinlogs`, `logs-aws.cloudtrail`, `logs-system.security`, and each other identity-bearing data stream. Add `canonical_user_id` as a `keyword` to each data stream's `@custom` component template so it is indexed on events. Re-execute the enrich policy after every TF-12 refresh (the nightly job does it).

## Fields to confirm on your version

| Integration | Confirm |
|---|---|
| Active Directory Entity Analytics | Exact attribute names under `activedirectory.user.*` (attributes follow AD names in snake case); whether group names are also exposed under `user.group.name` |
| Entra ID Entity Analytics | The data stream names (`user` and `device`), and the paths for employee ID and account-enabled |
| Okta Entity Analytics | The profile attribute paths (`profile.login`, `profile.employee_number`, `profile.department`) |
| ServiceNow | That the CMDB tables you need are enabled in the integration, and that custom columns (`u_*`) arrive with `.value` and `.display_value` |
| Okta | The structure of `okta.target` if you want per-application counts |
| Microsoft DHCP | That lease events carry `host.ip` and `host.hostname` |
| Tenable or Qualys | The finding-state field and its values |
| CISA KEV | The CVE field name on the KEV documents |
| Alerts | `kibana.alert.workflow_reason` values and whether `kibana.alert.workflow_status_updated_at` exists |
