# Transforms: The Precompute Layer

Elastic is the reference SIEM for this repository. This folder holds the Elastic transforms that the use cases, correlation rules, and the entity behavior profile depend on. The logic is portable: every transform here is "group these events by this key over this time bucket and keep these numbers", which any SIEM with summary tables can do (see [Other SIEMs](#other-siems)).

**Inputs are named Elastic integrations.** Sign-ins come from the Okta and Azure Logs (Entra ID) integrations, identity inventory from the Entity Analytics integrations (Active Directory, Entra ID, Okta), assets from the ServiceNow integration's CMDB tables, cloud activity from the AWS, Azure, and GCP integrations, and alerts from the Elastic Security alerts index using `kibana.alert.*` fields. The [integration map](integrations.md) lists every data stream and field, how custom fields are stamped with `@custom` pipelines, and which fields to confirm on your version. The EDR is the one input left generic.

> **Status: unvalidated designs.** Every JSON body here has been written against the Elastic transform API documentation, not run on a cluster. Create each one in a test space first, run the check in its "What you get" section, and only then point a production rule at it.

---

## Why transforms and not more ES|QL

ES|QL answers a question at the moment a rule runs. It does not store the answer. Four things in this repository need a stored answer:

1. **Lookups that rules join.** `LOOKUP JOIN` (GA in Elastic 8.19/9.1) reads an index in lookup mode. Somebody has to fill that index. "First time this host ran this process" or "last time this account logged in" is a lookup that must be computed from history and kept current.
2. **Baselines longer than a rule can scan.** A rule that scans 30 days of raw process events every 10 minutes will time out or cost too much. A transform reads each event once and keeps a small daily row.
3. **One definition shared by many consumers.** "Closed as false positive by rule by day" is used by tuning (UC-03), rule health (UC-01), triage context (UC-11), and the program report (UC-22). Compute it once and all four agree.
4. **Context for AI.** The triage agent must read precomputed numbers, not compute them ([entity behavior profile](../concepts/entity-behavior-profile.md)). The transforms are what make "one tool call, one context block" possible.

ES|QL stays the language for detection and correlation logic. Transforms only build the data those rules read.

## Decision rule

| If you need... | Use | Example |
|---|---|---|
| A detection or correlation over the last minutes or hours | ES|QL or EQL rule, no transform | CORR-7A host alert burst, CORR-7C cloud API burst |
| A value that only grows: first seen, last seen, ever-seen | Continuous pivot transform into a lookup index | [TF-07](tf-07-entity-history.md), [TF-09](tf-09-process-baselines.md), [TF-10](tf-10-dormancy.md) |
| Daily or hourly counts kept for weeks | Continuous pivot transform into a rollup index; window applied at query time | [TF-01](tf-01-entity-alert-daily.md), [TF-16](tf-16-rule-alert-daily.md) |
| A rolling statistic (mean, standard deviation over the last N days) that a rule joins | Batch transform rebuilt nightly | [TF-05](tf-05-peer-risk-baselines.md), [TF-06](tf-06-risk-baselines.md) |
| The current state of something (current lease, current open vulnerabilities) | Pivot with `top_metrics`, or a latest transform | [TF-13](tf-13-ip-host.md), [TF-14](tf-14-exposure.md) |
| A list a human maintains (domain map, exclusions, sanctioned writers) | A managed lookup index, loaded from a file in Git | See [Managed lookups](#managed-lookups-not-transforms) |
| Something Elastic already ships | The native feature | Entity risk scoring, `new_terms` rules, ML anomaly jobs |

## Inventory

| ID | Builds | Kind | Feeds |
|---|---|---|---|
| [TF-01](tf-01-entity-alert-daily.md) | `entity-alert-daily` | Continuous pivot, nightly reset | Entity behavior profile, UC-11, UC-03 |
| [TF-02](tf-02-entity-user-behavior-daily.md) | `entity-user-behavior-daily` | Continuous pivot | Entity behavior profile, UC-11 |
| [TF-03](tf-03-entity-user-tempo.md) | `entity-user-tempo-minute`, `entity-user-tempo-peaks-daily` | Two continuous pivots, chained | Entity behavior profile, CORR-7C tuning |
| [TF-04](tf-04-agent-toolcall-hourly.md) | `agent-toolcall-hourly` | Continuous pivot | CORR-8E, UC-25, agent profiles |
| [TF-05](tf-05-peer-risk-baselines.md) | `lookup-peer-baselines` | Batch, nightly rebuild | Entity behavior profile (peer layer) |
| [TF-06](tf-06-risk-baselines.md) | `entity-risk-4h`, `lookup-risk-scores` | Continuous pivot plus nightly batch | CORR-3B, CORR-3C |
| [TF-07](tf-07-entity-history.md) | `lookup-entity-history` | Three continuous pivots plus one chained | CORR-6A, CORR-7F |
| [TF-08](tf-08-geo-baselines.md) | `lookup-geo-baselines` | Continuous pivot | CORR-6B |
| [TF-09](tf-09-process-baselines.md) | `lookup-process-baselines` | Three continuous pivots | CORR-6E |
| [TF-10](tf-10-dormancy.md) | `lookup-dormant-accounts`, `lookup-dormant-credentials` | Two continuous pivots | CORR-6D |
| [TF-11](tf-11-source-alert-hourly.md) | `source-alert-hourly` | Continuous pivot | CORR-7F (materialized variant) |
| [TF-12](tf-12-identity-alias.md) | `lookup-identity-resolution`, `lookup-identity-alias` (from the Entity Analytics integrations) | Two continuous pivots with `top_metrics` | Every identity rule, the ingest stamp, UC-33 |
| [TF-13](tf-13-ip-host.md) | `lookup-ip-host` | Continuous pivot with `top_metrics` | CORR-1B, CORR-5O |
| [TF-14](tf-14-exposure.md) | `vuln-findings-latest`, `lookup-exposure` | Latest plus chained pivot | UC-37, CORR-2F, CORR-5O |
| [TF-15](tf-15-correlation-cluster-daily.md) | `correlation-cluster-daily` | Continuous pivot | Cross-rule dedup, UC-12 |
| [TF-16](tf-16-rule-alert-daily.md) | `rule-alert-daily` | Continuous pivot, nightly reset | UC-01, UC-03, UC-20, UC-22 |
| [TF-17](tf-17-datasource-health-hourly.md) | `datasource-health-hourly` | Continuous pivot | UC-27, UC-01, UC-22, `data_stale` flags |
| [TF-18](tf-18-rule-validation.md) | `lookup-rule-validation` | Continuous pivot | UC-26, UC-06, UC-22 |
| [TF-19](tf-19-asset-inventory.md) | `asset-inventory`, `lookup-critical-assets` (from the ServiceNow CMDB) | Continuous pivot with `top_metrics`, plus chained pivot | CORR-3E and every rule that joins asset criticality, TF-13, TF-14, UC-38 |

## Build order

Build in this order. Each step is useful on its own.

1. **Health first:** [TF-17](tf-17-datasource-health-hourly.md) and the transform health rule (below). You need to know when a source or a transform stops.
2. **Identity and assets:** [TF-12](tf-12-identity-alias.md) from the Entity Analytics integrations, then the `@custom` ingest stamp; [TF-19](tf-19-asset-inventory.md) from the ServiceNow CMDB. Almost every rule joins one or both.
3. **Rule and entity rollups:** [TF-16](tf-16-rule-alert-daily.md), [TF-01](tf-01-entity-alert-daily.md). These unlock UC-01, UC-03 and the triage profile.
4. **Correlation lookups:** [TF-06](tf-06-risk-baselines.md), [TF-07](tf-07-entity-history.md), [TF-10](tf-10-dormancy.md), [TF-08](tf-08-geo-baselines.md), [TF-09](tf-09-process-baselines.md), [TF-13](tf-13-ip-host.md), [TF-14](tf-14-exposure.md).
5. **Behavior and tempo:** [TF-02](tf-02-entity-user-behavior-daily.md), [TF-03](tf-03-entity-user-tempo.md), [TF-05](tf-05-peer-risk-baselines.md).
6. **Agent plane and program:** [TF-04](tf-04-agent-toolcall-hourly.md), [TF-11](tf-11-source-alert-hourly.md), [TF-15](tf-15-correlation-cluster-daily.md), [TF-18](tf-18-rule-validation.md).

The step-by-step deployment, including what "done" looks like, is [Playbook 01](../playbooks/01-deploy-the-precompute-layer.md).

---

## Conventions used by every transform here

- **IDs and names.** Transform ID `tf-NN-<name>`. Destination index names match the lookup names the rules already use.
- **Pre-create the destination.** Create the destination index yourself before the transform, with explicit mappings. Lookup indexes need `"index.mode": "lookup"`, which can only be set at creation. Writing a transform into a lookup-mode index is expected to work because lookup mode is a normal single-shard index, but confirm it on your version before relying on it (verify against release notes).
- **Run as a service identity.** A transform runs with the privileges of the user or API key that created it. Create them with a dedicated service identity that can read the source indices and write the destination. Do not create production transforms as a person.
- **Sync on ingest time for raw logs.** Raw event sources sync on `event.ingested` with a delay longer than your worst ingest lag (start with `120s`). Alert sources sync on `@timestamp` with `60s`.
- **Unattended mode.** Set `"settings": {"unattended": true}` so a transient error (a missing index, a node restart) makes the transform retry instead of failing.
- **Daily rows, not rolling windows.** Continuous transforms only recompute keys that received new data. A "last 14 days" filter inside a continuous transform freezes quiet entities with old numbers. Store daily or hourly rows and apply the window at query time. Rolling statistics that must be joined are rebuilt by a nightly batch run.
- **Zero days do not exist as rows.** A pivot only writes a row for a bucket that had events. When you average daily rows, divide by the number of days in the window, not by the number of rows, or you overstate the baseline and cannot see silence. The ES|QL in each file does this.
- **Alerts change after they are created.** When an analyst or agent closes an alert, its `@timestamp` does not change, so a continuous transform syncing on `@timestamp` does not see the new status. Transforms that count dispositions (TF-01, TF-16) are reset nightly so yesterday's closures are counted. If your version stamps a workflow-status update time on alerts that a transform can sync on, you can drop the nightly reset (verify against release notes).
- **Monotonic values and source retention.** `min(@timestamp)` recomputed for an active key can only see data still in the source. If raw process events are kept 30 days and a rule calls "first seen more than 30 days ago" known, every recomputed key looks new. Keep source retention longer than the longest novelty window a rule uses. `max(@timestamp)` (last seen) does not have this problem: quiet keys are not recomputed.
- **Freshness field.** Every destination carries `last_updated`, set by an ingest pipeline on the destination. Consumers and the triage profile treat rows older than two transform frequencies as stale.

### The nightly job

Some transforms need a nightly reset or rebuild. Run it from a scheduler you already operate: a scheduled CI pipeline (GitLab schedule or GitHub Actions cron) with the API key in a masked CI variable, or an orchestration feature in your SIEM. The job is four API calls per transform:

```
POST _transform/tf-06b-lookup-risk-scores/_stop?wait_for_completion=true
POST _transform/tf-06b-lookup-risk-scores/_reset
POST _transform/tf-06b-lookup-risk-scores/_start
# after the batch run finishes (poll _stats until state is "stopped"):
POST lookup-risk-scores/_delete_by_query
{ "query": { "range": { "last_updated": { "lt": "now-26h" } } } }
```

The final delete removes keys that dropped out of the window (an entity with no alerts in 28 days). Between reset and completion the lookup still holds yesterday's rows, so rules keep working.

### Health monitoring

A stopped transform raises nothing by default, and a rule joining a frozen lookup silently gets old answers.

1. Create a **Transform health** rule in Kibana (Stack Management, Rules) covering all `tf-*` transforms. Alert on: not started, unhealthy, and no checkpoint progress for more than two frequencies.
2. Route that rule to the detection engineering queue, not the SOC queue. A broken transform is a detection outage.
3. Daily, read `GET _transform/tf-*/_stats` and record `state`, `health.status`, and `checkpointing.last.timestamp_millis` into the program health report ([UC-22](../use-cases/strategic/22-detection-program-health-reporting.md)).
4. Every consumer that serves AI (the triage profile, UC-01 payloads) sets a `data_stale` flag from the same stats. The AI is instructed to lower confidence when it sees the flag.

### Transforms as code

Keep each transform's JSON in the detection-as-code repository next to the rules that read it. CI applies changes with `PUT _transform/<id>?defer_validation=true` on a test space first, then production. Changing a transform's `pivot` requires deleting and recreating it (only some settings are updatable in place), so treat a pivot change like a schema migration: create `tf-NN-name-v2` writing to a new index, backfill, switch consumers, then delete v1.

---

## Managed lookups (not transforms)

These lookups are maintained by people or by an inventory export, not computed from events. Load them from a CSV or NDJSON file in Git with a CI job, so every change is reviewed.

| Lookup | Source of truth | Change trigger |
|---|---|---|
| `lookup-domain-map` | File in Git | New integration onboarded ([UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md)) |
| `identity-extra` | File in Git: cloud roles, Kubernetes service accounts, MCP clients, the SOC's own agents (principals no directory holds); read by [TF-12](tf-12-identity-alias.md) | New non-directory principal |
| `credential-inventory` | Daily export: cloud IAM credential report, secrets vault, AI provider admin APIs; read by [TF-10](tf-10-dormancy.md) | Daily export |
| `lookup-ip-exclusions`, `lookup-egress-asn` | File in Git, each row with owner and expiry | Network change; scanner added |
| `lookup-ioc-context` | File in Git plus intel platform export | Intel review |
| `lookup-agent-config-writers`, `lookup-marker-exceptions` | File in Git, owner and expiry | Sanctioned tool change |
| `lookup-ai-credentials` | Secrets vault inventory export | Daily export |
| `lookup-rule-inventory` | Rule repository CI (`rule_id`, `enabled`, `rule_class`, `severity_rank`, owner, technique IDs, provenance, `review_by`) | Every merge |

`lookup-critical-assets` is not on this list: it is computed from the ServiceNow CMDB by [TF-19](tf-19-asset-inventory.md). A CI check should fail when any allowlist row is past its expiry.

---

## Other SIEMs

The transforms are portable as designs. What carries over is the grain (key and time bucket), the metrics, and the run mode.

| Concept here | Splunk | Microsoft Sentinel | Data lake (Databricks, Snowflake, ClickHouse) |
|---|---|---|---|
| Continuous pivot into a rollup | Scheduled search with `collect` into a summary index | Summary rule into a custom table | Incremental materialized view or scheduled merge job |
| Lookup index joined by rules | KV store or CSV lookup refreshed by a scheduled search | Watchlist or custom table joined in KQL | Dimension table |
| Nightly batch rebuild | Scheduled search with `outputlookup` | Scheduled summary rule over the window | Nightly job overwriting the table |
| Transform health rule | Alert on skipped or failed searches | Health monitoring on summary rules | Job failure alerting |

The gotchas travel too: zero-activity buckets are missing rows in every platform, late-arriving data needs a delay, and a summary that stops updating looks exactly like a quiet environment.
