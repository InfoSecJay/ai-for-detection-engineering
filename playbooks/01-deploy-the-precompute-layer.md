# Playbook 01: Deploy the Precompute Layer

| | |
|---|---|
| Trigger | Initial build; afterwards, each time a new transform or lookup is added |
| Owner | Platform owner, with the DE lead approving the order |
| Time | Initial build: about four weeks part-time. Each later transform: half a day plus a week of soak |
| Uses | [transforms/](../transforms/README.md), the [correlation catalog](../correlation-rules/correlation-rule-catalog.md#lookup-indexes), [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) |

## Outcome

- Every transform the enabled rules need is running, healthy, and checked against a hand query.
- Every managed lookup is loaded from Git by CI.
- A Transform health rule and a quiet-source rule page the DE queue.
- A nightly job resets and rebuilds the transforms that need it, and its last run is visible.
- No correlation rule is enabled before the lookups it joins are populated and checked.

## Before you start

- [ ] The integrations in the [integration map](../transforms/integrations.md) installed and sending data: Okta or Azure Logs (Entra ID) for sign-ins, the Entity Analytics integration for each directory, ServiceNow with the CMDB tables enabled, your cloud audit integrations, and your EDR.
- [ ] One source document per integration opened in Discover and checked against the [fields to confirm](../transforms/integrations.md#fields-to-confirm-on-your-version).
- [ ] A test space or test cluster with a copy of a week of alerts and the main log sources.
- [ ] A service identity (user or API key) for transforms: read on source indices, write on destinations. Not a person's account.
- [ ] A detection-as-code repository where transform JSON, pipeline JSON, and lookup files will live.
- [ ] A scheduler for the nightly job: a scheduled CI pipeline with the API key in a masked, protected variable.
- [ ] Alert retention and raw-log retention written down per source. Several transforms depend on them ([README conventions](../transforms/README.md#conventions-used-by-every-transform-here)).

## Steps

**Week 1 -- health, identity, and assets**

1. **Do:** create the shared pipeline `tf-set-last-updated` and deploy [TF-17](../transforms/tf-17-datasource-health-hourly.md) in test, then production.
   **You should see:** one row per dataset per hour within an hour; event counts within 1% of a direct ES|QL `STATS COUNT(*) BY event.dataset` for the same hour.
2. **Do:** create the Transform health rule (all `tf-*`) and the "sources gone quiet" scheduled rule from TF-17. Route both to the DE queue.
   **You should see:** stop TF-17 in test for 30 minutes; the health rule fires. Restart it.
3. **Do:** add the `@custom` pipelines on the Entity Analytics data streams and deploy [TF-12](../transforms/tf-12-identity-alias.md). Load `identity-extra` for non-directory principals.
   **You should see:** 98% of alerting human `user.name` values in the last 7 days have a row in `lookup-identity-alias`; zero or a short list of `alias_ambiguous` rows, each sent to the identity owner.
4. **Do:** create the `identity-by-alias` enrich policy and the `identity-stamp` pipeline, then call it from the `@custom` pipeline of each sign-in and cloud data stream ([integration map, section 10](../transforms/integrations.md#10-stamping-canonical_user_id-at-ingest-the-custom-pipeline)).
   **You should see:** new Okta and Entra ID sign-in events carry `canonical_user_id`; `FROM logs-okta.system-* | WHERE @timestamp > NOW() - 1 hour | STATS stamped = COUNT(canonical_user_id), total = COUNT(*)` shows stamped close to total.
5. **Do:** add the `logs-servicenow.event@custom` pipeline and deploy [TF-19](../transforms/tf-19-asset-inventory.md).
   **You should see:** `asset-inventory` row count close to the CMDB's operational server and computer count; the two coverage lists in TF-19 (alerting hosts with no CMDB row, CMDB servers with no agent data) are short and go to their owners.

**Week 2 -- rule and entity rollups, managed lookups**

6. **Do:** load the managed lookups from Git with a CI job: `lookup-domain-map`, `lookup-ip-exclusions`, `lookup-egress-asn`, `lookup-rule-inventory`. Add a CI check that fails on expired allowlist rows.
   **You should see:** `FROM lookup-domain-map | STATS COUNT(*)` equals the line count of the file; a deliberately expired test row fails the pipeline.
7. **Do:** deploy [TF-16](../transforms/tf-16-rule-alert-daily.md) and [TF-01](../transforms/tf-01-entity-alert-daily.md). Add both to the nightly job.
   **You should see:** for three rules and three users, yesterday's counts equal a direct alerts query. After the next nightly run, alerts closed yesterday appear in `closed_count`.

**Week 3 -- correlation lookups**

8. **Do:** deploy the lookups for the correlation rules you plan to enable first. For the minimum viable set in the catalog build order this is [TF-06](../transforms/tf-06-risk-baselines.md), [TF-07](../transforms/tf-07-entity-history.md), [TF-13](../transforms/tf-13-ip-host.md). Others follow when their rules do.
   **You should see:** each transform's "Check it worked" test passes (written in its file).
9. **Do:** for transforms that need history (TF-07, TF-08, TF-09), let them run until the history window the rule assumes is covered (14 to 30 days). Do not enable the consuming rule earlier.
   **You should see:** `entity|` and `host|` keys with `first_seen` older than the rule's hold-back period for most active entities.

**Week 4 -- nightly job and handover**

10. **Do:** finish the nightly CI job: for each listed transform, stop, reset, start, wait for completion where it is a batch, then the stale-row delete where its file says so. The same job executes the enrich policies (`identity-by-alias`, `identity-peer-group`, `asset-exposure`, `kev-by-cve`) and pushes CMDB criticality to the native asset criticality feature. Write a summary line per transform to a `precompute-job-log` index.
   **You should see:** the job log shows every transform with `ok` and a duration; the next morning, `lookup-risk-scores` max `last_updated` is under 26 hours old.
11. **Do:** enable the first correlation rules in preview (alerts written, not paged) for one week.
   **You should see:** alert volume per rule inside the catalog's expectation; no rule reading a lookup with zero rows (check with `FROM <lookup> | STATS COUNT(*)`).
12. **Do:** hand over to daily operations: add the precompute checks to [Playbook 02](02-daily-detection-operations.md) and record owners per transform in the repository.

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Transform fails to start: permission error | Created by a person, or service identity lacks read on a source | Recreate with the service identity; grant read on the exact source patterns |
| Transform runs but destination is empty | Source query too narrow, or a field name differs in your integration | Run the source query alone in Discover; fix the field; recreate |
| Counts differ from the hand query | Sync delay shorter than ingest lag; or zero days divided as rows | Raise `delay`; check the consumer divides by days in the window |
| Checkpoint duration grows past the frequency | Too much input (TF-09, TF-17) | Narrow the source, split by data stream family, or raise the frequency |
| Lookup-mode destination rejected | Version does not accept a transform writing to a lookup index | Write to a normal index and copy to the lookup with a scheduled reindex in the nightly job; record the decision |
| Nightly job leaves a lookup empty | Delete step ran before the rebuild finished | Order: wait for `state: stopped` before delete; the delete only removes rows older than 26 hours |

## What gets recorded

- Transform, pipeline, and lookup definitions in the repository, applied by CI.
- `precompute-job-log` entries per nightly run.
- A short "check it worked" note per transform in the merge request that enabled it (query, expected number, observed number).

## Going forward

New transform? Same path: test space, check it worked, production, one week of soak, then enable the consumer. A transform pivot change is a migration (`-v2`, backfill, switch consumers, delete v1), never an in-place edit.
