# TF-10: Account and Credential Dormancy

| | |
|---|---|
| Builds | `lookup-dormant-accounts` (keyed `account_key`), `lookup-dormant-credentials` (keyed `credential_id`) |
| Kind | Two continuous pivots with a 24-hour sync delay |
| Source | Accounts: Okta (`logs-okta.system-*`), Entra ID sign-ins (`logs-azure.signinlogs-*`), Windows logons from the System integration (`logs-system.security-*`, event code 4624), and AWS CloudTrail (`logs-aws.cloudtrail-*`), all with `canonical_user_id` stamped at ingest. Credentials: CloudTrail `aws.cloudtrail.user_identity.access_key_id` ([integration map](integrations.md)) |
| Feeds | [CORR-6D](../correlation-rules/tier6-novelty-anomaly/corr_6d_dormant_account_activation.md) (required) |

**Why it exists.** CORR-6D fires when an account or long-lived key that has been unused for 90+ days produces alerts. "Last used" must come from activity logs and must not include the activity that is happening right now.

**The one design decision.** If the lookup were fully current, the login that revives a dormant account would update `last_activity_date` to now within minutes, and the rule would compute a gap of zero days and miss it. Both transforms therefore sync on `@timestamp` with a **24-hour delay**: they only ever see activity older than a day. The rule measures dormancy from that value to the alert time, which is the gap we care about.

## What you do

**1. Create both lookup indexes** (`"index.mode": "lookup"`).

- `lookup-dormant-accounts`: `account_key` keyword, `last_activity_date` date, `is_active` boolean, `identity_class` keyword, `last_updated` date.
- `lookup-dormant-credentials`: `credential_id` keyword, `credential.last_used` date, `credential.identity_class` keyword, `credential.owner` keyword, `last_updated` date.

**2. Enrich policies for the descriptive fields** (status and owner are not in activity logs):

```json
PUT _enrich/policy/identity-status
{ "match": { "indices": "lookup-identity-resolution", "match_field": "canonical_user_id",
             "enrich_fields": ["is_active", "identity_class"] } }

PUT _enrich/policy/credential-owner
{ "match": { "indices": "credential-inventory", "match_field": "credential_id",
             "enrich_fields": ["identity_class", "owner"] } }
```

`lookup-identity-resolution` is built from the Entity Analytics integrations by [TF-12](tf-12-identity-alias.md). `credential-inventory` is a managed index with one row per long-lived key: the daily AWS IAM credential report (access key ID, owning user, last rotated), plus exports from the secrets vault and AI provider admin APIs; no prebuilt integration covers all three (see the [README](README.md#managed-lookups-not-transforms)). Execute both policies daily after their sources refresh.

**3. Destination pipelines:**

```json
PUT _ingest/pipeline/tf-10-accounts
{ "processors": [
  { "enrich": { "policy_name": "identity-status", "field": "account_key", "target_field": "id", "ignore_missing": true } },
  { "set": { "field": "is_active", "copy_from": "id.is_active", "ignore_empty_value": true } },
  { "set": { "field": "identity_class", "copy_from": "id.identity_class", "ignore_empty_value": true } },
  { "remove": { "field": "id", "ignore_missing": true } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }

PUT _ingest/pipeline/tf-10-credentials
{ "processors": [
  { "enrich": { "policy_name": "credential-owner", "field": "credential_id", "target_field": "inv", "ignore_missing": true } },
  { "rename": { "field": "last_used", "target_field": "credential.last_used" } },
  { "set": { "field": "credential.identity_class", "copy_from": "inv.identity_class", "ignore_empty_value": true } },
  { "set": { "field": "credential.owner", "copy_from": "inv.owner", "ignore_empty_value": true } },
  { "remove": { "field": "inv", "ignore_missing": true } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**4. Transforms.**

```json
PUT _transform/tf-10a-dormant-accounts
{
  "description": "Last successful activity per canonical identity, as of 24h ago. Feeds CORR-6D.",
  "source": {
    "index": ["logs-okta.system-*", "logs-azure.signinlogs-*", "logs-system.security-*", "logs-aws.cloudtrail-*"],
    "query": { "bool": {
      "filter": [
        { "exists": { "field": "canonical_user_id" } },
        { "term": { "event.outcome": "success" } } ],
      "must_not": [
        { "bool": { "filter": [ { "term": { "event.dataset": "system.security" } } ],
                    "must_not": [ { "term": { "event.code": "4624" } } ] } } ] } }
  },
  "dest": { "index": "lookup-dormant-accounts", "pipeline": "tf-10-accounts" },
  "frequency": "1h",
  "sync": { "time": { "field": "@timestamp", "delay": "24h" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "account_key": { "terms": { "field": "canonical_user_id" } } },
    "aggregations": { "last_activity_date": { "max": { "field": "@timestamp" } } }
  }
}
```

`tf-10b-dormant-credentials`: source `logs-aws.cloudtrail-*` filtered to `exists aws.cloudtrail.user_identity.access_key_id`, group by `credential_id` (`terms` on that field), `max(@timestamp)` as `last_used`, same frequency and delay, pipeline `tf-10-credentials`. Add AI provider audit logs to the source when they carry a key identifier.

## What you get

```json
{ "account_key": "ad:6f1c2a9e-0000-4000-8000-000000000001", "last_activity_date": "2026-06-29T22:10:00Z", "is_active": true, "identity_class": "service" }
{ "credential_id": "AKIAEXAMPLE0001", "credential": { "last_used": "2026-08-14T07:00:00Z", "identity_class": "service", "owner": "u-20031" } }
```

**Check it worked:** pick an account you know logged in three days ago and not since; its `last_activity_date` must be three days ago. Then log in with a test account and confirm its row does not change for 24 hours.

## How consumers read it

CORR-6D already computes `DATE_DIFF("day", last_activity_date, @timestamp)` and fires at 90 days. No rule change is needed beyond trusting this lookup's 24-hour lag.

## Running it in production

| When | What | Who |
|---|---|---|
| Hourly | Both transforms | Platform |
| Daily | Enrich policies executed after identity reconciliation and the credential export | Identity and vault job owners |
| Weekly | List accounts and keys over 90 days dormant and still enabled; send to identity owners for disablement (the rule then never has to fire for them) | DE, identity team |

## Gotchas

- **Cross-check with the directory.** Active Directory Entity Analytics carries `activedirectory.user.last_logon_timestamp` and Okta Entity Analytics carries a last-login value. They lag (AD replicates that attribute only every 9 to 14 days), so they do not replace this transform, but a weekly comparison catches log sources you are not collecting.
- **Never-used accounts have no row.** An account created and never used is not "dormant" here; it is absent. Handle "first ever activity of an old account" by joining the account creation date from the identity record in the rule, or accept it as a known gap.
- **Activity log retention.** An account whose last activity aged out of the logs keeps its last value (quiet keys are not recomputed), which is the correct behavior for `max`.
- **Credential IDs are sensitive.** Access key IDs are not secrets, but treat this lookup as restricted data anyway.

## Other SIEMs

A last-seen table per identity and per credential, computed from activity older than one day.
