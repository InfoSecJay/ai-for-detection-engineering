# TF-12: Identity Record and Alias Lookup (from Entity Analytics)

| | |
|---|---|
| Builds | `lookup-identity-resolution` (one row per principal), `lookup-identity-alias` (one row per alias, keyed `identity_alias`) |
| Kind | Two continuous pivots over the same sources |
| Source | Entity Analytics integrations: `logs-entityanalytics_ad.user-*`, `logs-entityanalytics_entra_id.user-*`, `logs-entityanalytics_okta.user-*`; plus `identity-extra` (a managed index for principals no directory holds) |
| Feeds | Every identity-aware correlation rule (17 rules; see the [catalog lookup table](../correlation-rules/correlation-rule-catalog.md#lookup-indexes)), the [ingest stamp](integrations.md#10-stamping-canonical_user_id-at-ingest-the-custom-pipeline), [TF-05](tf-05-peer-risk-baselines.md), [TF-10](tf-10-dormancy.md), [UC-33](../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) |
| Replaces | The hand-built "reconciliation job" for directory-backed identities |

**Why it exists.** Rules see `CORP\jsmith`, `jsmith@corp.example`, and `jsmith`; they need one `canonical_user_id`, a class (human, service, ...), and a privileged flag. The Entity Analytics integrations already sync every user and group from Active Directory, Entra ID, and Okta into Elasticsearch. This transform turns those synced documents into the two lookups the [identity resolution pattern](../correlation-rules/identity-resolution-pattern.md) defines.

## What you do

**1. Install and run the Entity Analytics integrations** you have directories for (Active Directory, Entra ID, Okta). Leave the full-sync interval at 24 hours. Confirm documents arrive: `FROM logs-entityanalytics_ad.user-* | STATS COUNT(*) BY event.action`.

**2. Add one `@custom` pipeline per integration** that writes a common `identity.*` block. The Active Directory one:

```json
PUT _ingest/pipeline/logs-entityanalytics_ad.user@custom
{ "processors": [ { "script": {
  "params": {
    "netbios": "CORP",
    "privileged_groups": ["CN=Domain Admins,", "CN=Enterprise Admins,", "CN=Schema Admins,", "CN=Administrators,", "CN=Account Operators,", "CN=Backup Operators,"],
    "service_ous": ["OU=Service Accounts,"]
  },
  "source": """
    def u = ctx.activedirectory?.user;
    if (u == null) { return; }
    def id = [:];
    def sam = u.sam_account_name; def upn = u.user_principal_name; def mail = u.mail;
    // Canonical ID: the HR employee ID when the directory carries it, else the immutable object GUID.
    id.canonical_user_id = (u.employee_id != null && u.employee_id != '') ? ('EMP-' + u.employee_id) : ('ad:' + u.object_guid);
    def aliases = new HashSet();
    if (sam != null) { aliases.add(sam.toLowerCase()); aliases.add((params.netbios + '\\' + sam).toLowerCase()); }
    if (upn != null) { aliases.add(upn.toLowerCase()); }
    if (mail != null) { aliases.add(mail.toLowerCase()); }
    aliases.add(id.canonical_user_id.toLowerCase());
    id.aliases = new ArrayList(aliases);
    // Class from directory structure, never from a name pattern.
    def dn = u.distinguished_name != null ? u.distinguished_name : '';
    boolean svc = u.service_principal_name != null;
    for (def ou : params.service_ous) { if (dn.contains(ou)) { svc = true; } }
    id.identity_class = svc ? 'service' : 'human';
    boolean priv = false;
    def groups = u.member_of instanceof List ? u.member_of : (u.member_of != null ? [u.member_of] : []);
    for (def g : groups) { for (def p : params.privileged_groups) { if (g.startsWith(p)) { priv = true; } } }
    id.is_privileged = priv;
    // userAccountControl bit 2 = disabled.
    def uac = u.user_account_control != null ? Long.parseLong(u.user_account_control.toString()) : 0L;
    id.is_active = (uac & 2L) == 0L;
    id.peer_group = u.department;
    id.source = 'ad';
    ctx.identity = id;
  """ } } ] }
```

The Entra ID and Okta pipelines write the same block from their own fields:

| `identity.*` | Entra ID Entity Analytics | Okta Entity Analytics |
|---|---|---|
| `canonical_user_id` | `EMP-` + employee ID when present, else `entra:` + `user.id` | `EMP-` + `profile.employee_number` when present, else `okta:` + `user.id` |
| `aliases` | `user.email`, user principal name, `canonical_user_id` | `profile.login`, `user.email`, `canonical_user_id` |
| `identity_class` | `human` for member users; `service` for service principals if you sync them | `human`; `service` for accounts in your designated service group |
| `is_privileged` | Member of a privileged role group you list | Member of an admin group you list |
| `is_active` | Account enabled | `status == ACTIVE` |
| `peer_group` | Department | `profile.department` |

Using the employee ID as the canonical ID is what links one person's AD, Entra, and Okta records: all three then emit the same `canonical_user_id`. If your directories do not carry an employee ID, link Entra to AD through the on-premises immutable ID (it is the AD object GUID, base64-encoded) and decide a rule for Okta.

**3. Add principals no directory holds** to a managed index `identity-extra` with the same `identity.*` block and a `@timestamp`: cloud IAM roles and users (alias = the ARN and the short name), Kubernetes service accounts, MCP clients, the SOC's own agents (`identity_class: agent`, with `nhi_owner`). Load it from a reviewed file in Git with CI, re-stamped daily. This is the part of the old reconciliation job that remains.

**4. Create the two lookup indexes** with `"index.mode": "lookup"`, using the mapping in the identity resolution pattern plus `peer_group` (keyword), `alias_ambiguous` (boolean), `sources` (keyword).

**5. Destination pipeline** (shared by both transforms):

```json
PUT _ingest/pipeline/tf-12-identity
{ "processors": [
  { "script": { "source": """
      def r = ctx.remove('rec');
      if (r != null) { for (def e : r.entrySet()) { def k = e.getKey(); ctx[k.startsWith('identity.') ? k.substring(9) : k] = e.getValue(); } }
      ctx.is_privileged = ctx.remove('privileged_hits') > 0;
      ctx.is_active = ctx.remove('active_hits') > 0;
      def pc = ctx.remove('principal_count');
      ctx.alias_ambiguous = pc != null && pc > 1;
      ctx.resolution_confidence = ctx.alias_ambiguous ? 0.5 : 1.0;
  """ } },
  { "set": { "field": "last_updated", "value": "{{{_ingest.timestamp}}}" } } ] }
```

**6. Transforms.** Both read only the last 3 days, so a user removed from a privileged group stops being privileged after the next full syncs.

```json
PUT _transform/tf-12b-identity-alias
{
  "description": "One row per identity alias from Entity Analytics. Feeds every identity rule and the ingest stamp.",
  "source": {
    "index": ["logs-entityanalytics_ad.user-*", "logs-entityanalytics_entra_id.user-*", "logs-entityanalytics_okta.user-*", "identity-extra"],
    "query": { "bool": { "filter": [
      { "exists": { "field": "identity.aliases" } },
      { "range": { "@timestamp": { "gte": "now-3d" } } } ] } }
  },
  "dest": { "index": "lookup-identity-alias", "pipeline": "tf-12-identity" },
  "frequency": "15m",
  "sync": { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "unattended": true },
  "pivot": {
    "group_by": { "identity_alias": { "terms": { "field": "identity.aliases" } } },
    "aggregations": {
      "principal_count": { "cardinality": { "field": "identity.canonical_user_id" } },
      "privileged_hits": { "filter": { "term": { "identity.is_privileged": true } } },
      "active_hits":     { "filter": { "term": { "identity.is_active": true } } },
      "sources":         { "terms": { "field": "identity.source" } },
      "rec": { "top_metrics": {
        "metrics": [ { "field": "identity.canonical_user_id" }, { "field": "identity.identity_class" },
                     { "field": "identity.peer_group" }, { "field": "identity.nhi_owner" },
                     { "field": "identity.expected_domains" } ],
        "sort": { "@timestamp": "desc" } } }
    }
  }
}
```

`tf-12a-identity-record` is the same body with `group_by: { "canonical_user_id": { "terms": { "field": "identity.canonical_user_id" } } }`, destination `lookup-identity-resolution`, and without `principal_count`. Map `identity.*` as keyword and boolean fields in each source data stream's `@custom` component template so the transform can aggregate them.

**7. Wire the stamp.** Create the enrich policy and `@custom` pipelines in [the integration map, section 10](integrations.md#10-stamping-canonical_user_id-at-ingest-the-custom-pipeline), and add "execute enrich policy `identity-by-alias`" to the nightly job.

## What you get

```json
{ "identity_alias": "corp\\jsmith", "canonical_user_id": "EMP-104872", "identity_class": "human",
  "is_privileged": false, "is_active": true, "peer_group": "Finance", "sources": { "ad": 3 },
  "alias_ambiguous": false, "resolution_confidence": 1.0 }
{ "identity_alias": "jsmith@corp.example", "canonical_user_id": "EMP-104872", "identity_class": "human",
  "is_privileged": false, "is_active": true, "peer_group": "Finance", "sources": { "ad": 3, "entra": 3, "okta": 3 },
  "alias_ambiguous": false, "resolution_confidence": 1.0 }
```

**Check it worked:**

1. `FROM lookup-identity-alias | WHERE canonical_user_id == "EMP-104872"` returns that person's AD, Entra, and Okta forms.
2. `FROM lookup-identity-alias | WHERE alias_ambiguous == true | STATS COUNT(*)` is zero, or each row is a real directory conflict to fix.
3. Coverage: of the distinct lowercase `user.name` values on alerts in the last 7 days, at least 98% of humans have a row.

## How consumers read it

Unchanged from the catalog convention, with aliases stored lowercase:

```esql
| EVAL identity_alias = TO_LOWER(user.name)
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL principal = CASE(alias_ambiguous == true, identity_alias, COALESCE(canonical_user_id, identity_alias))
```

Every catalog rule wraps its `identity_alias` EVAL in `TO_LOWER`, per the [catalog convention](../correlation-rules/correlation-rule-catalog.md#conventions), because this transform stores lowercase aliases.

## Running it in production

| When | What | Who |
|---|---|---|
| Every 24 hours | Entity Analytics full sync (incremental changes in between) | Integration |
| Every 15 minutes | Both transforms | Platform |
| Nightly | Enrich policy `identity-by-alias` executed; `identity-extra` reloaded from Git | CI schedule |
| Daily | Coverage and ambiguous-alias counts in the morning check | DE on duty |
| On a directory change (new privileged group, new service OU) | Update the pipeline `params`, through a PR | Identity owner plus DE |

## Gotchas

- **Class and privilege are only as good as the lists.** `privileged_groups` and `service_ous` are your directory's structure; review them quarterly. `identity_class: unknown` should not exist for directory users; if a service account sits in a user OU, fix the directory or add its group.
- **Nested group membership.** `member_of` lists direct groups. A user who is privileged through a nested group is missed unless you list the nesting groups too or resolve nesting upstream.
- **Removed aliases linger.** A user deleted from the directory stops being re-synced, but their alias rows stay until deleted. The nightly job deletes rows with `last_updated` older than 7 days.
- **Elastic entity store.** If you run the platform's entity store, it resolves some of this natively (9.4 moved its pipelines to ES|QL; VENDOR-CLAIM, 2026-08-24, [Elastic Security Labs](https://www.elastic.co/security-labs/blog/entity-resolution-identity-scoring-elastic-security)). Keep this lookup for `LOOKUP JOIN` in rules unless the store exposes a joinable alias index on your version (verify against release notes).
- Confirm integration field names first: [fields to confirm](integrations.md#fields-to-confirm-on-your-version).

## Other SIEMs

A directory sync (users, groups, attributes) into the SIEM, an alias-to-principal lookup regenerated from it, and an ingest-time enrichment that stamps the canonical ID on events.
