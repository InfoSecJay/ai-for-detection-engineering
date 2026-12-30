# AI Credential Theft to Anomalous Model Usage (LLMjacking)

---

## Metadata

- **Rule ID:** `CORR-8D`
- **Tier:** 8 -- Agent Plane (family F8; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Two layers. Layer 1 is a base detection over model-invocation logs: a credential or principal invoking models from a new network origin or far above its own baseline. Layer 2 correlates that usage anomaly with an earlier AI-credential exposure or theft alert for the same owner or cloud account within 72 hours. The pair is LLMjacking: stolen AI keys resold or used to run up model spend.
- **Join Key(s):** Layer 1: credential or principal; Layer 2: `canonical_user_id`, falling back to `cloud.account.id`
- **Lookback:** Layer 1: 7 days baseline / 1 hour current; Layer 2: 72 hours
- **Schedule:** Layer 1 every 1 hour; Layer 2 every 1 hour
- **Latency SLO:** event to correlation alert under 1 hour
- **Priority:** P2 (Layer 1), P1 (Layer 2)
- **Rule tags:** Layer 1: `Agent Plane: Usage Anomaly`, `Correlation Family: F8` (building block); Layer 2: `Rule Type: Correlation`, `Correlation Family: F8`
- **Alert suppression:** on `entity_value` for 6 hours
- **Integration:** for example, Elastic AWS CloudTrail (Bedrock invocations), AI gateway logs, provider audit logs; [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

AI API keys are production credentials that cost money per call and often sit in developer
dotfiles, CI variables, notebooks, and gateway configs. Their theft is visible twice: once where
the key is exposed or read, and again where it is used. Each half alone is noisy -- secret reads
happen, usage spikes happen -- but a usage anomaly following an exposure for the same owner is a
strong signal, and the cost of missing it is direct financial loss.

## Threat Evidence

- GTIG reported LLMjacking with single-day fraud above $100k and a worst case of $1M, alongside
  "burn and rotate" short-lived service accounts and a LiteLLM sandbox escape (CVE-2026-40217);
  it recommends vaulting and rotating LLM keys and alerting on billing and GPU anomalies
  (OBSERVED, 2026-11-16,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
- Anthropic reported an actor that attacked about 30 AI vendors in about 4 days through evaluation
  sandboxes to steal API keys, and states that AI API keys are production credentials (OBSERVED,
  vendor-reported, 2026-09,
  [Anthropic](https://www.anthropic.com/threat-intelligence-report-september-2026)).
- GTIG also cites a campaign harvesting AWS keys and GitHub tokens from build environments, with
  LiteLLM named as a supply-chain dependency (OBSERVED, 2026-05-11,
  [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access)).
- Public rules exist for the exposure half: GenAI prompt containing a leaked credential; package
  runtime secret file access followed by an IMDS request (AI coding assistant credential files in
  the secret set; cites malicious LiteLLM PyPI releases) (OBSERVED, public rule corpus snapshot
  2026-12-30, per the security-detections index).
- Provider telemetry is uneven: Elastic states Anthropic audit logs cover admin and account
  activity but not prompt content, while Bedrock is the most complete (invocation logs, guardrail
  verdicts, CloudTrail) (VENDOR-CLAIM, 2026-11-23,
  [Elastic](https://elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp)).

## Query

### Layer 1 -- model usage anomaly by credential (building block; Bedrock example)

```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 7 DAYS
    AND event.provider == "bedrock.amazonaws.com"
// Invocation actions; verify names against your CloudTrail and integration versions.
    AND event.action IN ("InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream")
| EVAL principal = COALESCE(aws.cloudtrail.user_identity.access_key_id, aws.cloudtrail.user_identity.arn),
       is_recent = CASE(@timestamp >= NOW() - 1 HOUR, 1, 0)
| GROK aws.cloudtrail.request_parameters """modelId=(?<model_id>[A-Za-z0-9._:/-]+)"""
// Stage 1: per principal and network origin -- when was each ASN first seen for this credential?
| STATS
    asn_first_seen = MIN(@timestamp),
    asn_calls = COUNT(*),
    asn_recent_calls = SUM(is_recent),
    asn_models = VALUES(model_id),
    asn_ips = VALUES(source.ip)
  BY principal, cloud.account.id, source.as.number
| EVAL is_new_asn = CASE(asn_first_seen >= NOW() - 1 HOUR, 1, 0)
// Stage 2: per principal
| STATS
    Esql.recent_calls = SUM(asn_recent_calls),
    Esql.total_calls = SUM(asn_calls),
    Esql.new_asn_count = SUM(is_new_asn),
    Esql.asn_count = COUNT(*),
    Esql.models = VALUES(asn_models),
    Esql.source_ips = VALUES(asn_ips)
  BY principal, cloud.account.id
| EVAL
    Esql.prior_hourly_avg = (Esql.total_calls - Esql.recent_calls) / 167.0,
    Esql.surge_ratio = CASE(Esql.prior_hourly_avg > 0,
        Esql.recent_calls / Esql.prior_hourly_avg, 999.0)
// Hypotheses: a new origin with real volume, or a 10x surge over the credential's own hourly average.
| WHERE Esql.recent_calls >= 100
    AND (Esql.new_asn_count >= 1 OR Esql.surge_ratio >= 10)
| EVAL
    entity_type = "ai_credential",
    entity_value = principal,
    Esql.severity = CASE(Esql.new_asn_count >= 1 AND Esql.surge_ratio >= 10, "high", "medium")
| LIMIT 50
```

The same shape applies to an AI gateway (one wide event per model call with user, app, model,
tokens, and policy verdict; VENDOR/PRACTITIONER, 2026,
[Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/splunking-llm-gateways.html)):
group by the gateway's key or virtual-key ID, and add a token-volume ratio next to the call ratio.
Provider billing or cost-anomaly alerts, ingested as alerts tagged `Agent Plane: Usage Anomaly`,
join Layer 2 the same way.

### Layer 2 -- exposure then usage, same owner, 72 hours

Exposure alerts carry the tag `Agent Plane: Credential Exposure` (UC-25 base rules: GenAI process
reading sensitive files, package runtime secret read then IMDS, leaked credential in a prompt,
secret-scanning hits on AI keys, AI key created by an unusual principal). `canonical_user_id` is
stamped at ingest by identity resolution ([UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md));
for usage alerts keyed by a credential, the credential inventory maps key ID to owner.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 72 HOURS
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|"),
       is_closed = CASE(kibana.alert.workflow_status == "closed", 1, 0),
       is_ai_closed = CASE(kibana.alert.workflow_status == "closed" AND wf_tags LIKE "*|ai-triage|*", 1, 0),
       is_exposure = CASE(rule_tags LIKE "*|Agent Plane: Credential Exposure|*", 1, 0),
       is_usage = CASE(rule_tags LIKE "*|Agent Plane: Usage Anomaly|*", 1, 0)
| WHERE (is_exposure == 1 OR is_usage == 1) AND NOT rule_tags LIKE "*|Rule Type: Correlation|*"
// Credential inventory: key or principal -> owner. Owner-less keys are a finding on their own.
| EVAL credential_id = entity_value
| LOOKUP JOIN lookup-ai-credentials ON credential_id
| EVAL owner_key = COALESCE(canonical_user_id, credential_owner_id, cloud.account.id)
| WHERE owner_key IS NOT NULL
| EVAL exposure_ts = CASE(is_exposure == 1, @timestamp, NULL),
       usage_ts = CASE(is_usage == 1, @timestamp, NULL)
| STATS
    Esql.exposure_first = MIN(exposure_ts),
    Esql.usage_last = MAX(usage_ts),
    Esql.exposure_count = SUM(is_exposure),
    Esql.usage_count = SUM(is_usage),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.hosts = VALUES(host.name),
    Esql.credentials = VALUES(credential_id),
    Esql.alert_ids = VALUES(kibana.alert.uuid)
  BY owner_key
| WHERE Esql.exposure_count >= 1 AND Esql.usage_count >= 1
    AND Esql.usage_last > Esql.exposure_first
| EVAL
    entity_type = "identity",
    entity_value = owner_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.correlation_severity = "critical"
| LIMIT 50
```

## Strategy

Layer 1 compares each credential with itself: which network origins it has used in seven days and
how many calls it makes per hour. A credential that appears from a never-seen ASN with real volume,
or that suddenly runs ten times its usual rate, is anomalous whatever the model. Layer 1 alerts are
building blocks so they feed correlation and UC-12 without paging anyone on their own.

Layer 2 adds causality: an exposure alert for the same owner (or the same cloud account when the
owner is unknown) before the usage anomaly, within 72 hours. Ordering matters -- usage first and
exposure later is a different story (often incident response reading the key).

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Layer 2: exposure then usage anomaly, same owner, 72 hours | Critical |
| Layer 1: new ASN and 10x surge | High (building block) |
| Layer 1: one of the two | Medium (building block) |

## Data Requirements

- **Indices:** model invocation logs (for example Bedrock calls in `logs-aws.cloudtrail-*`, AI gateway
  logs, provider audit logs), and `.alerts-security.alerts-*`.
- **Required fields (Layer 1):** `event.provider`, `event.action`, `aws.cloudtrail.user_identity.access_key_id`,
  `aws.cloudtrail.user_identity.arn`, `aws.cloudtrail.request_parameters`, `source.ip`,
  `source.as.number` (ASN enrichment at ingest), `cloud.account.id`.
- **Required fields (Layer 2):** `kibana.alert.rule.tags`, `entity_value` (output contract),
  `canonical_user_id`, `cloud.account.id`, `host.name`, `kibana.alert.uuid`.
- **Lookup:** `lookup-ai-credentials` keyed on `credential_id` with `credential_owner_id`, storage
  location, and rotation date. This is the AI-key inventory GTIG's "vault and rotate" advice
  presupposes; building it is part of the prerequisite, not optional.
- **Coverage gap:** provider logs differ. Where only admin audit logs exist (no per-call logs), use
  billing or usage exports as the Layer 1 source and accept hours of delay.

## Notes

- **Blind Spots:**
  - Keys stolen from places that produce no exposure alert (a third-party vendor, a public repo
    scraped without your secret scanning, an evaluation sandbox). Layer 1 still fires; Layer 2 does not.
  - Abuse from the same cloud region and ASN as normal use (an attacker using a cloud VM in your
    provider). The surge branch is the only signal.
  - Per-call logging disabled to save cost.
- **False Positives:**
  - **Batch jobs and evaluation runs** that legitimately multiply volume (a new embedding backfill,
    a model evaluation). They run from known workloads; register them in the credential inventory
    with expected volume.
  - **Developers moving networks** (home, travel, a new VPN egress) produce a new ASN with normal
    volume; the 100-call floor absorbs most.
  - **Gateway migrations** that change the egress for every key at once. Expect a burst of medium
    Layer 1 alerts; suppress by change window, not permanently.
- **Tuning:**
  1. `recent_calls >= 100` and `surge_ratio >= 10` are hypotheses. Baseline per credential class.
  2. Add a token-volume ratio where the source records tokens; spend tracks tokens, not calls.
  3. Layer 2 window 72 hours (hypothesis); resale of stolen keys can take longer -- extend to 7 days
     if Layer 1 volume is low.

## Response Guidance

Layer 2 is high fidelity and the response is cheap and safe: revoke or rotate every credential in
`Esql.credentials` and any AI key stored on `Esql.hosts`, then review spend. Rotation can break a
production integration, so route it through [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
with a pre-authorized class for AI provider keys whose owner is notified automatically. Layer 1
alerts feed [UC-12](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
and correlate with [CORR-7E](../tier7-agentic-tempo/corr_7e_short_lived_service_account_churn.md)
when the invoking principal is short-lived.

## Mapping

- **ATT&CK:** T1552 Unsecured Credentials; T1078.004 Valid Accounts: Cloud Accounts; T1496
  Resource Hijacking (cloud service hijacking sub-technique where your ATT&CK version has it;
  verify).
- **ATLAS:** Cost Harvesting (AML.T0034) -- verify the ID against the ATLAS release you use.
- **OWASP Agentic Top 10 (2026):** ASI03 Identity and Privilege Abuse (STANDARD, 2025-12-09,
  [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)).

## Validation

In a sandbox account: plant a test AI key in a canary file on a lab host, read it with a test
process that matches an exposure rule, then use the key from a different network (for example a
cloud VM in another provider) for 150 calls within an hour. Expected: Layer 1 high, Layer 2
critical. Negative: run 150 calls from the key's usual network without the exposure event; expect
Layer 1 at most medium and no Layer 2.

## Related

- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) -- exposure base rules
- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) -- owners and agent identities
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [UC-12: Correlated Incident and Agentic Session Reconstruction](../../use-cases/ai-assisted-triage/12-alert-cluster-narrative-synthesis.md)
- [CORR-8C: AI CLI Permission Bypass With Secret Access](corr_8c_ai_cli_permission_bypass_secret_access.md)
