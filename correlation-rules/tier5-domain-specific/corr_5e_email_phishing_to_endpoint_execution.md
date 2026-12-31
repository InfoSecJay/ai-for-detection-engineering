# Email Phishing to Endpoint Execution

---

## Metadata

- **Rule ID:** `CORR-5E`
- **Tier:** 5 -- Domain-Specific Correlation (family F3 Chains; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect an email-domain alert (phishing, malicious attachment, suspicious link, lure content) followed by an endpoint alert for the same resolved person within 4 hours, or followed by an AI-platform alert for that person (an AI mail or calendar assistant acting on injected instructions). Requiring both stages removes the noise of email alerts alone (most phishing is blocked) and endpoint alerts alone (many causes). Modern lures are in scope: paste-and-run ("ClickFix") pages that make the user execute a command, and content addressed to an AI assistant rather than the human.
- **Join Key(s):** `canonical_user_id` (identity resolution across email address and endpoint account)
- **Lookback:** 4 hours
- **Schedule:** Every 15 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F3`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 2 (kill-chain correlation). Deterministic. AI layer: triage of the correlated pair in [UC-11](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), capped at A2 for closure.
- **Alert suppression:** per `canonical_user_id` for 4 hours.
- **Latency SLO:** event to correlation alert under 15 minutes.
- **Absorbed:** none. (CORR-1G, email address as an entity, merged into CORR-1A; this rule keeps the email-to-execution chain.)

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND (user.name IS NOT NULL OR user.email IS NOT NULL)
// Closed alerts are NOT filtered out. Email alerts are often closed fast as "blocked"; they must still count.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
| WHERE domain_category IN ("email", "endpoint", "ai_platform")
// Email alerts usually carry an address, endpoint alerts an account name. Resolve both to one person.
| EVAL identity_alias = TO_LOWER(COALESCE(user.email, user.name))
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    identity_key = COALESCE(canonical_user_id, identity_alias),
    techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
    subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|"),
    is_email = CASE(domain_category == "email", 1, 0),
    is_endpoint = CASE(domain_category == "endpoint", 1, 0),
    is_ai_platform = CASE(domain_category == "ai_platform", 1, 0),
    // Execution evidence on the endpoint: T1204 user execution, T1059 interpreter, T1218 signed binary proxy,
    // T1105 ingress tool transfer.
    is_execution = CASE(is_endpoint == 1 AND (techniques LIKE "*|T1204|*" OR techniques LIKE "*|T1059|*" OR techniques LIKE "*|T1218|*"
            OR techniques LIKE "*|T1105|*"), 1, 0),
    // Paste-and-run lure: T1204.004 Malicious Copy and Paste (verify the ID in your ATT&CK version).
    is_paste_run = CASE(subtechniques LIKE "*|T1204.004|*", 1, 0),
    email_ts = CASE(is_email == 1, @timestamp, NULL),
    followup_ts = CASE(is_endpoint == 1 OR is_ai_platform == 1, @timestamp, NULL),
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
    Esql.email_alert_count = SUM(is_email),
    Esql.endpoint_alert_count = SUM(is_endpoint),
    Esql.ai_platform_alert_count = SUM(is_ai_platform),
    Esql.has_execution = MAX(is_execution),
    Esql.has_paste_run = MAX(is_paste_run),
    Esql.email_alert_time = MIN(email_ts),
    Esql.followup_alert_time = MAX(followup_ts),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.user_aliases = VALUES(identity_alias),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.host_values = VALUES(host.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY identity_key
| WHERE Esql.email_alert_count >= 1
    AND (Esql.endpoint_alert_count >= 1 OR Esql.ai_platform_alert_count >= 1)
    AND Esql.followup_alert_time > Esql.email_alert_time
| EVAL
    entity_type = "user",
    entity_value = identity_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.time_gap_minutes = DATE_DIFF("minute", Esql.email_alert_time, Esql.followup_alert_time),
    Esql.risk_score = ROUND(Esql.risk_score * 2.0),
    Esql.correlation_severity = CASE(
        Esql.has_execution == 1 OR Esql.has_paste_run == 1, "critical",
        Esql.ai_platform_alert_count >= 1, "high",
        "high"
    ),
    Esql.description = CONCAT(
        "Email to follow-up chain for ", identity_key,
        " | ", TO_STRING(Esql.email_alert_count), " email, ",
        TO_STRING(Esql.endpoint_alert_count), " endpoint, ",
        TO_STRING(Esql.ai_platform_alert_count), " AI-platform alerts",
        " | Execution: ", TO_STRING(Esql.has_execution),
        " | Paste-and-run: ", TO_STRING(Esql.has_paste_run),
        " | Gap: ", TO_STRING(Esql.time_gap_minutes), " min",
        " | Risk: ", TO_STRING(Esql.risk_score), " (2.0x chain multiplier)"
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Joins email, endpoint, and AI-platform alerts on one canonical identity and requires a follow-up alert after the first email alert. The previous version joined on raw `user.name`, which silently failed whenever the email gateway reported `jsmith@corp.example` and the EDR reported `CORP\jsmith`; the identity-resolution lookup is now a hard requirement, not an optional enhancement. The query builds `identity_alias` from whichever field the alert carries and resolves it to `canonical_user_id`.

Two 2026 lure shapes change the second stage:

- **Paste-and-run.** The user copies a command from a fake verification page and runs it. There is often no attachment and no click on a binary, so the endpoint alert is an interpreter or LOLBin execution with no file lineage back to the mail client. The rule therefore accepts any endpoint execution technique, and flags T1204.004 when your content maps it. See the paste-and-run priority in [Threat Priorities 2027](../../docs/threat-priorities-2027.md).
- **Content aimed at an AI assistant.** Email and calendar content can carry instructions addressed to an AI mail or calendar assistant. The follow-up stage is then an AI-platform alert for the same person (unusual tool call, data access, or outbound action by the assistant), not an endpoint alert. This branch is a design hypothesis: it depends on AI-platform audit telemetry being in the SIEM ([UC-25](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)), and on that telemetry naming the user the assistant acted for.

Phishing that leads to an identity-provider session (AiTM kits, device code phishing) without touching the endpoint belongs to CORR-5B.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Email alert, then endpoint execution technique or paste-and-run | Critical |
| Email alert, then AI-platform alert for the same person | High |
| Email alert, then any endpoint alert | High |

## Notes

- **Blind Spots:**
  - **Unresolved identities.** If neither alias resolves, `identity_key` falls back to the raw alias and the two stages may never meet. `Esql.user_aliases` showing a single form on every row is the symptom.
  - **Quarantined mail.** The email alert fires but the user never received the message; any later endpoint alert is coincidental. Mitigation: carry the delivery action in the email alert and down-weight quarantined messages.
  - **Unmanaged devices.** Execution on a personal device has no endpoint alert.
  - **Delayed execution.** Users who open the lure after 4 hours fall outside the window.

- **False Positives:**
  - **Phishing simulations.** Mitigation: exclude the simulation platform's campaign identifiers or sender infrastructure in the email base rule.
  - **Coincidental endpoint alerts.** A flagged email and an unrelated endpoint alert for the same person. Mitigation: severity stays high, not critical, unless an execution technique is present.
  - **User reports to the SOC.** Forwarding a suspicious message can create a second email alert. Mitigation: exclude the abuse mailbox as a recipient in the email base rule.

- **Tuning:**
  1. **Execution technique set** -- align with your endpoint rule pack's mappings.
  2. **Chain multiplier** (default: 2.0x) -- adjust from measured true-positive rate.
  3. **Lookback** -- 2 hours for fast campaigns, 8 hours for delayed-execution lures; budget the cost of the longer window.
  4. **AI-platform branch** -- disable by removing `"ai_platform"` from the domain filter until that telemetry exists.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `user.name`, `user.email`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`, `host.name`, `@timestamp`
- **Minimum data sources**: an email security integration and an endpoint integration; AI-platform audit logs for the assistant branch
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1)
- **Minimum volume**: 1+ email alert followed by 1+ endpoint or AI-platform alert for the same person within 4 hours

## Dependencies

- **Required**: `lookup-domain-map` with `email`, `endpoint`, and `ai_platform` values (schema in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag.
- **Required**: `lookup-identity-alias` keyed on `identity_alias` (one row per email address, UPN, or account name), returning `canonical_user_id`. See [identity-resolution-pattern.md](../identity-resolution-pattern.md) and [UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md).

## Validation

1. Trigger an email phishing alert for `jsmith@corp.example`. Within an hour, on `WS-FINANCE-04` as `CORP\jsmith`, run a benign test command from a simulated paste-and-run page so an interpreter execution alert fires. Expect one row for the canonical identity, severity critical, `Esql.user_aliases` listing both forms.
2. Repeat step 1 with the identity-resolution row removed. Expect no row, which demonstrates the dependency.
3. Close the email alert as "blocked" by the triage agent (workflow tag `ai-triage`) before step 1's endpoint alert. Expect the row to still fire with `Esql.ai_closed_count >= 1`.

## Elastic Comparison

Elastic ships email and endpoint detection rules in separate families, and LLM-based higher-order rules over users that are new in 2026. CORR-5E adds the deterministic, ordered email-to-execution pair over one resolved identity, plus an optional AI-assistant branch.

## Changelog

Changelog: 2026-12-30 -- Identity resolution made a hard dependency; added paste-and-run and AI-assistant follow-up stages; execution flagged by technique ID instead of tactic display name; closed alerts counted with `Esql.ai_closed_count`; vendor dataset lists replaced by the generic domain lookup; `kibana.alert.severity` replaces `signal.rule.severity`; Strategy text corrected (the old text described INLINE STATS the query did not use); output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
