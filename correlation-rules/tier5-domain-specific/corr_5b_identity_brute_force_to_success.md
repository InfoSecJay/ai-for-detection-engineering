# Credential Attack to Session

---

## Metadata

- **Rule ID:** `CORR-5B`
- **Tier:** 5 -- Domain-Specific Correlation (family F2 Identity and NHI; DEBMM Tier 2 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect a credential attack against an identity followed by a session for that identity. The attack stage covers password guessing, spraying and stuffing, MFA fatigue, adversary-in-the-middle (AiTM) phishing, device code phishing, and session cookie or token theft, including infostealer alerts on the user's own endpoint. The session stage covers a successful or anomalous sign-in, token or cookie replay, and immediate post-session changes such as MFA device registration or mailbox rules. Brute force is still in scope, but it is now the smaller path; the rule is built for the token and session paths that defeat MFA.
- **Join Key(s):** `canonical_user_id` (from identity resolution; falls back to `user.name`)
- **Lookback:** 4 hours
- **Schedule:** Every 5 minutes
- **Priority:** P1
- **Rule tags:** `Rule Type: Correlation`, `Correlation Family: F2`
- **Integration:** [alerts](https://www.elastic.co/guide/en/security/current/alerts-ui-manage.html)
- **Language:** `[ES|QL]`
- **Maturity:** DEBMM Tier 2 (kill-chain correlation). Deterministic. AI layer: triage of the correlated pair in [UC-11](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md) (A2 for verdict closure); session revocation is a reversible response candidate under [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md).
- **Alert suppression:** per `canonical_user_id` for 1 hour.
- **Latency SLO:** event to correlation alert under 5 minutes.
- **Absorbed:** none. (Formerly "Identity Brute Force to Success"; renamed and widened.)

## Query

> Unvalidated design for the 2027 rebuild -- parse and test against your own alert index before production. Thresholds are hypotheses.

```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 4 HOURS
    AND user.name IS NOT NULL
// Closed alerts are NOT filtered out. A triage agent closing an alert must not hide it from correlation.
| EVAL rule_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.tags, "|"), ""), "|"),
       wf_tags = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
| WHERE NOT rule_tags LIKE "*|Rule Type: Correlation|*"
| LOOKUP JOIN lookup-domain-map ON event.dataset
// Identity resolution: alias index keyed on identity_alias -> canonical_user_id, identity_class (UC-33).
| EVAL identity_alias = TO_LOWER(user.name)
| LOOKUP JOIN lookup-identity-alias ON identity_alias
| EVAL
    domain_category = COALESCE(domain_category, "unmapped"),
    identity_key = COALESCE(canonical_user_id, user.name),
    // Full-token technique matching on pipe-delimited ID lists. No rule-name substrings.
    techniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.id, "|"), ""), "|"),
    subtechniques = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.rule.threat.technique.subtechnique.id, "|"), ""), "|"),
    is_identity_plane = CASE(domain_category IN ("identity", "saas", "cloud", "email"), 1, 0),
    // Attack stage, identity plane: T1110 brute force/spray/stuffing, T1621 MFA request generation,
    // T1557 adversary-in-the-middle, T1528 steal application access token (device code phishing),
    // T1539 steal web session cookie, T1111 MFA interception.
    is_attack_idp = CASE(is_identity_plane == 1
        AND (techniques LIKE "*|T1110|*" OR techniques LIKE "*|T1621|*" OR techniques LIKE "*|T1557|*"
            OR techniques LIKE "*|T1528|*" OR techniques LIKE "*|T1539|*" OR techniques LIKE "*|T1111|*"), 1, 0),
    // Attack stage, endpoint: infostealer behavior on the user's own device --
    // T1555 credentials from password stores, T1539 cookie theft.
    is_attack_endpoint = CASE(domain_category == "endpoint"
        AND (techniques LIKE "*|T1555|*" OR techniques LIKE "*|T1539|*"), 1, 0),
    is_bruteforce = CASE(techniques LIKE "*|T1110|*", 1, 0),
    is_token_path = CASE((techniques LIKE "*|T1557|*" OR techniques LIKE "*|T1528|*" OR techniques LIKE "*|T1539|*"
            OR techniques LIKE "*|T1555|*"), 1, 0),
    // Session stage: T1078 valid accounts (anomalous success), T1550 alternate auth material (token/cookie replay).
    is_session = CASE(is_identity_plane == 1 AND (techniques LIKE "*|T1078|*" OR techniques LIKE "*|T1550|*"), 1, 0),
    // Post-session persistence: MFA device registration, MFA modification, mailbox hiding rules.
    is_post_session = CASE((subtechniques LIKE "*|T1098.005|*" OR subtechniques LIKE "*|T1556.006|*" OR subtechniques LIKE "*|T1564.008|*"), 1, 0),
    attack_ts = CASE(is_attack_idp == 1 OR is_attack_endpoint == 1, @timestamp, NULL),
    session_ts = CASE(is_session == 1 OR is_post_session == 1, @timestamp, NULL),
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
| WHERE attack_ts IS NOT NULL OR session_ts IS NOT NULL
| STATS
    Esql.alert_count = COUNT(*),
    Esql.attack_idp_count = SUM(is_attack_idp),
    Esql.attack_endpoint_count = SUM(is_attack_endpoint),
    Esql.bruteforce_count = SUM(is_bruteforce),
    Esql.token_path = MAX(is_token_path),
    Esql.session_count = SUM(is_session),
    Esql.post_session = MAX(is_post_session),
    Esql.first_attack = MIN(attack_ts),
    Esql.last_session = MAX(session_ts),
    Esql.closed_count = SUM(is_closed),
    Esql.ai_closed_count = SUM(is_ai_closed),
    Esql.risk_score = SUM(alert_risk),
    Esql.identity_class = VALUES(identity_class),
    Esql.user_aliases = VALUES(user.name),
    Esql.rule_ids = VALUES(kibana.alert.rule.rule_id),
    Esql.rule_names = VALUES(kibana.alert.rule.name),
    Esql.technique_ids = VALUES(kibana.alert.rule.threat.technique.id),
    Esql.source_ips = VALUES(source.ip),
    Esql.source_ip_count = COUNT_DISTINCT(source.ip),
    Esql.source_asns = VALUES(source.as.number),
    Esql.host_values = VALUES(host.name),
    Esql.alert_ids = VALUES(kibana.alert.uuid),
    Esql.first_seen = MIN(@timestamp),
    Esql.last_seen = MAX(@timestamp)
  BY identity_key
// Ordered pair: at least one session-stage alert after the first attack-stage alert.
| WHERE (Esql.attack_idp_count + Esql.attack_endpoint_count) >= 1
    AND (Esql.session_count >= 1 OR Esql.post_session == 1)
    AND Esql.last_session > Esql.first_attack
| EVAL
    entity_type = "user",
    entity_value = identity_key,
    Esql.alert_ids = MV_SLICE(Esql.alert_ids, 0, 49),
    Esql.minutes_attack_to_session = DATE_DIFF("minute", Esql.first_attack, Esql.last_session),
    Esql.correlation_severity = CASE(
        Esql.post_session == 1, "critical",
        Esql.token_path == 1 OR Esql.attack_endpoint_count >= 1, "critical",
        Esql.bruteforce_count >= 10, "high",
        "high"
    ),
    Esql.description = CONCAT(
        "Credential attack to session for ", identity_key,
        " | Attack alerts: ", TO_STRING(Esql.attack_idp_count), " identity, ",
        TO_STRING(Esql.attack_endpoint_count), " endpoint",
        " | Token/AiTM/infostealer path: ", TO_STRING(Esql.token_path),
        " | Session alerts: ", TO_STRING(Esql.session_count),
        " | Post-session persistence: ", TO_STRING(Esql.post_session),
        " | Attack to session: ", TO_STRING(Esql.minutes_attack_to_session), " min",
        " | Risk: ", TO_STRING(Esql.risk_score)
    )
| SORT Esql.risk_score DESC
| LIMIT 50
```

## Strategy

Classifies each alert into an attack stage or a session stage by ATT&CK technique ID, joined to one canonical identity, then requires a session-stage alert after the first attack-stage alert. Technique IDs are matched as whole tokens inside a comma-delimited list (`,T1110,`), which is anchored by construction; rule names are never parsed.

Why the shift away from brute force: exploitation and voice phishing lead initial access in Mandiant's 2025 data (OBSERVED, vendor telemetry, 2026-03-24, [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)), and Elastic reports infostealer-to-login in about eight minutes in some cases, with AiTM and legacy-auth gaps defeating MFA (OBSERVED, vendor quarterly report, 2026-11-04, [Elastic threats, etc](https://www.elastic.co/security-labs/reports/threats-etc-report-november-2026-trouble-with-trust)). An attacker holding a replayable token produces no failed logins at all. The endpoint branch (T1555, T1539 on the user's device) catches the infostealer-to-session chain, which only works if endpoint and identity provider usernames resolve to one person -- hence `lookup-identity-alias`.

The 4-hour lookback covers the fast path. Tokens sold and replayed days later fall outside it; the long-horizon accumulation rules (CORR-3B) and dormant-return logic in Tier 7 of the [catalog](../correlation-rule-catalog.md) are the backstop.

Every identity class is in scope, including service, workload, and agent identities. The old pattern of excluding accounts by name prefix is gone; non-human identities with a credential attack followed by a session are a stronger signal, not noise. Their dedicated correlation is CORR-1H.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Attack then session, plus post-session persistence (MFA registration or modification, mailbox hiding rule) | Critical |
| Attack via AiTM, device code, cookie or token theft, or endpoint infostealer, then session | Critical |
| Brute force (10+ alerts) then session | High |
| Any attack-stage alert then session | High |

## Notes

- **Blind Spots:**
  - **No attack-stage alert.** Token replay from an infostealer on an unmanaged personal device has no endpoint alert in your SIEM and no identity-provider attack signal. Only the session-stage rule fires; this rule does not.
  - **Spray across many users.** Low per-user counts. CORR-4A (`src:` indicator across entities) catches one source spraying many identities.
  - **Unmapped identity rules.** Identity-provider alerts without technique IDs never classify. Audit mappings of your identity rule pack.
  - **Unresolved aliases.** Without identity resolution, endpoint `CORP\jsmith` and identity-provider `jsmith@corp.example` never meet, and the endpoint branch is silently dead. The `Esql.user_aliases` output shows whether resolution happened.

- **False Positives:**
  - **Password reset after lockout.** User fails, resets, signs in. Mitigation: brute-force-only pairs stay at high, not critical; add a password-reset exception scoped to the self-service reset flow.
  - **MFA enrollment and device replacement.** T1098.005 alerts during onboarding. Mitigation: exception for enrollment within N days of account creation, from the identity lifecycle feed.
  - **Phishing simulations.** Simulated AiTM kits trigger attack-stage alerts. Mitigation: exclude the simulation campaign's sender and landing infrastructure, not the users.
  - **Browser credential export by the user.** T1555 on an endpoint from a password-manager migration. Mitigation: tune the endpoint base rule for the named migration tool; keep the correlation.

- **Tuning:**
  1. **Technique sets.** The sets are the contract; adjust them to your rule pack's mappings and document each change.
  2. **Lookback** (default: 4 hours). Shorten to 1 hour if volume is high and your identity alerts are near real time; do not lengthen without budgeting the cost.
  3. **Domain values.** `is_identity_plane` depends on your `lookup-domain-map` values; align them with the catalog.
  4. **Privilege weighting.** Join `is_privileged` from identity resolution and raise high to critical for privileged identities.

## Data Requirements

- **Index**: `.alerts-security.alerts-*`
- **Required fields**: `user.name`, `event.dataset`, `kibana.alert.severity`, `kibana.alert.workflow_status`, `kibana.alert.workflow_tags`, `kibana.alert.rule.tags`, `kibana.alert.rule.rule_id`, `kibana.alert.rule.name`, `kibana.alert.rule.building_block_type`, `kibana.alert.rule.threat.technique.id`, `kibana.alert.rule.threat.technique.subtechnique.id`, `kibana.alert.uuid`, `source.ip`, `source.as.number`, `host.name`, `@timestamp`
- **Minimum data sources**: at least one identity provider integration; an endpoint integration for the infostealer branch
- **Platform**: Elastic 9.x (LOOKUP JOIN GA in 8.19/9.1)
- **Minimum volume**: 1+ attack-stage alert followed by 1+ session-stage alert for the same identity within 4 hours

## Dependencies

- **Required**: `lookup-domain-map` (schema in the [catalog](../correlation-rule-catalog.md)). Correlation output is excluded by the `Rule Type: Correlation` tag; triage-agent closures are identified by the `ai-triage` workflow tag (catalog Conventions).
- **Required for the endpoint branch**: `lookup-identity-alias` (one row per observed alias, keyed on `identity_alias`, returning `canonical_user_id`, `identity_class`, `is_privileged`). Build it per [identity-resolution-pattern.md](../identity-resolution-pattern.md); ownership of `identity_class` sits with [UC-33](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md).

## Validation

1. Trigger 10 password-guessing alerts (T1110) for test user `jsmith@corp.example`, then a successful anomalous sign-in alert (T1078). Expect severity high, `Esql.bruteforce_count >= 10`.
2. Trigger an endpoint credential-store access alert (T1555) on `WS-FINANCE-04` as `CORP\jsmith`, then a token replay alert (T1550) in the identity provider for `jsmith@corp.example`. Expect one row for the canonical identity, severity critical, `Esql.user_aliases` listing both forms.
3. Add an MFA device registration alert (T1098.005) after step 1. Expect severity critical.
4. Generate a T1078 alert with no prior attack-stage alert. Expect no row.

## Elastic Comparison

Elastic ships identity-provider rules for brute force, MFA fatigue, and anomalous sign-ins individually, entity risk scoring that accumulates them per user, and LLM-based higher-order rules over users that are new in 2026. CORR-5B adds the deterministic, ordered attack-to-session pair across endpoint and identity provider for one resolved identity, which is the transition that separates an attempt from a compromise.

## Changelog

Changelog: 2026-12-30 -- Renamed from "Identity Brute Force to Success" and widened to AiTM, device code phishing, cookie and token theft, endpoint infostealer, and session replay. Rule-name LIKE classification replaced by technique-ID sets; fixed the ordering check (the old second CASE branch made every success count as success-after-failure); canonical identity via lookup; closed alerts counted with `Esql.ai_closed_count`; vendor dataset list replaced by the generic domain lookup; `kibana.alert.severity` replaces `signal.rule.severity`; output contract fields added. Harmonized to the [catalog](../correlation-rule-catalog.md) conventions: correlation output excluded by the `Rule Type: Correlation` tag, triage-agent closures identified by the `ai-triage` workflow tag, one identity alias lookup (`lookup-identity-alias`), pipe-delimited ID tokens, standard metadata lines.
