# Playbook 06: KEV Drop to Compensating Detection

| | |
|---|---|
| Trigger | A new CISA KEV entry or a critical advisory matches software on your estate (daily check, [Playbook 02](02-daily-detection-operations.md) step 5) |
| Owner | DE on duty runs the lane; the vulnerability management owner makes the patch decision |
| Time | Target: audit-mode rule within hours of the lane decision; promoted rule within one to two days. Set your own numbers and measure them |
| Uses | [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md), [TF-14](../transforms/tf-14-exposure.md), [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md), [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md), [CORR-5O](../correlation-rules/tier5-domain-specific/corr_5o_web_server_attack_chain.md) |

## Outcome

For every exposed host that cannot be patched inside the window: a behavioral rule scoped to those hosts is live, tested, with an expiry date, and the SOC knows what it watches and what it does not. When the hosts are patched, the rule retires itself through CI. The time from disclosure to live rule is recorded.

## Steps

1. **Confirm exposure (deterministic).**
   **Do:** `FROM lookup-exposure | WHERE MV_CONTAINS(exposure.cves, "CVE-XXXX-YYYY")` (or filter `vuln-findings-latest` by `vulnerability.id`). Join internet exposure and asset criticality.
   **You should see:** a host list with `exposure.internet_facing` and criticality. If the scanner has not run yet, use the inventory product and version match from UC-37's exposure join and mark the list provisional.
   **AI does not choose or trim this list.**

2. **Lane decision (human).**
   **Do:** ask the vulnerability management owner: can every listed host be patched or mitigated (disabled feature, WAF block) within 24 hours?
   **You should see:** a written yes or no, with the hosts that fall outside.
   **If yes for all:** stop. Record "patched inside window" and the time. No new rule.

3. **Consequence analysis (AI, A2).**
   **Do:** give the UC-37 assistant the advisory, the patch diff or fixed-version notes, the product's process names and install paths on your hosts, and the telemetry those hosts produce. Ask for the vulnerability class, entry point, the process that runs exploited code, and observable consequences, each citing the advisory or a diff hunk.
   **You should see:** two to five observable consequences you can map to fields you have, for example "a shell or interpreter child of the application service process", "a new file written under the web root by the service account", "outbound connection from the service process to a new destination".
   **Reject** any consequence without a citation, or one that needs telemetry those hosts do not send.

4. **Check for existing coverage.**
   **Do:** UC-19 search-before-create for each consequence across your repository.
   **You should see:** often a standing rule already covers it (for example generic web-shell behavior). Then the work is scoping: confirm the standing rule runs on these hosts and raise its severity for them via `lookup-exposure`, rather than writing a new rule.

5. **Draft the compensating rules (AI, A2).**
   **Do:** the assistant opens a draft PR with rules scoped to the exposed hosts through `LOOKUP JOIN lookup-exposure-window ON entity_name` (the per-advisory window record with `window.advisory_id` and `window.expires`), with an expiry date and a retirement condition ("all listed hosts show the fixed version in `vuln-findings-latest`").
   **You should see:** rules that are narrow by host scope and broad by behavior. Avoid IOC-only rules for the PoC's exact strings unless they are the cheapest accurate signal, and justify them in the description if so.

6. **Review and test.**
   **Do:** UC-18 review gate as in [Playbook 04](04-new-detection-idea-to-production.md) step 4. Then a positive test from a verified PoC in the isolated environment, or an emulation of the consequence if no PoC is verified. Then a retrospective run over the last 7 to 30 days on the exposed hosts.
   **You should see:** the positive test fires; the retrospective run shows the expected volume; any historical hit is investigated now as a possible pre-disclosure compromise.

7. **Deploy with expiry.**
   **Do:** merge; the rule goes live at its real severity on the exposed hosts. CI records the expiry. Write the hand-off note to the SOC and the remediation owner: exposed hosts, what the rules watch, what they do not cover, the expiry.
   **You should see:** the rule in TF-16 tomorrow; the hand-off note linked from the advisory ticket.

8. **Retire.**
   **Do:** a daily CI check compares the window record with `vuln-findings-latest`. When all hosts are fixed, it opens a PR that removes the rule. At expiry with hosts still exposed, it opens a review item instead; a human decides to extend (with a reason) or escalate the unpatched hosts.
   **You should see:** no compensating rule running past expiry without a recorded decision.

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Exposure list empty but the product is known to be deployed | Scanner coverage or naming mismatch | Use inventory matching; open a data quality ticket for the scanner |
| No telemetry from the exposed hosts for the consequence | Logging gap on appliances | Record the gap in the hand-off note; consider network-side detection (CORR-5O) and push for logging |
| PoC turns out to be non-functional | Generated or fake PoC | Remove tests built on it; re-test with emulation; this is a UC-37 demotion trigger if a rule shipped on it alone |
| Historical hit in step 6 | Possible exploitation before disclosure | Incident, not detection work; hand to the SOC lead immediately |

## What gets recorded

- The advisory ticket with: exposure list, lane decision, times (disclosure, decision, audit-mode rule, promoted rule, patched), hand-off note.
- The PR with consequence analysis citations, tests, and expiry.
- Monthly: median disclosure-to-rule time, rules past expiry (target 0). These feed the Tier 3 advancement criterion in the maturity model.

## Going forward

Replay five past advisories through this lane before relying on it, as UC-37's promotion evidence requires. The lane stays at A2: the model drafts, people decide asset scope, patch feasibility, deployment, and expiry.
