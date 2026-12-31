# Playbook 05: Operating the Triage Agent

| | |
|---|---|
| Trigger | Continuous once deployed; daily sample, weekly metrics, change control on every model or prompt change |
| Owner | UC-11 use-case owner; DE on duty runs the daily sample |
| Time | Daily 10 minutes (in [Playbook 02](02-daily-detection-operations.md)); weekly 1 hour |
| Uses | [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [entity behavior profile](../concepts/entity-behavior-profile.md) (TF-01 to TF-05), [Prerequisite 06](../prerequisites/06-agent-infrastructure.md), [validation harness](../concepts/validation-harness.md), [examples/uc-11-triage-verdicts](../examples/uc-11-triage-verdicts/README.md) |

## Outcome

The agent works at its approved level and no higher: A2 for verdicts (a human approves each close) and up to A3 for read-only investigation. Every closure it influences is tagged `ai-triage`, so correlation still counts it and audits can find it. Its precision, false-escalation rate, and audit agreement are known every week, and a regression stops it automatically.

## How it runs in production

```
Alert created
  -> policy layer: is this alert class in scope for the agent? (allowlist by rule ID; never critical
     rules, never alerts on the agent's own infrastructure)
  -> context: get_entity_context (one tool call; TF-01..TF-05 data; carries data_stale flags)
  -> agent (read-only tools only): verdict, confidence, cited evidence, recommended action
  -> verdict note written to the alert
  -> A2: analyst sees verdict in the queue, approves or overrides
       approve close -> actuator closes the alert AND adds workflow tag "ai-triage"
       override      -> analyst disposition recorded; case added to golden-set candidates
  -> correlation rules keep reading the closed alert (half weight), so a burst of agent closures
     still surfaces in Tier 3 and Tier 7
```

The reasoner never holds write tools. The actuator (a SOAR or workflow step) performs the close and writes the tag; the policy check sits in that step, not in the prompt.

## Before go-live (once)

- [ ] Golden set of at least 200 historical alerts with known dispositions across the in-scope rules, including true positives the agent must escalate and injection test cases (alert fields containing instructions).
- [ ] Shadow run: the agent runs on live alerts for 30 days, writing verdicts to a separate field only. Measure per-class precision and recall, false-escalation rate, and calibration per confidence band.
- [ ] Thresholds agreed and written in the delegation register: minimum precision on "benign", maximum false-escalation, maximum audit disagreement, tool error budget.
- [ ] The closure step writes `ai-triage` (test: close one alert through the actuator; `kibana.alert.workflow_tags` contains it).
- [ ] Kill switch tested: one setting returns every alert to the human queue within 5 minutes.
- [ ] Promotion signed through [Playbook 08](08-promote-or-demote-an-ai-use-case.md).

## Daily

1. **Sample** 10 agent-influenced closures (query in [Playbook 02, step 4](02-daily-detection-operations.md)). Record agree or disagree and why.
2. **Read errors:** tool call failures, timeouts, and verdicts produced while `data_stale` was true.
   **You should see:** tool errors under budget; stale-context verdicts carry lowered confidence and no close recommendation.
3. **Any cited evidence without a matching tool call:** stop, kill switch, Playbook 08. No exceptions.

## Weekly

1. **Metrics** (from the verdict log and TF-16):

   | Metric | Source | Target (set your own) |
   |---|---|---|
   | Human override rate on agent verdicts | Verdict log | Below the agreed rate |
   | False-escalation rate | Verdict log, analyst dispositions | Below the agreed rate |
   | Audit disagreement (daily samples) | Sample sheet | Below the agreed rate for 2 consecutive weeks |
   | Agent share of closures per rule | TF-16 `ai_closed_count / closed_count` | Watch for rules where it approaches 100% |
   | True positives the agent recommended closing | Incidents and FN triage | Zero |

2. **Feed the golden set:** add every override and every disagreement from the samples. Remove nothing without a reason.
3. **Rules where the agent closes nearly everything:** these are tuning candidates, not agent wins. Send them to [Playbook 03](03-weekly-tuning-loop.md); a deterministic exclusion is cheaper and auditable.

## Change control

Any change to the model, model version, prompt, tool set, entity profile schema, or in-scope rules:

1. Re-run the full golden set and the injection cases against the change.
2. Compare with the last accepted run. Any metric worse than its threshold blocks the change.
3. Deploy the change in shadow for 7 days if the golden set passes but the change is large (new model family).
4. Record the run in the delegation register.

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Verdict cites evidence with no tool call | Hallucinated evidence | Kill switch; Playbook 08 demotion; add the case to the golden set |
| Override rate rises over a week | Model drift, new alert patterns, or stale profile | Check `data_stale` share first; then re-run the golden set on the pinned model |
| An injected instruction in a log field changed a verdict | Prompt-injection weakness | Kill switch; demotion; fix input handling; add the case permanently |
| Correlation alerts drop after go-live | A rule filters to open alerts | Check correlation queries read all workflow states (catalog convention 1); this is a program-level demotion trigger |
| Agent closes alerts on its own infrastructure | Scope allowlist wrong | Remove from scope immediately; agent-plane alerts are always human-handled |

## What gets recorded

- Verdict log (alert ID, verdict, confidence, tool calls, evidence references, approver, final disposition).
- Daily sample sheet; weekly metrics line; golden-set changes in the repository.
- Delegation register entries for every change and every promotion or demotion.

## Going forward

A2 verdict closure is the 2027 ceiling for UC-11. Alert classes that look safe to close without a human are turned into deterministic exceptions through the tuning loop; they do not become A3 agent closures.
