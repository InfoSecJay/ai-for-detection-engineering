# Playbooks: Running AI-Era Detection Engineering in Production

The use cases say *what* AI can do. The [maturity model](../maturity-model/README.md) says *how far* to trust it. These playbooks say **what a person does, on which day, with which query, and what they should see when it worked**.

Elastic is the reference SIEM in every playbook; the steps translate to any SIEM with scheduled rules, summary tables, and a case queue.

## How to read a playbook

Every playbook has the same parts:

- **Trigger, owner, time.** When it runs, who runs it, how long it takes.
- **Outcome.** What is true when it is done. If you cannot check the outcome, the playbook did not run.
- **Steps.** Each step says *Do* and *You should see*. If you do not see it, go to the failure table.
- **If something goes wrong.** Symptom, likely cause, action.
- **What gets recorded.** The artifacts that prove it ran (a PR, a case note, a register entry). Audits and the monthly report read these.

## Roles used

| Role | Who | Owns |
|---|---|---|
| DE on duty | Rotating detection engineer, one per week | Daily operations, health alerts, triage-agent sample review |
| DE lead | Detection engineering lead | Promotion decisions, monthly review, the delegation register |
| SOC lead | Shift lead | Queue, case creation from clusters, analyst feedback |
| Platform owner | SIEM administrator | Transforms, lookups, API keys, the nightly job |
| Use-case owner | Named engineer per AI use case | Golden set, metrics, demotion triggers for that use case |
| Data owner | Owner of an identity, asset, or vulnerability source | Lookup freshness for that source |

A small team folds these into two or three people. The roles still exist; write down who holds each.

## The playbooks

| # | Playbook | Trigger | Owner |
|---|---|---|---|
| [01](01-deploy-the-precompute-layer.md) | Deploy the precompute layer (transforms and lookups) | Once, then per new transform | Platform owner |
| [02](02-daily-detection-operations.md) | Daily detection operations check | Every working day, 20 minutes | DE on duty |
| [03](03-weekly-tuning-loop.md) | Weekly tuning loop with AI proposals | Weekly | DE on duty |
| [04](04-new-detection-idea-to-production.md) | New detection: idea to production | A backlog item is picked up | Any DE |
| [05](05-operating-the-triage-agent.md) | Operating the triage agent | Continuous, with daily and weekly checks | Use-case owner (UC-11) |
| [06](06-kev-drop-to-compensating-detection.md) | KEV drop to compensating detection | A new KEV entry or critical advisory affects your estate | DE on duty |
| [07](07-onboard-a-log-source.md) | Onboard a new log source | A new integration is requested | DE plus data owner |
| [08](08-promote-or-demote-an-ai-use-case.md) | Promote or demote an AI use case | Gate evidence ready, or a demotion trigger fires | DE lead |
| [09](09-monthly-review-and-quarterly-assessment.md) | Monthly program review and quarterly maturity assessment | First week of the month; first month of the quarter | DE lead |

## The production calendar

| Cadence | What runs | Playbook |
|---|---|---|
| Continuous | Transforms; correlation rules; triage agent at its approved level; transform health and quiet-source alerts | 01, 05 |
| Nightly | Transform reset and rebuild job; scheduled validation regression; golden-set regression against the pinned model | 01, 05 |
| Daily | Morning check: health, silence and surge, triage-agent sample, new KEV entries | 02, 05, 06 |
| Weekly | Tuning loop; false-merge sample of correlation clusters; triage-agent metrics | 03, 05 |
| Monthly | Program review; detection backlog refresh from threat landscape (UC-35) | 09, 04 |
| Quarterly | Self-assessment against the AI-Extended DEBMM; promotion and demotion review; transform cost review | 09, 08 |

## Where the AI is, and is not, in these playbooks

Every step that uses AI names its level (A1 Assist, A2 Propose, A3 Act within guardrails). Every step that changes production has a human approval or a pre-approved, reversible, test-covered class behind it. If a playbook step tempts you to let the AI do more than its stated level, that is a promotion, and promotions go through [Playbook 08](08-promote-or-demote-an-ai-use-case.md).
