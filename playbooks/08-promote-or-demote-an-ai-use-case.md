# Playbook 08: Promote or Demote an AI Use Case

| | |
|---|---|
| Trigger | Promotion: the use-case owner believes the gate evidence is met. Demotion: any demotion trigger fires (automatic or reported) |
| Owner | DE lead decides; the use-case owner prepares evidence; an accountable executive signs promotions to A3 |
| Time | Promotion: shadow period (30 days A1 to A2, 60 days A2 to A3) plus one review meeting. Demotion: immediate, review within 5 working days |
| Uses | [Maturity model gating rule](../maturity-model/README.md#the-gating-rule), [Roadmap promotion protocol](../maturity-model/roadmap.md#41-the-promotion-protocol), [Self-assessment Part C](../maturity-model/self-assessment.md#part-c----gating-rule-check), each use case's Maturity Placement table |

## Outcome

Every change in how much an AI use case is allowed to do is backed by evidence, signed, and written in the delegation register. Demotions happen the same day the trigger fires, without debate; the debate happens afterwards.

## The delegation register

One row per use case, kept in the repository (a Markdown or YAML file is enough):

| Field | Example |
|---|---|
| Use case | UC-03 tuning, rule family "Windows process creation" |
| Current level | A2 |
| Ceiling (from the use case) | A3 for the bounded exclusion class only |
| Evidence link | Golden-set run, shadow report, revert-rate query |
| Signed by | DE lead, accountable executive (A3 only) |
| Date, review date | 2027-03-01, 2027-06-01 |
| Demotion triggers | Copied from the use case's Maturity Placement table |
| Kill switch | Where it is and who can use it |

## Promotion steps

1. **Check the ceiling.**
   **Do:** read the use case's "AI delegation ceiling (2027)". If the requested level is above it, stop: the answer is no.
2. **Check the gating rule.**
   **Do:** run checks G1 to G6 in [Self-assessment Part C](../maturity-model/self-assessment.md#part-c----gating-rule-check) for the DEBMM behavior behind the use case. In short: the behavior must be at least Defined for A2 and Managed for A3 (G1); within the 2027 ceiling (G2); the tier below must be Repeatable for A2 and Defined for A3 (G3); the governance, evaluation, AI-stack security, and telemetry floors must hold (G4); irreversible or detection-blinding actions stay at A2 (G5); and the evidence is in the register (G6).
   **You should see:** the behavior's score with its evidence. If it is below, fix the foundation first; the promotion waits.
3. **Shadow.**
   **Do:** run the use case at the requested level in shadow: artifacts produced and graded, not used. 30 days for A1 to A2, 60 days for A2 to A3.
   **You should see:** the metrics named in the use case's "Promotion evidence", measured on the golden set and on shadow output.
4. **Review meeting (30 minutes).**
   **Do:** the use-case owner presents the evidence against each gate item, the failure cases found in shadow, and the kill switch test. The DE lead decides.
   **You should see:** each gate item marked met or not met. Any not met: no promotion, and a date to re-try.
5. **Canary, then widen.**
   **Do:** A3 starts on one rule family, alert class, or asset class. Widen after 30 days without a trigger.
6. **Record.**
   **Do:** update the register row with level, evidence, signatures, review date.

## Demotion steps

1. **Act.** When a trigger fires, the person who sees it uses the kill switch or sets the level down one step. They do not need permission.
2. **Tell.** Post in the team channel: use case, trigger, time, what was switched.
3. **Contain.** Find every artifact the use case produced since the last known-good point (closures, exceptions, rule changes) and review them. Revert anything wrong.
4. **After-action within 5 working days.** Cause, fix, new golden-set cases, and whether the use case returns to its previous level (through the promotion steps again) or stays down.
5. **Record** in the register.

## Program-level triggers (pause everything at A3)

From the [roadmap](../maturity-model/roadmap.md#43-program-level-demotion-triggers): analysts ignoring AI output; AI-attributed misses above the approved error budget; a model, prompt, or tool change without a passing regression; attempted manipulation of AI behavior; any agent-plane alert involving the program's own agents; correlation found filtered to open alerts; model spend at 2x estimate; a regulatory finding.

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Pressure to promote without shadow data | Workload | Promotion does not happen; offer a scoped A2 improvement instead |
| A demotion is argued away | Social pressure | The rule is demote first, discuss after; the DE lead enforces it |
| Nobody knows the current level of a use case | Register not maintained | The register is reviewed in every monthly review ([Playbook 09](09-monthly-review-and-quarterly-assessment.md)) |

## What gets recorded

The register, the evidence links, the after-action notes. Audits ask for exactly these.
