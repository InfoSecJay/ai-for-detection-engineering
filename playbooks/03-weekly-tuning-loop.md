# Playbook 03: Weekly Tuning Loop

| | |
|---|---|
| Trigger | Weekly, same day each week |
| Owner | DE on duty (proposals and PRs); rule owner (approval) |
| Time | 2 to 3 hours |
| Uses | [UC-03](../use-cases/alert-analysis/03-automated-rule-tuning-recommendations.md) at A2, [TF-16](../transforms/tf-16-rule-alert-daily.md), [TF-01](../transforms/tf-01-entity-alert-daily.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md), [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md) |

## Outcome

- The top noisy rules for the week each have a decision: tune (PR merged), leave (reason recorded), or retire (PR merged).
- Every merged tuning change passed its positive test and an audit-mode replay against the last 14 days.
- The week's false-positive volume removed is recorded, with the true positives it would have removed (target: zero).

This is DEBMM Tier 2 "Continuously tuning and reducing false positives". The AI proposes (A2); a human approves every change.

## Steps

1. **Build the candidate list.**
   **Do:** from TF-16, list rules with at least 20 closed alerts in 30 days and a false-positive closure share above 80%. Add rules flagged "noisy" in the daily checks.
   ```esql
   FROM rule-alert-daily
   | WHERE day >= NOW() - 30 days
   | STATS closed = SUM(closed_count), fp = SUM(closed_fp_count), ai = SUM(ai_closed_count),
           alerts = SUM(alert_count) BY rule_id
   | WHERE closed >= 20
   | EVAL fp_share = ROUND(fp * 1.0 / closed, 2), ai_share = ROUND(ai * 1.0 / closed, 2)
   | WHERE fp_share >= 0.8
   | SORT alerts DESC | LIMIT 10
   ```
   **You should see:** up to 10 rules. If `ai_share` is above 0.5 for a rule, its false-positive evidence is mostly agent dispositions; require a human-closed sample before tuning it.

2. **Get the concentration picture.**
   **Do:** for each candidate, run the concentration query from [TF-01](../transforms/tf-01-entity-alert-daily.md#how-consumers-read-it) and list the top 5 entities, process names, and command lines behind its alerts.
   **You should see:** most noise comes from a few entities or one benign pattern. If the noise is spread evenly, an exclusion will not fix it; the rule logic is the problem (step 4b).

3. **Ask for proposals (AI, A2).**
   **Do:** give the UC-03 tuning assistant the rule file, the concentration output, 20 sampled closed alerts with dispositions, and the rule's positive test. Ask for at most two candidate changes, each as a diff, with the expected alert reduction and the reasons it would not hide a true positive.
   **You should see:** each proposal is narrow (a specific path, signer, parent, or service account by `identity_class`, never a broad wildcard), cites the sampled alerts it removes, and names what it would still catch.
   **Reject outright:** exclusions on a user name pattern, on a whole host group without a reason, on `process.name` alone for interpreters (`powershell.exe`, `python`), or any change to a critical or high rule's logic without the rule owner present.

4. **Decide per rule.**
   - **4a. Tune:** open a PR with the chosen diff. The PR description has: the 30-day numbers, the sampled alerts, the AI proposal (marked AI-assisted for UC-18 provenance), and why you accepted it.
   - **4b. Rewrite:** if noise is structural, open a backlog item for a logic change ([Playbook 04](04-new-detection-idea-to-production.md)); do not patch it with exclusions.
   - **4c. Retire:** if the rule has had no true positive in 180 days, has no unique coverage (check UC-06 coverage for its techniques), and costs more triage time than it saves, open a retirement PR with that evidence.
   - **4d. Leave:** record why (for example, "noise is the cost of covering T1003.001 on servers; volume accepted").

5. **Gate the PR.**
   **Do:** CI runs: schema validation, the rule's positive test (UC-26) must still fire, and an audit-mode replay of the changed rule over the last 14 days of data.
   **You should see:** positive test passes; replay shows the expected reduction; replay shows zero removed alerts that were closed as true positive. The burst and correlation guard from UC-03 shows no removed alert that contributed to a correlation alert.
   **If a true positive would be removed:** the change does not merge. Narrow it or drop it.

6. **Merge and watch.**
   **Do:** the rule owner approves and merges. Note the change in the rule's changelog.
   **You should see:** next week's TF-16 rows for that rule drop by roughly the predicted amount. If the drop is much larger than predicted, revert first and investigate.

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| A tuned rule misses a later incident | Exclusion too broad | Revert, add the incident as a fixture, record an FN in UC-01; this is a UC-03 demotion trigger if it was an auto-applied class |
| Proposals keep suggesting the same broad exclusion | Sampled alerts are not representative | Sample across entities, not only the top one |
| Disposition data is mostly agent closures | Triage agent is closing the rule's alerts | Tune from human-closed samples only; review whether the agent should be closing that class at all |

## What gets recorded

- One PR per tuned or retired rule, with numbers before, prediction, and (a week later) numbers after.
- A weekly line in the tuning log: rules reviewed, changes merged, alerts per week removed, true positives removed (should be 0).

## Going forward

After 90 days at A2 in one rule family with a revert rate under budget and zero removed true positives on the tuning golden set, the DE lead may propose A3 for a narrow, reversible exclusion class in that family ([Playbook 08](08-promote-or-demote-an-ai-use-case.md)). Until then, every change goes through steps 3 to 6.
