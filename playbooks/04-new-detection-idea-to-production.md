# Playbook 04: New Detection, Idea to Production

| | |
|---|---|
| Trigger | A backlog item is picked up (from UC-35 threat-landscape intake, an incident, a red-team finding, or a coverage gap) |
| Owner | The DE who picks it up; a second DE reviews |
| Time | 1 to 5 days of elapsed time; most of it is the audit-mode soak |
| Uses | [UC-35](../use-cases/strategic/35-threat-landscape-to-detection-backlog.md), [UC-19](../use-cases/rule-content-engineering/19-detection-rule-generation.md) at A2, [UC-18](../use-cases/rule-content-engineering/18-rule-quality-assessment.md), [UC-26](../use-cases/rule-content-engineering/26-continuous-detection-validation.md), [UC-15](../use-cases/rule-content-engineering/15-llm-investigation-guide-generation.md), [UC-36](../use-cases/rule-content-engineering/36-attack-detection-strategy-remapping.md) |

## Outcome

A rule in production that: does not duplicate an existing rule, reads fields that are actually populated, fires on a documented positive test, ran in audit mode for at least 7 days at an alert volume the owner accepted, has an investigation guide, ATT&CK and Detection Strategy mapping, and provenance (human, AI-assisted, or AI-generated). If any of those is missing, it is not done.

## Steps

1. **Frame the behavior, not the tool.**
   **Do:** write two sentences in the backlog item: the behavior to detect and the data source that shows it. Example: "A process whose parent is a coding agent reads cloud credential files. Source: EDR file events with process ancestry."
   **You should see:** a data source that exists in TF-17 with the needed fields populated. If not, this is an onboarding item first ([Playbook 07](07-onboard-a-log-source.md)).

2. **Search before you write (AI, A2).**
   **Do:** ask the UC-19 agent to search your own rule repository and the public corpora for existing coverage of this behavior and to return an overlap verdict: duplicate, extend an existing rule, or new.
   **You should see:** a grounding report listing the closest existing rules with IDs and why each does or does not cover the behavior.
   **If duplicate:** close the item and link the existing rule. If extend: change that rule instead (smaller diff, no new noise source).

3. **Draft the rule (AI, A2).**
   **Do:** the agent opens a draft PR on a branch with the rule (Sigma or ES|QL, per your repository), a positive test case, a negative test case, ATT&CK technique and Detection Strategy IDs, and `falsepositives` naming concrete scenarios. The agent writes only to the branch, never to the SIEM.
   **You should see:** the PR is marked AI-generated or AI-assisted; every field the query reads appears in TF-17 with a population rate above 90% for that dataset.

4. **Review like any other code (human).**
   **Do:** the reviewer checks: does the logic match the two-sentence behavior; is it scoped by inclusion, not a broad match plus a long allowlist; any substring or wildcard that over-matches (`*powershell*` matching `powershell_ise.exe`); severity calibrated to the alert, not the threat. UC-18 scoring runs in CI and posts its findings.
   **You should see:** reviewer approval with at least one real comment, or a stated "no changes needed". Silent approval of AI drafts is how bad rules ship.

5. **Prove it fires (UC-26).**
   **Do:** CI runs the positive test in the isolated test environment with a unique run marker; the assertion checks that this rule (and only the expected rules) fired with the expected entities.
   **You should see:** the run marker in the resulting alert; `lookup-rule-validation` ([TF-18](../transforms/tf-18-rule-validation.md)) shows the rule with a fresh `last_validated`.
   **If no test is possible:** say so in the PR and in the rule description. The rule can still ship, but it is marked untested and goes into the UC-26 backlog.

6. **Soak in audit mode.**
   **Do:** deploy with the rule enabled as a building block or at low severity with no paging, for 7 days. Alternatively replay it against the last 14 days of data first.
   **You should see:** daily volume in TF-16 within what the owner accepts (write the number in the PR before the soak starts). Sample 10 alerts; each one is explainable.

7. **Write the guide (AI, A2).**
   **Do:** generate the investigation guide with UC-15 from the rule, its tests, and the sampled soak alerts. The owner edits and approves.
   **You should see:** a guide with concrete pivots (queries, fields, what benign looks like here) rather than generic advice.

8. **Promote to production.**
   **Do:** raise severity to its real value, enable paging, merge the guide. Add the rule to `lookup-rule-inventory` with owner and a `review_by` date (one year for behavior rules; 90 days for CVE-specific or framework-fingerprint rules).
   **You should see:** the rule in tomorrow's TF-16 rows and in the daily check.

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Soak volume is far above the estimate | Scope too broad | Back to step 4 with soak samples; do not add exclusions to hit the number |
| Rule passes the test but never fires in the soak | Test environment differs from production telemetry | Compare field values between test and production events; often a missing field or a different parser |
| AI draft reads a field that does not exist | Agent did not check the schema | Reject the PR; this is a UC-19 demotion trigger if it merged |

## What gets recorded

- The PR (grounding report, tests, review comments, soak numbers, provenance label).
- The rule's `lookup-rule-inventory` entry with owner and `review_by`.
- The validation run in UC-26 results.

## Going forward

The monthly program review ([Playbook 09](09-monthly-review-and-quarterly-assessment.md)) reports first-30-day false-positive rate and test pass rate by provenance (human versus AI-generated). If AI-generated rules are worse, the review gate tightens; if they reach parity for a quarter, that is evidence for the UC-19 promotion gate.
