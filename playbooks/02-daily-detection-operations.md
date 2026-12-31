# Playbook 02: Daily Detection Operations Check

| | |
|---|---|
| Trigger | Every working day, start of shift |
| Owner | DE on duty |
| Time | 20 minutes on a quiet day; findings become tickets, not same-hour fixes |
| Uses | [TF-17](../transforms/tf-17-datasource-health-hourly.md), [TF-16](../transforms/tf-16-rule-alert-daily.md), the transform health rule, [UC-01](../use-cases/alert-analysis/01-detection-performance-analytics.md), [UC-11](../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md), [UC-37](../use-cases/rule-content-engineering/37-exposure-window-compensating-detection.md) |

## Outcome

By the end of the check you can say, with evidence: data is arriving, the precompute layer is fresh, no important rule has gone silent or exploded, the triage agent's closures from yesterday were sampled and agreed with, and no new KEV entry affects your estate without an owner. Each problem has a ticket with an owner.

## Steps

1. **Precompute layer.**
   **Do:** open the Transform health rule; read the `precompute-job-log` entry from last night.
   **You should see:** no open transform health alerts; last night's job `ok` for every transform.
   **If not:** ticket to the platform owner. If a transform feeding the triage profile is down, confirm the profile reports `data_stale: true` (the agent then lowers confidence) and tell the SOC lead.

2. **Data arriving.**
   **Do:** check the "sources gone quiet" alerts from TF-17, then run the field-population drop query from [TF-17](../transforms/tf-17-datasource-health-hourly.md#how-consumers-read-it).
   **You should see:** no quiet sources; no field whose rate fell from above 90% to below 50%.
   **If not:** ticket to the data owner with the dataset, the hour it stopped, and which rules read it (from `lookup-rule-inventory`). This is a detection outage for those rules; say so in the ticket.

3. **Rule silence and surges (UC-01).**
   **Do:** run the silence and surge queries from [TF-16](../transforms/tf-16-rule-alert-daily.md#how-consumers-read-it). For each hit, run the UC-01 diagnosis (A2: the AI drafts a root cause from the metrics payload; you confirm it).
   **You should see:** each hit labelled with one of: data source problem (go to step 2's ticket), field change, rule change, real-world change (a new scanner, a patch wave), or possible attack.
   **If "possible attack" or the burst guard trips:** hand to the SOC lead as an incident lead, not a tuning item.
   **If "noisy":** add to this week's tuning list ([Playbook 03](03-weekly-tuning-loop.md)). Do not tune in the morning check.

4. **Triage agent sample (UC-11).**
   **Do:** pull 10 random alerts the agent closed yesterday (workflow tag `ai-triage`) plus every agent verdict with confidence under the escalation threshold that was closed anyway.
   ```esql
   FROM .alerts-security.alerts-default
   | WHERE @timestamp >= NOW() - 1 day AND kibana.alert.workflow_status == "closed"
   | EVAL wf = CONCAT("|", COALESCE(MV_CONCAT(kibana.alert.workflow_tags, "|"), ""), "|")
   | WHERE wf LIKE "*|ai-triage|*"
   // Alert UUIDs are random, so sorting on them gives an unbiased sample.
   | SORT kibana.alert.uuid | LIMIT 10
   | KEEP kibana.alert.uuid, kibana.alert.rule.name, host.name, user.name, kibana.alert.workflow_reason
   ```
   For each, read the agent's verdict note and its cited evidence. Mark agree or disagree in the sample sheet ([Playbook 05](05-operating-the-triage-agent.md)).
   **You should see:** agreement at or above the agreed rate; every cited piece of evidence traceable to a tool call.
   **If not:** a verdict citing evidence with no matching tool call is a demotion trigger. Stop and follow [Playbook 08](08-promote-or-demote-an-ai-use-case.md). Two disagreements in the sample: note it; two weeks above the threshold is also a trigger.

5. **Exposure.**
   **Do:** check whether any KEV entry added in the last 24 hours matches software on your estate (`FROM lookup-exposure | WHERE exposure.open_kev_count > 0`, compared with yesterday's list).
   **You should see:** no new exposed hosts, or each new one already has an owner.
   **If a new exposed internet-facing host appears:** start [Playbook 06](06-kev-drop-to-compensating-detection.md) today.

6. **Close out.**
   **Do:** post a three-line summary in the team channel: health (green or the tickets), rules (silent, surging, tuning candidates), AI sample (agree count out of 10).

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Everything looks quiet, including alert volume | The SIEM or the alerting pipeline itself is down | Check rule execution status first; escalate to the platform owner as an outage |
| Many rules silent at once on one source | Parser or integration upgrade | One ticket for the source, listing the rules; re-run validation for those rules after the fix (UC-26) |
| Agent sample shows the same wrong closure pattern | Missing context or a stale profile | Check `data_stale` on those alerts; if fresh, add the cases to the golden set and raise with the use-case owner |

## What gets recorded

- The daily summary post.
- Tickets with dataset, rule IDs, and owner.
- The triage sample sheet (alert ID, agent verdict, reviewer verdict, note).

## Going forward

If the check routinely takes longer than 30 minutes, the fix is upstream: more of step 3 belongs in automation (a dashboard over TF-16), or the noisy rules belong in the tuning loop. Do not skip steps to save time; skip a step only with a note saying why.
