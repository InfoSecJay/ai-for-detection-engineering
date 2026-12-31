# Playbook 07: Onboard a New Log Source

| | |
|---|---|
| Trigger | A new integration is requested (new product, new cloud account type, AI agent hooks, MCP gateway) |
| Owner | DE (mapping, rule impact); data owner (access, retention, cost) |
| Time | 1 to 3 days for a source with a prebuilt integration; 1 to 2 weeks for a custom source |
| Uses | [UC-27](../use-cases/rule-content-engineering/27-log-source-onboarding.md) at A2, [TF-17](../transforms/tf-17-datasource-health-hourly.md), `lookup-domain-map`, [Prerequisite 01](../prerequisites/01-data-foundations.md) |

## Outcome

Events from the source arrive with the ECS fields the detections need, populated at a measured rate; the source has a domain in `lookup-domain-map`; TF-17 monitors it; the rules that should read it are enabled or listed as backlog; and a mapping test in CI fails if a parser change breaks a field.

## Steps

1. **Define why.**
   **Do:** list the detections or use cases this source serves (rule IDs, correlation rules, the entity profile) and the fields they need. Without this list, do not onboard; you will pay for data nobody reads.
   **You should see:** a short table: field, needed by, required or optional.

2. **Prebuilt or custom.**
   **Do:** if the SIEM has a maintained integration, use it (check the integrations catalog first; the ones this repository already relies on are in the [integration map](../transforms/integrations.md)). Otherwise collect 100 to 1,000 representative sample events (sanitized) and ask the UC-27 assistant (A2) to draft the ingest pipeline and the field mapping to ECS, noting fields it cannot map.
   **You should see:** a mapping document (source field, ECS field, transform, owner) and a draft pipeline. Fields with no good ECS target are listed, not forced.

3. **Mapping tests.**
   **Do:** add a fixture per event type to CI: sample in, expected ECS document out. The pipeline merges only when all fixtures pass.
   **You should see:** CI green on the fixtures; one deliberately broken sample fails.

4. **Identity and entities.**
   **Do:** make sure user and host fields resolve. Create the data stream's `@custom` ingest pipeline with one line that calls `identity-stamp`, and add `canonical_user_id` to its `@custom` component template ([integration map, section 10](../transforms/integrations.md#10-stamping-canonical_user_id-at-ingest-the-custom-pipeline)). If the source logs users in a form no directory holds, add that alias form to the Entity Analytics `@custom` pipeline or to `identity-extra` ([TF-12](../transforms/tf-12-identity-alias.md)). Lowercase `host.name` to match the CMDB inventory ([TF-19](../transforms/tf-19-asset-inventory.md)).
   **You should see:** in a day of data, the share of events with `canonical_user_id` at or near the target for that source.

5. **Domain and health.**
   **Do:** add the dataset to `lookup-domain-map` (file in Git, reviewed) with its `domain_category`. Add the source's key fields to TF-17's watch list.
   **You should see:** the dataset in `datasource-health-hourly` within an hour, with field population at the expected rates. Correlation rules now count it as a domain, not as `unmapped`.

6. **Rules.**
   **Do:** enable the prebuilt or repository rules that read the source, in audit mode first ([Playbook 04](04-new-detection-idea-to-production.md) steps 5 to 8 for new ones).
   **You should see:** rules firing at expected volume, or a recorded reason why a rule stays disabled.

7. **Retention and cost.**
   **Do:** set retention to at least the longest window any consumer uses (correlation lookback, transform history, hunting needs). Record daily volume and cost.
   **You should see:** the number in the data owner's cost sheet; retention meets the transforms' requirements ([transforms README](../transforms/README.md#conventions-used-by-every-transform-here)).

## If something goes wrong

| Symptom | Likely cause | Action |
|---|---|---|
| Field population lower than in samples | Samples not representative; optional fields | Collect samples across event types and time; mark optional fields |
| A later parser upgrade empties a field | Upstream change | TF-17 drop alert fires; UC-27 drift diagnosis (A2) names the affected rules; fix the pipeline; re-validate those rules (UC-26) |
| Source counted as `unmapped` in correlation | Domain map not updated | Add the row; correlation counts it from the next run |

## What gets recorded

- Mapping document, pipeline, fixtures in the repository.
- `lookup-domain-map` change and TF-17 watch-list change in the same PR.
- The table from step 1, kept with the source, so a future decommission knows what breaks.

## Going forward

Every parser or integration upgrade re-runs the fixtures in CI and is followed by the UC-26 regression for the rules that read the source.
