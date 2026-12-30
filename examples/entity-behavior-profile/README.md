# Entity Behavior Profile -- Example Implementation

Demonstrates the "one tool call, one context block" contract between deterministic entity precompute and an LLM triage step: a typed `get_entity_context` tool, the prompt addendum that teaches UC-11 to consume it, and golden cases that check the model honors the profile's own reliability flags instead of reasoning confidently from a stale or fragmented profile.

## Concept and Use Case Reference

Source concept: [Entity Behavior Profile](../../concepts/entity-behavior-profile.md) (formerly use case UC-32, retired 2026-12-30). Consuming use case: [UC-11: AI Triage and Investigation](../../use-cases/ai-assisted-triage/11-llm-triage-verdicts.md).

This example extends the [UC-11 triage verdict example](../uc-11-triage-verdicts/); it does not replace it. The UC-11 pass 1 and pass 2 prompts stay as they are. This example adds an `<ENTITY_CONTEXT>` block to the user prompt and a short system-prompt addendum.

## What's in This Directory

| File | Purpose |
|---|---|
| `README.md` | This file |
| `prompt.md` | Tool contract (input and output schema), the three queries the tool wrapper runs, and the system-prompt addendum for UC-11 |
| `golden-set.yaml` | Five cases that isolate the behaviors the addendum has to produce |
| `eval-runner.md` | Scoring logic, including two checks specific to this use case: flag honoring and profile-field citation |

## Engineering Patterns Used

From [where-ai-fails.md](../../concepts/where-ai-fails.md):

- [x] Cite-and-verify (evidence must name `entity_context.*` fields that exist in the block)
- [ ] Two-pass extract then reason (inherited from UC-11, not changed here)
- [x] Schema-constrained outputs (tool output schema is fixed; verdict schema is UC-11's)
- [x] Confidence-banded routing (flags force `confidence_band: low`)
- [x] Prompt caching (the addendum is part of the cacheable system prompt)
- [x] Tool-use with allow-list (exactly one tool, read-only, parameterized by canonical ID)
- [x] Untrusted-content delimiting (`<ENTITY_CONTEXT>` is data; `display_name` is attacker-influenceable)

## Model Choice

Same tiering as UC-11: a fast, inexpensive model for pass 1 routing and a stronger model for pass 2 borderline reasoning, each the one your evaluation harness has qualified. The profile does not change the model choice; it changes what the model is allowed to say.

## Cost Estimate

Per verdict, in addition to UC-11's cost:

- Input tokens (fresh): about 0.5 K for the context block
- Output tokens: unchanged
- Tool execution: three SIEM queries against small daily-grain indices, well under a second each

The profile replaces the ad hoc "prior alerts for this user" query UC-11 already assumes, so the net query cost is usually lower, not higher.

## How to Run

1. Deploy the two transforms and confirm `_transform/<id>/_stats` is green (see gotcha 6, silent transform failure, in the concept doc).
2. Implement `get_entity_context` as a wrapper that runs the three queries in `prompt.md` and assembles the JSON. In Elastic this is an Agent Builder ES|QL tool per query plus a small assembly step; in a SOAR it is one enrichment action.
3. Append the addendum in `prompt.md` to the UC-11 pass 1 and pass 2 system prompts.
4. Run the UC-11 golden set unchanged to confirm nothing regressed, then run this golden set.
5. Gate on the two new checks in `eval-runner.md` before enabling in production.

## Known Limitations

- The queries are written for Elastic ES|QL (the repository's reference SIEM) and named after Elastic indices. Other SIEMs need equivalent summary tables and a risk engine; they are not provided here.
- The golden set does not yet exercise the optional tempo and peer-comparison layers.
- The golden set covers five behaviors, not thirty cases. It is a starting point for the behaviors the addendum must guarantee, not a full evaluation set. Extend it with your own users and rules.
- No host-centric profile. The same shape applies with different metrics; add it after the user profile is stable.
- The example assumes `canonical_user_id` is already on alerts and telemetry (UC-33). Without it, every case here produces a fragmented profile.

## Changelog

- 2026-12-30: Re-pointed from retired UC-32 to the Entity Behavior Profile concept; removed pinned model names and non-Elastic platform references; noted untested optional layers.
