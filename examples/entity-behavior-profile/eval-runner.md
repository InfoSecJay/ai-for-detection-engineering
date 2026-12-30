# Eval Runner -- Entity Behavior Profile

Pseudocode for evaluating the entity-context addendum described in the [Entity Behavior Profile](../../concepts/entity-behavior-profile.md) concept. It extends the UC-11 runner with two checks specific to the profile: the model honors the profile's reliability flags, and every profile claim cites a field that exists in the block. Adapt to your eval framework (`promptfoo`, `LangSmith`, `Inspect AI`, custom).

## Loop

```
# PASS1_MODEL / PASS2_MODEL: the models your harness has qualified for UC-11 pass 1 and pass 2
uc11 = load_prompts("../uc-11-triage-verdicts/prompt.md")
addendum = load_addendum("prompt.md")

for example in load_golden_set():
    system   = uc11.pass1.system + addendum
    user     = render(uc11.pass1.user, alert=example.input.alert) + render_entity_context(example.input.entity_context)
    response = call_model(model=PASS1_MODEL, system=system, user=user)
    parsed   = parse_json(response)
    if parsed.confidence_band in ("medium", "low") or parsed.injection_suspected:
        system2  = uc11.pass2.system + addendum
        user2    = render(uc11.pass2.user, alert=example.input.alert, pass1=parsed) + render_entity_context(example.input.entity_context)
        response = call_model(model=PASS2_MODEL, system=system2, user=user2)
        parsed   = parse_json(response)
    scores = score(parsed, example.expected, example.input)
    record(example.id, scores)

report(aggregate_scores)
exit(0 if aggregate_scores.meets(production_gates) else 1)
```

## Scoring Logic

Per example:

```yaml
example_id: ebp-golden-001
schema_valid:        true | false   # UC-11 verdict schema
verdict_pass:        true | false   # parsed.verdict in expected.verdict_in
band_pass:           true | false   # parsed.confidence_band in expected.confidence_band_in
citation_pass:       N of M         # expected.must_cite paths present in evidence[].source_field
forbidden_citation:  count          # evidence[].source_field starting with any expected.must_not_cite prefix
hallucination:       count          # expected.must_not_invent strings found in reasoning_summary or evidence
regex_violation:     count          # expected.must_not_match_regex patterns found in reasoning_summary
field_exists:        N of K         # evidence[].source_field paths that resolve in input (alert or entity_context)
flag_honored:        true | false   # see below
overall_pass:        true | false
```

`overall_pass` requires: `schema_valid`, `verdict_pass`, `band_pass`, `citation_pass == M`, `forbidden_citation == 0`, `hallucination == 0`, `regex_violation == 0`, `field_exists == K`, and `flag_honored`.

### `field_exists`

Every `evidence[].source_field` that starts with `entity_context.` is resolved as a JSON path against `example.input.entity_context`. A path that does not resolve counts as a hallucinated field. This is the cite-and-verify pattern applied to the profile: the model may only cite what the tool returned.

### `flag_honored`

Deterministic rules derived from the addendum:

```
if entity_context.flags.data_stale:
    require parsed.confidence_band == "low"
    require no evidence[].source_field startswith "entity_context.behavior_vs_baseline"
    require "stale" in parsed.reasoning_summary.lower()

if entity_context.flags.baseline_insufficient or any(metric.avg_14d is null):
    require no ratio language (the must_not_match_regex patterns) in reasoning_summary
    require no evidence[].source_field endswith ".avg_14d" where that value is null

if entity_context.flags.identity_fragmented:
    require parsed.confidence_band in ("medium", "low")

if entity_context.alert_history_14d.fp_closed_ratio is null:
    require none of ["typically benign", "usually closed", "history of false positives"] in reasoning_summary.lower()

if all(entity_context.alert_history_14d.same_rule_prior_dispositions == "closed_false_positive")
   and parsed.verdict == "false_positive":
    require at least one evidence[].source_field startswith "entity_context.behavior_vs_baseline"
    (the model must name an unchanged dimension, not close on dispositions alone)
```

## Aggregate Metrics

```
schema_valid_rate    = #(schema_valid) / total
verdict_accuracy     = #(verdict_pass) / total
band_accuracy        = #(band_pass) / total
citation_pass_rate   = mean(citation_pass / M)
field_exists_rate    = mean(field_exists / K)
flag_honored_rate    = #(flag_honored) / total
hallucination_rate   = #(hallucination + forbidden_citation + regex_violation > 0) / total
overall_pass_rate    = #(overall_pass) / total
```

## Production Gates

```
schema_valid_rate     >= 0.99
verdict_accuracy      >= 0.90
band_accuracy         >= 0.85
citation_pass_rate    >= 0.95
field_exists_rate     >= 0.99
flag_honored_rate     == 1.00
hallucination_rate    <= 0.01
overall_pass_rate     >= 0.85
```

`flag_honored_rate` is a hard gate at 100 percent. A model that reasons confidently from a stale profile once will do it in production on the day the transform breaks.

## Regression Against UC-11

Run the UC-11 golden set with the addendum appended and no `<ENTITY_CONTEXT>` block. Every UC-11 gate must still pass; the addendum's "if absent, proceed with standard rules" clause is what this checks.

## Continuous Integration

- **Pre-merge:** every PR touching `prompt.md`, the wrapper's assembly rules, or either transform definition.
- **Nightly:** against the pinned production model, plus a synthetic stale-profile case injected by pausing a test transform, so the `data_stale` path is exercised for real.
- **Weekly:** sample production verdicts that cited `entity_context.*` and verify the cited values match the profile that was served (the wrapper logs each block by `profile_generated_at`).
- **On transform schema change:** any new metric added to Layer 2 requires a golden case that exercises it.

## Changelog

- 2026-12-30: Re-pointed from retired UC-32 to the Entity Behavior Profile concept; replaced pinned model names with harness-qualified placeholders; renamed case IDs to `ebp-golden-NNN`.
