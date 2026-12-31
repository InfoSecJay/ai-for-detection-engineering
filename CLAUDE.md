# ai-for-detection-engineering -- project directives

Knowledge repo (Markdown only, no code). Public on GitHub. The global
~/.claude/CLAUDE.md still applies; this file adds repo-specific rules and
wins on anything repo-specific.

## Content rules (non-negotiable)

- INDUSTRY GENERIC. No real industry vertical, country, region, company, or
  customer may appear as the environment being described in any example,
  narrative, benchmark table, CTI sample, or executive report. Use bracket
  placeholders (`[sector]`, `[region]`, `[org]`) or neutral phrasing ("a
  large enterprise", "the environment", "peer organizations"). Angle-bracket
  placeholders are fine inside code blocks only; GitHub strips unknown tags
  from prose. Fictional
  entities only: `CORP\jsmith`, `jsmith@corp.example`, `WS-FINANCE-04`.
  Vendor product names are fine when illustrating a platform feature.
  Threat-report citations may name the sectors the source names; the
  environment in our examples never has one.
- ASCII only in new and edited text. No em dashes, smart quotes, ellipses,
  arrows, or emoji. Use `--` for a dash. Older files predate this rule; do
  not churn them for punctuation alone.
- Built for Elastic, portable to any SIEM. Queries, transforms, lookups, and
  playbook steps are written to deploy on Elastic Security (ES|QL, EQL,
  transforms, Kibana rules); the EDR is always generic (no EDR product names
  in examples). Every artifact also states its logic in platform-neutral terms
  (key, time bucket, numbers kept) so it ports. In use-case prose write "for
  example, in Elastic ...". Mark ES|QL and transform features newer than 9.1
  "verify against release notes".
- Concrete over abstract. Operational content says who does what, when, with
  which query, and what they should see. New workflows go in `playbooks/`
  using its fixed shape; anything a rule or the triage agent reads that must
  be persisted gets a transform in `transforms/` (ES|QL cannot write).
- Honest boundary. Every use case carries "Prerequisites (What Your
  SIEM/SOAR Should Already Handle)" and "Where AI Adds Value". If the AI
  contribution cannot be separated from the deterministic foundation, it is
  not a use case for this repo.
- Evidence. Every external claim carries a source link and a date. Vendor
  numbers are labelled as claims. Threat facts are marked observed (incident
  cited) or predicted (forecast).
- Use case docs follow `use-cases/TEMPLATE.md`, including the Maturity
  Placement section (DEBMM tier, A0-A4 delegation ceiling). Numbering is
  global and never reused; retired numbers are listed in the mapping table in
  `use-cases/README.md`. Categories: alert-analysis, posture-assessment,
  ai-assisted-triage, rule-content-engineering, strategic.
- `maturity-model/README.md` (the AI-Extended DEBMM) is the spine. New or
  changed content must agree with it.

## Layout

- `use-cases/<category>/NN-slug.md` -- authored use cases. The index lives
  in both `README.md` and `use-cases/README.md`; keep them in sync.
- `maturity-model/` -- the 2027 maturity model, reference architecture,
  roadmap, and self-assessment.
- `concepts/` -- shared frameworks referenced by several use cases.
- `correlation-rules/` -- ES|QL correlation catalog (Tier 1-8, including
  agentic tempo and agent plane) plus patterns.
- `transforms/` -- Elastic transforms (TF-NN) that build every baseline,
  history, and lookup the rules and profile read; README holds conventions,
  the nightly job, and other-SIEM equivalents.
- `playbooks/` -- production workflows (NN-slug.md): trigger, owner, outcome,
  steps with "you should see", failure table, records.
- `prerequisites/` -- six pillars of an AI-ready SOC.
- `docs/` -- operations docs, research reviews, threat priorities.
- `references/` -- reading list, vendor landscape, tools and projects.
- `examples/` -- prompts, golden sets, eval scaffolding per use case.
- Internal, gitignored: `docs/project-prompt.md`, `correlation-rules/TODO.md`,
  `docs/2026-q1q2-research-review.md`.

## Verification before every commit

- Relative links resolve (see CONTRIBUTING.md link check).
- New or edited files are ASCII. Check with:
  `python -c "import sys,re;[print(i+1,l.rstrip()) for i,l in enumerate(open(sys.argv[1],encoding='utf-8')) if re.search(r'[^\x00-\x7F]',l)]" <file>`
  (empty output means clean; `grep -P` is unreliable under Git Bash locales).
- Confidentiality grep is empty: search `use-cases concepts docs README.md`
  for industry-vertical and country adjectives in example text.
- README use-case count matches the number of `use-cases/*/[0-9]*.md` files.

## Git

- Branch per change set; never commit to main. Conventional Commits, one
  intent per commit. Add files by name. Pushing a branch is routine; opening
  a PR is not.
