# Contributing to AI for Detection Engineering

Thank you for your interest in contributing to this knowledge repo. This is a practitioner-maintained reference — contributions should reflect real-world experience with detection engineering, SOC operations, and applied AI/ML.

## What We're Looking For

- **New use cases** that follow the [use case template](use-cases/TEMPLATE.md) and honestly separate SIEM/SOAR work from AI work
- **Improvements to existing use cases** — better examples, corrections, additional platform references
- **Concept documents** that explain frameworks or methodologies relevant to AI in detection engineering
- **Tool and project references** — open source tools, research papers, vendor evaluations
- **Real-world implementation notes** — if you've built something described here, share what worked and what didn't

## Guidelines

### Be Honest About the AI Boundary

This repo's credibility depends on drawing a clear line between what is an AI problem and what is a SIEM/SOAR/data engineering problem. Every contribution must:

- Include a **"Prerequisites (What Your SIEM/SOAR Should Already Handle)"** section for any use case
- Include a **"Where AI Adds Value"** section that precisely describes the AI contribution
- Not claim AI is needed for: field parsing, log normalization, enrichment lookups, IOC matching, alert correlation by shared fields, rule format conversion, basic aggregation metrics, SOAR playbook execution, or threshold alerting

### Be Vendor-Agnostic

Built for Elastic, portable to any SIEM. Queries, transforms, and playbooks are written to deploy on Elastic Security (ES|QL, EQL, transforms, Kibana rules), and the EDR is always generic. State the logic in platform-neutral terms too (the key, the time bucket, the numbers kept), so a reader on another SIEM can rebuild it. New production workflows go in `playbooks/`; persisted baselines and lookups go in `transforms/`.

### Be Industry-Generic

No real industry vertical, country, region, company, or customer may appear as the environment being described in an example, narrative, benchmark table, or CTI sample. Use bracket placeholders (`[sector]`, `[region]`, `[org]`) or neutral phrasing. Threat-report citations may name what the source names; the environment in our examples never has a sector.

### Keep New Text ASCII

New and edited text uses plain ASCII: `--` for a dash, straight quotes, no arrows or emoji. Older files are not churned for punctuation alone.

### Cite and Date

Every external claim carries a source link and a date. Vendor numbers are labelled as claims. Threat facts are marked observed (an incident is cited) or predicted (a forecast).

### Be Specific and Operational

- No vendor marketing language
- No generic security theory
- Include concrete examples and output samples
- Reference real tools, schemas, and query languages

## How to Contribute

1. **Fork** the repository
2. **Create a branch** for your contribution (`git checkout -b add-use-case-XX`)
3. **Follow the templates** — use [TEMPLATE.md](use-cases/TEMPLATE.md) for new use cases
4. **Submit a pull request** with a clear description of what you're adding or changing

## Use Case Numbering

Use cases are numbered globally and numbers are never reused (UC-01 through UC-39 as of December 2026; retired numbers are listed in the mapping table in `use-cases/README.md`). If adding a new use case, use the next unused number (40 onward), include the template's Maturity Placement section, add it to the appropriate category directory, and add its row to both `README.md` and `use-cases/README.md`. Run the relative-link check before opening a pull request.

## Code of Conduct

Be respectful, constructive, and focused on making this resource better for the detection engineering community. Disagreements about technical approaches are welcome — keep them professional and evidence-based.

## Questions?

Open an issue or reach out to [Jay Tymchuk](https://github.com/InfoSecJay).
