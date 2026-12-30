# Pillar 3: SOC Human Element and Skills

> **Core principle:** "Cultivating a culture of augmentation, redefining analyst roles, providing training for human-AI collaboration, and embracing a leadership mindset that accepts probabilistic outcomes." (Chuvakin's AI-ready SOC framing; see the [Prerequisites overview](README.md).)

Pillars 1 and 2 are about data and process -- things you can engineer. Pillar 3 is about people. If leadership expects AI to be deterministic, analysts fear replacement, reviewers are swamped by AI output, or nobody is accountable for AI decisions, the deployment fails regardless of data and process quality.

In the [2027 Maturity Model](../maturity-model/README.md) this pillar is hard from Tier 1 and gates delegation directly: A2 needs trained reviewers with planned capacity, A3 needs an approved error budget, and Tier 3-4 programs need a junior development path that is not review-only. It is the "People" row of the model's cross-cutting dimensions.

What changed for 2027:

- **The analyst became a reviewer, and reviewing is the bottleneck** (section 3.3). AI output scales; human verification does not.
- **Review-only roles harm junior development** (section 3.4).
- **The ratio is moving toward engineers** (section 3.5). Detection-as-code, agent supervision, and evaluation are engineering work.
- **The skills gap is in software engineering, not prompting** (section 3.6).

---

## 3.1 Leadership Must Accept Probabilistic Outcomes

### The Fundamental Problem

Deterministic tooling gives binary answers: the signature matched or it didn't. AI gives probabilistic ones: "this alert is likely a false positive based on similar cases." Many security leaders want AI but expect it to be right every time. When it makes a mistake -- and it will -- they pull the plug and declare AI "not ready." That is a leadership maturity problem, not a technology problem.

### The AI Error Budget

Borrow from SRE: define a **CISO-approved AI error budget** per workflow before deployment.

**Example AI error budget for a triage agent (illustrative values; set yours from your golden set and baseline):**

| Metric | Threshold | What It Means |
|--------|-----------|---------------|
| False closure rate (AI closes a real threat) | < 2% of true positives in the sampled audit | The costly error; a breach demotes the workflow |
| False escalation rate (AI escalates benign) | < 15% | Escalating everything saves no one time |
| Agent-closure accuracy | > 98% on sampled audit | Of alerts the agent closes without a human, at least 98% must be right |
| Unsupported claims | 0 tolerated in sampled audit | Any verdict citing evidence the agent never queried is a defect |
| Confidence calibration | Within 5 points | When the agent says 90%, it is right 85-95% of the time |
| Over-containment (Tier 4 only) | Set per action class | Containments later judged unnecessary ([Pillar 5](05-metrics-and-feedback.md)) |

Why it matters:

1. **It gives the team a standard.** Without a budget, every AI mistake triggers a "shut it down?" debate. With one, the question is "are we within budget?"
2. **It forces risk-based thinking.** Is a 2% miss rate acceptable? Compared to what? Most teams have never measured the human miss rate either.
3. **It creates accountability and a demotion trigger.** The team deploying the agent owns the budget. A breach drops the workflow one delegation level automatically ([Roadmap](../maturity-model/roadmap.md)).

### How to Get Leadership Buy-In

Frame deployment as a controlled experiment:

- "We run the triage agent in parallel with analysts on one alert category for 90 days and compare dispositions against the golden set before it gets any authority."
- "Here is the error budget. If the agent exceeds it, we reduce scope or stop. If it meets it, we move from A1 to A2 for that category."
- "The baseline is our current performance. The agent has to match or beat that, not be perfect."

What not to say: "AI will replace L1 analysts"; "AI will handle all our alerts"; "the AI is very accurate" without numbers and a method.

---

## 3.2 Accountability: A Person Always Owns the Outcome

"The analyst is the one responsible for the actions they take, not the AI" (Allie Mellen, PRACTITIONER-OPINION, 2025-05-21, [Tines Q&A](https://www.tines.com/blog/autonomous-soc-forrester-q-a/)). Chuvakin argues for humans "on" the loop rather than "in" it for routine work, with governance owned by people (PRACTITIONER-OPINION, 2025-12-03, [Google Cloud CISO blog](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396)). Both positions require a named human owner for every agent and every AI workflow ([Pillar 6](06-agent-infrastructure.md) records the owner on the agent's identity).

### RACI for AI-Assisted Decisions

| Decision | Responsible | Accountable | Consulted | Informed |
|----------|-------------|-------------|-----------|----------|
| Agent proposes closing an alert (A2) | Triage agent | Approving analyst | Detection Engineering | SOC Manager (dashboard) |
| Agent closes an alert in an approved class (A3) | Triage agent | Workflow owner | Detection Engineering | Sampled reviewers |
| Agent opens a rule PR | Authoring agent | Reviewing detection engineer | Threat Intel | DE Lead |
| Agent recommends containment | Response agent | Incident commander | Asset owner | SOC Manager |
| Pre-authorized reversible containment (Tier 4) | Playbook (actuator) | Policy owner (Pillar 2) | Asset owner (post-review) | SOC Manager, CISO |
| Error budget exceeded | Agent supervisor | SOC Manager | CISO | All analysts |
| Prompt, model, or tool change | AI logic editor | DE Lead | SOC Manager | Analysts |

**The critical question:** when an agent auto-closes a real incident, who is accountable? If you cannot answer, you are not ready to deploy the agent. The AI is never accountable; it is a tool.

---

## 3.3 The Reviewer Role and the Verification Burden

### What Changes for L1 Analysts

**From:** repetitive triage of high-volume, low-complexity alerts following documented procedures.

**To:** reviewing AI decisions, handling what the AI could not resolve, and feeding structured corrections back.

| Old L1 Task | New L1 Task |
|-------------|-------------|
| Read alert, follow runbook, close or escalate | Review the agent's triage summary and the evidence behind it; approve or reject |
| Manually enrich alerts | Check that the enrichment the agent cites was actually queried |
| Write freeform investigation notes | Correct the agent's structured case data |
| Handle all alerts regardless of complexity | Handle alerts the agent marked low confidence, plus a random sample of its closures |
| None | Give structured feedback with a reason code |

### Reviewing is harder than it looks

Chuvakin's point: hallucination turns analysts from operators into reviewers, and reviewing is harder, especially for juniors (PRACTITIONER-OPINION, 2025-12-03, link above). A reviewer has to detect a confident, well-written wrong answer without having done the work that would reveal it. The same dynamic hit open source in 2026: curl ended its paid bug bounty because AI-generated reports swamped triage (OBSERVED, 2026-01, [The Register](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/)). Inside detection engineering, LLM-drafted Sigma reached high syntax validity but low exclusion parity (reported 95.9% vs 8.9%) (OBSERVED research, 2025, [CTID SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf)) -- exactly the defect a quick review misses.

What reviewers need:

1. **Evidence, not prose.** Every agent verdict links the queries and tool results behind it. A reviewer checks the evidence first and reads the narrative second. A claim with no tool call behind it is a defect, not a judgment call.
2. **Planned capacity.** Each AI workflow states its weekly artifact volume and the reviewer hours it consumes. When the queue exceeds capacity, throttle generation; never lower the review bar ([Pillar 2, section 2.5](02-process-maturity.md#25-verification-process-for-ai-produced-artifacts)).
3. **Protection against rubber-stamping.** Track override rates; seed known-wrong agent outputs periodically to check that reviewers catch them ([Pillar 5](05-metrics-and-feedback.md)).
4. **Trajectory review skills.** At Tier 3, reviewers and agent supervisors read an investigation trajectory (which tools, in what order, what was skipped), not only the verdict ([Validation Harness](../concepts/validation-harness.md)).

### Roles that emerge

**AI logic editor:** maintains the structured procedures and judgment criteria agents follow, versions prompts and agent configs, analyzes systematic errors, and bridges detection engineering and AI operations.

**Agent supervisor:** monitors agent KPIs, triggers intervention and demotion when budgets are exceeded, runs the kill switch, and owns agent lifecycle (versioning, rollback). [UC-20](../use-cases/strategic/20-analyst-workflow-optimization.md) is this role's analytics.

These do not need dedicated headcount at first; they can be explicit responsibilities of senior staff. But someone must own them by name.

---

## 3.4 Junior Development Must Not Be Review-Only

If juniors only approve or reject AI output, they never build the investigative judgment that makes a good reviewer. That is a slow-motion capability loss: in three years nobody on the team can do the work the agent does, or tell when it is wrong. Chuvakin flags that reviewer roles are harder for juniors (link above); the community debate on whether "AI replaces L1" is unresolved and the evidence is weak either way (vendors say yes; Mellen says tiers are optional but analysts stay accountable).

A development path that is not review-only:

| Practice | What it builds |
|---|---|
| **Shadow investigations.** Juniors work a share of alerts from scratch before seeing the agent's verdict, then compare | Independent judgment; a measure of where the agent and the human differ |
| **Rotation into detection engineering.** Juniors write, test, and tune rules in the detection-as-code pipeline, with AI as A1 assist | Engineering skill; understanding of why alerts exist |
| **Golden-set curation.** Juniors label and defend cases for the [Validation Harness](../concepts/validation-harness.md) | Deep reading of hard cases; ownership of the quality bar |
| **Purple-team participation.** Juniors run emulation and triage the resulting alerts and misses | False-negative intuition (DEBMM Tier 3) |
| **Agent-off drills.** Periodic shifts or exercises with agents disabled | Resilience when the agent or its provider is unavailable or refuses ([Pillar 6, section 6.9](06-agent-infrastructure.md#69-a-self-hosted-model-available-for-incident-response-tier-3)) |

Make the path explicit in job descriptions and performance goals. "Number of AI verdicts approved" is not a development metric.

---

## 3.5 Engineers and Analysts: the Ratio Is Shifting

Gartner predicts SOCs will have 50% more engineers than analysts by 2028 (PREDICTED, analyst claim via press coverage, [BleepingComputer](https://bleepingcomputer.com/news/security/gartner-predicts-socs-will-have-50-percent-more-engineers-than-analysts-by-2028)). Treat the number as a forecast, not a target; the direction matches what this model requires. The work that grows in an AI-age program is engineering work:

- Detection-as-code: rules, tests, CI, signing ([Pillar 4](04-technology-stack.md), [Pillar 2](02-process-maturity.md)).
- Data engineering: mapping layers, field-population monitoring, latency SLOs ([Pillar 1](01-data-foundations.md)).
- Agent engineering: tools, scoped credentials, gates, audit logs ([Pillar 6](06-agent-infrastructure.md)).
- Evaluation: golden sets, trajectory grading, regression gates ([Validation Harness](../concepts/validation-harness.md)).

Plan the ratio by tier rather than by headcount target: at Tier 1-2 most analysts should spend part of their time in engineering work; at Tier 3-4 the model expects engineers to outnumber analysts (the "People" dimension in the [maturity model](../maturity-model/README.md)). An analyst who can write a tested rule or a golden-set case is worth more to an AI-age program than one who can clear more alerts.

---

## 3.6 The Skills Gap

Survey data from 2026 points at engineering and integration, not model access. All figures below are secondary summaries; the primary SANS reports are gated.

- SANS State of Detection Engineering 2026 (n=307, with Anvilogic): about 83% use AI tools but 42% trust them for core work such as tuning; 62% use version control for detections, 58% peer review, 42% full CI/CD; top barriers are time and resources (72%) and skills (61%); only 13% report high software engineering proficiency (OBSERVED survey, secondary, 2026-06-03, [SANS](https://www.sans.org/white-papers/state-detection-engineering-2026), [Anvilogic summary](https://www.anvilogic.com/report/state-of-detection-engineering); verify against the SANS PDF).
- SANS 2026 SOC Survey: about 79% of SOCs use AI or ML tools but only 36% have integrated them into a defined workflow (OBSERVED survey, secondary, 2026-06, [Elastic summary](https://www.elastic.co/resources/security/report/sans-soc-survey-insights-2026)).

Read together: teams have AI, but most lack the engineering substrate (CI/CD, tests, version control) that makes AI output safe to accept. Training priorities follow:

1. **Software engineering for detection:** Git workflows, CI, writing positive and negative tests, reading diffs. This is the gap the survey names.
2. **Evaluating AI output critically:** checking evidence against claims, spotting confabulated details, understanding what a confidence score does and does not mean.
3. **Structured feedback:** disagreeing with an agent using a reason code that feeds tuning, not "the AI was wrong."
4. **AI limitations and adversarial pressure:** agents lack context they were not given; log and alert content can carry prompt injection ([Adversarial AI Considerations](../concepts/adversarial-ai-considerations.md)); the same agent can be confidently wrong.
5. **Working at each delegation level:** what the human does at A1 (decides), A2 (approves each artifact), A3 (samples and audits), and when to pull a workflow back down.

### Training Program Structure

Build training into operations, mapped to delegation levels:

| Phase | Delegation | What analysts do |
|---|---|---|
| Weeks 1-2: shadow | A0 with AI in parallel | Make their own decisions, then compare with agent output; discuss differences |
| Weeks 3-4: assisted | A1 | See agent output before deciding; track whether it changes their decisions, and whether for the better |
| Weeks 5-8: propose | A2 | Approve or reject each agent proposal; 100% review |
| Week 9+: calibrated | A3 for approved classes only | Sample-review agent closures (for example 20%); errors tracked against the budget; demote on breach |

### Addressing Fear and Resistance

- **Be transparent about what is changing.** The L1 role shifts toward review, investigation of hard cases, and engineering. Say so.
- **Invest in upskilling** toward the engineering skills above; they are portable.
- **Show the numbers** from your baseline, not a vendor slide.
- **Don't oversell.** If headcount changes are possible, do not promise otherwise.

---

## 3.7 Hard vs Nice-to-Have by Tier

| Item | Tier 0 | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---|---|---|---|---|
| Analysts trained to review AI output, not just accept it | Nice | Hard | Hard | Hard | Hard |
| Named human owner per AI workflow and per agent; RACI | Nice | Hard | Hard | Hard | Hard |
| Reviewer capacity planned against AI output volume | -- | Nice | Hard | Hard | Hard |
| CISO-approved error budget per workflow | -- | Nice | Hard | Hard | Hard |
| Rubber-stamp checks (override rate, seeded errors) | -- | -- | Hard | Hard | Hard |
| Junior development path that is not review-only | -- | -- | Nice | Hard | Hard |
| Agent supervision and trajectory review skills | -- | -- | Nice | Hard | Hard |
| Engineering capacity exceeds analyst capacity | -- | -- | -- | Nice | Hard |

---

## 3.8 Self-Assessment Questions

1. **Has leadership approved an AI error budget per workflow,** with a demotion trigger when it is breached?
2. **Can you name the accountable person for every agent and AI workflow?**
3. **Is reviewer capacity planned?** Do you know how many AI-produced artifacts per week your reviewers can verify properly, and what happens when that is exceeded?
4. **Are analysts trained to check evidence, not prose?** Would they catch an agent verdict that cites a query it never ran?
5. **Do juniors still investigate from scratch,** write rules, and take part in purple-team work, or do they only approve AI output?
6. **Are your detection engineers fluent in Git, CI, and test writing?**

**Scoring:** questions 1-2 and 4 are hard at Tier 1-2; 3 at Tier 2; 5 and 6 at Tier 3 (see 3.7).

---

## Key Takeaway

Technology is the easy part. An agent deployed into a team that does not trust it, cannot verify it, and has no accountability framework will fail, not because the AI is bad but because the organization is not ready to use it.

In 2027 the scarce resource is verification. Plan reviewer capacity as deliberately as you plan AI output, keep juniors doing real work so you still have reviewers in three years, and shift the team toward engineering. If your CISO cannot state an acceptable AI error rate, have that conversation before you deploy the agent.

---

## References

- Anton Chuvakin, [The Agentic SOC: Humans, Agents, and the Future of Defense](https://security.googlecloudcommunity.com/ciso-blog-77/the-agentic-soc-humans-agents-and-the-future-of-defense-6396) (2025-12-03)
- Allie Mellen, [Forrester Q&A on the autonomous SOC](https://www.tines.com/blog/autonomous-soc-forrester-q-a/) (2025-05-21)
- BleepingComputer, [Gartner predicts SOCs will have 50% more engineers than analysts by 2028](https://bleepingcomputer.com/news/security/gartner-predicts-socs-will-have-50-percent-more-engineers-than-analysts-by-2028) (2026, analyst prediction)
- SANS, [State of Detection Engineering 2026](https://www.sans.org/white-papers/state-detection-engineering-2026) (2026-06-03, gated); [Anvilogic summary](https://www.anvilogic.com/report/state-of-detection-engineering)
- SANS 2026 SOC Survey, [Elastic summary](https://www.elastic.co/resources/security/report/sans-soc-survey-insights-2026) (2026-06)
- The Register, [curl ends bug bounty](https://www.theregister.com/2026/01/21/curl_ends_bug_bounty/) (2026-01-21)
- CTID, [SigmaGen](https://ctid.mitre.org/events/apac-2025/07%20-%20SigmaGen.pdf) (APAC 2025)
