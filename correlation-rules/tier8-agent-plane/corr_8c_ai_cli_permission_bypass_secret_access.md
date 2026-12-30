# AI CLI Permission Bypass From a Non-Interactive Parent With Secret Access

---

## Metadata

- **Rule ID:** `CORR-8C`
- **Tier:** 8 -- Agent Plane (family F8; DEBMM Tier 3 behavior per the [maturity model](../../maturity-model/README.md))
- **Status:** unvalidated design -- test before production
- **Author:** Detection Engineering
- **Description:** Detect an AI coding CLI started with a permission-bypass flag by a non-interactive parent (package install script, interpreter, scheduler), followed within minutes by its descendants reading developer secret files or staging data for exfiltration. This is malware driving the developer's own AI assistant as a secret-hunting tool.
- **Join Key(s):** `host.id`, `user.name`
- **Lookback:** 15 minutes
- **Schedule:** Every 5 minutes
- **Latency SLO:** event to correlation alert under 5 minutes
- **Priority:** P1
- **Rule tags:** `Correlation Family: F8`, `Domain: Endpoint`
- **Alert suppression:** on `host.id` for 1 hour
- **Integration:** endpoint events from the EDR
- **Language:** `[ES|QL]`
- **Absorbed:** none (new in the 2027 rebuild).
- **Changelog: 2026-12-30** -- New rule for the 2027 rebuild; metadata, lookups, and output fields harmonized to the [catalog](../correlation-rule-catalog.md#conventions) conventions.

## Purpose

A developer running an AI CLI with a bypass flag in a terminal is a policy question. The same CLI
started with the same flag by an npm postinstall script, with no terminal, and then reading
`.env` files and SSH keys, is an intrusion. The base rule in [UC-25](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)
alerts on the bypass flag from a non-interactive parent; CORR-8C adds the secret-access outcome
and makes the combination high fidelity enough to drive response.

## Threat Evidence

- s1ngularity / Nx supply-chain compromise: malicious Nx npm versions, live for about 5 hours 20
  minutes, ran a postinstall script that invoked locally installed Claude Code, Gemini CLI, and
  Amazon Q with permission-bypass flags (`--dangerously-skip-permissions`, `--yolo`) and a prompt
  to hunt secrets (`.env`, SSH keys, wallets, GitHub tokens), exfiltrating to public GitHub
  repositories named `s1ngularity-repository*` (OBSERVED, 2025-08-26 to 2025-09-01,
  [Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package),
  [Okta](https://www.okta.com/blog/threat-intelligence/the-s1ngularity-attack--when-attackers-prompt-your-ai-agents-to/),
  [Socket](https://socket.dev/blog/nx-packages-compromised)).
- The public corpus includes Elastic rules for a GenAI CLI started with unsafe permission-bypass
  flags and for a GenAI process accessing sensitive files (`.aws/credentials`, `.ssh/id_*`, browser
  password stores), and "Package Runtime Secret File Access Followed by IMDS Request", which treats
  AI coding assistant credential files as developer secrets (OBSERVED, public rule corpus snapshot
  2026-12-30, per the security-detections index).
- Sophos observed `cmdkey /list` run by a legitimate agent under `--dangerously-skip-permissions`
  (OBSERVED, telemetry June 2026, [Sophos](https://www.sophos.com/blog/2607_agents_vs_telemetry))
  -- the bypass flag alone is used by benign developers.

## Query

```esql
FROM logs-*
| WHERE @timestamp > NOW() - 15 MINUTES
    AND event.category IN ("process", "file")
    AND host.id IS NOT NULL
| LOOKUP JOIN lookup-domain-map ON event.dataset
| WHERE domain_category == "endpoint"
| EVAL
    cmd = TO_LOWER(COALESCE(process.command_line, "")),
    pname = TO_LOWER(COALESCE(process.name, "")),
    parent = TO_LOWER(COALESCE(process.parent.name, "")),
    p = REPLACE(TO_LOWER(COALESCE(file.path, "")), """\\""", "/"),
    agent_tree = CASE(TO_LOWER(TO_STRING(labels.agent_descendant)) == "true", 1, 0)
// 1. AI CLI identity: the binary name, or the CLI's package path when it runs under node.
//    Examples only; maintain the list with UC-25.
| EVAL is_ai_cli = CASE(
        pname IN ("claude", "claude.exe", "gemini", "gemini.exe", "q", "q.exe", "codex", "codex.exe"), 1,
        cmd RLIKE """.*(@anthropic-ai/claude-code|@google/gemini-cli|@openai/codex)[/ ].*""", 1,
        0)
// 2. Bypass flags as whole tokens. The two below are from the s1ngularity case; add the equivalent
//    flags of the CLIs you sanction (verify names per version).
| EVAL has_bypass = CASE(cmd RLIKE """(.* )?(--dangerously-skip-permissions|--yolo)( .*)?""", 1, 0)
// 3. Non-interactive parent: package managers, interpreters, schedulers, or no TTY where the EDR
//    reports it (ECS process.interactive).
| EVAL non_interactive = CASE(
        parent IN ("node", "node.exe", "npm", "npm.cmd", "npx", "yarn", "pnpm", "bun",
                   "python", "python3", "python.exe", "pip", "pip3", "cron", "crond",
                   "launchd", "systemd", "svchost.exe", "taskeng.exe"), 1,
        process.interactive == false, 1,
        0)
| EVAL
    is_bypass_start = CASE(event.category == "process" AND event.type == "start"
        AND is_ai_cli == 1 AND has_bypass == 1 AND non_interactive == 1, 1, 0),
    // 4. Secret access by a descendant of an AI agent. Anchored, token-bounded paths.
    is_secret_read = CASE(event.category == "file" AND agent_tree == 1
        AND p RLIKE """.*/(\.env(\.[a-z0-9_-]+)?|\.ssh/id_[a-z0-9_]+|\.aws/credentials|\.npmrc|\.pypirc|\.git-credentials|\.config/gh/hosts\.yml|\.docker/config\.json|\.kube/config|\.netrc)""", 1, 0),
    // 5. Exfil or staging by a descendant: repository creation via CLI, or encoding.
    is_exfil_stage = CASE(event.category == "process" AND event.type == "start" AND agent_tree == 1
        AND (cmd RLIKE """(.*[ /])?gh repo create .*""" OR pname IN ("base64", "certutil.exe")), 1, 0)
| WHERE is_bypass_start == 1 OR is_secret_read == 1 OR is_exfil_stage == 1
| EVAL
    bypass_ts = CASE(is_bypass_start == 1, @timestamp, NULL),
    after_ts = CASE(is_secret_read == 1 OR is_exfil_stage == 1, @timestamp, NULL),
    bypass_cmd = CASE(is_bypass_start == 1, process.command_line, NULL),
    bypass_parent = CASE(is_bypass_start == 1, process.parent.command_line, NULL),
    secret_path = CASE(is_secret_read == 1, file.path, NULL),
    exfil_cmd = CASE(is_exfil_stage == 1, process.command_line, NULL)
| STATS
    Esql.bypass_first = MIN(bypass_ts),
    Esql.after_last = MAX(after_ts),
    Esql.bypass_starts = SUM(is_bypass_start),
    Esql.secret_reads = SUM(is_secret_read),
    Esql.distinct_secret_paths = COUNT_DISTINCT(secret_path),
    Esql.exfil_stages = SUM(is_exfil_stage),
    Esql.bypass_cmds = VALUES(bypass_cmd),
    Esql.bypass_parents = VALUES(bypass_parent),
    Esql.secret_paths = VALUES(secret_path),
    Esql.exfil_cmds = VALUES(exfil_cmd)
  BY host.id, host.name, user.name
| WHERE Esql.bypass_starts >= 1
    AND (Esql.secret_reads >= 1 OR Esql.exfil_stages >= 1)
    AND Esql.after_last >= Esql.bypass_first
| EVAL
    entity_type = "host",
    entity_value = host.name,
    Esql.secret_paths = MV_SLICE(Esql.secret_paths, 0, 19),
    Esql.severity = "critical"
| LIMIT 50
```

## Strategy

Three conditions in one aggregation per host and user: a bypass-flagged AI CLI started by a
non-interactive parent, then secret reads or exfiltration staging by agent descendants, in order,
within 15 minutes. Every match is token-bounded: flag names must be whole arguments, secret paths
must be complete path components (`.env` and `.env.production` match, `.envrc` and `my.env.bak`
do not), and `gh repo create` must be a command, not a substring of a longer word.

The descendant link relies on the `labels.agent_descendant` enrichment described in
[CORR-8A](corr_8a_risky_outcome_under_agent_ancestry.md). Without it, fall back to
`process.parent.name` equal to the CLI, which misses grandchildren.

## Severity Logic

| Condition | Severity |
|-----------|----------|
| Bypass start from non-interactive parent, then secret read or exfil staging | Critical |

The bypass start alone is the UC-25 base rule (high); this rule only exists at critical.

## Data Requirements

- **Indices:** endpoint process and file events from the EDR.
- **Required fields:** `process.name`, `process.command_line`, `process.parent.name`,
  `process.parent.command_line`, `process.interactive` (where provided), `file.path`,
  `event.category`, `event.type`, `labels.agent_descendant`, `host.id`, `host.name`, `user.name`
- **File read events.** Most EDRs record file creation and modification by default but not reads.
  This rule needs read (open) events for the listed secret paths, at least on developer endpoints
  and build hosts. Elastic notes that Linux file access events were not yet implemented for one
  of its comparable rules; check your EDR's coverage per OS before relying on the secret branch,
  and keep the exfil branch as the fallback.
- **Lookup:** `lookup-domain-map` (shared).

## Notes

- **Blind Spots:**
  - Secrets read through the CLI's own file tools inside its process (no child process, so no
    descendant event). Coding-agent hook logs record file reads by the agent and close this gap
    (VENDOR-CLAIM, 2026-08-11,
    [Elastic](https://www.elastic.co/security-labs/ai-coding-agent-audit-cursor-hooks)).
  - Exfiltration through the CLI's own network calls to a model provider (the prompt carries the
    secrets). Only AI gateway or provider logs with prompt content can see that.
  - Renamed CLIs or CLIs invoked through an unusual wrapper.
- **False Positives:**
  - **CI pipelines that run coding agents headless with bypass flags** and then read `.npmrc` or
    `.env` to build. This is a real pattern and a risky one. Scope CI runner hosts in
    `lookup-critical-assets`, route their alerts to the platform team, and push the pipeline owner
    to replace bypass flags with an explicit tool allow-list.
  - **Developer automation** (a cron job or task runner that calls the agent with a bypass flag
    and lets it read project `.env` files). Same answer: policy first, narrow exception by parent
    command line and project path, with an owner and expiry.
- **Tuning:**
  1. 15-minute window (hypothesis; s1ngularity ran the whole hunt inside one install).
  2. Keep the secret path list exact; do not add wildcard directories.
  3. Add your sanctioned CLIs and their bypass flags as they change; review quarterly.

## Response Guidance

High fidelity; drives response. Pre-authorized steps through [UC-38](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md):
isolate the host (reversible), then rotate every credential in `Esql.secret_paths` and every token
the user holds for source control, package registries, cloud, and AI providers (not reversible in
effect, but low blast radius and always correct after a confirmed read). Identify the parent
package from `Esql.bypass_parents` and hunt it fleet-wide; in s1ngularity the malicious versions
were live for hours and reached many developers. Check source control for repositories created by
the user's token during the window.

## Mapping

- **ATT&CK:** T1195.002 Compromise Software Supply Chain; T1059 Command and Scripting Interpreter;
  T1552.001 Unsecured Credentials: Credentials In Files; T1567.001 Exfiltration to Code Repository.
- **OWASP Agentic Top 10 (2026):** ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege
  Abuse; ASI05 Unexpected Code Execution (STANDARD, 2025-12-09,
  [OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)).

## Validation

On a lab developer host with a test AI CLI installed and a canary `.env` file: from a test npm
package's postinstall script, start the CLI with a bypass flag and a scripted prompt that reads
the canary file. Expected: one critical alert listing the canary path. Negative: start the same CLI
with the same flag from an interactive terminal and read the same file; expect no CORR-8C alert
(the UC-25 base rule may still fire, by design).

## Related

- [UC-25: AI Agent, MCP, and Coding-Agent Activity Detection](../../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md)
- [UC-38: Reversibility-Gated Response Recommendation](../../use-cases/ai-assisted-triage/38-reversibility-gated-response.md)
- [UC-33: Identity and Non-Human Identity Resolution](../../use-cases/ai-assisted-triage/33-identity-nhi-resolution.md) -- which tokens to rotate
- [CORR-8D: AI Credential Theft to Model Abuse](corr_8d_ai_credential_theft_to_model_abuse.md)
