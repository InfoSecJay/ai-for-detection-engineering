# TF-04: Agent Tool Calls by Hour

| | |
|---|---|
| Builds | `agent-toolcall-hourly` (rollup index) |
| Kind | Continuous pivot |
| Source | Coding-agent hook logs and MCP gateway logs (`logs-ai_hooks-*`, `logs-mcp_gateway-*`), shipped with the Custom Logs integration or an OpenTelemetry collector because no prebuilt integration exists yet ([integration map](integrations.md#8-ai-agents-and-mcp)); schema per [UC-25](../use-cases/rule-content-engineering/25-ai-agent-mcp-detection.md) |
| Grain | `mcp.server.id` x `user.id` x hour |
| Feeds | [CORR-8E](../correlation-rules/tier8-agent-plane/corr_8e_agent_tool_call_rate_deviation.md) Layer 1, agent entity profiles, UC-25 allowlist drafting |
| Replaces | CORR-8E's 14-day scan of raw hook logs on every run |

**Why it exists.** CORR-8E compares the last complete hour against the same server's 14-day hourly baseline. Scanning 14 days of raw tool-call events every hour is the expensive part; this rollup makes it a scan of a few hundred rows per server.

## What you do

**1. Create the destination index** (`keyword` for `mcp_server_id`, `user_id`, `host_name`; `date` for `hour` and `last_updated`; `long` for counts; `flattened` for `tool_names`).

**2. Create and start the transform.**

```json
PUT _transform/tf-04-agent-toolcall-hourly
{
  "description": "MCP and agent tool calls per server, user, hour. Feeds CORR-8E.",
  "source": {
    "index": ["logs-ai_hooks-*", "logs-mcp_gateway-*"],
    "query": { "bool": { "filter": [
      { "term": { "event.action": "tool_call" } },
      { "exists": { "field": "mcp.server.id" } },
      { "range": { "@timestamp": { "gte": "now-30d/d" } } }
    ] } }
  },
  "dest": { "index": "agent-toolcall-hourly", "pipeline": "tf-set-last-updated" },
  "frequency": "5m",
  "sync": { "time": { "field": "event.ingested", "delay": "120s" } },
  "settings": { "unattended": true },
  "retention_policy": { "time": { "field": "hour", "max_age": "30d" } },
  "pivot": {
    "group_by": {
      "mcp_server_id": { "terms": { "field": "mcp.server.id" } },
      "user_id":       { "terms": { "field": "user.id" } },
      "hour":          { "date_histogram": { "field": "@timestamp", "fixed_interval": "1h" } }
    },
    "aggregations": {
      "calls":          { "value_count": { "field": "mcp.tool.name" } },
      "distinct_tools": { "cardinality": { "field": "mcp.tool.name" } },
      "tool_names":     { "terms": { "field": "mcp.tool.name", "size": 50 } },
      "distinct_hosts": { "cardinality": { "field": "host.name" } },
      "denied_calls":   { "filter": { "term": { "event.outcome": "failure" } } }
    }
  }
}

POST _transform/tf-04-agent-toolcall-hourly/_start
```

## What you get

```json
{ "mcp_server_id": "github-mcp", "user_id": "u-10442", "hour": "2027-01-14T09:00:00Z",
  "calls": 37, "distinct_tools": 4,
  "tool_names": { "search_code": 21, "get_file": 12, "list_prs": 3, "create_pr": 1 },
  "distinct_hosts": 1, "denied_calls": 0 }
```

**Check it worked:** count `tool_call` events for one server and user in one hour from raw logs; compare with `calls`.

## How consumers read it

CORR-8E Layer 1 rewritten over the rollup (same thresholds as the rule file):

```esql
FROM agent-toolcall-hourly
| WHERE hour >= NOW() - 14 days AND hour < DATE_TRUNC(1 hour, NOW())
| EVAL eval_hour = DATE_TRUNC(1 hour, NOW() - 1 hour),
       hist_calls = CASE(hour < eval_hour, calls, NULL),
       hist_tools = CASE(hour < eval_hour, distinct_tools, NULL),
       cur_calls  = CASE(hour == eval_hour, calls, NULL),
       cur_tools  = CASE(hour == eval_hour, distinct_tools, NULL)
| STATS Esql.baseline_hours = COUNT(hist_calls),
        Esql.baseline_p95_calls = PERCENTILE(hist_calls, 95),
        Esql.baseline_max_tools = MAX(hist_tools),
        Esql.current_calls = MAX(cur_calls),
        Esql.current_tools = MAX(cur_tools)
  BY mcp_server_id, user_id
| WHERE Esql.current_calls IS NOT NULL
| EVAL is_rate_dev = Esql.baseline_hours >= 24 AND Esql.current_calls >= 50
                     AND Esql.current_calls >= 3 * Esql.baseline_p95_calls
| WHERE is_rate_dev OR Esql.baseline_hours == 0 OR Esql.current_tools > Esql.baseline_max_tools + 3
```

The p95 here is over active hours only (zero hours have no row). That makes the baseline higher, which makes the rule quieter; it is the safer direction. The new-tool-name check from the rule file still needs the raw logs for the last hour.

## Running it in production

| When | What | Who |
|---|---|---|
| Continuously | Every 5 minutes | Platform |
| Daily | Health green; compare server count with the agent inventory from UC-25 | DE on duty |
| Weekly | UC-25 allowlist drafting reads 30 days of `tool_names` per server | DE with AI (A2) |
| If a host goes silent | Hook telemetry fails open. A server with calls yesterday and none today is a flag in the agent profile, not a calm baseline | Automatic flag |

## Gotchas

- Field names follow this repository's agent-plane schema. OpenTelemetry GenAI conventions are still in Development status; pin your mapping and change the transform with it.
- One user running many agents on one server merges into one row. If you need per-session detail, keep it in raw logs; do not add `session.id` to the group-by (cardinality explodes).

## Other SIEMs

Hourly summary of tool calls per agent server and user, kept 30 days.
