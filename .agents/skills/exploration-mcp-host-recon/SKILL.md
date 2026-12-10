---
name: exploration-mcp-host-recon
description: Inspect an Exploration C2 beacon's host and network context through MCP and report findings backed by completed jobs.
---

# Inspect a beacon host through Exploration MCP

Use [the operator workflow](../exploration-mcp-operator/SKILL.md) to choose one responsive beacon and load only the release modules needed for the operator's question. Use `list_commands` and `get_command_help` for current syntax. Do not run every reconnaissance module by default.

Start with the least information needed: `whoami` for the active identity, `hostContext` for hostname, OS, resolver, and routes, and `ipConfig` for interfaces. Add `netstat` when sockets matter, `ps` when process ownership matters, `getEnv` for an explicit environment question, or `enumerateShares` for a share question. Windows-only modules such as `enumerateRdpSessions` require a Windows session and a separate compatibility check.

Follow each load job and command job separately. For every finding, keep the beacon hash, resolved route, command, `job_id`, relevant output, and proof-of-life age. Distinguish TeamServer listener addresses from beacon host interfaces and routes; a matching port does not establish a direct connection. Treat resolver and process data as partial when the host limits visibility. A queued or overdue job is an unknown observation, not an empty result.

Produce a concise report of observed facts, interpretations, and unknowns. For a lab test, run the common commands on one Windows and one Linux beacon, verify a known hostname or account independently, and confirm both sessions still answer a harmless follow-up job. Do not infer identity or network reachability from the session label alone.
