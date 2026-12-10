---
name: exploration-mcp-restart-recovery
description: Reconcile Exploration C2 MCP sessions, module inventory, and pending jobs after a TeamServer restart or an unknown module inventory, without assuming the beacon lost its loaded modules.
---

# Reconcile state after a TeamServer restart

Use this skill when TeamServer has restarted, a previously loaded module disappears from `list_modules`, or an operator wants to resume work on an existing beacon. Follow [the operator workflow](../exploration-mcp-operator/SKILL.md) for route and job handling. The MCP cannot query the beacon's full module inventory directly.

1. Call `get_service_info` and record the MCP version and TeamServer version/revision. Compare with a previously recorded value when available; the current value alone cannot prove a restart. Identify the exact beacon with `list_sessions(include_history=true)` and check its route, proof age, and liveness before sending anything.
2. Call `list_modules` for that beacon and route, including all pages. `inventory_state=unknown` means the current TeamServer process lacks a complete inventory, including on an older server. An empty list in this state does not establish that the beacon has no modules. `known` means the process did not inherit this beacon from prior history, not that the beacon attested its module set.
3. Inspect the intended command with `list_commands` and `get_command_help`. When the operator has asked to resume that command and the beacon is responsive, select its exact release-matched module artifact as described by the operator skill. Send one `loadModule` job only if needed for that command, retain its ID, and read its result. An exact `Module already loaded` response can reconcile the tracked state; refresh `list_modules` and proceed only if the intended module now shows `loaded`. Treat other errors, ambiguous artifacts, or a stale beacon as unresolved.
4. Inspect existing job IDs with `get_job` before any retry. Reuse an ID only for a lost submission response with identical inputs. A queued or dequeued job may still complete after recovery; use [job triage](../exploration-mcp-job-triage/SKILL.md) rather than replaying it.

Report the version evidence, beacon and route, inventory state, the observed result of any single reconciliation load, and which modules remain unknown. Do not claim that a restart erased beacon memory or that `Module already loaded` proves every module is present. For a lab check, compare a newly observed beacon with `inventory_state=known` and a beacon retained across a TeamServer restart with `inventory_state=unknown`; verify the latter with one harmless requested module command and its completed job.
