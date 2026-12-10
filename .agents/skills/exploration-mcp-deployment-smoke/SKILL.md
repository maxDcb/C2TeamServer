---
name: exploration-mcp-deployment-smoke
description: Run a bounded Exploration C2 MCP deployment smoke check from version discovery through a test beacon module job and output, reporting partial results when no healthy test beacon is available.
---

# Smoke-check an Exploration MCP deployment

Use this skill when the operator asks whether an updated MCP and TeamServer deployment works end to end. Use an operator-designated test environment and test beacon for active checks. Follow [the operator workflow](../exploration-mcp-operator/SKILL.md) for route selection, module provenance, and durable jobs; use [job triage](../exploration-mcp-job-triage/SKILL.md) for a delayed result. Do not create a listener, launch a beacon, or choose an unrelated session merely to complete the check.

1. Call `get_service_info`; record the MCP version and TeamServer build/revision. Call `list_commands` and `get_command_help(command="pwd")` to verify catalog and help. Call `list_listeners` and `list_sessions` to verify inventory and find the designated beacon. Report a read-only partial result if the server is unreachable or no suitable beacon is responsive.
2. On the designated beacon, record its full hash, route, platform, architecture, proof age, and liveness. Check `list_modules` and its `inventory_state`. Select the exact release `PrintWorkingDirectory` module artifact for that platform and architecture from `list_artifacts`; do not equate an empty unknown inventory with absence or use a file with uncertain provenance.
3. If `pwd` is not tracked as loaded, submit `loadModule` for the selected artifact and follow its job. A precise `Module already loaded` response may reconcile an unknown inventory; refresh `list_modules` before continuing. Then submit `pwd` once with a unique job ID, follow `get_job` to a terminal state, and read output chunks through `complete`. A nonempty path plus a completed response validates this module path; a submitted or queued receipt does not.
4. Recheck the beacon's proof of life after the job. Record each job ID, the resolved route, module artifact ID and SHA-256, terminal state, output evidence, and any uncertainty. Compare observed versions with the intended deployment version supplied by the operator; report a mismatch rather than assuming release compatibility.

The check creates no listener or catalog artifact by default. Leave a pre-existing session and module untouched; a newly loaded module stays in beacon memory because MCP has no general unload operation, so report it as test residue. Clean up only temporary objects created specifically for this check, if any, and verify their removal. Exercise a no-beacon or stale-beacon case as a partial check rather than forcing an active job.
