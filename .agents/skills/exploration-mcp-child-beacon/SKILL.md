---
name: exploration-mcp-child-beacon
description: Establish and verify a TCP or SMB child beacon behind an existing Exploration C2 beacon using MCP commands and release-matched binaries.
---

# Establish a child beacon through Exploration MCP

Use this workflow when the operator asks to extend an existing beacon route with a TCP or SMB child. Follow [exploration-mcp-operator](../exploration-mcp-operator/SKILL.md) for session selection and job interpretation. `add_listener` creates a TeamServer listener; a listener hosted **inside a beacon** is created with the beacon command `listener start tcp <host> <port>` or `listener start smb <pipe_name>`. Discover its current syntax with `get_command_help(command="listener")` before use.

1. Identify a responsive parent by its full `beacon_hash` and intended route. Choose the child transport and an address or pipe reachable from the child host. Confirm that the child beacon executable, its architecture, and any modules all come from the same release as the parent and TeamServer. Do not infer this from filename alone; compare release provenance and hashes.
2. Send the appropriate `listener start` command to the **parent beacon** with `send_session_command`, then follow its job and read the output. Extract the child listener hash from the result and confirm it with `list_listeners`. The returned `parent_listener_hash` should match the parent's route. Keep the parent `beacon_hash` and child listener hash separate.
3. Start the matching child beacon executable using the operator-approved lab launch method and point it at that address or pipe. This external launch is not performed by `add_listener`. Poll `list_sessions` for a **new** beacon hash whose `listener_hash` is the child listener. Check its proof of life and run a harmless command with a completed job and readable output. The parent should still respond to a separate harmless job.
4. For cleanup, request `stop_session` for the **child hash** and confirm `SESSION_STATE_STOPPED` in session history before sending `listener stop <child_listener_hash>` to the parent. Follow the listener stop job and recheck both sessions and the listener. A `SESSION_STATE_STOPPING` receipt alone is not confirmation; if the child stays uncertain, preserve the listener until its state is understood.

For a lab test, start with a TCP child on the same VM as a healthy parent, then test SMB on Windows as a separate case. A child listener may exist while the child cannot connect, especially across accounts or hosts for SMB. Record the parent and child hashes, listener hashes, process IDs, route relationship, job IDs, and launch context. `list_listeners` currently exposes `parent_listener_hash` but omits the listener's `beacon_hash`; use the command result and session inventory to establish the relationship, and report any ambiguity rather than inventing a parent.
