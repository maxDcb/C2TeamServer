---
name: exploration-mcp-vault-remote-exec
description: Use an Exploration C2 Vault reference with a supported remote-execution module through MCP, without putting the secret in command arguments.
---

# Use Vault-backed remote execution through Exploration MCP

Use this skill for an operator-requested remote command through a selected beacon. Follow [the operator workflow](../exploration-mcp-operator/SKILL.md) for route, module, and job checks. Choose the remote module from the requested protocol and target platform; check `list_commands` and `get_command_help` for its live `--vault` syntax and `credential_filter`. `sshExec` supports Windows and Linux beacons; `winRm` is Windows-only. Other modules with `--vault` have different requirements and must be checked individually.

Identify the exact Vault entry by its full ID and metadata using `list_credentials` and `get_credential_metadata`. If a new entry is needed, have the operator prepare a private JSON secrets file on the MCP host and use `add_credential_from_file`; follow the file ownership and mode rules in [the MCP documentation](../../../docs/mcp.md). Never place the password in a chat message or `send_session_command` argument. A Vault ID in the command is still sensitive operational metadata; avoid unnecessary copies.

Verify the remote endpoint and requested account context before running a benign command. Ensure the matching release module is loaded, then submit one `--vault` command using the full credential ID. Read the terminal job and output: a completed beacon response may still report authentication, authorization, endpoint, or remote command failure. Do not assume a Vault resolution failure merely because the remote execution failed. Report the beacon route, endpoint, credential ID or safe label, module, job ID, and observed remote result without secret values.

For a lab test, establish an independently reachable SSH or WinRM endpoint first; compare the module result with that baseline. On WinRM, record beacon token integrity because a medium-integrity test previously failed where an elevated beacon succeeded. After testing, delete only credentials created for the test by full ID and confirm their absence; do not delete an operator's pre-existing entry.
