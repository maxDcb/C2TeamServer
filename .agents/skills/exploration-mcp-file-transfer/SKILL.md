---
name: exploration-mcp-file-transfer
description: Transfer a file between the MCP host and an Exploration C2 beacon through TeamServer artifacts, and verify the resulting bytes and jobs.
---

# Transfer files through Exploration MCP

Use the connected `c2mcp` tools when the operator asks to upload a file to a beacon or retrieve a file from one. Apply the route, module-loading, and durable-job rules in [exploration-mcp-operator](../exploration-mcp-operator/SKILL.md). Discover the live command syntax with `list_commands` and `get_command_help`; this skill does not replace those results.

There are three distinct filesystems: the **MCP host**, the **TeamServer artifact catalog**, and the **beacon host**. An absolute `source_file` or `destination_file` in an MCP tool refers to the MCP host, which may be different from the agent's machine. State the intended source and destination before transferring. Do not treat `host_artifact` as a beacon upload: it serves a file from a listener.

## MCP host to beacon

1. Select the exact responsive `beacon_hash` and route, and confirm the source file exists on the MCP host. Obtain its size and SHA-256 there when possible. Check the `upload` command's artifact filter and the target platform and architecture.
2. Call `upload_artifact(source_file=<absolute path>, name=<chosen name>, platform=<target platform>, arch=<target arch>)`. Require `ok=true`; retain `artifact_id`, size, and SHA-256. Find the same ID with `list_artifacts(category="upload", scope="operator", target="beacon")` rather than choosing an artifact by a similar name.
3. Ensure the matching release `Upload` module is loaded on the selected beacon. Send `upload <artifact_id> <remote_path>` with the path quoted as required by the command help. Follow the returned `job_id` with `get_job` and `read_job_output`. A submission receipt or `queued` state is not a transfer result.
4. Confirm the remote file's size and hash with an appropriate command on that beacon when available. If only a successful upload response is observable, say that end-to-end byte identity has not been independently checked.

## Beacon to MCP host

1. Ensure the matching release `Download` module is loaded. Send `download <remote_path> [artifact_name]` to the chosen beacon, then follow the job to a terminal state and read its output. The beacon sends the file in 1 MiB chunks; an overdue `queued` job does not prove that the file is absent.
2. Find the new artifact with `list_artifacts(category="download", scope="generated")`. Match the job output, filename hint, time, size, and route as available; require a unique `artifact_id` before retrieving it. The filename hint alone is not an identity.
3. Use `download_artifact_to_file(artifact_id, destination_file=<new absolute path on MCP host>)`. It refuses overwrite and checks the TeamServer catalog size and SHA-256. For a small file that must be returned through MCP, use `download_artifact` with `next_offset` until `complete`, reassemble the base64 bytes, and check their SHA-256.
4. Compare with a source-side SHA-256 if available. The catalog check establishes integrity between TeamServer and MCP host; without a source-side digest, report that narrower result.

For tests, use a harmless binary fixture with a known SHA-256 and a unique filename. Test both directions on Windows and Linux, including an invalid path and a second attempt at an existing local destination. Keep the fixture small first: the current `upload_artifact`, beacon `upload`, and `download_artifact_to_file` paths each handle full payloads in memory or a single RPC. Report any observed size or transport limit rather than assuming arbitrary-size support. Delete only the exact temporary artifacts and files created for the test, after recording their IDs and hashes.
