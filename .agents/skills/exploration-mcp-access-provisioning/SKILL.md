---
name: exploration-mcp-access-provisioning
description: Provision an operator-requested Exploration C2 listener and local dropper through MCP, then verify the resulting route or report what remains unlaunched.
---

# Provision access through Exploration MCP

Use this skill when the operator asks to create a TeamServer listener and prepare a beacon launch artifact. Follow [the operator workflow](../exploration-mcp-operator/SKILL.md) for version checks, receipts, and session liveness. For a listener hosted by an existing beacon, use [the child-beacon workflow](../exploration-mcp-child-beacon/SKILL.md) instead.

Select the requested transport, bind address, port, target OS and architecture. Check `list_listeners` for conflicts, then call `add_listener` with the fields appropriate to that transport. Follow the receipt and recheck inventory; `LISTENER_STATE_STOPPING` or a returned hash alone does not establish a usable endpoint. A DNS or GitHub listener needs different configuration from TCP/HTTP; use the live tool schema and TeamServer response.

For a local dropper, call `list_local_generators(kind="dropper")` and select an installed module compatible with the target. The returned names do not attest that a generator's templates or build tools are present. Current client code resolves the complete release checkout for both UI and MCP; an unmodified 0.20.0 client may need `C2_DROPPER_MODULES_DIR` and `C2_DROPPER_MODULES_CONF` set to `<install>/client/app/C2Client/DropperModules` and its sibling configuration, with analogous `C2_SHELLCODE_MODULES_DIR` and `C2_SHELLCODE_MODULES_CONF` values. Do not retry with a different generator solely to hide that packaging error. Donut accepts Windows PE inputs; a Linux ELF needs a compatible installed shellcode generator.

`sync_local_generators` may clone configured repositories and should be used only when the requested generator is missing and the operator has authorized obtaining it. Check the download and beacon listener hashes separately, then call `generate_local_dropper` and inspect `ok`, `execution_command`, `hosted_files`, and any typed error. Hosted files prove publishing, not execution on a target. If using an existing artifact instead, `host_artifact` publishes it on the explicit listener; follow its job and check the returned filename.

Launch the beacon only by the operator-approved lab or deployment method. Verify a new session by full beacon hash, listener route, proof of life, and a harmless completed job. For a lab test, use a release-matched target and record listener hash, generator, hosted artifact hashes, launch method, session hash, and cleanup. Stop only listeners and sessions created for that test, after verifying their state.

For `PowershellWebDelivery`, an HTTP 200 on the hosted payload only proves retrieval. On the tested Windows VM, its first-stage AMSI template returned, then the second stage crashed PowerShell with `System.AccessViolationException` in `AmsiScanBuffer`; no session registered. Capture the target process exit and stderr before diagnosing a route failure. Use another compatible generator or fix that generator's template for the target Windows build; do not treat a successful `generate_local_dropper` result as proof of execution.
