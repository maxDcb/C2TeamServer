---
name: exploration-mcp-tool-execution
description: Prepare a TeamServer tool artifact and run it through an Exploration C2 Windows beacon with assemblyExec, dotnetExec, or coffLoader.
---

# Run a tool through Exploration MCP

Use this skill when the operator asks to execute an existing tool through a Windows beacon. Apply [the operator workflow](../exploration-mcp-operator/SKILL.md) for route selection, module loading, jobs, and output. Discover the live syntax and artifact filters with `list_commands` and `get_command_help` for the chosen command. Do not equate an installed tool with a loaded beacon module.

1. Select the exact responsive Windows `beacon_hash`, architecture, route, and requested execution method. Use `assemblyExec` for its raw or Donut inputs, `dotnetExec` for its load/run sequence, or `coffLoader` for a compatible COFF artifact. Check the command's current examples and required arguments. A command in the catalog does not prove that the beacon module or tool exists.
2. Find an exact existing tool in `list_artifacts(category="tool", scope="server")`. If the operator instead provides a file on the **MCP host**, verify its origin, format, size, and SHA-256, call `upload_artifact` with the target platform and architecture, then `install_tool` with its exact `artifact_id` and intended basename. `install_tool` currently writes under `Tools/Any/any` and replaces an existing basename: inspect the catalog first and do not replace an unrelated tool silently. Verify the installed filename and digest in the catalog. An MCP-host path is not a beacon-host path.
3. Ensure the matching release module (`AssemblyExec.dll`, `DotnetExec.dll`, or `Coff.dll`) is loaded on this beacon. Follow the load job and confirm its result before submitting the tool command. For `dotnetExec`, follow `load` before `runExe` or `runDll`; the names and entry point must match the live help. For `assemblyExec`, distinguish `--raw`, `--donut-exe`, and `--donut-dll`; use the form matching the installed artifact. Do not guess a DLL method or BOF export.
4. Submit the command once, retain its `job_id`, follow `get_job`, and read all `read_job_output` chunks needed to interpret the tool's actual output. `succeeded` means a beacon response arrived without a module-reported error; it does not certify that the tool achieved the operator's objective. If the beacon becomes stale or the job remains queued, use the operator skill's queue diagnosis instead of blindly resubmitting a long-running tool.

For validation, use a small, known benign test tool and a release-matched Windows beacon. Record the input artifact ID, SHA-256, installed filename, module load job, execution job, output, and post-run beacon liveness. Test an incompatible or absent artifact as a separate negative case. Avoid claiming compatibility from a filename or catalog platform label alone; the running beacon does not attest its build revision.
