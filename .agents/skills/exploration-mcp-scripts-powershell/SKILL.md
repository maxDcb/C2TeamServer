---
name: exploration-mcp-scripts-powershell
description: Run an operator-selected script or PowerShell command through an Exploration C2 beacon via MCP, including artifact and runner checks.
---

# Run scripts through Exploration MCP

Use [the operator workflow](../exploration-mcp-operator/SKILL.md) to select a responsive beacon, check module state, follow jobs, and interpret output. Discover the live syntax and artifact filters for `script`, `powershell`, or `pwSh`; these are distinct modules. `script` is declared for Windows and Linux, while `powershell` and `pwSh` require Windows.

Choose the requested mode. `powershell <inline command>` does not require a script artifact; `powershell -i` imports a script and `-s` runs one. `pwSh` requires a successful `init` before `run`, `import`, or `script`, and its TeamServer runner dependency is `Tools/Any/any/rdm.dll`. Check that dependency in `list_artifacts` before initialization. For a file-backed script, inspect the command's filter and find an exact matching catalog artifact. A local file on the MCP host can be sent with `upload_artifact`; verify its platform, architecture, digest, and exact artifact ID before referencing it. Do not assume a script path on the beacon names a TeamServer artifact.

Load the matching release beacon module if needed. If the workflow will also initialize an in-process .NET runtime, run `pwSh init` on a fresh beacon before that other runtime is loaded. Follow the module load, `pwSh init` when applicable, and requested command as separate jobs. Read output chunks and distinguish a successful transport response from a script error printed in the output. If `pwSh init` reports a CLR/AppDomain `Load_2` failure even though `rdm.dll` is present, treat an existing incompatible CLR context as a likely cause, not a proven diagnosis; do not keep retrying on the same beacon. Report the result and use a fresh beacon or another mode only when the operator's request permits it. Handle artifact resolution failures by reporting the missing file or filter mismatch rather than guessing syntax.

For a lab test, use a short benign script with a known output marker on each supported platform; test inline PowerShell and one file-backed mode on Windows. Verify the marker and a subsequent harmless beacon job. Remove only temporary catalog artifacts created by the test.
