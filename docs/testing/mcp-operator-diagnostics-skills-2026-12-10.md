# MCP operator diagnostics skills: validation record

Date: 2026-12-10. This check covers the repository Codex skills for job triage, recovery after a TeamServer restart, and a deployment smoke test. The active check used the isolated installed 0.20.0 TeamServer and `c2mcp`, plus a release-matched Linux TCP beacon on loopback. `get_service_info` reported MCP `0.1.0+33c603e6ff1f`, TeamServer revision `4ce15dc717a7f49b4a2716927c78cd72d081a495`, and `source_dirty=false`.

| Skill | Scenario checked | Result |
| --- | --- | --- |
| `exploration-mcp-job-triage` | After deliberately stopping the test beacon, `pwd` job `97152f911edf44468a6a00bdee76c2c8` remained `queued` in `server_queue`, with `response_outlook=unlikely_while_stale`. | The job was cancelled by exact ID and reached `cancelled`; stale proof alone was not treated as a terminal outcome. The `dequeued` and overdue branches remain covered by MCP fixtures. |
| `exploration-mcp-restart-recovery` | Before restart, module inventory was `known`; after restart and reconnection of the same beacon, it was `unknown`. A `loadModule libPrintWorkingDirectory.so` retry returned exactly `Error: Module already loaded`. | The server then tracked `pwd` as loaded while inventory confidence remained `unknown`. A new `pwd` job `af1fd55d56f94991b5cc31e134448cf0` succeeded, confirming the reconciliation path. |
| `exploration-mcp-deployment-smoke` | The installed MCP discovered version, command/help, listener, session, release module artifact `96a7f2b23cdd95775a669286ec05416b6f3c8a49471f2f7e0c03684ee9b67433`, and loaded the module on the release-matched Linux beacon. | `pwd` job `87db2ff71531491c95876b819f746ad2` succeeded on the resolved route and returned a nonempty directory through `read_job_output`. |

Validation commands from the repository root:

```bash
python /home/mdecaumiabaillenx/.codex/skills/.system/skill-creator/scripts/quick_validate.py .agents/skills/exploration-mcp-job-triage
python /home/mdecaumiabaillenx/.codex/skills/.system/skill-creator/scripts/quick_validate.py .agents/skills/exploration-mcp-restart-recovery
python /home/mdecaumiabaillenx/.codex/skills/.system/skill-creator/scripts/quick_validate.py .agents/skills/exploration-mcp-deployment-smoke
C2_PROTOCOL_PYTHON_ROOT="$PWD/build-codex-scratch/generated/python_protocol" QT_QPA_PLATFORM=offscreen C2Client/.venv/bin/python -m pytest C2Client/tests/test_mcp_server.py C2Client/tests/test_mcp_operator_script.py -q
ctest --test-dir build-codex-scratch --build-config Release -R '^testsLinuxBeaconFlowE2E$' --output-on-failure --timeout 240
```

All three skill validators passed. The two Python test files passed separately: 36 MCP protocol tests and 12 operator-script tests. The isolated `testsLinuxBeaconFlowE2E` test also passed (7.61 seconds), starting real local TeamServer and Linux beacon processes and exercising child-route jobs and transfers; that test does not use MCP. During review, one MCP limitation required a skill correction: `get_job` does not expose the beacon hash, so a job found by ID alone cannot always be joined to a session without the original receipt or operator context. Job triage now states this explicitly instead of guessing a target from the listener.

For the active scenario, a temporary local harness drove the installed `c2mcp` over stdio. It created a loopback TCP listener, launched the release `BeaconTcp`, followed the initial module-load and `pwd` jobs, restarted TeamServer, recreated the listener on the same port, waited for the same beacon hash, reconciled the module, and followed a second `pwd` job. It then terminated the beacon, inspected a queued job, and cancelled it while `queue_phase=server_queue`.

The isolated server's administrator credentials file was temporarily changed for the check and its original bytes and permissions were restored afterward. The test beacon was terminated, its listener was stopped, and the isolated TeamServer is stopped. This run covers one Linux x64 TCP path; Windows and other transports were not exercised. A diagnostic `dequeued` job was not deliberately induced because doing so would require interrupting an executing beacon task; its interpretation remains supported by the fixture tests.
