---
name: exploration-mcp-socks
description: Start, bind, test, unbind, and stop the Exploration C2 SOCKS proxy through MCP while preserving the carrying beacon's polling behavior.
---

# Operate SOCKS through Exploration MCP

Use `control_socks` for an operator-requested SOCKS pivot or a bounded lab validation. Apply session selection and durable-job handling from [exploration-mcp-operator](../exploration-mcp-operator/SKILL.md). The proxy listens on the TeamServer host, currently on port 1080; the client using it must be able to reach that host and port. The tool does not expose a separate SOCKS status or per-destination metrics, so prove data flow with a benign connection through the proxy.

1. Identify the exact `beacon_hash`, inspect its route and `liveness`, and choose a destination the beacon is expected to reach. Establish a direct baseline from the beacon or otherwise record the destination and expected response. Record the beacon's current sleep interval from a reliable source. MCP `list_sessions` does **not** return that interval; do not claim that it can be restored if it is unknown.
2. Call `control_socks(action="start")` and follow its job. A failed start may indicate that port 1080 is already occupied. For throughput-sensitive use, send `sleep 0` to the selected beacon and wait for that job to finish **before** binding. This raises check-in frequency; use it for the bounded transfer and restore the recorded interval afterward.
3. Call `control_socks(action="bind", beacon_hash=<full hash>)`, follow its job, and verify one harmless TCP request through the SOCKS client. Record the destination, response, elapsed time, received byte count or digest, and whether the beacon still checks in. A successful bind receipt or HTTP status alone does not establish that the entire response arrived.
4. Call `control_socks(action="unbind")`, restore the previous sleep with a completed beacon job while the route remains responsive, then call `control_socks(action="stop")`. Check the jobs and confirm that the test connection is no longer available through the proxy. If the beacon becomes stale, distinguish uncertain beacon availability from an established SOCKS failure; avoid repeated blind binds.

For a lab evaluation, run one small request at normal sleep and one at `sleep 0` if the beacon remains healthy, then compare latency. Check a larger response separately for complete delivery: an unpatched 0.20.0 Linux lab test returned HTTP 200 but truncated a 65,801-byte file by 468 bytes at both sleep settings; the server-side drain fix was retested with the same beacon ([test record](../../../docs/testing/mcp-workflow-skills-2026-12-10.md)). Exercise a refused or unreachable destination separately. Record the control job IDs, the sleep-change jobs, proof-of-life ages, and the observed data-path result. Do not leave a test proxy bound after the evaluation.
