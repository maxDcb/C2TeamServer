# MCP workflow skills: release 0.20.0 lab validation

Date: 2026-12-10. This record validates the procedures in the file transfer, SOCKS, and child beacon skills against an **installed, published C2TeamServer 0.20.0 bundle**. The server and MCP process ran from an isolated installation, not from a source build. `get_service_info` reported source revision `4ce15dc717a7f49b4a2716927c78cd72d081a495`, `source_dirty=false`; the installed MCP reported `0.1.0+33c603e6ff1f` and exposed 29 tools. The Windows and Kali VMs ran x64 TCP beacons copied from this installation. Their copied binary SHA-256 values matched the bundle. This is a local lab result, not a claim about a different deployment or network.

## File transfer

The MCP host fixture was 65,801 bytes with SHA-256 `2dbec85217d36021a0fe3b1b6d4978fa7302c97713bc4b0f808f7e559b92b7b0`. `upload_artifact` created exact, platform-specific artifact IDs. The release `Upload` and `Download` modules loaded successfully on both beacons. Each `upload` job reached `succeeded` with `Success.` output; independent hashes on both guests matched the source. Each `download` job reached `succeeded`, created a generated artifact with the expected path, size, and hash, and `download_artifact_to_file` restored it on the MCP host. Both restored files had the source SHA-256.

| Route | Upload artifact | Upload job | Download artifact | Download job |
| --- | --- | --- | --- | --- |
| Windows TCP | `a67302189c4c5991d4dc5e50ef5fb9da6057ed2c8d7cc33f1192450834534367` | `8cb863e3619849a0bb0594f41241e630` | `ca0f1e06a5d745d008a5141be0e3f074dc58399c72f2652a88496cb4af1651ca` | `e403be381deb4d71af3e19856f1bcc76` |
| Kali TCP | `aa85a9b29da4425b2601fe713e07a4620580ede4808469448f9509ecdd1ba104` | `acdc118d031e4805bdbbbc47d90287e9` | `d43df04eda94c20fc03b7ac6b81e30a7eb3a460673d933ab24d7777f5cd89eea` | `5c9d3cb523f8429da7cc5b099f261ead` |

An absent MCP-host source path was rejected. A second `download_artifact_to_file` to an existing path failed with `File exists` and did not overwrite the file. The temporary catalog artifacts were deleted by their exact IDs after verification.

## SOCKS

The Kali TCP beacon was used for a bounded HTTP request through the TeamServer SOCKS port 1080. The destination `10.0.2.2:45690` was directly reachable from Kali. `control_socks` start, bind, unbind, and stop all returned completed jobs; after stop, a SOCKS client could no longer connect to port 1080. The beacon remained responsive. The test explicitly set `sleep 1` before the baseline, changed to `sleep 0` after unbinding, then restored `sleep 1` before stopping.

| Beacon sleep | Proxied request | Observed result |
| --- | --- | --- |
| 1 second | 65,801-byte fixture | HTTP 200 in 12.37 s, but curl reported 468 bytes missing (`curl` exit 18). |
| 0 seconds | Same fixture | HTTP 200 in 0.36 s, with the same 468 bytes missing (`curl` exit 18). |
| 0 seconds | 1,024-byte fixture | HTTP 200 in 0.28 s, all 1,024 bytes received (`curl` exit 0). |

The sleep setting strongly affected latency in this trial. It did **not** solve the incomplete larger response. The repeatable byte shortfall is an observed SOCKS data-path defect in this deployment; its exact cause has not been established. A successful bind or HTTP status must therefore be paired with a byte-count or digest check before claiming a complete transfer. The skill now calls this out explicitly.

## Child beacons

The Kali parent created a TCP listener on `127.0.0.1:45611` with hash `Y1AyHCV7gR1SXvep6359qC0VXt886dbS`. Starting the release TCP binary on the same VM registered child session `X2cvLSf88pY8tbU8c1XvL7CmarmMRxO4`. The listener inventory linked it to parent listener `S3DLB0B9GrjW0IwOhFZae6zSLvszGFif`; both parent and child completed separate `sleep 1` jobs with `1000ms` output.

The Windows parent created SMB pipe `codexmcp020pipe`, listener hash `rnPYU7nqE5owL3FjkbFRt13SkMkEcCGK`. A release `BeaconSmb.exe` launched as the local `root` account registered child `tcUL8lduP193FDCujJD6MIPJ6ED39f8F`. Both sessions completed harmless jobs; the child loaded the release `Whoami.dll` and returned user and group information through a `whoami` job. This validates one local-account, same-host SMB path. It does not establish reliability across hosts or under `SYSTEM`.

Both child `stop_session` calls initially returned `SESSION_STATE_STOPPING`; session history then showed `SESSION_STATE_STOPPED`. The parents stopped the child listeners, which disappeared from `list_listeners`. The parents were subsequently stopped, their TeamServer listeners removed, and the temporary guest files and HTTP server removed. No test listener or 0.20.0 beacon was left running.

## Deployment and documentation findings

- The bundle's installed `bin/exploration` has CRLF line endings in its shebang, so direct Linux execution failed with `/usr/bin/env: 'python3\r': No such file or directory`. Invoking it with `python3 <installed path>` worked and was used for this test. The next packaging change should normalize the installed runner to LF and validate direct execution from the published archive.
- The MCP does not expose a beacon's current sleep interval. The SOCKS skill now requires a reliable prior value before promising restoration; this test deliberately set a known baseline of 1 second.
- The child listener inventory exposes `parent_listener_hash` but not the parent beacon hash. The child skill uses the command result plus both session inventories to establish the relationship.

The three skills were validated for their metadata and syntax separately with the Codex skill validator. Operational assertions above come from MCP jobs, inventory, guest-side hashes, and the observed SOCKS client results.

## Correction and replay

The SOCKS relay limited each local socket flush to 64 KiB. When the beacon then reported a closed remote connection, the TeamServer discarded the tunnel even if its local write buffer still contained bytes. The missing 468 bytes were the remainder of the HTTP response after the first 65,536 bytes. The TeamServer now drains pending writes before closing that tunnel, with a five-second bound for a client that stops reading. The beacon and MCP code were not changed.

The replay used the newly built TeamServer with the **unchanged release 0.20.0 Kali TCP beacon and installed 0.20.0 MCP client**. At `sleep 0`, the 65,801-byte request completed with curl exit 0 in 0.37 seconds, and a 262,144-byte request completed with curl exit 0 in 0.63 seconds. Both downloaded byte counts and SHA-256 values matched the source files. The session stayed responsive. The proxy was unbound and stopped, the sleep was restored to one second, and the test session and listener were stopped.

The release assembly now normalizes the installer script's CRLF to LF, and release validation rejects a non-Unix Python shebang. A fresh server-only install from the newly staged bundle produced an executable `bin/exploration`; direct `bin/exploration --help` succeeded. The published 0.20.0 archive remains unchanged, so existing copies of that archive still need `python3 <path>` until a later release includes this packaging correction.

Validation for these corrections: packaging tests `14 passed`, CMake build succeeded, CTest `86/86` passed, `validate_release_bundle` passed, and direct `packaging/validate_release.py` passed. The focused SOCKS test was rerun after its final naming edit and passed.
