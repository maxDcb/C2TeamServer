# Local MCP Server for the Exploration C2 Client

The `c2mcp` entry point exposes an MCP interface to the TeamServer gRPC API. A harness starts this program as a `stdio` subprocess; the Qt UI and integrated assistant do not need to be open. The MCP server does not select an LLM model or require an LLM provider key.

## Available Capabilities

| Tool | Returned data |
| --- | --- |
| `get_service_info` | Version of the running MCP process and build identity of the connected TeamServer. |
| `list_listeners` | Listener identifiers, addresses, states, and session counts, without their tokens. |
| `add_listener` | Creates a listener and returns the TeamServer receipt with its identifier and state. |
| `stop_listener` | Requests that a listener be stopped by identifier and returns the TeamServer receipt. |
| `list_sessions` | Active or historical sessions, age of the last proof of life, and availability estimate. |
| `stop_session` | Requests that a beacon be stopped by `beacon_hash`; `listener_hash` is an optional route hint. Returns the targeted route. |
| `list_credentials` | Lists Vault metadata and secret field names, without their values. |
| `get_credential_metadata` | Reads an entry by its full ID without revealing its secrets. |
| `add_credential_from_file` | Creates an entry from a private secrets file on the MCP host, without a secret in the call. |
| `rotate_credential_from_file` | Replaces all secret fields of an entry from a private file on the MCP host. |
| `delete_credential` | Deletes a Vault entry by its full ID without exposing a secret. |
| `list_artifacts` | Catalog metadata, filterable by platform, architecture, and target, without binary content. |
| `download_artifact` | Reads an artifact in base64 chunks and checks its size and SHA-256 against the catalog. |
| `download_artifact_to_file` | Retrieves a verified artifact into a new file on the MCP host without overwriting an existing file. |
| `upload_artifact` | Sends a file local to the MCP process to the catalog and returns its `artifact_id`, size, and SHA-256. |
| `install_tool` | Installs an existing artifact as a TeamServer tool by identifier. |
| `delete_artifact` | Deletes an artifact by exact identifier and returns the TeamServer receipt. |
| `list_commands` | Command catalog with input templates, arguments, artifact filters, and examples. |
| `get_command_help` | Syntax and examples for a command specified by name, with an optional session. |
| `list_modules` | Modules tracked for a beacon, with an optional listener filter and `inventory_state` (`known` or `unknown`). |
| `list_local_generators` | Locally installed dropper or shellcode modules, without cloning a repository. |
| `sync_local_generators` | Clones missing repositories from the local configuration, then returns discovered modules and errors. |
| `generate_local_dropper` | Generates a dropper with installed local modules, hosts its files on the selected listener, and returns the execution command. |
| `list_jobs` | A page of durable jobs using the TeamServer cursor. |
| `get_job` | Job state, queue phase, and delay diagnostic, without loading its entire output. |
| `cancel_job` | Cancels a command only while its task remains in the TeamServer queue. |
| `read_job_output` | Up to 4 KiB of output per call, with an offset and the exact bytes in base64; optional text decoding. |
| `host_artifact` | Hosts an existing artifact on an explicit listener; returns `job_id` and `state`. |
| `send_session_command` | Submits a command to `beacon_hash`, with an optional `listener_hash` hint; returns `job_id`, `state`, the hint, and the resolved route if known. |
| `control_socks` | Starts, stops, binds, or unbinds the SOCKS proxy; returns `job_id` and `state`. |

Inventory lists accept `offset` and `limit` (1 to 100) and return `next_offset` when another page exists. `list_jobs` forwards `next_created_at` and `next_job_id` from the TeamServer. `read_job_output` returns `next_offset`, `total_size`, and `complete` for reading output in chunks.

`serverInfo.version` in MCP negotiation contains the client package version and a fingerprint of the MCP code loaded at startup. `get_service_info` returns the same value and, after authentication, the TeamServer CMake version, full source commit, and `source_dirty` flag. The project still uses `0.0.0` as its CMake version: the commit and `source_dirty` identify a development build. With an older TeamServer that lacks `GetServerInfo`, the tool reports that the remote identity is unavailable; the MCP version remains visible. Updating files on disk does not change the version of an already running process. Restart the process to verify the new code.

`add_listener` takes `listener_type` (`http`, `https`, `tcp`, `dns`, or `github`) and the applicable fields: `ip` and `port` for HTTP/HTTPS/TCP, `domain` and `port` for DNS, and `project` and `token` for GitHub. The type must be available on the connected TeamServer. The GitHub token is omitted from the result. `stop_listener` takes `listener_hash`. Both results include `ok`, `message`, `listener_hash`, and `state`; `LISTENER_STATE_STOPPING` means that shutdown is in progress. A TeamServer business-rule rejection returns `ok=false` with its message. Check the current state afterward with `list_listeners`.

`stop_session` takes `beacon_hash` and an optional `listener_hash`. Without a hint, the TeamServer selects the beacon's unique active route; if several routes are possible, specify the intended listener. The result includes `ok`, `message`, the session and route identifiers resolved by the TeamServer, and `state`. `SESSION_STATE_STOPPING` means a stop request is in progress. Check `list_sessions` or its history for the subsequent state.

`list_sessions` exposes `proof_age_seconds` and `liveness`. `suspected_lost` means that no proof of life has been observed within `stale_after_seconds` (30 seconds by default); **it does not prove that the process is dead**. When `expected_checkin_seconds` is available, the threshold becomes `expected_checkin_seconds × 1.2 × missed_proofs` (three missed proofs by default) to account for normal jitter; `missed_proofs_estimate` is also returned. `state` remains the lifecycle state reported by the TeamServer. A session can still show `SESSION_STATE_RUNNING` after its process exits abruptly. Check `liveness` before sending it a command.

`get_job` preserves the durable `queued` state until a response arrives. `queue_phase=server_queue` means that the task is still in the TeamServer queue; `queue_phase=dequeued` means that it has left the queue, without proving receipt or execution by the beacon. `last_dequeued_at` and `last_requeued_at` are Unix timestamps in milliseconds. `phase_age_seconds` and `phase_wait_status=overdue` use `response_timeout_seconds` (120 seconds by default) as a **diagnostic**; they do not turn the job into a failure or declare the beacon dead. A transport error can put the task back in the queue. `response_outlook` remains a separate diagnostic based on proof of life and route state.

`list_modules` returns `inventory_state=unknown` when the beacon hash was already present in history before TeamServer startup, or when the connected TeamServer does not yet support this information. An empty list then means only that this process tracks no modules; modules may still be loaded in the beacon. Modules observed since startup remain listed but do not make the inventory complete. `known` means that no session with this hash was known before this startup, not that the beacon itself attests to its module inventory.

### Vault Credentials

`list_credentials` accepts the filters `credential_type`, `username`, `domain`, `target`, `protocol`, `tag`, `name_contains`, and `include_expired`, plus `offset` and `limit`. `get_credential_metadata` requires the full ID. Both tools return metadata and `secret_fields`, never secret values. `list_commands` also exposes `credential_filter` and `credential_filters` for `--vault` arguments: check the expected type before choosing an entry.

After use, `delete_credential(credential_id=<full ID>)` checks the exact ID and deletes the entry. Read `list_credentials` again to confirm removal. An ID prefix is rejected. Deletion does not change private import files on the MCP host.

To create an entry without sending the secret in the conversation or MCP arguments, prepare a private UTF-8 file on **the MCP process host** in the form `{"secrets":{"password":"<value>"}}`. The file must have an absolute path, belong to the user running `c2mcp`, be a regular file of at most 64 KiB, and have permissions of `0600` or stricter; symbolic links are rejected. This import currently requires a POSIX MCP host. Do not put the file in the repository. `add_credential_from_file` receives the path and non-secret metadata (`display_name`, `credential_type`, `username`, `domain`, `realm`, `target`, `protocol`, `description`, `expires_at`, `tags`) and returns the created ID with only the secret field names. `rotate_credential_from_file` receives that full ID and a new file in the same format: **all** old secret fields are replaced with those in the file. Include every field you want to retain. The files remain local after the operation; the operator is responsible for deleting them.

Example of local creation without a secret in the command line or terminal history (choose a **new** path outside the repository):

```bash
python3 - "$HOME/credential-import.json" <<'PY'
import getpass, json, os, sys
secret = getpass.getpass("Vault secret: ")
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as output:
    json.dump({"secrets": {"password": secret}}, output)
PY
```

To use a credential, select its metadata entry, consult `list_commands` and `get_command_help` to confirm that the command accepts `--vault`, then send, for example, `makeToken --vault cred:<full_credential_id>` to the chosen route. The TeamServer resolves the reference before sending it to the beacon. MCP does not reveal the secret, but the TeamServer and beacon use it in memory to execute the command. `makeToken`, `spawnAs`, `psExec`, `wmiExec`, `winRm`, `dcomExec`, `cimExec`, `taskScheduler`, and `sshExec` currently accept `--vault`. A literal password in `send_session_command` remains visible in MCP arguments and the durable job input; use a Vault reference for these commands.

`upload_artifact` takes `source_file`, an absolute path to a file on the MCP process host, and optionally `name`, `platform`, and `arch` (both default to `any`). Its result includes `ok`, `message`, `artifact_id`, `name`, `size`, and `sha256`; no binary data is returned. `delete_artifact` takes `artifact_id` and returns `ok`, `message`, and that identifier. Use `list_artifacts` to inspect the catalog after these operations. A TeamServer rejection is returned as `ok=false`.

`download_artifact` takes `artifact_id`, `offset`, and `max_bytes` (1 to 4096). It returns `data_base64`, `next_offset`, `total_size`, `complete`, and `sha256`. Repeat with `next_offset` until `complete`, then verify the SHA-256 of the reassembled bytes. MCP also checks the full content against the catalog size and hash before each response. The current TeamServer RPC still downloads the entire artifact for each call; a future server-side chunked read would avoid repeated transfers for large files.

For a large file, use `download_artifact_to_file(artifact_id, destination_file)`: the path must be absolute on the MCP process host, and its parent directory must exist. MCP downloads once, checks size and SHA-256, then creates the file without overwriting an existing file. This method remains subject to the configured maximum gRPC message size; it does not transfer the bytes through the MCP response.

`install_tool` takes the `artifact_id` of a file already in the catalog and a simple `filename` (letters, digits, dot, hyphen, or underscore). MCP downloads the artifact by ID, then calls `InstallTool` with its bytes. The current installation writes to `Tools/Any/any` and replaces any file with the same name. The result contains `ok`, `message`, the source artifact ID, `filename`, `size`, and `sha256` if the download succeeded. The installation RPC does not return the new tool's ID; check its presence with `list_artifacts(category="tool", scope="server", name_contains="<filename>")`. To remove an installed file, use `delete_artifact` with the **tool's** catalog ID, not the source upload ID. This can also delete a bundled tool file, so verify the exact filename and SHA-256 first. Installation does not yet check binary compatibility with a session.

To find a TeamServer-supplied module for a session, filter `list_artifacts` by `category="module"`, `scope="beacon"`, `target="beacon"`, `runtime="native"`, and the `platform` and `arch` from `list_sessions`. Select a single matching filename with `source="release"` and a SHA-256. Send `loadModule <filename>`, follow its job and output, then send the module command as a second job. The filename can differ from the command (`pwd` → `libPrintWorkingDirectory.so` on Linux). The catalog attests to the origin of the TeamServer file, but not the beacon process revision; a known build mismatch remains a reason to stop. The `list_commands` catalog contains `command_template`, `examples`, `artifact_filter` for artifact arguments, and `credential_filter` for Vault arguments. `get_command_help` accepts the **name only**, such as `loadModule` or `whoami`; MCP builds the `help <name>` request expected by the TeamServer. `get_command_help(command="help")` returns general help.

`list_local_generators` and `sync_local_generators` take `kind="dropper"` or `kind="shellcode"`, plus `offset` and `limit`. They return `modules`, `total`, `next_offset`, `cloned`, and `errors` containing `kind`, `source`, and `message`. These tools use the local Qt-free service and do not require a TeamServer connection. Discovery loads Python modules when called; `sync_local_generators` can also clone repositories over the network. Paths follow `C2_DROPPER_MODULES_DIR`, `C2_DROPPER_MODULES_CONF`, `C2_SHELLCODE_MODULES_DIR`, and `C2_SHELLCODE_MODULES_CONF`, Without overrides, both the UI and MCP prefer the complete installed `client/app/C2Client` checkout beside the client venv, then the import package directory. The 0.20.0 client may still need explicit path overrides.

`generate_local_dropper` takes `module`, `download_listener_hash`, `beacon_listener_hash`, and optionally `target_arch` (`x86`, `x64`, or `arm64`), `shellcode_generator` (`donut` by default, or an installed shellcode module), and `additional_args` (a list of strings). It inspects installed modules without triggering a clone, then uses a temporary directory for intermediate beacon and shellcode files. Donut accepts Windows PE input; a Linux target with the default Donut selection returns a validation error before fetching a beacon binary. The structured result contains `ok`, `execution_command`, `hosted_files`, `target_os`, and a typed error on failure. `hosted_files` identifies files already sent if a later upload fails. Some third-party modules also write into their own module directories.

`host_artifact` accepts `artifact_reference` (ID or exact name), `listener_hash`, and an optional `hosted_filename`. `send_session_command` accepts `beacon_hash`, `command`, and an optional `listener_hash`. The beacon is the primary identifier; the listener is a hint that the TeamServer can replace with the beacon's unique active route. Specify the intended listener when several active routes exist. The MCP receipt distinguishes `listener_hash_hint` from `resolved_listener_hash`, recorded durably after queueing; the latter remains empty if the route was not established or an older server cannot report it. `control_socks` accepts `action` (`start`, `stop`, `bind`, or `unbind`) and requires `beacon_hash` only for `bind`. For high SOCKS throughput, temporarily send `sleep 0` to the chosen session and wait for its job **before** binding the proxy; restore the previous sleep afterward. `sleep 0` causes check-ins without a pause and can increase beacon load. For these three tools, the harness can supply `job_id`: reuse the same identifier and arguments if the initial response is lost or uncertain. Otherwise, the client generates one. The returned state is the server receipt's state, including `queued`, `succeeded`, `failed`, `cancelled`, or `outcome_unknown`. Use `get_job` to follow the job and `read_job_output` to inspect its output; a `queued` command is not yet an execution result. For a session command, `succeeded` means that a response arrived without an error reported by the module. Read and interpret its output to determine whether the requested operation succeeded. `get_job` adds `route_liveness`, `proof_age_seconds`, and `response_outlook="unlikely_while_stale"` when a job remains `queued` on a session without recent proof of life. This indicator does not close the job: the beacon may return.

`cancel_job(job_id)` removes the task from the TeamServer queue, then marks the job `cancelled` with `error_code=cancelled_by_operator`. If the task has already left the queue, the call is rejected with `FAILED_PRECONDITION` because execution may have started. The job remains open after a rejection, and a late response can still complete it. Repeating cancellation for an already `cancelled` job returns its final state. A late proof of life does not trigger automatic expiration. `get_job` returns `response_outlook="route_changed"` if the durable route disappeared but another beacon route is visible; it does not reassign the job to the new route.

Beacon-only routing and `cancel_job` require an updated TeamServer with this protocol. An updated MCP client facing an older installation can still use the beacon/listener pair, but RPC cancellation is unavailable there.

`read_job_output` uses UTF-8 by default. If `text_decode_error` is present, the bytes remain available in `data_base64`. For a Windows module that returns text in the Western code page, retry with `text_encoding="cp1252"`; `latin-1` is also accepted. Decoding applies to each chunk: for UTF-8 text split between chunks, reassemble the base64 bytes before decoding.

## Guided Workflow for an External Agent

The repository skill [exploration-mcp-operator](../.agents/skills/exploration-mcp-operator/SKILL.md) describes session selection, command discovery, job tracking, and evidence reporting for an agent using the MCP tools directly. Use [local deployment](../.agents/skills/exploration-local-deployment/SKILL.md) to install, update, and start an installation from a shell on its host; [job triage](../.agents/skills/exploration-mcp-job-triage/SKILL.md) for delayed or uncertain work; [restart recovery](../.agents/skills/exploration-mcp-restart-recovery/SKILL.md) for incomplete module inventory; and [deployment smoke check](../.agents/skills/exploration-mcp-deployment-smoke/SKILL.md) for a bounded end-to-end validation. These are separate from the client-integrated assistant's skills, whose tool names differ.

The [scripts/mcp_operator.py](../scripts/mcp_operator.py) script provides a small JSON workflow over MCP:

```bash
C2Client/.venv/bin/python scripts/mcp_operator.py guide
C2Client/.venv/bin/python scripts/mcp_operator.py sessions
C2Client/.venv/bin/python scripts/mcp_operator.py help whoami
C2Client/.venv/bin/python scripts/mcp_operator.py run \
  --beacon-hash HASH --command whoami \
  --text-encoding cp1252
```

It uses the same `C2_*` variables as `c2mcp`, writes a JSON object to `stdout`, and follows each job until a result or timeout. For a module command, it checks `list_modules` and by default loads the unique matching `release` artifact before the command; `--no-ensure-module` disables this preparation. After TeamServer restart, its in-memory inventory may be empty even while the beacon retains its modules. If loading returns exactly `Module already loaded` or `Error: Module already loaded`, the script checks `list_modules` again, proceeds if the state is `loaded`, and reports `module_state_reconciled=true`. By default, it rejects a session with unknown or overdue proof of life; `--allow-unconfirmed` lets the operator proceed after verification. Add `--include-base64` to preserve bytes without duplicating text output. The script does not discover secret identifiers or store the password.

For a Windows test, use a beacon and DLLs from the same build. A DLL from a different build may be accepted by the loader and then crash the process; a subsequent job can remain `queued` even if the session still shows `RUNNING`. The current protocol does not enforce a shared ABI version before invoking the module constructor.

## Running from the Repository

After CMake generates the Python protocol bindings:

```bash
cd C2Client
uv sync --locked
```

The harness must start `C2Client/.venv/bin/c2mcp` and pass the connection variables. `C2_IP`, `C2_PORT`, `C2_DEV_MODE`, `C2_CERT_PATH`, `C2_USERNAME`, and `C2_PASSWORD` follow the existing client behavior. `C2_ENV_FILE` can point to a local configuration file; a variable already supplied by the process takes precedence over that file. During development, also set `C2_PROTOCOL_PYTHON_ROOT` to `build-codex-scratch/generated/python_protocol` if the bindings are not found automatically.

Example configuration for a harness that accepts `mcpServers`:

```json
{
  "mcpServers": {
    "exploration": {
      "command": "/absolute/path/C2TeamServer/C2Client/.venv/bin/c2mcp",
      "env": {
        "C2_ENV_FILE": "/absolute/path/to/client.env",
        "C2_PROTOCOL_PYTHON_ROOT": "/absolute/path/C2TeamServer/build-codex-scratch/generated/python_protocol"
      }
    }
  }
}
```

Provide `C2_PASSWORD` through the harness's secret mechanism or environment; do not add it to the repository. The TeamServer certificate must be accessible to the MCP process. The program uses `stdout` for the MCP protocol; diagnostics go to `stderr`.

After installing a release, the entry point is under `<prefix>/client/.venv/bin/c2mcp`. Use `<prefix>/client/config/client.env` as `C2_ENV_FILE` and `<prefix>/client/app` as `C2_PROTOCOL_PYTHON_ROOT`. The installed `client.env` contains the address, certificate, and operator name, but not the password.

### Updating MCP on a 0.19.0 Installation

Release 0.19.0 does not yet contain `c2mcp`. The gRPC protocol has evolved since that release: the `get_job` queue phase fields and the `list_modules` inventory confidence state require a TeamServer and Python bindings generated from **the same commit** as the MCP client. An existing 0.19.0 installation can still support limited tests with older capabilities; it does not validate the new fields or RPCs.

To prepare the client in a separate checkout:

```bash
PREFIX="$HOME/.local/Exploration"             # adjust if --prefix was used
REPO="$HOME/src/C2TeamServer-mcp"
git clone --branch codex/mcp-readonly-lot1 --single-branch \
  https://github.com/maxDcb/C2TeamServer.git "$REPO"
uv sync --project "$REPO/C2Client" --locked --no-dev
```

To use all capabilities, build and deploy the TeamServer and Python bindings from this checkout according to [Build](build.md), then set `C2_PROTOCOL_PYTHON_ROOT="$REPO/build-codex-scratch/generated/python_protocol"`. Configure the STDIO server with `command="$REPO/C2Client/.venv/bin/c2mcp"` and `C2_ENV_FILE="$PREFIX/client/config/client.env"`. Provide `C2_PASSWORD` through the harness's secret mechanism or environment. After restarting the MCP connection, check `list_listeners`, `get_job`, and `list_modules`. For Codex, copy `.agents/skills/exploration-mcp-operator` to `~/.agents/skills/` if the agent is not working directly in this checkout. The 0.19.0 implants can connect to this server for protocol tests; new implant binaries must be validated separately before the next release.

## Local Dropper Generation

Generation uses `LocalGenerationService`, shared by the UI and MCP. The UI's `DropperWorker(QObject)` is an adapter that runs this service outside the UI thread.

See the [client capability inventory](mcp-ui-capability-inventory.md) for other functions and their Qt dependencies.
