# SMB Route Module Loading Investigation

Date: 2026-12-09. The external observation on SQL07 was that `loadModule AssemblyExec.dll` and `loadModule Whoami.dll` remained `queued`, while `sleep 0` received a response. The SQL07 route and its logs are unavailable on the local TeamServer; this investigation uses another Windows VM in the lab.

## Code Contract and Limits

- `loadModule` reads the entire DLL into `C2Message.data` (`core/modules/ModuleCmd/CommonCommand.hpp`). The SMB route then sends the complete envelope through `ListenerSmb` and `BeaconSmb`; it does not split the module into chunks.
- The Windows pipe library in `C2Implant` (`libs/libPipeHandler/src/PipeHandler.cpp`) rejects messages larger than 64 MiB and allows 30 seconds for each I/O operation. The declared pipe buffers are 512 bytes, but they do not limit message size: the code reads the advertised length and then allocates the full message.
- The local release's x64 DLLs are 125,440 bytes (`Whoami.dll`), 165,376 bytes (`AssemblyExec.dll`), and 4,667,392 bytes (`SshExec.dll`). Their sizes alone therefore do not show that the 64 MiB limit was exceeded.
- Existing automated SMB tests cover registration, a small task, and a small result, but not module loading or a large message (`core/beacon/tests/testBeaconSmb.cpp`).

## Controlled Reproduction

The local TeamServer had a responsive Windows TCP 0.19.0 beacon. The command `listener start smb codexsmbprobe1209` created the child listener `NRFREBXj057YZrmoVkCEzMaNXAemWqMF`. The x64 `BeaconSmb.exe` from the same release was copied to the Windows VM, and its SHA-256 was checked after copying. The SQL07 route was not changed.

The first WinRM launch did not persist after the session closed. A scheduled task running as `SYSTEM` kept the process alive and the pipe visible, but no child registered, with either `localhost` or `.` as the pipe host. Running the same task as the elevated local `root` account immediately registered SMB beacon `DW5uIGra88noYDIcIEPxzeg3nQu6vcRU`. This difference in execution context was observed; it does not yet prove that the pipe ACL caused it. Win32 connection and I/O errors are needed to determine the cause.

| Action on temporary SMB beacon | Job | Result |
| --- | --- | --- |
| `sleep 0` | `c778ff429ef0435091fa1fc6cc4dd138` | `succeeded`, output `0ms`. |
| `loadModule Whoami.dll`, 125,440 bytes | `9bbcaa66a57d42ad82d0b1a51d950047` | `succeeded`, output `Success`, about 3 s. |
| `whoami` | `8f6be66cc3034a77860e647a3a5e2d68` | `succeeded`, identity and groups returned, about 2 s. |
| `loadModule AssemblyExec.dll`, 165,376 bytes | `ece857e3400b4804bd57e87f5daf5b25` | `succeeded`, output `Success`, about 3.3 s. No tool was executed. |
| `loadModule SshExec.dll`, 4,667,392 bytes | `db4923afd126481bbd817e233643ef2b` | `succeeded`, output `Success`, about 9 s. No tool was executed. |

An `end` command submitted afterward as job `ab0f8b515be248c0ab93a0727f4db4f5` remained `queued`. The child process disappeared; `get_job` reported `suspected_lost`, and `cancel_job` was refused with “Task is no longer in the TeamServer queue; delivery or execution may have started”. Delivery of `end` is therefore plausible, but no beacon receipt confirms it. This observation is separate from the successful module loads and does not show that the large module caused the missing final response.

## Conclusion and Targeted Follow-up

With these binaries and this VM, SMB loading succeeded for both DLLs reported in the SQL07 case and for a 4.67 MiB module. A fixed size limit below 4.67 MiB cannot, by itself, explain the SQL07 observation. Remaining possibilities include pipe access depending on account and host, an I/O delay or failure on that particular route, a build or architecture mismatch on the SQL07 beacon, and a task that was delivered but whose result was never returned. `queued` does not distinguish these stages.

Before implementing chunked module transfer, reproduce the case on SQL07 and collect: identity, architecture, beacon and module binary revisions; exact message size; timestamps for each hop from TeamServer to parent, pipe, and child, then back; and `GetLastError` codes and transferred byte counts in `PipeHandler`. Compare the same SMB binary running as `SYSTEM` and as a user account, first locally and then from the parent's host. Separately test a harmless file transfer with increasing sizes and a module load to distinguish transport from the memory loader. Then add an automated Windows test for a large SMB message and failures at each stage. Chunked transfer with SHA-256 would be justified if a size threshold or transfer interruption is measured.

The child beacon, its SMB listener, scheduled task, temporary file, and copy HTTP server were removed. Both pre-existing TCP sessions remain responsive. The `end` job remains in durable history with an uncertain outcome.
