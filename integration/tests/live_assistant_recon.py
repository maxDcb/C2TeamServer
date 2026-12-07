"""Run paid assistant and beacon-recon smoke tests on an isolated local TeamServer."""

from __future__ import annotations

import json
import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "C2Client"))

from C2Client.env import load_c2_env  # noqa: E402
from C2Client.grpcClient import GrpcClient  # noqa: E402
import C2Client.assistant_agent.domain.service as assistant_service  # noqa: E402
from C2Client.assistant_agent.skills.service import C2SkillService  # noqa: E402
from c2client_protocol import TeamServerApi_pb2 as pb  # noqa: E402


def reserve_loopback_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--beacon-recon", action="store_true", help="Run recon-host on a local Linux beacon")
    parser.add_argument(
        "--linux-implant-release", type=Path,
        default=ROOT.parent / "C2LinuxImplant" / "Release",
        help="Path to a local C2LinuxImplant release containing Beacons and Modules",
    )
    args = parser.parse_args()
    load_c2_env(paths=[ROOT / ".env", ROOT / "C2Client" / ".env"])
    if not os.getenv("AZURE_OPENAI_ENDPOINT") or not os.getenv("AZURE_OPENAI_API_KEY"):
        raise RuntimeError("An Azure OpenAI endpoint and API key are required for the live smoke")
    staged = ROOT / "build" / "integration-staging" / "runtime" / "Release"
    if not (staged / "TeamServer" / "TeamServer").is_file():
        raise RuntimeError("Build the stage_integration_runtime target first")

    with tempfile.TemporaryDirectory(prefix="c2-live-llm-") as temp_dir:
        runtime = Path(temp_dir) / "runtime"
        shutil.copytree(staged, runtime)
        if args.beacon_recon:
            linux_modules = args.linux_implant_release / "Modules"
            for name in ("libWhoami.so", "libIpConfig.so", "libHostContext.so", "libNetstat.so"):
                source = linux_modules / name
                if not source.is_file():
                    raise RuntimeError(f"Linux beacon module is missing: {source}")
                destination = runtime / "LinuxModules" / "x64" / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
        server_dir = runtime / "TeamServer"
        port = reserve_loopback_port()
        config_path = server_dir / "TeamServerConfig.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config.update(ServerGRPCAdd="127.0.0.1", ServerGRPCPort=str(port), LogLevel="off")
        config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

        os.environ["C2_CERT_PATH"] = str(server_dir / "rootCA.crt")
        os.environ["C2_PROTOCOL_PYTHON_ROOT"] = str(runtime / "Client")
        os.environ["C2_GRPC_CONNECT_TIMEOUT_MS"] = "2000"
        os.environ["C2_ASSISTANT_MAX_TOOL_CALLS"] = "2"
        beacon = None
        with (Path(temp_dir) / "teamserver.log").open("w", encoding="utf-8") as log:
            server = subprocess.Popen(
                [str(server_dir / "TeamServer"), "TeamServerConfig.json"],
                cwd=server_dir, stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                client = None
                for _ in range(50):
                    if server.poll() is not None:
                        raise RuntimeError(f"TeamServer exited with code {server.returncode}")
                    try:
                        client = GrpcClient("127.0.0.1", port, True, username="admin", password="admin")
                        break
                    except (ValueError, OSError):
                        time.sleep(0.1)
                if client is None:
                    raise RuntimeError("TeamServer did not accept authenticated gRPC connections")

                original_registry = assistant_service.build_c2_tool_registry
                assistant_service.build_c2_tool_registry = lambda grpc_client: original_registry(grpc_client).build_subset(
                    ["listC2Listeners", "listLiveSessions"]
                )
                agent = assistant_service.C2AssistantAgent(client, storage_dir=Path(temp_dir) / "assistant")
                result = agent.run_user_turn(
                    "This is an isolated localhost integration smoke. Call listC2Listeners and "
                    "listLiveSessions to inspect TeamServer, then report whether either list has entries. "
                    "Use only those two read-only tools.",
                    session_id="live-recon",
                )
                with agent.session_manager.session_scope("live-recon", namespace_id="c2client"):
                    tool_history = agent.session_manager.get_state()["tool_history"]
                tool_names = [item.get("tool_name") for item in tool_history]
                print("teamserver_authenticated: true")
                print("model:", agent.orchestrator.settings.model)
                print("conversation_status:", result.status)
                print("called_tools:", tool_names)
                print("answer:", result.content[:500])
                if result.status != "completed" or not {"listC2Listeners", "listLiveSessions"} <= set(tool_names):
                    raise AssertionError("Live assistant did not complete both read-only TeamServer calls")
                if any(item.get("status") != "ok" for item in tool_history):
                    raise AssertionError("A TeamServer tool call failed")

                if args.beacon_recon:
                    beacon_binary = args.linux_implant_release / "Beacons" / "BeaconTcp"
                    if not beacon_binary.is_file():
                        raise RuntimeError(f"Linux beacon is missing: {beacon_binary}")
                    listener_port = reserve_loopback_port()
                    ack = client.addListener(pb.Listener(type="tcp", ip="127.0.0.1", port=listener_port))
                    if ack.status != pb.OK or not ack.listener_hash:
                        raise RuntimeError(f"Could not start TCP listener: {ack}")
                    with (Path(temp_dir) / "beacon.log").open("w", encoding="utf-8") as beacon_log:
                        beacon = subprocess.Popen(
                            [str(beacon_binary), "127.0.0.1", str(listener_port)],
                            cwd=temp_dir, stdout=beacon_log, stderr=subprocess.STDOUT,
                        )
                    session = None
                    for _ in range(300):
                        if beacon.poll() is not None:
                            raise RuntimeError(f"Linux beacon exited with code {beacon.returncode}")
                        session = next(
                            (entry for entry in client.listSessions() if entry.listener_hash == ack.listener_hash), None
                        )
                        if session is not None:
                            break
                        time.sleep(0.1)
                    if session is None:
                        raise RuntimeError("Linux beacon did not register a session")
                    print("beacon_session_registered: true", flush=True)
                    skill = C2SkillService(client, storage_dir=Path(temp_dir) / "skills")
                    run = skill.start("recon-host", session.beacon_hash, session.listener_hash)
                    deadline = time.monotonic() + 300
                    last_state = None
                    while run["status"] not in {"completed", "failed"} and time.monotonic() < deadline:
                        state = (run["status"], len(run["steps"]),
                                 [(step["command_name"], step["state"]) for step in run["steps"]])
                        if state != last_state:
                            print("recon_progress:", state, flush=True)
                            last_state = state
                        time.sleep(0.5)
                        run = skill.reconcile(run["run_id"])
                    print("recon_status:", run["status"])
                    print("recon_commands:", [
                        (step["command_name"], step["command"], step["state"], step["error_message"])
                        for step in run["steps"]
                    ])
                    report = run.get("report") or {}
                    print("recon_outcome:", report.get("outcome"))
                    print("recon_analysis_status:", report.get("analysis_status"))
                    print("recon_summary:", str(report.get("summary", ""))[:700])
                    print("recon_limitations:", report.get("limitations", []))
                    if run["status"] != "completed" or report.get("outcome") != "complete":
                        raise AssertionError("Live beacon recon did not complete successfully")
                    successful_commands = {
                        step["command_name"] for step in run["steps"] if step["state"] == "succeeded"
                    }
                    if not {"whoami", "ipConfig", "hostContext", "netstat"} <= successful_commands:
                        raise AssertionError("Live beacon recon did not complete all host commands")
                    if not report.get("observations"):
                        raise AssertionError("Live beacon recon returned no cited observations")
            finally:
                if beacon is not None:
                    beacon.terminate()
                    try:
                        beacon.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        beacon.kill()
                        beacon.wait(timeout=5)
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)


if __name__ == "__main__":
    main()
