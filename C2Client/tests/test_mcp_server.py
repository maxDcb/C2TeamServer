"""MCP protocol contract for the TeamServer adapter."""

from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace
from unittest import mock

import pytest
from mcp import Client, StdioServerParameters

from C2Client.grpcClient import GrpcClient, TeamServerApi_pb2 as pb
from C2Client.mcp_server import build_server
from C2Client.module_discovery import DiscoveryError, DiscoveryErrorKind, DiscoveryResult
from C2Client.local_generation_service import GenerateDropperResult, GenerationError, GenerationErrorKind


class FakeTeamServerClient:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def listListeners(self):
        self.calls.append("ListListeners")
        return [
            pb.Listener(listener_hash="listener-1", type="https", ip="127.0.0.1",
                        port=8443, token="must-not-leak"),
            pb.Listener(listener_hash="listener-2", type="tcp", port=9000),
        ]

    def listSessions(self):
        self.calls.append("ListSessions")
        return [pb.Session(beacon_hash="beacon-1", listener_hash="listener-1",
                           hostname="host-1", state=pb.SESSION_STATE_RUNNING)]

    def listSessionHistory(self):
        self.calls.append("ListSessionHistory")
        return [*self.listSessions(), pb.Session(beacon_hash="old", archived=True)]

    def listArtifacts(self, query):
        self.calls.append("ListArtifacts")
        assert query.name_contains == "report"
        return [pb.ArtifactSummary(artifact_id="a-1", name="report.txt", size=5)]

    def listCommands(self, query):
        self.calls.append("ListCommands")
        assert query.kind == "common"
        return [pb.CommandSpec(name="help", description="Show help")]

    def getCommandHelp(self, request):
        self.calls.append("GetCommandHelp")
        assert request.command == "help"
        return pb.CommandHelpResponse(status=pb.OK, command="help", help="Help text")

    def listModules(self, session):
        self.calls.append("ListModules")
        assert (session.beacon_hash, session.listener_hash) == ("beacon-1", "listener-1")
        return [pb.LoadedModule(name="sample", state="loaded")]

    def listJobExecutions(self, after_created_at, after_job_id, page_size):
        self.calls.append("ListJobExecutions")
        assert (after_created_at, after_job_id, page_size) == (0, "", 25)
        return pb.ListJobExecutionsResponse(jobs=[self._job()])

    def getJobExecutionRecord(self, job_id):
        self.calls.append("GetJobExecution")
        assert job_id == "job-1"
        return self._job()

    def getJobOutputChunk(self, job_id, offset, max_bytes):
        self.calls.append("GetJobOutputChunk")
        assert (job_id, offset, max_bytes) == ("job-1", 0, 5)
        return pb.GetJobOutputChunkResponse(data=b"hello", total_size=5,
                                            next_offset=5, complete=True)

    @staticmethod
    def _job():
        return pb.JobExecutionRecord(job_id="job-1", operation="echo", state="succeeded",
                                     output_size=5, output_inline=b"hello", operator_username="alice")


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_mcp_read_only_tools_use_teamserver_and_bound_results():
    fake = FakeTeamServerClient()
    factory_calls = []
    server = build_server(lambda: factory_calls.append(True) or fake)

    async with Client(server, raise_exceptions=True) as client:
        tools = await client.list_tools()
        names = {tool.name for tool in tools.tools}
        assert names == {
            "list_listeners", "list_sessions", "list_artifacts", "list_commands",
            "get_command_help", "list_modules", "list_jobs", "get_job", "read_job_output",
            "host_artifact", "send_session_command", "list_local_generators", "sync_local_generators",
            "generate_local_dropper",
        }
        assert all(tool.annotations and tool.annotations.read_only_hint
                   for tool in tools.tools if tool.name not in {
                       "host_artifact", "send_session_command", "sync_local_generators",
                       "generate_local_dropper"})
        assert all(tool.annotations and not tool.annotations.read_only_hint
                   for tool in tools.tools if tool.name in {
                       "host_artifact", "send_session_command", "sync_local_generators",
                       "generate_local_dropper"})
        assert factory_calls == []  # Discovery works while TeamServer is unavailable.

        listeners = (await client.call_tool("list_listeners", {"limit": 1})).structured_content
        assert listeners["total"] == 2
        assert listeners["next_offset"] == 1
        assert listeners["listeners"][0]["listener_hash"] == "listener-1"
        assert "token" not in listeners["listeners"][0]
        assert (await client.call_tool("list_listeners", {"offset": 1, "limit": 1})).structured_content[
            "listeners"][0]["listener_hash"] == "listener-2"

        sessions = (await client.call_tool("list_sessions", {"include_history": True})).structured_content
        assert sessions["total"] == 2
        assert sessions["sessions"][1]["archived"] is True
        assert (await client.call_tool("list_artifacts", {"name_contains": "report"})).structured_content[
            "artifacts"][0]["artifact_id"] == "a-1"
        assert (await client.call_tool("list_commands", {"kind": "common"})).structured_content[
            "commands"][0]["name"] == "help"
        assert (await client.call_tool("get_command_help", {"command": "help"})).structured_content[
            "help"] == "Help text"
        assert (await client.call_tool("list_modules", {
            "beacon_hash": "beacon-1", "listener_hash": "listener-1",
        })).structured_content["modules"][0]["name"] == "sample"
        assert (await client.call_tool("list_jobs", {"page_size": 25})).structured_content[
            "jobs"][0]["job_id"] == "job-1"
        job = (await client.call_tool("get_job", {"job_id": "job-1"})).structured_content
        assert job["output_size"] == 5
        assert "output_inline" not in job
        chunk = (await client.call_tool("read_job_output", {
            "job_id": "job-1", "max_bytes": 5,
        })).structured_content
        assert chunk["text"] == "hello"
        assert chunk["data_base64"] == "aGVsbG8="
        assert chunk["complete"] is True

    assert factory_calls == [True]
    assert set(fake.calls) == {
        "ListListeners", "ListSessions", "ListSessionHistory", "ListArtifacts",
        "ListCommands", "GetCommandHelp", "ListModules", "ListJobExecutions",
        "GetJobExecution", "GetJobOutputChunk",
    }


@pytest.mark.anyio
async def test_mcp_local_discovery_uses_service_without_connecting_to_teamserver():
    requests = []

    class FakeDiscoveryService:
        def discover(self, request):
            requests.append(request)
            return DiscoveryResult(
                (SimpleNamespace(__name__="Demo"), SimpleNamespace(__name__="Other")),
                ("Demo",) if request.clone_missing else (),
                (DiscoveryError(DiscoveryErrorKind.IMPORT, "Broken", "missing dependency"),),
            )

    factory = mock.Mock()
    async with Client(build_server(factory, discovery_service_factory=FakeDiscoveryService),
                      raise_exceptions=True) as client:
        listed = (await client.call_tool("list_local_generators", {
            "kind": "dropper", "offset": 1, "limit": 1,
        })).structured_content
        assert listed == {
            "kind": "dropper", "modules": [{"name": "Other"}], "total": 2,
            "next_offset": None, "cloned": [],
            "errors": [{"kind": "import", "source": "Broken", "message": "missing dependency"}],
        }
        synced = (await client.call_tool("sync_local_generators", {
            "kind": "shellcode",
        })).structured_content
        assert synced["cloned"] == ["Demo"]
        assert synced["modules"][0]["name"] == "Demo"

    assert [(request.clone_missing, request.directory.name, request.configuration.name)
            for request in requests] == [
        (False, "DropperModules", "DropperModules.conf"),
        (True, "ShellCodeModules", "ShellCodeModules.conf"),
    ]
    factory.assert_not_called()


@pytest.mark.anyio
async def test_mcp_generates_local_dropper_with_temporary_workspace_and_typed_result(capsys):
    requests = []
    workspaces = []
    operations_seen = []

    class FakeDiscoveryService:
        def discover(self, request):
            requests.append(request)
            if request.directory.name == "DropperModules":
                return DiscoveryResult((SimpleNamespace(__name__="Demo"),), (), ())
            return DiscoveryResult((), (), ())

    class FakeGenerationService:
        def __init__(self, operations, droppers, shellcodes):
            operations_seen.append((operations, droppers, shellcodes))

        def generate(self, request):
            print("generator diagnostic")
            assert request.work_directory.is_dir()
            workspaces.append(request.work_directory)
            assert request.additional_args == ("--example",)
            assert request.target_arch == "arm64"
            return GenerateDropperResult("run payload", ("payload.exe",), "windows")

    grpc_factory = mock.Mock(return_value=object())
    async with Client(build_server(grpc_factory, discovery_service_factory=FakeDiscoveryService,
                                   generation_service_factory=FakeGenerationService),
                      raise_exceptions=True) as client:
        result = (await client.call_tool("generate_local_dropper", {
            "module": "demo", "download_listener_hash": "download", "beacon_listener_hash": "beacon",
            "target_arch": "arm64", "additional_args": ["--example"],
        })).structured_content

    assert result == {
        "ok": True, "module": "demo", "download_listener_hash": "download",
        "beacon_listener_hash": "beacon", "execution_command": "run payload",
        "hosted_files": ["payload.exe"], "target_os": "windows", "error": None,
    }
    assert len(requests) == 2 and all(not request.clone_missing for request in requests)
    assert len(operations_seen) == 1
    assert not workspaces[0].exists()
    grpc_factory.assert_called_once()
    captured = capsys.readouterr()
    assert "generator diagnostic" not in captured.out
    assert "generator diagnostic" in captured.err


@pytest.mark.anyio
async def test_mcp_generation_returns_service_failure_with_partial_uploads():
    class FakeDiscoveryService:
        def discover(self, request):
            return DiscoveryResult((SimpleNamespace(__name__="Demo"),), (), ())

    class FailedGenerationService:
        def __init__(self, *_args):
            pass

        def generate(self, _request):
            return GenerateDropperResult(hosted_files=("first.bin",), error=GenerationError(
                GenerationErrorKind.UPLOAD, "second upload failed"))

    async with Client(build_server(lambda: object(), discovery_service_factory=FakeDiscoveryService,
                                   generation_service_factory=FailedGenerationService),
                      raise_exceptions=True) as client:
        result = (await client.call_tool("generate_local_dropper", {
            "module": "Demo", "download_listener_hash": "download", "beacon_listener_hash": "beacon",
        })).structured_content
    assert result["ok"] is False
    assert result["hosted_files"] == ["first.bin"]
    assert result["error"] == {"kind": "upload", "message": "second upload failed"}


@pytest.mark.anyio
async def test_mcp_generation_runs_default_service_with_fake_teamserver():
    class Demo:
        @staticmethod
        def generatePayloadsExploration(binary, binary_args, raw_shellcode, url, additional_args):
            assert (binary, binary_args, raw_shellcode) == ("", "", "finalShellcode.bin")
            assert url == "http://127.0.0.1:8080/uploads/"
            Path("payload.bin").write_bytes(b"payload")
            return ["payload.bin"], [], "run payload"

    class Shellcode:
        @staticmethod
        def buildLoaderShellcode(beacon_file, _unused, beacon_arg, mode):
            assert (beacon_file, beacon_arg, mode) == ("./Beacon-x64.exe", "127.0.0.1 8080 http", 3)
            Path("finalShellcode.bin").write_bytes(b"shellcode")

    class LocalDiscovery:
        def discover(self, request):
            modules = (Demo,) if request.directory.name == "DropperModules" else (Shellcode,)
            return DiscoveryResult(modules, (), ())

    class FakeGrpc:
        def __init__(self):
            self.uploads = []

        def getListenerInfo(self, request):
            return SimpleNamespace(status=pb.OK, type="http", address="127.0.0.1",
                                   port="8080", download_uri="/uploads/", message="")

        def getBeaconBinary(self, request):
            assert request.target_arch == "x64"
            return SimpleNamespace(status=pb.OK, data=b"beacon", message="")

        def uploadListenerFile(self, request):
            self.uploads.append((request.listener_hash, request.filename, request.data))
            return SimpleNamespace(status=pb.OK, message="")

    grpc_client = FakeGrpc()
    async with Client(build_server(lambda: grpc_client, discovery_service_factory=LocalDiscovery),
                      raise_exceptions=True) as client:
        result = (await client.call_tool("generate_local_dropper", {
            "module": "Demo", "download_listener_hash": "download", "beacon_listener_hash": "beacon",
            "shellcode_generator": "Shellcode",
        })).structured_content

    assert result["ok"] is True
    assert result["execution_command"] == "run payload"
    assert result["hosted_files"] == ["payload.bin"]
    assert grpc_client.uploads == [("download", "payload.bin", b"payload")]


@pytest.mark.anyio
async def test_invalid_mcp_arguments_are_rejected_before_connection():
    factory = mock.Mock()
    async with Client(build_server(factory), raise_exceptions=True) as client:
        for name, arguments in (
            ("list_listeners", {"limit": 101}),
            ("list_sessions", {"offset": -1}),
            ("get_command_help", {"command": "help", "beacon_hash": "only-one"}),
            ("list_modules", {"beacon_hash": "b", "listener_hash": ""}),
            ("list_local_generators", {"kind": "unknown"}),
            ("sync_local_generators", {"kind": "dropper", "limit": 101}),
            ("generate_local_dropper", {"module": "", "download_listener_hash": "d", "beacon_listener_hash": "b"}),
            ("generate_local_dropper", {"module": "Demo", "download_listener_hash": "d",
                                        "beacon_listener_hash": "b", "target_arch": "wrong"}),
            ("list_jobs", {"page_size": 101}),
            ("read_job_output", {"job_id": "job-1", "max_bytes": 4097}),
            ("host_artifact", {"artifact_reference": "", "listener_hash": "listener"}),
            ("send_session_command", {"beacon_hash": "beacon", "listener_hash": "listener",
                                      "command": "  "}),
        ):
            result = await client.call_tool(name, arguments)
            assert result.is_error, name
    factory.assert_not_called()


@pytest.mark.anyio
async def test_mcp_host_artifact_reuses_harness_job_id_and_resolves_lost_response():
    class HostClient:
        def __init__(self):
            self.requests = []

        def hostArtifact(self, request):
            self.requests.append(request)
            raise OSError("response lost")

        def getJobExecutionRecord(self, job_id):
            assert job_id == "harness-host-1"
            return pb.JobExecutionRecord(job_id=job_id, state="queued")

    fake = HostClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        arguments = {"artifact_reference": "artifact-1", "listener_hash": "listener-1",
                     "hosted_filename": "payload.bin", "job_id": "harness-host-1"}
        first = (await client.call_tool("host_artifact", arguments)).structured_content
        second = (await client.call_tool("host_artifact", arguments)).structured_content

    assert first == second == {"job_id": "harness-host-1", "state": "queued"}
    assert len(fake.requests) == 2
    assert all(request.job_id == "harness-host-1" and request.origin == "mcp"
               and request.artifact_reference == "artifact-1"
               and request.listener_hash == "listener-1"
               and request.hosted_filename == "payload.bin" for request in fake.requests)


@pytest.mark.anyio
async def test_mcp_send_session_command_returns_receipt_without_loading_output():
    class CommandClient:
        def __init__(self):
            self.submissions = []

        def sendSessionCommandRecord(self, request, *, origin):
            self.submissions.append((request, origin))
            return pb.JobExecutionRecord(job_id=request.command_id, operation="session_command",
                                         state="outcome_unknown", output_size=1000000)

        def getJobOutputChunk(self, *_args):
            pytest.fail("submission must not download job output")

    fake = CommandClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        receipt = (await client.call_tool("send_session_command", {
            "beacon_hash": "beacon-1", "listener_hash": "listener-1",
            "command": "whoami", "job_id": "harness-command-1",
        })).structured_content

    assert receipt == {"job_id": "harness-command-1", "state": "outcome_unknown"}
    assert len(fake.submissions) == 1
    request, origin = fake.submissions[0]
    assert (request.command_id, request.session.beacon_hash, request.session.listener_hash,
            request.command, origin) == (
        "harness-command-1", "beacon-1", "listener-1", "whoami", "mcp",
    )


@pytest.mark.anyio
async def test_mcp_send_session_command_preserves_job_id_when_outcome_is_uncertain():
    class LostCommandClient:
        def sendSessionCommandRecord(self, request, *, origin):
            assert (request.command_id, origin) == ("harness-command-2", "mcp")
            raise OSError("response lost")

        def getJobExecutionRecord(self, job_id):
            assert job_id == "harness-command-2"
            raise OSError("lookup unavailable")

    async with Client(build_server(LostCommandClient), raise_exceptions=True) as client:
        receipt = (await client.call_tool("send_session_command", {
            "beacon_hash": "beacon-1", "listener_hash": "listener-1",
            "command": "whoami", "job_id": "harness-command-2",
        })).structured_content

    assert receipt == {"job_id": "harness-command-2", "state": "outcome_unknown"}


def test_job_record_lookup_does_not_fetch_large_output():
    client = object.__new__(GrpcClient)
    client.stub = mock.MagicMock()
    client.metadata = []
    client._unary_rpc = lambda _operation, call: call()
    client.stub.GetJobExecution.return_value = pb.JobExecutionRecord(
        job_id="job-1", output_size=1024, output_inline=b"preview",
    )

    record = client.getJobExecutionRecord("job-1")

    assert record.output_inline == b"preview"
    client.stub.GetJobOutputChunk.assert_not_called()


@pytest.mark.anyio
async def test_stdio_entrypoint_exposes_tools_without_connecting_to_teamserver():
    repo_root = Path(__file__).resolve().parents[2]
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "C2Client.mcp_server"],
        env={
            "C2_PROTOCOL_PYTHON_ROOT": str(repo_root / "build-codex-scratch/generated/python_protocol"),
            "C2_ENV_FILE": str(repo_root / "C2Client/tests/.missing-test.env"),
        },
    )
    async with Client(params) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
    assert "list_sessions" in names
    assert "read_job_output" in names
    assert "list_local_generators" in names
    assert "sync_local_generators" in names
    assert "generate_local_dropper" in names
