"""MCP protocol contract for the TeamServer adapter."""

from __future__ import annotations

from pathlib import Path
import sys
import time
from types import SimpleNamespace
from unittest import mock

import grpc
import pytest
from mcp import Client, StdioServerParameters

from C2Client.grpcClient import GrpcClient, TeamServerApi_pb2 as pb
from C2Client.mcp_server import MCP_VERSION, build_server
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
        return [pb.CommandSpec(name="help", description="Show help",
                               command_template="help {command}", examples=["help sleep"])]

    def getCommandHelp(self, request):
        self.calls.append("GetCommandHelp")
        assert request.command == "help"
        return pb.CommandHelpResponse(status=pb.OK, command="help", help="Help text")

    def getModuleInventory(self, session):
        self.calls.append("GetModuleInventory")
        assert (session.beacon_hash, session.listener_hash) == ("beacon-1", "listener-1")
        return pb.ModuleInventoryResponse(inventory_state="known",
                                          modules=[pb.LoadedModule(name="sample", state="loaded")])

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
            "list_listeners", "add_listener", "stop_listener", "list_sessions",
            "get_service_info", "list_credentials", "get_credential_metadata", "add_credential_from_file",
            "rotate_credential_from_file", "delete_credential", "list_artifacts", "list_commands",
            "stop_session", "control_socks", "cancel_job", "upload_artifact", "download_artifact",
            "download_artifact_to_file",
            "install_tool", "delete_artifact",
            "get_command_help", "list_modules", "list_jobs", "get_job", "read_job_output",
            "host_artifact", "send_session_command", "list_local_generators", "sync_local_generators",
            "generate_local_dropper",
        }
        assert all(tool.annotations and tool.annotations.read_only_hint
                   for tool in tools.tools if tool.name not in {
                       "host_artifact", "send_session_command", "sync_local_generators",
                       "generate_local_dropper", "add_listener", "stop_listener", "stop_session",
                       "control_socks", "cancel_job", "upload_artifact", "download_artifact_to_file",
                       "install_tool", "delete_artifact", "add_credential_from_file",
                       "rotate_credential_from_file", "delete_credential"})
        assert all(tool.annotations and not tool.annotations.read_only_hint
                   for tool in tools.tools if tool.name in {
                       "host_artifact", "send_session_command", "sync_local_generators",
                       "generate_local_dropper", "add_listener", "stop_listener", "stop_session",
                       "control_socks", "cancel_job", "upload_artifact", "download_artifact_to_file",
                       "install_tool", "delete_artifact", "add_credential_from_file",
                       "rotate_credential_from_file", "delete_credential"})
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
        assert (await client.call_tool("list_commands", {"kind": "common"})).structured_content[
            "commands"][0]["examples"] == ["help sleep"]
        assert (await client.call_tool("get_command_help", {"command": "help"})).structured_content[
            "help"] == "Help text"
        assert (await client.call_tool("get_command_help", {
            "command": "help", "beacon_hash": "beacon-1",
        })).structured_content["help"] == "Help text"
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
        "ListCommands", "GetCommandHelp", "GetModuleInventory", "ListJobExecutions",
        "GetJobExecution", "GetJobOutputChunk",
    }


@pytest.mark.anyio
async def test_mcp_help_accepts_command_name_and_uses_teamserver_help_syntax():
    class HelpClient:
        def __init__(self):
            self.requests = []

        def getCommandHelp(self, request):
            self.requests.append(request)
            return pb.CommandHelpResponse(status=pb.OK, command=request.command,
                                          help="Usage: loadModule <module>")

    fake = HelpClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        result = (await client.call_tool("get_command_help", {
            "command": "loadModule", "beacon_hash": "beacon", "listener_hash": "listener",
        })).structured_content
        assert result == {"command": "loadModule", "help": "Usage: loadModule <module>"}
        legacy = (await client.call_tool("get_command_help", {
            "command": "help loadModule",
        })).structured_content
        assert legacy["command"] == "loadModule"
    assert [request.command for request in fake.requests] == ["help loadModule", "help loadModule"]
    assert (fake.requests[0].session.beacon_hash, fake.requests[0].session.listener_hash) == (
        "beacon", "listener")


@pytest.mark.anyio
async def test_mcp_credential_metadata_and_private_file_import(tmp_path):
    summary = pb.CredentialSummary(
        credential_id="abcdef1234567890", display_name="CORP alice", type="password",
        username="alice", domain="CORP", secret_fields=["password"], tags=["lab"],
    )

    class CredentialClient:
        def __init__(self):
            self.queries = []
            self.gets = []
            self.added = []
            self.updated = []
            self.deleted = []

        def listCredentials(self, query):
            self.queries.append(query)
            return [summary]

        def getCredential(self, credential_id, reveal_secret=False):
            self.gets.append((credential_id, reveal_secret))
            if credential_id == "missing":
                return pb.CredentialDetail(status=pb.KO, message="Credential not found.")
            return pb.CredentialDetail(status=pb.OK, summary=summary,
                                       secrets=[pb.CredentialSecret(name="password", value="never-return")])

        def addCredential(self, request):
            self.added.append(request)
            return pb.OperationAck(status=pb.OK)

        def updateCredential(self, request):
            self.updated.append(request)
            return pb.OperationAck(status=pb.OK)

        def deleteCredential(self, credential_id):
            self.deleted.append(credential_id)
            return pb.OperationAck(status=pb.OK, message="Deleted.")

    secret_file = tmp_path / "private.json"
    secret_file.write_text('{"secrets":{"password":"Secret123!"}}', encoding="utf-8")
    secret_file.chmod(0o600)
    fake = CredentialClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        listed = (await client.call_tool("list_credentials", {
            "credential_type": "password", "domain": "CORP", "limit": 1,
        })).structured_content
        assert listed["total"] == 1
        assert listed["credentials"][0]["secret_fields"] == ["password"]
        assert "secrets" not in listed["credentials"][0]
        assert (fake.queries[0].type, fake.queries[0].domain) == ("password", "CORP")

        metadata = (await client.call_tool("get_credential_metadata", {
            "credential_id": summary.credential_id,
        })).structured_content
        assert metadata["credential"]["credential_id"] == summary.credential_id
        assert "secrets" not in metadata["credential"]
        assert fake.gets == [(summary.credential_id, False)]

        added = (await client.call_tool("add_credential_from_file", {
            "source_file": str(secret_file), "display_name": "CORP alice",
            "credential_type": "password", "username": "alice", "domain": "CORP",
        })).structured_content
        assert added["ok"] is True
        assert len(added["credential_id"]) == 16
        assert added["secret_fields"] == ["password"]
        assert fake.added[0].credential_id == added["credential_id"]
        assert [(item.name, item.value) for item in fake.added[0].secrets] == [
            ("password", "Secret123!")]

        rotated = (await client.call_tool("rotate_credential_from_file", {
            "credential_id": summary.credential_id, "source_file": str(secret_file),
        })).structured_content
        assert rotated == {"ok": True, "credential_id": summary.credential_id,
                           "secret_fields": ["password"]}
        assert fake.gets[-1] == (summary.credential_id, False)
        assert fake.updated[0].replace_secrets is True
        assert [(item.name, item.value) for item in fake.updated[0].secrets] == [
            ("password", "Secret123!")]
        assert (await client.call_tool("rotate_credential_from_file", {
            "credential_id": "abcdef12", "source_file": str(secret_file),
        })).is_error

        deleted = (await client.call_tool("delete_credential", {
            "credential_id": summary.credential_id,
        })).structured_content
        assert deleted == {"ok": True, "credential_id": summary.credential_id,
                           "message": "Deleted."}
        assert fake.deleted == [summary.credential_id]
        assert fake.gets[-1] == (summary.credential_id, False)
        assert (await client.call_tool("delete_credential", {
            "credential_id": "abcdef12",
        })).is_error
        assert (await client.call_tool("delete_credential", {
            "credential_id": "  ",
        })).is_error
        missing = (await client.call_tool("delete_credential", {
            "credential_id": "missing",
        })).structured_content
        assert missing == {"ok": False, "credential_id": "missing",
                           "message": "Credential was not found."}
        assert fake.deleted == [summary.credential_id]

        for result in (listed, metadata, added, rotated, deleted):
            assert "Secret123!" not in str(result)
            assert "never-return" not in str(result)


@pytest.mark.anyio
async def test_mcp_service_info_identifies_loaded_mcp_and_teamserver():
    class InfoClient:
        def getServerInfo(self):
            return pb.ServerInfoResponse(version="0.0.0", source_revision="a" * 40,
                                         source_dirty=False)

    async with Client(build_server(InfoClient), raise_exceptions=True) as client:
        assert client.server_info.version == MCP_VERSION
        result = (await client.call_tool("get_service_info", {})).structured_content
    assert result == {"mcp_version": MCP_VERSION, "teamserver": {
        "version": "0.0.0", "source_revision": "a" * 40, "source_dirty": False,
    }}


@pytest.mark.anyio
async def test_mcp_service_info_reports_legacy_bindings_without_losing_mcp_version():
    async with Client(build_server(object), raise_exceptions=True) as client:
        result = (await client.call_tool("get_service_info", {})).structured_content
    assert result["mcp_version"] == MCP_VERSION
    assert result["teamserver"] is None
    assert "bindings" in result["message"]


@pytest.mark.anyio
async def test_mcp_credential_import_rejects_unsafe_files_and_invalid_values(tmp_path):
    class CredentialClient:
        def __init__(self):
            self.added = []

        def addCredential(self, request):
            self.added.append(request)
            return pb.OperationAck(status=pb.OK)

    fake = CredentialClient()
    source = tmp_path / "secrets.json"
    source.write_text('{"secrets":{"password":"private"}}', encoding="utf-8")
    source.chmod(0o644)
    linked = tmp_path / "link.json"
    linked.symlink_to(source)

    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        arguments = {"source_file": str(source), "display_name": "test"}
        assert (await client.call_tool("add_credential_from_file", arguments)).is_error
        source.chmod(0o600)
        assert (await client.call_tool("add_credential_from_file", {
            **arguments, "source_file": str(linked),
        })).is_error
        for content in ('{"secrets":{}}', '{"secrets":{"bad name":"private"}}',
                        '{"secrets":{"password":""}}', '{"secrets":{"password":"private"},"extra":1}'):
            source.write_text(content, encoding="utf-8")
            result = await client.call_tool("add_credential_from_file", arguments)
            assert result.is_error
            assert "private" not in str(result)
        assert fake.added == []


@pytest.mark.anyio
async def test_mcp_command_catalog_exposes_vault_credential_filter():
    class CatalogClient:
        def listCommands(self, query):
            command = pb.CommandSpec(name="makeToken", command_template="makeToken --vault {vault}")
            argument = command.args.add(name="--vault", type="credential")
            argument.credential_filter.type = "password"
            return [command]

    async with Client(build_server(CatalogClient), raise_exceptions=True) as client:
        result = (await client.call_tool("list_commands", {})).structured_content
        argument = result["commands"][0]["args"][0]
        assert argument["credential_filter"] == {"type": "password", "include_expired": False}
        assert argument["credential_filters"] == []


@pytest.mark.anyio
async def test_mcp_artifact_filters_and_metadata_support_module_selection():
    class ArtifactClient:
        def listArtifacts(self, query):
            assert (query.category, query.scope, query.platform, query.arch,
                    query.target, query.runtime, query.format) == (
                "module", "beacon", "windows", "x64", "beacon", "native", "dll")
            return [pb.ArtifactSummary(
                artifact_id="module-1", name="Whoami.dll", category="module",
                scope="beacon", platform="windows", arch="x64", target="beacon",
                runtime="native", format="dll", source="release", tags=["signed"],
                description="Windows identity module",
            )]

    async with Client(build_server(ArtifactClient), raise_exceptions=True) as client:
        result = (await client.call_tool("list_artifacts", {
            "category": "module", "scope": "beacon", "platform": "windows", "arch": "x64",
            "target": "beacon", "runtime": "native", "format": "dll",
        })).structured_content
        assert result["artifacts"][0]["target"] == "beacon"
        assert result["artifacts"][0]["runtime"] == "native"
        assert result["artifacts"][0]["tags"] == ["signed"]


@pytest.mark.anyio
async def test_mcp_session_liveness_is_a_suspicion_and_windows_output_can_be_decoded():
    class SessionClient:
        def listSessions(self):
            return [
                pb.Session(beacon_hash="fresh", state=pb.SESSION_STATE_RUNNING,
                           last_proof_of_life="2.5"),
                pb.Session(beacon_hash="stale", state=pb.SESSION_STATE_RUNNING,
                           last_proof_of_life="35.0"),
                pb.Session(beacon_hash="unknown", state=pb.SESSION_STATE_RUNNING),
                pb.Session(beacon_hash="stopped", state=pb.SESSION_STATE_STOPPED,
                           last_proof_of_life="-1", killed=True),
                pb.Session(beacon_hash="stopping", state=pb.SESSION_STATE_STOPPING,
                           last_proof_of_life="2.0"),
            ]

        def getJobOutputChunk(self, job_id, offset, max_bytes):
            return pb.GetJobOutputChunkResponse(data="utilisateurs authentifiés".encode("cp1252"),
                                                total_size=24, next_offset=24, complete=True)

    async with Client(build_server(SessionClient), raise_exceptions=True) as client:
        sessions = (await client.call_tool("list_sessions", {})).structured_content["sessions"]
        assert [(item["beacon_hash"], item["liveness"]) for item in sessions] == [
            ("fresh", "responsive"), ("stale", "suspected_lost"),
            ("unknown", "unknown"), ("stopped", "stopped"),
            ("stopping", "stopping"),
        ]
        assert sessions[1]["proof_age_seconds"] == 35.0
        threshold = (await client.call_tool("list_sessions", {
            "stale_after_seconds": 60,
        })).structured_content["sessions"]
        assert threshold[1]["liveness"] == "responsive"
        missed = (await client.call_tool("list_sessions", {
            "expected_checkin_seconds": 10, "missed_proofs": 3,
        })).structured_content["sessions"]
        assert missed[1]["liveness"] == "responsive"
        assert missed[1]["missed_proofs_estimate"] == 2
        missed = (await client.call_tool("list_sessions", {
            "expected_checkin_seconds": 5, "missed_proofs": 3,
        })).structured_content["sessions"]
        assert missed[1]["liveness"] == "suspected_lost"
        undecoded = (await client.call_tool("read_job_output", {"job_id": "job"})).structured_content
        assert "text" not in undecoded
        assert "text_decode_error" in undecoded
        decoded = (await client.call_tool("read_job_output", {
            "job_id": "job", "text_encoding": "cp1252",
        })).structured_content
        assert decoded["text"] == "utilisateurs authentifiés"
        assert decoded["text_encoding"] == "cp1252"


@pytest.mark.anyio
async def test_mcp_queued_job_reports_stale_route_without_changing_durable_state():
    class JobClient:
        def getJobExecutionRecord(self, job_id):
            return pb.JobExecutionRecord(
                job_id=job_id, operation="session_command", state="queued",
                normalized_input='{"beacon_hash":"beacon","listener_hash":"listener","command":"whoami"}',
            )

        def listSessions(self):
            return [pb.Session(beacon_hash="beacon", listener_hash="listener",
                               state=pb.SESSION_STATE_RUNNING, last_proof_of_life="2400")]

    async with Client(build_server(JobClient), raise_exceptions=True) as client:
        result = (await client.call_tool("get_job", {"job_id": "job-1"})).structured_content
    assert result["state"] == "queued"
    assert result["route_liveness"] == "suspected_lost"
    assert result["proof_age_seconds"] == 2400.0
    assert result["response_outlook"] == "unlikely_while_stale"


@pytest.mark.anyio
async def test_mcp_dequeued_job_timeout_is_diagnostic_not_beacon_receipt():
    class JobClient:
        def getJobExecutionRecord(self, job_id):
            return pb.JobExecutionRecord(
                job_id=job_id, operation="session_command", state="queued",
                normalized_input='{"beacon_hash":"beacon","listener_hash":"listener","command":"pwd"}',
                queue_phase="dequeued", last_dequeued_at=int(time.time() * 1000) - 10000,
            )

        def listSessions(self):
            return [pb.Session(beacon_hash="beacon", listener_hash="listener",
                               state=pb.SESSION_STATE_RUNNING, last_proof_of_life="1")]

    async with Client(build_server(JobClient), raise_exceptions=True) as client:
        result = (await client.call_tool("get_job", {
            "job_id": "job-1", "response_timeout_seconds": 1,
        })).structured_content
    assert result["state"] == "queued"
    assert result["queue_phase"] == "dequeued"
    assert result["delivery_interpretation"] == "left_teamserver_queue_beacon_receipt_unconfirmed"
    assert result["phase_wait_status"] == "overdue"
    assert result["response_outlook"] == "pending"


@pytest.mark.anyio
async def test_mcp_module_inventory_unknown_is_not_empty_beacon_attestation():
    class InventoryClient:
        def getModuleInventory(self, session):
            assert session.beacon_hash == "beacon"
            return pb.ModuleInventoryResponse(inventory_state="unknown")

    async with Client(build_server(InventoryClient), raise_exceptions=True) as client:
        result = (await client.call_tool("list_modules", {"beacon_hash": "beacon"})).structured_content
    assert result["modules"] == []
    assert result["inventory_state"] == "unknown"


@pytest.mark.anyio
async def test_mcp_legacy_teamserver_module_inventory_is_unknown():
    class Unimplemented(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.UNIMPLEMENTED

    class InventoryClient:
        def getModuleInventory(self, session):
            raise Unimplemented()

        def listModules(self, session):
            return [pb.LoadedModule(name="Whoami", state="loaded")]

    async with Client(build_server(InventoryClient), raise_exceptions=True) as client:
        result = (await client.call_tool("list_modules", {"beacon_hash": "beacon"})).structured_content
    assert result["modules"][0]["name"] == "Whoami"
    assert result["inventory_state"] == "unknown"


@pytest.mark.anyio
async def test_mcp_queued_job_without_listener_hint_uses_unique_beacon_route():
    class JobClient:
        def getJobExecutionRecord(self, job_id):
            return pb.JobExecutionRecord(
                job_id=job_id, operation="session_command", state="queued",
                normalized_input='{"beacon_hash":"beacon","listener_hash":"","command":"pwd"}',
            )

        def listSessions(self):
            return [pb.Session(beacon_hash="beacon", listener_hash="current-route",
                               state=pb.SESSION_STATE_RUNNING, last_proof_of_life="100")]

    async with Client(build_server(JobClient), raise_exceptions=True) as client:
        result = (await client.call_tool("get_job", {
            "job_id": "job-1", "stale_after_seconds": 5,
        })).structured_content
    assert result["listener_hash_observed"] == "current-route"
    assert result["response_outlook"] == "unlikely_while_stale"


@pytest.mark.anyio
async def test_mcp_job_uses_durable_route_and_does_not_call_late_proof_death():
    class JobClient:
        proof_age = "2400"

        def getJobExecutionRecord(self, job_id):
            return pb.JobExecutionRecord(
                job_id=job_id, operation="session_command", state="queued",
                normalized_input='{"beacon_hash":"beacon","listener_hash":"old-hint","command":"whoami"}',
                resolved_listener_hash="actual-route",
            )

        def listSessions(self):
            return [pb.Session(beacon_hash="beacon", listener_hash="actual-route",
                               state=pb.SESSION_STATE_RUNNING,
                               last_proof_of_life=self.proof_age)]

    fake = JobClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        stale = (await client.call_tool("get_job", {"job_id": "job-1"})).structured_content
        fake.proof_age = "1"
        responsive = (await client.call_tool("get_job", {"job_id": "job-1"})).structured_content
    assert stale["resolved_listener_hash"] == "actual-route"
    assert stale["state"] == "queued" and stale["route_liveness"] == "suspected_lost"
    assert stale["response_outlook"] == "unlikely_while_stale"
    assert responsive["state"] == "queued" and responsive["route_liveness"] == "responsive"
    assert responsive["response_outlook"] == "pending"


@pytest.mark.anyio
async def test_mcp_job_does_not_replace_missing_durable_route_with_current_route():
    class JobClient:
        def getJobExecutionRecord(self, job_id):
            return pb.JobExecutionRecord(
                job_id=job_id, operation="session_command", state="queued",
                normalized_input='{"beacon_hash":"beacon","listener_hash":"old-hint","command":"pwd"}',
                resolved_listener_hash="original-route",
            )

        def listSessions(self):
            return [pb.Session(beacon_hash="beacon", listener_hash="new-route",
                               state=pb.SESSION_STATE_RUNNING, last_proof_of_life="1")]

    async with Client(build_server(JobClient), raise_exceptions=True) as client:
        result = (await client.call_tool("get_job", {"job_id": "job-1"})).structured_content
    assert result["resolved_listener_hash"] == "original-route"
    assert result["response_outlook"] == "route_changed"
    assert "listener_hash_observed" not in result


@pytest.mark.anyio
async def test_mcp_add_and_stop_listener_return_teamserver_ack_without_secret():
    class ListenerClient:
        available_listener_types = ("http", "https", "tcp", "dns", "github")

        def __init__(self):
            self.added = []
            self.stopped = []

        def addListener(self, listener):
            self.added.append(listener)
            return pb.OperationAck(status=pb.OK, message="Listener created.",
                                   listener_hash="listener-new", listener_state=pb.LISTENER_STATE_RUNNING)

        def stopListener(self, selector):
            self.stopped.append(selector)
            return pb.OperationAck(status=pb.OK, message="Listener stop pending.",
                                   listener_hash=selector.listener_hash,
                                   listener_state=pb.LISTENER_STATE_STOPPING)

    fake = ListenerClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        created = (await client.call_tool("add_listener", {
            "listener_type": " HTTPS ", "ip": " 127.0.0.1 ", "port": 8443,
        })).structured_content
        github = (await client.call_tool("add_listener", {
            "listener_type": "github", "project": "owner/repo", "token": "secret-token",
        })).structured_content
        dns = (await client.call_tool("add_listener", {
            "listener_type": "dns", "domain": "example.com", "port": 53,
        })).structured_content
        stopped = (await client.call_tool("stop_listener", {
            "listener_hash": " listener-new ",
        })).structured_content

    assert created == github == dns == {
        "ok": True, "message": "Listener created.", "listener_hash": "listener-new",
        "state": "LISTENER_STATE_RUNNING",
    }
    assert stopped == {
        "ok": True, "message": "Listener stop pending.", "listener_hash": "listener-new",
        "state": "LISTENER_STATE_STOPPING",
    }
    assert [(item.type, item.ip, item.domain, item.project, item.port) for item in fake.added] == [
        ("https", "127.0.0.1", "", "", 8443),
        ("github", "", "", "owner/repo", 0),
        ("dns", "", "example.com", "", 53),
    ]
    assert fake.added[1].token == "secret-token"
    assert [item.listener_hash for item in fake.stopped] == ["listener-new"]
    assert "secret-token" not in str(github)


@pytest.mark.anyio
async def test_mcp_listener_mutation_preserves_server_rejections_and_capabilities():
    class ListenerClient:
        available_listener_types = ("https",)

        def __init__(self):
            self.calls = []

        def addListener(self, listener):
            self.calls.append(("add", listener))
            return pb.OperationAck(status=pb.KO, message="Port already in use.")

        def stopListener(self, selector):
            self.calls.append(("stop", selector))
            return pb.OperationAck(status=pb.KO, message="Listener not found.")

    fake = ListenerClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        unavailable = await client.call_tool("add_listener", {
            "listener_type": "tcp", "ip": "127.0.0.1", "port": 4444,
        })
        assert unavailable.is_error
        rejected_add = (await client.call_tool("add_listener", {
            "listener_type": "https", "ip": "127.0.0.1", "port": 8443,
        })).structured_content
        rejected_stop = (await client.call_tool("stop_listener", {
            "listener_hash": "missing",
        })).structured_content

    assert rejected_add == {
        "ok": False, "message": "Port already in use.", "listener_hash": "",
        "state": "LISTENER_STATE_UNSPECIFIED",
    }
    assert rejected_stop == {
        "ok": False, "message": "Listener not found.", "listener_hash": "",
        "state": "LISTENER_STATE_UNSPECIFIED",
    }
    assert [action for action, _ in fake.calls] == ["add", "stop"]


@pytest.mark.anyio
async def test_mcp_stop_session_returns_resolved_route_and_server_rejection():
    class SessionClient:
        def __init__(self):
            self.selectors = []

        def stopSession(self, selector):
            self.selectors.append(selector)
            if selector.beacon_hash == "missing":
                return pb.OperationAck(status=pb.KO, message="Session not found.")
            return pb.OperationAck(status=pb.OK, message="Session stop queued.",
                                   session_beacon_hash=selector.beacon_hash,
                                   session_listener_hash="resolved-route",
                                   session_state=pb.SESSION_STATE_STOPPING)

    fake = SessionClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        accepted = (await client.call_tool("stop_session", {
            "beacon_hash": " beacon-1 ", "listener_hash": " old-route ",
        })).structured_content
        beacon_only = (await client.call_tool("stop_session", {
            "beacon_hash": "beacon-2",
        })).structured_content
        rejected = (await client.call_tool("stop_session", {
            "beacon_hash": "missing", "listener_hash": "route",
        })).structured_content

    assert accepted == {
        "ok": True, "message": "Session stop queued.", "beacon_hash": "beacon-1",
        "listener_hash": "resolved-route", "state": "SESSION_STATE_STOPPING",
    }
    assert rejected == {
        "ok": False, "message": "Session not found.", "beacon_hash": "",
        "listener_hash": "", "state": "SESSION_STATE_UNSPECIFIED",
    }
    assert beacon_only["listener_hash"] == "resolved-route"
    assert [(item.beacon_hash, item.listener_hash) for item in fake.selectors] == [
        ("beacon-1", "old-route"), ("beacon-2", ""), ("missing", "route"),
    ]


@pytest.mark.anyio
async def test_mcp_control_socks_submits_all_actions_with_reusable_job_ids():
    class SocksClient:
        def __init__(self):
            self.requests = []

        def controlSocks(self, request):
            self.requests.append(request)
            return pb.JobExecutionRecord(job_id=request.job_id, state="queued")

    fake = SocksClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        for action, beacon in (("start", ""), ("bind", "beacon-1"),
                               ("unbind", ""), ("stop", "")):
            result = (await client.call_tool("control_socks", {
                "action": action, "beacon_hash": beacon, "job_id": f"socks-{action}",
            })).structured_content
            assert result == {"job_id": f"socks-{action}", "state": "queued"}

    assert [(request.action, request.beacon_hash, request.origin, request.job_id)
            for request in fake.requests] == [
        (action, beacon, "mcp", f"socks-{action}") for action, beacon in (
            ("start", ""), ("bind", "beacon-1"), ("unbind", ""), ("stop", ""))
    ]


@pytest.mark.anyio
async def test_mcp_upload_and_delete_artifact_return_ack_and_exact_id(tmp_path):
    source = tmp_path / "sample.bin"
    source.write_bytes(b"sample-data")

    class ArtifactClient:
        def __init__(self):
            self.uploads = []
            self.deletes = []

        def uploadArtifact(self, name, data, platform, arch):
            self.uploads.append((name, data, platform, arch))
            return pb.OperationAck(status=pb.OK, message="Uploaded.", artifact_id="artifact-new")

        def deleteArtifact(self, artifact_id):
            self.deletes.append(artifact_id)
            if artifact_id == "protected":
                return pb.OperationAck(status=pb.KO, message="Artifact is protected.")
            return pb.OperationAck(status=pb.OK, message="Deleted.")

    fake = ArtifactClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        uploaded = (await client.call_tool("upload_artifact", {
            "source_file": str(source), "name": "renamed.bin", "platform": "windows", "arch": "x64",
        })).structured_content
        deleted = (await client.call_tool("delete_artifact", {
            "artifact_id": " artifact-new ",
        })).structured_content
        rejected = (await client.call_tool("delete_artifact", {
            "artifact_id": "protected",
        })).structured_content

    assert uploaded == {
        "ok": True, "message": "Uploaded.", "artifact_id": "artifact-new",
        "name": "renamed.bin", "size": 11,
        "sha256": "c45df724cba87ac84892bf3eeb910393d69d163e9ad96cac2e2074487eaa907b",
    }
    assert deleted == {"ok": True, "message": "Deleted.", "artifact_id": "artifact-new"}
    assert rejected == {"ok": False, "message": "Artifact is protected.", "artifact_id": "protected"}
    assert fake.uploads == [("renamed.bin", b"sample-data", "windows", "x64")]
    assert fake.deletes == ["artifact-new", "protected"]


@pytest.mark.anyio
async def test_mcp_download_artifact_returns_verified_base64_chunks():
    import hashlib

    payload = b"binary\x00data"
    digest = hashlib.sha256(payload).hexdigest()

    class ArtifactClient:
        def __init__(self):
            self.downloads = []

        def downloadArtifact(self, artifact_id):
            self.downloads.append(artifact_id)
            return pb.ArtifactContent(status=pb.OK, artifact_id=artifact_id,
                                      name="capture.bin", data=payload)

        def listArtifacts(self, query):
            assert query.name_contains == "capture.bin"
            return [pb.ArtifactSummary(artifact_id="a-1", name="capture.bin",
                                       size=len(payload), sha256=digest)]

    fake = ArtifactClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        first = (await client.call_tool("download_artifact", {
            "artifact_id": " a-1 ", "max_bytes": 6,
        })).structured_content
        second = (await client.call_tool("download_artifact", {
            "artifact_id": "a-1", "offset": first["next_offset"], "max_bytes": 6,
        })).structured_content
    assert first == {"artifact_id": "a-1", "name": "capture.bin", "offset": 0,
                     "next_offset": 6, "total_size": len(payload), "complete": False,
                     "sha256": digest, "data_base64": "YmluYXJ5"}
    assert second["data_base64"] == "AGRhdGE="
    assert second["complete"] is True
    assert second["next_offset"] == len(payload)
    assert fake.downloads == ["a-1", "a-1"]


@pytest.mark.anyio
async def test_mcp_download_artifact_rejects_catalog_mismatch():
    class ArtifactClient:
        def downloadArtifact(self, artifact_id):
            return pb.ArtifactContent(status=pb.OK, artifact_id=artifact_id,
                                      name="capture.bin", data=b"wrong")

        def listArtifacts(self, query):
            return [pb.ArtifactSummary(artifact_id="a-1", name="capture.bin",
                                       size=5, sha256="incorrect")]

    async with Client(build_server(ArtifactClient), raise_exceptions=True) as client:
        result = await client.call_tool("download_artifact", {"artifact_id": "a-1"})
        assert result.is_error


@pytest.mark.anyio
async def test_mcp_download_artifact_to_file_verifies_and_never_overwrites(tmp_path):
    import hashlib

    payload = b"large-binary\x00payload"
    digest = hashlib.sha256(payload).hexdigest()

    class ArtifactClient:
        def downloadArtifact(self, artifact_id):
            return pb.ArtifactContent(status=pb.OK, artifact_id=artifact_id,
                                      name="capture.bin", data=payload)

        def listArtifacts(self, query):
            return [pb.ArtifactSummary(artifact_id="a-1", name="capture.bin",
                                       size=len(payload), sha256=digest)]

    destination = tmp_path / "capture.bin"
    async with Client(build_server(ArtifactClient), raise_exceptions=True) as client:
        saved = (await client.call_tool("download_artifact_to_file", {
            "artifact_id": "a-1", "destination_file": str(destination),
        })).structured_content
        repeated = await client.call_tool("download_artifact_to_file", {
            "artifact_id": "a-1", "destination_file": str(destination),
        })
    assert saved == {"ok": True, "artifact_id": "a-1", "name": "capture.bin",
                     "destination_file": str(destination), "size": len(payload), "sha256": digest}
    assert destination.read_bytes() == payload
    assert repeated.is_error
    assert destination.read_bytes() == payload


@pytest.mark.anyio
async def test_mcp_install_tool_uses_existing_artifact_and_reports_outcomes():
    class ToolClient:
        def __init__(self):
            self.downloads = []
            self.installs = []

        def downloadArtifact(self, artifact_id):
            self.downloads.append(artifact_id)
            if artifact_id == "missing":
                return pb.ArtifactContent(status=pb.KO, message="Artifact not found.")
            return pb.ArtifactContent(status=pb.OK, artifact_id=artifact_id, data=b"tool-bytes")

        def installTool(self, request):
            self.installs.append((request.filename, bytes(request.data)))
            if request.filename == "rejected.exe":
                return pb.OperationAck(status=pb.KO, message="Cannot write file.")
            return pb.OperationAck(status=pb.OK, message="ok")

    fake = ToolClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        installed = (await client.call_tool("install_tool", {
            "artifact_id": " artifact-1 ", "filename": "Rubeus.exe",
        })).structured_content
        missing = (await client.call_tool("install_tool", {
            "artifact_id": "missing", "filename": "missing.exe",
        })).structured_content
        rejected = (await client.call_tool("install_tool", {
            "artifact_id": "artifact-2", "filename": "rejected.exe",
        })).structured_content

    assert installed == {
        "ok": True, "message": "ok", "artifact_id": "artifact-1",
        "filename": "Rubeus.exe", "size": 10,
        "sha256": "fd47b8c022387f493d291f522c51f49fcf20de4537f4751f8388281f6e493f8c",
    }
    assert missing == {"ok": False, "message": "Artifact not found.",
                       "artifact_id": "missing", "filename": "missing.exe"}
    assert rejected["ok"] is False
    assert rejected["message"] == "Cannot write file."
    assert fake.downloads == ["artifact-1", "missing", "artifact-2"]
    assert fake.installs == [("Rubeus.exe", b"tool-bytes"),
                             ("rejected.exe", b"tool-bytes")]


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
            ("add_listener", {"listener_type": "https", "ip": "999.1.1.1", "port": 8443}),
            ("add_listener", {"listener_type": "https", "ip": "127.0.0.1", "port": 0}),
            ("add_listener", {"listener_type": "dns", "domain": "https://bad", "port": 53}),
            ("add_listener", {"listener_type": "github", "project": "owner/repo", "token": ""}),
            ("add_listener", {"listener_type": "https", "ip": "127.0.0.1", "port": 8443,
                              "token": "unexpected"}),
            ("stop_listener", {"listener_hash": "  "}),
            ("list_sessions", {"offset": -1}),
            ("list_sessions", {"stale_after_seconds": 0}),
            ("list_sessions", {"expected_checkin_seconds": -1}),
            ("list_sessions", {"missed_proofs": 1}),
            ("stop_session", {"beacon_hash": "  "}),
            ("control_socks", {"action": "invalid"}),
            ("control_socks", {"action": "bind"}),
            ("control_socks", {"action": "stop", "beacon_hash": "beacon"}),
            ("control_socks", {"action": "start", "job_id": "  "}),
            ("upload_artifact", {"source_file": "relative/file.bin"}),
            ("download_artifact", {"artifact_id": "  "}),
            ("download_artifact", {"artifact_id": "a", "offset": -1}),
            ("download_artifact", {"artifact_id": "a", "max_bytes": 4097}),
            ("download_artifact_to_file", {"artifact_id": "a", "destination_file": "relative.bin"}),
            ("install_tool", {"artifact_id": " ", "filename": "tool.exe"}),
            ("install_tool", {"artifact_id": "artifact", "filename": "../tool.exe"}),
            ("install_tool", {"artifact_id": "artifact", "filename": "tool name.exe"}),
            ("delete_artifact", {"artifact_id": "  "}),
            ("get_command_help", {"command": "help", "listener_hash": "only-listener"}),
            ("get_command_help", {"command": "loadModule Whoami.dll"}),
            ("list_modules", {"beacon_hash": ""}),
            ("list_local_generators", {"kind": "unknown"}),
            ("sync_local_generators", {"kind": "dropper", "limit": 101}),
            ("generate_local_dropper", {"module": "", "download_listener_hash": "d", "beacon_listener_hash": "b"}),
            ("generate_local_dropper", {"module": "Demo", "download_listener_hash": "d",
                                        "beacon_listener_hash": "b", "target_arch": "wrong"}),
            ("list_jobs", {"page_size": 101}),
            ("get_job", {"job_id": "a", "stale_after_seconds": 0}),
            ("cancel_job", {"job_id": "  "}),
            ("read_job_output", {"job_id": "job-1", "max_bytes": 4097}),
            ("read_job_output", {"job_id": "job-1", "text_encoding": "unknown"}),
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
                                         state="outcome_unknown", output_size=1000000,
                                         resolved_listener_hash="actual-route")

        def getJobOutputChunk(self, *_args):
            pytest.fail("submission must not download job output")

    fake = CommandClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        receipt = (await client.call_tool("send_session_command", {
            "beacon_hash": "beacon-1", "listener_hash": "listener-1",
            "command": "whoami", "job_id": "harness-command-1",
        })).structured_content

    assert receipt == {"job_id": "harness-command-1", "state": "outcome_unknown",
                       "listener_hash_hint": "listener-1", "resolved_listener_hash": "actual-route"}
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

    assert receipt == {"job_id": "harness-command-2", "state": "outcome_unknown",
                       "listener_hash_hint": "listener-1", "resolved_listener_hash": ""}


@pytest.mark.anyio
async def test_mcp_beacon_only_route_and_queued_cancellation():
    class CommandClient:
        def __init__(self):
            self.submission = None

        def sendSessionCommandRecord(self, request, *, origin):
            self.submission = request
            return pb.JobExecutionRecord(job_id=request.command_id, operation="session_command",
                                         state="queued")

        def cancelJobExecutionRecord(self, job_id):
            assert job_id == "queued-job"
            return pb.JobExecutionRecord(job_id=job_id, operation="session_command",
                                         state="cancelled", error_code="cancelled_by_operator")

    fake = CommandClient()
    async with Client(build_server(lambda: fake), raise_exceptions=True) as client:
        receipt = (await client.call_tool("send_session_command", {
            "beacon_hash": "beacon-1", "command": "pwd", "job_id": "queued-job",
        })).structured_content
        cancelled = (await client.call_tool("cancel_job", {"job_id": "queued-job"})).structured_content

    assert receipt == {"job_id": "queued-job", "state": "queued", "listener_hash_hint": "",
                       "resolved_listener_hash": ""}
    assert fake.submission.session.beacon_hash == "beacon-1"
    assert fake.submission.session.listener_hash == ""
    assert cancelled["state"] == "cancelled"
    assert cancelled["error_code"] == "cancelled_by_operator"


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
