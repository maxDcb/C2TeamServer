"""MCP adapter for the TeamServer gRPC API.

The host starts this module over stdio. No Qt objects or LLM provider are loaded.
"""

from __future__ import annotations

import base64
import json
import math
import os
from importlib.metadata import PackageNotFoundError, version as package_version
from contextlib import redirect_stdout
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
import re
import secrets
import stat
import sys
import time
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Any, Callable, Sequence

import grpc
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .env import env_bool, env_int, env_value
from .grpcClient import GrpcClient, TeamServerApi_pb2
from .module_discovery import (
    GeneratorKind, ModuleDiscoveryService, default_discovery_request,
)
from .local_generation_service import (
    GenerateDropperRequest, LocalGenerationService, normalize_windows_arch,
)
from .operations import TeamServerOperations


READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)
PUBLISH = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False)
COMMAND = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False)
_TOOL_FILENAME = re.compile(r"[A-Za-z0-9_.-]+\Z")
_SECRET_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
_MAX_CREDENTIAL_FILE_BYTES = 65536


def _loaded_mcp_version() -> str:
    try:
        release = package_version("C2Client")
    except PackageNotFoundError:
        release = "0.0.0"
    try:
        fingerprint = sha256(Path(__file__).read_bytes()).hexdigest()[:12]
    except OSError:
        return release
    return f"{release}+{fingerprint}"


MCP_VERSION = _loaded_mcp_version()


def _validate_page(offset: int, limit: int) -> None:
    if offset < 0 or not 1 <= limit <= 100:
        raise ToolError("offset must be nonnegative and limit must be between 1 and 100.")


def _page(items: list[dict[str, Any]], offset: int, limit: int, key: str) -> dict[str, Any]:
    end = offset + limit
    return {
        key: items[offset:end],
        "total": len(items),
        "next_offset": end if end < len(items) else None,
    }


def _enum_name(enum: Any, value: int) -> str:
    try:
        return enum.Name(int(value))
    except ValueError:
        return str(value)


def _job_record(job: Any) -> dict[str, Any]:
    return {
        "job_id": str(job.job_id),
        "operation": str(job.operation),
        "state": str(job.state),
        "created_at": int(job.created_at),
        "queued_at": int(job.queued_at),
        "completed_at": int(job.completed_at),
        "error_code": str(job.error_code),
        "error_message": str(job.error_message),
        "output_size": int(job.output_size),
        "operator_username": str(job.operator_username),
        "origin": str(job.origin),
        "resolved_listener_hash": str(job.resolved_listener_hash),
        "queue_phase": str(getattr(job, "queue_phase", "")),
        "last_dequeued_at": int(getattr(job, "last_dequeued_at", 0)),
        "last_requeued_at": int(getattr(job, "last_requeued_at", 0)),
    }


def _listener_ack(ack: Any) -> dict[str, Any]:
    return {
        "ok": ack.status == TeamServerApi_pb2.OK,
        "message": str(ack.message),
        "listener_hash": str(ack.listener_hash),
        "state": _enum_name(TeamServerApi_pb2.ListenerState, ack.listener_state),
    }


def _session_ack(ack: Any) -> dict[str, Any]:
    return {
        "ok": ack.status == TeamServerApi_pb2.OK,
        "message": str(ack.message),
        "beacon_hash": str(ack.session_beacon_hash),
        "listener_hash": str(ack.session_listener_hash),
        "state": _enum_name(TeamServerApi_pb2.SessionState, ack.session_state),
    }


def _session_record(item: Any, stale_after_seconds: float,
                    expected_checkin_seconds: float = 0) -> dict[str, Any]:
    state = _enum_name(TeamServerApi_pb2.SessionState, item.state)
    try:
        proof_age = float(item.last_proof_of_life)
        if not math.isfinite(proof_age) or proof_age < 0:
            proof_age = None
    except (TypeError, ValueError):
        proof_age = None
    if item.archived:
        liveness = "archived"
    elif state == "SESSION_STATE_STOPPED" or item.killed:
        liveness = "stopped"
    elif state == "SESSION_STATE_STOPPING":
        liveness = "stopping"
    elif state == "SESSION_STATE_STOP_FAILED":
        liveness = "stop_failed"
    elif state != "SESSION_STATE_RUNNING":
        liveness = "unknown"
    elif proof_age is None:
        liveness = "unknown"
    elif proof_age > stale_after_seconds:
        liveness = "suspected_lost"
    else:
        liveness = "responsive"
    return {
        "beacon_hash": str(item.beacon_hash),
        "listener_hash": str(item.listener_hash),
        "hostname": str(item.hostname),
        "username": str(item.username),
        "arch": str(item.arch),
        "privilege": str(item.privilege),
        "os": str(item.os),
        "internal_ips": str(item.internal_ips),
        "process_id": str(item.process_id),
        "state": state,
        "archived": bool(item.archived),
        "last_seen_at_ms": int(item.last_seen_at_ms),
        "proof_age_seconds": proof_age,
        "stale_after_seconds": stale_after_seconds,
        "missed_proofs_estimate": int(proof_age / (expected_checkin_seconds * 1.2))
        if proof_age is not None and expected_checkin_seconds > 0 else None,
        "liveness": liveness,
    }


def _artifact_filter(query: Any) -> dict[str, str]:
    return {key: str(getattr(query, key)) for key in (
        "category", "scope", "platform", "arch", "name_contains", "target", "runtime", "format",
    ) if getattr(query, key)}


def _credential_summary(item: Any) -> dict[str, Any]:
    fields = ("credential_id", "display_name", "type", "username", "domain", "realm",
              "target", "protocol", "description", "created_at", "updated_at",
              "last_used_at", "expires_at")
    return {**{field: str(getattr(item, field)) for field in fields},
            "tags": list(item.tags), "secret_fields": list(item.secret_fields)}


def _credential_filter(query: Any) -> dict[str, Any]:
    return {**{field: str(getattr(query, field)) for field in (
                "type", "username", "domain", "target", "protocol", "tag", "name_contains")
              if getattr(query, field)},
            "include_expired": bool(query.include_expired)}


def _credential_secrets_from_file(source_file: str) -> dict[str, str]:
    """Read a private local JSON file without following its final symlink."""
    if not isinstance(source_file, str) or not source_file.strip() \
            or not Path(source_file).is_absolute():
        raise ToolError("source_file must be an absolute path on the MCP host.")
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise ToolError("Private credential file import currently requires a POSIX MCP host.")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(source_file, flags)
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() \
                    or info.st_mode & 0o077 or info.st_size > _MAX_CREDENTIAL_FILE_BYTES:
                raise ToolError("Credential file must be a regular file owned by the MCP user, "
                                "mode 0600 or stricter, and at most 64 KiB.")
            raw = source.read(_MAX_CREDENTIAL_FILE_BYTES + 1)
    except OSError as error:
        raise ToolError("Could not read the private credential file on the MCP host.") from error
    if len(raw) > _MAX_CREDENTIAL_FILE_BYTES:
        raise ToolError("Credential file must be at most 64 KiB.")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as error:
        raise ToolError("Credential file must contain valid UTF-8 JSON.") from error
    if not isinstance(document, dict) or set(document) != {"secrets"} \
            or not isinstance(document["secrets"], dict) or not document["secrets"] \
            or any(not isinstance(name, str) or not _SECRET_FIELD.fullmatch(name)
                   or not isinstance(value, str) or not value
                   for name, value in document["secrets"].items()):
        raise ToolError("Credential file must contain a nonempty secrets object "
                        "with named, nonempty string values.")
    return document["secrets"]


def _verified_artifact(operations: TeamServerOperations, artifact_id: str) -> tuple[Any, bytes, str]:
    artifact = operations.download_artifact(artifact_id)
    if artifact.status != TeamServerApi_pb2.OK:
        raise ToolError(str(artifact.message or "Artifact could not be downloaded."))
    data = bytes(artifact.data)
    digest = sha256(data).hexdigest()
    query = TeamServerApi_pb2.ArtifactQuery(name_contains=str(artifact.name))
    summary = next((item for item in operations.list_artifacts(query)
                    if item.artifact_id == artifact_id), None)
    if summary is None or summary.sha256 != digest or summary.size != len(data):
        raise ToolError("Artifact size or SHA-256 does not match the TeamServer catalog.")
    return artifact, data, digest


def _validate_listener(listener_type: str, ip: str, port: int, domain: str,
                       project: str, token: str) -> tuple[str, TeamServerApi_pb2.Listener]:
    if any(not isinstance(value, str) for value in (listener_type, ip, domain, project, token)):
        raise ToolError("Listener type and text fields must be strings.")
    kind = listener_type.strip().lower()
    ip, domain, project, token = (value.strip() for value in (ip, domain, project, token))
    if kind not in {"http", "https", "tcp", "dns", "github"}:
        raise ToolError("Unsupported listener type.")
    if kind in {"http", "https", "tcp", "dns"}:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ToolError("Port must be between 1 and 65535.")
    elif port != 0:
        raise ToolError("GitHub listeners do not use a port.")

    if kind in {"http", "https", "tcp"}:
        if domain or project or token:
            raise ToolError("IP listeners accept only ip and port.")
        try:
            ip_address(ip)
        except ValueError as error:
            raise ToolError("IP must be a valid IPv4 or IPv6 address.") from error
        return kind, TeamServerApi_pb2.Listener(type=kind, ip=ip, port=port)
    if kind == "dns":
        if ip or project or token:
            raise ToolError("DNS listeners accept only domain and port.")
        name = domain.rstrip(".")
        if (not name or len(name) > 253 or not all(re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in name.split("."))):
            raise ToolError("Domain must be a valid DNS name.")
        return kind, TeamServerApi_pb2.Listener(type=kind, domain=domain, port=port)
    if ip or domain:
        raise ToolError("GitHub listeners accept only project and token.")
    parts = project.split("/")
    if (len(parts) not in {1, 2} or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", part)
                                            for part in parts)):
        raise ToolError("GitHub project must use a simple name or owner/repo.")
    if not token:
        raise ToolError("GitHub token is required.")
    return kind, TeamServerApi_pb2.Listener(type=kind, project=project, token=token)


def build_server(client_factory: Callable[[], Any], *,
                 discovery_service_factory: Callable[[], ModuleDiscoveryService] = ModuleDiscoveryService,
                 generation_service_factory: Callable[[Any, Sequence[Any], Sequence[Any]], LocalGenerationService]
                 | None = None) -> MCPServer:
    """Create the MCP server; connect to TeamServer only on the first tool call."""
    server = MCPServer("Exploration C2", version=MCP_VERSION)
    client_lock = Lock()
    client: Any | None = None

    def get_client() -> Any:
        nonlocal client
        with client_lock:
            if client is None:
                client = client_factory()
            return client

    def read(operation: Callable[[Any], dict[str, Any]]) -> dict[str, Any]:
        try:
            return operation(get_client())
        except grpc.RpcError as error:
            raise ToolError(f"TeamServer RPC failed: {error.code().name}.") from error
        except (OSError, ValueError) as error:
            raise ToolError(f"TeamServer request failed: {error}") from error

    @server.tool(annotations=READ_ONLY)
    def get_service_info() -> dict[str, Any]:
        """Identify the loaded MCP source and the connected TeamServer build."""
        def fetch(grpc_client: Any) -> dict[str, Any]:
            try:
                info = TeamServerOperations(grpc_client).get_server_info()
            except AttributeError:
                return {"mcp_version": MCP_VERSION, "teamserver": None,
                        "message": "Client protocol bindings do not expose GetServerInfo; update the bindings."}
            except AttributeError:
                modules = list(grpc_client.listModules(session))
                inventory_state = "unknown"
            except grpc.RpcError as error:
                if error.code() != grpc.StatusCode.UNIMPLEMENTED:
                    raise
                return {"mcp_version": MCP_VERSION, "teamserver": None,
                        "message": "TeamServer does not expose GetServerInfo; update the TeamServer."}
            return {"mcp_version": MCP_VERSION, "teamserver": {
                "version": str(info.version), "source_revision": str(info.source_revision),
                "source_dirty": bool(info.source_dirty),
            }}
        return read(fetch)

    def discover_local(kind: str, clone_missing: bool, offset: int, limit: int) -> dict[str, Any]:
        _validate_page(offset, limit)
        try:
            generator_kind = GeneratorKind(kind)
            request = default_discovery_request(generator_kind, clone_missing=clone_missing)
            with redirect_stdout(sys.stderr):
                result = discovery_service_factory().discover(request)
        except ValueError as error:
            raise ToolError(f"Local module discovery request failed: {error}") from error
        records = [{"name": str(module.__name__)} for module in result.modules]
        page = _page(records, offset, limit, "modules")
        return {
            "kind": generator_kind.value,
            **page,
            "cloned": list(result.cloned),
            "errors": [{"kind": error.kind.value, "source": error.source, "message": error.message}
                       for error in result.errors],
        }

    @server.tool(annotations=READ_ONLY)
    def list_local_generators(kind: str, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """List installed dropper or shellcode generators without cloning repositories."""
        return discover_local(kind, False, offset, limit)

    @server.tool(annotations=PUBLISH)
    def sync_local_generators(kind: str, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """Clone missing configured generators, then list installed modules and discovery errors."""
        return discover_local(kind, True, offset, limit)

    @server.tool(annotations=PUBLISH)
    def generate_local_dropper(module: str, download_listener_hash: str, beacon_listener_hash: str,
                               target_arch: str = "x64", shellcode_generator: str = "donut",
                               additional_args: list[str] | None = None) -> dict[str, Any]:
        """Generate and host a local dropper using installed modules and a temporary workspace."""
        if any(not isinstance(value, str) or not value.strip() for value in (
                module, download_listener_hash, beacon_listener_hash, target_arch, shellcode_generator)):
            raise ToolError("module, listener hashes, target_arch and shellcode_generator are required.")
        if not normalize_windows_arch(target_arch):
            raise ToolError("Unsupported target architecture.")
        if additional_args is not None and (not isinstance(additional_args, list) or
                                            any(not isinstance(arg, str) for arg in additional_args)):
            raise ToolError("additional_args must contain only strings.")

        discovery = discovery_service_factory()
        with redirect_stdout(sys.stderr):
            droppers = discovery.discover(default_discovery_request(GeneratorKind.DROPPER, clone_missing=False))
            shellcodes = discovery.discover(default_discovery_request(GeneratorKind.SHELLCODE, clone_missing=False))
        if not any(item.__name__.casefold() == module.casefold() for item in droppers.modules):
            raise ToolError("Dropper module is not installed; call sync_local_generators first.")
        if shellcode_generator.casefold() != "donut" and not any(
                item.__name__.casefold() == shellcode_generator.casefold() for item in shellcodes.modules):
            raise ToolError("Shellcode generator is not installed; call sync_local_generators first.")

        operations = TeamServerOperations(get_client())
        factory = generation_service_factory or LocalGenerationService
        service = factory(operations, droppers.modules, shellcodes.modules)
        with TemporaryDirectory(prefix="c2-local-generation-") as temporary:
            with redirect_stdout(sys.stderr):
                result = service.generate(GenerateDropperRequest(
                    module=module,
                    download_listener_hash=download_listener_hash,
                    beacon_listener_hash=beacon_listener_hash,
                    shellcode_generator=shellcode_generator,
                    target_arch=target_arch,
                    additional_args=tuple(additional_args or ()),
                    work_directory=Path(temporary),
                ))
        return {
            "ok": result.ok,
            "module": module,
            "download_listener_hash": download_listener_hash,
            "beacon_listener_hash": beacon_listener_hash,
            "execution_command": result.execution_command,
            "hosted_files": list(result.hosted_files),
            "target_os": result.target_os,
            "error": ({"kind": result.error.kind.value, "message": result.error.message}
                      if result.error else None),
        }

    @server.tool(annotations=PUBLISH)
    def host_artifact(artifact_reference: str, listener_hash: str,
                      hosted_filename: str = "", job_id: str = "") -> dict[str, str]:
        """Host an existing artifact on a listener; reuse job_id to resolve uncertain submissions."""
        if not artifact_reference.strip() or not listener_hash.strip() or (job_id and not job_id.strip()):
            raise ToolError("artifact_reference and listener_hash are required; job_id cannot be blank.")

        def submit(grpc_client: Any) -> dict[str, str]:
            outcome = TeamServerOperations(grpc_client).host_artifact(
                listener_hash, artifact_reference, hosted_filename,
                job_id=job_id or None, origin="mcp",
            )
            return {"job_id": outcome.job_id, "state": outcome.state}
        return read(submit)

    @server.tool(annotations=COMMAND)
    def send_session_command(beacon_hash: str, command: str, listener_hash: str = "",
                             job_id: str = "") -> dict[str, str]:
        """Submit a beacon command. beacon_hash selects the beacon; listener_hash is an optional route hint. Follow the job and interpret its output. Use --vault cred:<full_id> for supported credential commands."""
        if not beacon_hash.strip() or not command.strip() \
                or (job_id and not job_id.strip()):
            raise ToolError("beacon_hash and command are required; job_id cannot be blank.")

        def submit(grpc_client: Any) -> dict[str, str]:
            outcome = TeamServerOperations(grpc_client).send_session_command(
                beacon_hash.strip(), listener_hash.strip(), command,
                job_id=job_id or None, origin="mcp",
            )
            return {"job_id": outcome.job_id, "state": outcome.state,
                    "listener_hash_hint": listener_hash.strip(),
                    "resolved_listener_hash": outcome.resolved_listener_hash}
        return read(submit)

    @server.tool(annotations=COMMAND)
    def control_socks(action: str, beacon_hash: str = "", job_id: str = "") -> dict[str, str]:
        """Start, stop, bind or unbind SOCKS. For fast bind, first send 'sleep 0' to the selected beacon and wait for its job; restore the prior sleep after unbind."""
        if (not isinstance(action, str) or action not in {"start", "stop", "bind", "unbind"}
                or not isinstance(beacon_hash, str) or (action == "bind") != bool(beacon_hash.strip())
                or not isinstance(job_id, str) or (job_id and not job_id.strip())):
            raise ToolError("action must be start, stop, bind or unbind; bind requires a beacon_hash.")

        def submit(grpc_client: Any) -> dict[str, str]:
            outcome = TeamServerOperations(grpc_client).control_socks(
                action, beacon_hash.strip(), job_id=job_id or None, origin="mcp",
            )
            return {"job_id": outcome.job_id, "state": outcome.state}
        return read(submit)

    @server.tool(annotations=READ_ONLY)
    def list_listeners(offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """List listener metadata and states without exposing listener tokens."""
        _validate_page(offset, limit)
        def fetch(grpc_client: Any) -> dict[str, Any]:
            listeners = TeamServerOperations(grpc_client).list_listeners()
            records = [{
                "listener_hash": str(item.listener_hash),
                "type": str(item.type),
                "ip": str(item.ip),
                "port": int(item.port),
                "state": _enum_name(TeamServerApi_pb2.ListenerState, item.state),
                "session_count": int(item.session_count),
                "parent_listener_hash": str(item.parent_listener_hash),
            } for item in listeners]
            return _page(records, offset, limit, "listeners")
        return read(fetch)

    @server.tool(annotations=PUBLISH)
    def add_listener(listener_type: str, ip: str = "", port: int = 0, domain: str = "",
                     project: str = "", token: str = "") -> dict[str, Any]:
        """Create an HTTP, HTTPS, TCP, DNS or available GitHub listener."""
        kind, listener = _validate_listener(listener_type, ip, port, domain, project, token)

        def submit(grpc_client: Any) -> dict[str, Any]:
            available = getattr(grpc_client, "available_listener_types", None)
            if available is not None and kind not in available:
                raise ToolError("Listener type is unavailable on this TeamServer.")
            return _listener_ack(TeamServerOperations(grpc_client).add_listener(listener))
        return read(submit)

    @server.tool(annotations=COMMAND)
    def stop_listener(listener_hash: str) -> dict[str, Any]:
        """Request a listener stop; inspect the returned state or call list_listeners."""
        if not isinstance(listener_hash, str) or not listener_hash.strip():
            raise ToolError("listener_hash is required.")
        selector = TeamServerApi_pb2.ListenerSelector(listener_hash=listener_hash.strip())
        return read(lambda grpc_client: _listener_ack(
            TeamServerOperations(grpc_client).stop_listener(selector)))

    @server.tool(annotations=READ_ONLY)
    def list_sessions(include_history: bool = False, offset: int = 0, limit: int = 50,
                      stale_after_seconds: int = 30, expected_checkin_seconds: float = 0,
                      missed_proofs: int = 3) -> dict[str, Any]:
        """List proof age and liveness. Set expected_checkin_seconds to flag several missed polls; suspected_lost is not confirmed death."""
        _validate_page(offset, limit)
        if isinstance(stale_after_seconds, bool) or not isinstance(stale_after_seconds, int) \
                or not 1 <= stale_after_seconds <= 86400:
            raise ToolError("stale_after_seconds must be an integer between 1 and 86400.")
        if isinstance(expected_checkin_seconds, bool) or not isinstance(expected_checkin_seconds, (int, float)) \
                or not math.isfinite(expected_checkin_seconds) or not 0 <= expected_checkin_seconds <= 86400 \
                or isinstance(missed_proofs, bool) or not isinstance(missed_proofs, int) \
                or not 2 <= missed_proofs <= 20:
            raise ToolError("expected_checkin_seconds must be 0–86400 and missed_proofs must be 2–20.")
        threshold = (float(expected_checkin_seconds) * 1.2 * missed_proofs
                     if expected_checkin_seconds else float(stale_after_seconds))
        def fetch(grpc_client: Any) -> dict[str, Any]:
            operations = TeamServerOperations(grpc_client)
            sessions = operations.list_session_history() if include_history else operations.list_sessions()
            records = [_session_record(item, threshold, float(expected_checkin_seconds)) for item in sessions]
            return _page(records, offset, limit, "sessions")
        return read(fetch)

    @server.tool(annotations=COMMAND)
    def stop_session(beacon_hash: str, listener_hash: str = "") -> dict[str, Any]:
        """Request a beacon stop; listener_hash optionally prefers a route. Return the resolved route."""
        if not isinstance(beacon_hash, str) or not beacon_hash.strip() \
                or not isinstance(listener_hash, str):
            raise ToolError("beacon_hash is required; listener_hash must be a string.")
        selector = TeamServerApi_pb2.SessionSelector(
            beacon_hash=beacon_hash.strip(), listener_hash=listener_hash.strip(),
        )
        return read(lambda grpc_client: _session_ack(
            TeamServerOperations(grpc_client).stop_session(selector)))

    @server.tool(annotations=READ_ONLY)
    def list_credentials(credential_type: str = "", username: str = "", domain: str = "",
                         target: str = "", protocol: str = "", tag: str = "",
                         name_contains: str = "", include_expired: bool = False,
                         offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """List Vault metadata and secret field names only; never return secret values."""
        _validate_page(offset, limit)
        if any(not isinstance(value, str) for value in (
                credential_type, username, domain, target, protocol, tag, name_contains)) \
                or not isinstance(include_expired, bool):
            raise ToolError("Credential filters must be strings and include_expired a boolean.")

        def fetch(grpc_client: Any) -> dict[str, Any]:
            query = TeamServerApi_pb2.CredentialQuery(
                type=credential_type, username=username, domain=domain, target=target,
                protocol=protocol, tag=tag, name_contains=name_contains,
                include_expired=include_expired,
            )
            items = TeamServerOperations(grpc_client).list_credentials(query)
            return _page([_credential_summary(item) for item in items], offset, limit, "credentials")
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def get_credential_metadata(credential_id: str) -> dict[str, Any]:
        """Get one Vault entry without revealing secret values; use its full credential_id."""
        if not isinstance(credential_id, str) or not credential_id.strip():
            raise ToolError("credential_id is required.")

        def fetch(grpc_client: Any) -> dict[str, Any]:
            detail = TeamServerOperations(grpc_client).get_credential(
                credential_id.strip(), reveal_secret=False)
            if detail.status != TeamServerApi_pb2.OK:
                return {"ok": False, "message": str(detail.message)}
            if detail.summary.credential_id != credential_id.strip():
                raise ToolError("Use the full credential_id, not a prefix.")
            return {"ok": True, "credential": _credential_summary(detail.summary)}
        return read(fetch)

    @server.tool(annotations=PUBLISH)
    def add_credential_from_file(source_file: str, display_name: str,
                                 credential_type: str = "password", username: str = "",
                                 domain: str = "", realm: str = "", target: str = "",
                                 protocol: str = "", description: str = "",
                                 expires_at: str = "", tags: list[str] | None = None) -> dict[str, Any]:
        """Import a credential from a private JSON file on the MCP host; secret values stay out of MCP arguments and results."""
        fields = (display_name, credential_type, username, domain, realm, target,
                  protocol, description, expires_at)
        if any(not isinstance(value, str) for value in fields) \
                or not display_name.strip() or not credential_type.strip() \
                or tags is not None and (not isinstance(tags, list)
                                        or any(not isinstance(tag, str) for tag in tags)):
            raise ToolError("display_name and credential_type are required; metadata must be strings.")
        secret_fields = _credential_secrets_from_file(source_file)
        credential_id = secrets.token_hex(8)
        request = TeamServerApi_pb2.CredentialUpsertRequest(
            credential_id=credential_id, display_name=display_name.strip(),
            type=credential_type.strip(), username=username, domain=domain, realm=realm,
            target=target, protocol=protocol, description=description,
            expires_at=expires_at, tags=tags or [], replace_secrets=True,
        )
        for name, value in secret_fields.items():
            request.secrets.add(name=name, value=value)

        def submit(grpc_client: Any) -> dict[str, Any]:
            ack = TeamServerOperations(grpc_client).add_credential(request)
            if ack.status != TeamServerApi_pb2.OK:
                return {"ok": False, "message": "TeamServer rejected credential import."}
            return {"ok": True, "credential_id": credential_id,
                    "secret_fields": list(secret_fields)}
        return read(submit)

    @server.tool(annotations=COMMAND)
    def rotate_credential_from_file(credential_id: str, source_file: str) -> dict[str, Any]:
        """Replace all secret fields for one full Vault ID from a private local JSON file; no secret values are returned."""
        if not isinstance(credential_id, str) or not credential_id.strip():
            raise ToolError("credential_id is required.")
        secret_fields = _credential_secrets_from_file(source_file)
        selected_id = credential_id.strip()

        def submit(grpc_client: Any) -> dict[str, Any]:
            operations = TeamServerOperations(grpc_client)
            detail = operations.get_credential(selected_id, reveal_secret=False)
            if detail.status != TeamServerApi_pb2.OK:
                return {"ok": False, "message": "Credential was not found."}
            if detail.summary.credential_id != selected_id:
                raise ToolError("Use the full credential_id, not a prefix.")
            request = TeamServerApi_pb2.CredentialUpsertRequest(
                credential_id=selected_id, replace_secrets=True)
            for name, value in secret_fields.items():
                request.secrets.add(name=name, value=value)
            ack = operations.update_credential(request)
            if ack.status != TeamServerApi_pb2.OK:
                return {"ok": False, "message": "TeamServer rejected credential rotation."}
            return {"ok": True, "credential_id": selected_id,
                    "secret_fields": list(secret_fields)}
        return read(submit)

    @server.tool(annotations=COMMAND)
    def delete_credential(credential_id: str) -> dict[str, Any]:
        """Delete one Vault entry by its full credential ID; no secret values are returned."""
        if not isinstance(credential_id, str) or not credential_id.strip():
            raise ToolError("credential_id is required.")
        selected_id = credential_id.strip()

        def submit(grpc_client: Any) -> dict[str, Any]:
            operations = TeamServerOperations(grpc_client)
            detail = operations.get_credential(selected_id, reveal_secret=False)
            if detail.status != TeamServerApi_pb2.OK:
                return {"ok": False, "credential_id": selected_id,
                        "message": "Credential was not found."}
            if detail.summary.credential_id != selected_id:
                raise ToolError("Use the full credential_id, not a prefix.")
            ack = operations.delete_credential(selected_id)
            return {"ok": ack.status == TeamServerApi_pb2.OK,
                    "credential_id": selected_id,
                    "message": str(ack.message) if ack.status == TeamServerApi_pb2.OK
                    else "TeamServer rejected credential deletion."}
        return read(submit)

    @server.tool(annotations=READ_ONLY)
    def list_artifacts(name_contains: str = "", category: str = "", offset: int = 0,
                       limit: int = 50, platform: str = "", arch: str = "",
                       scope: str = "", target: str = "", runtime: str = "",
                       format: str = "") -> dict[str, Any]:
        """Find artifacts by name, category, platform, architecture and target; no binary content is returned."""
        _validate_page(offset, limit)
        def fetch(grpc_client: Any) -> dict[str, Any]:
            query = TeamServerApi_pb2.ArtifactQuery(
                name_contains=name_contains, category=category, platform=platform,
                arch=arch, scope=scope, target=target, runtime=runtime, format=format,
            )
            artifacts = TeamServerOperations(grpc_client).list_artifacts(query)
            records = [{
                "artifact_id": str(item.artifact_id),
                "name": str(item.name),
                "display_name": str(item.display_name),
                "category": str(item.category),
                "scope": str(item.scope),
                "platform": str(item.platform),
                "arch": str(item.arch),
                "format": str(item.format),
                "source": str(item.source),
                "description": str(item.description),
                "tags": list(item.tags),
                "target": str(item.target),
                "runtime": str(item.runtime),
                "size": int(item.size),
                "sha256": str(item.sha256),
            } for item in artifacts]
            return _page(records, offset, limit, "artifacts")
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def download_artifact(artifact_id: str, offset: int = 0,
                          max_bytes: int = 4096) -> dict[str, Any]:
        """Read an artifact as base64 chunks; verify the complete payload against the catalog SHA-256."""
        if not isinstance(artifact_id, str) or not artifact_id.strip() \
                or isinstance(offset, bool) or not isinstance(offset, int) or offset < 0 \
                or isinstance(max_bytes, bool) or not isinstance(max_bytes, int) \
                or not 1 <= max_bytes <= 4096:
            raise ToolError("artifact_id, nonnegative offset and max_bytes 1–4096 are required.")
        source_id = artifact_id.strip()

        def fetch(grpc_client: Any) -> dict[str, Any]:
            operations = TeamServerOperations(grpc_client)
            artifact, data, digest = _verified_artifact(operations, source_id)
            if offset > len(data):
                raise ToolError("offset exceeds artifact size.")
            chunk = data[offset:offset + max_bytes]
            next_offset = min(offset + len(chunk), len(data))
            return {
                "artifact_id": source_id,
                "name": str(artifact.name),
                "offset": offset,
                "next_offset": next_offset,
                "total_size": len(data),
                "complete": next_offset >= len(data),
                "sha256": digest,
                "data_base64": base64.b64encode(chunk).decode("ascii"),
            }
        return read(fetch)

    @server.tool(annotations=PUBLISH)
    def download_artifact_to_file(artifact_id: str, destination_file: str) -> dict[str, Any]:
        """Download and SHA-256 verify an artifact into a new absolute file on the MCP host; never overwrite."""
        if not isinstance(artifact_id, str) or not artifact_id.strip() \
                or not isinstance(destination_file, str) or not destination_file.strip():
            raise ToolError("artifact_id and destination_file are required.")
        destination = Path(destination_file).expanduser()
        if not destination.is_absolute() or not destination.parent.is_dir():
            raise ToolError("destination_file must be an absolute path in an existing directory.")
        source_id = artifact_id.strip()

        def fetch(grpc_client: Any) -> dict[str, Any]:
            operations = TeamServerOperations(grpc_client)
            artifact, data, digest = _verified_artifact(operations, source_id)
            created = False
            try:
                with destination.open("xb") as output:
                    created = True
                    output.write(data)
            except OSError:
                if created:
                    destination.unlink(missing_ok=True)
                raise
            return {
                "ok": True,
                "artifact_id": source_id,
                "name": str(artifact.name),
                "destination_file": str(destination),
                "size": len(data),
                "sha256": digest,
            }
        return read(fetch)

    @server.tool(annotations=PUBLISH)
    def upload_artifact(source_file: str, name: str = "", platform: str = "any",
                        arch: str = "any") -> dict[str, Any]:
        """Upload a local file from the MCP host to the TeamServer artifact catalog."""
        if not isinstance(source_file, str) or not source_file.strip():
            raise ToolError("source_file must be an absolute path to an existing file.")
        if any(not isinstance(value, str) for value in (name, platform, arch)):
            raise ToolError("name, platform and arch must be strings.")
        source = Path(source_file).expanduser()
        if not source.is_absolute() or not source.is_file():
            raise ToolError("source_file must be an absolute path to an existing file.")
        artifact_name = name.strip() or source.name
        if not platform.strip() or not arch.strip():
            raise ToolError("platform and arch must be nonempty.")
        try:
            data = source.read_bytes()
        except OSError as error:
            raise ToolError(f"Could not read source_file: {error}") from error

        def submit(grpc_client: Any) -> dict[str, Any]:
            ack = TeamServerOperations(grpc_client).upload_artifact(
                artifact_name, data, platform.strip(), arch.strip(),
            )
            return {
                "ok": ack.status == TeamServerApi_pb2.OK,
                "message": str(ack.message),
                "artifact_id": str(ack.artifact_id),
                "name": artifact_name,
                "size": len(data),
                "sha256": sha256(data).hexdigest(),
            }
        return read(submit)

    @server.tool(annotations=COMMAND)
    def install_tool(artifact_id: str, filename: str) -> dict[str, Any]:
        """Install an existing TeamServer artifact under Tools/Any/any; an existing filename is replaced."""
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            raise ToolError("artifact_id is required.")
        if (not isinstance(filename, str) or filename in {"", ".", ".."}
                or not _TOOL_FILENAME.fullmatch(filename)):
            raise ToolError("filename must be a basename containing only letters, digits, dot, dash or underscore.")
        source_id = artifact_id.strip()

        def submit(grpc_client: Any) -> dict[str, Any]:
            operations = TeamServerOperations(grpc_client)
            artifact = operations.download_artifact(source_id)
            if artifact.status != TeamServerApi_pb2.OK:
                return {"ok": False, "message": str(artifact.message),
                        "artifact_id": source_id, "filename": filename}
            data = bytes(artifact.data)
            ack = operations.install_tool(filename, data)
            return {
                "ok": ack.status == TeamServerApi_pb2.OK,
                "message": str(ack.message),
                "artifact_id": source_id,
                "filename": filename,
                "size": len(data),
                "sha256": sha256(data).hexdigest(),
            }
        return read(submit)

    @server.tool(annotations=COMMAND)
    def delete_artifact(artifact_id: str) -> dict[str, Any]:
        """Delete a generated, hosted, uploaded, or installed tool artifact by exact catalog ID."""
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            raise ToolError("artifact_id is required.")

        def submit(grpc_client: Any) -> dict[str, Any]:
            ack = TeamServerOperations(grpc_client).delete_artifact(artifact_id.strip())
            return {"ok": ack.status == TeamServerApi_pb2.OK,
                    "message": str(ack.message), "artifact_id": artifact_id.strip()}
        return read(submit)

    @server.tool(annotations=READ_ONLY)
    def list_commands(kind: str = "", target: str = "", platform: str = "",
                      name_contains: str = "", offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """List command specifications and argument descriptions from TeamServer."""
        _validate_page(offset, limit)
        def fetch(grpc_client: Any) -> dict[str, Any]:
            query = TeamServerApi_pb2.CommandQuery(
                kind=kind, target=target, platform=platform, name_contains=name_contains,
            )
            commands = TeamServerOperations(grpc_client).list_commands(query)
            records = [{
                "name": str(item.name),
                "display_name": str(item.display_name),
                "kind": str(item.kind),
                "target": str(item.target),
                "description": str(item.description),
                "command_template": str(item.command_template),
                "examples": list(item.examples),
                "source": str(item.source),
                "requires_session": bool(item.requires_session),
                "platforms": list(item.platforms),
                "archs": list(item.archs),
                "args": [{
                    "name": str(arg.name),
                    "type": str(arg.type),
                    "required": bool(arg.required),
                    "description": str(arg.description),
                    "values": list(arg.values),
                    "variadic": bool(arg.variadic),
                    "artifact_filter": _artifact_filter(arg.artifact_filter)
                    if arg.HasField("artifact_filter") else None,
                    "artifact_filters": [_artifact_filter(query) for query in arg.artifact_filters],
                    "credential_filter": _credential_filter(arg.credential_filter)
                    if arg.HasField("credential_filter") else None,
                    "credential_filters": [_credential_filter(query) for query in arg.credential_filters],
                    "completion_parents": list(arg.completion_parents),
                } for arg in item.args],
            } for item in commands]
            return _page(records, offset, limit, "commands")
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def get_command_help(command: str, beacon_hash: str = "",
                         listener_hash: str = "") -> dict[str, Any]:
        """Get usage and examples by command name, e.g. loadModule. Use 'help' for the full catalog."""
        if not isinstance(command, str) or not command.strip() \
                or any(not isinstance(value, str) for value in (beacon_hash, listener_hash)) \
                or (listener_hash.strip() and not beacon_hash.strip()):
            raise ToolError("A command name is required; listener_hash needs beacon_hash.")
        name = command.strip()
        if name.startswith("help "):
            name = name[5:].strip()
        if not name or any(character.isspace() for character in name):
            raise ToolError("command must be one command name, such as loadModule or pwd.")
        request_command = "help" if name == "help" else f"help {name}"

        def fetch(grpc_client: Any) -> dict[str, Any]:
            request = TeamServerApi_pb2.CommandHelpRequest(
                command=request_command,
                session=TeamServerApi_pb2.SessionSelector(
                    beacon_hash=beacon_hash.strip(), listener_hash=listener_hash.strip(),
                ),
            )
            response = grpc_client.getCommandHelp(request)
            if response.status != TeamServerApi_pb2.OK:
                raise ToolError(str(response.message or "Command help is unavailable."))
            return {"command": name, "help": str(response.help)}
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def list_modules(beacon_hash: str, listener_hash: str = "", offset: int = 0,
                     limit: int = 50) -> dict[str, Any]:
        """List tracked modules. inventory_state=unknown means the beacon predates this TeamServer process; an empty list does not prove that no modules are loaded."""
        if not beacon_hash:
            raise ToolError("beacon_hash is required.")
        _validate_page(offset, limit)

        def fetch(grpc_client: Any) -> dict[str, Any]:
            session = TeamServerApi_pb2.SessionSelector(
                beacon_hash=beacon_hash, listener_hash=listener_hash,
            )
            try:
                inventory = grpc_client.getModuleInventory(session)
                modules = inventory.modules
                inventory_state = str(inventory.inventory_state) or "unknown"
            except grpc.RpcError as error:
                if error.code() != grpc.StatusCode.UNIMPLEMENTED:
                    raise
                modules = list(grpc_client.listModules(session))
                inventory_state = "unknown"
            records = [{
                "beacon_hash": str(item.session.beacon_hash),
                "listener_hash": str(item.session.listener_hash),
                "name": str(item.name),
                "state": str(item.state),
                "command_id": str(item.command_id),
                "updated_at": str(item.updated_at),
                "load_count": int(item.load_count),
            } for item in modules]
            return {**_page(records, offset, limit, "modules"),
                    "inventory_state": inventory_state}
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def list_jobs(after_created_at: int = 0, after_job_id: str = "",
                  page_size: int = 50) -> dict[str, Any]:
        """List durable jobs using the TeamServer pagination cursor."""
        if after_created_at < 0 or not 1 <= page_size <= 100:
            raise ToolError("after_created_at must be nonnegative and page_size must be 1–100.")

        def fetch(grpc_client: Any) -> dict[str, Any]:
            page = grpc_client.listJobExecutions(after_created_at, after_job_id, page_size)
            return {
                "jobs": [_job_record(item) for item in page.jobs],
                "next_created_at": int(page.next_created_at),
                "next_job_id": str(page.next_job_id),
            }
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def get_job(job_id: str, stale_after_seconds: int = 30,
                response_timeout_seconds: int = 120) -> dict[str, Any]:
        """Read durable job and queue stage. dequeued means the task left the server queue, never proof of beacon receipt. A response timeout is diagnostic, not terminal; late replies remain possible. succeeded means a response arrived, not that its output reports success."""
        if not isinstance(job_id, str) or not job_id.strip() \
                or isinstance(stale_after_seconds, bool) or not isinstance(stale_after_seconds, int) \
                or not 1 <= stale_after_seconds <= 86400 \
                or isinstance(response_timeout_seconds, bool) or not isinstance(response_timeout_seconds, int) \
                or not 1 <= response_timeout_seconds <= 86400:
            raise ToolError("job_id, stale_after_seconds and response_timeout_seconds between 1 and 86400 are required.")

        def fetch(grpc_client: Any) -> dict[str, Any]:
            job = grpc_client.getJobExecutionRecord(job_id.strip())
            result = _job_record(job)
            if job.state != "queued" or job.operation != "session_command":
                return result
            now_ms = int(time.time() * 1000)
            queue_phase = result["queue_phase"]
            if queue_phase == "server_queue":
                since_ms = int(result["last_requeued_at"] or job.queued_at)
                result["delivery_interpretation"] = "still_in_teamserver_queue"
            elif queue_phase == "dequeued":
                since_ms = int(result["last_dequeued_at"])
                result["delivery_interpretation"] = "left_teamserver_queue_beacon_receipt_unconfirmed"
            else:
                since_ms = 0
                result["delivery_interpretation"] = "queue_stage_unknown"
            if since_ms > 0:
                wait_seconds = max(0.0, (now_ms - since_ms) / 1000)
                result["phase_age_seconds"] = round(wait_seconds, 3)
                result["phase_wait_status"] = (
                    "overdue" if wait_seconds > response_timeout_seconds else "within_timeout")
            else:
                result["phase_wait_status"] = "unknown"
            try:
                route = json.loads(job.normalized_input)
                beacon_hash = route["beacon_hash"]
                listener_hash = str(job.resolved_listener_hash) or route.get("listener_hash", "")
            except (ValueError, KeyError, TypeError):
                result["response_outlook"] = "unknown"
                return result
            candidates = [item for item in TeamServerOperations(grpc_client).list_sessions()
                          if item.beacon_hash == beacon_hash]
            session = next((item for item in candidates if item.listener_hash == listener_hash), None)
            if session is None and not job.resolved_listener_hash and len(candidates) == 1:
                session = candidates[0]
            if session is None:
                result["response_outlook"] = (
                    "route_changed" if job.resolved_listener_hash and candidates
                    else "route_ambiguous" if candidates else "route_missing")
                return result
            health = _session_record(session, stale_after_seconds)
            result["listener_hash_observed"] = str(session.listener_hash)
            result["route_liveness"] = health["liveness"]
            result["proof_age_seconds"] = health["proof_age_seconds"]
            if health["liveness"] in {"suspected_lost", "stopped", "archived"}:
                result["response_outlook"] = "unlikely_while_stale"
            elif health["liveness"] == "responsive":
                result["response_outlook"] = "pending"
            else:
                result["response_outlook"] = "unknown"
            return result
        return read(fetch)

    @server.tool(annotations=COMMAND)
    def cancel_job(job_id: str) -> dict[str, Any]:
        """Cancel a session job only if its task is still queued on the TeamServer. If already delivered, the server refuses because execution may have started."""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ToolError("job_id is required.")
        return read(lambda grpc_client: _job_record(
            grpc_client.cancelJobExecutionRecord(job_id.strip())))

    @server.tool(annotations=READ_ONLY)
    def read_job_output(job_id: str, offset: int = 0, max_bytes: int = 4096,
                        text_encoding: str = "utf-8") -> dict[str, Any]:
        """Read a job output chunk. Use text_encoding='cp1252' for legacy Windows text; base64 always preserves bytes."""
        if not job_id.strip() or offset < 0 or not 1 <= max_bytes <= 4096 \
                or text_encoding not in {"utf-8", "cp1252", "latin-1"}:
            raise ToolError("job_id, nonnegative offset, max_bytes 1–4096 and text_encoding utf-8, cp1252 or latin-1 are required.")

        def fetch(grpc_client: Any) -> dict[str, Any]:
            chunk = grpc_client.getJobOutputChunk(job_id, offset, max_bytes)
            data = bytes(chunk.data)
            result = {
                "job_id": job_id,
                "offset": offset,
                "next_offset": int(chunk.next_offset),
                "total_size": int(chunk.total_size),
                "complete": bool(chunk.complete),
                "data_base64": base64.b64encode(data).decode("ascii"),
            }
            try:
                result["text"] = data.decode(text_encoding)
                result["text_encoding"] = text_encoding
            except UnicodeDecodeError:
                result["text_decode_error"] = f"Output is not valid {text_encoding}; retry with text_encoding='cp1252' or use data_base64."
            return result
        return read(fetch)

    return server


def main() -> None:
    """Run the MCP adapter over stdio using the usual C2 environment."""
    server = build_server(lambda: GrpcClient(
        env_value("C2_IP", "127.0.0.1"),
        env_int("C2_PORT", 50051, minimum=1, maximum=65535),
        env_bool("C2_DEV_MODE", False),
    ))
    server.run()


if __name__ == "__main__":
    main()
