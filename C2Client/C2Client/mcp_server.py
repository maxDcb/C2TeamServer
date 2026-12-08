"""MCP adapter for the TeamServer gRPC API.

The host starts this module over stdio. No Qt objects or LLM provider are loaded.
"""

from __future__ import annotations

import base64
from contextlib import redirect_stdout
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
import re
import sys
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
    server = MCPServer("Exploration C2")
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
    def send_session_command(beacon_hash: str, listener_hash: str, command: str,
                             job_id: str = "") -> dict[str, str]:
        """Submit a command to a session; use get_job and read_job_output to follow it."""
        if not beacon_hash.strip() or not listener_hash.strip() or not command.strip() \
                or (job_id and not job_id.strip()):
            raise ToolError("beacon_hash, listener_hash and command are required; job_id cannot be blank.")

        def submit(grpc_client: Any) -> dict[str, str]:
            outcome = TeamServerOperations(grpc_client).send_session_command(
                beacon_hash, listener_hash, command, job_id=job_id or None, origin="mcp",
            )
            return {"job_id": outcome.job_id, "state": outcome.state}
        return read(submit)

    @server.tool(annotations=COMMAND)
    def control_socks(action: str, beacon_hash: str = "", job_id: str = "") -> dict[str, str]:
        """Start, stop, bind or unbind the TeamServer SOCKS bridge."""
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
    def list_sessions(include_history: bool = False, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """List active sessions, or include archived sessions from TeamServer history."""
        _validate_page(offset, limit)
        def fetch(grpc_client: Any) -> dict[str, Any]:
            operations = TeamServerOperations(grpc_client)
            sessions = operations.list_session_history() if include_history else operations.list_sessions()
            records = [{
                "beacon_hash": str(item.beacon_hash),
                "listener_hash": str(item.listener_hash),
                "hostname": str(item.hostname),
                "username": str(item.username),
                "arch": str(item.arch),
                "privilege": str(item.privilege),
                "os": str(item.os),
                "internal_ips": str(item.internal_ips),
                "process_id": str(item.process_id),
                "state": _enum_name(TeamServerApi_pb2.SessionState, item.state),
                "archived": bool(item.archived),
                "last_seen_at_ms": int(item.last_seen_at_ms),
            } for item in sessions]
            return _page(records, offset, limit, "sessions")
        return read(fetch)

    @server.tool(annotations=COMMAND)
    def stop_session(beacon_hash: str, listener_hash: str) -> dict[str, Any]:
        """Request a stop for one beacon and listener route; return the resolved route."""
        if any(not isinstance(value, str) or not value.strip() for value in (
                beacon_hash, listener_hash)):
            raise ToolError("beacon_hash and listener_hash are required.")
        selector = TeamServerApi_pb2.SessionSelector(
            beacon_hash=beacon_hash.strip(), listener_hash=listener_hash.strip(),
        )
        return read(lambda grpc_client: _session_ack(
            TeamServerOperations(grpc_client).stop_session(selector)))

    @server.tool(annotations=READ_ONLY)
    def list_artifacts(name_contains: str = "", category: str = "", offset: int = 0,
                       limit: int = 50) -> dict[str, Any]:
        """List artifact metadata without downloading binary content."""
        _validate_page(offset, limit)
        def fetch(grpc_client: Any) -> dict[str, Any]:
            query = TeamServerApi_pb2.ArtifactQuery(name_contains=name_contains, category=category)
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
                "size": int(item.size),
                "sha256": str(item.sha256),
            } for item in artifacts]
            return _page(records, offset, limit, "artifacts")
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
    def delete_artifact(artifact_id: str) -> dict[str, Any]:
        """Delete an artifact by exact catalog ID."""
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
                "requires_session": bool(item.requires_session),
                "platforms": list(item.platforms),
                "archs": list(item.archs),
                "args": [{
                    "name": str(arg.name),
                    "type": str(arg.type),
                    "required": bool(arg.required),
                    "description": str(arg.description),
                    "values": list(arg.values),
                } for arg in item.args],
            } for item in commands]
            return _page(records, offset, limit, "commands")
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def get_command_help(command: str, beacon_hash: str = "",
                         listener_hash: str = "") -> dict[str, Any]:
        """Read help for a command, optionally in the context of one session."""
        if not command.strip() or bool(beacon_hash) != bool(listener_hash):
            raise ToolError("A command and either both session hashes or neither are required.")

        def fetch(grpc_client: Any) -> dict[str, Any]:
            request = TeamServerApi_pb2.CommandHelpRequest(
                command=command,
                session=TeamServerApi_pb2.SessionSelector(
                    beacon_hash=beacon_hash, listener_hash=listener_hash,
                ),
            )
            response = grpc_client.getCommandHelp(request)
            if response.status != TeamServerApi_pb2.OK:
                raise ToolError(str(response.message or "Command help is unavailable."))
            return {"command": str(response.command), "help": str(response.help)}
        return read(fetch)

    @server.tool(annotations=READ_ONLY)
    def list_modules(beacon_hash: str, listener_hash: str, offset: int = 0,
                     limit: int = 50) -> dict[str, Any]:
        """List modules loaded for one session."""
        if not beacon_hash or not listener_hash:
            raise ToolError("Both session hashes are required.")
        _validate_page(offset, limit)

        def fetch(grpc_client: Any) -> dict[str, Any]:
            session = TeamServerApi_pb2.SessionSelector(
                beacon_hash=beacon_hash, listener_hash=listener_hash,
            )
            modules = list(grpc_client.listModules(session))
            records = [{
                "name": str(item.name),
                "state": str(item.state),
                "command_id": str(item.command_id),
                "updated_at": str(item.updated_at),
                "load_count": int(item.load_count),
            } for item in modules]
            return _page(records, offset, limit, "modules")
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
    def get_job(job_id: str) -> dict[str, Any]:
        """Read one durable job's status and metadata without loading its full output."""
        if not job_id.strip():
            raise ToolError("job_id is required.")
        return read(lambda grpc_client: _job_record(grpc_client.getJobExecutionRecord(job_id)))

    @server.tool(annotations=READ_ONLY)
    def read_job_output(job_id: str, offset: int = 0, max_bytes: int = 4096) -> dict[str, Any]:
        """Read a bounded chunk of job output; base64 preserves arbitrary bytes."""
        if not job_id.strip() or offset < 0 or not 1 <= max_bytes <= 4096:
            raise ToolError("job_id, a nonnegative offset and max_bytes of 1–4096 are required.")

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
                result["text"] = data.decode("utf-8")
            except UnicodeDecodeError:
                pass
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
