#!/usr/bin/env python3
"""Small JSON CLI for an agent using the Exploration C2 MCP server over stdio.

Run with the client virtual environment and the same C2_* environment as c2mcp.
No TeamServer connection is made by the ``guide`` command.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import sys
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class WorkflowError(Exception):
    pass


def guide() -> dict[str, Any]:
    return {
        "purpose": "Inspect a session, discover the exact command, run it and verify its job output.",
        "steps": [
            "sessions: select beacon_hash; use listener_hash as a route hint when needed; inspect proof_age_seconds and liveness.",
            "help COMMAND: read usage, examples and compatible artifact filters.",
            "run --beacon-hash HASH --command 'COMMAND': submit and follow the job; --listener-hash is optional.",
            "For a module command, load the matching TeamServer release artifact first unless --no-ensure-module is set.",
            "After a TeamServer restart, an exact 'Module already loaded' reply reconciles the module inventory.",
            "A queued job is not a result. Use cancel_job only while its task remains in the TeamServer queue.",
            "suspected_lost means the proof of life is late; it does not prove that the beacon stopped.",
            "Use --text-encoding cp1252 when Windows command output is not valid UTF-8.",
        ],
        "examples": [
            "mcp_operator.py sessions",
            "mcp_operator.py help whoami",
            "mcp_operator.py run --beacon-hash HASH --command whoami --text-encoding cp1252",
        ],
        "environment": ["C2_IP", "C2_PORT", "C2_CERT_PATH", "C2_USERNAME", "C2_PASSWORD",
                        "C2_PROTOCOL_PYTHON_ROOT"],
    }


async def call(session: ClientSession, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    result = await session.call_tool(name, arguments)
    if result.is_error or result.structured_content is None:
        detail = " ".join(getattr(item, "text", "") for item in result.content).strip()
        raise WorkflowError(f"{name}: {detail or 'MCP tool failed'}")
    return result.structured_content


async def command_spec(session: ClientSession, name: str) -> dict[str, Any]:
    offset = 0
    while True:
        page = await call(session, "list_commands", {"name_contains": name, "offset": offset})
        for item in page["commands"]:
            if item["name"].casefold() == name.casefold():
                return item
        if page["next_offset"] is None:
            raise WorkflowError(f"Command {name!r} is absent from the TeamServer catalog.")
        offset = page["next_offset"]


async def inventory(session: ClientSession, tool: str, key: str,
                    arguments: dict[str, Any]) -> list[dict[str, Any]]:
    offset = 0
    items: list[dict[str, Any]] = []
    while True:
        page = await call(session, tool, {**arguments, "offset": offset})
        items.extend(page[key])
        next_offset = page.get("next_offset")
        if next_offset is None:
            return items
        if next_offset <= offset:
            raise WorkflowError(f"{tool} returned a non-advancing page cursor.")
        offset = next_offset


_MODULE_ALIASES = {
    "ls": "listdirectory", "cd": "changedirectory", "ps": "listprocesses",
    "pwd": "printworkingdirectory", "coffloader": "coff",
}


async def release_module_artifact(session: ClientSession, command_name: str,
                                  platform: str, arch: str) -> dict[str, Any]:
    module_name = _MODULE_ALIASES.get(command_name.casefold(), command_name.casefold())
    suffix = ".dll" if platform == "windows" else ".so"
    expected = (module_name if platform == "windows" else "lib" + module_name) + suffix
    artifacts = await inventory(session, "list_artifacts", "artifacts", {
        "name_contains": module_name, "category": "module", "scope": "beacon",
        "target": "beacon", "runtime": "native", "platform": platform,
        "arch": arch, "format": suffix[1:],
    })
    matches = [item for item in artifacts
               if Path(item["name"]).name.casefold() == expected
               and item["source"] == "release" and item.get("artifact_id")
               and item.get("sha256")]
    if len(matches) != 1:
        raise WorkflowError(
            f"Expected one TeamServer release module {expected} for {platform}/{arch}; "
            f"found {len(matches)}. Inspect list_artifacts before loading.")
    return matches[0]


async def wait_job(session: ClientSession, job_id: str, timeout: float,
                   text_encoding: str, include_base64: bool) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        record = await call(session, "get_job", {"job_id": job_id})
        if record["state"] not in {"accepted", "queued", "running"}:
            break
        if loop.time() >= deadline:
            raise WorkflowError(f"Job {job_id} is still {record['state']} after {timeout:g}s; inspect session liveness and retry get_job.")
        await asyncio.sleep(min(0.5, max(0.05, deadline - loop.time())))

    offset = 0
    chunks: list[bytes] = []
    while True:
        part = await call(session, "read_job_output", {"job_id": job_id, "offset": offset})
        chunks.append(base64.b64decode(part["data_base64"], validate=True))
        next_offset = part["next_offset"]
        if part["complete"] or next_offset <= offset:
            break
        offset = next_offset
    data = b"".join(chunks)
    response: dict[str, Any] = {"job": record}
    if include_base64:
        response["output_base64"] = base64.b64encode(data).decode("ascii")
    try:
        response["output_text"] = data.decode(text_encoding)
        response["text_encoding"] = text_encoding
    except UnicodeDecodeError:
        response["output_decode_error"] = f"Not valid {text_encoding}; retry with --text-encoding cp1252."
        response["output_base64"] = base64.b64encode(data).decode("ascii")
    return response


async def operate(session: ClientSession, args: argparse.Namespace) -> dict[str, Any]:
    if args.action == "sessions":
        sessions = await inventory(session, "list_sessions", "sessions",
                                   {"stale_after_seconds": args.stale_after_seconds})
        return {"sessions": sessions, "total": len(sessions)}

    if args.action == "help":
        specification = await command_spec(session, args.command)
        detail = await call(session, "get_command_help", {"command": specification["name"]})
        return {"specification": specification, "help": detail["help"]}

    command_text = args.command.strip()
    command_name = command_text.split(maxsplit=1)[0] if command_text else ""
    if not command_name:
        raise WorkflowError("--command must contain a command name.")
    specification = await command_spec(session, command_name)
    canonical_command = specification["name"] + command_text[len(command_name):]
    sessions = await inventory(session, "list_sessions", "sessions",
                               {"stale_after_seconds": args.stale_after_seconds})
    candidates = [item for item in sessions if item["beacon_hash"] == args.beacon_hash]
    target = next((item for item in candidates if item["listener_hash"] == args.listener_hash), None)
    if target is None and len(candidates) == 1:
        target = candidates[0]
    if target is None:
        raise WorkflowError("Beacon is absent or has multiple routes; refresh sessions and supply --listener-hash.")
    if target["liveness"] != "responsive" and not args.allow_unconfirmed:
        raise WorkflowError(f"Session liveness is {target['liveness']}; refresh or use --allow-unconfirmed after checking the route.")
    if specification["requires_session"] is False:
        raise WorkflowError("This command does not target a beacon session.")
    session_os = target["os"].casefold()
    if session_os.startswith("windows"):
        platform = "windows"
    elif session_os.startswith("linux"):
        platform = "linux"
    else:
        raise WorkflowError(f"Unsupported session OS {target['os']!r}; cannot select a module artifact.")
    arch = {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64"}.get(
        target["arch"].casefold(), target["arch"].casefold())
    if specification["platforms"] and platform not in specification["platforms"] and "any" not in specification["platforms"]:
        raise WorkflowError(f"Command {command_name} is unavailable on {platform}.")
    if specification.get("archs") and arch not in specification["archs"] and "any" not in specification["archs"]:
        raise WorkflowError(f"Command {command_name} is unavailable on {arch}.")

    route = {"beacon_hash": args.beacon_hash}
    if args.listener_hash:
        route["listener_hash"] = args.listener_hash
    loaded: dict[str, Any] | None = None
    module_artifact: dict[str, Any] | None = None
    module_state_reconciled = False
    if args.ensure_module and specification["kind"] == "module":
        modules = await inventory(session, "list_modules", "modules", route)
        if not any(item["name"].casefold() == specification["name"].casefold() and item["state"] == "loaded"
                   for item in modules):
            module_artifact = await release_module_artifact(
                session, specification["name"], platform, arch)
            submission = await call(session, "send_session_command", {
                **route, "command": f"loadModule {module_artifact['name']}",
            })
            loaded = await wait_job(session, submission["job_id"], args.timeout,
                                    args.text_encoding, args.include_base64)
            load_message = loaded.get("output_text", "").strip().casefold()
            already_loaded = load_message.removeprefix("error:").strip() == "module already loaded"
            if loaded["job"]["state"] != "succeeded" and not already_loaded:
                return {"ok": False, "stage": "load_module", "module_artifact": module_artifact,
                        "module_job": loaded}
            module_state_reconciled = already_loaded
            modules = await inventory(session, "list_modules", "modules", route)
            if not any(item["name"].casefold() == specification["name"].casefold()
                       and item["state"] == "loaded" for item in modules):
                return {"ok": False, "stage": "verify_module", "module_artifact": module_artifact,
                        "module_job": loaded, "error": "Module load was not confirmed by list_modules."}

    request = {**route, "command": canonical_command}
    if args.job_id:
        request["job_id"] = args.job_id
    submission = await call(session, "send_session_command", request)
    completed = await wait_job(session, submission["job_id"], args.timeout,
                               args.text_encoding, args.include_base64)
    return {
        "ok": completed["job"]["state"] == "succeeded",
        "session": target,
        "command": canonical_command,
        "module_job": loaded,
        "module_artifact": module_artifact,
        "module_state_reconciled": module_state_reconciled,
        **completed,
    }


async def run(args: argparse.Namespace) -> dict[str, Any]:
    executable = Path(sys.executable).with_name("c2mcp")
    if executable.is_file():
        parameters = StdioServerParameters(command=str(executable), env=dict(os.environ))
    else:
        parameters = StdioServerParameters(command=sys.executable,
                                           args=["-m", "C2Client.mcp_server"], env=dict(os.environ))
    async with stdio_client(parameters) as streams:
        async with ClientSession(*streams, read_timeout_seconds=20) as session:
            await session.initialize()
            try:
                return await operate(session, args)
            except (WorkflowError, OSError, ValueError, TimeoutError) as error:
                return {"ok": False, "error": str(error)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    subcommands.add_parser("guide", help="Print the agent workflow without connecting to TeamServer.")
    sessions = subcommands.add_parser("sessions", help="List sessions and liveness estimates.")
    sessions.add_argument("--stale-after-seconds", type=int, default=30)
    help_parser = subcommands.add_parser("help", help="Get command specification, usage and examples.")
    help_parser.add_argument("command")
    command = subcommands.add_parser("run", help="Run a beacon command and wait for its durable job.")
    command.add_argument("--beacon-hash", required=True)
    command.add_argument("--listener-hash", default="", help="Optional listener route hint.")
    command.add_argument("--command", required=True)
    module_group = command.add_mutually_exclusive_group()
    module_group.add_argument("--ensure-module", dest="ensure_module", action="store_true",
                              help="Load a matching release module when needed (default).")
    module_group.add_argument("--no-ensure-module", dest="ensure_module", action="store_false",
                              help="Send the command without loading its module.")
    command.set_defaults(ensure_module=True)
    command.add_argument("--allow-unconfirmed", action="store_true")
    command.add_argument("--stale-after-seconds", type=int, default=30)
    command.add_argument("--text-encoding", choices=["utf-8", "cp1252", "latin-1"], default="utf-8")
    command.add_argument("--include-base64", action="store_true", help="Include exact output bytes alongside decoded text.")
    command.add_argument("--timeout", type=float, default=60)
    command.add_argument("--job-id", default="", help="Reuse an explicit id after an uncertain submission.")
    args = parser.parse_args()
    try:
        outcome = guide() if args.action == "guide" else asyncio.run(run(args))
        ok = outcome.get("ok", True)
        response = {"ok": ok, "result": outcome} if ok else {"ok": False, **outcome}
        print(json.dumps(response, ensure_ascii=False))
        return 0 if ok else 1
    except (WorkflowError, OSError, ValueError, TimeoutError) as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
