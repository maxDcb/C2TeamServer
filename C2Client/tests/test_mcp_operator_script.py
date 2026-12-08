"""Exercise the agent-facing workflow independently of a live TeamServer."""

import argparse
import asyncio
import base64
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "mcp_operator.py"
SPEC = importlib.util.spec_from_file_location("mcp_operator_script", SCRIPT)
assert SPEC and SPEC.loader
operator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(operator)


class FakeSession:
    def __init__(self, liveness="responsive"):
        self.calls = []
        self.liveness = liveness

    async def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        if name == "list_commands":
            data = {"commands": [{"name": "whoami", "kind": "module", "target": "beacon",
                                  "requires_session": True, "platforms": ["windows"],
                                  "archs": ["any"]}], "next_offset": None}
        elif name == "list_sessions":
            data = {"sessions": [{"beacon_hash": "beacon", "listener_hash": "listener",
                                  "os": "Windows", "arch": "x64", "liveness": self.liveness}]}
        elif name == "list_modules":
            data = {"modules": []}
        elif name == "send_session_command":
            data = {"job_id": "load" if arguments["command"].startswith("loadModule") else "run"}
        elif name == "get_job":
            data = {"job_id": arguments["job_id"], "state": "succeeded"}
        elif name == "read_job_output":
            content = b"Success" if arguments["job_id"] == "load" else "utilisateur vérifié".encode("cp1252")
            data = {"data_base64": base64.b64encode(content).decode("ascii"),
                    "next_offset": len(content), "complete": True}
        else:
            raise AssertionError(name)
        return SimpleNamespace(is_error=False, structured_content=data, content=[])


def arguments(**overrides):
    values = {"action": "run", "beacon_hash": "beacon", "listener_hash": "listener",
              "command": "whoami", "ensure_module": True, "allow_unconfirmed": False,
              "stale_after_seconds": 30, "text_encoding": "cp1252", "timeout": 2.0,
              "job_id": "", "include_base64": False}
    values.update(overrides)
    return argparse.Namespace(**values)


def test_agent_script_loads_module_waits_for_job_and_decodes_windows_text():
    session = FakeSession()
    result = asyncio.run(operator.operate(session, arguments()))
    assert result["ok"] is True
    assert result["module_job"]["job"]["job_id"] == "load"
    assert result["job"]["job_id"] == "run"
    assert result["output_text"] == "utilisateur vérifié"
    assert "output_base64" not in result
    assert [arguments["command"] for name, arguments in session.calls
            if name == "send_session_command"] == ["loadModule whoami", "whoami"]


def test_agent_script_refuses_suspected_lost_session_before_dispatch():
    session = FakeSession(liveness="suspected_lost")
    with pytest.raises(operator.WorkflowError, match="suspected_lost"):
        asyncio.run(operator.operate(session, arguments()))
    assert not any(name == "send_session_command" for name, _ in session.calls)


def test_agent_script_reads_later_session_and_module_pages():
    class PagedSession(FakeSession):
        async def call_tool(self, name, arguments):
            if name == "list_sessions":
                self.calls.append((name, arguments))
                data = ({"sessions": [{"beacon_hash": "other", "listener_hash": "listener"}],
                         "next_offset": 1} if arguments["offset"] == 0 else
                        {"sessions": [{"beacon_hash": "beacon", "listener_hash": "listener",
                                       "os": "Windows", "arch": "x64", "liveness": "responsive"}],
                         "next_offset": None})
                return SimpleNamespace(is_error=False, structured_content=data, content=[])
            if name == "list_modules":
                self.calls.append((name, arguments))
                data = ({"modules": [{"name": "other", "state": "loaded"}], "next_offset": 1}
                        if arguments["offset"] == 0 else
                        {"modules": [{"name": "whoami", "state": "loaded"}], "next_offset": None})
                return SimpleNamespace(is_error=False, structured_content=data, content=[])
            return await super().call_tool(name, arguments)

    session = PagedSession()
    result = asyncio.run(operator.operate(session, arguments()))
    assert result["ok"] is True
    assert [arguments["command"] for name, arguments in session.calls
            if name == "send_session_command"] == ["whoami"]


def test_agent_script_uses_catalog_command_spelling():
    session = FakeSession()
    result = asyncio.run(operator.operate(session, arguments(command="  WHOAMI  ")))
    assert result["command"] == "whoami"
    assert [arguments["command"] for name, arguments in session.calls
            if name == "send_session_command"] == ["loadModule whoami", "whoami"]
