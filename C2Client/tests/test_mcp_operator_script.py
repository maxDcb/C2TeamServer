"""Exercise the agent-facing workflow independently of a live TeamServer."""

import argparse
import asyncio
import base64
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "mcp_operator.py"
SPEC = importlib.util.spec_from_file_location("mcp_operator_script", SCRIPT)
assert SPEC and SPEC.loader
operator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(operator)


class FakeSession:
    def __init__(self, liveness="responsive", artifact_source="release"):
        self.calls = []
        self.liveness = liveness
        self.artifact_source = artifact_source
        self.module_loaded = False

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
            data = {"modules": [{"name": "whoami", "state": "loaded"}]
                    if self.module_loaded else []}
        elif name == "list_artifacts":
            data = {"artifacts": [{"artifact_id": "module-1", "name": "Whoami.dll",
                                   "source": self.artifact_source, "sha256": "a" * 64}],
                    "next_offset": None}
        elif name == "send_session_command":
            data = {"job_id": "load" if arguments["command"].startswith("loadModule") else "run"}
        elif name == "get_job":
            if arguments["job_id"] == "load":
                self.module_loaded = True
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
    assert result["module_artifact"]["artifact_id"] == "module-1"
    assert [arguments["command"] for name, arguments in session.calls
            if name == "send_session_command"] == ["loadModule Whoami.dll", "whoami"]
    assert [(args["platform"], args["arch"], args["category"])
            for name, args in session.calls if name == "list_artifacts"] == [
                ("windows", "x64", "module")]


def test_agent_script_refuses_suspected_lost_session_before_dispatch():
    session = FakeSession(liveness="suspected_lost")
    with pytest.raises(operator.WorkflowError, match="suspected_lost"):
        asyncio.run(operator.operate(session, arguments()))
    assert not any(name == "send_session_command" for name, _ in session.calls)


def test_agent_script_refuses_unknown_session_platform_before_module_selection():
    class UnknownPlatformSession(FakeSession):
        async def call_tool(self, name, arguments):
            if name == "list_sessions":
                self.calls.append((name, arguments))
                return SimpleNamespace(is_error=False, structured_content={
                    "sessions": [{"beacon_hash": "beacon", "listener_hash": "listener",
                                  "os": "unknown", "arch": "x64", "liveness": "responsive"}],
                    "next_offset": None}, content=[])
            return await super().call_tool(name, arguments)

    session = UnknownPlatformSession()
    with pytest.raises(operator.WorkflowError, match="Unsupported session OS"):
        asyncio.run(operator.operate(session, arguments()))
    assert not any(name in {"list_artifacts", "send_session_command"}
                   for name, _ in session.calls)


def test_agent_script_refuses_nonrelease_module_before_dispatch():
    session = FakeSession(artifact_source="operator")
    with pytest.raises(operator.WorkflowError, match="Expected one TeamServer release module"):
        asyncio.run(operator.operate(session, arguments()))
    assert not any(name == "send_session_command" for name, _ in session.calls)


def test_agent_script_stops_after_module_load_failure():
    class FailedLoadSession(FakeSession):
        async def call_tool(self, name, arguments):
            if name == "get_job" and arguments["job_id"] == "load":
                self.calls.append((name, arguments))
                return SimpleNamespace(is_error=False, structured_content={
                    "job_id": "load", "state": "failed"}, content=[])
            return await super().call_tool(name, arguments)

    session = FailedLoadSession()
    result = asyncio.run(operator.operate(session, arguments()))
    assert result["ok"] is False and result["stage"] == "load_module"
    assert [args["command"] for name, args in session.calls
            if name == "send_session_command"] == ["loadModule Whoami.dll"]


def test_agent_script_reconciles_exact_already_loaded_response():
    class AlreadyLoadedSession(FakeSession):
        async def call_tool(self, name, arguments):
            if name == "get_job" and arguments["job_id"] == "load":
                self.calls.append((name, arguments))
                self.module_loaded = True
                return SimpleNamespace(is_error=False, structured_content={
                    "job_id": "load", "state": "failed"}, content=[])
            if name == "read_job_output" and arguments["job_id"] == "load":
                self.calls.append((name, arguments))
                message = b"Error: Module already loaded"
                return SimpleNamespace(is_error=False, structured_content={
                    "data_base64": base64.b64encode(message).decode("ascii"),
                    "next_offset": len(message), "complete": True}, content=[])
            return await super().call_tool(name, arguments)

    session = AlreadyLoadedSession()
    result = asyncio.run(operator.operate(session, arguments()))
    assert result["ok"] is True and result["module_state_reconciled"] is True
    assert [args["command"] for name, args in session.calls
            if name == "send_session_command"] == ["loadModule Whoami.dll", "whoami"]


def test_agent_script_stops_when_load_is_not_confirmed_in_module_inventory():
    class UnconfirmedLoadSession(FakeSession):
        async def call_tool(self, name, arguments):
            if name == "list_modules":
                self.calls.append((name, arguments))
                return SimpleNamespace(is_error=False, structured_content={
                    "modules": [], "next_offset": None}, content=[])
            return await super().call_tool(name, arguments)

    session = UnconfirmedLoadSession()
    result = asyncio.run(operator.operate(session, arguments()))
    assert result["ok"] is False and result["stage"] == "verify_module"
    assert [args["command"] for name, args in session.calls
            if name == "send_session_command"] == ["loadModule Whoami.dll"]


def test_agent_script_resolves_linux_alias_to_release_artifact():
    class LinuxSession(FakeSession):
        async def call_tool(self, name, arguments):
            if name == "list_commands":
                self.calls.append((name, arguments))
                return SimpleNamespace(is_error=False, structured_content={
                    "commands": [{"name": "pwd", "kind": "module", "target": "beacon",
                                  "requires_session": True, "platforms": ["linux"],
                                  "archs": ["any"]}], "next_offset": None}, content=[])
            if name == "list_sessions":
                self.calls.append((name, arguments))
                return SimpleNamespace(is_error=False, structured_content={
                    "sessions": [{"beacon_hash": "beacon", "listener_hash": "listener",
                                  "os": "Linux", "arch": "x86_64", "liveness": "responsive"}],
                    "next_offset": None}, content=[])
            if name == "list_artifacts":
                self.calls.append((name, arguments))
                return SimpleNamespace(is_error=False, structured_content={
                    "artifacts": [{"artifact_id": "pwd-module", "name": "libPrintWorkingDirectory.so",
                                   "source": "release", "sha256": "b" * 64}],
                    "next_offset": None}, content=[])
            if name == "list_modules":
                self.calls.append((name, arguments))
                return SimpleNamespace(is_error=False, structured_content={
                    "modules": [{"name": "pwd", "state": "loaded"}] if self.module_loaded else [],
                    "next_offset": None}, content=[])
            return await super().call_tool(name, arguments)

    session = LinuxSession()
    result = asyncio.run(operator.operate(session, arguments(command="pwd")))
    assert result["ok"] is True
    assert [args["command"] for name, args in session.calls
            if name == "send_session_command"] == ["loadModule libPrintWorkingDirectory.so", "pwd"]
    assert [(args["platform"], args["arch"], args["name_contains"])
            for name, args in session.calls if name == "list_artifacts"] == [
                ("linux", "x64", "printworkingdirectory")]


def test_agent_script_enables_module_loading_by_default_and_allows_opt_out(monkeypatch, capsys):
    seen = []

    async def record(args):
        seen.append(args.ensure_module)
        return {"ok": True}

    monkeypatch.setattr(operator, "run", record)
    for extra in ([], ["--no-ensure-module"]):
        monkeypatch.setattr(sys, "argv", ["mcp_operator.py", "run", "--beacon-hash", "beacon",
                                          "--command", "whoami", *extra])
        assert operator.main() == 0
    capsys.readouterr()
    assert seen == [True, False]


def test_agent_script_maps_coff_loader_to_release_file():
    class CoffSession:
        async def call_tool(self, name, arguments):
            assert name == "list_artifacts"
            assert arguments["name_contains"] == "coff"
            return SimpleNamespace(is_error=False, structured_content={
                "artifacts": [{"artifact_id": "coff-module", "name": "libCoff.so",
                               "source": "release", "sha256": "c" * 64}],
                "next_offset": None}, content=[])

    artifact = asyncio.run(operator.release_module_artifact(
        CoffSession(), "coffLoader", "linux", "x64"))
    assert artifact["name"] == "libCoff.so"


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
            if name == "send_session_command"] == ["loadModule Whoami.dll", "whoami"]
