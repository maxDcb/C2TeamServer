from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from C2Client.module_discovery import (
    DiscoveryErrorKind,
    DiscoveryRequest,
    GeneratorKind,
    InvalidDiscoveryRequest,
    ModuleDiscoveryService,
    default_discovery_request,
)


class FakeDependencies:
    def __init__(self):
        self.calls = []
        self.repositories = ["# comment", "https://example.test/Good.git", "bad name", "https://example.test/Fail.git"]
        self.directories = []

    def ensure_directory(self, directory):
        self.calls.append(("mkdir", directory))

    def read_repositories(self, configuration):
        self.calls.append(("read", configuration))
        return self.repositories

    def module_directories(self, directory):
        self.calls.append(("list", directory))
        return self.directories

    def exists(self, path):
        self.calls.append(("exists", path))
        return False

    def clone(self, repository, destination):
        self.calls.append(("clone", repository, destination))
        if destination.name == "Fail":
            raise RuntimeError("clone refused")
        self.directories.append(destination)

    def load_module(self, name, directory):
        self.calls.append(("import", name, directory))
        if name == "Broken":
            raise RuntimeError("initialization failed")
        return SimpleNamespace(__name__=name)


def test_discovery_is_explicit_and_uses_replaceable_dependencies(tmp_path):
    dependencies = FakeDependencies()
    service = ModuleDiscoveryService(dependencies)
    assert dependencies.calls == []

    request = DiscoveryRequest(tmp_path / "modules", tmp_path / "modules.conf")
    result = service.discover(request)

    assert [module.__name__ for module in result.modules] == ["Good"]
    assert result.cloned == ("Good",)
    assert [(error.kind, error.source) for error in result.errors] == [
        (DiscoveryErrorKind.REPOSITORY, "bad name"),
        (DiscoveryErrorKind.CLONE, "https://example.test/Fail.git"),
    ]
    assert ("clone", "https://example.test/Good.git", request.directory / "Good") in dependencies.calls
    assert ("import", "Good", request.directory / "Good") in dependencies.calls


def test_discovery_can_list_without_cloning_and_reports_import_error(tmp_path):
    dependencies = FakeDependencies()
    dependencies.directories = [tmp_path / "Broken", tmp_path / "Good"]
    result = ModuleDiscoveryService(dependencies).discover(
        DiscoveryRequest(tmp_path, tmp_path / "config", clone_missing=False))
    assert [module.__name__ for module in result.modules] == ["Good"]
    assert result.cloned == ()
    assert any(error.kind is DiscoveryErrorKind.IMPORT and error.source == "Broken"
               for error in result.errors)
    assert not any(call[0] in {"mkdir", "read", "exists", "clone"} for call in dependencies.calls)


def test_discovery_validates_request_and_reports_configuration_error(tmp_path):
    service = ModuleDiscoveryService(FakeDependencies())
    with pytest.raises(InvalidDiscoveryRequest):
        service.discover(DiscoveryRequest("modules", tmp_path / "config"))
    with pytest.raises(InvalidDiscoveryRequest):
        service.discover(DiscoveryRequest(tmp_path, tmp_path / "config", clone_missing="yes"))

    class MissingConfig(FakeDependencies):
        def read_repositories(self, configuration):
            raise FileNotFoundError("missing config")

    result = ModuleDiscoveryService(MissingConfig()).discover(DiscoveryRequest(tmp_path, tmp_path / "missing"))
    assert result.modules == ()
    assert result.errors[0].kind is DiscoveryErrorKind.CONFIGURATION


def test_default_dependencies_load_local_module_only_on_discover(tmp_path):
    modules_dir = tmp_path / "modules"
    package_dir = modules_dir / "ServiceFixtureGenerator"
    package_dir.mkdir(parents=True)
    (package_dir / "ServiceFixtureGenerator.py").write_text("VALUE = 'ready'\n", encoding="utf-8")
    configuration = tmp_path / "modules.conf"
    configuration.write_text("", encoding="utf-8")
    assert "ServiceFixtureGenerator" not in sys.modules

    try:
        result = ModuleDiscoveryService().discover(
            DiscoveryRequest(modules_dir, configuration, clone_missing=False))
        assert result.errors == ()
        assert result.modules[0].VALUE == "ready"
    finally:
        sys.modules.pop("ServiceFixtureGenerator", None)
        sys.path.remove(str(package_dir))


def test_default_request_resolves_configured_paths(monkeypatch, tmp_path):
    modules_dir = tmp_path / "droppers"
    configuration = tmp_path / "droppers.conf"
    monkeypatch.setenv("C2_DROPPER_MODULES_DIR", str(modules_dir))
    monkeypatch.setenv("C2_DROPPER_MODULES_CONF", str(configuration))

    request = default_discovery_request(GeneratorKind.DROPPER, clone_missing=False)

    assert request == DiscoveryRequest(modules_dir, configuration, clone_missing=False)
    with pytest.raises(InvalidDiscoveryRequest):
        default_discovery_request("dropper")


def test_default_request_prefers_complete_release_checkout_for_both_callers(monkeypatch, tmp_path):
    release_package = tmp_path / "client" / "app" / "C2Client"
    (release_package / "DropperModules").mkdir(parents=True)
    (release_package / "ShellCodeModules").mkdir()
    fixture = release_package / "DropperModules" / "ReleaseResourceFixture"
    fixture.mkdir()
    (fixture / "ReleaseResourceFixture.py").write_text(
        "from pathlib import Path\nTEMPLATE = (Path(__file__).parent / 'resource.template').read_text()\n",
        encoding="utf-8")
    (fixture / "resource.template").write_text("complete checkout", encoding="utf-8")
    (release_package / "DropperModules.conf").write_text("", encoding="utf-8")
    (release_package / "ShellCodeModules.conf").write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "client" / ".venv"))
    for key in ("C2_DROPPER_MODULES_DIR", "C2_DROPPER_MODULES_CONF",
                "C2_SHELLCODE_MODULES_DIR", "C2_SHELLCODE_MODULES_CONF",
                "C2_PROTOCOL_PYTHON_ROOT"):
        monkeypatch.delenv(key, raising=False)

    for kind, name in ((GeneratorKind.DROPPER, "DropperModules"),
                       (GeneratorKind.SHELLCODE, "ShellCodeModules")):
        request = default_discovery_request(kind, clone_missing=False)
        assert request.directory == release_package / name
        assert request.configuration == release_package / f"{name}.conf"
    try:
        result = ModuleDiscoveryService().discover(
            default_discovery_request(GeneratorKind.DROPPER, clone_missing=False))
        assert result.errors == ()
        assert result.modules[0].TEMPLATE == "complete checkout"
    finally:
        sys.modules.pop("ReleaseResourceFixture", None)
        sys.path.remove(str(fixture))


def test_default_request_uses_configured_client_bundle_from_other_venv(monkeypatch, tmp_path):
    bundle = tmp_path / "release" / "Client"
    package = bundle / "C2Client"
    (package / "DropperModules").mkdir(parents=True)
    (package / "DropperModules.conf").write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "unrelated-venv"))
    monkeypatch.setenv("C2_PROTOCOL_PYTHON_ROOT", str(bundle))
    monkeypatch.delenv("C2_DROPPER_MODULES_DIR", raising=False)
    monkeypatch.delenv("C2_DROPPER_MODULES_CONF", raising=False)

    request = default_discovery_request(GeneratorKind.DROPPER, clone_missing=False)
    assert request.directory == package / "DropperModules"
    assert request.configuration == package / "DropperModules.conf"


def test_service_import_does_not_load_pyqt_or_git_or_touch_filesystem():
    package_root = Path(__file__).resolve().parents[1]
    script = """
import builtins, pathlib, sys
original = builtins.__import__
def guarded(name, *args, **kwargs):
    if name.startswith(('PyQt6', 'git')):
        raise AssertionError('unexpected import: ' + name)
    return original(name, *args, **kwargs)
builtins.__import__ = guarded
def forbidden(*args, **kwargs):
    raise AssertionError('filesystem access during service import')
pathlib.Path.mkdir = forbidden
pathlib.Path.read_text = forbidden
pathlib.Path.iterdir = forbidden
from C2Client.module_discovery import ModuleDiscoveryService, DiscoveryRequest
assert 'PyQt6' not in sys.modules
assert 'git' not in sys.modules
"""
    completed = subprocess.run([sys.executable, "-c", script], cwd=package_root,
                               capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
