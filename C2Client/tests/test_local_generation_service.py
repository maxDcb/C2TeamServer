from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from C2Client.local_generation_service import (
    GenerateDropperRequest, GenerationErrorKind, LocalGenerationService,
)


class FakeOperations:
    def __init__(self):
        self.calls = []
        self.listener_status = 0
        self.binary_status = 0
        self.upload_status = 0

    def get_listener_info(self, listener_hash):
        self.calls.append(("listener", listener_hash))
        return SimpleNamespace(status=self.listener_status, type="http", address="127.0.0.1",
                               port="8080", download_uri="/uploads/", message="listener failed")

    def get_beacon_binary(self, listener_hash, target_os, target_arch):
        self.calls.append(("binary", listener_hash, target_os, target_arch))
        return SimpleNamespace(status=self.binary_status, data=b"beacon", message="binary failed")

    def upload_listener_file(self, listener_hash, filename, data):
        self.calls.append(("upload", listener_hash, filename, data))
        return SimpleNamespace(status=self.upload_status, message="upload failed")


class FakeDropper:
    @staticmethod
    def getTargetOsExploration():
        return "windows"

    @staticmethod
    def generatePayloadsExploration(binary, binary_args, raw_shellcode, url, additional_args):
        assert (binary, binary_args, raw_shellcode) == ("", "", "loader.bin")
        assert url == "http://127.0.0.1:8080/uploads/"
        assert additional_args == ["--example", "two words"]
        Path("generated.exe").write_bytes(b"payload")
        return ["generated.exe"], [], "run generated.exe"


def _request(work_directory, **overrides):
    values = dict(module="FakeDropper", download_listener_hash="download",
                  beacon_listener_hash="beacon", target_arch="arm64",
                  additional_args=("--example", "two words"), work_directory=work_directory)
    values.update(overrides)
    return GenerateDropperRequest(**values)


def test_generation_service_builds_and_hosts_with_injected_dependencies(tmp_path):
    operations = FakeOperations()
    donut_calls = []

    def build_donut(beacon_file, beacon_arg, arch):
        donut_calls.append((beacon_file, beacon_arg, arch))
        Path("loader.bin").write_bytes(b"shellcode")
        return ""

    service = LocalGenerationService(operations, [FakeDropper], [], build_donut)
    previous_directory = Path.cwd()
    result = service.generate(_request(tmp_path))

    assert result.ok
    assert result.execution_command == "run generated.exe"
    assert result.hosted_files == ("generated.exe",)
    assert result.target_os == "windows"
    assert donut_calls == [("./Beacon-arm64.exe", "127.0.0.1 8080 http", "arm64")]
    assert (tmp_path / "Beacon-arm64.exe").read_bytes() == b"beacon"
    assert ("upload", "download", "generated.exe", b"payload") in operations.calls
    assert Path.cwd() == previous_directory


def test_generation_service_rejects_bad_request_before_rpc(tmp_path):
    operations = FakeOperations()
    service = LocalGenerationService(operations, [FakeDropper], [])
    for request in (
        _request(tmp_path, module=""),
        _request(tmp_path, target_arch="bad"),
        _request(tmp_path, additional_args=("good", 42)),
        _request(tmp_path, shellcode_generator="missing"),
    ):
        result = service.generate(request)
        assert not result.ok and result.error.kind is GenerationErrorKind.VALIDATION
    assert operations.calls == []


def test_donut_rejects_linux_generator_before_beacon_download(tmp_path):
    class LinuxDropper:
        @staticmethod
        def getTargetOsExploration():
            return "linux"

    operations = FakeOperations()
    service = LocalGenerationService(operations, [LinuxDropper], [],
                                     lambda *_: (_ for _ in ()).throw(AssertionError("donut called")))
    result = service.generate(_request(tmp_path, module="LinuxDropper"))

    assert not result.ok
    assert result.error.kind is GenerationErrorKind.VALIDATION
    assert "Windows PE" in result.error.message
    assert not any(call[0] == "binary" for call in operations.calls)
    assert not (tmp_path / "Beacon-linux").exists()


def test_generation_service_returns_typed_remote_and_generation_errors(tmp_path):
    operations = FakeOperations()
    service = LocalGenerationService(operations, [FakeDropper], [], lambda *_: "donut failed")
    operations.listener_status = 1
    listener = service.generate(_request(tmp_path))
    assert listener.error.kind is GenerationErrorKind.LISTENER
    assert listener.error.message == "listener failed"

    operations.listener_status = 0
    operations.binary_status = 1
    binary = service.generate(_request(tmp_path))
    assert binary.error.kind is GenerationErrorKind.BEACON
    assert binary.error.message == "binary failed"

    operations.binary_status = 0
    shellcode = service.generate(_request(tmp_path))
    assert shellcode.error.kind is GenerationErrorKind.SHELLCODE
    assert shellcode.error.message == "donut failed"


def test_generation_service_uses_installed_shellcode_module(tmp_path):
    class CustomShellcode:
        @staticmethod
        def buildLoaderShellcode(beacon_file, _unused, beacon_arg, mode):
            assert (beacon_file, beacon_arg, mode) == ("./Beacon-arm64.exe", "127.0.0.1 8080 http", 3)
            Path("finalShellcode.bin").write_bytes(b"custom shellcode")

    class CustomDropper:
        @staticmethod
        def generatePayloadsExploration(binary, binary_args, raw_shellcode, url, additional_args):
            assert (binary, binary_args, raw_shellcode) == ("", "", "finalShellcode.bin")
            return [], [raw_shellcode], "run custom"

    CustomShellcode.__name__ = "CustomShellcode"
    CustomDropper.__name__ = "CustomDropper"
    operations = FakeOperations()
    service = LocalGenerationService(operations, [CustomDropper], [CustomShellcode],
                                     lambda *_: (_ for _ in ()).throw(AssertionError("donut called")))
    result = service.generate(_request(tmp_path, module="CustomDropper", shellcode_generator="CustomShellcode"))

    assert result.ok
    assert result.execution_command == "run custom"
    assert result.hosted_files == ("finalShellcode.bin",)
    assert ("upload", "download", "finalShellcode.bin", b"custom shellcode") in operations.calls


def test_generation_service_keeps_partial_uploads_in_typed_error(tmp_path):
    class TwoFiles:
        @staticmethod
        def generatePayloadsExploration(*_args):
            Path("first.bin").write_bytes(b"first")
            Path("second.bin").write_bytes(b"second")
            return ["first.bin", "second.bin"], [], "run"

    class FailingUpload(FakeOperations):
        def upload_listener_file(self, listener_hash, filename, data):
            if filename == "second.bin":
                raise OSError("upload interrupted")
            return super().upload_listener_file(listener_hash, filename, data)

    operations = FailingUpload()
    service = LocalGenerationService(operations, [TwoFiles], [], lambda *_: "")
    result = service.generate(_request(tmp_path, module="TwoFiles"))

    assert not result.ok
    assert result.error.kind is GenerationErrorKind.UPLOAD
    assert result.error.message == "upload interrupted"
    assert result.hosted_files == ("first.bin",)


def test_service_import_does_not_load_pyqt(tmp_path):
    package_root = Path(__file__).resolve().parents[1]
    script = """
import builtins, sys
original = builtins.__import__
def guarded(name, *args, **kwargs):
    if name.startswith('PyQt6'):
        raise AssertionError('unexpected Qt import')
    return original(name, *args, **kwargs)
builtins.__import__ = guarded
from C2Client.local_generation_service import LocalGenerationService, GenerateDropperRequest
assert 'PyQt6' not in sys.modules
"""
    completed = subprocess.run([sys.executable, "-c", script], cwd=package_root,
                               capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
