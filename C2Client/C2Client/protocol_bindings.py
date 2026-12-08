"""Helpers to load generated TeamServer gRPC bindings."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Tuple

from .env import env_path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _protocol_file() -> Path:
    return _repo_root() / "protocol" / "TeamServerApi.proto"


def _package_file(root: Path) -> Path:
    return root / "c2client_protocol" / "TeamServerApi_pb2.py"


def _package_mtime(root: Path) -> float:
    try:
        return _package_file(root).stat().st_mtime
    except OSError:
        return 0.0


def _is_current_package(package_file: Path) -> bool:
    try:
        return package_file.stat().st_mtime >= _protocol_file().stat().st_mtime
    except OSError:
        return True


def _candidate_protocol_roots() -> list[Path]:
    candidates: list[Path] = []

    env_root = env_path("C2_PROTOCOL_PYTHON_ROOT")
    if env_root:
        candidates.append(env_root)

    repo_root = _repo_root()
    candidates.extend(
        sorted(
            repo_root.glob("build*/generated/python_protocol"),
            key=_package_mtime,
            reverse=True,
        )
    )
    candidates.append(repo_root / "build" / "generated" / "python_protocol")

    unique_candidates: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        unique_candidates.append(candidate)
    return unique_candidates


def _ensure_protocol_package_on_path() -> None:
    # An explicitly selected installed release can have older file timestamps
    # than a fresh checkout even when both use the same protocol schema.
    explicit_root = env_path("C2_PROTOCOL_PYTHON_ROOT")
    for candidate in _candidate_protocol_roots():
        package_file = _package_file(candidate)
        if not package_file.exists() or (candidate != explicit_root and not _is_current_package(package_file)):
            continue
        candidate_str = str(candidate)
        if candidate_str not in sys.path:
            sys.path.insert(0, candidate_str)
        return

    raise ModuleNotFoundError(
        "Unable to locate generated TeamServer protocol bindings. "
        "Run the CMake build first or set C2_PROTOCOL_PYTHON_ROOT.",
    )


def load_protocol_modules() -> Tuple[object, object]:
    try:
        teamserverapi_pb2 = importlib.import_module("c2client_protocol.TeamServerApi_pb2")
        teamserverapi_pb2_grpc = importlib.import_module("c2client_protocol.TeamServerApi_pb2_grpc")
        return teamserverapi_pb2, teamserverapi_pb2_grpc
    except ModuleNotFoundError as exc:
        if not exc.name or not exc.name.startswith("c2client_protocol"):
            raise

    _ensure_protocol_package_on_path()
    teamserverapi_pb2 = importlib.import_module("c2client_protocol.TeamServerApi_pb2")
    teamserverapi_pb2_grpc = importlib.import_module("c2client_protocol.TeamServerApi_pb2_grpc")
    return teamserverapi_pb2, teamserverapi_pb2_grpc


TeamServerApi_pb2, TeamServerApi_pb2_grpc = load_protocol_modules()
