"""Explicit, Qt-free discovery of locally installed generator modules.

Importing this module only defines the service. Filesystem access, cloning and
Python module loading happen when ``discover`` is called.
"""

from __future__ import annotations

import importlib
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit


class DiscoveryErrorKind(str, Enum):
    CONFIGURATION = "configuration"
    REPOSITORY = "repository"
    CLONE = "clone"
    IMPORT = "import"


class GeneratorKind(str, Enum):
    DROPPER = "dropper"
    SHELLCODE = "shellcode"


@dataclass(frozen=True, slots=True)
class DiscoveryError:
    kind: DiscoveryErrorKind
    source: str
    message: str


class InvalidDiscoveryRequest(ValueError):
    """The request cannot safely identify a module directory and configuration."""


@dataclass(frozen=True, slots=True)
class DiscoveryRequest:
    directory: Path
    configuration: Path
    clone_missing: bool = True


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    modules: tuple[Any, ...]
    cloned: tuple[str, ...]
    errors: tuple[DiscoveryError, ...]


class DiscoveryDependencies(Protocol):
    def ensure_directory(self, directory: Path) -> None: ...
    def read_repositories(self, configuration: Path) -> list[str]: ...
    def module_directories(self, directory: Path) -> list[Path]: ...
    def exists(self, path: Path) -> bool: ...
    def clone(self, repository: str, destination: Path) -> None: ...
    def load_module(self, name: str, directory: Path) -> Any: ...


class LocalDiscoveryDependencies:
    def ensure_directory(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)

    def read_repositories(self, configuration: Path) -> list[str]:
        return configuration.read_text(encoding="utf-8").splitlines()

    def module_directories(self, directory: Path) -> list[Path]:
        return sorted((entry for entry in directory.iterdir() if entry.is_dir()), key=lambda path: path.name)

    def exists(self, path: Path) -> bool:
        return path.exists()

    def clone(self, repository: str, destination: Path) -> None:
        from git import Repo

        Repo.clone_from(repository, destination)

    def load_module(self, name: str, directory: Path) -> Any:
        # Generator packages import helpers from their own checkout. Keep that
        # checkout importable after the initial load, as TerminalPanel did.
        path = str(directory)
        if path not in sys.path:
            sys.path.insert(1, path)
        return importlib.import_module(name)


def _repository_name(repository: str) -> str | None:
    repository = repository.strip()
    if not repository:
        return None
    path = urlsplit(repository).path.rstrip("/")
    if not path and ":" in repository:
        path = repository.rsplit(":", 1)[-1].rstrip("/")
    name = path.rsplit("/", 1)[-1].removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        return None
    return name


def default_discovery_request(kind: GeneratorKind, *, clone_missing: bool = True) -> DiscoveryRequest:
    """Resolve the same local registry paths for UI, assistant and MCP callers."""
    from .env import env_path

    if not isinstance(kind, GeneratorKind):
        raise InvalidDiscoveryRequest("kind must be dropper or shellcode.")
    root = Path(__file__).parent
    # Installed releases keep the complete generator checkout beside the venv.
    # A non-editable Python install may contain just the generator .py files,
    # so prefer the release checkout for both the UI and the stdio MCP server.
    protocol_root = env_path("C2_PROTOCOL_PYTHON_ROOT")
    candidates = ([protocol_root / "C2Client"] if protocol_root is not None else [])
    candidates.append(Path(sys.prefix).parent / "app" / "C2Client")
    for candidate in candidates:
        if (candidate / "DropperModules.conf").is_file() and (candidate / "DropperModules").is_dir():
            root = candidate
            break
    if kind is GeneratorKind.DROPPER:
        directory_key, configuration_key = "C2_DROPPER_MODULES_DIR", "C2_DROPPER_MODULES_CONF"
        default_directory, default_configuration = "DropperModules", "DropperModules.conf"
    else:
        directory_key, configuration_key = "C2_SHELLCODE_MODULES_DIR", "C2_SHELLCODE_MODULES_CONF"
        default_directory, default_configuration = "ShellCodeModules", "ShellCodeModules.conf"
    return DiscoveryRequest(
        env_path(directory_key) or root / default_directory,
        env_path(configuration_key) or root / default_configuration,
        clone_missing=clone_missing,
    )


class ModuleDiscoveryService:
    def __init__(self, dependencies: DiscoveryDependencies | None = None):
        self.dependencies = dependencies if dependencies is not None else LocalDiscoveryDependencies()

    def discover(self, request: DiscoveryRequest) -> DiscoveryResult:
        if not isinstance(request, DiscoveryRequest):
            raise InvalidDiscoveryRequest("Expected a DiscoveryRequest.")
        if (not isinstance(request.directory, Path) or not isinstance(request.configuration, Path)
                or not isinstance(request.clone_missing, bool)
                or not str(request.directory).strip() or not str(request.configuration).strip()):
            raise InvalidDiscoveryRequest("Directory, configuration and clone_missing must have valid types.")

        dependencies = self.dependencies
        errors: list[DiscoveryError] = []
        cloned: list[str] = []
        modules: list[Any] = []
        repositories: list[str] = []
        if request.clone_missing:
            try:
                dependencies.ensure_directory(request.directory)
                repositories = dependencies.read_repositories(request.configuration)
            except (OSError, UnicodeError) as exc:
                return DiscoveryResult((), (), (DiscoveryError(
                    DiscoveryErrorKind.CONFIGURATION, str(request.configuration), str(exc)),))

        for raw in repositories:
            repository = raw.strip()
            if not repository or repository.startswith("#"):
                continue
            name = _repository_name(repository)
            if name is None:
                errors.append(DiscoveryError(DiscoveryErrorKind.REPOSITORY, repository,
                                             "Repository name is not a valid Python module name."))
                continue
            destination = request.directory / name
            if request.clone_missing and not dependencies.exists(destination):
                try:
                    dependencies.clone(repository, destination)
                    cloned.append(name)
                except Exception as exc:
                    errors.append(DiscoveryError(DiscoveryErrorKind.CLONE, repository, str(exc)))

        try:
            directories = dependencies.module_directories(request.directory)
        except OSError as exc:
            errors.append(DiscoveryError(DiscoveryErrorKind.CONFIGURATION, str(request.directory), str(exc)))
            return DiscoveryResult((), tuple(cloned), tuple(errors))
        for directory in directories:
            name = directory.name
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                errors.append(DiscoveryError(DiscoveryErrorKind.IMPORT, str(directory),
                                             "Directory name is not a valid Python module name."))
                continue
            try:
                modules.append(dependencies.load_module(name, directory))
            except Exception as exc:
                errors.append(DiscoveryError(DiscoveryErrorKind.IMPORT, name, str(exc)))
        return DiscoveryResult(tuple(modules), tuple(cloned), tuple(errors))
