from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .grpcClient import TeamServerApi_pb2
from .operations import TeamServerOperations
from .panel_style import apply_dark_panel_style, style_dark_combo_popup
from .ui_status import StatusKind, apply_status, compact_message


ArtifactTabTitle = "Artifacts"

ALL_FILTER = "All"
CATEGORY_FILTERS = [ALL_FILTER, "module", "beacon", "tool", "script", "payload", "hosted", "upload", "download", "minidump", "screenshot"]
PLATFORM_FILTERS = [ALL_FILTER, "windows", "linux", "server"]
ARCH_FILTERS = [ALL_FILTER, "x64", "x86", "arm64"]
RUNTIME_FILTERS = [ALL_FILTER, "native", "file", "python", "powershell", "shell", "cmd", "dotnet", "bof", "shellcode", "text", "archive", "script"]
UPLOAD_PLATFORMS = {"windows", "linux", "any"}
UPLOAD_ARCHS = {"x64", "x86", "arm64", "any"}

COL_CATEGORY = 0
COL_NAME = 1
COL_PLATFORM = 2
COL_ARCH = 3
COL_RUNTIME = 4
COL_FORMAT = 5
COL_SIZE = 6
COL_SHA256 = 7
COL_SOURCE = 8


def _text(value: Any) -> str:
    return str(value or "").strip()


def _field(artifact: Any, name: str, default: Any = "") -> Any:
    return getattr(artifact, name, default)


def _short_hash(value: Any, length: int = 12) -> str:
    text = _text(value)
    if len(text) <= length:
        return text
    return text[:length]


def format_size(size: Any) -> str:
    try:
        value = int(size)
    except (TypeError, ValueError):
        return "0 B"

    if value < 0:
        value = 0

    units = ["B", "KB", "MB", "GB"]
    size_float = float(value)
    unit_index = 0
    while size_float >= 1024 and unit_index < len(units) - 1:
        size_float /= 1024
        unit_index += 1

    if unit_index == 0:
        return f"{int(size_float)} B"
    return f"{size_float:.1f} {units[unit_index]}"


def _upload_filter_value(value: str, allowed: set[str]) -> str:
    lowered = _text(value).lower()
    if lowered == ALL_FILTER.lower() or lowered not in allowed:
        return "any"
    return lowered


class Artifacts(QWidget):
    COLUMN_WIDTHS = [82, 240, 86, 66, 96, 70, 86, 112, 88]
    STRETCH_COLUMN = COL_NAME

    def __init__(self, parent: QWidget | None, grpcClient: Any) -> None:
        super().__init__(parent)
        self.operations = TeamServerOperations(grpcClient)
        self.artifacts: list[Any] = []
        apply_dark_panel_style(self)

        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(0, 0, 0, 0)
        self.layout.setSpacing(6)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(6)

        self.categoryFilter = self.createFilter(CATEGORY_FILTERS, "Filter by artifact category.")
        self.platformFilter = self.createFilter(PLATFORM_FILTERS, "Filter by target platform.")
        self.archFilter = self.createFilter(ARCH_FILTERS, "Filter by target architecture.")
        self.runtimeFilter = self.createFilter(RUNTIME_FILTERS, "Filter by runtime or file family.")
        self.searchInput = QLineEdit(self)
        self.searchInput.setPlaceholderText("Name contains")
        self.searchInput.setToolTip("Filter artifacts by name.")
        self.searchInput.returnPressed.connect(self.refreshArtifacts)

        self.refreshButton = self.createToolbarButton("Refresh", "Refresh artifact catalog.", width=72)
        self.refreshButton.clicked.connect(self.refreshArtifacts)
        self.uploadButton = self.createToolbarButton("Upload", "Upload a local file to UploadedArtifacts. Current Platform/Arch filters are used when set.", width=72)
        self.uploadButton.clicked.connect(self.uploadArtifactFromClient)
        self.downloadButton = self.createToolbarButton("Download", "Download selected artifact to a local file.", width=84)
        self.downloadButton.clicked.connect(self.downloadSelectedArtifactToClient)
        self.copyIdButton = self.createToolbarButton("Copy ID", "Copy selected artifact id.", width=72)
        self.copyIdButton.clicked.connect(self.copySelectedArtifactId)
        self.deleteButton = self.createToolbarButton("Delete", "Delete selected generated, hosted, uploaded, or tool artifact.", width=72)
        self.deleteButton.clicked.connect(self.deleteSelectedArtifact)

        toolbar.addWidget(QLabel("Category"))
        toolbar.addWidget(self.categoryFilter)
        toolbar.addWidget(QLabel("Platform"))
        toolbar.addWidget(self.platformFilter)
        toolbar.addWidget(QLabel("Arch"))
        toolbar.addWidget(self.archFilter)
        toolbar.addWidget(QLabel("Runtime"))
        toolbar.addWidget(self.runtimeFilter)
        toolbar.addWidget(self.searchInput, 1)
        toolbar.addWidget(self.refreshButton)
        toolbar.addWidget(self.uploadButton)
        toolbar.addWidget(self.downloadButton)
        toolbar.addWidget(self.copyIdButton)
        toolbar.addWidget(self.deleteButton)
        self.layout.addLayout(toolbar)

        self.statusLabel = QLabel("")
        self.statusLabel.setMinimumHeight(18)
        self.layout.addWidget(self.statusLabel)

        self.artifactTable = QTableWidget(self)
        self.artifactTable.setObjectName("C2ArtifactTable")
        self.artifactTable.setShowGrid(False)
        self.artifactTable.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.artifactTable.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.artifactTable.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.artifactTable.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.artifactTable.setRowCount(0)
        self.artifactTable.setColumnCount(len(self.COLUMN_WIDTHS))
        self.artifactTable.verticalHeader().setVisible(False)
        self.artifactTable.itemSelectionChanged.connect(self.updateActionButtons)
        self.configureTableColumns()
        self.layout.addWidget(self.artifactTable, 1)

        self.updateActionButtons()
        self.connectFilterSignals()
        self.refreshArtifacts()

    def createFilter(self, values: list[str], tooltip: str) -> QComboBox:
        combo = QComboBox(self)
        style_dark_combo_popup(combo)
        combo.addItems(values)
        combo.setToolTip(tooltip)
        combo.setMinimumWidth(96)
        return combo

    def createToolbarButton(self, text: str, tooltip: str, width: int = 58) -> QPushButton:
        button = QPushButton(text, self)
        button.setToolTip(tooltip)
        button.setFixedHeight(26)
        button.setMinimumWidth(width)
        button.setMaximumWidth(width)
        return button

    def configureTableColumns(self) -> None:
        header = self.artifactTable.horizontalHeader()
        header.setStretchLastSection(False)
        header.setMinimumSectionSize(48)
        for index, width in enumerate(self.COLUMN_WIDTHS):
            if index == self.STRETCH_COLUMN:
                header.setSectionResizeMode(index, QHeaderView.ResizeMode.Stretch)
            else:
                header.setSectionResizeMode(index, QHeaderView.ResizeMode.Interactive)
                self.artifactTable.setColumnWidth(index, width)

    def connectFilterSignals(self) -> None:
        for combo in (
            self.categoryFilter,
            self.platformFilter,
            self.archFilter,
            self.runtimeFilter,
        ):
            combo.currentTextChanged.connect(lambda _value: self.refreshArtifacts())

    def buildQuery(self) -> Any:
        query = TeamServerApi_pb2.ArtifactQuery()

        category = self.categoryFilter.currentText()
        if category != ALL_FILTER:
            query.category = category

        platform = self.platformFilter.currentText()
        if platform != ALL_FILTER:
            query.platform = platform

        arch = self.archFilter.currentText()
        if arch != ALL_FILTER:
            query.arch = arch

        runtime = self.runtimeFilter.currentText()
        if runtime != ALL_FILTER:
            query.runtime = runtime

        name_contains = self.searchInput.text().strip()
        if name_contains:
            query.name_contains = name_contains

        return query

    def refreshArtifacts(self) -> None:
        try:
            self.artifacts = self.operations.list_artifacts(self.buildQuery())
        except Exception as exc:
            self.artifacts = []
            self.printArtifacts()
            apply_status(
                self.statusLabel,
                f"Artifacts: {compact_message(exc, limit=120)}",
                StatusKind.ERROR,
            )
            return

        self.printArtifacts()
        apply_status(
            self.statusLabel,
            f"Artifacts: {len(self.artifacts)} item(s)",
            StatusKind.SUCCESS,
        )

    def printArtifacts(self) -> None:
        self.artifactTable.setRowCount(len(self.artifacts))
        self.artifactTable.setHorizontalHeaderLabels(
            ["Category", "Name", "Platform", "Arch", "Runtime", "Format", "Size", "SHA256", "Source"]
        )

        for row, artifact in enumerate(self.artifacts):
            artifact_id = _text(_field(artifact, "artifact_id"))
            full_hash = _text(_field(artifact, "sha256"))
            name = _text(_field(artifact, "name"))
            display_name = _text(_field(artifact, "display_name")) or name
            description = _text(_field(artifact, "description"))

            values = [
                _text(_field(artifact, "category")),
                name,
                _text(_field(artifact, "platform")),
                _text(_field(artifact, "arch")),
                _text(_field(artifact, "runtime")),
                _text(_field(artifact, "format")),
                format_size(_field(artifact, "size", 0)),
                _short_hash(full_hash),
                _text(_field(artifact, "source")),
            ]

            tooltip = "\n".join(
                part for part in (
                    f"Artifact ID: {artifact_id}" if artifact_id else "",
                    f"Name: {name}" if name else "",
                    f"Display: {display_name}" if display_name and display_name != name else "",
                    f"Source: {_text(_field(artifact, 'source'))}" if _text(_field(artifact, "source")) else "",
                    f"Size: {format_size(_field(artifact, 'size', 0))}",
                    f"SHA256: {full_hash}" if full_hash else "",
                    description,
                )
                if part
            )

            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                item.setData(Qt.ItemDataRole.UserRole, artifact_id)
                if tooltip:
                    item.setToolTip(tooltip)
                self.artifactTable.setItem(row, column, item)

        self.updateActionButtons()

    def selectedArtifact(self) -> Any | None:
        selected_rows = self.artifactTable.selectionModel().selectedRows() if self.artifactTable.selectionModel() else []
        if not selected_rows:
            return None

        row = selected_rows[0].row()
        if row < 0 or row >= len(self.artifacts):
            return None
        return self.artifacts[row]

    def selectedArtifactId(self) -> str:
        artifact = self.selectedArtifact()
        if artifact is None:
            return ""

        return _text(_field(artifact, "artifact_id"))

    def isDeletableArtifact(self, artifact: Any | None) -> bool:
        if artifact is None:
            return False
        category = _text(_field(artifact, "category")).lower()
        scope = _text(_field(artifact, "scope")).lower()
        return scope == "generated" or category == "tool" or (category == "upload" and scope == "operator")

    def selectedUploadTarget(self) -> tuple[str, str]:
        return (
            _upload_filter_value(self.platformFilter.currentText(), UPLOAD_PLATFORMS),
            _upload_filter_value(self.archFilter.currentText(), UPLOAD_ARCHS),
        )

    def copySelectedArtifactId(self) -> None:
        artifact_id = self.selectedArtifactId()
        if not artifact_id:
            apply_status(self.statusLabel, "Artifacts: select an artifact first.", StatusKind.ERROR)
            return

        QApplication.clipboard().setText(artifact_id)
        apply_status(self.statusLabel, "Artifacts: artifact ID copied.", StatusKind.SUCCESS)

    def downloadSelectedArtifactToClient(self) -> None:
        artifact = self.selectedArtifact()
        artifact_id = self.selectedArtifactId()
        if artifact is None or not artifact_id:
            apply_status(self.statusLabel, "Artifacts: select an artifact first.", StatusKind.ERROR)
            return

        default_name = _text(_field(artifact, "display_name")) or Path(_text(_field(artifact, "name"))).name or artifact_id
        destination, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "Download artifact",
            default_name,
            "All files (*)",
        )
        if not destination:
            return

        try:
            response = self.operations.download_artifact(artifact_id)
        except Exception as exc:
            apply_status(self.statusLabel, f"Artifacts: {compact_message(exc, limit=120)}", StatusKind.ERROR)
            return

        if getattr(response, "status", TeamServerApi_pb2.KO) != TeamServerApi_pb2.OK:
            message = _text(getattr(response, "message", "")) or "download failed"
            apply_status(self.statusLabel, f"Artifacts: {compact_message(message, limit=120)}", StatusKind.ERROR)
            return

        try:
            Path(destination).write_bytes(bytes(getattr(response, "data", b"")))
        except OSError as exc:
            apply_status(self.statusLabel, f"Artifacts: {compact_message(exc, limit=120)}", StatusKind.ERROR)
            return

        apply_status(self.statusLabel, f"Artifacts: downloaded {Path(destination).name}.", StatusKind.SUCCESS)

    def uploadArtifactFromClient(self) -> None:
        source, _selected_filter = QFileDialog.getOpenFileName(
            self,
            "Upload artifact",
            "",
            "All files (*)",
        )
        if not source:
            return

        source_path = Path(source)
        try:
            payload = source_path.read_bytes()
        except OSError as exc:
            apply_status(self.statusLabel, f"Artifacts: {compact_message(exc, limit=120)}", StatusKind.ERROR)
            return

        platform, arch = self.selectedUploadTarget()
        try:
            response = self.operations.upload_artifact(source_path.name, payload, platform, arch)
        except Exception as exc:
            apply_status(self.statusLabel, f"Artifacts: {compact_message(exc, limit=120)}", StatusKind.ERROR)
            return

        if getattr(response, "status", TeamServerApi_pb2.KO) != TeamServerApi_pb2.OK:
            message = _text(getattr(response, "message", "")) or "upload failed"
            apply_status(self.statusLabel, f"Artifacts: {compact_message(message, limit=120)}", StatusKind.ERROR)
            return

        self.refreshArtifacts()
        message = _text(getattr(response, "message", "")) or "uploaded artifact stored"
        apply_status(self.statusLabel, f"Artifacts: {message}", StatusKind.SUCCESS)

    def deleteSelectedArtifact(self) -> None:
        artifact = self.selectedArtifact()
        artifact_id = self.selectedArtifactId()
        if not artifact_id:
            apply_status(self.statusLabel, "Artifacts: select an artifact first.", StatusKind.ERROR)
            return
        if not self.isDeletableArtifact(artifact):
            apply_status(self.statusLabel, "Artifacts: only generated, hosted, uploaded, or tool artifacts can be deleted.", StatusKind.ERROR)
            return

        name = _text(_field(artifact, "display_name")) or _text(_field(artifact, "name")) or artifact_id
        answer = QMessageBox.question(
            self,
            "Delete artifact",
            f"Delete artifact {name}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        try:
            response = self.operations.delete_artifact(artifact_id)
        except Exception as exc:
            apply_status(
                self.statusLabel,
                f"Artifacts: {compact_message(exc, limit=120)}",
                StatusKind.ERROR,
            )
            return

        if getattr(response, "status", TeamServerApi_pb2.KO) != TeamServerApi_pb2.OK:
            message = _text(getattr(response, "message", "")) or "delete failed"
            apply_status(self.statusLabel, f"Artifacts: {compact_message(message, limit=120)}", StatusKind.ERROR)
            return

        self.refreshArtifacts()
        message = _text(getattr(response, "message", "")) or "artifact deleted"
        apply_status(self.statusLabel, f"Artifacts: {message}", StatusKind.SUCCESS)

    def updateActionButtons(self) -> None:
        selected_artifact = self.selectedArtifact()
        self.copyIdButton.setEnabled(bool(selected_artifact))
        self.downloadButton.setEnabled(bool(selected_artifact))
        self.deleteButton.setEnabled(self.isDeletableArtifact(selected_artifact))
