"""Standalone ASAP2 (.a2l) analyzer and duck-typed folio.plugins v1 entry point.

Zero imports of host or sibling packages or ``textual`` at import time or during
plugin discovery, path matching, dossier preview rendering, or unsupported-path
screen launch attempts.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from rich.text import Text

from .audit import analyze_a2l
from .dossier import (
    SUPPORTED_A2L_EXTENSIONS,
    coerce_supported_a2l_path,
    is_supported_a2l_path,
    render_dossier_for_path,
)
from .export_text import export_report
from .model import A2LReport
from .render import resolve_palette

__all__ = [
    "A2LFolioPlugin",
    "A2LReport",
    "PLUGIN_API_VERSION",
    "PLUGIN_EXTENSIONS",
    "PLUGIN_ID",
    "PLUGIN_LABEL",
    "analyze_a2l",
    "create_plugin",
    "export_report",
]

PLUGIN_API_VERSION: int = 1
PLUGIN_ID: str = "a2l"
PLUGIN_LABEL: str = "A2L Analyzer"
PLUGIN_EXTENSIONS: tuple[str, ...] = SUPPORTED_A2L_EXTENSIONS


class A2LFolioPlugin:
    """Duck-typed ``folio.plugins`` v1 plugin for ASAP2 (``.a2l``) files."""

    api_version: int = PLUGIN_API_VERSION
    id: str = PLUGIN_ID
    label: str = PLUGIN_LABEL
    extensions: tuple[str, ...] = PLUGIN_EXTENSIONS

    def matches(self, path: Path) -> bool:
        """Return ``True`` iff ``path`` is a supported ``.a2l`` Path (zero FS I/O)."""
        return is_supported_a2l_path(path)

    def render_dossier(
        self,
        path: Path,
        width: int,
        pal: Mapping[str, str],
    ) -> Text | None:
        """Render compact Option-B Dossier preview for ``path``, or ``None``."""
        return render_dossier_for_path(path, width, pal)

    def open_screen(self, path: Path, pal: Mapping[str, str]) -> Any:
        """Lazily open the A2L inspector screen for a supported ``.a2l`` path."""
        canon = coerce_supported_a2l_path(path)
        if canon is None:
            return None
        try:
            from .screen import A2LInspectorScreen
        except ModuleNotFoundError as exc:
            if exc.name == f"{__name__}.screen":
                return None
            raise
        return A2LInspectorScreen(path=canon, pal=resolve_palette(pal))


def create_plugin() -> A2LFolioPlugin:
    """Factory entry point registered under ``folio.plugins``."""
    return A2LFolioPlugin()
