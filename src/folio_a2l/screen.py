"""Host-themed Textual ModalScreen and standalone App for the ASAP2 (.a2l) analyzer.

Implements the B+C Remix interactive analyzer: modal header, 2-row executive
KPI strip, collapsible ASAP2 structural tree, filterable center views with
Braille dot-matrix gauges and expanded parameter records, responsive right
Cross-Refs dock folding below 132 columns, live search bar, and non-blocking
slide-down export bar.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
import os
from pathlib import Path
import re

from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.color import Color
from textual.containers import Horizontal, Vertical
from textual.css.query import NoMatches
from textual.dom import NoScreen
from textual.screen import ModalScreen
from textual.widgets import Input, Static

from .audit import analyze_a2l
from .export_text import SUPPORTED_EXPORT_FORMATS, export_report
from .firmware import attach_firmware, parse_firmware_file
from .model import (
    A2LReport,
    DEFAULT_MAX_A2L_BYTES,
    SymbolReport,
    sanitize_text,
)
from .render import DEFAULT_PALETTE, clip_text, format_bytes, panel_rule, resolve_palette
from .widgets import (
    RIGHT_DOCK_MIN_WIDTH,
    SECTION_IDS,
    SYMBOL_FILTERS,
    TreeEntry,
    build_kpi_strip,
    build_tree_entries,
    discover_sibling_firmware,
    export_bar_hit_action,
    filter_symbols,
    header_hit_action,
    pair_bar_hit_action,
    render_asap2_tree,
    render_center_view,
    render_export_bar,
    render_modal_header,
    render_pair_bar,
    render_right_crossrefs,
    render_status_footer,
)

__all__ = [
    "A2LInspectorScreen",
    "A2LStandaloneApp",
]

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MAX_STEM_BYTES = 180
_MAX_SCREEN_BYTES = 1 << 30
_EXPORT_SUFFIXES: dict[str, str] = {
    "html": "_report.html",
    "md": "_report.md",
    "csv": "_symbols.csv",
    "json": "_report.json",
}
_EXPORT_EXT_BY_FMT: dict[str, str] = {
    "html": ".html",
    "md": ".md",
    "csv": ".csv",
    "json": ".json",
}
_KNOWN_EXPORT_EXTS: tuple[str, ...] = (".html", ".htm", ".md", ".markdown", ".csv", ".json")
_EXPORT_FMT_ORDER: tuple[str, ...] = ("html", "md", "csv", "json")
_INPUT_BLOCKED_ACTIONS = frozenset(
    {
        "dismiss_screen",
        "cursor_down",
        "cursor_up",
        "activate_item",
        "cycle_filter",
        "toggle_search",
        "toggle_export",
        "toggle_pair",
        "jump_section",
        "export_select_fmt",
        "export_cycle_fmt",
        "focus_bar_path",
        "trigger_export_write",
        "trigger_pair_apply",
        "trigger_pair_unpair",
    }
)
_EXPORT_ONLY_ACTIONS = frozenset(
    {
        "export_select_fmt",
        "export_cycle_fmt",
        "trigger_export_write",
    }
)
_PAIR_ONLY_ACTIONS = frozenset(
    {
        "trigger_pair_apply",
        "trigger_pair_unpair",
    }
)


def _safe_seq(value: object) -> tuple[object, ...]:
    """Return a read-only tuple for iterable collections, excluding strings, bytes, and mappings."""
    if value is None or isinstance(value, (str, bytes, bytearray, memoryview, Mapping)):
        return ()
    if isinstance(value, tuple):
        return value
    if not isinstance(value, Iterable):
        return ()
    try:
        return tuple(value)
    except TypeError:
        return ()


def _is_valid_finding(item: object) -> bool:
    """Return True iff ``item`` is a non-None finding-like object with severity or code."""
    return item is not None and (hasattr(item, "severity") or hasattr(item, "code"))


def _join_lines(lines: list[Text]) -> Text:
    """Join single-line Rich Text renderables without wrapping."""
    return Text("\n", no_wrap=True, overflow="crop").join(lines)


def _clean_screen_text(raw: object, *, max_len: int | None = None) -> str:
    """Sanitize display/error text and strip Unicode line/paragraph separators."""
    text = sanitize_text(raw, max_len=max_len)
    return _CTRL_RE.sub("", text)


def _resolve_textual_palette(pal: Mapping[str, str] | None) -> dict[str, str]:
    """Resolve host palette and verify every color token is valid for Textual CSS/Color."""
    resolved = resolve_palette(pal)
    for key, val in list(resolved.items()):
        try:
            Color.parse(val)
        except Exception:
            resolved[key] = DEFAULT_PALETTE[key]
    return resolved


def _safe_path_input_str(raw: object) -> str:
    """Convert a candidate path object into a sanitized input string without raising."""
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return ""
    try:
        if isinstance(raw, os.PathLike):
            fsp = os.fspath(raw)
            if isinstance(fsp, str):
                return _clean_screen_text(fsp, max_len=512).strip()
            return ""
        if isinstance(raw, str):
            return _clean_screen_text(raw, max_len=512).strip()
    except Exception:
        return ""
    return ""


def _safe_display_filename(raw_path: object, report: object) -> str:
    """Derive a sanitized display filename without ever raising on hostile inputs."""
    if isinstance(report, A2LReport) and report.filename:
        cleaned = _clean_screen_text(report.filename, max_len=256).strip()
        if cleaned:
            return cleaned
    try:
        if isinstance(raw_path, os.PathLike):
            fsp = os.fspath(raw_path)
            if isinstance(fsp, str):
                name = Path(fsp).name or fsp
                return _clean_screen_text(name, max_len=256).strip() or "(unnamed)"
            return _clean_screen_text(fsp, max_len=128).strip() or "(unnamed)"
        if isinstance(raw_path, str):
            name = Path(raw_path).name or raw_path
            return _clean_screen_text(name, max_len=256).strip() or "(unnamed)"
    except Exception:
        pass
    return "(unnamed)"


def _bounded_stem(raw_stem: str) -> str:
    """Sanitize and UTF-8-byte-cap a filename stem for safe default export paths."""
    cleaned = _clean_screen_text(raw_stem).replace("/", "_").replace("\\", "_").strip(" .")
    if not cleaned or cleaned in (".", ".."):
        return "a2l"
    out = cleaned[:_MAX_STEM_BYTES]
    while out and len(out.encode("utf-8")) > _MAX_STEM_BYTES:
        out = out[:-1]
    return out.strip(" .") or "a2l"


def _default_export_path_for(raw_path: object, report: A2LReport | None, fmt: str) -> Path:
    """Build a safe default sibling export path without depending on the CLI module."""
    norm_fmt = fmt.strip().lower() if isinstance(fmt, str) else "html"
    if norm_fmt == "markdown":
        norm_fmt = "md"
    if norm_fmt not in _EXPORT_SUFFIXES:
        norm_fmt = "html"

    candidate_str = ""
    try:
        if isinstance(raw_path, os.PathLike):
            fsp = os.fspath(raw_path)
            if isinstance(fsp, str) and fsp and not _CTRL_RE.search(fsp):
                candidate_str = fsp
        elif isinstance(raw_path, str) and raw_path and not _CTRL_RE.search(raw_path):
            candidate_str = raw_path
    except Exception:
        candidate_str = ""

    if not candidate_str and report is not None and report.path and not _CTRL_RE.search(report.path):
        candidate_str = report.path

    parent = Path.cwd()
    raw_stem = "a2l"
    if candidate_str:
        try:
            src = Path(candidate_str)
            if src.name and src.name not in (".", ".."):
                raw_stem = src.stem
            if src.parent and src.parent.exists() and src.parent.is_dir():
                parent = src.parent
        except Exception:
            pass
    elif report is not None and report.filename:
        raw_stem = Path(sanitize_text(report.filename)).stem or "a2l"

    stem = _bounded_stem(raw_stem)
    return parent / f"{stem}{_EXPORT_SUFFIXES[norm_fmt]}"


def _retarget_export_path(
    current_value: str,
    raw_path: object,
    report: A2LReport | None,
    prev_fmt: str,
    new_fmt: str,
) -> str:
    """Retarget an export path on format switch while preserving custom dir and stem."""
    norm_new = new_fmt.strip().lower() if isinstance(new_fmt, str) else "html"
    if norm_new == "markdown":
        norm_new = "md"
    if norm_new not in _EXPORT_EXT_BY_FMT:
        norm_new = "html"

    cur = current_value.strip() if isinstance(current_value, str) else ""
    if not cur or cur == str(_default_export_path_for(raw_path, report, prev_fmt)):
        return str(_default_export_path_for(raw_path, report, norm_new))

    new_ext = _EXPORT_EXT_BY_FMT[norm_new]
    sep_idx = max(cur.rfind("/"), cur.rfind("\\"))
    fname = cur[sep_idx + 1 :]
    fname_low = fname.lower()
    for ext in _KNOWN_EXPORT_EXTS:
        if len(fname) > len(ext) and fname_low.endswith(ext):
            return cur[: -len(ext)] + new_ext

    if not cur.endswith(("/", "\\", ".")):
        if fname and Path(fname).suffix == "":
            return cur + new_ext
    return cur


class _ThemedInput(Input):
    """Single-row borderless Input themed strictly from the resolved host palette."""

    def __init__(
        self,
        *,
        placeholder: str = "",
        id: str | None = None,
        pal: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(placeholder=placeholder, id=id)
        self._input_pal: dict[str, str] = resolve_palette(pal)

    def _sync_component_styles(self) -> None:
        p = self._input_pal
        comp = getattr(self, "_component_styles", None)
        if not isinstance(comp, dict):
            return
        mapping = {
            "input--placeholder": (p["dim"], p["elevated"]),
            "input--cursor": (p["ground"], p["accent"]),
            "input--selection": (p["ink"], p["selected"]),
            "input--suggestion": (p["dim"], p["elevated"]),
        }
        for cls_name, (fg, bg) in mapping.items():
            if cls_name in comp:
                st = comp[cls_name]
                st.color = fg
                st.background = bg
                st.auto_color = False
                st.text_opacity = 1.0

    def apply_host_palette(self, pal: Mapping[str, str]) -> None:
        self._input_pal = resolve_palette(pal)
        self.styles.background = self._input_pal["elevated"]
        self.styles.color = self._input_pal["ink"]
        self.styles.background_tint = Color.parse(self._input_pal["elevated"]).with_alpha(0.0)
        self._sync_component_styles()
        cache = getattr(self, "_rich_style_cache", None)
        if isinstance(cache, dict):
            cache.clear()
        self.refresh()

    def get_component_styles(self, *names: str):  # type: ignore[override]
        self._sync_component_styles()
        return super().get_component_styles(*names)

    def on_focus(self) -> None:
        if not self.is_mounted:
            return
        try:
            scr = self.screen
        except NoScreen:
            return
        if isinstance(scr, A2LInspectorScreen):
            scr._refresh_export_chrome()
            scr._refresh_pair_chrome()
            scr._refresh_footer()

    def on_blur(self) -> None:
        if not self.is_mounted:
            return
        try:
            scr = self.screen
        except NoScreen:
            return
        if isinstance(scr, A2LInspectorScreen):
            scr._refresh_export_chrome()
            scr._refresh_pair_chrome()
            scr._refresh_footer()


class _ClickableStatic(Static):
    """Static bar widget forwarding mouse clicks to a screen handler."""

    def __init__(
        self,
        *,
        id: str | None = None,
        on_click_cb: Callable[[int, int], None] | None = None,
    ) -> None:
        super().__init__(id=id)
        self._on_click_cb = on_click_cb

    def on_click(self, event: events.Click) -> None:
        if event.button != 1:
            return
        if self._on_click_cb is not None:
            self._on_click_cb(event.x, event.y)
            event.stop()


class _FocusablePane(Static):
    """Focusable pane widget that notifies its parent inspector screen on focus change."""

    can_focus = True

    def on_focus(self) -> None:
        if not self.is_mounted:
            return
        try:
            scr = self.screen
        except NoScreen:
            return
        if isinstance(scr, A2LInspectorScreen):
            scr._handle_pane_focus(self.id or "")

    def on_blur(self) -> None:
        if not self.is_mounted:
            return
        try:
            scr = self.screen
        except NoScreen:
            return
        if isinstance(scr, A2LInspectorScreen):
            scr._handle_pane_blur(self.id or "")


class A2LInspectorScreen(ModalScreen[bool]):
    """Interactive host-themed Textual ModalScreen for ASAP2 (.a2l) inspection."""

    DEFAULT_CSS = """
    A2LInspectorScreen {
        layout: vertical;
        overflow-x: hidden;
        overflow-y: hidden;
    }

    #a2l-modal {
        width: 100%;
        height: 100%;
        layout: vertical;
        overflow-x: hidden;
        overflow-y: hidden;
    }

    #a2l-header {
        width: 100%;
        height: 1;
    }

    #a2l-kpi {
        width: 100%;
        height: 2;
    }

    #a2l-export-bar {
        width: 100%;
        height: 3;
        display: none;
        layout: vertical;
    }

    #a2l-export-chrome {
        width: 100%;
        height: 2;
    }

    #a2l-export-path {
        width: 100%;
        height: 1;
        border: none;
        padding: 0 1;
    }

    #a2l-export-path:focus {
        border: none;
    }

    #a2l-pair-bar {
        width: 100%;
        height: 3;
        display: none;
        layout: vertical;
    }

    #a2l-pair-chrome {
        width: 100%;
        height: 2;
    }

    #a2l-pair-path {
        width: 100%;
        height: 1;
        border: none;
        padding: 0 1;
    }

    #a2l-pair-path:focus {
        border: none;
    }

    #a2l-search-bar {
        width: 100%;
        height: 1;
        display: none;
        layout: horizontal;
    }

    #a2l-search-input {
        width: 100%;
        height: 1;
        border: none;
        padding: 0 1;
    }

    #a2l-search-input:focus {
        border: none;
    }

    #a2l-error-banner {
        width: 100%;
        height: 1fr;
        display: none;
        padding: 1 2;
    }

    #a2l-columns {
        width: 100%;
        height: 1fr;
        layout: horizontal;
    }

    #a2l-tree {
        width: 30;
        height: 100%;
        padding: 0 1;
        overflow-x: hidden;
        overflow-y: hidden;
    }

    #a2l-center {
        width: 1fr;
        height: 100%;
        padding: 0 1;
        overflow-x: hidden;
        overflow-y: hidden;
    }

    #a2l-right {
        width: 34;
        height: 100%;
        padding: 0 1;
        overflow-x: hidden;
        overflow-y: hidden;
    }

    #a2l-footer {
        width: 100%;
        height: 1;
        dock: bottom;
    }
    """

    BINDINGS = [
        Binding("escape", "handle_escape", "Close", show=True, priority=True),
        Binding("q", "dismiss_screen", "Quit", show=True),
        Binding("tab", "switch_pane", "Pane", show=True, priority=True),
        Binding("j", "cursor_down", "Down", show=True),
        Binding("down", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=True),
        Binding("up", "cursor_up", "Up", show=False),
        Binding("enter", "activate_item", "Select", show=False),
        Binding("space", "activate_item", "Toggle", show=False),
        Binding("f", "cycle_filter", "Filter", show=True),
        Binding("/", "toggle_search", "Search", show=True),
        Binding("b", "toggle_pair", "Pair", show=True),
        Binding("B", "toggle_pair", "Pair", show=False),
        Binding("e", "toggle_export", "Export", show=True),
        Binding("E", "toggle_export", "Export", show=False),
        Binding("1", "jump_section('overview')", "Overview", show=False),
        Binding("2", "jump_section('symbols')", "Symbols", show=False),
        Binding("3", "jump_section('compu')", "Compu", show=False),
        Binding("4", "jump_section('layouts')", "Layouts", show=False),
        Binding("5", "jump_section('protocol')", "Protocol", show=False),
        Binding("6", "jump_section('audit')", "Audit", show=False),
        Binding("h,H", "export_select_fmt('html')", "HTML", show=False),
        Binding("m,M", "export_select_fmt('md')", "Markdown", show=False),
        Binding("c,C", "export_select_fmt('csv')", "CSV", show=False),
        Binding("x,X", "export_select_fmt('json')", "JSON", show=False),
        Binding("left", "export_cycle_fmt(-1)", "Prev Format", show=False),
        Binding("right", "export_cycle_fmt(1)", "Next Format", show=False),
        Binding("p,P", "focus_bar_path", "Path", show=False),
        Binding("w,W", "trigger_export_write", "Write", show=False),
        Binding("a,A", "trigger_pair_apply", "Apply", show=False),
        Binding("u,U", "trigger_pair_unpair", "Unpair", show=False),
    ]

    def __init__(
        self,
        path: object,
        pal: Mapping[str, str] | None = None,
        *,
        max_bytes: int = DEFAULT_MAX_A2L_BYTES,
        report: A2LReport | None = None,
        firmware_path: object = None,
    ) -> None:
        super().__init__()
        self._raw_path: object = path
        self._pal: dict[str, str] = _resolve_textual_palette(pal)
        self._max_bytes: object = max_bytes
        self._preloaded_report: object = report
        self._firmware_path: object = firmware_path
        self._base_report: A2LReport | None = None
        self._report: A2LReport | None = None
        self._load_error: str = ""
        self._exported_any: bool = False
        self._dismissed: bool = False
        self._filename: str = _safe_display_filename(path, report)

        self._expanded_branches: set[str] = set()
        self._tree_entries: list[TreeEntry] = []
        self._tree_idx: int = 0
        self._active_section: str = "overview"
        self._scope_kind: str = ""
        self._scope_name: str = ""
        self._sym_filter_idx: int = 0
        self._search_text: str = ""
        self._section_cursors: dict[str, int] = {sec: 0 for sec in SECTION_IDS}
        self._section_counts: dict[str, int] = {sec: 0 for sec in SECTION_IDS}
        self._active_sym: SymbolReport | None = None
        self._active_sym_index: int | None = None

        self._active_pane: str = "tree"
        self._last_nav_pane: str = "tree"
        self._export_open: bool = False
        self._pair_open: bool = False
        self._search_open: bool = False
        self._export_fmt: str = "html"
        self._export_status_msg: str = ""
        self._export_status_kind: str = "idle"
        self._pair_status_msg: str = ""
        self._pair_status_kind: str = "idle"
        self._last_header_line0: str = ""
        self._last_export_chrome_line0: str = ""
        self._last_pair_chrome_line0: str = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="a2l-modal"):
            yield _ClickableStatic(id="a2l-header", on_click_cb=self._handle_header_click)
            yield Static(id="a2l-kpi")
            with Vertical(id="a2l-export-bar"):
                yield _ClickableStatic(id="a2l-export-chrome", on_click_cb=self._handle_export_chrome_click)
                exp_inp = _ThemedInput(
                    placeholder="Output file path (Enter to write, Esc to close)",
                    id="a2l-export-path",
                    pal=self._pal,
                )
                exp_inp.can_focus = False
                yield exp_inp
            with Vertical(id="a2l-pair-bar"):
                yield _ClickableStatic(id="a2l-pair-chrome", on_click_cb=self._handle_pair_chrome_click)
                pair_inp = _ThemedInput(
                    placeholder="Firmware path (.s19/.hex/.srec/.mot) — Enter to apply, Esc to close",
                    id="a2l-pair-path",
                    pal=self._pal,
                )
                pair_inp.can_focus = False
                yield pair_inp
            with Horizontal(id="a2l-search-bar"):
                srch_inp = _ThemedInput(
                    placeholder="Filter symbols by name, description, unit, or 0x address...",
                    id="a2l-search-input",
                    pal=self._pal,
                )
                srch_inp.can_focus = False
                yield srch_inp
            yield _FocusablePane(id="a2l-error-banner")
            with Horizontal(id="a2l-columns"):
                yield _FocusablePane(id="a2l-tree")
                yield _FocusablePane(id="a2l-center")
                yield Static(id="a2l-right")
            yield Static(id="a2l-footer")

    def on_mount(self) -> None:
        self._apply_palette_styles()
        self._load_report_safely()

        export_inp = self.query_one("#a2l-export-path", Input)
        export_inp.value = str(_default_export_path_for(self._raw_path, self._report, self._export_fmt))

        pair_inp = self.query_one("#a2l-pair-path", Input)
        if self._firmware_path is not None:
            pair_inp.value = _safe_path_input_str(self._firmware_path)
        elif self._report is not None and self._report.firmware is not None:
            pair_inp.value = _safe_path_input_str(getattr(self._report.firmware, "firmware_path", ""))

        err_widget = self.query_one("#a2l-error-banner", Static)
        cols_widget = self.query_one("#a2l-columns", Horizontal)

        if self._report is not None:
            err_widget.display = False
            cols_widget.display = True
            self._tree_entries = build_tree_entries(self._report, self._expanded_branches)
            valid_syms = [
                (s_idx, s)
                for s_idx, s in enumerate(_safe_seq(getattr(self._report, "symbols", None)))
                if s is not None
            ]
            self._active_sym = valid_syms[0][1] if valid_syms else None
            self._active_sym_index = valid_syms[0][0] if valid_syms else None
            self.query_one("#a2l-tree", _FocusablePane).focus()
        else:
            cols_widget.display = False
            err_widget.display = True
            self.query_one("#a2l-right", Static).display = False
            err_widget.focus()

        if self._base_report is not None and self._firmware_path is not None:
            paired_ok = self.action_apply_firmware(self._firmware_path)
            if not paired_ok:
                try:
                    pair_bar = self.query_one("#a2l-pair-bar", Vertical)
                    self._pair_open = True
                    pair_bar.display = True
                    pair_inp.can_focus = True
                except NoMatches:
                    pass

        self._refresh_all()
        self.call_after_refresh(self._refresh_all)

    def on_resize(self, _event: events.Resize) -> None:
        self._refresh_all()
        self.call_after_refresh(self._refresh_all)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if isinstance(self.focused, Input) and action in _INPUT_BLOCKED_ACTIONS:
            return False
        if action in _EXPORT_ONLY_ACTIONS and not self._export_open:
            return False
        if action in _PAIR_ONLY_ACTIONS and not self._pair_open:
            return False
        if action == "focus_bar_path" and not (self._export_open or self._pair_open):
            return False
        return True

    def _load_report_safely(self) -> None:
        if self._preloaded_report is not None:
            if isinstance(self._preloaded_report, A2LReport):
                if self._preloaded_report.firmware is not None:
                    self._base_report = replace(self._preloaded_report, firmware=None)
                else:
                    self._base_report = self._preloaded_report
                self._report = self._preloaded_report
                self._filename = _safe_display_filename(self._raw_path, self._report)
                return
            self._base_report = None
            self._report = None
            self._load_error = (
                "Invalid preloaded A2L report object: "
                f"{sanitize_text(type(self._preloaded_report).__name__, max_len=64)}"
            )
            return

        if (
            isinstance(self._max_bytes, bool)
            or not isinstance(self._max_bytes, int)
            or self._max_bytes <= 0
            or self._max_bytes > _MAX_SCREEN_BYTES
        ):
            self._base_report = None
            self._report = None
            self._load_error = (
                f"Invalid max_bytes limit (expected 1..{_MAX_SCREEN_BYTES} bytes)"
            )
            return

        try:
            loaded = analyze_a2l(self._raw_path, max_bytes=self._max_bytes)  # type: ignore[arg-type]
            self._base_report = loaded
            self._report = loaded
            self._filename = _safe_display_filename(self._raw_path, self._report)
        except (OSError, ValueError, TypeError, OverflowError) as exc:
            self._base_report = None
            self._report = None
            self._load_error = _clean_screen_text(str(exc) or type(exc).__name__, max_len=300)

    def _apply_palette_styles(self) -> None:
        p = self._pal
        self.styles.background = p["ground"]
        self.styles.color = p["ink"]

        modal = self.query_one("#a2l-modal", Vertical)
        modal.styles.background = p["ground"]
        modal.styles.color = p["ink"]

        header = self.query_one("#a2l-header", Static)
        header.styles.background = p["elevated"]
        header.styles.color = p["ink"]

        kpi = self.query_one("#a2l-kpi", Static)
        kpi.styles.background = p["panel"]
        kpi.styles.color = p["ink"]

        exp_bar = self.query_one("#a2l-export-bar", Vertical)
        exp_bar.styles.background = p["elevated"]
        exp_bar.styles.color = p["ink"]

        exp_chrome = self.query_one("#a2l-export-chrome", Static)
        exp_chrome.styles.background = p["elevated"]
        exp_chrome.styles.color = p["ink"]

        pair_bar = self.query_one("#a2l-pair-bar", Vertical)
        pair_bar.styles.background = p["elevated"]
        pair_bar.styles.color = p["ink"]

        pair_chrome = self.query_one("#a2l-pair-chrome", Static)
        pair_chrome.styles.background = p["elevated"]
        pair_chrome.styles.color = p["ink"]

        search_bar = self.query_one("#a2l-search-bar", Horizontal)
        search_bar.styles.background = p["elevated"]
        search_bar.styles.color = p["ink"]

        err_banner = self.query_one("#a2l-error-banner", Static)
        err_banner.styles.background = p["panel"]
        err_banner.styles.color = p["alert"]

        cols = self.query_one("#a2l-columns", Horizontal)
        cols.styles.background = p["ground"]

        right_dock = self.query_one("#a2l-right", Static)
        right_dock.styles.background = p["panel"]
        right_dock.styles.color = p["ink"]
        right_dock.styles.border_left = ("solid", p["track"])

        footer = self.query_one("#a2l-footer", Static)
        footer.styles.background = p["elevated"]
        footer.styles.color = p["ink"]

        self.query_one("#a2l-export-path", _ThemedInput).apply_host_palette(p)
        self.query_one("#a2l-pair-path", _ThemedInput).apply_host_palette(p)
        self.query_one("#a2l-search-input", _ThemedInput).apply_host_palette(p)
        self._paint_pane_focus_styles()

    def _paint_pane_focus_styles(self) -> None:
        if not self.is_mounted or not getattr(self, "is_attached", True):
            return
        try:
            tree_pane = self.query_one("#a2l-tree", _FocusablePane)
            center_pane = self.query_one("#a2l-center", _FocusablePane)
        except NoMatches:
            return
        p = self._pal

        tree_focused = self.focused is tree_pane
        center_focused = self.focused is center_pane

        tree_pane.styles.background = p["elevated"] if tree_focused else p["panel"]
        tree_pane.styles.color = p["ink"]
        tree_pane.styles.border_left = ("thick", p["accent"]) if tree_focused else ("solid", p["track"])

        center_pane.styles.background = p["elevated"] if center_focused else p["panel"]
        center_pane.styles.color = p["ink"]
        center_pane.styles.border_left = ("thick", p["accent"]) if center_focused else ("solid", p["track"])

    def _handle_pane_focus(self, widget_id: str) -> None:
        if not self.is_mounted or not getattr(self, "is_attached", True):
            return
        if widget_id == "a2l-tree":
            self._active_pane = "tree"
            self._last_nav_pane = "tree"
        elif widget_id == "a2l-center":
            self._active_pane = "center"
            self._last_nav_pane = "center"
        self._paint_pane_focus_styles()
        self._refresh_all()

    def _handle_pane_blur(self, _widget_id: str) -> None:
        if not self.is_mounted or not getattr(self, "is_attached", True):
            return
        self._paint_pane_focus_styles()
        self._refresh_footer()

    def _screen_dimensions(self) -> tuple[int, int]:
        w = self.size.width
        h = self.size.height
        if w <= 0 and self.app is not None:
            w = self.app.size.width
        if h <= 0 and self.app is not None:
            h = self.app.size.height
        return (w if w > 0 else 120, h if h > 0 else 34)

    def _current_sym_filter(self) -> str:
        return SYMBOL_FILTERS[self._sym_filter_idx % len(SYMBOL_FILTERS)]

    def _focused_pane_label(self) -> str:
        foc = self.focused
        if foc is not None:
            fid = foc.id or ""
            if fid == "a2l-export-path":
                return "export"
            if fid == "a2l-pair-path":
                return "pair"
            if fid == "a2l-search-input":
                return "search"
            if fid == "a2l-tree":
                return "tree"
            if fid == "a2l-center":
                return "center"
        return self._active_pane

    def _find_symbol_index(self, sym: SymbolReport | None) -> int | None:
        if sym is None or self._report is None:
            return None
        for idx, candidate in enumerate(self._report.symbols):
            if candidate is sym:
                return idx
        return None

    def _paired_label(self) -> str:
        fw = self._report.firmware if self._report is not None else None
        if fw is None:
            return ""
        fmt = getattr(fw, "firmware_format", "")
        if isinstance(fmt, str):
            low = fmt.strip().lower()
            if low == "srec":
                return "S19"
            if low == "ihex":
                return "HEX"
        return "FW"

    def _sync_active_symbol(self) -> None:
        if self._report is None:
            self._active_sym = None
            self._active_sym_index = None
            return
        valid_symbols: list[SymbolReport] = [
            s for s in _safe_seq(getattr(self._report, "symbols", None)) if s is not None
        ]
        if self._active_section == "symbols":
            matched = filter_symbols(
                self._report,
                category=self._current_sym_filter(),
                query=self._search_text,
                scope_kind=self._scope_kind,
                scope_name=self._scope_name,
            )
            if matched:
                idx = max(0, min(len(matched) - 1, self._section_cursors["symbols"]))
                self._section_cursors["symbols"] = idx
                self._active_sym = matched[idx]
                if (
                    len(matched) == len(self._report.symbols)
                    and idx < len(self._report.symbols)
                    and self._report.symbols[idx] is self._active_sym
                ):
                    self._active_sym_index = idx
                else:
                    self._active_sym_index = self._find_symbol_index(self._active_sym)
            else:
                self._active_sym = None
                self._active_sym_index = None
            return
        if self._active_section == "audit":
            valid_findings = [
                f
                for f in _safe_seq(getattr(self._report, "findings", None))
                if _is_valid_finding(f)
            ]
            if valid_findings:
                idx = max(0, min(len(valid_findings) - 1, self._section_cursors["audit"]))
                self._section_cursors["audit"] = idx
                finding = valid_findings[idx]
                raw_sym = getattr(finding, "symbol", "")
                sym_name = raw_sym if isinstance(raw_sym, str) else ""
                if sym_name and valid_symbols:
                    raw_addr = getattr(finding, "address", None)
                    f_addr = (
                        int(raw_addr)
                        if isinstance(raw_addr, int) and not isinstance(raw_addr, bool)
                        else None
                    )
                    raw_line = getattr(finding, "line", None)
                    f_line = (
                        int(raw_line)
                        if isinstance(raw_line, int)
                        and not isinstance(raw_line, bool)
                        and raw_line > 0
                        else None
                    )

                    exact_match: SymbolReport | None = None
                    addr_match: SymbolReport | None = None
                    line_match: SymbolReport | None = None
                    name_match: SymbolReport | None = None

                    for s in valid_symbols:
                        if getattr(s, "name", None) != sym_name:
                            continue
                        if name_match is None:
                            name_match = s
                        raw_s_addr = getattr(s, "address", None)
                        s_addr = (
                            int(raw_s_addr)
                            if isinstance(raw_s_addr, int) and not isinstance(raw_s_addr, bool)
                            else None
                        )
                        raw_s_line = getattr(s, "line_start", None)
                        s_line = (
                            int(raw_s_line)
                            if isinstance(raw_s_line, int)
                            and not isinstance(raw_s_line, bool)
                            and raw_s_line > 0
                            else None
                        )
                        if (f_addr is not None or f_line is not None) and exact_match is None:
                            if (f_addr is None or s_addr == f_addr) and (
                                f_line is None or s_line == f_line
                            ):
                                exact_match = s
                                break
                        if f_addr is not None and s_addr == f_addr and addr_match is None:
                            addr_match = s
                        if f_line is not None and s_line == f_line and line_match is None:
                            line_match = s

                    found = exact_match or addr_match or line_match or name_match
                    if found is not None:
                        self._active_sym = found
                        self._active_sym_index = self._find_symbol_index(found)
                        return
        if self._active_sym is None and valid_symbols:
            self._active_sym = valid_symbols[0]
            self._active_sym_index = self._find_symbol_index(self._active_sym)
        elif self._active_sym is not None:
            found_idx = self._find_symbol_index(self._active_sym)
            if found_idx is not None:
                self._active_sym_index = found_idx

    def _apply_tree_selection(self) -> None:
        if not self._tree_entries:
            return
        self._tree_idx = max(0, min(len(self._tree_entries) - 1, self._tree_idx))
        entry = self._tree_entries[self._tree_idx]
        changed_scope = (entry.scope_kind != self._scope_kind) or (entry.scope_name != self._scope_name)
        self._active_section = entry.section
        self._scope_kind = entry.scope_kind
        self._scope_name = entry.scope_name
        if entry.section == "symbols" and changed_scope:
            self._section_cursors["symbols"] = 0
        self._sync_active_symbol()

    def _refresh_export_chrome(self) -> None:
        if not self.is_mounted or not getattr(self, "is_attached", True):
            return
        w, _ = self._screen_dimensions()
        try:
            exp_inp = self.query_one("#a2l-export-path", Input)
            exp_chrome = self.query_one("#a2l-export-chrome", Static)
        except NoMatches:
            return
        target_str = exp_inp.value or str(_default_export_path_for(self._raw_path, self._report, self._export_fmt))
        path_editing = self.focused is exp_inp
        chrome_lines = render_export_bar(
            self._export_fmt,
            target_str,
            self._export_status_msg,
            self._export_status_kind,
            w,
            self._pal,
            path_editing=path_editing,
        )
        self._last_export_chrome_line0 = chrome_lines[0].plain if chrome_lines else ""
        exp_chrome.update(_join_lines(chrome_lines))

    def _refresh_pair_chrome(self) -> None:
        if self._dismissed or not self.is_mounted or not getattr(self, "is_attached", True):
            return
        w, _ = self._screen_dimensions()
        try:
            pair_inp = self.query_one("#a2l-pair-path", Input)
            pair_chrome = self.query_one("#a2l-pair-chrome", Static)
        except NoMatches:
            return
        target_str = pair_inp.value
        paired_summary = self._report.firmware if self._report is not None else None
        path_editing = self.focused is pair_inp
        chrome_lines = render_pair_bar(
            target_str,
            paired_summary,
            self._pair_status_msg,
            self._pair_status_kind,
            w,
            self._pal,
            path_editing=path_editing,
        )
        self._last_pair_chrome_line0 = chrome_lines[0].plain if chrome_lines else ""
        pair_chrome.update(_join_lines(chrome_lines))

    def _is_interactive(self) -> bool:
        return (
            not self._dismissed
            and self.is_mounted
            and getattr(self, "is_attached", True)
            and getattr(self, "is_current", True)
        )

    def _safe_dismiss(self) -> None:
        if self._dismissed or not getattr(self, "is_current", True):
            return
        self._dismissed = True
        self.dismiss(self._exported_any)

    def _handle_header_click(self, col_x: int, row_y: int) -> None:
        if row_y != 0 or not self._is_interactive():
            return
        line0 = getattr(self, "_last_header_line0", "")
        action = header_hit_action(line0, col_x)
        if action == "pair":
            self._set_pair_open(not self._pair_open)
        elif action == "export":
            self._set_export_open(not self._export_open)
        elif action == "close":
            self.action_handle_escape()

    def _handle_export_chrome_click(self, col_x: int, row_y: int) -> None:
        if row_y != 0 or not self._export_open or not self._is_interactive():
            return
        line0 = getattr(self, "_last_export_chrome_line0", "")
        hit = export_bar_hit_action(line0, col_x)
        if hit is None:
            return
        kind, arg = hit
        if kind == "fmt":
            self._select_export_fmt(arg)
        elif kind == "write":
            self.action_run_export()
        elif kind == "path":
            try:
                self.query_one("#a2l-export-path", Input).focus()
            except NoMatches:
                return
            self._refresh_export_chrome()
            self._refresh_footer()
        elif kind == "close":
            self._set_export_open(False)

    def _handle_pair_chrome_click(self, col_x: int, row_y: int) -> None:
        if row_y != 0 or not self._pair_open or not self._is_interactive():
            return
        line0 = getattr(self, "_last_pair_chrome_line0", "")
        hit = pair_bar_hit_action(line0, col_x)
        if hit is None:
            return
        kind, _arg = hit
        if kind == "apply":
            self.action_apply_firmware()
        elif kind == "path":
            try:
                self.query_one("#a2l-pair-path", Input).focus()
            except NoMatches:
                return
            self._refresh_pair_chrome()
            self._refresh_footer()
        elif kind == "unpair":
            self.action_unpair_firmware()
        elif kind == "close":
            self._set_pair_open(False)

    def _set_export_open(self, open_flag: bool) -> None:
        if self._dismissed or not self.is_mounted or not getattr(self, "is_attached", True):
            return
        try:
            exp_bar = self.query_one("#a2l-export-bar", Vertical)
            exp_inp = self.query_one("#a2l-export-path", Input)
        except NoMatches:
            return
        want_open = bool(open_flag)
        should_restore_focus = False
        if want_open and self._pair_open:
            try:
                pair_bar = self.query_one("#a2l-pair-bar", Vertical)
                pair_inp = self.query_one("#a2l-pair-path", Input)
                if self.focused is pair_inp:
                    should_restore_focus = True
                self._pair_open = False
                pair_bar.display = False
                pair_inp.can_focus = False
            except NoMatches:
                self._pair_open = False

        was_export_focused = self.focused is exp_inp
        self._export_open = want_open
        exp_bar.display = self._export_open
        exp_inp.can_focus = self._export_open
        if (not self._export_open and was_export_focused) or should_restore_focus:
            self._restore_nav_focus()
        self._refresh_all()
        self.call_after_refresh(self._refresh_all)

    def _set_pair_open(self, open_flag: bool) -> None:
        if self._dismissed or not self.is_mounted or not getattr(self, "is_attached", True):
            return
        try:
            pair_bar = self.query_one("#a2l-pair-bar", Vertical)
            pair_inp = self.query_one("#a2l-pair-path", Input)
        except NoMatches:
            return
        want_open = bool(open_flag)
        should_restore_focus = False
        if want_open and self._export_open:
            try:
                exp_bar = self.query_one("#a2l-export-bar", Vertical)
                exp_inp = self.query_one("#a2l-export-path", Input)
                if self.focused is exp_inp:
                    should_restore_focus = True
                self._export_open = False
                exp_bar.display = False
                exp_inp.can_focus = False
            except NoMatches:
                self._export_open = False

        was_pair_focused = self.focused is pair_inp
        self._pair_open = want_open
        if self._pair_open and not pair_inp.value.strip():
            candidate = discover_sibling_firmware(self._raw_path)
            if candidate is not None:
                pair_inp.value = str(candidate)
        pair_bar.display = self._pair_open
        pair_inp.can_focus = self._pair_open
        if (not self._pair_open and was_pair_focused) or should_restore_focus:
            self._restore_nav_focus()
        self._refresh_all()
        self.call_after_refresh(self._refresh_all)

    def _select_export_fmt(self, fmt: str) -> None:
        norm = fmt.strip().lower()
        if norm == "markdown":
            norm = "md"
        if norm not in SUPPORTED_EXPORT_FORMATS:
            return
        prev_fmt = self._export_fmt
        self._export_fmt = norm
        self._export_status_kind = "idle"
        self._export_status_msg = ""
        if self.is_mounted and getattr(self, "is_attached", True):
            try:
                exp_inp = self.query_one("#a2l-export-path", Input)
            except NoMatches:
                return
            exp_inp.value = _retarget_export_path(
                exp_inp.value,
                self._raw_path,
                self._report,
                prev_fmt,
                norm,
            )
        self._refresh_export_chrome()

    def _refresh_footer(self) -> None:
        if self._dismissed or not self.is_mounted or not getattr(self, "is_attached", True):
            return
        w, _ = self._screen_dimensions()
        footer = render_status_footer(
            self._active_section,
            self._focused_pane_label(),
            self._current_sym_filter(),
            self._search_text,
            self._export_open,
            w,
            self._pal,
            pair_open=self._pair_open,
            paired_label=self._paired_label(),
        )
        try:
            self.query_one("#a2l-footer", Static).update(footer)
        except NoMatches:
            return

    def _refresh_all(self) -> None:
        if self._dismissed or not self.is_mounted or not getattr(self, "is_attached", True):
            return
        w, h = self._screen_dimensions()
        p = self._pal

        # Header
        is_paired = self._report is not None and self._report.firmware is not None
        header_text = render_modal_header(
            self._report,
            self._filename,
            w,
            p,
            export_open=self._export_open,
            pair_open=self._pair_open,
            paired=is_paired,
        )
        self._last_header_line0 = header_text.plain
        try:
            self.query_one("#a2l-header", Static).update(header_text)
        except NoMatches:
            return

        # Slide-down bar chrome
        self._refresh_export_chrome()
        self._refresh_pair_chrome()

        if self._report is None:
            banner_w = max(20, w - 4)
            kpi_err1 = Text(
                clip_text(f" LOAD FAILED · {self._filename}", w),
                style=f"bold {p['alert']} on {p['panel']}",
                no_wrap=True,
                overflow="crop",
            )
            kpi_err2 = Text(
                clip_text(" Press [Esc] or [q] to close analyzer.", w),
                style=f"{p['dim']} on {p['panel']}",
                no_wrap=True,
                overflow="crop",
            )
            try:
                self.query_one("#a2l-kpi", Static).update(_join_lines([kpi_err1, kpi_err2]))
            except NoMatches:
                return

            err_lines = [
                panel_rule("A2L LOAD ERROR", banner_w, p, right="FAULT ISOLATED"),
                Text("", style=p["ink"], no_wrap=True, overflow="crop"),
                Text(
                    clip_text(f"  File: {self._filename}", banner_w),
                    style=f"bold {p['ink']}",
                    no_wrap=True,
                    overflow="crop",
                ),
                Text(
                    clip_text(
                        f"  Error: {self._load_error or 'Unable to analyze A2L file.'}",
                        banner_w,
                    ),
                    style=f"bold {p['alert']}",
                    no_wrap=True,
                    overflow="crop",
                ),
                Text("", style=p["ink"], no_wrap=True, overflow="crop"),
                Text(
                    clip_text("  Press [Esc] or [q] to dismiss safely.", banner_w),
                    style=p["dim"],
                    no_wrap=True,
                    overflow="crop",
                ),
            ]
            try:
                self.query_one("#a2l-error-banner", Static).update(_join_lines(err_lines))
                self.query_one("#a2l-right", Static).display = False
            except NoMatches:
                return
            self._refresh_footer()
            return

        # 2-row KPI strip
        kpi_rows = build_kpi_strip(self._report, w, p)
        try:
            self.query_one("#a2l-kpi", Static).update(_join_lines(kpi_rows))
            right_dock = self.query_one("#a2l-right", Static)
            tree_pane = self.query_one("#a2l-tree", _FocusablePane)
            center_pane = self.query_one("#a2l-center", _FocusablePane)
        except NoMatches:
            return

        # Responsive right cross-reference dock (< 132 cols hides dock cleanly)
        show_right = w >= RIGHT_DOCK_MIN_WIDTH
        right_dock.display = show_right

        # Measure live pane geometry (with safe first-frame fallback)
        chrome_rows = (
            4
            + (3 if self._export_open else 0)
            + (3 if self._pair_open else 0)
            + (1 if self._search_open else 0)
        )
        fallback_h = max(8, h - chrome_rows)

        tree_w = tree_pane.content_size.width if tree_pane.content_size.width >= 20 else 27
        tree_h = tree_pane.content_size.height if tree_pane.content_size.height >= 1 else fallback_h

        right_outer = 34 if show_right else 0
        fallback_center_w = max(20, w - 30 - right_outer - 3)
        center_w = center_pane.content_size.width if center_pane.content_size.width >= 20 else fallback_center_w
        center_h = center_pane.content_size.height if center_pane.content_size.height >= 1 else fallback_h

        right_w = right_dock.content_size.width if right_dock.content_size.width >= 20 else 31

        # Paint focus delta + content
        if not self._tree_entries:
            self._tree_entries = build_tree_entries(self._report, self._expanded_branches)
        self._paint_pane_focus_styles()
        self._sync_active_symbol()

        tree_focused = self.focused is tree_pane
        center_focused = self.focused is center_pane

        tree_lines = render_asap2_tree(
            self._tree_entries,
            self._tree_idx,
            tree_w,
            tree_h,
            p,
            focused=tree_focused,
        )
        tree_pane.update(_join_lines(tree_lines))

        cur_idx = self._section_cursors.get(self._active_section, 0)
        center_lines, item_count = render_center_view(
            self._report,
            self._active_section,
            center_w,
            center_h,
            p,
            sym_filter=self._current_sym_filter(),
            search_query=self._search_text,
            scope_kind=self._scope_kind,
            scope_name=self._scope_name,
            cursor_idx=cur_idx,
            active_sym=self._active_sym if self._active_section != "symbols" else None,
            focused=center_focused,
            active_sym_index=self._active_sym_index,
        )
        self._section_counts[self._active_section] = item_count
        if item_count > 0:
            self._section_cursors[self._active_section] = max(0, min(item_count - 1, cur_idx))
        else:
            self._section_cursors[self._active_section] = 0
        center_pane.update(_join_lines(center_lines))

        if show_right:
            right_lines = render_right_crossrefs(
                self._report,
                self._active_sym,
                right_w,
                p,
                active_sym_index=self._active_sym_index,
            )
            right_dock.update(_join_lines(right_lines))

        self._refresh_footer()

    def _restore_nav_focus(self) -> None:
        if self._dismissed or not self.is_mounted or not getattr(self, "is_attached", True):
            return
        try:
            if self._report is None:
                self.query_one("#a2l-error-banner", _FocusablePane).focus()
                return
            target_id = "#a2l-center" if self._last_nav_pane == "center" else "#a2l-tree"
            self.query_one(target_id, _FocusablePane).focus()
        except NoMatches:
            return

    def action_handle_escape(self) -> None:
        if not self._is_interactive():
            return
        if self._search_open:
            self._search_open = False
            try:
                self.query_one("#a2l-search-input", Input).can_focus = False
                self.query_one("#a2l-search-bar", Horizontal).display = False
                if self._report is not None:
                    self.query_one("#a2l-center", _FocusablePane).focus()
                else:
                    self.query_one("#a2l-error-banner", _FocusablePane).focus()
            except NoMatches:
                pass
            self._refresh_all()
            self.call_after_refresh(self._refresh_all)
            return
        if self._pair_open:
            self._set_pair_open(False)
            return
        if self._export_open:
            self._set_export_open(False)
            return
        self._safe_dismiss()

    def action_dismiss_screen(self) -> None:
        if isinstance(self.focused, Input) or not self._is_interactive():
            return
        self._safe_dismiss()

    def action_switch_pane(self) -> None:
        if self._report is None:
            return
        tree_pane = self.query_one("#a2l-tree", _FocusablePane)
        center_pane = self.query_one("#a2l-center", _FocusablePane)
        if isinstance(self.focused, Input):
            center_pane.focus()
            return
        if self.focused is tree_pane:
            center_pane.focus()
        else:
            tree_pane.focus()

    def action_cursor_down(self) -> None:
        if isinstance(self.focused, Input) or self._report is None:
            return
        if self.focused is self.query_one("#a2l-tree", _FocusablePane) or self._active_pane == "tree":
            if self._tree_entries:
                self._tree_idx = min(len(self._tree_entries) - 1, self._tree_idx + 1)
                self._apply_tree_selection()
        else:
            cnt = self._section_counts.get(self._active_section, 0)
            if cnt > 0:
                cur = self._section_cursors.get(self._active_section, 0)
                self._section_cursors[self._active_section] = min(cnt - 1, cur + 1)
                self._sync_active_symbol()
        self._refresh_all()

    def action_cursor_up(self) -> None:
        if isinstance(self.focused, Input) or self._report is None:
            return
        if self.focused is self.query_one("#a2l-tree", _FocusablePane) or self._active_pane == "tree":
            if self._tree_entries:
                self._tree_idx = max(0, self._tree_idx - 1)
                self._apply_tree_selection()
        else:
            cur = self._section_cursors.get(self._active_section, 0)
            self._section_cursors[self._active_section] = max(0, cur - 1)
            self._sync_active_symbol()
        self._refresh_all()

    def action_activate_item(self) -> None:
        if isinstance(self.focused, Input) or self._report is None:
            return
        tree_pane = self.query_one("#a2l-tree", _FocusablePane)
        center_pane = self.query_one("#a2l-center", _FocusablePane)
        if self.focused is tree_pane or self._active_pane == "tree":
            if not self._tree_entries:
                return
            entry = self._tree_entries[max(0, min(len(self._tree_entries) - 1, self._tree_idx))]
            if entry.expandable:
                if entry.key in self._expanded_branches:
                    self._expanded_branches.remove(entry.key)
                else:
                    self._expanded_branches.add(entry.key)
                self._tree_entries = build_tree_entries(self._report, self._expanded_branches)
                for idx, item in enumerate(self._tree_entries):
                    if item.key == entry.key:
                        self._tree_idx = idx
                        break
                self._refresh_all()
            else:
                self._apply_tree_selection()
                center_pane.focus()
                self._refresh_all()
            return

        # Center pane activation: drill down from overview segment to scoped symbols
        if self._active_section == "overview":
            valid_segs = [
                s for s in _safe_seq(getattr(self._report, "segments", None)) if s is not None
            ]
            if valid_segs:
                seg_idx = max(0, min(len(valid_segs) - 1, self._section_cursors["overview"]))
                seg = valid_segs[seg_idx]
                raw_name = getattr(seg, "name", "")
                self._active_section = "symbols"
                self._scope_kind = "segment"
                self._scope_name = raw_name if isinstance(raw_name, str) else _clean_screen_text(raw_name)
                self._section_cursors["symbols"] = 0
                self._sync_active_symbol()
                self._refresh_all()

    def action_cycle_filter(self) -> None:
        if isinstance(self.focused, Input) or self._report is None:
            return
        self._sym_filter_idx = (self._sym_filter_idx + 1) % len(SYMBOL_FILTERS)
        self._active_section = "symbols"
        self._section_cursors["symbols"] = 0
        self._sync_active_symbol()
        self._refresh_all()

    def action_toggle_search(self) -> None:
        if isinstance(self.focused, Input) or self._report is None:
            return
        self._search_open = not self._search_open
        search_bar = self.query_one("#a2l-search-bar", Horizontal)
        search_inp = self.query_one("#a2l-search-input", Input)
        search_bar.display = self._search_open
        search_inp.can_focus = self._search_open
        if self._search_open:
            self._active_section = "symbols"
            search_inp.focus()
        else:
            self._restore_nav_focus()
        self._refresh_all()
        self.call_after_refresh(self._refresh_all)

    def action_toggle_export(self) -> None:
        if isinstance(self.focused, Input) or not self._is_interactive():
            return
        self._set_export_open(not self._export_open)

    def action_toggle_pair(self) -> None:
        if isinstance(self.focused, Input) or not self._is_interactive():
            return
        self._set_pair_open(not self._pair_open)

    def action_jump_section(self, section: str) -> None:
        if isinstance(self.focused, Input) or self._report is None:
            return
        if section not in SECTION_IDS:
            return
        self._active_section = section
        self._scope_kind = ""
        self._scope_name = ""
        target_key = f"sec:{section}"
        for idx, entry in enumerate(self._tree_entries):
            if entry.key == target_key:
                self._tree_idx = idx
                break
        self._sync_active_symbol()
        self._refresh_all()

    def action_export_select_fmt(self, fmt: str) -> None:
        if isinstance(self.focused, Input) or not self._export_open:
            return
        self._select_export_fmt(fmt)

    def action_export_cycle_fmt(self, delta: int) -> None:
        if isinstance(self.focused, Input) or not self._export_open:
            return
        try:
            cur_idx = _EXPORT_FMT_ORDER.index(self._export_fmt)
        except ValueError:
            cur_idx = 0
        next_fmt = _EXPORT_FMT_ORDER[(cur_idx + delta) % len(_EXPORT_FMT_ORDER)]
        self._select_export_fmt(next_fmt)

    def action_focus_bar_path(self) -> None:
        if isinstance(self.focused, Input) or not self._is_interactive():
            return
        if self._pair_open:
            try:
                self.query_one("#a2l-pair-path", Input).focus()
            except NoMatches:
                return
            self._refresh_pair_chrome()
            self._refresh_footer()
        elif self._export_open:
            try:
                self.query_one("#a2l-export-path", Input).focus()
            except NoMatches:
                return
            self._refresh_export_chrome()
            self._refresh_footer()

    def action_trigger_export_write(self) -> None:
        if isinstance(self.focused, Input) or not self._export_open:
            return
        self.action_run_export()

    def action_trigger_pair_apply(self) -> None:
        if isinstance(self.focused, Input) or not self._pair_open or not self._is_interactive():
            return
        self.action_apply_firmware()

    def action_trigger_pair_unpair(self) -> None:
        if isinstance(self.focused, Input) or not self._pair_open or not self._is_interactive():
            return
        self.action_unpair_firmware()

    def action_apply_firmware(self, fw_path: object | None = None) -> bool:
        """Parse and pair a firmware dump against the loaded A2L report safely."""
        if self._base_report is None:
            self._pair_status_kind = "error"
            self._pair_status_msg = "Cannot pair: no A2L report loaded"
            self._refresh_pair_chrome()
            return False

        target: object
        if fw_path is not None:
            target = fw_path
        elif self.is_mounted:
            try:
                target = self.query_one("#a2l-pair-path", Input).value.strip()
            except NoMatches:
                target = ""
        else:
            target = ""

        try:
            fw_img = parse_firmware_file(target, max_bytes=self._max_bytes)  # type: ignore[arg-type]
            paired_report = attach_firmware(self._base_report, fw_img)
        except (OSError, ValueError, TypeError, OverflowError) as exc:
            self._pair_status_kind = "error"
            self._pair_status_msg = _clean_screen_text(str(exc) or type(exc).__name__, max_len=160)
            self._refresh_pair_chrome()
            return False

        self._report = paired_report
        fw = paired_report.firmware
        fmt_raw = getattr(fw, "firmware_format", "")
        fmt_lbl = "S19" if fmt_raw == "srec" else ("HEX" if fmt_raw == "ihex" else "FW")
        mapped = int(getattr(fw, "mapped_symbols", 0) or 0)
        partial = int(getattr(fw, "partial_symbols", 0) or 0)
        missing = int(getattr(fw, "missing_symbols", 0) or 0)
        addr = mapped + partial + missing
        fname = _clean_screen_text(getattr(fw, "firmware_filename", ""), max_len=64) or "firmware"
        self._pair_status_kind = "ok"
        self._pair_status_msg = f"Paired {fmt_lbl} ({mapped}/{addr} mapped) -> {fname}"
        self._refresh_all()
        return True

    def action_unpair_firmware(self) -> bool:
        """Detach any paired firmware image without mutating preloaded reports."""
        if self._base_report is None:
            return False
        if self._report is None or self._report.firmware is None:
            self._pair_status_kind = "idle"
            self._pair_status_msg = ""
            self._refresh_pair_chrome()
            return False
        self._report = self._base_report
        self._pair_status_kind = "ok"
        self._pair_status_msg = "Unpaired firmware image"
        self._refresh_all()
        return True

    def action_run_export(
        self,
        fmt: str | None = None,
        out_path: Path | None = None,
    ) -> bool:
        """Atomically export the loaded report and update sanitized inline status."""
        if self._report is None:
            self._export_status_kind = "error"
            self._export_status_msg = "Cannot export: no A2L report loaded"
            self._refresh_export_chrome()
            return False

        raw_fmt = self._export_fmt if fmt is None else fmt
        if not isinstance(raw_fmt, str):
            self._export_status_kind = "error"
            self._export_status_msg = "Unsupported export format"
            self._refresh_export_chrome()
            return False

        chosen_fmt = raw_fmt.strip().lower()
        if chosen_fmt == "markdown":
            chosen_fmt = "md"
        if chosen_fmt not in SUPPORTED_EXPORT_FORMATS:
            self._export_status_kind = "error"
            self._export_status_msg = f"Unsupported format: {sanitize_text(raw_fmt, max_len=32)}"
            self._refresh_export_chrome()
            return False

        target: object
        if out_path is not None:
            target = out_path
        elif self.is_mounted:
            inp_val = self.query_one("#a2l-export-path", Input).value.strip()
            target = inp_val if inp_val else _default_export_path_for(self._raw_path, self._report, chosen_fmt)
        else:
            target = _default_export_path_for(self._raw_path, self._report, chosen_fmt)

        try:
            written_path, byte_count = export_report(self._report, chosen_fmt, target)
        except (OSError, ValueError) as exc:
            self._export_status_kind = "error"
            self._export_status_msg = sanitize_text(str(exc) or type(exc).__name__, max_len=160)
            self._refresh_export_chrome()
            return False

        self._exported_any = True
        self._export_fmt = chosen_fmt
        self._export_status_kind = "ok"
        self._export_status_msg = (
            f"Exported {chosen_fmt.upper()} ({format_bytes(byte_count)}) -> "
            f"{sanitize_text(written_path.name, max_len=64)}"
        )
        self._refresh_export_chrome()
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "a2l-search-input":
            self._search_text = event.value
            self._section_cursors["symbols"] = 0
            self._sync_active_symbol()
            self._refresh_all()
        elif event.input.id == "a2l-export-path":
            self._refresh_export_chrome()
        elif event.input.id == "a2l-pair-path":
            self._refresh_pair_chrome()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "a2l-export-path":
            self.action_run_export()
        elif event.input.id == "a2l-pair-path":
            self.action_apply_firmware()
        elif event.input.id == "a2l-search-input":
            if self._report is not None:
                try:
                    self.query_one("#a2l-center", _FocusablePane).focus()
                except NoMatches:
                    pass
            self._refresh_all()


class A2LStandaloneApp(App[None]):
    """Lightweight standalone Textual host for launching ``A2LInspectorScreen``."""

    DEFAULT_CSS = """
    Screen {
        layout: vertical;
        overflow-x: hidden;
        overflow-y: hidden;
    }
    """

    def __init__(
        self,
        path: object,
        pal: Mapping[str, str] | None = None,
        *,
        max_bytes: int = DEFAULT_MAX_A2L_BYTES,
        report: A2LReport | None = None,
        firmware_path: object = None,
    ) -> None:
        super().__init__()
        self._raw_path: object = path
        self._pal: dict[str, str] = _resolve_textual_palette(pal)
        self._max_bytes: int = max_bytes
        self._preloaded_report: A2LReport | None = report
        self._firmware_path: object = firmware_path
        self.last_dismiss_result: bool | None = None

    def on_mount(self) -> None:
        self.screen.styles.background = self._pal["ground"]
        self.screen.styles.color = self._pal["ink"]
        inspector = A2LInspectorScreen(
            path=self._raw_path,
            pal=self._pal,
            max_bytes=self._max_bytes,
            report=self._preloaded_report,
            firmware_path=self._firmware_path,
        )
        self.push_screen(inspector, callback=self._on_inspector_dismissed)

    def _on_inspector_dismissed(self, result: bool | None) -> None:
        self.last_dismiss_result = bool(result)
        self.exit()
