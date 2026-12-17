"""Blind black-box tests for folio-a2l v1.1 inc-1 (export-audit).

Covers R-UI-006, R-UI-009, and R-UI-010 strictly against 01-requirements.md,
interfaces.md, and graph.md without relying on internal implementation details.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
import csv
import io
import json
from pathlib import Path
import re

import pytest
from rich.cells import cell_len
from rich.text import Text
from textual.app import App
from textual.pilot import Pilot
from textual.widget import Widget
from textual.widgets import Input

from folio_a2l.render import DEFAULT_PALETTE, MAX_RENDER_WIDTH, MIN_DOSSIER_WIDTH
from folio_a2l.screen import A2LInspectorScreen
from folio_a2l.widgets import render_export_bar

_WIDE_GLYPH_CULPRITS = ("☑", "✖", "✔", "⚠", "⏸")
_HARDCODED_BW_RE = re.compile(r"\b(?:white|black)\b", re.IGNORECASE)
_FORBIDDEN_CTRL_CHARS = ("\x1b", "\r", "\n", "\u2028", "\u2029")

_SAMPLE_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT ECU_AUDIT "Export audit project"
  /begin HEADER "Audit Header"
    VERSION "1.0"
  /end HEADER
  /begin MODULE MAIN_ECU "Primary ECU module"
    /begin MOD_PAR "Module parameters"
      /begin MEMORY_SEGMENT CODE_FLASH "Code flash"
        CODE FLASH INTERN 0x08000000 0x00010000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT CAL_FLASH "Calibration flash"
        DATA FLASH INTERN 0x08010000 0x00008000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT __UWORD_S
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_IDENT "Identity conversion"
      IDENTICAL "%6.2" "rpm"
    /end COMPU_METHOD
    /begin MEASUREMENT EngineSpeed "Engine speed"
      UWORD CM_IDENT 0 0 0 8000
      ECU_ADDRESS 0x08010000
    /end MEASUREMENT
    /begin MEASUREMENT CoolantTemp "Coolant temperature"
      SWORD CM_IDENT 0 0 -40 150
      ECU_ADDRESS 0x08010004
    /end MEASUREMENT
    /begin MEASUREMENT ThrottlePos "Throttle position"
      UBYTE CM_IDENT 0 0 0 100
      ECU_ADDRESS 0x08010008
    /end MEASUREMENT
    /begin CHARACTERISTIC IdleTarget "Idle target RPM"
      VALUE 0x08010010 __UWORD_S 0 CM_IDENT 500 1500
    /end CHARACTERISTIC
    /begin CHARACTERISTIC BoostLimit "Boost pressure limit"
      VALUE 0x08010014 __UWORD_S 0 CM_IDENT 0 300
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""


def _write_sample_a2l(tmp_path: Path, filename: str = "sample_ecu.a2l") -> Path:
    """Create a self-contained valid ASAP2 file in an isolated temp directory."""
    a2l_path = tmp_path / filename
    a2l_path.write_text(_SAMPLE_A2L_TEXT, encoding="utf-8")
    return a2l_path


class _InspectorHostApp(App[None]):
    """Minimal Textual host app that pushes A2LInspectorScreen and captures dismiss."""

    def __init__(
        self,
        a2l_path: Path,
        *,
        pal: Mapping[str, str] | None = None,
        max_bytes: int = 67_108_864,
        report: object = None,
    ) -> None:
        super().__init__()
        self._a2l_path = a2l_path
        self._pal = pal
        self._max_bytes = max_bytes
        self._report = report
        self.dismiss_results: list[object] = []
        self.inspector: A2LInspectorScreen | None = None

    def on_mount(self) -> None:
        self.inspector = A2LInspectorScreen(
            self._a2l_path,
            pal=self._pal,
            max_bytes=self._max_bytes,
            report=self._report,  # type: ignore[arg-type]
        )
        self.push_screen(self.inspector, callback=self.dismiss_results.append)


async def _settle(pilot: Pilot[None]) -> None:
    """Wait for pending Textual events, layout, and background workers."""
    await pilot.pause()
    try:
        await pilot.app.workers.wait_for_complete()
    except Exception:
        pass
    await pilot.pause()


def _export_bar_visible(screen: A2LInspectorScreen) -> bool:
    """Return True iff both export chrome and path input are displayed with non-zero height."""
    chrome = screen.query_one("#a2l-export-chrome")
    path_inp = screen.query_one("#a2l-export-path", Input)
    chrome_ok = all(anc.display for anc in chrome.ancestors_with_self) and chrome.region.height > 0
    path_ok = all(anc.display for anc in path_inp.ancestors_with_self) and path_inp.region.height > 0
    return chrome_ok and path_ok


def _widget_line_text(widget: Widget, row: int = 0) -> str:
    """Return the exact painted plain text of one rendered row of a widget."""
    return widget.render_line(row).text


async def _click_token(
    pilot: Pilot[None],
    widget: Widget,
    token: str,
    *,
    row: int = 0,
    use_rfind: bool = False,
    button: int = 1,
    inner_offset: int = 2,
) -> None:
    """Click a visible token inside a rendered widget row using dynamic cell_len offsets."""
    line_plain = _widget_line_text(widget, row)
    idx = line_plain.rfind(token) if use_rfind else line_plain.find(token)
    assert idx != -1, f"Token {token!r} not found in row {row}: {line_plain!r}"
    col_x = cell_len(line_plain[:idx]) + min(inner_offset, max(0, cell_len(token) - 1))
    dx = widget.content_region.x - widget.region.x
    dy = widget.content_region.y - widget.region.y
    await pilot.click(widget, offset=(dx + col_x, dy + row), button=button)
    await _settle(pilot)


def _screen_nav_snapshot(screen: A2LInspectorScreen) -> list[tuple[str, tuple[str, ...]]]:
    """Capture rendered text of non-export, non-header widgets to verify selection preservation."""
    chrome = screen.query_one("#a2l-export-chrome")
    path_inp = screen.query_one("#a2l-export-path")
    header = screen.query_one("#a2l-header")
    excluded = {chrome, path_inp, header}
    if chrome.parent is not None and chrome.parent is path_inp.parent:
        excluded.add(chrome.parent)
    snapshot: list[tuple[str, tuple[str, ...]]] = []
    for widget in screen.query("*"):
        if any(anc in excluded for anc in widget.ancestors_with_self):
            continue
        if not all(anc.display for anc in widget.ancestors_with_self):
            continue
        height = widget.content_region.height
        if height <= 0:
            continue
        rows = tuple(widget.render_line(r).text for r in range(min(height, 25)))
        if any(r.strip() for r in rows):
            snapshot.append((widget.id or widget.__class__.__name__, rows))
    return snapshot


def _assert_no_hardcoded_bw_or_wide_glyphs(lines: list[Text]) -> None:
    """Assert zero hardcoded black/white colors and zero Windows Terminal wide-glyph culprits."""
    for line in lines:
        for ch in _WIDE_GLYPH_CULPRITS:
            assert ch not in line.plain, f"Wide-glyph culprit {ch!r} in {line.plain!r}"
        for span in line.spans:
            style_str = str(span.style)
            assert _HARDCODED_BW_RE.search(style_str) is None, (
                f"Hardcoded black/white in span style {style_str!r} on {line.plain!r}"
            )
        if line.style:
            base_style = str(line.style)
            assert _HARDCODED_BW_RE.search(base_style) is None, (
                f"Hardcoded black/white in base style {base_style!r}"
            )


def _assert_no_control_chars(text: str) -> None:
    """Assert text contains zero raw ESC or line-breaking control characters."""
    for ch in _FORBIDDEN_CTRL_CHARS:
        assert ch not in text, f"Forbidden control char {ch!r} found in {text!r}"


def _spans_overlapping(text: Text, needle: str) -> list[str]:
    """Return lowercase stringified Rich styles for spans overlapping the first match of needle."""
    idx = text.plain.find(needle)
    assert idx != -1, f"{needle!r} not found in {text.plain!r}"
    end = idx + len(needle)
    return [
        str(span.style).lower()
        for span in text.spans
        if span.start < end and span.end > idx
    ]


# ---------------------------------------------------------------------------
# R-UI-006: Non-blocking slide-down export bar and safe atomic export
# ---------------------------------------------------------------------------


def test_r_ui_006_toggle_export_bar_lower_and_upper(tmp_path: Path) -> None:
    """R-UI-006/1: Lowercase e and uppercase E toggle the slide-down Export Bar open and closed."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            assert not _export_bar_visible(screen)

            await pilot.press("e")
            await _settle(pilot)
            assert _export_bar_visible(screen)
            line0 = _widget_line_text(screen.query_one("#a2l-export-chrome"), 0)
            for pill in ("[H] HTML", "[M] MD", "[C] CSV", "[X] JSON", "[W] Write", "[P] Path", "[Esc] Close"):
                assert pill in line0, f"Missing pill {pill!r} in {line0!r}"

            await pilot.press("E")
            await _settle(pilot)
            assert not _export_bar_visible(screen)

            await pilot.press("E")
            await _settle(pilot)
            assert _export_bar_visible(screen)

            await pilot.press("e")
            await _settle(pilot)
            assert not _export_bar_visible(screen)

    asyncio.run(_run())


def test_r_ui_006_export_all_formats_atomic_and_dismiss_result(tmp_path: Path) -> None:
    """R-UI-006/2: Export HTML/MD/CSV/JSON via upper/lower keys atomically; dismiss True vs False."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run_no_export() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            await pilot.press("escape")
            await _settle(pilot)
            assert app.dismiss_results == [False]

    async def _run_exports() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)
            chrome = screen.query_one("#a2l-export-chrome")

            await pilot.press("E")
            await _settle(pilot)
            assert _export_bar_visible(screen)

            # HTML via uppercase H + uppercase W
            await pilot.press("H")
            await _settle(pilot)
            html_out = Path(exp_inp.value)
            assert html_out.suffix.lower() == ".html"
            await pilot.press("W")
            await _settle(pilot)
            assert html_out.is_file()
            html_body = html_out.read_text(encoding="utf-8")
            assert len(html_body) > 0
            assert "EngineSpeed" in html_body
            assert "OK" in _widget_line_text(chrome, 1)

            # Markdown via lowercase m + lowercase w
            await pilot.press("m")
            await _settle(pilot)
            md_out = Path(exp_inp.value)
            assert md_out.suffix.lower() == ".md"
            await pilot.press("w")
            await _settle(pilot)
            assert md_out.is_file()
            md_body = md_out.read_text(encoding="utf-8")
            assert "EngineSpeed" in md_body
            assert "OK" in _widget_line_text(chrome, 1)

            # CSV via uppercase C + uppercase W
            await pilot.press("C")
            await _settle(pilot)
            csv_out = Path(exp_inp.value)
            assert csv_out.suffix.lower() == ".csv"
            await pilot.press("W")
            await _settle(pilot)
            assert csv_out.is_file()
            csv_rows = list(csv.reader(io.StringIO(csv_out.read_text(encoding="utf-8"))))
            assert len(csv_rows) >= 6  # header + 5 symbols
            flat_csv = "\n".join(",".join(r) for r in csv_rows)
            assert "EngineSpeed" in flat_csv and "IdleTarget" in flat_csv

            # JSON via lowercase x + lowercase w
            await pilot.press("x")
            await _settle(pilot)
            json_out = Path(exp_inp.value)
            assert json_out.suffix.lower() == ".json"
            await pilot.press("w")
            await _settle(pilot)
            assert json_out.is_file()
            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            assert isinstance(parsed, dict)
            assert "EngineSpeed" in json.dumps(parsed)

            # Complementary case bindings also switch format cleanly
            for key, expected_ext in (("h", ".html"), ("M", ".md"), ("c", ".csv"), ("X", ".json")):
                await pilot.press(key)
                await _settle(pilot)
                assert Path(exp_inp.value).suffix.lower() == expected_ext

            # Atomic write hygiene: no leftover temporary files in output directory
            out_dir = html_out.parent
            leftover_tmps = [p for p in out_dir.iterdir() if ".tmp" in p.name or p.name.endswith("~")]
            assert leftover_tmps == [], f"Leftover temp files after atomic export: {leftover_tmps}"

            # Dismiss returns True because exports succeeded
            await pilot.press("escape")
            await _settle(pilot)
            assert not _export_bar_visible(screen)
            await pilot.press("escape")
            await _settle(pilot)
            assert app.dismiss_results == [True]

    asyncio.run(_run_no_export())
    asyncio.run(_run_exports())


def test_r_ui_006_preserves_navigation_selection_state(tmp_path: Path) -> None:
    """R-UI-006/3: Opening, exporting, and closing Export Bar preserves symbol navigation state."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None

            snap_initial = _screen_nav_snapshot(screen)
            await pilot.press("j")
            await _settle(pilot)
            await pilot.press("j")
            await _settle(pilot)
            snap_moved = _screen_nav_snapshot(screen)
            assert snap_moved != snap_initial, "j navigation must advance selection before export"

            await pilot.press("e")
            await _settle(pilot)
            assert _export_bar_visible(screen)

            await pilot.press("m")
            await _settle(pilot)
            await pilot.press("w")
            await _settle(pilot)
            md_out = Path(screen.query_one("#a2l-export-path", Input).value)
            assert md_out.is_file()

            await pilot.press("escape")
            await _settle(pilot)
            assert not _export_bar_visible(screen)

            snap_after_close = _screen_nav_snapshot(screen)
            assert snap_after_close == snap_moved, (
                "Export open/write/close must preserve active symbol/navigation selection"
            )

            await pilot.press("k")
            await _settle(pilot)
            snap_after_k = _screen_nav_snapshot(screen)
            assert snap_after_k != snap_after_close, "k navigation must remain responsive after export close"

    asyncio.run(_run())


def test_r_ui_006_bad_path_and_unloaded_report_sanitized_error(tmp_path: Path) -> None:
    """R-UI-006/4: Bad output paths and unloaded reports display sanitized ERR and dismiss False."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run_bad_paths() -> None:
        existing_dir = tmp_path / "target_is_directory"
        existing_dir.mkdir()
        missing_parent_file = tmp_path / "nonexistent_parent_xyz" / "out.html"

        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)
            chrome = screen.query_one("#a2l-export-chrome")

            await pilot.press("e")
            await _settle(pilot)

            # Target points to an existing directory
            exp_inp.value = str(existing_dir)
            await _settle(pilot)
            await pilot.press("w")
            await _settle(pilot)
            err_line_dir = _widget_line_text(chrome, 1)
            assert "ERR" in err_line_dir, f"Expected ERR status for directory path, got: {err_line_dir!r}"
            _assert_no_control_chars(err_line_dir)

            # Target points inside a non-existent parent directory
            exp_inp.value = str(missing_parent_file)
            await _settle(pilot)
            await pilot.press("w")
            await _settle(pilot)
            assert not missing_parent_file.exists()
            err_line_parent = _widget_line_text(chrome, 1)
            assert "ERR" in err_line_parent, f"Expected ERR status for missing parent, got: {err_line_parent!r}"
            _assert_no_control_chars(err_line_parent)

            await pilot.press("escape")
            await _settle(pilot)
            await pilot.press("escape")
            await _settle(pilot)
            assert app.dismiss_results == [False]

    async def _run_unloaded_report() -> None:
        missing_a2l = tmp_path / "missing_unloaded.a2l"
        out_file = tmp_path / "should_not_exist.html"

        app = _InspectorHostApp(missing_a2l)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)
            chrome = screen.query_one("#a2l-export-chrome")

            await pilot.press("e")
            await _settle(pilot)
            exp_inp.value = str(out_file)
            await _settle(pilot)
            await pilot.press("w")
            await _settle(pilot)
            assert not out_file.exists()
            err_line = _widget_line_text(chrome, 1)
            assert "ERR" in err_line, f"Expected ERR status for unloaded report, got: {err_line!r}"
            _assert_no_control_chars(err_line)

            await pilot.press("escape")
            await _settle(pilot)
            await pilot.press("escape")
            await _settle(pilot)
            assert app.dismiss_results == [False]

    asyncio.run(_run_bad_paths())
    asyncio.run(_run_unloaded_report())


def test_r_ui_006_path_input_suppresses_shortcuts(tmp_path: Path) -> None:
    """R-UI-006/5: Typing h/m/c/x/w/e/q/left/right in #a2l-export-path suppresses shortcuts."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)

            await pilot.press("e")
            await _settle(pilot)
            await pilot.press("p")
            await _settle(pilot)
            assert screen.focused is exp_inp

            base_prefix = str(tmp_path / "typed_")
            exp_inp.value = base_prefix
            exp_inp.cursor_position = len(base_prefix)
            await _settle(pilot)

            for key in ("h", "m", "c", "x", "w", "e", "q", "left", "right"):
                await pilot.press(key)
            await _settle(pilot)

            assert app.dismiss_results == [], "q inside #a2l-export-path must not dismiss screen"
            assert _export_bar_visible(screen), "e inside #a2l-export-path must not close Export Bar"
            assert screen.focused is exp_inp
            assert exp_inp.value == base_prefix + "hmcxweq"
            created = [p for p in tmp_path.iterdir() if p != a2l_path]
            assert created == [], f"w inside #a2l-export-path must not export files: {created}"

    asyncio.run(_run())


def test_r_ui_006_escape_order_and_search_focus_preserved(tmp_path: Path) -> None:
    """R-UI-006/6: Escape closes Export Bar before screen; closing preserves #a2l-search-input focus."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            search_inp = screen.query_one("#a2l-search-input", Input)
            chrome = screen.query_one("#a2l-export-chrome")
            header = screen.query_one("#a2l-header")

            # Part A: Escape closes Export Bar first, second Escape dismisses screen
            await pilot.press("e")
            await _settle(pilot)
            assert _export_bar_visible(screen)

            await pilot.press("escape")
            await _settle(pilot)
            assert not _export_bar_visible(screen)
            assert app.dismiss_results == []

            # Part B: Escape while #a2l-export-path has focus closes Export Bar before screen
            await pilot.press("e")
            await _settle(pilot)
            await pilot.press("p")
            await _settle(pilot)
            assert screen.focused is screen.query_one("#a2l-export-path", Input)
            await pilot.press("escape")
            await _settle(pilot)
            assert not _export_bar_visible(screen)
            assert app.dismiss_results == []

            # Part C: Closing Export Bar via click while #a2l-search-input has focus preserves focus
            await pilot.press("e")
            await _settle(pilot)
            assert _export_bar_visible(screen)

            await pilot.press("/")
            await _settle(pilot)
            assert screen.focused is search_inp

            await _click_token(pilot, chrome, "[Esc] Close", row=0, button=1)
            assert not _export_bar_visible(screen)
            assert screen.focused is search_inp, (
                "Closing Export Bar via click must not steal focus from #a2l-search-input"
            )

            # Toggle open then closed via header click while #a2l-search-input remains focused
            await _click_token(pilot, header, "[E Export]", row=0, use_rfind=True, button=1)
            assert _export_bar_visible(screen)
            assert screen.focused is search_inp

            await _click_token(pilot, header, "[E Export]", row=0, use_rfind=True, button=1)
            assert not _export_bar_visible(screen)
            assert screen.focused is search_inp, (
                "Toggling Export Bar closed via header click must not steal focus from #a2l-search-input"
            )

            # Final Escape dismisses the screen (blur search first if search consumes escape)
            await pilot.press("escape")
            await _settle(pilot)
            if not app.dismiss_results:
                await pilot.press("escape")
                await _settle(pilot)
            assert app.dismiss_results == [False]

    asyncio.run(_run())


def test_r_ui_006_teardown_dismiss_while_focused_safe(tmp_path: Path) -> None:
    """R-UI-006/7: Calling dismiss() while #a2l-export-path, search, or panes hold focus never raises."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run_dismiss_from_export_path() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)

            await pilot.press("e")
            await _settle(pilot)
            await pilot.press("p")
            await _settle(pilot)
            assert screen.focused is exp_inp

            screen.dismiss(False)
            await _settle(pilot)
            assert app.dismiss_results == [False]
            # Late focus/blur callbacks after teardown detach must not raise NoScreen
            exp_inp.on_focus()
            exp_inp.on_blur()

        # Also verify abrupt app shutdown while #a2l-export-path holds focus raises nothing
        app_shutdown = _InspectorHostApp(a2l_path)
        async with app_shutdown.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app_shutdown.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)
            await pilot.press("e")
            await _settle(pilot)
            await pilot.press("p")
            await _settle(pilot)
            assert screen.focused is exp_inp
            # Exit context directly without dismissing first

    async def _run_dismiss_from_pane_and_search() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None

            await pilot.press("tab")
            await _settle(pilot)
            await pilot.press("tab")
            await _settle(pilot)

            pane = screen.focused
            screen.dismiss(False)
            await _settle(pilot)
            assert app.dismiss_results == [False]
            # Late focus/blur callbacks after teardown detach must not raise NoScreen
            if pane is not None and hasattr(pane, "on_focus"):
                pane.on_focus()
                pane.on_blur()

        app2 = _InspectorHostApp(a2l_path)
        async with app2.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app2.inspector
            assert screen is not None
            search_inp = screen.query_one("#a2l-search-input", Input)
            await pilot.press("/")
            await _settle(pilot)
            assert screen.focused is search_inp

            screen.dismiss(False)
            await _settle(pilot)
            assert app2.dismiss_results == [False]

    asyncio.run(_run_dismiss_from_export_path())
    asyncio.run(_run_dismiss_from_pane_and_search())


# ---------------------------------------------------------------------------
# R-UI-009: Mouse-clickable export controls and arrow format cycling
# ---------------------------------------------------------------------------


def test_r_ui_009_arrow_keys_cycle_formats_and_noop_when_closed(tmp_path: Path) -> None:
    """R-UI-009/1: Right/Left arrows cycle html/md/csv/json when open and no-op when closed (T-404)."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)

            # Closed: right/left must do nothing and must not change initial format
            assert not _export_bar_visible(screen)
            await pilot.press("right")
            await pilot.press("right")
            await pilot.press("left")
            await _settle(pilot)
            assert not _export_bar_visible(screen)

            await pilot.press("e")
            await _settle(pilot)
            assert Path(exp_inp.value).suffix.lower() == ".html"

            # Forward cycle: html -> md -> csv -> json -> html
            for expected_ext in (".md", ".csv", ".json", ".html"):
                await pilot.press("right")
                await _settle(pilot)
                assert Path(exp_inp.value).suffix.lower() == expected_ext

            # Reverse cycle: html -> json -> csv -> md -> html
            for expected_ext in (".json", ".csv", ".md", ".html"):
                await pilot.press("left")
                await _settle(pilot)
                assert Path(exp_inp.value).suffix.lower() == expected_ext

            # Graph T-404 sequence: close, then E, M, right, W -> writes CSV and dismiss True
            await pilot.press("e")
            await _settle(pilot)
            assert not _export_bar_visible(screen)

            await pilot.press("E")
            await _settle(pilot)
            await pilot.press("M")
            await _settle(pilot)
            await pilot.press("right")
            await _settle(pilot)
            csv_target = Path(exp_inp.value)
            assert csv_target.suffix.lower() == ".csv"
            await pilot.press("W")
            await _settle(pilot)
            assert csv_target.is_file()
            rows = list(csv.reader(io.StringIO(csv_target.read_text(encoding="utf-8"))))
            assert len(rows) >= 6

            await pilot.press("escape")
            await _settle(pilot)
            await pilot.press("escape")
            await _settle(pilot)
            assert app.dismiss_results == [True]

    asyncio.run(_run())


def test_r_ui_009_arrow_keys_ignored_inside_path_input(tmp_path: Path) -> None:
    """R-UI-009/2: Left/Right arrows move text cursor and never cycle format while #a2l-export-path has focus."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)

            await pilot.press("e")
            await _settle(pilot)
            await pilot.press("p")
            await _settle(pilot)
            assert screen.focused is exp_inp

            before_val = exp_inp.value
            assert Path(before_val).suffix.lower() == ".html"

            await pilot.press("left")
            await pilot.press("left")
            await pilot.press("right")
            await _settle(pilot)

            assert screen.focused is exp_inp
            assert exp_inp.value == before_val

    asyncio.run(_run())


def test_r_ui_009_custom_path_dir_and_stem_preserved_across_formats(tmp_path: Path) -> None:
    """R-UI-009/3: Custom output dir & stem preserved on format switch; extensionless appends ext; empty restores default."""
    a2l_path = _write_sample_a2l(tmp_path)
    custom_dir = tmp_path / "custom"
    custom_dir.mkdir()

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)
            chrome = screen.query_one("#a2l-export-chrome")

            await pilot.press("e")
            await _settle(pilot)

            # Untouched default tracks default dir/stem
            default_html = Path(exp_inp.value)
            assert default_html.suffix.lower() == ".html"
            await pilot.press("m")
            await _settle(pilot)
            default_md = Path(exp_inp.value)
            assert default_md.suffix.lower() == ".md"
            assert default_md.parent == default_html.parent

            # Custom directory + custom stem with known extension
            await pilot.press("p")
            await _settle(pilot)
            custom_html = custom_dir / "ecu_v2.html"
            exp_inp.value = str(custom_html)
            await _settle(pilot)

            await _click_token(pilot, chrome, "[M] MD", row=0, button=1)
            assert exp_inp.value == str(custom_dir / "ecu_v2.md")

            # Blur and press right arrow -> updates only extension to .csv
            await pilot.press("tab")
            await _settle(pilot)
            await pilot.press("right")
            await _settle(pilot)
            assert exp_inp.value == str(custom_dir / "ecu_v2.csv")

            await _click_token(pilot, chrome, "[X] JSON", row=0, button=1)
            assert exp_inp.value == str(custom_dir / "ecu_v2.json")

            await _click_token(pilot, chrome, "[H] HTML", row=0, button=1)
            assert exp_inp.value == str(custom_html)

            await _click_token(pilot, chrome, "[W] Write", row=0, button=1)
            assert custom_html.is_file()

            # Custom stem without extension appends new format extension
            exp_inp.value = str(custom_dir / "ecu_v2")
            await _settle(pilot)
            await _click_token(pilot, chrome, "[C] CSV", row=0, button=1)
            assert exp_inp.value == str(custom_dir / "ecu_v2.csv")

            # Empty path restores default path for newly selected format
            exp_inp.value = ""
            await _settle(pilot)
            await _click_token(pilot, chrome, "[X] JSON", row=0, button=1)
            restored = Path(exp_inp.value)
            assert restored.suffix.lower() == ".json"
            assert restored.stem != ""
            assert restored.parent == default_html.parent

    asyncio.run(_run())


def test_r_ui_009_mouse_clicks_export_pills_and_write_during_path_focus(tmp_path: Path) -> None:
    """R-UI-009/4: export_bar_hit_action and live #a2l-export-chrome clicks work even during path input focus (T-402)."""
    from folio_a2l.widgets import export_bar_hit_action

    # Pure hit-action check on rendered line 0 (computed dynamically via cell_len)
    line0 = render_export_bar("html", "/tmp/demo.html", "", "info", 120, DEFAULT_PALETTE)[0].plain
    pill_map = [
        ("[H] HTML", ("fmt", "html")),
        ("[M] MD", ("fmt", "md")),
        ("[C] CSV", ("fmt", "csv")),
        ("[X] JSON", ("fmt", "json")),
        ("[W] Write", ("write", "")),
        ("[P] Path", ("path", "")),
        ("[Esc] Close", ("close", "")),
    ]
    for token, expected in pill_map:
        idx = line0.index(token)
        start = cell_len(line0[:idx])
        tok_w = cell_len(token)
        assert export_bar_hit_action(line0, start) == expected
        assert export_bar_hit_action(line0, start + 2) == expected
        assert export_bar_hit_action(line0, start + tok_w - 1) == expected

    # Live screen pill clicks while #a2l-export-path has active focus
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            exp_inp = screen.query_one("#a2l-export-path", Input)
            chrome = screen.query_one("#a2l-export-chrome")

            await pilot.press("e")
            await _settle(pilot)
            await pilot.press("p")
            await _settle(pilot)
            assert screen.focused is exp_inp

            # Click each format pill while #a2l-export-path holds focus
            for token, ext in (("[M] MD", ".md"), ("[C] CSV", ".csv"), ("[X] JSON", ".json"), ("[H] HTML", ".html")):
                exp_inp.focus()
                await _settle(pilot)
                assert screen.focused is exp_inp
                await _click_token(pilot, chrome, token, row=0, button=1)
                assert Path(exp_inp.value).suffix.lower() == ext

            # Click [W] Write while #a2l-export-path holds focus
            exp_inp.focus()
            await _settle(pilot)
            assert screen.focused is exp_inp
            html_out = Path(exp_inp.value)
            await _click_token(pilot, chrome, "[W] Write", row=0, button=1)
            assert html_out.is_file()
            assert "OK" in _widget_line_text(chrome, 1)

            # Blur path input via Tab, then click [P] Path to refocus #a2l-export-path
            await pilot.press("tab")
            await _settle(pilot)
            assert screen.focused is not exp_inp
            await _click_token(pilot, chrome, "[P] Path", row=0, button=1)
            assert screen.focused is exp_inp

            # Click [Esc] Close while #a2l-export-path holds focus
            await _click_token(pilot, chrome, "[Esc] Close", row=0, button=1)
            assert not _export_bar_visible(screen)

    asyncio.run(_run())


def test_r_ui_009_primary_button_only_click_dispatch(tmp_path: Path) -> None:
    """R-UI-009/5: Right-click (button=3) and middle-click (button=2) are ignored; primary (button=1) executes."""
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            header = screen.query_one("#a2l-header")
            chrome = screen.query_one("#a2l-export-chrome")
            exp_inp = screen.query_one("#a2l-export-path", Input)

            # Header [E Export]: button=3 and button=2 must NOT open Export Bar
            for btn in (3, 2):
                await _click_token(pilot, header, "[E Export]", row=0, use_rfind=True, button=btn)
                assert not _export_bar_visible(screen), f"Header click with button={btn} must be ignored"

            # Header [E Export]: button=1 opens Export Bar
            await _click_token(pilot, header, "[E Export]", row=0, use_rfind=True, button=1)
            assert _export_bar_visible(screen)

            # Export bar [W] Write and [M] MD: button=3 and button=2 must NOT write or switch format
            guard_out = tmp_path / "primary_only_export.html"
            exp_inp.value = str(guard_out)
            await _settle(pilot)

            for btn in (3, 2):
                await _click_token(pilot, chrome, "[W] Write", row=0, button=btn)
                assert not guard_out.exists(), f"[W] Write with button={btn} must not write files"
                await _click_token(pilot, chrome, "[M] MD", row=0, button=btn)
                assert exp_inp.value == str(guard_out), f"[M] MD with button={btn} must not switch format"

            # Header [Esc Close]: button=3 and button=2 must NOT close bar or dismiss screen
            for btn in (3, 2):
                await _click_token(pilot, header, "[Esc Close]", row=0, use_rfind=True, button=btn)
                assert _export_bar_visible(screen)
                assert app.dismiss_results == []

            # Primary click on [W] Write actually writes the file
            await _click_token(pilot, chrome, "[W] Write", row=0, button=1)
            assert guard_out.is_file()

    asyncio.run(_run())


def test_r_ui_009_header_trailing_cluster_resists_filename_spoofing(tmp_path: Path) -> None:
    """R-UI-009/6: header_hit_action anchors strictly to trailing [E Export] [Esc Close] at width >= 54 (T-401)."""
    from folio_a2l.widgets import header_hit_action

    # Pure test: wide header with spoofed filename + real trailing cluster
    wide_spoof = " A2L  malicious [E Export] [Esc Close].a2l          [E Export] [Esc Close] "
    assert cell_len(wide_spoof) >= 54
    spoof_exp_start = cell_len(wide_spoof[: wide_spoof.find("[E Export]")])
    for x in range(spoof_exp_start, spoof_exp_start + cell_len("[E Export]")):
        assert header_hit_action(wide_spoof, x) is None
    spoof_cls_start = cell_len(wide_spoof[: wide_spoof.find("[Esc Close]")])
    for x in range(spoof_cls_start, spoof_cls_start + cell_len("[Esc Close]")):
        assert header_hit_action(wide_spoof, x) is None

    real_exp_start = cell_len(wide_spoof[: wide_spoof.rfind("[E Export]")])
    real_cls_start = cell_len(wide_spoof[: wide_spoof.rfind("[Esc Close]")])
    assert header_hit_action(wide_spoof, real_exp_start + 1) == "export"
    assert header_hit_action(wide_spoof, real_cls_start + 1) == "close"

    # Pure test: wide header containing wide/CJK chars before trailing cluster
    cjk_spoof = " A2L  测试 [E Export] [Esc Close].a2l          [E Export] [Esc Close] "
    assert cell_len(cjk_spoof) > len(cjk_spoof)
    cjk_fake_x = cell_len(cjk_spoof[: cjk_spoof.find("[E Export]")]) + 1
    assert header_hit_action(cjk_spoof, cjk_fake_x) is None
    cjk_real_exp_x = cell_len(cjk_spoof[: cjk_spoof.rfind("[E Export]")]) + 1
    cjk_real_cls_x = cell_len(cjk_spoof[: cjk_spoof.rfind("[Esc Close]")]) + 1
    assert header_hit_action(cjk_spoof, cjk_real_exp_x) == "export"
    assert header_hit_action(cjk_spoof, cjk_real_cls_x) == "close"

    # Pure test: narrow header (w = 48 < 54) where buttons are hidden must always return None
    narrow_spoof = " A2L  malicious [E Export] [Esc Close]".ljust(48)
    assert cell_len(narrow_spoof) == 48
    for x in range(cell_len(narrow_spoof)):
        assert header_hit_action(narrow_spoof, x) is None

    # Pure test: wide header with spoofed filename and NO trailing cluster
    no_cluster = " A2L  malicious [E Export] [Esc Close].a2l   PROJECT_X   MODULE_Y".ljust(90)
    for x in range(cell_len(no_cluster)):
        assert header_hit_action(no_cluster, x) is None

    # Live screen test with actual spoofed filename at wide and narrow (w = 48) viewports
    spoof_a2l = _write_sample_a2l(tmp_path, filename="malicious [E Export] [Esc Close].a2l")

    async def _run_wide() -> None:
        app = _InspectorHostApp(spoof_a2l)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            header = screen.query_one("#a2l-header")
            hdr_plain = _widget_line_text(header, 0)
            assert hdr_plain.find("[E Export]") != -1
            assert hdr_plain.find("[E Export]") != hdr_plain.rfind("[E Export]"), (
                f"Expected both spoofed filename and real trailing button in wide header: {hdr_plain!r}"
            )

            # Clicking spoofed filename cells must do nothing
            await _click_token(pilot, header, "[E Export]", row=0, use_rfind=False, button=1)
            assert not _export_bar_visible(screen)
            await _click_token(pilot, header, "[Esc Close]", row=0, use_rfind=False, button=1)
            assert app.dismiss_results == []

            # Clicking real trailing [E Export] opens Export Bar
            await _click_token(pilot, header, "[E Export]", row=0, use_rfind=True, button=1)
            assert _export_bar_visible(screen)

    async def _run_narrow() -> None:
        app = _InspectorHostApp(spoof_a2l)
        async with app.run_test(size=(48, 30)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            header = screen.query_one("#a2l-header")
            hdr_narrow = _widget_line_text(header, 0)
            assert cell_len(hdr_narrow) < 54

            if "[E Export]" in hdr_narrow:
                await _click_token(pilot, header, "[E Export]", row=0, use_rfind=False, button=1)
                assert not _export_bar_visible(screen)
            # Clicking across the trailing edge of narrow header must never trigger export or close
            dx = header.content_region.x - header.region.x
            dy = header.content_region.y - header.region.y
            for x in (max(0, cell_len(hdr_narrow) - 10), max(0, cell_len(hdr_narrow) - 2)):
                await pilot.click(header, offset=(dx + x, dy), button=1)
                await _settle(pilot)
                assert not _export_bar_visible(screen)
                assert app.dismiss_results == []

    asyncio.run(_run_wide())
    asyncio.run(_run_narrow())


def test_r_ui_009_hit_helpers_reject_invalid_and_oob_coords() -> None:
    """R-UI-009/7: header_hit_action and export_bar_hit_action return None on invalid types and OOB coords (T-402)."""
    from folio_a2l.widgets import export_bar_hit_action, header_hit_action

    hdr = " A2L  sample.a2l                                     [E Export] [Esc Close] "
    hdr_cells = cell_len(hdr)

    bad_coords: list[object] = [-10, -1, True, False, "5", None, 1.5, [], hdr_cells, hdr_cells + 1, 999]
    for bad_x in bad_coords:
        assert header_hit_action(hdr, bad_x) is None  # type: ignore[arg-type]

    bad_lines: list[object] = [None, 123, b"[E Export] [Esc Close]", ["[H] HTML"], ""]
    for bad_line in bad_lines:
        assert header_hit_action(bad_line, 0) is None  # type: ignore[arg-type]
        assert export_bar_hit_action(bad_line, 0) is None  # type: ignore[arg-type]

    # Exact-fit widths 61, 71, 84 (plus 120): col_x == cell_len(line) must strictly return None
    for width in (61, 71, 84, 120):
        line0 = render_export_bar("html", "/tmp/demo.html", "", "info", width, DEFAULT_PALETTE)[0].plain
        line_cells = cell_len(line0)
        for bad_x in (-1, True, False, "5", None, 2.0, line_cells, line_cells + 1):
            assert export_bar_hit_action(line0, bad_x) is None, (  # type: ignore[arg-type]
                f"Expected None for width={width}, col_x={bad_x!r}, line={line0!r}"
            )


# ---------------------------------------------------------------------------
# R-UI-010: Prioritized export status banner and path-edit mode display
# ---------------------------------------------------------------------------


def test_r_ui_010_long_path_preserves_ok_and_err_status() -> None:
    """R-UI-010/1: Long target path (>90 chars) keeps OK/ERR badge and status intact ahead of path at w=90 and w=60 (T-403)."""
    long_path = "C:\\long\\" + "x" * 90 + ".html"
    assert len(long_path) > 90
    ok_msg = "Exported HTML (349.7K) -> out.html"
    err_msg = "Export failed: permission denied"

    cases = [
        ("ok", ok_msg, "OK", DEFAULT_PALETTE["ready"]),
        ("error", err_msg, "ERR", DEFAULT_PALETTE["alert"]),
    ]

    for width in (90, 60):
        for status_kind, msg, badge, expected_color in cases:
            lines = render_export_bar("html", long_path, msg, status_kind, width, DEFAULT_PALETTE)
            assert len(lines) == 2
            for line in lines:
                assert line.no_wrap is True
                assert line.overflow == "crop"
                assert cell_len(line.plain) <= width
            _assert_no_hardcoded_bw_or_wide_glyphs(lines)

            line2_plain = lines[1].plain
            assert badge in line2_plain, f"Missing {badge!r} at width={width}: {line2_plain!r}"
            assert msg in line2_plain, f"Status message truncated at width={width}: {line2_plain!r}"
            assert line2_plain.index(badge) < line2_plain.index(msg)
            if "C:\\long\\" in line2_plain:
                assert line2_plain.index(msg) < line2_plain.index("C:\\long\\")

            badge_styles = _spans_overlapping(lines[1], badge)
            assert any(expected_color.lower() in s for s in badge_styles), (
                f"Expected {badge} badge to use palette token {expected_color}, got {badge_styles}"
            )

    # Verify active format pill uses palette accent token
    for fmt, pill in (("html", "[H] HTML"), ("md", "[M] MD"), ("csv", "[C] CSV"), ("json", "[X] JSON")):
        lines = render_export_bar(fmt, "/tmp/out." + fmt, "", "info", 120, DEFAULT_PALETTE)
        pill_styles = _spans_overlapping(lines[0], pill)
        assert any(DEFAULT_PALETTE["accent"].lower() in s for s in pill_styles), (
            f"Active format pill {pill!r} should use accent {DEFAULT_PALETTE['accent']}, got {pill_styles}"
        )


def test_r_ui_010_path_edit_mode_cue_on_focus(tmp_path: Path) -> None:
    """R-UI-010/2: path_editing=True and live #a2l-export-path focus display EDIT PATH cue on line 2."""
    # Pure render_export_bar behavior
    lines_edit = render_export_bar("html", "/tmp/demo.html", "", "info", 100, DEFAULT_PALETTE, path_editing=True)
    assert len(lines_edit) == 2
    for line in lines_edit:
        assert line.no_wrap is True
        assert line.overflow == "crop"
        assert cell_len(line.plain) <= 100
    _assert_no_hardcoded_bw_or_wide_glyphs(lines_edit)
    assert "EDIT PATH" in lines_edit[1].plain
    assert "Enter=Write" in lines_edit[1].plain
    assert "Esc=Close" in lines_edit[1].plain

    lines_idle = render_export_bar("html", "/tmp/demo.html", "", "info", 100, DEFAULT_PALETTE, path_editing=False)
    assert "EDIT PATH" not in lines_idle[1].plain

    # Non-empty status message still takes priority when path_editing=True
    lines_status = render_export_bar(
        "html", "/tmp/demo.html", "Exported HTML -> demo.html", "ok", 100, DEFAULT_PALETTE, path_editing=True
    )
    assert "OK" in lines_status[1].plain
    assert "Exported HTML -> demo.html" in lines_status[1].plain

    # Live screen focus/blur on #a2l-export-path
    a2l_path = _write_sample_a2l(tmp_path)

    async def _run() -> None:
        app = _InspectorHostApp(a2l_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.inspector
            assert screen is not None
            chrome = screen.query_one("#a2l-export-chrome")
            exp_inp = screen.query_one("#a2l-export-path", Input)

            await pilot.press("e")
            await _settle(pilot)
            assert screen.focused is not exp_inp
            assert "EDIT PATH" not in _widget_line_text(chrome, 1)

            await pilot.press("p")
            await _settle(pilot)
            assert screen.focused is exp_inp
            assert "EDIT PATH" in _widget_line_text(chrome, 1)

            await pilot.press("tab")
            await _settle(pilot)
            assert screen.focused is not exp_inp
            assert "EDIT PATH" not in _widget_line_text(chrome, 1)

    asyncio.run(_run())


def test_r_ui_010_idle_hint_and_target_bounded_across_widths() -> None:
    """R-UI-010/3: Idle state renders bounded Target: + hint/path across narrow, exact-fit, wide, and clamped widths."""
    target = "/tmp/ecu_calibration_report.html"
    widths = (5, 40, 61, 71, 84, 90, 120, 200, 600)

    for pal in (DEFAULT_PALETTE, None):
        for w in widths:
            clamped_w = max(MIN_DOSSIER_WIDTH, min(MAX_RENDER_WIDTH, w))
            lines = render_export_bar("html", target, "", "info", w, pal)
            assert len(lines) == 2
            for line in lines:
                assert line.no_wrap is True
                assert line.overflow == "crop"
                assert cell_len(line.plain) <= clamped_w, (
                    f"Line overflowed clamped_w={clamped_w} (w={w}): {cell_len(line.plain)} > {clamped_w}"
                )
                _assert_no_control_chars(line.plain)
            _assert_no_hardcoded_bw_or_wide_glyphs(lines)

            if w >= 40:
                assert "Target:" in lines[1].plain, f"Missing Target: label at w={w}: {lines[1].plain!r}"
            if w >= 120:
                line2 = lines[1].plain
                assert any(hint in line2 for hint in ("h/m/c/x", "Write", "click pills")), (
                    f"Expected idle shortcut hint at w={w}: {line2!r}"
                )


def test_r_ui_010_untrusted_status_and_path_sanitized() -> None:
    """R-UI-010/4: ANSI escapes, CR/LF, U+2028/U+2029, and Rich markup in status_msg and target_path are neutralized."""
    bad_path = "/tmp/\x1b[31mevil\x1b[0m\r\n\u2028\u2029[bold red]pwn[/bold red].html"
    bad_status = "Saved \x1b[1;31mBAD\x1b[0m\r\nline2\u2028\u2029[bold red]INJECT[/bold red]"

    # Idle with untrusted target path
    lines_idle = render_export_bar("html", bad_path, "", "info", 140, DEFAULT_PALETTE)
    for line in lines_idle:
        _assert_no_control_chars(line.plain)
    assert "[bold red]pwn[/bold red]" in lines_idle[1].plain
    for span in lines_idle[1].spans:
        assert "red" not in str(span.style).lower(), f"Untrusted markup parsed as style: {span.style!r}"

    # OK and ERR statuses with untrusted status_msg and target_path
    for kind in ("ok", "error"):
        lines_status = render_export_bar("html", bad_path, bad_status, kind, 140, DEFAULT_PALETTE)
        for line in lines_status:
            _assert_no_control_chars(line.plain)
        assert "[bold red]INJECT[/bold red]" in lines_status[1].plain
        for span in lines_status[1].spans:
            assert "red" not in str(span.style).lower(), f"Untrusted markup parsed as style: {span.style!r}"

    # path_editing=True with untrusted target_path
    lines_edit = render_export_bar("html", bad_path, "", "info", 140, DEFAULT_PALETTE, path_editing=True)
    for line in lines_edit:
        _assert_no_control_chars(line.plain)
    assert "[bold red]pwn[/bold red]" in lines_edit[1].plain


def test_e5_f8_reentrant_double_dismiss_and_post_dismiss_clicks_safe(tmp_path: Path) -> None:
    """E5 F-8 (R-UI-006/7): Rapid queued double-click on [Esc Close] never double-dismisses or pops host screens."""
    from textual.screen import Screen as TextualScreen
    from textual.widgets import Static

    a2l_path = _write_sample_a2l(tmp_path)

    class _HostSubScreen(TextualScreen[None]):
        pass

    class _MultiScreenHostApp(App[None]):
        def __init__(self) -> None:
            super().__init__()
            self.inspector: A2LInspectorScreen | None = None
            self.dismiss_results: list[bool] = []

        def on_mount(self) -> None:
            self.push_screen(_HostSubScreen())
            scr = A2LInspectorScreen(a2l_path)
            self.inspector = scr
            self.push_screen(scr, lambda res: self.dismiss_results.append(bool(res)))

    async def _run() -> None:
        app = _MultiScreenHostApp()
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            scr = app.inspector
            assert scr is not None
            assert len(app.screen_stack) == 3

            hdr = scr.query_one("#a2l-header", Static)
            hdr_line = _widget_line_text(hdr, 0)
            close_col = cell_len(hdr_line[: hdr_line.rfind("[Esc Close]")]) + 2
            export_col = cell_len(hdr_line[: hdr_line.rfind("[E Export]")]) + 2

            # Queue two primary clicks on [Esc Close] back-to-back in one tick
            scr._handle_header_click(close_col, 0)
            scr._handle_header_click(close_col, 0)
            await _settle(pilot)

            assert app.dismiss_results == [False]
            assert len(app.screen_stack) == 2, f"HostSubScreen was popped: stack={app.screen_stack!r}"
            assert isinstance(app.screen, _HostSubScreen)

            # Late clicks arriving after dismiss/detach must be total no-ops (no NoMatches/ScreenStackError)
            scr._handle_header_click(export_col, 0)
            scr._handle_header_click(close_col, 0)
            scr._handle_export_chrome_click(2, 0)
            scr._set_export_open(True)

    asyncio.run(_run())


def test_e5_f9_retarget_preserves_hidden_dotfile_stems(tmp_path: Path) -> None:
    """E5 F-9 (R-UI-009/3): Switching export formats appends extension to dotfiles whose basename equals an extension."""
    from folio_a2l.screen import _retarget_export_path

    a2l_path = _write_sample_a2l(tmp_path)
    assert _retarget_export_path("/tmp/.html", a2l_path, None, "html", "csv") == "/tmp/.html.csv"
    assert _retarget_export_path(".md", a2l_path, None, "md", "json") == ".md.json"
    assert _retarget_export_path("/tmp/.hidden", a2l_path, None, "html", "csv") == "/tmp/.hidden.csv"
    assert _retarget_export_path("/tmp/a.html", a2l_path, None, "html", "csv") == "/tmp/a.csv"

