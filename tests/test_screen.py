"""Blind UI test suite for folio-a2l v1.0 inc-4 (widgets and Textual screen).

Covers R-UI-001 through R-UI-008 via pure widget tests and async Textual Pilot
tests on A2LInspectorScreen and A2LStandaloneApp without touching operator state.
"""

from __future__ import annotations

import io
import json
import re
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from rich.cells import cell_len
from rich.console import Console
from rich.text import Text
from textual.app import App
from textual.screen import ModalScreen, Screen
from textual.widgets import Input

from folio_a2l import A2LReport, analyze_a2l, create_plugin
from folio_a2l.model import (
    HierarchyNode,
    MAX_SNIPPET_LINES,
    MemorySegmentReport,
    ProtocolReport,
    SymbolReport,
)
from folio_a2l.render import DEFAULT_PALETTE, MAX_RENDER_WIDTH, MIN_DOSSIER_WIDTH
from folio_a2l.screen import A2LInspectorScreen, A2LStandaloneApp
from folio_a2l.widgets import (
    EXPORT_FORMAT_SPECS,
    RIGHT_DOCK_MIN_WIDTH,
    SECTION_IDS,
    SYMBOL_FILTERS,
    TreeEntry,
    build_kpi_strip,
    build_tree_entries,
    filter_symbols,
    render_asap2_tree,
    render_center_view,
    render_export_bar,
    render_modal_header,
    render_param_card,
    render_right_crossrefs,
    render_status_footer,
)

# ---------------------------------------------------------------------------
# Host palette fixtures (Corgi, Darkside, Light Ledger)
# ---------------------------------------------------------------------------

CORGI_PALETTE: dict[str, str] = dict(DEFAULT_PALETTE)

DARKSIDE_PALETTE: dict[str, str] = {
    "ground": "#05070A",
    "panel": "#0E131B",
    "elevated": "#161E2B",
    "ink": "#E6EEF8",
    "dim": "#7E8DA3",
    "accent": "#38BDF8",
    "source": "#818CF8",
    "ready": "#34D399",
    "warn": "#FBBF24",
    "alert": "#F87171",
    "track": "#253042",
    "selected": "#16263A",
}

LEDGER_PALETTE: dict[str, str] = {
    "ground": "#EAE2D0",
    "panel": "#F4EFE2",
    "elevated": "#E0D6C0",
    "ink": "#221E18",
    "dim": "#6B6153",
    "accent": "#B45309",
    "source": "#1D4ED8",
    "ready": "#15803D",
    "warn": "#A16207",
    "alert": "#B91C1C",
    "track": "#CFC3AA",
    "selected": "#DDD2BA",
}

ALL_HOST_PALETTES: tuple[tuple[str, dict[str, str]], ...] = (
    ("corgi", CORGI_PALETTE),
    ("darkside", DARKSIDE_PALETTE),
    ("ledger", LEDGER_PALETTE),
)

_BW_WORD_RE = re.compile(r"\b(?:white|black)\b", re.IGNORECASE)
_RED_WORD_RE = re.compile(r"\bred\b", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Realistic ASAP2 1.71 fixture exercising segments, curves/maps, measurements,
# axes, groups, functions, conversions, layouts, XCP, BLOB, overlaps & orphans
# ---------------------------------------------------------------------------

SAMPLE_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT DemoECU "Demo Powertrain ECU"
  /begin HEADER "Release 2.4"
    VERSION "2.4"
    PROJECT_NO P_2026
  /end HEADER
  /begin MODULE EngineCtrl "Main Engine Controller"
    /begin MOD_COMMON "Common defaults"
      BYTE_ORDER MSB_LAST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
    /end MOD_COMMON
    /begin MOD_PAR "Module parameters"
      SYSTEM_CONSTANT "SC_CYLINDERS" "4"
      SYSTEM_CONSTANT "SC_MAX_RPM" "7200"
      /begin MEMORY_SEGMENT CAL_FLASH "Calibration Flash"
        DATA FLASH INTERN 0x80040000 0x4000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT RAM_MEAS "Measurement RAM"
        VARIABLES RAM INTERN 0x70000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT CODE_FLASH "Code Flash"
        CODE EPROM INTERN 0x80000000 0x10000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin IF_DATA XCP
      /begin PROTOCOL_LAYER
        0x0104 2000 2000 2000 2000 2000 0 0 8 8 BYTE_ORDER_MSB_LAST ADDRESS_GRANULARITY_BYTE
      /end PROTOCOL_LAYER
      /begin DAQ
        DYNAMIC 0 3 0 OPTIMISATION_TYPE_DEFAULT ADDRESS_EXTENSION_FREE IDENTIFICATION_FIELD_TYPE_ABSOLUTE GRANULARITY_ODT_ENTRY_SIZE_DAQ_BYTE 1 OVERLOAD_INDICATION_EVENT
        /begin EVENT
          "10ms_Task" "10ms" 0 DAQ 1 10 6 0
        /end EVENT
      /end DAQ
      /begin XCP_ON_CAN
        0x0104
        CAN_ID_MASTER 0x100
        CAN_ID_SLAVE 0x101
        BAUDRATE 500000
      /end XCP_ON_CAN
    /end IF_DATA
    /begin COMPU_METHOD CM_RPM "Engine RPM"
      RAT_FUNC "%6.1" "rpm"
      COEFFS 0 4 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_FUEL "Fuel Mass"
      RAT_FUNC "%6.2" "mg/stk"
      COEFFS 0 100 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_TEMP "Temperature"
      RAT_FUNC "%5.1" "degC"
      COEFFS 0 10 400 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_UNUSED "Unused Conversion"
      IDENTICAL "%5.0" "-"
    /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_MAP_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CURVE_U16
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_VAL_F32
      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_AXIS_U16
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_UNUSED
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin AXIS_PTS Axis_RPM "RPM axis breakpoints"
      0x80040300 Eng_Speed_Rpm RL_AXIS_U16 0 CM_RPM 8 0 8000
    /end AXIS_PTS
    /begin AXIS_PTS Axis_Load "Load axis breakpoints"
      0x80040340 Coolant_Temp_C RL_AXIS_U16 0 CM_TEMP 4 -40 150
    /end AXIS_PTS
    /begin CHARACTERISTIC Fuel_Base_Map "Primary fuel injection map"
      MAP 0x80040100 RL_MAP_U16 0 CM_FUEL 0 120
      /begin AXIS_DESCR
        COM_AXIS Eng_Speed_Rpm CM_RPM 8 0 8000
        AXIS_PTS_REF Axis_RPM
      /end AXIS_DESCR
      /begin AXIS_DESCR
        COM_AXIS Coolant_Temp_C CM_TEMP 4 -40 150
        AXIS_PTS_REF Axis_Load
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Idle_Target_Val "Idle target rpm"
      VALUE 0x80040102 RL_VAL_F32 0 CM_RPM 500 2000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Ign_Spark_Curve "Ignition advance curve"
      CURVE 0x80040200 RL_CURVE_U16 0 CM_TEMP -10 60
      /begin AXIS_DESCR
        COM_AXIS Eng_Speed_Rpm CM_RPM 8 0 8000
        AXIS_PTS_REF Axis_RPM
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Orphan_Unmapped_Val "Unmapped parameter outside flash"
      VALUE 0x90001000 RL_VAL_F32 0 CM_RPM 0 100
    /end CHARACTERISTIC
    /begin MEASUREMENT Eng_Speed_Rpm "Engine rotational speed"
      UWORD CM_RPM 0 0 0 8000
      ECU_ADDRESS 0x70000010
    /end MEASUREMENT
    /begin MEASUREMENT Coolant_Temp_C "Coolant sensor temperature"
      SWORD CM_TEMP 0 0 -40 150
      ECU_ADDRESS 0x70000020
    /end MEASUREMENT
    /begin GROUP GRP_FUEL "Fuel subsystem group"
      ROOT
      /begin REF_CHARACTERISTIC
        Fuel_Base_Map
        Idle_Target_Val
      /end REF_CHARACTERISTIC
    /end GROUP
    /begin GROUP GRP_IGN "Ignition subsystem group"
      /begin REF_CHARACTERISTIC
        Ign_Spark_Curve
      /end REF_CHARACTERISTIC
      /begin REF_MEASUREMENT
        Eng_Speed_Rpm
      /end REF_MEASUREMENT
    /end GROUP
    /begin FUNCTION FN_INJECTION "Fuel injection function"
      /begin DEF_CHARACTERISTIC
        Fuel_Base_Map
      /end DEF_CHARACTERISTIC
      /begin IN_MEASUREMENT
        Eng_Speed_Rpm
      /end IN_MEASUREMENT
    /end FUNCTION
    /begin FUNCTION FN_THERMAL "Thermal control function"
      /begin DEF_CHARACTERISTIC
        Ign_Spark_Curve
      /end DEF_CHARACTERISTIC
      /begin OUT_MEASUREMENT
        Coolant_Temp_C
      /end OUT_MEASUREMENT
    /end FUNCTION
    /begin BLOB Cal_Blob "Calibration binary blob"
      0x80041000 64
    /end BLOB
  /end MODULE
/end PROJECT
"""


# ---------------------------------------------------------------------------
# Fixtures & shared assertion helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_a2l(tmp_path: Path) -> Path:
    """Write the realistic demo ASAP2 1.71 file inside tmp_path."""
    path = tmp_path / "ecu_demo.a2l"
    path.write_text(SAMPLE_A2L_TEXT, encoding="utf-8")
    return path


@pytest.fixture
def sample_report(sample_a2l: Path) -> A2LReport:
    """Analyze the demo A2L file via the real analyzer."""
    return analyze_a2l(sample_a2l)


class _ModalHarnessApp(App[None]):
    """Minimal Textual host capturing the ModalScreen[bool] dismiss result."""

    def __init__(self, screen: ModalScreen[bool]) -> None:
        super().__init__()
        self._target_screen = screen
        self.dismiss_results: list[bool | None] = []

    def on_mount(self) -> None:
        self.push_screen(self._target_screen, callback=self.dismiss_results.append)


def _iter_renderable_texts(renderable: object) -> list[Text]:
    """Extract Rich Text objects from a Text, Textual Content, Group, str, or renderable."""
    if renderable is None:
        return []
    if isinstance(renderable, Text):
        return list(renderable.split("\n"))
    # Textual 8 Static.render() returns textual.content.Content with spans; convert preserving styles.
    as_text_fn = getattr(renderable, "as_text", None)
    if callable(as_text_fn):
        converted = as_text_fn()
        if isinstance(converted, Text):
            return list(converted.split("\n"))
    if isinstance(renderable, str):
        return [Text(part) for part in renderable.split("\n")] if renderable else []
    sub = getattr(renderable, "renderables", None)
    if sub is not None:
        out: list[Text] = []
        for item in sub:
            out.extend(_iter_renderable_texts(item))
        return out
    buf = io.StringIO()
    console = Console(
        file=buf,
        width=240,
        force_terminal=False,
        color_system=None,
        soft_wrap=True,
    )
    console.print(renderable, end="")
    raw = buf.getvalue()
    return [Text(part) for part in raw.split("\n")] if raw else []


def _widget_lines(widget: Any) -> list[Text]:
    """Return rendered Rich Text lines for a widget or its children."""
    raw_content = getattr(widget, "content", None)
    if isinstance(raw_content, Text) and (raw_content.plain.strip() or raw_content.spans):
        return list(raw_content.split("\n"))
    render_fn = getattr(widget, "render", None)
    lines = _iter_renderable_texts(render_fn()) if callable(render_fn) else []
    if any(line.plain.strip() or line.spans for line in lines):
        return lines
    children = getattr(widget, "children", ())
    out: list[Text] = []
    for child in children:
        out.extend(_widget_lines(child))
    return out


def _widget_plain_text(widget: Any) -> str:
    """Return newline-joined plain text rendered by a widget."""
    return "\n".join(line.plain for line in _widget_lines(widget))


def _collect_style_strings(lines: Sequence[Text]) -> list[str]:
    """Collect base and span style strings across Rich Text objects."""
    styles: list[str] = []
    for line in lines:
        if line.style:
            styles.append(str(line.style))
        for span in line.spans:
            if span.style:
                styles.append(str(span.style))
    return styles


def _assert_no_hardcoded_bw(lines: Sequence[Text]) -> None:
    """Assert zero literal 'white' or 'black' styles appear in Rich Text renderables."""
    for st in _collect_style_strings(lines):
        assert not _BW_WORD_RE.search(st), f"Hardcoded black/white style found: {st!r}"


def _assert_no_markup_or_ctrl_leak(lines: Sequence[Text]) -> None:
    """Assert no injected red markup style and no line-separator/control leaks."""
    for st in _collect_style_strings(lines):
        assert not _RED_WORD_RE.search(st), f"Markup-injected red style found: {st!r}"
    for line in lines:
        plain = line.plain
        assert "\r" not in plain
        assert "\n" not in plain
        assert "\u2028" not in plain
        assert "\u2029" not in plain
        assert "\x1b" not in plain
        assert "\u202e" not in plain


def _assert_bounded_lines(
    lines: Sequence[Text],
    max_width: int,
    max_height: int | None = None,
) -> None:
    """Assert every line is a single-line Rich Text bounded by max_width and max_height."""
    if max_height is not None:
        assert len(lines) <= max_height, f"Expected <= {max_height} lines, got {len(lines)}"
    for idx, line in enumerate(lines):
        assert isinstance(line, Text), f"Line {idx} is not Rich Text: {type(line)}"
        width = cell_len(line.plain)
        assert width <= max_width, f"Line {idx} width {width} > {max_width}: {line.plain!r}"
        assert "\r" not in line.plain and "\n" not in line.plain
        assert "\u2028" not in line.plain and "\u2029" not in line.plain


def _has_braille_bar(text: str) -> bool:
    """Return True if text contains Braille dot-matrix bar glyphs."""
    return any(ch in ("⣿", "⡇", "⣀") for ch in text)


def _has_any_braille(text: str) -> bool:
    """Return True if text contains any Unicode Braille block character."""
    return any("\u2800" <= ch <= "\u28ff" for ch in text)


def _selected_line_text(widget: Any, selected_hex: str) -> str:
    """Return the plain text of the currently highlighted row in a rendered pane."""
    needle = selected_hex.lower()
    for line in _widget_lines(widget):
        if needle in str(line.style).lower():
            return line.plain
        for span in line.spans:
            if needle in str(span.style).lower():
                return line.plain
    return ""


async def _focus_pane(pilot: Any, screen: Any, pane_id: str) -> None:
    """Focus #a2l-tree or #a2l-center cleanly via Textual focus API."""
    screen.query_one(f"#{pane_id}").focus()
    await pilot.pause()


async def _navigate_tree_to(
    pilot: Any,
    screen: Any,
    needle: str,
    selected_hex: str,
    *,
    max_steps: int = 45,
) -> str:
    """Move #a2l-tree selection with k/j until the highlighted line contains needle."""
    await _focus_pane(pilot, screen, "a2l-tree")
    tree = screen.query_one("#a2l-tree")
    current = _selected_line_text(tree, selected_hex)
    if needle in current:
        return current

    # Walk up to top, checking along the way.
    prev = current
    stale = 0
    for _ in range(max_steps):
        await pilot.press("k")
        await pilot.pause()
        cur = _selected_line_text(tree, selected_hex)
        if needle in cur:
            return cur
        if cur == prev:
            stale += 1
            if stale >= 2:
                break
        else:
            stale = 0
            prev = cur

    # Walk down to bottom, checking every row.
    prev = _selected_line_text(tree, selected_hex)
    stale = 0
    for _ in range(max_steps):
        await pilot.press("j")
        await pilot.pause()
        cur = _selected_line_text(tree, selected_hex)
        if needle in cur:
            return cur
        if cur == prev:
            stale += 1
            if stale >= 2:
                break
        else:
            stale = 0
            prev = cur

    raise AssertionError(
        f"Tree row containing {needle!r} not found; tree text:\n{_widget_plain_text(tree)}"
    )


def _make_symbol(
    name: str,
    *,
    section: str = "CHARACTERISTIC",
    kind: str = "MAP",
    address: int | None = 0x80040100,
    length: int | None = 64,
    datatype: str = "UWORD",
    unit: str = "mg/stk",
    compu_method: str = "CM_FUEL",
    record_layout: str = "RL_MAP_U16",
    segment_name: str = "CAL_FLASH",
    description: str = "Synthetic parameter",
    axes: tuple[str, ...] = ("Axis_RPM",),
    groups: tuple[str, ...] = ("GRP_FUEL",),
    functions: tuple[str, ...] = ("FN_INJECTION",),
    overlap_count: int = 0,
    overlap_with: tuple[str, ...] = (),
    issue_codes: tuple[str, ...] = (),
    raw_snippet: str = "/begin CHARACTERISTIC Sym\n  MAP 0x80040100\n/end CHARACTERISTIC",
) -> SymbolReport:
    """Construct a synthetic SymbolReport for unit and scale tests."""
    return SymbolReport(
        name=name,
        section=section,
        kind=kind,
        address=address,
        length=length,
        datatype=datatype,
        unit=unit,
        lower_limit="0",
        upper_limit="100",
        compu_method=compu_method,
        record_layout=record_layout,
        memory_region="FLASH",
        segment_name=segment_name,
        endian="MSB_LAST",
        access="RW",
        virtual=False,
        symbol_link="",
        display_identifier="",
        description=description,
        axes=axes,
        axis_compu_refs=("CM_RPM",),
        groups=groups,
        functions=functions,
        overlap_count=overlap_count,
        overlap_with=overlap_with,
        issue_codes=issue_codes,
        line_start=10,
        line_end=15,
        raw_snippet=raw_snippet,
    )


# ---------------------------------------------------------------------------
# R-UI-001: Compact two-row executive KPI strip and modal chrome
# ---------------------------------------------------------------------------


def test_modal_header_kpi_strip_and_footer_content(sample_report: A2LReport) -> None:
    """Verify R-UI-001 modal header hint reservation, 2-row KPI telemetry, and status footer."""
    long_name = "very_long_ecu_calibration_module_" * 4 + "demo.a2l"
    assert len(long_name) >= 140

    hdr = render_modal_header(sample_report, long_name, 120, CORGI_PALETTE)
    _assert_bounded_lines([hdr], 120)
    assert hdr.no_wrap is True
    assert "A2L ANALYZER" in hdr.plain
    assert "[E Export]" in hdr.plain
    assert "[Esc Close]" in hdr.plain

    rows = build_kpi_strip(sample_report, 120, CORGI_PALETTE)
    assert len(rows) == 2
    _assert_bounded_lines(rows, 120)
    assert all(r.no_wrap is True for r in rows)

    row1, row2 = rows[0].plain, rows[1].plain
    assert f"ASAP2 {sample_report.asap2_version}" in row1
    assert sample_report.project_name in row1
    assert sample_report.module_name in row1
    assert sample_report.mod_common["BYTE_ORDER"] in row1
    assert f"{len(sample_report.segments)} Segs" in row1
    assert f"{len(sample_report.symbols)} Syms" in row1
    assert f"{len(sample_report.groups)} Grp/{len(sample_report.functions)} Fn" in row1
    assert f"{len(sample_report.compu_methods)} CM/{len(sample_report.record_layouts)} RL" in row1

    assert "OVL" in row2
    assert "UNMAP" in row2
    assert "orphan" in row2.lower()
    assert "ms" in row2
    assert "500,000" in row2 or "XCP" in row2

    footer = render_status_footer(
        "symbols", "center", "CURVE/MAP", "rpm", False, 120, CORGI_PALETTE
    )
    _assert_bounded_lines([footer], 120)
    assert footer.no_wrap is True
    assert "CURVE/MAP" in footer.plain
    assert "rpm" in footer.plain
    assert "[e] Export" in footer.plain
    assert "[Esc] Close" in footer.plain
    _assert_no_hardcoded_bw([hdr, *rows, footer])


def test_header_kpi_and_footer_width_bounded_long_names(sample_report: A2LReport) -> None:
    """Verify R-UI-001 header, KPI strip, and footer clamp cleanly at 120, 150, and edge widths."""
    long_report = A2LReport(
        filename="x" * 160 + ".a2l",
        asap2_version="1.71",
        project_name="VeryLongProjectIdentifier_" * 4,
        module_name="VeryLongModuleIdentifier_" * 4,
        parse_ms=18.4,
        mod_common={"BYTE_ORDER": "MSB_LAST"},
        segments=list(sample_report.segments),
        symbols=list(sample_report.symbols),
        groups=list(sample_report.groups),
        functions=list(sample_report.functions),
        compu_methods=list(sample_report.compu_methods),
        record_layouts=list(sample_report.record_layouts),
        protocol=ProtocolReport(
            if_data_count=1,
            xcp_can={"BAUDRATE": "500,000 bps · EXTRA_LONG_PROTOCOL_TAG_" * 3},
        ),
        findings=list(sample_report.findings),
    )

    for width in (120, 150):
        hdr = render_modal_header(long_report, long_report.filename, width, CORGI_PALETTE)
        rows = build_kpi_strip(long_report, width, CORGI_PALETTE)
        footer = render_status_footer(
            "symbols", "center", "CURVE/MAP", "long_query_" * 8, True, width, CORGI_PALETTE
        )
        _assert_bounded_lines([hdr], width)
        assert "[E Export]" in hdr.plain
        assert "[Esc Close]" in hdr.plain
        assert len(rows) == 2
        _assert_bounded_lines(rows, width)
        # Counts and audit badges must remain visible even with long project/module/XCP names.
        assert f"{len(long_report.symbols)} Syms" in rows[0].plain
        assert "OVL" in rows[1].plain
        assert "UNMAP" in rows[1].plain
        _assert_bounded_lines([footer], width)

    # Extreme and bool width clamping (20..512, bool fallback 80).
    for raw_w, expected_max in (
        (5, MIN_DOSSIER_WIDTH),
        (True, 80),
        (9999, MAX_RENDER_WIDTH),
    ):
        hdr = render_modal_header(long_report, long_report.filename, raw_w, CORGI_PALETTE)
        rows = build_kpi_strip(long_report, raw_w, CORGI_PALETTE)
        footer = render_status_footer("overview", "tree", "ALL", "", False, raw_w, CORGI_PALETTE)
        _assert_bounded_lines([hdr, *rows, footer], expected_max)


def test_header_and_kpi_untrusted_markup_and_u2028_safe() -> None:
    """Verify R-UI-001 treats untrusted Rich markup and Unicode line separators literally."""
    hostile_report = A2LReport(
        filename="[bold red]PWN[/]\u2028\u2029.a2l",
        asap2_version="1.71",
        project_name="[bold red]PROJ[/]\u2028",
        module_name="[bold red]MOD[/]\u2029\r\n",
        parse_ms=7.0,
        mod_common={"BYTE_ORDER": "MSB_LAST"},
        protocol=ProtocolReport(
            if_data_count=1,
            xcp_can={"BAUDRATE": "[bold red]500k[/]\u2028\x1b[31m"},
        ),
    )

    hdr = render_modal_header(hostile_report, hostile_report.filename, 140, CORGI_PALETTE)
    rows = build_kpi_strip(hostile_report, 140, CORGI_PALETTE)
    footer = render_status_footer(
        "symbols", "center", "ALL", "[bold red]Q[/]\u2028", False, 140, CORGI_PALETTE
    )

    _assert_bounded_lines([hdr, *rows, footer], 140)
    _assert_no_markup_or_ctrl_leak([hdr, *rows, footer])
    assert "[bold red]PWN[/]" in hdr.plain
    assert "[bold red]PROJ[/]" in rows[0].plain
    assert "[bold red]Q[/]" in footer.plain


def test_header_and_kpi_three_host_palettes_no_bw_unmutated(sample_report: A2LReport) -> None:
    """Verify R-UI-001 applies Corgi, Darkside, and Light Ledger palettes without white/black or mutation."""
    for name, raw_pal in ALL_HOST_PALETTES:
        proxy = MappingProxyType(dict(raw_pal))
        hdr = render_modal_header(sample_report, sample_report.filename, 120, proxy)
        rows = build_kpi_strip(sample_report, 120, proxy)
        footer = render_status_footer("overview", "tree", "ALL", "", False, 120, proxy)
        all_lines = [hdr, *rows, footer]
        _assert_no_hardcoded_bw(all_lines)
        joined_styles = " ".join(_collect_style_strings(all_lines)).lower()
        palette_hexes = {v.lower() for v in raw_pal.values()}
        matched = [hx for hx in palette_hexes if hx in joined_styles]
        assert matched, f"Expected resolved {name} palette hexes in rendered styles: {joined_styles!r}"
        assert dict(proxy) == raw_pal


def test_header_and_kpi_empty_and_nonfinite_report_safe() -> None:
    """Verify R-UI-001 handles empty A2LReport, report=None, and non-finite parse_ms safely."""
    hdr_none = render_modal_header(None, "empty.a2l", 120, CORGI_PALETTE)
    _assert_bounded_lines([hdr_none], 120)
    assert "[Esc Close]" in hdr_none.plain

    for bad_ms in (float("nan"), float("inf"), float("-inf"), -12.5):
        empty = A2LReport(parse_ms=bad_ms)
        hdr = render_modal_header(empty, "", 120, CORGI_PALETTE)
        rows = build_kpi_strip(empty, 120, CORGI_PALETTE)
        assert len(rows) == 2
        _assert_bounded_lines([hdr, *rows], 120)
        row2_lower = rows[1].plain.lower()
        assert "0ms" in row2_lower
        assert "nan" not in row2_lower
        assert "inf" not in row2_lower
        assert "no xcp" in row2_lower


# ---------------------------------------------------------------------------
# R-UI-002: Collapsible ASAP2 structural tree navigation
# ---------------------------------------------------------------------------


def test_tree_entries_domain_lists_unique_keys_and_empty_non_expandable(
    sample_report: A2LReport,
) -> None:
    """Verify R-UI-002 builds domain tree entries with unique index-disambiguated keys and empty guards."""
    # None expanded_branches hides all branch children cleanly.
    collapsed = build_tree_entries(sample_report, None)
    assert all(isinstance(e, TreeEntry) for e in collapsed)
    keys = [e.key for e in collapsed]
    assert len(keys) == len(set(keys))
    expected_sections = {
        "root:project",
        "root:module",
        "sec:overview",
        "sec:symbols",
        "sec:groups",
        "sec:functions",
        "sec:compu",
        "sec:layouts",
        "sec:protocol",
        "sec:audit",
    }
    assert expected_sections.issubset(set(keys))
    assert all(e.scope_kind == "" for e in collapsed)

    # Duplicate segment/group/function names must still produce globally unique keys.
    dup_seg = MemorySegmentReport("DUP_SEG", "DATA", "FLASH", 0x1000, 0x100, 0x1100, None, 1, 4, 1.5, 0, 1, 2)
    dup_grp = HierarchyNode("GROUP", "DUP_GRP", "", False, (), (), (), (), (), (), 1, 2)
    dup_fn = HierarchyNode("FUNCTION", "DUP_FN", "", False, (), (), (), (), (), (), 1, 2)
    dup_report = A2LReport(
        project_name="P",
        module_name="M",
        segments=[dup_seg, dup_seg],
        groups=[dup_grp, dup_grp],
        functions=[dup_fn, dup_fn],
    )
    expanded = build_tree_entries(dup_report, {"sec:overview", "sec:groups", "sec:functions"})
    exp_keys = [e.key for e in expanded]
    assert len(exp_keys) == len(set(exp_keys)), f"Duplicate tree keys found: {exp_keys}"
    seg_children = [e for e in expanded if e.scope_kind == "segment"]
    grp_children = [e for e in expanded if e.scope_kind == "group"]
    fn_children = [e for e in expanded if e.scope_kind == "function"]
    assert len(seg_children) == 2 and all(e.section == "symbols" and e.key.startswith("seg:") for e in seg_children)
    assert len(grp_children) == 2 and all(e.section == "symbols" and e.key.startswith("grp:") for e in grp_children)
    assert len(fn_children) == 2 and all(e.section == "symbols" and e.key.startswith("fn:") for e in fn_children)

    # Empty report sets expandable=False on all empty domain branches.
    empty_entries = build_tree_entries(A2LReport(), {"sec:overview", "sec:groups", "sec:functions"})
    by_key = {e.key: e for e in empty_entries}
    assert by_key["sec:overview"].expandable is False
    assert by_key["sec:groups"].expandable is False
    assert by_key["sec:functions"].expandable is False


async def test_tree_branch_expand_collapse_toggle_live(sample_a2l: Path) -> None:
    """Verify R-UI-002 enter and space toggle branch expansion inside live #a2l-tree."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        tree = screen.query_one("#a2l-tree")
        await _navigate_tree_to(pilot, screen, "GROUP", CORGI_PALETTE["selected"])

        before = _widget_plain_text(tree)
        had_child = "GRP_FUEL" in before

        await pilot.press("enter")
        await pilot.pause()
        after_enter = _widget_plain_text(tree)
        assert ("GRP_FUEL" in after_enter) is (not had_child)

        await pilot.press("space")
        await pilot.pause()
        after_space = _widget_plain_text(tree)
        assert ("GRP_FUEL" in after_space) is had_child


async def test_tree_section_routing_switches_center_view_live(
    sample_a2l: Path,
    sample_report: A2LReport,
) -> None:
    """Verify R-UI-002 selecting tree domain sections routes center view to matching section."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        center = screen.query_one("#a2l-center")

        routes: tuple[tuple[str, str], ...] = (
            ("COMPU_METHOD", sample_report.compu_methods[0].name),
            ("RECORD_LAYOUT", sample_report.record_layouts[0].name),
            ("XCP", "500,000"),
            ("AUDIT", sample_report.findings[0].code),
            ("SYMBOLS", sample_report.symbols[0].name),
        )
        for tree_label, expected_content in routes:
            await _navigate_tree_to(pilot, screen, tree_label, CORGI_PALETTE["selected"])
            center_text = _widget_plain_text(center)
            if expected_content not in center_text:
                await pilot.press("enter")
                await pilot.pause()
                center_text = _widget_plain_text(center)
            assert expected_content in center_text, (
                f"Expected {expected_content!r} in center view after selecting {tree_label!r}, "
                f"got:\n{center_text}"
            )


async def test_tree_child_scopes_symbols_to_segment_group_function_live(
    sample_a2l: Path,
) -> None:
    """Verify R-UI-002 selecting GROUP, FUNCTION, and MEMORY_SEGMENT tree children scopes Symbols view."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        tree = screen.query_one("#a2l-tree")
        center = screen.query_one("#a2l-center")

        scope_checks = (
            ("GROUP", "GRP_FUEL", "Fuel_Base_Map", "Coolant_Temp_C"),
            ("FUNCTION", "FN_INJECTION", "Fuel_Base_Map", "Ign_Spark_Curve"),
            ("MEMORY_SEGMENT", "RAM_MEAS", "Eng_Speed_Rpm", "Fuel_Base_Map"),
        )
        for branch_label, child_label, must_include, must_exclude in scope_checks:
            await _navigate_tree_to(pilot, screen, branch_label, CORGI_PALETTE["selected"])
            if child_label not in _widget_plain_text(tree):
                await pilot.press("enter")
                await pilot.pause()
            await _navigate_tree_to(pilot, screen, child_label, CORGI_PALETTE["selected"])
            center_text = _widget_plain_text(center)
            if must_include not in center_text:
                await pilot.press("enter")
                await pilot.pause()
                center_text = _widget_plain_text(center)
            stream_rows = center_text.split("── PARAM", 1)[0]
            assert must_include in stream_rows, (
                f"Expected scoped symbol {must_include!r} for {child_label!r}, got:\n{stream_rows}"
            )
            assert must_exclude not in stream_rows, (
                f"Unscoped symbol {must_exclude!r} leaked under {child_label!r}:\n{stream_rows}"
            )


def test_render_asap2_tree_width_height_bounded_and_focused(sample_report: A2LReport) -> None:
    """Verify R-UI-002 render_asap2_tree clamps width/height/cursor and paints host selected style."""
    entries = build_tree_entries(sample_report, {"sec:overview", "sec:groups", "sec:functions"})
    lines_focused = render_asap2_tree(entries, 2, 30, 12, CORGI_PALETTE, focused=True)
    lines_blurred = render_asap2_tree(entries, 2, 30, 12, CORGI_PALETTE, focused=False)

    _assert_bounded_lines(lines_focused, 30, 12)
    _assert_bounded_lines(lines_blurred, 30, 12)
    _assert_no_hardcoded_bw(lines_focused)
    assert "FOCUSED" in lines_focused[0].plain
    assert "FOCUSED" not in lines_blurred[0].plain

    joined_styles = " ".join(_collect_style_strings(lines_focused)).lower()
    assert CORGI_PALETTE["selected"].lower() in joined_styles

    # Out-of-bounds cursor and extreme tiny/bool clamps do not crash.
    tiny = render_asap2_tree(entries, 999, 10, 4, CORGI_PALETTE, focused=False)
    _assert_bounded_lines(tiny, MIN_DOSSIER_WIDTH, 4)


# ---------------------------------------------------------------------------
# R-UI-003: Overview and audit Braille dot-matrix gauges
# ---------------------------------------------------------------------------


def test_overview_braille_atlas_and_segment_bars(sample_report: A2LReport) -> None:
    """Verify R-UI-003 Overview renders Braille spatial memory atlas and segment Braille dot-matrix bars."""
    lines, _ = render_center_view(sample_report, "overview", 90, 48, CORGI_PALETTE)
    _assert_bounded_lines(lines, 90, 48)
    _assert_no_hardcoded_bw(lines)

    plain_lines = [line.plain for line in lines]
    joined = "\n".join(plain_lines)
    assert "ADDR ATLAS" in joined or _has_any_braille(joined)
    assert "CAL_FLASH" in joined
    assert "RAM_MEAS" in joined

    segment_lines = [ln for ln in plain_lines if "CAL_FLASH" in ln or "RAM_MEAS" in ln]
    assert segment_lines
    assert any(_has_braille_bar(ln) for ln in segment_lines) or _has_braille_bar(joined)

    styles = " ".join(_collect_style_strings(lines)).lower()
    assert CORGI_PALETTE["track"].lower() in styles


def test_overview_symbol_composition_braille_bars(sample_report: A2LReport) -> None:
    """Verify R-UI-003 Overview renders symbol composition Braille bars and protocol/system constants."""
    lines, _ = render_center_view(sample_report, "overview", 92, 60, LEDGER_PALETTE)
    _assert_bounded_lines(lines, 92, 60)
    _assert_no_hardcoded_bw(lines)

    plain_lines = [line.plain for line in lines]
    joined = "\n".join(plain_lines)

    # At least two distinct braille-bar lines must exist across segments + symbol composition.
    braille_bar_lines = [ln for ln in plain_lines if _has_braille_bar(ln)]
    assert len(braille_bar_lines) >= 2, f"Expected multiple Braille gauge rows, got:\n{joined}"

    for kind_name in ("MAP", "CURVE", "MEASUREMENT", "AXIS_PTS"):
        assert kind_name in joined, f"Missing symbol composition kind {kind_name!r} in:\n{joined}"

    assert "SC_CYLINDERS" in joined or "XCP" in joined or "500,000" in joined


def test_audit_view_braille_category_bars_and_findings(sample_report: A2LReport) -> None:
    """Verify R-UI-003 Audit view renders Braille category bars and real AuditFinding items."""
    lines, count = render_center_view(sample_report, "audit", 90, 40, DARKSIDE_PALETTE)
    assert count == len(sample_report.findings)
    _assert_bounded_lines(lines, 90, 40)
    _assert_no_hardcoded_bw(lines)

    joined = "\n".join(line.plain for line in lines)
    assert _has_braille_bar(joined), f"Expected Braille dot-matrix bars in Audit view:\n{joined}"
    for finding in sample_report.findings:
        assert finding.code in joined, f"Missing finding code {finding.code!r} in:\n{joined}"


def test_overview_and_audit_narrow_width_and_height_bounded(sample_report: A2LReport) -> None:
    """Verify R-UI-003 Overview and Audit views stay strictly bounded at narrow widths and tiny heights."""
    for section in ("overview", "audit"):
        for width in (40, 60, 80):
            for height in (8, 14, 30):
                lines, _ = render_center_view(sample_report, section, width, height, CORGI_PALETTE)
                _assert_bounded_lines(lines, width, height)


# ---------------------------------------------------------------------------
# R-UI-004: Filterable symbol stream, expanded parameter record, and raw A2L snippet
# ---------------------------------------------------------------------------


async def test_symbol_category_filter_and_live_cycle(
    sample_a2l: Path,
    sample_report: A2LReport,
) -> None:
    """Verify R-UI-004 filter_symbols categories, fallback, and live 'f' shortcut cycling."""
    assert SYMBOL_FILTERS == ("ALL", "CURVE/MAP", "MEASUREMENT", "AXIS_PTS", "ISSUES")

    all_syms = filter_symbols(sample_report, "ALL")
    assert len(all_syms) == len(sample_report.symbols)

    curves = filter_symbols(sample_report, "CURVE/MAP")
    assert {s.name for s in curves} == {"Fuel_Base_Map", "Ign_Spark_Curve"}

    meas = filter_symbols(sample_report, "MEASUREMENT")
    assert {s.name for s in meas} == {"Eng_Speed_Rpm", "Coolant_Temp_C"}

    axes = filter_symbols(sample_report, "AXIS_PTS")
    assert {s.name for s in axes} == {"Axis_RPM", "Axis_Load"}

    issues = filter_symbols(sample_report, "ISSUES")
    expected_issues = {s.name for s in sample_report.symbols if s.issue_codes or s.overlap_count > 0}
    assert expected_issues
    assert {s.name for s in issues} == expected_issues

    # Invalid category falls back to ALL; invalid scope_kind is ignored.
    assert [s.name for s in filter_symbols(sample_report, "BOGUS_CAT")] == [s.name for s in all_syms]
    assert [
        s.name for s in filter_symbols(sample_report, "ALL", scope_kind="bogus", scope_name="GRP_FUEL")
    ] == [s.name for s in all_syms]

    # Live Pilot 'f' cycling in Symbols view.
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("2")
        await pilot.pause()
        center = screen.query_one("#a2l-center")
        footer = screen.query_one("#a2l-footer")

        # Cycle through CURVE/MAP -> MEASUREMENT -> AXIS_PTS -> ISSUES -> ALL.
        expected_cycle = (
            ("CURVE/MAP", "Fuel_Base_Map", "Eng_Speed_Rpm"),
            ("MEASUREMENT", "Eng_Speed_Rpm", "Fuel_Base_Map"),
            ("AXIS_PTS", "Axis_RPM", "Fuel_Base_Map"),
            ("ISSUES", "Orphan_Unmapped_Val", "Eng_Speed_Rpm"),
            ("ALL", "Fuel_Base_Map", ""),
        )
        for cat_label, present_sym, absent_sym in expected_cycle:
            await pilot.press("f")
            await pilot.pause()
            ft_text = _widget_plain_text(footer)
            ct_text = _widget_plain_text(center)
            stream_rows = ct_text.split("── PARAM", 1)[0]
            assert cat_label in ft_text or cat_label in ct_text
            assert present_sym in stream_rows
            if absent_sym:
                assert absent_sym not in stream_rows


def test_symbol_case_insensitive_search_fields(sample_report: A2LReport) -> None:
    """Verify R-UI-004 filter_symbols matches name, description, unit, address, and scopes case-insensitively."""
    assert {s.name for s in filter_symbols(sample_report, query="FUEL_BASE")} == {"Fuel_Base_Map"}
    assert {s.name for s in filter_symbols(sample_report, query="ROTATIONAL SPEED")} == {"Eng_Speed_Rpm"}
    assert {s.name for s in filter_symbols(sample_report, query="MG/STK")} == {"Fuel_Base_Map"}
    assert {s.name for s in filter_symbols(sample_report, query="80040200")} == {"Ign_Spark_Curve"}
    assert {s.name for s in filter_symbols(sample_report, query="rl_map_u16")} == {"Fuel_Base_Map"}

    # Scopes narrow matches cleanly.
    assert {
        s.name for s in filter_symbols(sample_report, scope_kind="group", scope_name="GRP_FUEL")
    } == {"Fuel_Base_Map", "Idle_Target_Val"}
    assert {
        s.name for s in filter_symbols(sample_report, scope_kind="function", scope_name="FN_INJECTION")
    } == {"Fuel_Base_Map", "Eng_Speed_Rpm"}
    assert {
        s.name for s in filter_symbols(sample_report, scope_kind="segment", scope_name="RAM_MEAS")
    } == {"Eng_Speed_Rpm", "Coolant_Temp_C"}


def test_param_card_expanded_record_fields(sample_report: A2LReport) -> None:
    """Verify R-UI-004 render_param_card renders all expanded parameter fields bounded strictly to width."""
    fuel_sym = next(s for s in sample_report.symbols if s.name == "Fuel_Base_Map")
    lines = render_param_card(fuel_sym, 76, CORGI_PALETTE)
    _assert_bounded_lines(lines, 76)
    _assert_no_hardcoded_bw(lines)

    joined = "\n".join(line.plain for line in lines)
    assert fuel_sym.name in joined
    assert fuel_sym.kind in joined
    assert "80040100" in joined.lower()
    assert fuel_sym.datatype in joined
    assert fuel_sym.lower_limit in joined and fuel_sym.upper_limit in joined
    assert fuel_sym.compu_method in joined
    assert fuel_sym.record_layout in joined
    assert fuel_sym.segment_name in joined
    assert fuel_sym.unit in joined
    assert "Axis_RPM" in joined
    assert "/begin CHARACTERISTIC" in joined


def test_param_card_sanitized_snippet_and_large_windowed_stream() -> None:
    """Verify R-UI-004 sanitizes raw A2L snippets and windows 2,500 symbols under 0.5s."""
    hostile_sym = _make_symbol(
        "Hostile_Sym",
        description="[bold red]BAD_DESC[/]\u2028",
        raw_snippet=(
            "/begin CHARACTERISTIC Hostile_Sym\n"
            "  [bold red]PWN[/]\u2028\u2029\x1b[31mBOOM\x1b[0m\n"
            + "\n".join(f"  LINE_{i}" for i in range(40))
            + "\n/end CHARACTERISTIC"
        ),
    )
    card_lines = render_param_card(hostile_sym, 84, CORGI_PALETTE, max_snippet_lines=999)
    _assert_bounded_lines(card_lines, 84)
    _assert_no_markup_or_ctrl_leak(card_lines)
    joined_card = "\n".join(line.plain for line in card_lines)
    assert "[bold red]PWN[/]" in joined_card
    # Snippet lines must be clamped to MAX_SNIPPET_LINES (24), so LINE_39 must not appear.
    assert f"LINE_{MAX_SNIPPET_LINES + 10}" not in joined_card

    # max_snippet_lines=0 omits raw snippet lines cleanly.
    no_snip = render_param_card(hostile_sym, 84, CORGI_PALETTE, max_snippet_lines=0)
    _assert_bounded_lines(no_snip, 84)
    assert "LINE_0" not in "\n".join(line.plain for line in no_snip)

    # Large 2,500-symbol synthetic report renders windowed fast (< 0.5s) and bounded to height.
    big_symbols = [
        _make_symbol(
            f"Sym_{i:04d}",
            address=0x80040000 + i * 4,
            length=4,
            kind="VALUE",
            description=f"Generated symbol {i}",
            raw_snippet=f"/begin CHARACTERISTIC Sym_{i:04d}\n/end CHARACTERISTIC",
        )
        for i in range(2500)
    ]
    big_report = A2LReport(
        filename="large.a2l",
        asap2_version="1.71",
        project_name="BigProj",
        module_name="BigMod",
        symbols=big_symbols,
    )
    t0 = time.perf_counter()
    lines, total_count = render_center_view(
        big_report, "symbols", 88, 28, CORGI_PALETTE, cursor_idx=1250
    )
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5, f"Windowed 2,500-symbol render took {elapsed:.3f}s (>= 0.5s)"
    assert total_count == 2500
    _assert_bounded_lines(lines, 88, 28)
    joined_stream = "\n".join(line.plain for line in lines)
    assert "Sym_1250" in joined_stream
    assert "Sym_0000" not in joined_stream
    assert "Sym_2499" not in joined_stream


def test_symbols_empty_filter_match_fallback(sample_report: A2LReport) -> None:
    """Verify R-UI-004 empty filter match returns count 0 and renders a clean bounded fallback."""
    lines, count = render_center_view(
        sample_report,
        "symbols",
        80,
        24,
        CORGI_PALETTE,
        search_query="NO_SUCH_SYMBOL_XYZ_999",
    )
    assert count == 0
    assert len(lines) >= 1
    _assert_bounded_lines(lines, 80, 24)
    joined = "\n".join(line.plain for line in lines)
    assert joined.strip() != ""
    assert "Fuel_Base_Map" not in joined


# ---------------------------------------------------------------------------
# R-UI-005: Responsive right cross-reference dock folding below 132 columns
# ---------------------------------------------------------------------------


async def test_right_dock_visible_with_crossrefs_at_150x44(sample_a2l: Path) -> None:
    """Verify R-UI-005 displays #a2l-right at 150x44 with active symbol cross-references."""
    assert RIGHT_DOCK_MIN_WIDTH == 132
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        right = screen.query_one("#a2l-right")
        assert right.display is True

        # Switch to Symbols view and filter specifically to Fuel_Base_Map so it is active.
        await pilot.press("2")
        await pilot.pause()
        await pilot.press("/")
        await pilot.pause()
        await pilot.press(*list("fuel"))
        await pilot.press("enter")
        await pilot.pause()

        right_text = _widget_plain_text(right)
        assert "CM_FUEL" in right_text
        assert "RL_MAP_U16" in right_text
        assert "CAL_FLASH" in right_text
        assert "GRP_FUEL" in right_text
        assert "FN_INJECTION" in right_text
        assert _has_braille_bar(right_text)


async def test_right_dock_hidden_at_120x34(sample_a2l: Path) -> None:
    """Verify R-UI-005 hides #a2l-right below 132 cols while keeping tree and center unclipped."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(120, 34)) as pilot:
        await pilot.pause()
        tree = screen.query_one("#a2l-tree")
        center = screen.query_one("#a2l-center")
        right = screen.query_one("#a2l-right")

        assert right.display is False
        assert tree.display is True
        assert center.display is True
        assert tree.region.width > 0
        assert center.region.width > 0
        assert tree.region.right <= 120
        assert center.region.right <= 120


async def test_right_dock_toggles_on_dynamic_resize(sample_a2l: Path) -> None:
    """Verify R-UI-005 toggles #a2l-right.display cleanly across dynamic terminal resizes."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        right = screen.query_one("#a2l-right")
        assert right.display is True

        await pilot.resize_terminal(120, 34)
        await pilot.pause()
        assert right.display is False

        await pilot.resize_terminal(150, 44)
        await pilot.pause()
        assert right.display is True


def test_render_right_crossrefs_content_braille_and_caps(sample_report: A2LReport) -> None:
    """Verify R-UI-005 render_right_crossrefs shows formula/layout/Braille bar and enforces caps."""
    fuel_sym = next(s for s in sample_report.symbols if s.name == "Fuel_Base_Map")
    lines = render_right_crossrefs(sample_report, fuel_sym, 36, CORGI_PALETTE)
    _assert_bounded_lines(lines, 36, 48)
    _assert_no_hardcoded_bw(lines)

    joined = "\n".join(line.plain for line in lines)
    assert fuel_sym.compu_method in joined
    assert fuel_sym.record_layout in joined
    assert fuel_sym.segment_name in joined
    assert "GRP_FUEL" in joined
    assert "FN_INJECTION" in joined
    assert "Idle_Target_Val" in joined
    assert "ADDR_OVERLAP" in joined
    assert _has_braille_bar(joined)
    assert "S19" not in joined.upper()

    # Cap verification: >6 groups, >6 functions, >6 overlap peers capped with +N more and <= 48 lines.
    crowded_sym = _make_symbol(
        "Crowded_Sym",
        compu_method="CM_FUEL",
        record_layout="RL_MAP_U16",
        segment_name="CAL_FLASH",
        groups=tuple(f"GRP_{i:02d}" for i in range(12)),
        functions=tuple(f"FN_{i:02d}" for i in range(10)),
        overlap_count=9,
        overlap_with=tuple(f"PEER_{i:02d}" for i in range(9)),
        issue_codes=("ADDR_OVERLAP", "UNMAPPED_ADDR"),
    )
    capped_lines = render_right_crossrefs(sample_report, crowded_sym, 34, CORGI_PALETTE)
    _assert_bounded_lines(capped_lines, 34, 48)
    joined_capped = "\n".join(line.plain for line in capped_lines)
    assert "GRP_11" not in joined_capped
    assert "+6 more" in joined_capped
    assert "FN_09" not in joined_capped
    assert "+4 more" in joined_capped
    assert "PEER_08" not in joined_capped
    assert "+3 more" in joined_capped

    # active_sym=None renders safely without crashing.
    none_lines = render_right_crossrefs(sample_report, None, 32, CORGI_PALETTE)
    _assert_bounded_lines(none_lines, 32, 48)


# ---------------------------------------------------------------------------
# R-UI-006: Non-blocking slide-down export bar and safe atomic export
# ---------------------------------------------------------------------------


async def test_export_bar_render_and_live_toggle(sample_a2l: Path) -> None:
    """Verify R-UI-006 render_export_bar 2-line chrome and live 'e' toggle behavior."""
    keys_in_specs = [spec[0] for spec in EXPORT_FORMAT_SPECS]
    assert keys_in_specs == ["H", "M", "C", "X"]

    bar_lines = render_export_bar(
        "html",
        "/tmp/ecu_report.html",
        "Exported [bold red]12.4K[/]\u2028",
        "ok",
        120,
        CORGI_PALETTE,
    )
    assert len(bar_lines) == 2
    _assert_bounded_lines(bar_lines, 120)
    _assert_no_hardcoded_bw(bar_lines)
    _assert_no_markup_or_ctrl_leak(bar_lines)
    line1, line2 = bar_lines[0].plain, bar_lines[1].plain
    for pill in ("[H]", "[M]", "[C]", "[X]", "[W]"):
        assert pill in line1
    assert "/tmp/ecu_report.html" in line2
    assert "[bold red]12.4K[/]" in line2

    # Invalid format and status_kind normalize cleanly without crashing.
    norm_lines = render_export_bar("bogus_fmt", "/tmp/out.html", "", "bogus_status", 100, CORGI_PALETTE)
    assert len(norm_lines) == 2
    _assert_bounded_lines(norm_lines, 100)

    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        export_bar = screen.query_one("#a2l-export-bar")
        assert export_bar.display is False

        await pilot.press("e")
        await pilot.pause()
        assert export_bar.display is True

        await pilot.press("e")
        await pilot.pause()
        assert export_bar.display is False


async def test_export_bar_atomic_html_md_csv_json_and_dismiss_true(
    sample_a2l: Path,
    tmp_path: Path,
) -> None:
    """Verify R-UI-006 writes real HTML, Markdown, CSV, and JSON files atomically and dismisses with True."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("e")
        await pilot.pause()
        path_input = screen.query_one("#a2l-export-path", Input)
        chrome = screen.query_one("#a2l-export-chrome")

        format_checks = (
            ("h", ".html", lambda txt: "<html" in txt.lower() and "Fuel_Base_Map" in txt),
            ("m", ".md", lambda txt: "#" in txt and "Fuel_Base_Map" in txt),
            ("c", ".csv", lambda txt: "," in txt and "Fuel_Base_Map" in txt),
            (
                "x",
                ".json",
                lambda txt: isinstance(json.loads(txt), dict) and "symbols" in json.loads(txt),
            ),
        )

        written_paths: list[Path] = []
        for shortcut, suffix, validator in format_checks:
            await pilot.press(shortcut)
            await pilot.pause()
            target = Path(path_input.value)
            assert target.parent.resolve() == tmp_path.resolve()
            assert target.suffix == suffix
            await pilot.press("w")
            await pilot.pause()
            assert target.is_file(), f"Export file not created for {shortcut}: {target}"
            content = target.read_text(encoding="utf-8")
            assert validator(content), f"Invalid exported {suffix} content"
            assert _widget_plain_text(chrome).strip() != ""
            written_paths.append(target)

        assert len(written_paths) == 4

        # First escape closes export bar; second escape dismisses screen returning True.
        await pilot.press("escape")
        await pilot.pause()
        assert screen.query_one("#a2l-export-bar").display is False
        assert isinstance(app.screen, A2LInspectorScreen)

        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [True]


async def test_export_bar_preserves_selection_and_non_colliding_jk(sample_a2l: Path) -> None:
    """Verify R-UI-006 opening export bar preserves selection and lets j/k continue navigating."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        tree = screen.query_one("#a2l-tree")
        await _navigate_tree_to(pilot, screen, "SYMBOLS", CORGI_PALETTE["selected"])
        sel_before = _selected_line_text(tree, CORGI_PALETTE["selected"])

        await pilot.press("e")
        await pilot.pause()
        assert screen.query_one("#a2l-export-bar").display is True
        assert not isinstance(screen.focused, Input)
        assert _selected_line_text(tree, CORGI_PALETTE["selected"]) == sel_before

        # j/k must still navigate tree cursor while export bar is open (no collision with JSON 'x').
        await pilot.press("j")
        await pilot.pause()
        sel_after_j = _selected_line_text(tree, CORGI_PALETTE["selected"])
        assert sel_after_j != sel_before

        await pilot.press("k")
        await pilot.pause()
        assert _selected_line_text(tree, CORGI_PALETTE["selected"]) == sel_before


async def test_export_bar_bad_path_and_unloaded_report_sanitized_error(
    sample_a2l: Path,
    tmp_path: Path,
) -> None:
    """Verify R-UI-006 bad output paths and unloaded reports fail cleanly with sanitized status and False."""
    # Case 1: Bad output path (directory path and NUL/ANSI path) on loaded report.
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("e")
        await pilot.pause()
        path_input = screen.query_one("#a2l-export-path", Input)
        chrome = screen.query_one("#a2l-export-chrome")

        path_input.value = str(tmp_path)
        await pilot.pause()
        await pilot.press("w")
        await pilot.pause()
        chrome_text = _widget_plain_text(chrome)
        assert chrome_text.strip() != ""
        assert "Traceback" not in chrome_text

        # Path containing NUL and ANSI sequences must be rejected and sanitized.
        bad_res = screen.action_run_export("json", Path(str(tmp_path / "bad\x00\x1b[31m.json")))
        await pilot.pause()
        assert bad_res is False
        _assert_no_markup_or_ctrl_leak(_widget_lines(chrome))
        assert "\x00" not in _widget_plain_text(chrome)

        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [False]

    # Case 2: Unloaded/error report refuses export cleanly without crashing.
    missing = tmp_path / "does_not_exist.a2l"
    err_screen = A2LInspectorScreen(missing, pal=CORGI_PALETTE)
    err_app = _ModalHarnessApp(err_screen)
    async with err_app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        assert err_screen.action_run_export("html", tmp_path / "should_not_exist.html") is False
        assert not (tmp_path / "should_not_exist.html").exists()

        await pilot.press("e")
        await pilot.pause()
        await pilot.press("w")
        await pilot.pause()
        assert not (tmp_path / "does_not_exist_report.html").exists()

        await pilot.press("escape")
        await pilot.pause()
        if isinstance(err_app.screen, A2LInspectorScreen):
            await pilot.press("escape")
            await pilot.pause()
        assert err_app.dismiss_results == [False]


async def test_export_path_input_suppresses_shortcuts(sample_a2l: Path) -> None:
    """Verify R-UI-006 typing q, j, e in #a2l-export-path enters text without firing shortcuts."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("e")
        await pilot.pause()
        await pilot.press("p")
        await pilot.pause()

        export_input = screen.query_one("#a2l-export-path", Input)
        assert screen.focused is export_input

        export_input.value = ""
        await pilot.pause()
        await pilot.press("q", "j", "e")
        await pilot.pause()

        assert isinstance(app.screen, A2LInspectorScreen)
        assert screen.query_one("#a2l-export-bar").display is True
        assert export_input.value == "qje"


async def test_export_bar_escape_closes_bar_before_screen(sample_a2l: Path) -> None:
    """Verify R-UI-006 first Escape closes #a2l-export-bar without dismissing modal, second Escape dismisses."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        export_bar = screen.query_one("#a2l-export-bar")

        await pilot.press("e")
        await pilot.pause()
        assert export_bar.display is True

        await pilot.press("escape")
        await pilot.pause()
        assert export_bar.display is False
        assert isinstance(app.screen, A2LInspectorScreen)
        assert app.dismiss_results == []

        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [False]


# ---------------------------------------------------------------------------
# R-UI-007: Full host palette parity and fault-isolated A2L loading
# ---------------------------------------------------------------------------


def test_plugin_open_screen_returns_modal_screen(sample_a2l: Path) -> None:
    """Verify R-UI-007 create_plugin().open_screen returns an A2LInspectorScreen ModalScreen."""
    proxy = MappingProxyType(dict(LEDGER_PALETTE))
    screen = create_plugin().open_screen(sample_a2l, proxy)
    assert isinstance(screen, A2LInspectorScreen)
    assert isinstance(screen, ModalScreen)
    assert isinstance(screen, Screen)
    assert dict(proxy) == LEDGER_PALETTE


async def test_screen_three_host_palettes_surface_parity(sample_a2l: Path) -> None:
    """Verify R-UI-007 Corgi, Darkside, and Light Ledger grounds apply to screen with zero black/white."""
    for name, raw_pal in ALL_HOST_PALETTES:
        proxy = MappingProxyType(dict(raw_pal))
        screen = A2LInspectorScreen(sample_a2l, pal=proxy)
        app = _ModalHarnessApp(screen)
        async with app.run_test(size=(150, 44)) as pilot:
            await pilot.pause()
            assert screen.styles.background.hex.lower() == raw_pal["ground"].lower(), (
                f"{name}: expected screen background {raw_pal['ground']}, "
                f"got {screen.styles.background.hex}"
            )
            for wid in ("#a2l-header", "#a2l-kpi", "#a2l-tree", "#a2l-center", "#a2l-footer"):
                widget = screen.query_one(wid)
                _assert_no_hardcoded_bw(_widget_lines(widget))


async def test_screen_preserves_immutable_host_palette(sample_a2l: Path) -> None:
    """Verify R-UI-007 MappingProxyType host palettes are never mutated across construction and mount."""
    snapshot = dict(LEDGER_PALETTE)
    proxy = MappingProxyType(snapshot)
    screen = create_plugin().open_screen(sample_a2l, proxy)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("e")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
    assert dict(proxy) == LEDGER_PALETTE


async def test_screen_fault_isolated_missing_oversize_and_hostile_inputs(
    sample_a2l: Path,
    tmp_path: Path,
) -> None:
    """Verify R-UI-007 missing, oversize, overflow max_bytes, Rich-only colors, and hostile inputs mount sanitized errors."""
    missing_path = tmp_path / "missing_[bold red]ecu[/]\u2028\u2029\x1b[31m.a2l"

    fault_screens: list[tuple[str, A2LInspectorScreen]] = [
        ("missing", A2LInspectorScreen(missing_path, pal=CORGI_PALETTE)),
        ("oversize", A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE, max_bytes=16)),
        ("overflow_max_bytes", A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE, max_bytes=10**30)),
        ("bool_max_bytes", A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE, max_bytes=True)),  # type: ignore[arg-type]
        ("none_path", A2LInspectorScreen(None, pal=CORGI_PALETTE)),
        ("bytes_path", A2LInspectorScreen(b"raw_bytes.a2l", pal=CORGI_PALETTE)),
        ("bad_report", A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE, report="not_a_report")),  # type: ignore[arg-type]
    ]

    for label, screen in fault_screens:
        app = _ModalHarnessApp(screen)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            err_banner = screen.query_one("#a2l-error-banner")
            columns = screen.query_one("#a2l-columns")
            assert err_banner.display is True, f"{label}: #a2l-error-banner must be visible"
            assert columns.display is False, f"{label}: #a2l-columns must be hidden on load error"

            banner_lines = _widget_lines(err_banner)
            kpi_lines = _widget_lines(screen.query_one("#a2l-kpi"))
            header_lines = _widget_lines(screen.query_one("#a2l-header"))
            all_lines = header_lines + kpi_lines + banner_lines

            banner_plain = "\n".join(line.plain for line in banner_lines)
            assert "LOAD ERROR" in banner_plain, f"{label}: expected error banner content"
            combined = "\n".join(line.plain for line in all_lines)
            assert "Traceback" not in combined, f"{label}: raw traceback leaked"
            _assert_no_markup_or_ctrl_leak(all_lines)
            _assert_bounded_lines(kpi_lines, 120)
            _assert_bounded_lines(banner_lines, 120)

            await pilot.press("escape")
            await pilot.pause()
            assert app.dismiss_results == [False], f"{label}: expected False on error dismiss"

    # F-9: Rich-only named colors (accepted by rich.Color.parse but rejected by Textual Color.parse)
    # must fall back cleanly to valid defaults instead of crashing on mount.
    rich_only_pal = {**CORGI_PALETTE, "ground": "orange3", "elevated": "deep_sky_blue1"}
    rich_screen = A2LInspectorScreen(sample_a2l, pal=rich_only_pal)
    rich_app = _ModalHarnessApp(rich_screen)
    async with rich_app.run_test(size=(120, 34)) as pilot:
        await pilot.pause()
        assert rich_screen.styles.background.hex.lower() == CORGI_PALETTE["ground"].lower()
        await pilot.press("escape")
        await pilot.pause()
        assert rich_app.dismiss_results == [False]

    # A2LStandaloneApp on missing file mounts fault-isolated banner and exits cleanly on escape.
    standalone = A2LStandaloneApp(tmp_path / "missing_standalone.a2l", pal=LEDGER_PALETTE)
    async with standalone.run_test(size=(120, 34)) as pilot:
        await pilot.pause()
        assert isinstance(standalone.screen, A2LInspectorScreen)
        assert standalone.screen.styles.background.hex.lower() == LEDGER_PALETTE["ground"].lower()
        await pilot.press("escape")
        await pilot.pause()


async def test_screen_keyboard_dismiss_returns_false_when_unmodified(sample_a2l: Path) -> None:
    """Verify R-UI-007 dismissing an unmodified A2LInspectorScreen via Escape returns False."""
    screen = A2LInspectorScreen(sample_a2l, pal=DARKSIDE_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("2")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [False]


# ---------------------------------------------------------------------------
# R-UI-008: Keyboard navigation across real focusable panes, search, and secondary views
# ---------------------------------------------------------------------------


async def test_keyboard_cursor_navigation_jk_and_arrows(sample_a2l: Path) -> None:
    """Verify R-UI-008 j/k and down/up move selection in both #a2l-tree and #a2l-center."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        tree = screen.query_one("#a2l-tree")
        center = screen.query_one("#a2l-center")

        # Tree cursor navigation with j/down/up/k.
        await _focus_pane(pilot, screen, "a2l-tree")
        sel0 = _selected_line_text(tree, CORGI_PALETTE["selected"])
        await pilot.press("j")
        await pilot.pause()
        sel1 = _selected_line_text(tree, CORGI_PALETTE["selected"])
        assert sel1 != sel0

        await pilot.press("down")
        await pilot.pause()
        sel2 = _selected_line_text(tree, CORGI_PALETTE["selected"])
        assert sel2 != sel1

        await pilot.press("up")
        await pilot.pause()
        assert _selected_line_text(tree, CORGI_PALETTE["selected"]) == sel1

        await pilot.press("k")
        await pilot.pause()
        assert _selected_line_text(tree, CORGI_PALETTE["selected"]) == sel0

        # Center Symbols cursor navigation with j/down/up/k.
        await pilot.press("2")
        await pilot.pause()
        await _focus_pane(pilot, screen, "a2l-center")
        c0 = _widget_plain_text(center)
        await pilot.press("j")
        await pilot.pause()
        c1 = _widget_plain_text(center)
        assert c1 != c0

        await pilot.press("down")
        await pilot.pause()
        c2 = _widget_plain_text(center)
        assert c2 != c1

        await pilot.press("up")
        await pilot.pause()
        assert _widget_plain_text(center) == c1

        await pilot.press("k")
        await pilot.pause()
        assert _widget_plain_text(center) == c0


async def test_keyboard_tab_switches_real_focus_with_visual_delta(sample_a2l: Path) -> None:
    """Verify R-UI-008 Tab switches real Textual screen.focused with an observable painted focus delta."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        tree = screen.query_one("#a2l-tree")
        center = screen.query_one("#a2l-center")

        assert tree.can_focus is True
        assert center.can_focus is True
        assert screen.focused is not None
        assert screen.focused.id in {"a2l-tree", "a2l-center"}

        def _paint_signature(widget: Any) -> tuple[Any, ...]:
            return (
                widget.styles.border,
                widget.styles.background,
                widget.styles.outline,
                tuple(_collect_style_strings(_widget_lines(widget))),
                _widget_plain_text(widget),
            )

        first_id = screen.focused.id
        tree_before = _paint_signature(tree)
        center_before = _paint_signature(center)

        await pilot.press("tab")
        await pilot.pause()
        assert screen.focused is not None
        second_id = screen.focused.id
        assert second_id in {"a2l-tree", "a2l-center"}
        assert second_id != first_id

        tree_after = _paint_signature(tree)
        center_after = _paint_signature(center)
        assert tree_after != tree_before or center_after != center_before

        await pilot.press("tab")
        await pilot.pause()
        assert screen.focused is not None
        assert screen.focused.id == first_id


async def test_keyboard_section_views_1_through_6_render_content(
    sample_a2l: Path,
    sample_report: A2LReport,
) -> None:
    """Verify R-UI-008 keys 1..6 and render_center_view cover all 6 sections with real domain data."""
    assert SECTION_IDS == ("overview", "symbols", "compu", "layouts", "protocol", "audit")

    # Unit check unknown section falls back cleanly to overview.
    fallback_lines, _ = render_center_view(sample_report, "unknown_sec", 84, 30, CORGI_PALETTE)
    _assert_bounded_lines(fallback_lines, 84, 30)
    assert "CAL_FLASH" in "\n".join(line.plain for line in fallback_lines)

    # Live Pilot check for keys 1..6.
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        center = screen.query_one("#a2l-center")

        view_checks = (
            ("1", "CAL_FLASH"),
            ("2", "Fuel_Base_Map"),
            ("3", "CM_RPM"),
            ("4", "RL_MAP_U16"),
            ("5", "500,000"),
            ("6", "ADDR_OVERLAP"),
        )
        for key, expected_token in view_checks:
            await pilot.press(key)
            await pilot.pause()
            txt = _widget_plain_text(center)
            assert expected_token in txt, (
                f"Expected {expected_token!r} after pressing {key!r}, got:\n{txt}"
            )


async def test_keyboard_search_input_suppresses_shortcuts_and_esc_priority(
    sample_a2l: Path,
) -> None:
    """Verify R-UI-008 '/' search suppresses q/f/e shortcuts and Escape closes search then export then screen."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        search_bar = screen.query_one("#a2l-search-bar")
        search_input = screen.query_one("#a2l-search-input", Input)
        export_bar = screen.query_one("#a2l-export-bar")

        assert search_bar.display is False

        # Open export bar first, then open search bar to test 3-tier Escape priority.
        await pilot.press("e")
        await pilot.pause()
        assert export_bar.display is True

        await pilot.press("/")
        await pilot.pause()
        assert search_bar.display is True
        assert screen.focused is search_input

        # Typing 'qfe' must enter 'qfe' without quitting, cycling filter, or closing export bar.
        await pilot.press("q", "f", "e")
        await pilot.pause()
        assert isinstance(app.screen, A2LInspectorScreen)
        assert export_bar.display is True
        assert search_input.value == "qfe"

        # Escape #1 closes search bar first, leaving export bar open and modal active.
        await pilot.press("escape")
        await pilot.pause()
        assert search_bar.display is False
        assert export_bar.display is True
        assert isinstance(app.screen, A2LInspectorScreen)

        # Escape #2 closes export bar, leaving modal active.
        await pilot.press("escape")
        await pilot.pause()
        assert export_bar.display is False
        assert isinstance(app.screen, A2LInspectorScreen)

        # Live search filtering updates center view to matching symbol.
        await pilot.press("2")
        await pilot.pause()
        await pilot.press("/")
        await pilot.pause()
        search_input.value = ""
        await pilot.pause()
        await pilot.press(*list("coolant"))
        await pilot.press("enter")
        await pilot.pause()
        center_text = _widget_plain_text(screen.query_one("#a2l-center"))
        assert "Coolant_Temp_C" in center_text
        assert "Fuel_Base_Map" not in center_text

        # Close search bar if still open, then final Escape dismisses screen cleanly.
        if search_bar.display:
            await pilot.press("escape")
            await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [False]


async def test_keyboard_quit_key_dismisses_unmodified(sample_a2l: Path) -> None:
    """Verify R-UI-008 pressing 'q' outside an Input dismisses the modal returning False."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("q")
        await pilot.pause()
        assert app.dismiss_results == [False]


# ---------------------------------------------------------------------------
# Export Bar Usability Regressions (Shift/uppercase, arrows, mouse clicks, long-path status)
# ---------------------------------------------------------------------------


async def test_export_bar_uppercase_shortcuts_and_arrow_cycling(
    sample_a2l: Path,
    tmp_path: Path,
) -> None:
    """Verify R-UI-006 uppercase E/H/M/C/X/W/P keys and left/right arrows select formats and export."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        export_bar = screen.query_one("#a2l-export-bar")
        path_input = screen.query_one("#a2l-export-path", Input)

        # Shift+E opens the slide-down export bar.
        await pilot.press("E")
        await pilot.pause()
        assert export_bar.display is True

        # Right arrow cycles HTML -> MD -> CSV -> JSON -> HTML; Left arrow cycles back.
        await pilot.press("right")
        await pilot.pause()
        assert Path(path_input.value).suffix == ".md"

        await pilot.press("right")
        await pilot.pause()
        assert Path(path_input.value).suffix == ".csv"

        await pilot.press("right")
        await pilot.pause()
        assert Path(path_input.value).suffix == ".json"

        await pilot.press("left")
        await pilot.pause()
        assert Path(path_input.value).suffix == ".csv"

        # Uppercase M, C, X, H select format and Uppercase W writes the file atomically.
        for upper_key, expected_suffix in (("M", ".md"), ("X", ".json"), ("C", ".csv"), ("H", ".html")):
            await pilot.press(upper_key)
            await pilot.pause()
            target = Path(path_input.value)
            assert target.suffix == expected_suffix, f"Shift+{upper_key} failed to select {expected_suffix}"

        html_target = Path(path_input.value)
        await pilot.press("W")
        await pilot.pause()
        assert html_target.is_file(), f"Shift+W failed to write {html_target}"
        assert "<html" in html_target.read_text(encoding="utf-8").lower()

        # Shift+P focuses the path input; inside Input, left/right do NOT cycle format.
        await pilot.press("P")
        await pilot.pause()
        assert screen.focused is path_input
        await pilot.press("right")
        await pilot.pause()
        assert Path(path_input.value).suffix == ".html"

        await pilot.press("escape")
        await pilot.pause()
        assert export_bar.display is False
        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [True]


async def test_export_bar_mouse_clicks_work_even_when_path_input_focused(
    sample_a2l: Path,
    tmp_path: Path,
) -> None:
    """Verify R-UI-006 mouse clicking format pills, [W] Write, [P] Path, [Esc] Close, and header [E Export] works."""
    screen = A2LInspectorScreen(sample_a2l, pal=CORGI_PALETTE)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        header = screen.query_one("#a2l-header")
        export_bar = screen.query_one("#a2l-export-bar")
        chrome = screen.query_one("#a2l-export-chrome")
        path_input = screen.query_one("#a2l-export-path", Input)

        # Clicking [E Export] in the header opens the slide-down export bar.
        hdr_line = _widget_lines(header)[0].plain
        exp_pos = hdr_line.index("[E Export]")
        hdr_x = cell_len(hdr_line[:exp_pos]) + 2
        await pilot.click("#a2l-header", offset=(hdr_x, 0))
        await pilot.pause()
        assert export_bar.display is True

        # Focus the path input (simulating a user clicking the path field first).
        await pilot.click("#a2l-export-path")
        await pilot.pause()
        assert screen.focused is path_input

        # Clicking [M] MD, [C] CSV, [X] JSON, [H] HTML on #a2l-export-chrome must still switch format!
        for pill_text, expected_suffix in (
            ("[M] MD", ".md"),
            ("[C] CSV", ".csv"),
            ("[X] JSON", ".json"),
            ("[H] HTML", ".html"),
        ):
            line0 = _widget_lines(chrome)[0].plain
            pos = line0.index(pill_text)
            click_x = cell_len(line0[:pos]) + 2
            await pilot.click("#a2l-export-chrome", offset=(click_x, 0))
            await pilot.pause()
            assert Path(path_input.value).suffix == expected_suffix, (
                f"Mouse click on {pill_text!r} (x={click_x}) failed to select {expected_suffix}"
            )

        # Select CSV by click, then click [W] Write while path input was focused.
        line0 = _widget_lines(chrome)[0].plain
        await pilot.click("#a2l-export-chrome", offset=(cell_len(line0[: line0.index("[C] CSV")]) + 2, 0))
        await pilot.pause()
        csv_target = Path(path_input.value)
        assert csv_target.suffix == ".csv"

        line0 = _widget_lines(chrome)[0].plain
        write_x = cell_len(line0[: line0.index("[W] Write")]) + 2
        await pilot.click("#a2l-export-chrome", offset=(write_x, 0))
        await pilot.pause()
        assert csv_target.is_file(), f"Mouse click on [W] Write failed to write {csv_target}"
        assert "Fuel_Base_Map" in csv_target.read_text(encoding="utf-8")

        # Clicking [Esc] Close closes the export bar cleanly without dismissing the screen.
        line0 = _widget_lines(chrome)[0].plain
        close_x = cell_len(line0[: line0.index("[Esc] Close")]) + 2
        await pilot.click("#a2l-export-chrome", offset=(close_x, 0))
        await pilot.pause()
        assert export_bar.display is False
        assert isinstance(app.screen, A2LInspectorScreen)

        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [True]


def test_export_bar_long_path_prioritizes_status_message() -> None:
    """Verify R-UI-006 long Windows/SharePoint paths never clip OK/ERR write status off Line 2."""
    long_path = (
        "C:\\Users\\engineer\\OneDrive - Automotive Corp\\Projects\\2026\\Calibration\\"
        "ECU_Powertrain_Main_v42_report.html"
    )
    ok_lines = render_export_bar(
        "html",
        long_path,
        "Exported HTML (349.7K) -> ECU_Powertrain_Main_v42_report.html",
        "ok",
        90,
        CORGI_PALETTE,
    )
    _assert_bounded_lines(ok_lines, 90)
    assert "Exported HTML (349.7K) -> ECU_Powertrain_Main_v42_report.html" in ok_lines[1].plain

    err_lines = render_export_bar(
        "html",
        long_path,
        "Permission denied: read-only folder",
        "error",
        90,
        CORGI_PALETTE,
    )
    _assert_bounded_lines(err_lines, 90)
    assert "Permission denied: read-only folder" in err_lines[1].plain
