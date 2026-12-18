"""Independent blind acceptance test suite for folio-a2l v1.2 increment 4 (ui_dossier).

Covers R-VAL-021, R-VAL-022, R-VAL-023, R-VAL-024, and R-VAL-025 strictly from
01-requirements.md, interfaces.md, graph.md, model.py, and export_text.py.
Never touches real operator state (all temporary A2L files live under tmp_path).
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
import io
from pathlib import Path
import re
import subprocess
import sys
from types import MappingProxyType
from typing import Any

import pytest
from rich.cells import cell_len
from rich.color import Color
from rich.console import Console
from rich.style import Style
from rich.text import Text
from textual.app import App
from textual.screen import ModalScreen

import folio_a2l
from folio_a2l import A2LReport, analyze_a2l, create_plugin
from folio_a2l.dossier import (
    MAX_DOSSIER_LINES,
    MIN_DOSSIER_WIDTH,
    _format_symbol_line,
    _render_telemetry_lines,
    render_dossier_for_path,
)
from folio_a2l.export_text import (
    ACTIONABLE_OVERLAP_CODES,
    ALIAS_OVERLAP_CODES,
    summarize_audit_metrics,
)
from folio_a2l.model import (
    AuditFinding,
    CompuMethodReport,
    HierarchyNode,
    MemorySegmentReport,
    RecordLayoutReport,
    SymbolReport,
)
from folio_a2l.render import (
    DEFAULT_PALETTE,
    MAX_RENDER_WIDTH,
    render_braille_atlas,
    resolve_palette,
)
from folio_a2l.screen import A2LInspectorScreen
from folio_a2l.widgets import (
    RIGHT_DOCK_MIN_WIDTH,
    TreeEntry,
    build_kpi_strip,
    build_tree_entries,
    filter_symbols,
    render_asap2_tree,
    render_center_view,
    render_param_card,
    render_right_crossrefs,
)

# ---------------------------------------------------------------------------
# Host palette fixtures (distinct truecolor hexes, zero black/white literals)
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

_BW_STYLE_RE = re.compile(r"\b(?:white|black)\b|#000000\b|#ffffff\b", re.IGNORECASE)
_RED_WORD_RE = re.compile(r"\bred\b", re.IGNORECASE)
_BRAILLE_BAR_GLYPHS = ("⣿", "⡇", "⣀")


# ---------------------------------------------------------------------------
# Hostile stubs & data builders
# ---------------------------------------------------------------------------


class _RaisingMapping(Mapping[str, Any]):
    """Hostile Mapping whose membership check and .get() always raise."""

    def __contains__(self, key: object) -> bool:
        raise RuntimeError(f"hostile __contains__({key!r})")

    def __getitem__(self, key: str) -> Any:
        raise RuntimeError(f"hostile __getitem__({key!r})")

    def get(self, key: str, default: Any = None) -> Any:
        raise RuntimeError(f"hostile get({key!r})")

    def __iter__(self) -> Iterator[str]:
        raise RuntimeError("hostile __iter__")

    def __len__(self) -> int:
        return 1


class _ModalHarnessApp(App[None]):
    """Minimal Textual host pushing a ModalScreen[bool] and capturing its result."""

    def __init__(self, screen: ModalScreen[bool]) -> None:
        super().__init__()
        self._target_screen = screen
        self.dismiss_results: list[bool | None] = []

    def on_mount(self) -> None:
        self.push_screen(self._target_screen, callback=self.dismiss_results.append)


def _pkg_src_root() -> str:
    """Derive the parent source directory dynamically from the imported package."""
    assert folio_a2l.__file__ is not None
    return str(Path(folio_a2l.__file__).resolve().parents[1])


def _write_a2l(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _make_segment(
    name: str,
    base: int,
    size: int = 0x1000,
    *,
    usage: str = "DATA",
    kind: str = "FLASH",
    occupancy_pct: float = 50.0,
    overlap_count: Any = 0,
    tag_count: int = 4,
    module_name: str = "",
    address_extension: int = 0,
) -> MemorySegmentReport:
    occupied = int(size * max(0.0, min(100.0, occupancy_pct)) / 100.0)
    return MemorySegmentReport(
        name=name,
        usage=usage,
        kind=kind,
        base=base,
        size=size,
        end=base + size,
        offset=None,
        tag_count=tag_count,
        occupied_bytes=occupied,
        occupancy_pct=occupancy_pct,
        overlap_count=overlap_count,
        line_start=1,
        line_end=5,
        module_name=module_name,
        address_extension=address_extension,
    )


def _make_symbol(
    name: str,
    *,
    section: str = "CHARACTERISTIC",
    kind: str = "VALUE",
    address: Any = 0x80000100,
    length: int | None = 4,
    datatype: str = "ULONG",
    unit: str = "",
    compu_method: str = "NO_COMPU_METHOD",
    record_layout: str = "RL_U32",
    segment_name: str = "CAL_FLASH",
    description: str = "Synthetic symbol",
    axes: tuple[str, ...] = (),
    symbol_link: str = "",
    display_identifier: str = "",
    groups: tuple[str, ...] = (),
    functions: tuple[str, ...] = (),
    overlap_count: Any = 0,
    overlap_with: Any = (),
    issue_codes: Any = (),
    line_start: Any = 10,
    line_end: int = 12,
    raw_snippet: str = "",
    module_name: str = "",
    address_extension: Any = 0,
    bit_mask: Any = None,
    address_type: str = "DIRECT",
    overlap_severity: str = "",
    size_unknown: bool = False,
    size_reason: str = "",
) -> SymbolReport:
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
        access="READ_WRITE",
        virtual=False,
        symbol_link=symbol_link,
        display_identifier=display_identifier,
        description=description,
        axes=axes,
        axis_compu_refs=(),
        groups=groups,
        functions=functions,
        overlap_count=overlap_count,
        overlap_with=overlap_with,
        issue_codes=issue_codes,
        line_start=line_start,
        line_end=line_end,
        raw_snippet=raw_snippet,
        module_name=module_name,
        address_extension=address_extension,
        bit_mask=bit_mask,
        address_type=address_type,
        overlap_severity=overlap_severity,
        size_unknown=size_unknown,
        size_reason=size_reason,
    )


# ---------------------------------------------------------------------------
# Style, geometry, and Textual widget inspection helpers
# ---------------------------------------------------------------------------


def _rgb(color_spec: str) -> tuple[int, int, int]:
    tc = Color.parse(color_spec).get_truecolor()
    return (tc.red, tc.green, tc.blue)


def _rendered_segments(line: Text, width: int | None = None) -> list[Any]:
    w = max(1, width if width is not None else cell_len(line.plain) + 4)
    console = Console(file=io.StringIO(), width=w, color_system="truecolor", force_terminal=True)
    rendered = console.render_lines(line, console.options.update_width(w), pad=False)
    assert len(rendered) == 1, f"Expected single line at width={w}, got {len(rendered)}: {line.plain!r}"
    return rendered[0]


def _find_line(lines: Sequence[Text], needle: str, *, context: str = "") -> Text:
    for ln in lines:
        if needle in ln.plain:
            return ln
    joined = "\n".join(ln.plain for ln in lines)
    prefix = f"{context}: " if context else ""
    raise AssertionError(f"{prefix}Expected line containing {needle!r}, got:\n{joined}")


def _all_fg_rgbs(lines: Sequence[Text]) -> set[tuple[int, int, int]]:
    rgbs: set[tuple[int, int, int]] = set()
    for line in lines:
        for seg in _rendered_segments(line):
            if seg.control or not seg.text.strip():
                continue
            if seg.style and seg.style.color:
                tc = seg.style.color.get_truecolor()
                rgbs.add((tc.red, tc.green, tc.blue))
    return rgbs


def _styles_for_span_range(line: Text, start: int, end: int) -> list[Style]:
    """Return all Rich Styles covering non-whitespace chars in [start, end) of line.plain."""
    styles: list[Style] = []
    pos = 0
    for seg in _rendered_segments(line):
        if seg.control or not seg.text:
            continue
        seg_end = pos + len(seg.text)
        ov_start = max(start, pos)
        ov_end = min(end, seg_end)
        if ov_start < ov_end:
            slice_txt = seg.text[ov_start - pos : ov_end - pos]
            if slice_txt.strip() and seg.style is not None:
                styles.append(seg.style)
        pos = seg_end
    return styles


def _styles_for_substring(line: Text, needle: str, *, occurrence: int = 0) -> list[Style]:
    plain = line.plain
    idx = -1
    search_from = 0
    for _ in range(occurrence + 1):
        idx = plain.find(needle, search_from)
        assert idx != -1, f"Substring {needle!r} not found in line: {plain!r}"
        search_from = idx + 1
    return _styles_for_span_range(line, idx, idx + len(needle))


def _styles_for_regex(line: Text, pattern: str) -> list[Style]:
    match = re.search(pattern, line.plain)
    assert match is not None, f"Pattern {pattern!r} not found in line: {line.plain!r}"
    return _styles_for_span_range(line, match.start(), match.end())


def _fg_rgbs_from_styles(styles: Sequence[Style]) -> set[tuple[int, int, int]]:
    out: set[tuple[int, int, int]] = set()
    for st in styles:
        if st.color is not None:
            tc = st.color.get_truecolor()
            out.add((tc.red, tc.green, tc.blue))
    return out


def _collect_style_strings(lines: Sequence[Text]) -> list[str]:
    out: list[str] = []
    for line in lines:
        if line.style:
            out.append(str(line.style))
        for sp in line.spans:
            if sp.style:
                out.append(str(sp.style))
    return out


def _assert_no_hardcoded_bw(lines: Sequence[Text]) -> None:
    for st in _collect_style_strings(lines):
        assert not _BW_STYLE_RE.search(st), f"Hardcoded black/white style found: {st!r}"


def _assert_no_markup_or_ctrl_leak(lines: Sequence[Text]) -> None:
    for st in _collect_style_strings(lines):
        assert not _RED_WORD_RE.search(st), f"Markup-injected red style found: {st!r}"
    for line in lines:
        plain = line.plain
        for bad in ("\r", "\n", "\u2028", "\u2029", "\x1b", "\u202e"):
            assert bad not in plain, f"Forbidden character {bad!r} leaked into {plain!r}"


def _assert_bounded_lines(
    lines: Sequence[Text],
    max_width: int,
    max_height: int | None = None,
) -> None:
    if max_height is not None:
        assert len(lines) <= max_height, f"Expected <= {max_height} lines, got {len(lines)}"
    for idx, line in enumerate(lines):
        assert isinstance(line, Text), f"Line {idx} is not Rich Text: {type(line)!r}"
        w = cell_len(line.plain)
        assert w <= max_width, f"Line {idx} exceeds width {max_width} ({w} cells): {line.plain!r}"
        for bad in ("\r", "\n", "\u2028", "\u2029"):
            assert bad not in line.plain, f"Line {idx} contains {bad!r}: {line.plain!r}"
        _rendered_segments(line, width=max_width)


def _divider_columns(line: Text) -> list[int]:
    plain = line.plain
    return [cell_len(plain[:idx]) for idx, ch in enumerate(plain) if ch == "│"]


def _iter_renderable_texts(renderable: object) -> list[Text]:
    if renderable is None:
        return []
    if isinstance(renderable, Text):
        return list(renderable.split("\n"))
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
    console = Console(file=buf, width=240, force_terminal=False, color_system=None, soft_wrap=True)
    console.print(renderable, end="")
    raw = buf.getvalue()
    return [Text(part) for part in raw.split("\n")] if raw else []


def _widget_lines(widget: Any) -> list[Text]:
    raw_content = getattr(widget, "content", None)
    if isinstance(raw_content, Text) and (raw_content.plain.strip() or raw_content.spans):
        return list(raw_content.split("\n"))
    render_fn = getattr(widget, "render", None)
    lines = _iter_renderable_texts(render_fn()) if callable(render_fn) else []
    if any(line.plain.strip() or line.spans for line in lines):
        return lines
    out: list[Text] = []
    for child in getattr(widget, "children", ()):
        out.extend(_widget_lines(child))
    return out


def _widget_plain_text(widget: Any) -> str:
    return "\n".join(line.plain for line in _widget_lines(widget))


# ---------------------------------------------------------------------------
# Reusable real ASAP2 A2L fixture text builders
# ---------------------------------------------------------------------------


def _a2l_all_classified_overlaps() -> str:
    """Real A2L producing all 5 classified overlap codes (18..25 chars)."""
    return """\
ASAP2_VERSION 1 71
/begin PROJECT ALL_OVL_PRJ "All Classified Overlap Tiers"
  /begin MODULE MAIN_ECU "Primary Module"
    /begin MOD_PAR "Memory"
      /begin MEMORY_SEGMENT CAL_FLASH "Cal Flash"
        DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MEAS_RAM "Meas RAM"
        VARIABLES RAM INTERN 0x20000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%5.0" "-" /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT

    /begin CHARACTERISTIC C_PartA "Partial A" VALUE 0x80000010 RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_PartB "Partial B" VALUE 0x80000012 RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC

    /begin CHARACTERISTIC C_ExA "Exact A" VALUE 0x80000020 RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_ExB "Exact B" VALUE 0x80000020 RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BfA "Bitfield A" VALUE 0x80000030 RL_U16 0 CM_ID 0 100 BIT_MASK 0x0003 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_BfB "Bitfield B" VALUE 0x80000030 RL_U16 0 CM_ID 0 100 BIT_MASK 0x0006 /end CHARACTERISTIC

    /begin MEASUREMENT M_PartA "Meas Partial A" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x20000010 /end MEASUREMENT
    /begin MEASUREMENT M_PartB "Meas Partial B" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x20000012 /end MEASUREMENT

    /begin MEASUREMENT M_AliA "Meas Alias A" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x20000020 /end MEASUREMENT
    /begin MEASUREMENT M_AliB "Meas Alias B" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x20000020 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""


def _a2l_alias_only(pair_count: int = 3, *, unmapped: bool = False) -> str:
    """Real A2L with only INFO read-only MEASUREMENT alias pairs and zero actionable overlaps."""
    base_addr = 0x30000100 if unmapped else 0x20000100
    meas_lines = []
    for idx in range(pair_count):
        addr = base_addr + idx * 0x10
        meas_lines.append(
            f'    /begin MEASUREMENT Ali_{idx}_A "Alias {idx} A" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x{addr:08X} /end MEASUREMENT'
        )
        meas_lines.append(
            f'    /begin MEASUREMENT Ali_{idx}_B "Alias {idx} B" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x{addr:08X} /end MEASUREMENT'
        )
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT ALIAS_PRJ "Alias Only Project"\n'
        '  /begin MODULE ALIAS_MOD "Alias Module"\n'
        '    /begin MOD_PAR "Mem"\n'
        '      /begin MEMORY_SEGMENT MEAS_RAM "Meas RAM"\n'
        "        VARIABLES RAM INTERN 0x20000000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%5.0" "-" /end COMPU_METHOD\n'
        + "\n".join(meas_lines)
        + "\n  /end MODULE\n/end PROJECT\n"
    )


def _a2l_disjoint_bitfields(*, include_unmapped: bool = False, count: int = 16) -> str:
    """Real A2L packing disjoint single-bit BIT_MASK flags with zero noise."""
    flag_lines = []
    for bit in range(count):
        mask = 1 << bit
        flag_lines.append(
            f'    /begin CHARACTERISTIC Flag_{bit:02d} "Bit {bit}" VALUE 0x80000010 RL_U16 0 CM_ID 0 1 BIT_MASK 0x{mask:04X} /end CHARACTERISTIC'
        )
    if include_unmapped:
        flag_lines.append(
            '    /begin CHARACTERISTIC UnmFlag_0 "Unm bit 0" VALUE 0x90000010 RL_U16 0 CM_ID 0 1 BIT_MASK 0x0001 /end CHARACTERISTIC'
        )
        flag_lines.append(
            '    /begin CHARACTERISTIC UnmFlag_1 "Unm bit 1" VALUE 0x90000010 RL_U16 0 CM_ID 0 1 BIT_MASK 0x0002 /end CHARACTERISTIC'
        )
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT BITFIELD_PRJ "Clean Bitfields"\n'
        '  /begin MODULE BF_MOD "Bitfield Module"\n'
        '    /begin MOD_PAR "Mem"\n'
        '      /begin MEMORY_SEGMENT CAL_FLASH "Cal Flash"\n'
        "        DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%5.0" "-" /end COMPU_METHOD\n'
        "    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT\n"
        + "\n".join(flag_lines)
        + "\n  /end MODULE\n/end PROJECT\n"
    )


def _a2l_capped_overlaps_and_orphan_tab(symbol_count: int = 22) -> str:
    """Real A2L with C(symbol_count, 2) > 200 overlap pairs and an ORPHAN_COMPU_TAB."""
    chars = "\n".join(
        f'    /begin CHARACTERISTIC Cap_{i:02d} "Cap {i}" VALUE 0x80000010 RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC'
        for i in range(symbol_count)
    )
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT CAP_PRJ "Capped Overlaps"\n'
        '  /begin MODULE CAP_MOD "Cap Module"\n'
        '    /begin MOD_PAR "Mem"\n'
        '      /begin MEMORY_SEGMENT CAL_FLASH "Cal Flash"\n'
        "        DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%5.0" "-" /end COMPU_METHOD\n'
        '    /begin COMPU_TAB CT_ORPHAN "Unused Table" TAB_NOINTP 1 0 0 /end COMPU_TAB\n'
        "    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG ROW_DIR DIRECT /end RECORD_LAYOUT\n"
        + chars
        + "\n  /end MODULE\n/end PROJECT\n"
    )


def _a2l_three_curve_severities() -> str:
    """Real A2L with 3 CURVE symbols: ERROR partial, WARNING cal-exact, and INFO read-only alias."""
    return """\
ASAP2_VERSION 1 71
/begin PROJECT CURVE_SEV_PRJ "Curve Severity Colors"
  /begin MODULE CURVE_MOD "Curves"
    /begin MOD_PAR "Mem"
      /begin MEMORY_SEGMENT CAL_FLASH "Cal Flash"
        DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%5.0" "-" /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_CURVE FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG ROW_DIR DIRECT /end RECORD_LAYOUT

    /begin CHARACTERISTIC Crv_Err "Error curve" CURVE 0x80000010 RL_CURVE 0 CM_ID 0 100
      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_ID 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Val_Err_Peer "Error peer" VALUE 0x80000012 RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC

    /begin CHARACTERISTIC Crv_Warn "Warning curve" CURVE 0x80000040 RL_CURVE 0 CM_ID 0 100
      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_ID 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Val_Warn_Peer "Warn peer" VALUE 0x80000040 RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC

    /begin CHARACTERISTIC Crv_Alias "Read-only alias curve" CURVE 0x80000080 RL_CURVE 0 CM_ID 0 100
      READ_ONLY
      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_ID 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin MEASUREMENT Meas_Alias_Peer "Alias peer" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x80000080 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""


def _a2l_multimodule_same_name() -> str:
    """Real 2-module A2L where both MOD_A and MOD_B declare SharedParam with distinct addresses."""
    return """\
ASAP2_VERSION 1 71
/begin PROJECT MULTI_PRJ "Multi Module Sync"
  /begin MODULE MOD_A "First Module"
    /begin MOD_PAR "Mem A"
      /begin MEMORY_SEGMENT SEG_A "Segment A"
        DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_A "RPM A" RAT_FUNC "%6.1" "rpm" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_A FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC SharedParam "Shared in A" VALUE 0x80000100 RL_A 0 CM_A 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC ZPeerA "Peer in A" VALUE 0x80000100 RL_A 0 CM_A 0 100 /end CHARACTERISTIC
  /end MODULE
  /begin MODULE MOD_B "Second Module"
    /begin MOD_PAR "Mem B"
      /begin MEMORY_SEGMENT SEG_B "Segment B"
        DATA FLASH INTERN 0x90000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_B "Bar B" RAT_FUNC "%6.2" "bar" COEFFS 0 10 0 0 0 1 /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_B FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC SharedParam "Shared in B" VALUE 0x90000200 RL_B 0 CM_B 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC ZPeerB "Peer in B" VALUE 0x90000202 RL_B 0 CM_B 0 100 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""


# ===========================================================================
# R-VAL-021: Scoped actionable-only Braille Spatial Memory Atlas markers (5)
# ===========================================================================


def test_r_val_021_1_atlas_cross_module_mapped_overlap_not_leaked() -> None:
    """R-VAL-021/1: Cross-module, cross-extension, and mapped overlaps never leak alert markers to clean unmapped zones."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])

    # Scenario 1: MOD_A has mapped & unmapped overlaps at 0x20000010; MOD_B has clean unmapped cluster there.
    rep_cross_mod = A2LReport(
        unmapped_ranges=[
            {
                "start": 0x20000000,
                "end": 0x20000040,
                "count": 1,
                "module_name": "MOD_B",
                "address_extension": 0,
            }
        ],
        symbols=[
            _make_symbol(
                "ModA_UnmOvl",
                address=0x20000010,
                segment_name="(unmapped)",
                module_name="MOD_A",
                address_extension=0,
                overlap_count=2,
            ),
            _make_symbol(
                "ModA_MapOvl",
                address=0x20000010,
                segment_name="SEG_A",
                module_name="MOD_A",
                address_extension=0,
                overlap_count=2,
            ),
            _make_symbol(
                "ModB_CleanUnm",
                address=0x20000010,
                segment_name="(unmapped)",
                module_name="MOD_B",
                address_extension=0,
                overlap_count=0,
            ),
        ],
    )
    lines_mod = render_braille_atlas(rep_cross_mod, 60, pal, compact=True)
    assert len(lines_mod) == 3
    _assert_bounded_lines(lines_mod, 60)
    assert "?" in lines_mod[2].plain
    assert "▲" not in lines_mod[2].plain
    assert warn_rgb in _fg_rgbs_from_styles(_styles_for_substring(lines_mod[2], "?"))
    assert alert_rgb not in _all_fg_rgbs(lines_mod)

    # Scenario 2: Same module MOD_A, ext=0 unmapped overlap must NOT leak to MOD_A ext=1 clean unmapped cluster.
    rep_cross_ext = A2LReport(
        unmapped_ranges=[
            {
                "start": 0x20000000,
                "end": 0x20000040,
                "count": 1,
                "module_name": "MOD_A",
                "address_extension": 1,
            }
        ],
        symbols=[
            _make_symbol(
                "ModA_Ext0_UnmOvl",
                address=0x20000010,
                segment_name="",
                module_name="MOD_A",
                address_extension=0,
                overlap_count=2,
            ),
        ],
    )
    lines_ext = render_braille_atlas(rep_cross_ext, 60, pal, compact=True)
    assert len(lines_ext) == 3
    _assert_bounded_lines(lines_ext, 60)
    assert "?" in lines_ext[2].plain
    assert "▲" not in lines_ext[2].plain
    assert alert_rgb not in _all_fg_rgbs(lines_ext)

    # Scenario 3: Mapped symbol overlap at 0x30000010 (same module & ext) must NOT leak onto unmapped cluster there.
    rep_mapped_only = A2LReport(
        unmapped_ranges=[
            {
                "start": 0x30000000,
                "end": 0x30000040,
                "count": 1,
                "module_name": "MOD_A",
                "address_extension": 0,
            }
        ],
        symbols=[
            _make_symbol(
                "Mapped_Collider",
                address=0x30000010,
                segment_name="SEG_MAP",
                module_name="MOD_A",
                address_extension=0,
                overlap_count=3,
            ),
            _make_symbol(
                "Unmapped_Clean",
                address=0x30000010,
                segment_name="(unmapped)",
                module_name="MOD_A",
                address_extension=0,
                overlap_count=0,
            ),
        ],
    )
    lines_mapped = render_braille_atlas(rep_mapped_only, 60, pal, compact=True)
    assert len(lines_mapped) == 3
    _assert_bounded_lines(lines_mapped, 60)
    assert "?" in lines_mapped[2].plain
    assert "▲" not in lines_mapped[2].plain
    assert alert_rgb not in _all_fg_rgbs(lines_mapped)

    # Scenario 4 (positive control): Matching (MOD_A, ext=0) unmapped overlap DOES trigger alert ▲ alongside clean MOD_B zone and None entries.
    rep_pos = A2LReport(
        segments=[None],  # type: ignore[list-item]
        unmapped_ranges=[
            {
                "start": 0x20000000,
                "end": 0x20000040,
                "count": 1,
                "module_name": "MOD_B",
                "address_extension": 0,
            },
            {
                "start": 0x40000000,
                "end": 0x40000040,
                "count": 2,
                "module_name": "MOD_A",
                "address_extension": 0,
            },
        ],
        symbols=[
            None,  # type: ignore[list-item]
            _make_symbol(
                "ModA_At_2000_Ignored_For_ModB",
                address=0x20000010,
                segment_name="(unmapped)",
                module_name="MOD_A",
                address_extension=0,
                overlap_count=2,
            ),
            _make_symbol(
                "ModA_At_4000_Real_Ovl",
                address=0x40000010,
                segment_name="(unmapped)",
                module_name="MOD_A",
                address_extension=0,
                overlap_count=2,
            ),
        ],
    )
    lines_pos = render_braille_atlas(rep_pos, 80, pal, compact=True)
    assert len(lines_pos) == 3
    _assert_bounded_lines(lines_pos, 80)
    zone_markers = lines_pos[2].plain.split("│")
    assert len(zone_markers) == 2
    assert "?" in zone_markers[0] and "▲" not in zone_markers[0]
    assert "?" in zone_markers[1] and "▲" in zone_markers[1]
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(lines_pos[2], "▲"))


def test_r_val_021_2_atlas_alias_only_unmapped_no_alert_marker(tmp_path: Path) -> None:
    """R-VAL-021/2: Alias-only INFO unmapped symbols and bool overlap_count emit zero ▲ alert markers."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])

    # Real analyzed unmapped read-only alias pair.
    a2l_path = _write_a2l(tmp_path, "unmapped_alias.a2l", _a2l_alias_only(pair_count=2, unmapped=True))
    rep = analyze_a2l(a2l_path)
    metrics = summarize_audit_metrics(rep)
    assert metrics["total_alias_pairs"] == 2
    assert metrics["total_overlap_pairs"] == 0
    assert len(rep.unmapped_ranges) >= 1

    lines = render_braille_atlas(rep, 60, pal, compact=True)
    assert len(lines) == 3
    _assert_bounded_lines(lines, 60)
    assert "?" in lines[2].plain
    assert "▲" not in lines[2].plain
    assert warn_rgb in _fg_rgbs_from_styles(_styles_for_substring(lines[2], "?"))
    assert alert_rgb not in _all_fg_rgbs(lines)

    # Synthetic alias-only + bool overlap_count=True on both segment and unmapped symbol.
    synth = A2LReport(
        segments=[_make_segment("SEG_ALIAS", 0x80000000, 0x1000, overlap_count=True)],
        unmapped_ranges=[{"start": 0x30000000, "end": 0x30000020, "count": 2, "module_name": "M1"}],
        symbols=[
            _make_symbol(
                "Alias_A",
                address=0x30000010,
                segment_name="(unmapped)",
                module_name="M1",
                overlap_count=0,
                overlap_severity="INFO",
                overlap_with=("Alias_B",),
            ),
            _make_symbol(
                "BoolOvl",
                address=0x30000014,
                segment_name="(unmapped)",
                module_name="M1",
                overlap_count=True,
            ),
        ],
    )
    synth_lines = render_braille_atlas(synth, 60, pal, compact=True)
    assert len(synth_lines) == 3
    _assert_bounded_lines(synth_lines, 60)
    assert "?" in synth_lines[2].plain
    assert "▲" not in synth_lines[2].plain
    assert alert_rgb not in _all_fg_rgbs(synth_lines)


def test_r_val_021_3_atlas_disjoint_bitfield_segment_no_alert_marker(tmp_path: Path) -> None:
    """R-VAL-021/3: Clean disjoint BIT_MASK flags in declared and unmapped zones emit zero alert markers."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])

    a2l_path = _write_a2l(tmp_path, "disjoint_bf.a2l", _a2l_disjoint_bitfields(include_unmapped=True, count=8))
    rep = analyze_a2l(a2l_path)
    metrics = summarize_audit_metrics(rep)
    assert metrics["total_overlap_pairs"] == 0
    assert all(s.overlap_count == 0 for s in rep.symbols)
    assert all(seg.overlap_count == 0 for seg in rep.segments)
    assert len(rep.unmapped_ranges) == 1

    lines = render_braille_atlas(rep, 60, pal, compact=False)
    assert len(lines) == 3
    _assert_bounded_lines(lines, 60)
    assert any(g in lines[1].plain for g in _BRAILLE_BAR_GLYPHS)
    assert "?" in lines[2].plain
    assert "▲" not in lines[2].plain
    assert warn_rgb in _fg_rgbs_from_styles(_styles_for_substring(lines[2], "?"))
    assert alert_rgb not in _all_fg_rgbs(lines)


def test_r_val_021_4_atlas_legacy_and_null_safe_unmapped_fallback() -> None:
    """R-VAL-021/4: Legacy unmapped dicts without module/ext keys fall back cleanly; null/raising/bad inputs stay safe."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])

    # Legacy dict without module_name/address_extension + hostile raising mapping + None/bool entries.
    rep = A2LReport(
        segments=[None],  # type: ignore[list-item]
        unmapped_ranges=[
            _RaisingMapping(),  # type: ignore[list-item]
            {"start": 0x40000000, "end": 0x40000100, "count": 2},
            {"start": 0x50000000, "end": 0x50000100, "count": 1},
        ],
        symbols=[
            None,  # type: ignore[list-item]
            _make_symbol(
                "LegacyUnmOvl",
                address=0x40000010,
                segment_name="",
                module_name="MOD_X",
                address_extension=3,
                overlap_count=2,
            ),
            _make_symbol(
                "BoolAddrOvl",
                address=True,
                segment_name="",
                overlap_count=2,
            ),
            _make_symbol(
                "BoolCountClean",
                address=0x50000010,
                segment_name="(unmapped)",
                overlap_count=True,
            ),
        ],
    )
    lines = render_braille_atlas(rep, 80, pal, compact=True)
    assert len(lines) == 3
    _assert_bounded_lines(lines, 80)
    zones = lines[2].plain.split("│")
    assert len(zones) == 2
    # Zone 0 (0x40000000 legacy dict) matches LegacyUnmOvl via fallback -> has ▲ in alert color.
    assert "?" in zones[0] and "▲" in zones[0]
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(lines[2], "▲"))
    # Zone 1 (0x50000000) only had bool overlap_count -> clean unmapped, no ▲.
    assert "?" in zones[1] and "▲" not in zones[1]

    # Non-sequence malformed collections must never raise.
    malformed = A2LReport()
    malformed.segments = "not_a_list"  # type: ignore[assignment]
    malformed.symbols = "not_a_list"  # type: ignore[assignment]
    malformed.unmapped_ranges = {"not": "a_sequence"}  # type: ignore[assignment]
    empty_lines = render_braille_atlas(malformed, 40, pal, compact=True)
    assert len(empty_lines) >= 1
    _assert_bounded_lines(empty_lines, 40)


def test_r_val_021_5_atlas_width_bounded_at_20_and_60() -> None:
    """R-VAL-021/5: Braille atlas preserves exact 3-row bounded output at widths 20, 60, and clamped edges."""
    rep = A2LReport(
        segments=[
            _make_segment("SEG_CLEAN_BF", 0x10000000, 0x1000, occupancy_pct=40.0, overlap_count=0),
            _make_segment("SEG_ACTIONABLE", 0x20000000, 0x1000, occupancy_pct=75.0, overlap_count=2),
        ],
        unmapped_ranges=[
            {"start": 0x30000000, "end": 0x30000100, "count": 2, "module_name": "M1", "address_extension": 0},
        ],
        symbols=[
            _make_symbol(
                "Unm_Alias",
                address=0x30000010,
                segment_name="(unmapped)",
                module_name="M1",
                overlap_count=0,
                overlap_severity="INFO",
            ),
        ],
    )

    for _name, raw_pal in ALL_HOST_PALETTES:
        proxy = MappingProxyType(dict(raw_pal))
        for req_w, expected_max in ((20, 20), (60, 60), (10, MIN_DOSSIER_WIDTH), (999, MAX_RENDER_WIDTH)):
            for compact in (True, False):
                lines = render_braille_atlas(rep, req_w, proxy, compact=compact)
                assert len(lines) == 3
                _assert_bounded_lines(lines, expected_max)
                _assert_no_hardcoded_bw(lines)
                for line in lines:
                    assert line.no_wrap is True
                    assert line.overflow == "crop"
                cols = [_divider_columns(line) for line in lines]
                assert cols[0] == cols[1] == cols[2]
        assert dict(proxy) == raw_pal


# ===========================================================================
# R-VAL-022: Actionable conflict vs alias telemetry in Dossier previews (6)
# ===========================================================================


def test_r_val_022_1_dossier_actionable_overlaps_alert_and_uncapped(tmp_path: Path) -> None:
    """R-VAL-022/1: Dossier counts classified overlaps and uncapped totals (>200) with alert styling."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])

    # Part A: Real A2L with classified ADDR_OVERLAP_PARTIAL (and zero legacy ADDR_OVERLAP).
    part_path = _write_a2l(tmp_path, "classified_ovl.a2l", _a2l_all_classified_overlaps())
    part_rep = analyze_a2l(part_path)
    part_metrics = summarize_audit_metrics(part_rep)
    assert part_metrics["total_overlap_pairs"] == 4
    assert part_metrics["total_alias_pairs"] == 1
    assert not any(f.code == "ADDR_OVERLAP" for f in part_rep.findings)

    out_part = render_dossier_for_path(part_path, 60, pal)
    assert out_part is not None
    part_lines = out_part.split("\n")
    _assert_bounded_lines(part_lines, 60, MAX_DOSSIER_LINES)
    telem_part = next(ln for ln in part_lines if "○" in ln.plain)
    assert re.search(rf"▲\s*{part_metrics['total_overlap_pairs']}\b", telem_part.plain), telem_part.plain
    assert re.search(rf"≈\s*{part_metrics['total_alias_pairs']}\b", telem_part.plain), telem_part.plain
    ovl_styles = _styles_for_regex(telem_part, rf"▲\s*{part_metrics['total_overlap_pairs']}\b")
    assert alert_rgb in _fg_rgbs_from_styles(ovl_styles)
    assert any(st.bold for st in ovl_styles)
    alias_styles = _styles_for_regex(telem_part, rf"≈\s*{part_metrics['total_alias_pairs']}\b")
    assert _rgb(LEDGER_PALETTE["dim"]) in _fg_rgbs_from_styles(alias_styles)

    # Part B: Real capped A2L (>200 overlap pairs -> 231 uncapped, 200 emitted).
    cap_path = _write_a2l(tmp_path, "capped_ovl.a2l", _a2l_capped_overlaps_and_orphan_tab(22))
    cap_rep = analyze_a2l(cap_path)
    cap_metrics = summarize_audit_metrics(cap_rep)
    assert cap_metrics["total_overlap_pairs"] == 231
    assert cap_metrics["emitted_overlap_findings"] == 200

    out_cap = render_dossier_for_path(cap_path, 60, pal)
    assert out_cap is not None
    cap_lines = out_cap.split("\n")
    _assert_bounded_lines(cap_lines, 60, MAX_DOSSIER_LINES)
    telem_cap = next(ln for ln in cap_lines if "○" in ln.plain)
    assert re.search(r"▲\s*231\b", telem_cap.plain), f"Expected uncapped 231, got: {telem_cap.plain!r}"
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_regex(telem_cap, r"▲\s*231\b"))

    # Part C: Synthetic symbol-only report (findings=[], total_overlap_pairs=0, actionable_overlap_symbols=3) + None guards.
    synth = A2LReport(
        symbols=[None, _make_symbol("S1", overlap_count=1)],  # type: ignore[list-item]
        compu_methods=[None],  # type: ignore[list-item]
        record_layouts=[None],  # type: ignore[list-item]
        actionable_overlap_symbols=3,
    )
    t_lines = _render_telemetry_lines(synth, 60, resolve_palette(pal))
    _assert_bounded_lines(t_lines, 60)
    telem_synth = next(ln for ln in t_lines if "○" in ln.plain)
    assert re.search(r"▲\s*3\b", telem_synth.plain), telem_synth.plain
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_regex(telem_synth, r"▲\s*3\b"))


def test_r_val_022_2_dossier_alias_only_zero_overlaps_neutral_dim(tmp_path: Path) -> None:
    """R-VAL-022/2: Alias-only Dossier reports 0 overlaps and N aliases in neutral dim with zero alert spans."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    alias_path = _write_a2l(tmp_path, "alias_only.a2l", _a2l_alias_only(pair_count=3, unmapped=False))
    rep = analyze_a2l(alias_path)
    metrics = summarize_audit_metrics(rep)
    assert metrics["total_overlap_pairs"] == 0
    assert metrics["total_alias_pairs"] == 3
    assert metrics["actionable_overlap_symbols"] == 0

    out = render_dossier_for_path(alias_path, 56, pal)
    assert out is not None
    lines = out.split("\n")
    _assert_bounded_lines(lines, 56, MAX_DOSSIER_LINES)
    telem = next(ln for ln in lines if "○" in ln.plain)
    assert re.search(r"▲\s*0\b", telem.plain), telem.plain
    assert re.search(r"≈\s*3\b", telem.plain), telem.plain
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_regex(telem, r"▲\s*0\b"))
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_regex(telem, r"≈\s*3\b"))
    assert alert_rgb not in _all_fg_rgbs(lines)


def test_r_val_022_3_dossier_disjoint_bitfield_zero_noise_clean(tmp_path: Path) -> None:
    """R-VAL-022/3: Clean disjoint BIT_MASK A2L renders zero overlaps, no alias badge, and zero alert spans."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    bf_path = _write_a2l(tmp_path, "clean_bf.a2l", _a2l_disjoint_bitfields(include_unmapped=False, count=16))
    rep = analyze_a2l(bf_path)
    metrics = summarize_audit_metrics(rep)
    assert (
        metrics["total_overlap_pairs"],
        metrics["total_alias_pairs"],
        metrics["unmapped_count"],
        metrics["orphan_count"],
    ) == (0, 0, 0, 0)

    out = render_dossier_for_path(bf_path, 56, pal)
    assert out is not None
    lines = out.split("\n")
    _assert_bounded_lines(lines, 56, MAX_DOSSIER_LINES)
    telem = next(ln for ln in lines if "○" in ln.plain)
    assert re.search(r"▲\s*0\b", telem.plain), telem.plain
    assert "≈" not in telem.plain
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_regex(telem, r"▲\s*0\b"))
    assert alert_rgb not in _all_fg_rgbs(lines)
    # Atlas lines (lines without ○) must not contain ▲.
    non_telem_lines = [ln.plain for ln in lines if "○" not in ln.plain]
    assert all("▲" not in ln for ln in non_telem_lines)


def test_r_val_022_4_dossier_orphan_compu_tab_and_width_40_unclipped(tmp_path: Path) -> None:
    """R-VAL-022/4: Dossier counts ORPHAN_COMPU_TAB and keeps all 4 counts unclipped at width=40 and width=20."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    # Part A: Real A2L whose ONLY orphan is ORPHAN_COMPU_TAB (0 unused CM/RL) plus 12 alias pairs and 2 unmapped.
    alias_pairs_lines = []
    for idx in range(12):
        addr = 0x20000100 + idx * 0x10
        alias_pairs_lines.append(
            f'    /begin MEASUREMENT A_{idx:02d}_1 "a" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x{addr:08X} /end MEASUREMENT'
        )
        alias_pairs_lines.append(
            f'    /begin MEASUREMENT A_{idx:02d}_2 "b" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x{addr:08X} /end MEASUREMENT'
        )
    a2l_text = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT ORPH_TAB_PRJ "Orphan Tab + 12 Aliases"\n'
        '  /begin MODULE M1 "Mod"\n'
        '    /begin MOD_PAR "Mem"\n'
        '      /begin MEMORY_SEGMENT MEAS_RAM "RAM"\n'
        "        VARIABLES RAM INTERN 0x20000000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%5.0" "-" /end COMPU_METHOD\n'
        '    /begin COMPU_TAB CT_ORPHAN_1 "Orphan Tab" TAB_NOINTP 1 0 0 /end COMPU_TAB\n'
        + "\n".join(alias_pairs_lines)
        + '\n    /begin MEASUREMENT Unm_1 "u1" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x30000100 /end MEASUREMENT\n'
        + '    /begin MEASUREMENT Unm_2 "u2" ULONG CM_ID 1 0 0 100 ECU_ADDRESS 0x30000104 /end MEASUREMENT\n'
        + "  /end MODULE\n/end PROJECT\n"
    )
    a2l_path = _write_a2l(tmp_path, "orphan_tab_12alias.a2l", a2l_text)
    rep = analyze_a2l(a2l_path)
    metrics = summarize_audit_metrics(rep)
    assert metrics["orphan_count"] == 1
    assert metrics["code_counts"].get("ORPHAN_COMPU_TAB") == 1
    assert metrics["total_alias_pairs"] == 12
    assert metrics["total_overlap_pairs"] == 0
    assert metrics["unmapped_count"] == 2

    for w in (40, 20):
        out = render_dossier_for_path(a2l_path, w, pal)
        assert out is not None
        lines = out.split("\n")
        _assert_bounded_lines(lines, w, MAX_DOSSIER_LINES)
        telem = next(ln for ln in lines if "○" in ln.plain)
        assert re.search(r"▲\s*0\b", telem.plain), f"width={w}: {telem.plain!r}"
        assert re.search(r"≈\s*12\b", telem.plain), f"width={w}: {telem.plain!r}"
        assert re.search(r"\?\s*2\b", telem.plain), f"width={w}: {telem.plain!r}"
        assert re.search(r"○\s*1\b", telem.plain), f"width={w}: {telem.plain!r}"
        assert dim_rgb in _fg_rgbs_from_styles(_styles_for_regex(telem, r"≈\s*12\b"))
        assert alert_rgb not in _all_fg_rgbs(lines)

    # Part B: Multi-digit counts (12 aliases, 10 orphans, 15 unmapped) at width=40 stay unclipped.
    synth = A2LReport(
        total_alias_pairs=12,
        findings=[
            *[AuditFinding("INFO", "ORPHAN_COMPU_TAB", f"CT_{i}", None, i + 1, "orphan") for i in range(10)],
            *[AuditFinding("WARNING", "UNMAPPED_ADDR", f"U_{i}", 0x30000000 + i * 4, i + 20, "unm") for i in range(15)],
        ],
    )
    t40 = _render_telemetry_lines(synth, 40, resolve_palette(pal))
    _assert_bounded_lines(t40, 40)
    telem_40 = next(ln for ln in t40 if "○" in ln.plain)
    assert re.search(r"▲\s*0\b", telem_40.plain)
    assert re.search(r"≈\s*12\b", telem_40.plain)
    assert re.search(r"\?\s*15\b", telem_40.plain)
    assert re.search(r"○\s*10\b", telem_40.plain)
    assert alert_rgb not in _all_fg_rgbs(t40)


def test_r_val_022_5_dossier_symbol_line_severity_color_no_false_alert(tmp_path: Path) -> None:
    """R-VAL-022/5: Dossier symbol lines paint addresses by actionable overlap severity only (alert/warn/dim)."""
    pal_proxy = MappingProxyType(dict(LEDGER_PALETTE))
    resolved_pal = resolve_palette(pal_proxy)
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    # Part A: End-to-end real A2L through render_dossier_for_path with ERROR, WARNING, and INFO alias curves.
    curves_path = _write_a2l(tmp_path, "three_curves.a2l", _a2l_three_curve_severities())
    out = render_dossier_for_path(curves_path, 60, pal_proxy)
    assert out is not None
    lines = out.split("\n")
    _assert_bounded_lines(lines, 60, MAX_DOSSIER_LINES)

    err_line = next(ln for ln in lines if "Crv_Err" in ln.plain)
    warn_line = next(ln for ln in lines if "Crv_Warn" in ln.plain)
    alias_line = next(ln for ln in lines if "Crv_Alias" in ln.plain)

    err_addr_rgbs = _fg_rgbs_from_styles(_styles_for_regex(err_line, r"0x80000010"))
    warn_addr_rgbs = _fg_rgbs_from_styles(_styles_for_regex(warn_line, r"0x80000040"))
    alias_addr_rgbs = _fg_rgbs_from_styles(_styles_for_regex(alias_line, r"0x80000080"))

    assert alert_rgb in err_addr_rgbs
    assert warn_rgb in warn_addr_rgbs and alert_rgb not in warn_addr_rgbs
    assert dim_rgb in alias_addr_rgbs and alert_rgb not in alias_addr_rgbs and warn_rgb not in alias_addr_rgbs

    # Part B: Direct _format_symbol_line checks for legacy unspecified severity, clean, and bool overlap_count.
    legacy_err = _format_symbol_line(
        _make_symbol("LegErr", kind="CURVE", address=0x800000A0, overlap_count=1, overlap_severity=""),
        60,
        resolved_pal,
    )
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_regex(legacy_err, r"0x800000A0"))

    bool_clean = _format_symbol_line(
        _make_symbol("BoolSym", kind="CURVE", address=0x800000B0, overlap_count=True, overlap_severity="ERROR"),
        60,
        resolved_pal,
    )
    bool_rgbs = _fg_rgbs_from_styles(_styles_for_regex(bool_clean, r"0x800000B0"))
    assert dim_rgb in bool_rgbs and alert_rgb not in bool_rgbs


def test_r_val_022_6_dossier_bounds_and_zero_textual_preserved(tmp_path: Path) -> None:
    """R-VAL-022/6: render, dossier, and widgets never import textual/folio/s19_app; bounds & fault isolation hold."""
    sample_path = _write_a2l(tmp_path, "isolated.a2l", _a2l_all_classified_overlaps())

    # Subprocess zero-textual / zero-host import isolation check.
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import folio_a2l\n"
        "import folio_a2l.render as R\n"
        "import folio_a2l.dossier as D\n"
        "import folio_a2l.widgets as W\n"
        "p = Path(sys.argv[2])\n"
        "rep = folio_a2l.analyze_a2l(p)\n"
        "assert D.render_dossier_for_path(p, 56, {}) is not None\n"
        "assert len(R.render_braille_atlas(rep, 60, {})) == 3\n"
        "assert len(W.build_kpi_strip(rep, 120, {})) == 2\n"
        "assert W.build_tree_entries(rep, set())\n"
        "assert W.render_center_view(rep, 'audit', 90, 40, {})[0]\n"
        "assert W.render_right_crossrefs(rep, rep.symbols[0], 40, {})\n"
        "bad = [m for m in sys.modules if m in ('textual', 'folio', 's19_app') "
        "or m.startswith(('textual.', 'folio.', 's19_app.'))]\n"
        "assert not bad, f'Forbidden imports loaded: {bad}'\n"
        "print(Path(folio_a2l.__file__).resolve())\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, _pkg_src_root(), str(sample_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    assert folio_a2l.__file__ is not None
    assert proc.stdout.strip() == str(Path(folio_a2l.__file__).resolve())

    # Bounds, read-only palette non-mutation, and zero hardcoded black/white across all 3 palettes.
    for _name, raw_pal in ALL_HOST_PALETTES:
        proxy = MappingProxyType(dict(raw_pal))
        for req_w, expected_cap in ((20, 20), (40, 40), (56, 56), (999, MAX_RENDER_WIDTH)):
            out = render_dossier_for_path(sample_path, req_w, proxy)
            assert out is not None
            lines = out.split("\n")
            _assert_bounded_lines(lines, expected_cap, MAX_DOSSIER_LINES)
            _assert_no_hardcoded_bw(lines)
        assert dict(proxy) == raw_pal

    # Fault isolation: missing and oversize files return bounded Text notice without raising.
    missing_out = render_dossier_for_path(tmp_path / "missing.a2l", 40, MappingProxyType(dict(LEDGER_PALETTE)))
    assert missing_out is not None
    _assert_bounded_lines(missing_out.split("\n"), 40, MAX_DOSSIER_LINES)

    oversize_out = render_dossier_for_path(sample_path, 40, MappingProxyType(dict(LEDGER_PALETTE)), max_bytes=16)
    assert oversize_out is not None
    _assert_bounded_lines(oversize_out.split("\n"), 40, MAX_DOSSIER_LINES)


# ===========================================================================
# R-VAL-023: KPI strip, Audit tree branch, and unclipped Audit view (8)
# ===========================================================================


def test_r_val_023_1_kpi_actionable_vs_alias_no_false_alert(tmp_path: Path) -> None:
    """R-VAL-023/1: KPI strip renders ▲0 OVL in ready style and ≈N alias in dim on alias-only reports."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    ready_rgb = _rgb(LEDGER_PALETTE["ready"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    # Alias-only report.
    alias_rep = analyze_a2l(_write_a2l(tmp_path, "kpi_alias.a2l", _a2l_alias_only(pair_count=3)))
    rows_alias = build_kpi_strip(alias_rep, 120, pal)
    assert len(rows_alias) == 2
    _assert_bounded_lines(rows_alias, 120)
    r2_alias = rows_alias[1]
    assert "▲0 OVL" in r2_alias.plain
    assert "≈3 alias" in r2_alias.plain
    assert ready_rgb in _fg_rgbs_from_styles(_styles_for_substring(r2_alias, "▲0 OVL"))
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(r2_alias, "≈3 alias"))
    assert alert_rgb not in _all_fg_rgbs([r2_alias])

    # Colliding + alias report.
    mix_rep = analyze_a2l(_write_a2l(tmp_path, "kpi_mix.a2l", _a2l_all_classified_overlaps()))
    rows_mix = build_kpi_strip(mix_rep, 120, pal)
    assert len(rows_mix) == 2
    _assert_bounded_lines(rows_mix, 120)
    r2_mix = rows_mix[1]
    assert "▲4 OVL" in r2_mix.plain
    assert "≈1 alias" in r2_mix.plain
    ovl_st = _styles_for_substring(r2_mix, "▲4 OVL")
    assert alert_rgb in _fg_rgbs_from_styles(ovl_st) and any(s.bold for s in ovl_st)
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(r2_mix, "≈1 alias"))

    # Clean disjoint bitfields report (0 overlaps, 0 aliases -> no ≈ token).
    bf_rep = analyze_a2l(_write_a2l(tmp_path, "kpi_bf.a2l", _a2l_disjoint_bitfields(count=8)))
    rows_bf = build_kpi_strip(bf_rep, 120, pal)
    assert len(rows_bf) == 2
    _assert_bounded_lines(rows_bf, 120)
    assert "▲0 OVL" in rows_bf[1].plain
    assert "≈" not in rows_bf[1].plain
    assert ready_rgb in _fg_rgbs_from_styles(_styles_for_substring(rows_bf[1], "▲0 OVL"))
    assert alert_rgb not in _all_fg_rgbs([rows_bf[1]])


def test_r_val_023_2_kpi_uncapped_overlap_and_orphan_tab(tmp_path: Path) -> None:
    """R-VAL-023/2: KPI strip shows uncapped >200 overlap count, ORPHAN_COMPU_TAB, and symbol-only fallback."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])

    cap_rep = analyze_a2l(_write_a2l(tmp_path, "kpi_cap.a2l", _a2l_capped_overlaps_and_orphan_tab(22)))
    metrics = summarize_audit_metrics(cap_rep)
    assert metrics["total_overlap_pairs"] == 231
    assert metrics["orphan_count"] == 1

    rows = build_kpi_strip(cap_rep, 120, pal)
    assert len(rows) == 2
    _assert_bounded_lines(rows, 120)
    assert "▲231 OVL" in rows[1].plain
    assert "○1 orphans" in rows[1].plain
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(rows[1], "▲231 OVL"))

    # Synthetic symbol-only fallback when total_overlap_pairs == 0 and actionable_overlap_symbols == 4.
    synth = A2LReport(actionable_overlap_symbols=4)
    synth_rows = build_kpi_strip(synth, 120, pal)
    assert len(synth_rows) == 2
    _assert_bounded_lines(synth_rows, 120)
    assert "▲4 OVL" in synth_rows[1].plain
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(synth_rows[1], "▲4 OVL"))


def test_r_val_023_3_kpi_segment_overlap_not_counted_as_addr_ovl(tmp_path: Path) -> None:
    """R-VAL-023/3: SEGMENT_OVERLAP and ADDR_OVERLAP_ALIAS are never counted in the KPI ▲N OVL alert badge."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    ready_rgb = _rgb(LEDGER_PALETTE["ready"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    a2l_text = """\
ASAP2_VERSION 1 71
/begin PROJECT SEG_OVL_PRJ "Segment Overlap Only"
  /begin MODULE M1 "Mod"
    /begin MOD_PAR "Mem"
      /begin MEMORY_SEGMENT SEG1 "Seg 1"
        DATA FLASH INTERN 0x80000000 0x2000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT SEG2 "Seg 2"
        DATA FLASH INTERN 0x80001000 0x2000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MEAS_RAM "RAM"
        VARIABLES RAM INTERN 0x20000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM1 "Id" IDENTICAL "%5.0" "-" /end COMPU_METHOD
    /begin MEASUREMENT M_A1 "a1" ULONG CM1 1 0 0 100 ECU_ADDRESS 0x20000010 /end MEASUREMENT
    /begin MEASUREMENT M_A2 "a2" ULONG CM1 1 0 0 100 ECU_ADDRESS 0x20000010 /end MEASUREMENT
    /begin MEASUREMENT M_B1 "b1" ULONG CM1 1 0 0 100 ECU_ADDRESS 0x20000020 /end MEASUREMENT
    /begin MEASUREMENT M_B2 "b2" ULONG CM1 1 0 0 100 ECU_ADDRESS 0x20000020 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""
    rep = analyze_a2l(_write_a2l(tmp_path, "seg_ovl.a2l", a2l_text))
    metrics = summarize_audit_metrics(rep)
    assert metrics["code_counts"].get("SEGMENT_OVERLAP", 0) >= 1
    assert metrics["total_alias_pairs"] == 2
    assert metrics["total_overlap_pairs"] == 0

    rows = build_kpi_strip(rep, 120, pal)
    assert len(rows) == 2
    _assert_bounded_lines(rows, 120)
    assert "▲0 OVL" in rows[1].plain
    assert "≈2 alias" in rows[1].plain
    assert ready_rgb in _fg_rgbs_from_styles(_styles_for_substring(rows[1], "▲0 OVL"))
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(rows[1], "≈2 alias"))
    assert alert_rgb not in _all_fg_rgbs([rows[1]])


def test_r_val_023_4_tree_audit_branch_dim_on_info_and_null_safe(tmp_path: Path) -> None:
    """R-VAL-023/4: Audit tree entry uses neutral dim on INFO-only reports and survives None entries."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])

    # Case A: Real alias-only INFO report -> color_token == "dim" and painted dim in rendered tree.
    alias_rep = analyze_a2l(_write_a2l(tmp_path, "tree_alias.a2l", _a2l_alias_only(pair_count=2)))
    alias_entries = build_tree_entries(alias_rep, set())
    audit_alias = next(e for e in alias_entries if e.key == "sec:audit")
    assert isinstance(audit_alias, TreeEntry)
    assert audit_alias.label == "! AUDIT (2)"
    assert audit_alias.color_token == "dim"

    tree_lines = render_asap2_tree(alias_entries, 0, 32, 20, pal, focused=False)
    _assert_bounded_lines(tree_lines, 32, 20)
    audit_line = next(ln for ln in tree_lines if "! AUDIT (2)" in ln.plain)
    audit_rgbs = _fg_rgbs_from_styles(_styles_for_substring(audit_line, "! AUDIT (2)"))
    assert dim_rgb in audit_rgbs
    assert warn_rgb not in audit_rgbs
    assert alert_rgb not in audit_rgbs

    # Case B: Synthetic report with None in findings/segments/groups/functions/symbols/compu/layouts + non-finding object.
    null_rep = A2LReport(
        segments=[None],  # type: ignore[list-item]
        groups=[None],  # type: ignore[list-item]
        functions=[None],  # type: ignore[list-item]
        symbols=[None],  # type: ignore[list-item]
        compu_methods=[None],  # type: ignore[list-item]
        record_layouts=[None],  # type: ignore[list-item]
        findings=[
            None,  # type: ignore[list-item]
            object(),  # type: ignore[list-item]
            AuditFinding("INFO", "ADDR_OVERLAP_ALIAS", "S1", 0x20000010, 5, "alias"),
        ],
    )
    null_entries = build_tree_entries(null_rep, {"sec:overview", "sec:groups", "sec:functions"})
    audit_null = next(e for e in null_entries if e.key == "sec:audit")
    assert audit_null.label == "! AUDIT (1)"
    assert audit_null.color_token == "dim"

    # Case C: Clean 0-finding -> "ready"; WARNING-only -> "warn"; ERROR+INFO -> "alert".
    clean_audit = next(e for e in build_tree_entries(A2LReport(), set()) if e.key == "sec:audit")
    assert clean_audit.label == "! AUDIT (0)"
    assert clean_audit.color_token == "ready"

    warn_rep = A2LReport(findings=[AuditFinding("WARNING", "UNMAPPED_ADDR", "U", 0x10, 1, "unm")])
    warn_audit = next(e for e in build_tree_entries(warn_rep, set()) if e.key == "sec:audit")
    assert warn_audit.color_token == "warn"

    err_rep = A2LReport(
        findings=[
            AuditFinding("INFO", "ADDR_OVERLAP_ALIAS", "A", 0x10, 1, "alias"),
            AuditFinding("ERROR", "ADDR_OVERLAP_PARTIAL", "B", 0x20, 2, "partial"),
        ]
    )
    err_audit = next(e for e in build_tree_entries(err_rep, set()) if e.key == "sec:audit")
    assert err_audit.label == "! AUDIT (2)"
    assert err_audit.color_token == "alert"


def test_r_val_023_5_audit_view_25char_codes_unclipped_wide(tmp_path: Path) -> None:
    """R-VAL-023/5: Audit view renders 20-to-25-char overlap codes unclipped at w>=64 and ranks mixed-severity bars."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])

    # Part A: Real A2L with all 5 classified overlap codes (including 25-char ADDR_OVERLAP_PARTIAL_MEAS).
    rep = analyze_a2l(_write_a2l(tmp_path, "audit_25char.a2l", _a2l_all_classified_overlaps()))
    long_codes = (
        "ADDR_OVERLAP_PARTIAL_MEAS",
        "ADDR_OVERLAP_BITFIELD_RW",
        "ADDR_OVERLAP_CAL_EXACT",
        "ADDR_OVERLAP_PARTIAL",
        "ADDR_OVERLAP_ALIAS",
    )
    assert all(any(f.code == code for f in rep.findings) for code in long_codes)

    for w in (64, 90):
        lines, count = render_center_view(rep, "audit", w, 44, pal)
        assert count == len(rep.findings)
        _assert_bounded_lines(lines, w, 44)
        joined = "\n".join(ln.plain for ln in lines)
        for code in long_codes:
            assert code in joined, f"Code {code!r} clipped at width={w}:\n{joined}"

        # Verify the 25-char code appears unclipped in BOTH a Braille breakdown bar row AND a finding list row.
        bar_rows = [ln.plain for ln in lines if any(g in ln.plain for g in _BRAILLE_BAR_GLYPHS)]
        list_rows = [ln.plain for ln in lines if not any(g in ln.plain for g in _BRAILLE_BAR_GLYPHS)]
        assert any("ADDR_OVERLAP_PARTIAL_MEAS" in r for r in list_rows), f"Missing in list rows at w={w}"
        # Top-4 breakdown includes at least 3 of the 20..25-char codes unclipped.
        unclipped_in_bars = [c for c in long_codes if any(c in r for r in bar_rows)]
        assert len(unclipped_in_bars) >= 3, f"Expected unclipped long codes in breakdown bars at w={w}: {bar_rows}"

    # Dedicated check ensuring 25-char ADDR_OVERLAP_PARTIAL_MEAS lands in top-4 Braille bar rows unclipped at w=64 and w=90.
    top_meas_rep = A2LReport(
        findings=[
            AuditFinding("WARNING", "ADDR_OVERLAP_PARTIAL_MEAS", "M1", 0x20000100, 10, "partial meas 1"),
            AuditFinding("WARNING", "ADDR_OVERLAP_PARTIAL_MEAS", "M2", 0x20000102, 11, "partial meas 2"),
            AuditFinding("ERROR", "ADDR_OVERLAP_PARTIAL", "C1", 0x80000100, 20, "partial cal"),
        ]
    )
    for w in (64, 90):
        lines_tm, _ = render_center_view(top_meas_rep, "audit", w, 30, pal)
        _assert_bounded_lines(lines_tm, w, 30)
        tm_bars = [ln.plain for ln in lines_tm if any(g in ln.plain for g in _BRAILLE_BAR_GLYPHS)]
        assert any("ADDR_OVERLAP_PARTIAL_MEAS" in r for r in tm_bars), (
            f"25-char ADDR_OVERLAP_PARTIAL_MEAS clipped in Braille breakdown bars at w={w}: {tm_bars}"
        )

    # Part B: Highest-severity-rank bar coloring (WARNING first, ERROR second on same code MISSING_ADDR -> ERROR wins!).
    mixed_sev_rep = A2LReport(
        findings=[
            AuditFinding("WARNING", "MISSING_ADDR", "Meas_NoAddr", None, 10, "measurement missing addr"),
            AuditFinding("ERROR", "MISSING_ADDR", "Char_NoAddr", None, 20, "characteristic missing addr"),
        ]
    )
    lines_mix, _ = render_center_view(mixed_sev_rep, "audit", 80, 30, pal)
    _assert_bounded_lines(lines_mix, 80, 30)
    bar_line = next(
        ln for ln in lines_mix if "MISSING_ADDR" in ln.plain and any(g in ln.plain for g in _BRAILLE_BAR_GLYPHS)
    )
    bar_glyphs_rgbs = _fg_rgbs_from_styles(_styles_for_regex(bar_line, r"[⣿⡇]+"))
    assert alert_rgb in bar_glyphs_rgbs, "Highest severity rank (ERROR) must win over first-seen WARNING"
    assert warn_rgb not in bar_glyphs_rgbs


def test_r_val_023_6_audit_view_uncapped_totals_truncation_and_empty_rows(tmp_path: Path) -> None:
    """R-VAL-023/6: Audit view displays width-aware uncapped totals + capped tag and never misreports empty non-zero rows as clean."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])
    ready_rgb = _rgb(LEDGER_PALETTE["ready"])

    # Part A: Real capped >200 overlap A2L (231 pairs, 22 symbols, truncated) at w=90 and w=64.
    cap_rep = analyze_a2l(_write_a2l(tmp_path, "audit_capped.a2l", _a2l_capped_overlaps_and_orphan_tab(22)))
    lines_90, count_90 = render_center_view(cap_rep, "audit", 90, 40, pal)
    assert count_90 == len(cap_rep.findings)
    _assert_bounded_lines(lines_90, 90, 40)
    totals_90 = _find_line(lines_90, "Totals:", context="audit w=90").plain
    assert "231 ovl (22 sym)" in totals_90
    assert "capped" in totals_90

    # At w=64, compact fallback keeps Totals, uncapped 231, and capped visible without clipping.
    lines_64, _ = render_center_view(cap_rep, "audit", 64, 40, pal)
    _assert_bounded_lines(lines_64, 64, 40)
    totals_64 = _find_line(lines_64, "Totals:", context="audit w=64").plain
    assert "231 ovl" in totals_64
    assert "capped" in totals_64

    # Part B: Empty findings=[] with non-zero uncapped totals -> dim non-clean notice, NEVER "Clean A2L".
    empty_nonzero = A2LReport(
        findings=[],
        total_overlap_pairs=5,
        actionable_overlap_symbols=4,
        total_alias_pairs=2,
        alias_overlap_symbols=3,
        total_parse_errors=1,
    )
    lines_nz, count_nz = render_center_view(empty_nonzero, "audit", 84, 24, pal)
    assert count_nz == 0
    _assert_bounded_lines(lines_nz, 84, 24)
    joined_nz = "\n".join(ln.plain for ln in lines_nz)
    assert "Totals:" in joined_nz
    assert "5 ovl" in joined_nz
    assert "Clean A2L" not in joined_nz
    no_rows_line = _find_line(lines_nz, "No individual audit finding rows recorded.", context="empty non-zero")
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(no_rows_line, "No individual audit finding rows recorded."))
    assert ready_rgb not in _fg_rgbs_from_styles(_styles_for_substring(no_rows_line, "No individual audit finding rows recorded."))

    # Part C: Truly clean report (empty findings, all uncapped totals zero) -> ready "Clean A2L".
    lines_clean, count_clean = render_center_view(A2LReport(), "audit", 84, 24, pal)
    assert count_clean == 0
    _assert_bounded_lines(lines_clean, 84, 24)
    clean_line = _find_line(lines_clean, "Clean A2L", context="true clean")
    assert ready_rgb in _fg_rgbs_from_styles(_styles_for_substring(clean_line, "Clean A2L"))

    # Part D: None and non-finding objects inside report.findings never crash and are excluded from count.
    hostile_rep = A2LReport(
        findings=[
            None,  # type: ignore[list-item]
            object(),  # type: ignore[list-item]
            AuditFinding("WARNING", "ADDR_OVERLAP_PARTIAL_MEAS", "M1", 0x20000010, 5, "partial meas"),
        ]
    )
    lines_h, count_h = render_center_view(hostile_rep, "audit", 84, 24, pal)
    assert count_h == 1
    _assert_bounded_lines(lines_h, 84, 24)
    assert "ADDR_OVERLAP_PARTIAL_MEAS" in "\n".join(ln.plain for ln in lines_h)


def test_r_val_023_7_audit_view_narrow_width_height_bounded(tmp_path: Path) -> None:
    """R-VAL-023/7: Audit view stays strictly width- and height-bounded across narrow/tiny/clamped viewports."""
    pal = MappingProxyType(dict(CORGI_PALETTE))
    cap_rep = analyze_a2l(_write_a2l(tmp_path, "audit_narrow.a2l", _a2l_capped_overlaps_and_orphan_tab(22)))

    for w, h in ((20, 8), (40, 10), (50, 12), (60, 16), (64, 9)):
        lines, _ = render_center_view(cap_rep, "audit", w, h, pal)
        _assert_bounded_lines(lines, w, h)

    # Empty non-zero totals at tight height h=8 must not overflow h.
    empty_nz = A2LReport(total_overlap_pairs=9, total_parse_errors=2)
    lines_tight, _ = render_center_view(empty_nz, "audit", 40, 8, pal)
    _assert_bounded_lines(lines_tight, 40, 8)

    # Clamped edge and bool dimensions never crash or overflow.
    for raw_w, raw_h, expected_w in ((5, 4, MIN_DOSSIER_WIDTH), (True, True, 80), (999, 20, MAX_RENDER_WIDTH)):
        lines_edge, _ = render_center_view(cap_rep, "audit", raw_w, raw_h, pal)  # type: ignore[arg-type]
        _assert_bounded_lines(lines_edge, expected_w)


def test_r_val_023_8_kpi_tree_audit_all_three_palettes_no_hardcoded_bw(tmp_path: Path) -> None:
    """R-VAL-023/8: KPI strip, ASAP2 tree, and Audit view honor all 3 read-only palettes with zero black/white."""
    rep = analyze_a2l(_write_a2l(tmp_path, "pal3.a2l", _a2l_all_classified_overlaps()))
    entries = build_tree_entries(rep, set())

    for name, raw_pal in ALL_HOST_PALETTES:
        proxy = MappingProxyType(dict(raw_pal))
        kpi_lines = build_kpi_strip(rep, 120, proxy)
        tree_lines = render_asap2_tree(entries, 0, 32, 20, proxy, focused=True)
        audit_lines, _ = render_center_view(rep, "audit", 90, 40, proxy)
        all_lines = [*kpi_lines, *tree_lines, *audit_lines]

        _assert_no_hardcoded_bw(all_lines)
        fg_rgbs = _all_fg_rgbs(all_lines)
        for token in ("alert", "warn", "dim", "ink"):
            assert _rgb(raw_pal[token]) in fg_rgbs, f"{name}: missing resolved {token} color in rendered output"
        assert dict(proxy) == raw_pal


# ===========================================================================
# R-VAL-024: Symbol filtering, parameter cards, and right cross-ref dock (7)
# ===========================================================================


def test_r_val_024_1_issues_filter_excludes_alias_and_empty_codes(tmp_path: Path) -> None:
    """R-VAL-024/1: ISSUES filter excludes alias codes, empty/control-only tokens, raw strings, and bool overlaps."""
    # Part A: Real analyzed report with partial overlap, alias-only pair, and clean symbols.
    real_rep = analyze_a2l(_write_a2l(tmp_path, "filter_real.a2l", _a2l_all_classified_overlaps()))
    real_issues = {s.name for s in filter_symbols(real_rep, "ISSUES")}
    assert "C_PartA" in real_issues
    assert "M_PartA" in real_issues
    assert "M_AliA" not in real_issues
    assert "M_AliB" not in real_issues
    assert {"M_AliA", "M_AliB"}.issubset({s.name for s in filter_symbols(real_rep, "ALL")})

    # Part B: Synthetic hostile issue_codes & bool overlap_count edge cases.
    synth = A2LReport(
        symbols=[
            _make_symbol("Keep_Partial", overlap_count=1, issue_codes=("ADDR_OVERLAP_PARTIAL",)),
            _make_symbol("Keep_Missing", overlap_count=0, issue_codes=("MISSING_ADDR",)),
            _make_symbol("Keep_CountOnly", overlap_count=2, issue_codes=()),
            _make_symbol(
                "Drop_AliasCodes",
                overlap_count=0,
                overlap_severity="INFO",
                issue_codes=("ADDR_OVERLAP_ALIAS", "addr_bitfield_view", "ADDR_SUBVIEW"),
            ),
            _make_symbol("Drop_EmptyTokens", overlap_count=0, issue_codes=("", "   ", "\x1b[31m\t\u2028")),
            _make_symbol("Drop_RawStringCodes", overlap_count=0, issue_codes="ADDR_OVERLAP"),
            _make_symbol("Drop_BoolOverlap", overlap_count=True, issue_codes=()),
        ]
    )
    matched = [s.name for s in filter_symbols(synth, "ISSUES")]
    assert matched == ["Keep_Partial", "Keep_Missing", "Keep_CountOnly"]


def test_r_val_024_2_symbol_stream_severity_and_alias_markers() -> None:
    """R-VAL-024/2: Symbols stream renders alert ▲, warn ▲, severity-colored !, dim ≈, and clean rows accurately."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    rep = A2LReport(
        symbols=[
            _make_symbol("Sym_ErrOvl", address=0x80000010, overlap_count=1, overlap_severity="ERROR"),
            _make_symbol("Sym_WarnOvl", address=0x80000020, overlap_count=1, overlap_severity="WARNING"),
            _make_symbol(
                "Sym_CharMiss",
                section="CHARACTERISTIC",
                address=None,
                overlap_count=0,
                issue_codes=("MISSING_ADDR",),
            ),
            _make_symbol(
                "Sym_MeasMiss",
                section="MEASUREMENT",
                kind="MEASUREMENT",
                address=None,
                overlap_count=0,
                issue_codes=("MISSING_ADDR",),
            ),
            _make_symbol(
                "Sym_AliasOnly",
                section="MEASUREMENT",
                kind="MEASUREMENT",
                address=0x20000010,
                overlap_count=0,
                overlap_severity="INFO",
                overlap_with=("Peer_A",),
                issue_codes=(),
            ),
            _make_symbol(
                "Sym_CleanBit",
                address=0x80000040,
                bit_mask=0x0001,
                overlap_count=0,
                overlap_severity="",
                issue_codes=(),
            ),
        ]
    )
    lines, total = render_center_view(rep, "symbols", 96, 36, pal)
    assert total == 6
    _assert_bounded_lines(lines, 96, 36)

    # Extract stream rows before the expanded parameter card divider.
    stream_lines = []
    for ln in lines:
        if "PARAM" in ln.plain and "─" in ln.plain:
            break
        stream_lines.append(ln)

    def _row_for(name: str) -> Text:
        return next(ln for ln in stream_lines if name in ln.plain)

    r_err = _row_for("Sym_ErrOvl")
    assert "▲" in r_err.plain
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(r_err, "▲"))

    r_warn = _row_for("Sym_WarnOvl")
    assert "▲" in r_warn.plain
    warn_tri_rgbs = _fg_rgbs_from_styles(_styles_for_substring(r_warn, "▲"))
    assert warn_rgb in warn_tri_rgbs and alert_rgb not in warn_tri_rgbs

    r_cmiss = _row_for("Sym_CharMiss")
    assert "!" in r_cmiss.plain
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(r_cmiss, "!"))

    r_mmiss = _row_for("Sym_MeasMiss")
    assert "!" in r_mmiss.plain
    mmiss_rgbs = _fg_rgbs_from_styles(_styles_for_substring(r_mmiss, "!"))
    assert warn_rgb in mmiss_rgbs and alert_rgb not in mmiss_rgbs

    r_alias = _row_for("Sym_AliasOnly")
    assert "≈" in r_alias.plain and "▲" not in r_alias.plain and "!" not in r_alias.plain
    alias_badge_rgbs = _fg_rgbs_from_styles(_styles_for_substring(r_alias, "≈"))
    assert dim_rgb in alias_badge_rgbs and alert_rgb not in alias_badge_rgbs and warn_rgb not in alias_badge_rgbs

    r_clean = _row_for("Sym_CleanBit")
    assert "▲" not in r_clean.plain and "!" not in r_clean.plain and "≈" not in r_clean.plain


def test_r_val_024_3_param_card_dedicated_v12_meta_and_dual_severity() -> None:
    """R-VAL-024/3: Parameter card renders dedicated v1.2 metadata row, bool guards, and dual-severity MISSING_ADDR."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    # Rich v1.2 metadata alongside long Axes/Link/Disp (dedicated row prevents clipping behind them!).
    rich_sym = _make_symbol(
        "Rich_V12_Sym",
        kind="MAP",
        module_name="MOD_CTRL",
        bit_mask=0x00FF,
        address_extension=2,
        address_type="PBYTE",
        size_unknown=True,
        size_reason="DYNAMIC_LAYOUT",
        axes=("Axis_VeryLongName_X_01", "Axis_VeryLongName_Y_02"),
        symbol_link="g_very_long_linker_symbol_name_for_map",
        display_identifier="DISP.VERY.LONG.IDENTIFIER",
    )
    rich_lines = render_param_card(rich_sym, 100, pal)
    _assert_bounded_lines(rich_lines, 100)
    meta_line = _find_line(rich_lines, "Mask: 0x00FF", context="param card v1.2 metadata")
    assert "Mod: MOD_CTRL" in meta_line.plain
    assert "Ext: 0x02" in meta_line.plain
    assert "AddrType: PBYTE" in meta_line.plain
    assert "Size: unknown (DYNAMIC_LAYOUT)" in meta_line.plain
    # Must be a dedicated metadata row separate from Axes/Link/Disp.
    assert "Axes:" not in meta_line.plain and "Link:" not in meta_line.plain

    # Unknown size without reason omits empty parentheses.
    unk_no_reason = _make_symbol("UnkSizeOnly", size_unknown=True, size_reason="")
    unk_joined = "\n".join(ln.plain for ln in render_param_card(unk_no_reason, 80, pal))
    assert "Size: unknown" in unk_joined
    assert "Size: unknown ()" not in unk_joined

    # Legacy symbol with default metadata AND bool bit_mask/address_extension omits metadata row cleanly.
    legacy_sym = _make_symbol(
        "Legacy_Sym",
        module_name="",
        bit_mask=True,
        address_extension=True,
        address_type="DIRECT",
        size_unknown=False,
    )
    legacy_joined = "\n".join(ln.plain for ln in render_param_card(legacy_sym, 80, pal))
    for absent in ("Mod:", "Mask:", "Ext:", "AddrType:", "Size: unknown"):
        assert absent not in legacy_joined

    # Dual-severity MISSING_ADDR: ERROR on CHARACTERISTIC vs WARNING on MEASUREMENT.
    char_miss = _make_symbol("CharMiss", section="CHARACTERISTIC", address=None, issue_codes=("MISSING_ADDR",))
    char_lines = render_param_card(char_miss, 80, pal)
    char_iss = next(ln for ln in char_lines if "MISSING_ADDR" in ln.plain)
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(char_iss, "MISSING_ADDR"))

    meas_miss = _make_symbol(
        "MeasMiss", section="MEASUREMENT", kind="MEASUREMENT", address=None, issue_codes=("MISSING_ADDR",)
    )
    meas_lines = render_param_card(meas_miss, 80, pal)
    meas_iss = next(ln for ln in meas_lines if "MISSING_ADDR" in ln.plain)
    meas_rgbs = _fg_rgbs_from_styles(_styles_for_substring(meas_iss, "MISSING_ADDR"))
    assert warn_rgb in meas_rgbs and alert_rgb not in meas_rgbs

    # Actionable WARNING overlap badge styled warn, NOT alert.
    warn_ovl_sym = _make_symbol(
        "WarnOvlCard",
        overlap_count=1,
        overlap_severity="WARNING",
        overlap_with=("PeerW",),
        issue_codes=("ADDR_OVERLAP_CAL_EXACT",),
    )
    warn_ovl_lines = render_param_card(warn_ovl_sym, 84, pal)
    warn_iss = next(ln for ln in warn_ovl_lines if "overlap(s)" in ln.plain)
    badge_rgbs = _fg_rgbs_from_styles(_styles_for_regex(warn_iss, r"▲\s*1 overlap\(s\)"))
    assert warn_rgb in badge_rgbs and alert_rgb not in badge_rgbs

    # Unmapped + INFO alias symbol surfaces both warning issue AND dim alias info!
    unm_alias = _make_symbol(
        "UnmAliasCard",
        segment_name="(unmapped)",
        overlap_count=0,
        overlap_severity="INFO",
        overlap_with=("PeerA",),
        issue_codes=("UNMAPPED_ADDR",),
    )
    ua_lines = render_param_card(unm_alias, 84, pal)
    ua_iss = next(ln for ln in ua_lines if "UNMAPPED_ADDR" in ln.plain)
    assert "≈1 alias (INFO)" in ua_iss.plain
    assert warn_rgb in _fg_rgbs_from_styles(_styles_for_substring(ua_iss, "UNMAPPED_ADDR"))
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(ua_iss, "≈1 alias (INFO)"))
    assert alert_rgb not in _all_fg_rgbs(ua_lines)


def test_r_val_024_4_param_card_alias_view_dim_not_alert(tmp_path: Path) -> None:
    """R-VAL-024/4: Alias-only parameter card renders dim Alias line with zero alert styling."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])

    # Real analyzed alias-only symbol.
    rep = analyze_a2l(_write_a2l(tmp_path, "card_alias.a2l", _a2l_alias_only(pair_count=1)))
    alias_sym = rep.symbols[0]
    assert alias_sym.overlap_count == 0
    assert alias_sym.overlap_severity == "INFO"
    assert len(alias_sym.overlap_with) == 1

    lines = render_param_card(alias_sym, 80, pal)
    _assert_bounded_lines(lines, 80)
    alias_line = _find_line(lines, "Alias:", context="param card alias-only")
    assert "≈ 1 peer(s) (INFO)" in alias_line.plain
    assert "Issues:" not in "\n".join(ln.plain for ln in lines)
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(alias_line, "≈ 1 peer(s) (INFO)"))
    assert alert_rgb not in _all_fg_rgbs(lines)

    # Zero-peer INFO dual view fallback.
    zero_peer_alias = _make_symbol("ZeroPeerAlias", overlap_count=0, overlap_severity="INFO", overlap_with=())
    zp_lines = render_param_card(zero_peer_alias, 80, pal)
    _assert_bounded_lines(zp_lines, 80)
    zp_line = _find_line(zp_lines, "Alias: INFO dual view", context="param card zero-peer alias")
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(zp_line, "Alias: INFO dual view"))
    assert alert_rgb not in _all_fg_rgbs(zp_lines)


def test_r_val_024_5_right_dock_mixed_and_unmapped_alias_peers_dim(tmp_path: Path) -> None:
    """R-VAL-024/5: Right cross-ref dock styles actionable peers vs dim alias peers and never marks zero-peer overlaps clean."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])
    ready_rgb = _rgb(LEDGER_PALETTE["ready"])
    ink_rgb = _rgb(LEDGER_PALETTE["ink"])
    base_rep = A2LReport()

    # Case A: Mixed ERROR actionable + alias peer (T-13).
    mixed_err = _make_symbol(
        "Sym_MixedErr",
        overlap_count=1,
        overlap_severity="ERROR",
        overlap_with=("BadPeer", "AliasPeer"),
        issue_codes=("ADDR_OVERLAP_PARTIAL",),
    )
    lines_a = render_right_crossrefs(base_rep, mixed_err, 42, pal)
    _assert_bounded_lines(lines_a, 42, 48)
    bad_ln = next(ln for ln in lines_a if "BadPeer" in ln.plain)
    ali_ln = next(ln for ln in lines_a if "AliasPeer" in ln.plain)
    assert "▲" in bad_ln.plain
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(bad_ln, "▲"))
    assert ink_rgb in _fg_rgbs_from_styles(_styles_for_substring(bad_ln, "BadPeer"))
    assert "≈" in ali_ln.plain and "▲" not in ali_ln.plain
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(ali_ln, "≈"))
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(ali_ln, "AliasPeer"))
    assert alert_rgb not in _all_fg_rgbs([ali_ln])

    # Case B: Mixed WARNING actionable + alias peer.
    mixed_warn = _make_symbol(
        "Sym_MixedWarn",
        overlap_count=1,
        overlap_severity="WARNING",
        overlap_with=("WarnPeer", "AliasPeer2"),
        issue_codes=("ADDR_OVERLAP_PARTIAL_MEAS",),
    )
    lines_b = render_right_crossrefs(base_rep, mixed_warn, 42, pal)
    _assert_bounded_lines(lines_b, 42, 48)
    wp_ln = next(ln for ln in lines_b if "WarnPeer" in ln.plain)
    ap2_ln = next(ln for ln in lines_b if "AliasPeer2" in ln.plain)
    assert warn_rgb in _fg_rgbs_from_styles(_styles_for_substring(wp_ln, "▲"))
    assert alert_rgb not in _fg_rgbs_from_styles(_styles_for_substring(wp_ln, "▲"))
    assert "≈" in ap2_ln.plain and dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(ap2_ln, "≈"))

    # Case C: Real analyzed unmapped + alias symbol (UNMAPPED_ADDR tag in warn, alias peer in dim ≈).
    unm_rep = analyze_a2l(_write_a2l(tmp_path, "dock_unm_alias.a2l", _a2l_alias_only(pair_count=1, unmapped=True)))
    unm_sym = unm_rep.symbols[0]
    assert unm_sym.overlap_count == 0 and unm_sym.overlap_severity == "INFO" and "UNMAPPED_ADDR" in unm_sym.issue_codes
    lines_c = render_right_crossrefs(unm_rep, unm_sym, 42, pal)
    _assert_bounded_lines(lines_c, 42, 48)
    tag_ln = next(ln for ln in lines_c if "UNMAPPED_ADDR" in ln.plain)
    peer_ln = next(ln for ln in lines_c if unm_sym.overlap_with[0] in ln.plain)
    assert warn_rgb in _fg_rgbs_from_styles(_styles_for_substring(tag_ln, "UNMAPPED_ADDR"))
    assert "≈" in peer_ln.plain and "▲" not in peer_ln.plain
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(peer_ln, "≈"))
    assert alert_rgb not in _all_fg_rgbs(lines_c)

    # Case D: Pure mapped alias-only symbol -> dim Alias header + dim ≈ peer, NOT "Clean (0 issues)".
    pure_alias = _make_symbol(
        "PureAlias",
        overlap_count=0,
        overlap_severity="INFO",
        overlap_with=("PurePeer",),
        issue_codes=(),
    )
    lines_d = render_right_crossrefs(base_rep, pure_alias, 42, pal)
    _assert_bounded_lines(lines_d, 42, 48)
    joined_d = "\n".join(ln.plain for ln in lines_d)
    assert "Alias view (INFO · 0 conflicts)" in joined_d
    assert "Clean (0 issues)" not in joined_d
    hdr_d = next(ln for ln in lines_d if "Alias view (INFO · 0 conflicts)" in ln.plain)
    assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(hdr_d, "Alias view (INFO · 0 conflicts)"))
    assert alert_rgb not in _all_fg_rgbs(lines_d)

    # Case E: Zero-peer actionable overlap must NOT be marked clean!
    zero_peer_err = _make_symbol("ZeroPeerErr", overlap_count=2, overlap_severity="ERROR", overlap_with=(), issue_codes=())
    lines_e = render_right_crossrefs(base_rep, zero_peer_err, 42, pal)
    _assert_bounded_lines(lines_e, 42, 48)
    joined_e = "\n".join(ln.plain for ln in lines_e)
    assert "Clean (0 issues)" not in joined_e
    zp_ln = next(ln for ln in lines_e if "▲ 2 overlap(s)" in ln.plain)
    assert alert_rgb in _fg_rgbs_from_styles(_styles_for_substring(zp_ln, "▲ 2 overlap(s)"))

    zero_peer_warn = _make_symbol("ZeroPeerWarn", overlap_count=2, overlap_severity="WARNING", overlap_with=(), issue_codes=())
    lines_ew = render_right_crossrefs(base_rep, zero_peer_warn, 42, pal)
    zpw_ln = next(ln for ln in lines_ew if "▲ 2 overlap(s)" in ln.plain)
    assert warn_rgb in _fg_rgbs_from_styles(_styles_for_substring(zpw_ln, "▲ 2 overlap(s)"))
    assert alert_rgb not in _fg_rgbs_from_styles(_styles_for_substring(zpw_ln, "▲ 2 overlap(s)"))

    # Case F: Clean disjoint bitfield symbol -> ready "Clean (0 issues)".
    clean_sym = _make_symbol("CleanBF", bit_mask=0x0001, overlap_count=0, overlap_severity="", overlap_with=(), issue_codes=())
    lines_f = render_right_crossrefs(base_rep, clean_sym, 42, pal)
    clean_ln = next(ln for ln in lines_f if "Clean (0 issues)" in ln.plain)
    assert ready_rgb in _fg_rgbs_from_styles(_styles_for_substring(clean_ln, "Clean (0 issues)"))


def test_r_val_024_6_right_dock_multimodule_compu_layout_segment_match() -> None:
    """R-VAL-024/6: Right dock resolves COMPU_METHOD, RECORD_LAYOUT, and MEMORY_SEGMENT preferring same module + ext."""
    pal = MappingProxyType(dict(LEDGER_PALETTE))

    rep = A2LReport(
        compu_methods=[
            CompuMethodReport(
                name="CM_SHARED",
                conversion_type="RAT_FUNC",
                format_str="%6.1",
                unit="rpm",
                formula_summary="f(x) = x * 1",
                tab_ref="",
                tab_entries=(),
                ref_count=1,
                unused=False,
                line_start=1,
                line_end=3,
                raw_snippet="",
                module_name="MOD_0",
            ),
            CompuMethodReport(
                name="CM_SHARED",
                conversion_type="LINEAR",
                format_str="%6.2",
                unit="bar",
                formula_summary="f(x) = x * 10",
                tab_ref="",
                tab_entries=(),
                ref_count=1,
                unused=False,
                line_start=10,
                line_end=12,
                raw_snippet="",
                module_name="MOD_1",
            ),
        ],
        record_layouts=[
            RecordLayoutReport(
                name="RL_SHARED",
                deposit_summary="UWORD",
                byte_order="MSB_LAST",
                fields=("FNC_VALUES 1 UWORD",),
                ref_count=1,
                unused=False,
                line_start=4,
                line_end=6,
                raw_snippet="",
                module_name="MOD_0",
            ),
            RecordLayoutReport(
                name="RL_SHARED",
                deposit_summary="FLOAT32_IEEE",
                byte_order="MSB_FIRST",
                fields=("FNC_VALUES 1 FLOAT32_IEEE",),
                ref_count=1,
                unused=False,
                line_start=14,
                line_end=16,
                raw_snippet="",
                module_name="MOD_1",
            ),
        ],
        segments=[
            _make_segment(
                "SEG_SHARED",
                0x80000000,
                0x1000,
                usage="DATA",
                kind="FLASH",
                occupancy_pct=11.0,
                module_name="MOD_0",
                address_extension=0,
            ),
            _make_segment(
                "SEG_SHARED",
                0x90000000,
                0x1000,
                usage="VARIABLES",
                kind="RAM",
                occupancy_pct=44.0,
                module_name="MOD_1",
                address_extension=0,
            ),
            _make_segment(
                "SEG_SHARED",
                0xA0000000,
                0x1000,
                usage="CODE",
                kind="EPROM",
                occupancy_pct=88.0,
                module_name="MOD_1",
                address_extension=2,
            ),
        ],
    )

    sym_m1_ext2 = _make_symbol(
        "Sym_M1_Ext2",
        compu_method="CM_SHARED",
        record_layout="RL_SHARED",
        segment_name="SEG_SHARED",
        module_name="MOD_1",
        address_extension=2,
        address=0xA0000100,
    )
    lines_m1 = render_right_crossrefs(rep, sym_m1_ext2, 46, pal)
    _assert_bounded_lines(lines_m1, 46, 48)
    joined_m1 = "\n".join(ln.plain for ln in lines_m1)
    assert "bar" in joined_m1 or "LINEAR" in joined_m1 or "x * 10" in joined_m1
    assert "rpm" not in joined_m1
    assert "FLOAT32_IEEE" in joined_m1 or "MSB_FIRST" in joined_m1
    assert "UWORD" not in joined_m1
    assert "88" in joined_m1 or "EPROM" in joined_m1 or "a0000000" in joined_m1.lower()
    assert "11.0%" not in joined_m1 and "44.0%" not in joined_m1

    sym_m0 = _make_symbol(
        "Sym_M0",
        compu_method="CM_SHARED",
        record_layout="RL_SHARED",
        segment_name="SEG_SHARED",
        module_name="MOD_0",
        address_extension=0,
        address=0x80000100,
    )
    lines_m0 = render_right_crossrefs(rep, sym_m0, 46, pal)
    _assert_bounded_lines(lines_m0, 46, 48)
    joined_m0 = "\n".join(ln.plain for ln in lines_m0)
    assert "rpm" in joined_m0 or "RAT_FUNC" in joined_m0
    assert "UWORD" in joined_m0 or "MSB_LAST" in joined_m0
    assert "11" in joined_m0 or "FLASH" in joined_m0 or "80000000" in joined_m0.lower()

    # Name-only fallback for MOD_2 without its own definitions, plus None-item safety.
    rep_with_nones = A2LReport(
        compu_methods=[None, *rep.compu_methods],  # type: ignore[list-item]
        record_layouts=[None, *rep.record_layouts],  # type: ignore[list-item]
        segments=[None, *rep.segments],  # type: ignore[list-item]
    )
    sym_m2 = _make_symbol(
        "Sym_M2_Fallback",
        compu_method="CM_SHARED",
        record_layout="RL_SHARED",
        segment_name="SEG_SHARED",
        module_name="MOD_2",
        address_extension=0,
    )
    lines_m2 = render_right_crossrefs(rep_with_nones, sym_m2, 46, pal)
    _assert_bounded_lines(lines_m2, 46, 48)
    joined_m2 = "\n".join(ln.plain for ln in lines_m2)
    assert "CM_SHARED" in joined_m2
    assert "RL_SHARED" in joined_m2
    assert "SEG_SHARED" in joined_m2
    assert "MISSING" not in joined_m2, f"Name-only fallback failed to resolve CM_SHARED:\n{joined_m2}"
    assert "rpm" in joined_m2 or "RAT_FUNC" in joined_m2
    assert "UWORD" in joined_m2 or "MSB_LAST" in joined_m2


def test_r_val_024_7_widgets_bounds_and_markup_safety_preserved() -> None:
    """R-VAL-024/7: Parameter card, symbols stream, and right dock preserve bounds, literal markup, and read-only palettes."""
    hostile = _make_symbol(
        "Hostile_[bold red]SYM[/]\u2028",
        module_name="[bold red]MOD[/]\u2028\x1b[31m\u202e",
        bit_mask=0x000F,
        address_extension=1,
        address_type="[bold red]PBYTE[/]\u2029",
        size_unknown=True,
        size_reason="[bold red]REASON[/]\u2028",
        overlap_count=1,
        overlap_severity="ERROR",
        overlap_with=("[bold red]PEER1[/]\u2028", "[bold red]ALIAS2[/]\u2029"),
        issue_codes=("[bold red]CODE[/]\u2028",),
        compu_method="[bold red]CM[/]\u2028",
        record_layout="[bold red]RL[/]\u2028",
        segment_name="[bold red]SEG[/]\u2028",
    )
    rep = A2LReport(
        symbols=[None, hostile],  # type: ignore[list-item]
        compu_methods=[None],  # type: ignore[list-item]
        record_layouts=[None],  # type: ignore[list-item]
        segments=[None],  # type: ignore[list-item]
    )

    for _name, raw_pal in ALL_HOST_PALETTES:
        proxy = MappingProxyType(dict(raw_pal))
        for card_w in (24, 80):
            card = render_param_card(hostile, card_w, proxy)
            _assert_bounded_lines(card, card_w)
            _assert_no_hardcoded_bw(card)
            _assert_no_markup_or_ctrl_leak(card)
        for dock_w in (24, 40):
            dock = render_right_crossrefs(rep, hostile, dock_w, proxy)
            _assert_bounded_lines(dock, dock_w, 48)
            _assert_no_hardcoded_bw(dock)
            _assert_no_markup_or_ctrl_leak(dock)
        sym_view, _ = render_center_view(rep, "symbols", 80, 24, proxy)
        _assert_bounded_lines(sym_view, 80, 24)
        _assert_no_hardcoded_bw(sym_view)
        _assert_no_markup_or_ctrl_leak(sym_view)
        assert dict(proxy) == raw_pal

    # Verify literal brackets survived sanitization (not stripped by Rich markup parsing).
    card_80 = "\n".join(ln.plain for ln in render_param_card(hostile, 90, LEDGER_PALETTE))
    assert "[bold red]MOD[/]" in card_80


# ===========================================================================
# R-VAL-025: Live Textual Inspector parity & address-aware audit sync (5)
# ===========================================================================


async def test_r_val_025_1_live_audit_25char_codes_unclipped(tmp_path: Path) -> None:
    """R-VAL-025/1: Live A2LInspectorScreen at 150x44 renders 20-to-25-char overlap codes unclipped in Audit view."""
    a2l_path = _write_a2l(tmp_path, "live_25char.a2l", _a2l_all_classified_overlaps())
    rep = analyze_a2l(a2l_path)
    expected_codes = (
        "ADDR_OVERLAP_PARTIAL_MEAS",
        "ADDR_OVERLAP_BITFIELD_RW",
        "ADDR_OVERLAP_CAL_EXACT",
        "ADDR_OVERLAP_PARTIAL",
    )
    assert all(any(f.code == code for f in rep.findings) for code in expected_codes)

    proxy = MappingProxyType(dict(CORGI_PALETTE))
    screen = A2LInspectorScreen(a2l_path, pal=proxy)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("6")
        await pilot.pause()

        center = screen.query_one("#a2l-center")
        center_lines = _widget_lines(center)
        center_text = "\n".join(ln.plain for ln in center_lines)
        for code in expected_codes:
            assert code in center_text, f"Live Audit pane clipped {code!r}:\n{center_text}"
        _assert_no_hardcoded_bw(center_lines)

        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [False]


async def test_r_val_025_2_live_alias_only_kpi_and_tree_zero_alert(tmp_path: Path) -> None:
    """R-VAL-025/2: Live screen on alias-only A2L paints KPI ▲0 OVL ready, alias dim, Audit tree dim, and ISSUES empty."""
    a2l_path = _write_a2l(tmp_path, "live_alias.a2l", _a2l_alias_only(pair_count=2, unmapped=False))
    rep = analyze_a2l(a2l_path)
    metrics = summarize_audit_metrics(rep)
    assert metrics["total_overlap_pairs"] == 0 and metrics["total_alias_pairs"] == 2
    assert metrics["severity_counts"]["ERROR"] == 0 and metrics["severity_counts"]["WARNING"] == 0

    proxy = MappingProxyType(dict(LEDGER_PALETTE))
    alert_rgb = _rgb(LEDGER_PALETTE["alert"])
    ready_rgb = _rgb(LEDGER_PALETTE["ready"])
    dim_rgb = _rgb(LEDGER_PALETTE["dim"])
    warn_rgb = _rgb(LEDGER_PALETTE["warn"])

    screen = A2LInspectorScreen(a2l_path, pal=proxy)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()

        # KPI strip: ▲0 OVL in ready, ≈2 alias in dim, zero alert spans.
        kpi_lines = _widget_lines(screen.query_one("#a2l-kpi"))
        kpi_r2 = _find_line(kpi_lines, "▲0 OVL", context="live alias-only KPI")
        assert "≈2 alias" in kpi_r2.plain
        assert ready_rgb in _fg_rgbs_from_styles(_styles_for_substring(kpi_r2, "▲0 OVL"))
        assert dim_rgb in _fg_rgbs_from_styles(_styles_for_substring(kpi_r2, "≈2 alias"))
        assert alert_rgb not in _all_fg_rgbs(kpi_lines)

        # Tree Audit branch: ! AUDIT (2) in dim (NOT warn amber, NOT alert red).
        tree_lines = _widget_lines(screen.query_one("#a2l-tree"))
        audit_row = _find_line(tree_lines, "! AUDIT (2)", context="live alias-only tree")
        audit_rgbs = _fg_rgbs_from_styles(_styles_for_substring(audit_row, "! AUDIT (2)"))
        assert dim_rgb in audit_rgbs
        assert warn_rgb not in audit_rgbs
        assert alert_rgb not in audit_rgbs

        # Symbols view: right dock shows Alias view in dim with zero alert, and ISSUES filter has 0 matches.
        await pilot.press("2")
        await pilot.pause()
        right_lines = _widget_lines(screen.query_one("#a2l-right"))
        right_plain = "\n".join(ln.plain for ln in right_lines)
        assert "Alias view (INFO · 0 conflicts)" in right_plain
        assert "≈" in right_plain
        assert alert_rgb not in _all_fg_rgbs(right_lines)

        # Cycle filter 'f' to ISSUES (ALL -> CURVE/MAP -> MEASUREMENT -> AXIS_PTS -> ISSUES = 4 presses).
        for _ in range(4):
            await pilot.press("f")
            await pilot.pause()
        center_plain = _widget_plain_text(screen.query_one("#a2l-center"))
        assert "Ali_0_A" not in center_plain

        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [False]


async def test_r_val_025_3_live_multimodule_audit_syncs_exact_symbol_and_dock(tmp_path: Path) -> None:
    """R-VAL-025/3: Live Audit selection syncs multi-module same-name symbols by non-bool (name, address, line) over valid findings."""
    # Part A: Real 2-module A2L with SharedParam at 0x80000100 (MOD_A, first) and 0x90000200 (MOD_B, second).
    multi_path = _write_a2l(tmp_path, "live_multi.a2l", _a2l_multimodule_same_name())
    multi_rep = analyze_a2l(multi_path)
    assert multi_rep.symbols[0].name == "SharedParam" and multi_rep.symbols[0].module_name == "MOD_A"
    assert multi_rep.findings[0].symbol == "SharedParam" and multi_rep.findings[0].address == 0x90000200
    assert multi_rep.findings[1].symbol == "SharedParam" and multi_rep.findings[1].address == 0x80000100

    screen = A2LInspectorScreen(multi_path, pal=MappingProxyType(dict(CORGI_PALETTE)))
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("6")
        await pilot.pause()

        # Finding 0 -> MOD_B SharedParam at 0x90000200 (must NOT sync to first MOD_A symbol!).
        right_0 = _widget_plain_text(screen.query_one("#a2l-right"))
        assert "CM_B" in right_0 and "RL_B" in right_0 and "SEG_B" in right_0, right_0
        assert "CM_A" not in right_0 and "SEG_A" not in right_0, right_0
        assert screen._active_sym is not None
        assert screen._active_sym.address == 0x90000200
        assert screen._active_sym.module_name == "MOD_B"

        # Focus center pane and move cursor down to Finding 1 -> MOD_A SharedParam at 0x80000100.
        if screen.focused is None or screen.focused.id != "a2l-center":
            await pilot.press("tab")
            await pilot.pause()
        assert screen.focused is not None and screen.focused.id == "a2l-center"
        await pilot.press("j")
        await pilot.pause()

        right_1 = _widget_plain_text(screen.query_one("#a2l-right"))
        assert "CM_A" in right_1 and "RL_A" in right_1 and "SEG_A" in right_1, right_1
        assert "CM_B" not in right_1 and "SEG_B" not in right_1, right_1
        assert screen._active_sym is not None
        assert screen._active_sym.address == 0x80000100
        assert screen._active_sym.module_name == "MOD_A"

        await pilot.press("escape")
        await pilot.pause()

    # Part B: Synthetic report with None in findings/symbols, identical address, line disambiguation, and bool address=True!
    synth_rep = A2LReport(
        filename="synth_multi.a2l",
        asap2_version="1.71",
        project_name="SynthP",
        module_name="MOD_A",
        symbols=[
            None,  # type: ignore[list-item]
            _make_symbol(
                "DupSym",
                address=0x80000100,
                line_start=10,
                module_name="MOD_A",
                compu_method="CM_LINE10",
                record_layout="RL_LINE10",
                segment_name="SEG_LINE10",
            ),
            _make_symbol(
                "DupSym",
                address=0x80000100,
                line_start=50,
                module_name="MOD_B",
                compu_method="CM_LINE50",
                record_layout="RL_LINE50",
                segment_name="SEG_LINE50",
            ),
        ],
        findings=[
            None,  # type: ignore[list-item]
            object(),  # type: ignore[list-item]
            AuditFinding("WARNING", "UNMAPPED_ADDR", "DupSym", True, 50, "bool addr line 50"),  # type: ignore[arg-type]
        ],
    )
    screen_b = A2LInspectorScreen(multi_path, pal=MappingProxyType(dict(LEDGER_PALETTE)), report=synth_rep)
    app_b = _ModalHarnessApp(screen_b)
    async with app_b.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        await pilot.press("6")
        await pilot.pause()

        right_b = _widget_plain_text(screen_b.query_one("#a2l-right"))
        assert "CM_LINE50" in right_b and "RL_LINE50" in right_b, right_b
        assert "CM_LINE10" not in right_b, right_b
        assert screen_b._active_sym is not None
        assert screen_b._active_sym.line_start == 50
        assert screen_b._active_sym.module_name == "MOD_B"

        await pilot.press("escape")
        await pilot.pause()


async def test_r_val_025_4_live_120x34_and_150x44_bounds_and_fold(tmp_path: Path) -> None:
    """R-VAL-025/4: Live screen enforces responsive dock fold at 120x34, unfold at 150x44, bounds, and Tab focus."""
    assert RIGHT_DOCK_MIN_WIDTH == 132
    a2l_path = _write_a2l(tmp_path, "live_bounds.a2l", _a2l_all_classified_overlaps())

    screen = A2LInspectorScreen(a2l_path, pal=MappingProxyType(dict(DARKSIDE_PALETTE)))
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(120, 34)) as pilot:
        await pilot.pause()
        tree = screen.query_one("#a2l-tree")
        center = screen.query_one("#a2l-center")
        right = screen.query_one("#a2l-right")

        assert right.display is False
        assert tree.display is True and center.display is True
        assert tree.region.right <= 120 and center.region.right <= 120

        # Navigate Audit and Symbols views at 120x34 and test Tab focus switching.
        await pilot.press("6")
        await pilot.pause()
        assert "ADDR_OVERLAP_PARTIAL_MEAS" in _widget_plain_text(center)
        _assert_bounded_lines(_widget_lines(screen.query_one("#a2l-kpi")), 120)

        first_focus = screen.focused.id if screen.focused is not None else ""
        assert first_focus in {"a2l-tree", "a2l-center"}
        await pilot.press("tab")
        await pilot.pause()
        assert screen.focused is not None and screen.focused.id != first_focus

        await pilot.press("2")
        await pilot.pause()
        assert "C_PartA" in _widget_plain_text(center)

        # Resize dynamically to 150x44 -> right dock unfolds and displays cross-references.
        await pilot.resize_terminal(150, 44)
        await pilot.pause()
        assert right.display is True
        assert _widget_plain_text(right).strip() != ""
        _assert_bounded_lines(_widget_lines(screen.query_one("#a2l-kpi")), 150)

        await pilot.press("escape")
        await pilot.pause()
        assert app.dismiss_results == [False]


async def test_r_val_025_5_live_palette_parity_unmutated(tmp_path: Path) -> None:
    """R-VAL-025/5: Live screen honors Corgi, Darkside, and Ledger read-only palettes with zero black/white or mutation."""
    a2l_path = _write_a2l(tmp_path, "live_palettes.a2l", _a2l_all_classified_overlaps())

    for name, raw_pal in ALL_HOST_PALETTES:
        proxy = MappingProxyType(dict(raw_pal))
        screen = create_plugin().open_screen(a2l_path, proxy)
        assert isinstance(screen, A2LInspectorScreen)
        app = _ModalHarnessApp(screen)
        async with app.run_test(size=(150, 44)) as pilot:
            await pilot.pause()
            assert screen.styles.background.hex.lower() == raw_pal["ground"].lower(), (
                f"{name}: expected ground {raw_pal['ground']}, got {screen.styles.background.hex}"
            )

            collected_lines: list[Text] = []
            for key in ("1", "2", "6"):
                await pilot.press(key)
                await pilot.pause()
                for wid in ("#a2l-header", "#a2l-kpi", "#a2l-tree", "#a2l-center", "#a2l-right", "#a2l-footer"):
                    collected_lines.extend(_widget_lines(screen.query_one(wid)))

            _assert_no_hardcoded_bw(collected_lines)
            fg_rgbs = _all_fg_rgbs(collected_lines)
            for token in ("alert", "warn", "dim"):
                assert _rgb(raw_pal[token]) in fg_rgbs, f"{name}: missing resolved {token} color live"

            await pilot.press("escape")
            await pilot.pause()
            assert app.dismiss_results == [False]
        assert dict(proxy) == raw_pal


# ===========================================================================
# E5 Remediation Regression Tests (F-9..F-13)
# ===========================================================================


def test_e5_f9_compu_layouts_protocol_none_and_str_collections_safe() -> None:
    """E5 F-9: render_center_view compu/layouts/protocol survive None elements and str collections."""
    from folio_a2l.model import ProtocolReport

    pal = MappingProxyType(dict(CORGI_PALETTE))
    rep_none = A2LReport(
        compu_methods=[None],  # type: ignore[list-item]
        record_layouts=[None],  # type: ignore[list-item]
        protocol=ProtocolReport(events="not_a_seq", advanced_items="bad"),  # type: ignore[arg-type]
    )
    rep_str = A2LReport(
        compu_methods="abc",  # type: ignore[arg-type]
        record_layouts="def",  # type: ignore[arg-type]
    )
    for rep in (rep_none, rep_str):
        for sec in ("compu", "layouts", "protocol"):
            lines, count = render_center_view(rep, sec, 80, 24, pal)
            _assert_bounded_lines(lines, 80, 24)
            assert count == 0


def test_e5_f10_param_card_and_snippet_non_int_bool_line_and_addr_safe() -> None:
    """E5 F-10: render_param_card / _append_snippet_block reject None/str/bool/inf line numbers and non-addr styles."""
    pal = MappingProxyType(dict(CORGI_PALETTE))
    warn_rgb = _rgb(CORGI_PALETTE["warn"])
    accent_rgb = _rgb(CORGI_PALETTE["accent"])

    for ls, le in ((None, None), ("bad", "bad"), (10, None), (10, "bad"), (True, True), (float("inf"), float("inf")), (10, True)):
        sym = _make_symbol(
            "HostileLineSym",
            address=True,  # type: ignore[arg-type]
            line_start=ls,  # type: ignore[arg-type]
            line_end=le,  # type: ignore[arg-type]
            raw_snippet="/begin CHARACTERISTIC X\n/end CHARACTERISTIC",
        )
        lines = render_param_card(sym, 80, pal)
        _assert_bounded_lines(lines, 80)
        joined = "\n".join(ln.plain for ln in lines)
        assert "LTrue" not in joined and "Linf" not in joined and "-True" not in joined
        r1 = _find_line(lines, "Addr:", context="param card row 1")
        none_rgbs = _fg_rgbs_from_styles(_styles_for_substring(r1, "(none)"))
        assert warn_rgb in none_rgbs and accent_rgb not in none_rgbs


async def test_e5_f11_screen_overview_activate_skips_none_segments(tmp_path: Path) -> None:
    """E5 F-11: Pressing Enter in Overview skips None segments without crashing and scopes to first valid segment."""
    a2l_path = _write_a2l(tmp_path, "f11_dummy.a2l", _a2l_alias_only())
    seg = _make_segment("SEG_VALID", 0x80000000, 0x1000)
    sym = _make_symbol("Sym_InSeg", address=0x80000100, segment_name="SEG_VALID")
    rep = A2LReport(
        filename="f11.a2l",
        segments=[None, seg],  # type: ignore[list-item]
        symbols=[None, sym],  # type: ignore[list-item]
    )
    pal = MappingProxyType(dict(CORGI_PALETTE))
    screen = A2LInspectorScreen(a2l_path, pal=pal)
    app = _ModalHarnessApp(screen)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        screen._report = rep
        screen._active_section = "overview"
        screen._active_pane = "center"
        screen._section_cursors["overview"] = 0
        screen._tree_entries = build_tree_entries(rep, set())
        screen._refresh_all()
        screen.query_one("#a2l-center").focus()
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert screen._active_section == "symbols"
        assert screen._scope_kind == "segment"
        assert screen._scope_name == "SEG_VALID"


def test_e5_f12_raising_mappings_never_crash_dossier_or_widgets() -> None:
    """E5 F-12: Hostile raising Mappings in unmapped_ranges/mod_common/mod_par/kind_counts/xcp_can never crash UI or dossier."""
    from folio_a2l.dossier import _format_subtitle, _render_telemetry_lines
    from folio_a2l.model import ProtocolReport

    class _ExplodingMap(Mapping):
        def __getitem__(self, key: object) -> object:
            raise RuntimeError(f"boom get {key}")

        def __iter__(self):
            raise RuntimeError("boom iter")

        def __len__(self) -> int:
            return 1

    pal = dict(CORGI_PALETTE)
    rep = A2LReport(
        filename="boom.a2l",
        mod_common=_ExplodingMap(),  # type: ignore[arg-type]
        mod_par=_ExplodingMap(),  # type: ignore[arg-type]
        kind_counts=_ExplodingMap(),  # type: ignore[arg-type]
        unmapped_ranges=[_ExplodingMap()],  # type: ignore[list-item]
        protocol=ProtocolReport(xcp_can=_ExplodingMap()),  # type: ignore[arg-type]
    )
    _format_subtitle(rep, 48, pal)
    _render_telemetry_lines(rep, 48, pal)
    build_kpi_strip(rep, 120, pal)
    build_tree_entries(rep, set())
    for sec in ("overview", "protocol", "audit"):
        lines, _ = render_center_view(rep, sec, 80, 24, pal)
        _assert_bounded_lines(lines, 80, 24)


def test_e5_f13_audit_detail_omits_nonpositive_line_and_negative_address() -> None:
    """E5 F-13: Audit view detail line omits L0/L-5 and negative (none) addresses."""
    pal = MappingProxyType(dict(CORGI_PALETTE))
    for bad_line, bad_addr in ((-5, -1), (0, -16)):
        rep = A2LReport(
            findings=[
                AuditFinding("WARNING", "UNMAPPED_ADDR", "SymNeg", bad_addr, bad_line, "clean detail text")
            ]
        )
        lines, _ = render_center_view(rep, "audit", 80, 20, pal)
        _assert_bounded_lines(lines, 80, 20)
        det = _find_line(lines, "Detail:", context="audit detail row")
        assert f"L{bad_line}" not in det.plain
        assert "(none)" not in det.plain
        assert "clean detail text" in det.plain
