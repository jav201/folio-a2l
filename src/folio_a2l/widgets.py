"""Pure, palette-aware Rich view builders for the ASAP2 (.a2l) analyzer TUI.

Provides header, executive KPI strip, collapsible ASAP2 structural tree,
filterable center views with Braille dot-matrix gauges, expanded parameter
records, right cross-reference dock, non-blocking slide-down export bar, and
status footer builders without importing ``textual`` or host packages.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
import math
import os
from pathlib import Path
import re
import stat
from types import SimpleNamespace
from typing import Any

from rich.cells import cell_len
from rich.text import Text

from .export_text import ALIAS_OVERLAP_CODES, summarize_audit_metrics
from .firmware import SUPPORTED_FIRMWARE_EXTENSIONS
from .model import (
    A2LReport,
    AuditFinding,
    CompuMethodReport,
    MAX_SNIPPET_LINES,
    MemorySegmentReport,
    RecordLayoutReport,
    SymbolReport,
    sanitize_text,
)
from .render import (
    DEFAULT_PALETTE,
    MAX_RENDER_WIDTH,
    MIN_DOSSIER_WIDTH,
    clip_text,
    format_addr,
    format_bytes,
    kind_color,
    panel_rule,
    render_braille_atlas,
    render_braille_bar,
    resolve_palette,
)

__all__ = [
    "EXPORT_FORMAT_SPECS",
    "MAX_SIBLING_SCAN_ENTRIES",
    "RIGHT_DOCK_MIN_WIDTH",
    "SECTION_IDS",
    "SYMBOL_FILTERS",
    "TreeEntry",
    "build_kpi_strip",
    "build_tree_entries",
    "discover_sibling_firmware",
    "export_bar_hit_action",
    "filter_symbols",
    "header_hit_action",
    "pair_bar_hit_action",
    "render_asap2_tree",
    "render_center_view",
    "render_export_bar",
    "render_modal_header",
    "render_pair_bar",
    "render_param_card",
    "render_right_crossrefs",
    "render_status_footer",
]

MAX_SIBLING_SCAN_ENTRIES: int = 512
RIGHT_DOCK_MIN_WIDTH: int = 132
SYMBOL_FILTERS: tuple[str, ...] = ("ALL", "CURVE/MAP", "MEASUREMENT", "AXIS_PTS", "ISSUES")
SECTION_IDS: tuple[str, ...] = ("overview", "symbols", "compu", "layouts", "protocol", "audit")
EXPORT_FORMAT_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("H", "html", "HTML Report", "Offline · 8 sections"),
    ("M", "md", "Markdown", "Git / PR friendly"),
    ("C", "csv", "Symbols CSV", "Spreadsheet / Pandas"),
    ("X", "json", "Full JSON", "RFC 8259 / CI"),
)

_LINE_SEP_RE = re.compile(r"[\r\n\u2028\u2029]")
_FW_PATH_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_FW_EXT_RANK: dict[str, int] = {
    ".s19": 0,
    ".hex": 1,
    ".srec": 2,
    ".s28": 3,
    ".s37": 4,
    ".mot": 5,
    ".ihex": 6,
}
_CURVE_MAP_KINDS = frozenset({"CURVE", "MAP", "CUBOID", "CUBE_4", "CUBE_5"})
_VALID_SCOPES = frozenset({"group", "function", "segment"})
_VALID_EXPORT_FMTS = frozenset({"html", "md", "csv", "json"})
_VALID_STATUS_KINDS = frozenset({"idle", "ok", "error"})
_MAX_TREE_SEGMENTS = 24
_MAX_TREE_HIERARCHY = 32
_MAX_CROSSREF_ITEMS = 6
_MAX_CROSSREF_LINES = 48
_ERROR_ISSUE_CODES: frozenset[str] = frozenset(
    {
        "PARSE_ERROR",
        "INVALID_ADDR",
        "INVALID_BIT_MASK",
        "INVALID_ALIGNMENT",
        "SEGMENT_OVERFLOW",
        "DUPLICATE_SYMBOL",
        "MISSING_COMPU",
        "MISSING_LAYOUT",
        "MISSING_COMPU_TAB",
        "MISSING_AXIS_REF",
        "MISSING_TYPEDEF",
        "ADDR_OVERLAP_PARTIAL",
        "ADDR_OVERLAP",
    }
)
_SEVERITY_RANK: dict[str, int] = {"ERROR": 0, "WARNING": 1, "INFO": 2}


@dataclass(frozen=True, slots=True)
class TreeEntry:
    """Single row entry in the collapsible ASAP2 structural navigation tree."""

    key: str
    section: str
    label: str
    depth: int
    expandable: bool
    expanded: bool
    color_token: str
    scope_kind: str = ""
    scope_name: str = ""


def _clamp_int(value: object, low: int, high: int, default: int) -> int:
    """Clamp a non-bool integer to ``[low, high]``, falling back to ``default``."""
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    ival = int(value)
    if ival < low:
        return low
    if ival > high:
        return high
    return ival


def _clamp_width(width: object) -> int:
    return _clamp_int(width, MIN_DOSSIER_WIDTH, MAX_RENDER_WIDTH, 80)


def _clamp_height(height: object) -> int:
    return _clamp_int(height, 1, 256, 24)


def _clamp_index(idx: object, count: int) -> int:
    return _clamp_int(idx, 0, max(0, count - 1), 0)


def _clamp_snippet_lines(val: object) -> int:
    return _clamp_int(val, 0, MAX_SNIPPET_LINES, 8)


def _clean(raw: object) -> str:
    """Sanitize arbitrary text into a single line with no Unicode line separators."""
    return _LINE_SEP_RE.sub("", sanitize_text(raw))


def _safe_nonneg_int(val: object) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        return 0
    return max(0, int(val))


def _safe_finite_float(val: object, default: float = 0.0) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    try:
        fval = float(val)
    except (OverflowError, TypeError, ValueError):
        return default
    return fval if math.isfinite(fval) else default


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


def _safe_map_get(mapping: object, key: object, default: object = None) -> object:
    """Safely fetch ``key`` from a ``Mapping`` without propagating mapping exceptions."""
    if not isinstance(mapping, Mapping):
        return default
    try:
        return mapping.get(key, default)
    except Exception:
        return default


def _safe_map_items(mapping: object) -> list[tuple[object, object]]:
    """Safely materialize ``(key, value)`` pairs from a ``Mapping``."""
    if not isinstance(mapping, Mapping):
        return []
    try:
        return list(mapping.items())
    except Exception:
        return []


def _safe_summarize_audit_metrics(report: A2LReport) -> dict[str, Any]:
    """Call ``summarize_audit_metrics`` resiliently if ``unmapped_ranges`` contains hostile mappings."""
    try:
        return summarize_audit_metrics(report)
    except Exception:
        safe_unmapped: list[dict[str, object]] = []
        for entry in _safe_seq(getattr(report, "unmapped_ranges", None)):
            if isinstance(entry, Mapping):
                try:
                    cnt = entry.get("count", 0)
                except Exception:
                    continue
                safe_unmapped.append({"count": cnt})
        proxy = SimpleNamespace(
            findings=getattr(report, "findings", ()),
            symbols=getattr(report, "symbols", ()),
            unmapped_ranges=safe_unmapped,
            compu_methods=getattr(report, "compu_methods", ()),
            record_layouts=getattr(report, "record_layouts", ()),
            total_overlap_pairs=getattr(report, "total_overlap_pairs", 0),
            total_alias_pairs=getattr(report, "total_alias_pairs", 0),
            total_parse_errors=getattr(report, "total_parse_errors", 0),
            actionable_overlap_symbols=getattr(report, "actionable_overlap_symbols", 0),
            alias_overlap_symbols=getattr(report, "alias_overlap_symbols", 0),
        )
        return summarize_audit_metrics(proxy)  # type: ignore[arg-type]


def _is_valid_finding(item: object) -> bool:
    """Return True iff ``item`` is a non-None finding-like object with severity or code."""
    return item is not None and (hasattr(item, "severity") or hasattr(item, "code"))


def _is_error_issue_code(code: str, sym: SymbolReport | None = None) -> bool:
    """Return True iff ``code`` represents ERROR severity (accounting for dual-severity MISSING_ADDR)."""
    norm = _clean(code).strip().upper()
    if norm == "MISSING_ADDR":
        if sym is not None and _clean(getattr(sym, "section", "")).strip().upper() == "MEASUREMENT":
            return False
        return True
    return norm in _ERROR_ISSUE_CODES


def _actionable_issue_codes(sym: SymbolReport) -> tuple[str, ...]:
    """Return cleaned non-empty actionable issue codes, excluding informational alias codes."""
    out: list[str] = []
    for raw in _safe_seq(getattr(sym, "issue_codes", None)):
        tok = _clean(raw).strip()
        if tok and tok.upper() not in ALIAS_OVERLAP_CODES:
            out.append(tok)
    return tuple(out)


class _Line:
    """O(L) single-line Rich Text builder guaranteeing ``cell_len <= width``."""

    __slots__ = ("width", "used", "text")

    def __init__(self, width: int, *, base_style: str = "") -> None:
        self.width = width
        self.used = 0
        self.text = Text(style=base_style, no_wrap=True, overflow="crop")

    @property
    def remaining(self) -> int:
        return max(0, self.width - self.used)

    def add(self, raw: object, style: str = "") -> None:
        rem = self.width - self.used
        if rem <= 0:
            return
        clean = _clean(raw)
        if not clean:
            return
        seg_w = cell_len(clean)
        if seg_w <= rem:
            self.text.append(clean, style=style)
            self.used += seg_w
        else:
            clipped = clip_text(clean, rem)
            if clipped:
                self.text.append(clipped, style=style)
                self.used += cell_len(clipped)

    def add_padded(self, raw: object, col_width: int, style: str = "") -> None:
        rem = self.width - self.used
        if rem <= 0 or col_width <= 0:
            return
        target = min(col_width, rem)
        clipped = clip_text(raw, target)
        c_w = cell_len(clipped)
        pad = target - c_w
        out = clipped + (" " * pad) if pad > 0 else clipped
        self.text.append(out, style=style)
        self.used += target

    def add_text(self, rich_text: Text) -> None:
        rem = self.width - self.used
        if rem <= 0:
            return
        plain = rich_text.plain
        t_w = cell_len(plain)
        if t_w <= rem:
            self.text.append_text(rich_text)
            self.used += t_w
        else:
            clipped = clip_text(plain, rem)
            if clipped:
                self.text.append(clipped)
                self.used += cell_len(clipped)

    def pad(self, style: str = "") -> None:
        rem = self.width - self.used
        if rem > 0:
            self.text.append(" " * rem, style=style)
            self.used += rem

    def build(self) -> Text:
        return self.text


def _window_bounds(total: int, cursor: int, capacity: int) -> tuple[int, int]:
    """Compute an O(1) ``[start, end)`` slice of size ``<= capacity`` containing ``cursor``."""
    if total <= 0 or capacity <= 0:
        return (0, 0)
    if total <= capacity:
        return (0, total)
    clamped = max(0, min(total - 1, cursor))
    start = max(0, min(total - capacity, clamped - (capacity // 2)))
    return (start, min(total, start + capacity))


def _segment_color_token(seg: MemorySegmentReport) -> str:
    usage = _clean(seg.usage).strip().upper()
    kind = _clean(seg.kind).strip().upper()
    if "CODE" in usage:
        return "ready"
    if "VAR" in usage or kind in {"RAM", "REGISTER"}:
        return "source"
    return "accent"


def _severity_color(severity: str, pal: dict[str, str]) -> str:
    sev = _clean(severity).strip().upper()
    if sev == "ERROR":
        return pal["alert"]
    if sev == "WARNING":
        return pal["warn"]
    return pal["source"]


def _severity_tag(severity: str) -> str:
    sev = _clean(severity).strip().upper()
    if sev == "ERROR":
        return "ERR"
    if sev == "WARNING":
        return "WRN"
    return "INF"


def _extract_xcp_summary(report: A2LReport) -> tuple[str, bool]:
    """Extract a capped single-line XCP summary label and presence flag."""
    proto = getattr(report, "protocol", None)
    if proto is None:
        return ("No XCP", False)
    xcp_items = _safe_map_items(getattr(proto, "xcp_can", None))
    protocol_layer = _clean(getattr(proto, "protocol_layer", "")).strip()
    daq_summary = _clean(getattr(proto, "daq_summary", "")).strip()
    events = _safe_seq(getattr(proto, "events", None))
    if_data_count = _safe_nonneg_int(getattr(proto, "if_data_count", 0))

    has_xcp = bool(xcp_items or protocol_layer or daq_summary or events or if_data_count > 0)
    if not has_xcp:
        return ("No XCP", False)

    if xcp_items:
        baud = ""
        for k, v in xcp_items:
            ku = _clean(k).upper()
            if "BAUD" in ku:
                baud = _clean(v).strip()
                break
        if baud:
            return (clip_text(f"XCP/CAN {baud}", 24), True)
        _first_k, first_v = xcp_items[0]
        return (clip_text(f"XCP/CAN {_clean(first_v).strip()}", 24), True)

    if protocol_layer:
        return (clip_text(f"XCP {protocol_layer}", 24), True)
    if daq_summary:
        return (clip_text(f"XCP {daq_summary}", 24), True)
    return (clip_text(f"IF_DATA ({if_data_count})", 24), True)


def _split_snippet_lines(raw_snippet: object) -> list[str]:
    """Sanitize a multiline raw A2L snippet into safe single-line strings."""
    cleaned = sanitize_text(raw_snippet, multiline=True)
    if not cleaned:
        return []
    cleaned = cleaned.replace("\u2028", "\n").replace("\u2029", "\n")
    return cleaned.split("\n")


def _append_snippet_block(
    lines: list[Text],
    raw_snippet: object,
    line_start: int,
    line_end: int,
    width: int,
    pal: dict[str, str],
    max_lines: int,
) -> None:
    """Append a bounded, sanitized raw A2L snippet section into ``lines``."""
    if max_lines <= 0:
        return
    has_lno = isinstance(line_start, int) and not isinstance(line_start, bool) and line_start > 0
    has_end = (
        has_lno
        and isinstance(line_end, int)
        and not isinstance(line_end, bool)
        and line_end >= line_start
    )
    right_lbl = ""
    if has_lno:
        right_lbl = f"L{line_start}-{line_end}" if has_end else f"L{line_start}"
    lines.append(panel_rule("RAW A2L SNIPPET", width, pal, right=right_lbl))

    raw_lines = _split_snippet_lines(raw_snippet)
    if not raw_lines:
        empty = _Line(width)
        empty.add("  (no raw snippet captured)", pal["dim"])
        lines.append(empty.build())
        return

    shown = raw_lines[:max_lines]
    for idx, text_line in enumerate(shown):
        row = _Line(width)
        if has_lno:
            row.add(f"{line_start + idx:>5d} ", pal["dim"])
        else:
            row.add("  ")
        row.add("│ ", pal["track"])
        row.add(text_line, pal["ink"])
        lines.append(row.build())

    extra = len(raw_lines) - len(shown)
    if extra > 0:
        more = _Line(width)
        more.add(f"  … +{extra} more lines", pal["dim"])
        lines.append(more.build())


def _fw_fmt_label(fmt_raw: object) -> str:
    """Normalize a firmware format tag strictly to fixed safe literals."""
    if isinstance(fmt_raw, str):
        norm = fmt_raw.strip().lower()
        if norm == "srec":
            return "S19"
        if norm == "ihex":
            return "HEX"
    return "FW"


def _resolve_symbol_value(
    report: A2LReport,
    sym: SymbolReport | None,
    active_sym_index: int | None = None,
) -> Any | None:
    """Resolve a symbol's firmware value via 4-tier identity-safe lookup."""
    if sym is None:
        return None
    fw = getattr(report, "firmware", None)
    if fw is None:
        return None
    value_for = getattr(fw, "value_for", None)
    if not callable(value_for):
        return None

    symbols = getattr(report, "symbols", ()) or ()
    has_valid_idx = (
        active_sym_index is not None
        and not isinstance(active_sym_index, bool)
        and isinstance(active_sym_index, int)
        and active_sym_index >= 0
    )

    # Tier 1: valid index whose entry is the exact symbol object
    if has_valid_idx and active_sym_index < len(symbols) and symbols[active_sym_index] is sym:
        return value_for(active_sym_index, sym.name)

    # Tier 2: identity scan (avoids frozen dataclass equality collision in list.index)
    for idx, candidate in enumerate(symbols):
        if candidate is sym:
            return value_for(idx, sym.name)

    # Tier 3: valid index matching symbol name (or synthetic report with empty symbols)
    if has_valid_idx:
        if not symbols:
            return value_for(active_sym_index, sym.name)
        if active_sym_index < len(symbols) and symbols[active_sym_index].name == sym.name:
            return value_for(active_sym_index, sym.name)

    # Tier 4: name-only fallback
    return value_for(-1, sym.name)


def discover_sibling_firmware(a2l_path: object) -> Path | None:
    """Discover the highest-priority regular non-symlink sibling firmware file."""
    if isinstance(a2l_path, (bytes, bytearray, memoryview)):
        return None

    raw_str: str
    if isinstance(a2l_path, os.PathLike):
        try:
            fsp = os.fspath(a2l_path)
        except Exception:
            return None
        if not isinstance(fsp, str):
            return None
        raw_str = fsp
    elif isinstance(a2l_path, str):
        raw_str = a2l_path
    else:
        return None

    if not raw_str or not raw_str.strip():
        return None
    try:
        raw_str.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None
    if _FW_PATH_CTRL_RE.search(raw_str):
        return None

    try:
        p = Path(raw_str)
        a2l_st = p.stat()
    except OSError:
        return None
    if not stat.S_ISREG(a2l_st.st_mode):
        return None

    parent = p.parent
    a2l_name = p.name
    a2l_stem_lower = p.stem.lower()
    scan_cap = max(0, _safe_nonneg_int(MAX_SIBLING_SCAN_ENTRIES))

    candidates: list[tuple[bool, int, str, str, Path]] = []
    try:
        with os.scandir(parent) as it:
            for entry in islice(it, scan_cap):
                name = entry.name
                if not isinstance(name, str) or name == a2l_name:
                    continue
                try:
                    name.encode("utf-8", errors="strict")
                except UnicodeEncodeError:
                    continue
                if _FW_PATH_CTRL_RE.search(name):
                    continue
                try:
                    is_reg = entry.is_file(follow_symlinks=False)
                except OSError:
                    continue
                if not is_reg:
                    continue
                try:
                    est = entry.stat(follow_symlinks=False)
                    if os.path.samestat(a2l_st, est):
                        continue
                except OSError:
                    continue
                entry_path = Path(entry.path)
                suffix_low = entry_path.suffix.lower()
                if suffix_low not in SUPPORTED_FIRMWARE_EXTENSIONS:
                    continue
                stem_low = entry_path.stem.lower()
                ext_rank = _FW_EXT_RANK.get(suffix_low, 99)
                candidates.append(
                    (stem_low != a2l_stem_lower, ext_rank, name.lower(), name, entry_path)
                )
    except OSError:
        return None

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    return candidates[0][4]


def render_modal_header(
    report: A2LReport | None,
    filename: str,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    export_open: bool = False,
    pair_open: bool = False,
    paired: bool = False,
) -> Text:
    """Render the single-line modal header reserving right-side budget for action hints."""
    w = _clamp_width(width)
    p = resolve_palette(pal)
    bg = p["elevated"]
    on_bg = f" on {bg}"

    pill_text = " A2L ANALYZER "
    pill_w = cell_len(pill_text)

    fname = _clean(filename).strip()
    if not fname and report is not None:
        fname = _clean(report.filename).strip()
    if not fname:
        fname = "(unnamed)"

    meta_parts: list[str] = []
    if report is not None:
        ver = _clean(report.asap2_version).strip()
        if ver:
            meta_parts.append(f"ASAP2 {ver}")
        proj = _clean(report.project_name).strip()
        mod = _clean(report.module_name).strip()
        if proj and mod:
            meta_parts.append(f"{proj}/{mod}")
        elif proj or mod:
            meta_parts.append(proj or mod)
    meta_str = " · ".join(meta_parts)

    line = _Line(w, base_style=f"{p['ink']}{on_bg}")

    if w < 54:
        if w >= pill_w + 4:
            line.add(pill_text, f"bold {p['ground']} on {p['accent']}")
            line.add(" ", on_bg.strip())
            line.add(fname, f"bold {p['ink']}{on_bg}")
        else:
            line.add(clip_text(pill_text.strip(), w), f"bold {p['ground']} on {p['accent']}")
        line.pad(on_bg.strip())
        return line.build()

    show_pair_btn = w >= 64
    hint_pair = "[B Pair]"
    hint_export = "[E Export]"
    hint_close = "[Esc Close]"
    if show_pair_btn:
        right_budget = 1 + cell_len(hint_pair) + 1 + cell_len(hint_export) + 1 + cell_len(hint_close) + 1
    else:
        right_budget = 1 + cell_len(hint_export) + 1 + cell_len(hint_close) + 1
    mid_budget = max(0, w - pill_w - right_budget)

    line.add(pill_text, f"bold {p['ground']} on {p['accent']}")

    if mid_budget >= 2:
        line.add(" ", on_bg.strip())
        inner_mid = mid_budget - 1
        if meta_str and inner_mid >= 22:
            meta_cap = min(cell_len(meta_str), max(8, inner_mid // 2 - 2))
            fname_cap = max(8, inner_mid - meta_cap - 3)
            clipped_fname = clip_text(fname, fname_cap)
            line.add(clipped_fname, f"bold {p['ink']}{on_bg}")
            rem_meta = inner_mid - cell_len(clipped_fname) - 3
            if rem_meta >= 4:
                line.add(" · ", f"{p['track']}{on_bg}")
                line.add(clip_text(meta_str, rem_meta), f"{p['dim']}{on_bg}")
        else:
            line.add(clip_text(fname, inner_mid), f"bold {p['ink']}{on_bg}")

    pad_needed = max(0, w - right_budget - line.used)
    if pad_needed > 0:
        line.add(" " * pad_needed, on_bg.strip())

    line.add(" ", on_bg.strip())
    if show_pair_btn:
        if pair_open:
            line.add(hint_pair, f"bold {p['ground']} on {p['accent']}")
        elif paired:
            line.add(hint_pair, f"bold {p['ready']}{on_bg}")
        else:
            line.add(hint_pair, f"bold {p['source']}{on_bg}")
        line.add(" ", on_bg.strip())
    if export_open:
        line.add(hint_export, f"bold {p['ground']} on {p['accent']}")
    else:
        line.add(hint_export, f"bold {p['accent']}{on_bg}")
    line.add(" ", on_bg.strip())
    line.add(hint_close, f"{p['dim']}{on_bg}")
    line.pad(on_bg.strip())
    return line.build()


def build_kpi_strip(
    report: A2LReport,
    width: int,
    pal: Mapping[str, str] | None,
) -> list[Text]:
    """Build the compact 2-row executive KPI strip strictly bounded within ``width``."""
    w = _clamp_width(width)
    p = resolve_palette(pal)
    bg = p["panel"]
    on_bg = f" on {bg}"
    sep_style = f"{p['track']}{on_bg}"

    ver = _clean(getattr(report, "asap2_version", "")).strip() or "?"
    proj = _clean(getattr(report, "project_name", "")).strip()
    mod = _clean(getattr(report, "module_name", "")).strip()
    pm_raw = f"{proj}/{mod}" if (proj and mod) else (proj or mod or "(no project)")
    pm_capped = clip_text(pm_raw, 26)

    mod_common = getattr(report, "mod_common", None)
    byte_order = ""
    if isinstance(mod_common, Mapping):
        for key in ("BYTE_ORDER", "byte_order"):
            val = _safe_map_get(mod_common, key)
            if val:
                byte_order = _clean(val).strip()
                break
    byte_order_str = clip_text(byte_order or "—", 14)

    segments = [seg for seg in _safe_seq(getattr(report, "segments", None)) if seg is not None]
    symbols = [sym for sym in _safe_seq(getattr(report, "symbols", None)) if sym is not None]
    groups = [grp for grp in _safe_seq(getattr(report, "groups", None)) if grp is not None]
    functions = [fn for fn in _safe_seq(getattr(report, "functions", None)) if fn is not None]
    compu_methods = [
        cm for cm in _safe_seq(getattr(report, "compu_methods", None)) if cm is not None
    ]
    record_layouts = [
        rl for rl in _safe_seq(getattr(report, "record_layouts", None)) if rl is not None
    ]

    # Row 1: version, project/module, byte order, structural counters
    row1 = _Line(w, base_style=f"{p['ink']}{on_bg}")
    row1.add(f" ASAP2 {clip_text(ver, 10)} ", f"bold {p['ground']} on {p['source']}")
    row1.add(" ", on_bg.strip())
    row1.add(pm_capped, f"bold {p['ink']}{on_bg}")
    row1.add(" · ", sep_style)
    row1.add(byte_order_str, f"{p['dim']}{on_bg}")
    row1.add(" · ", sep_style)
    row1.add(f"{len(segments)} Segs", f"{p['accent']}{on_bg}")
    row1.add(" · ", sep_style)
    row1.add(f"{len(symbols)} Syms", f"{p['source']}{on_bg}")
    row1.add(" · ", sep_style)
    row1.add(f"{len(groups)} Grp/{len(functions)} Fn", f"{p['ink']}{on_bg}")
    row1.add(" · ", sep_style)
    row1.add(f"{len(compu_methods)} CM/{len(record_layouts)} RL", f"{p['dim']}{on_bg}")
    row1.pad(on_bg.strip())

    # Row 2: health badges, XCP summary, finite parse duration
    metrics = _safe_summarize_audit_metrics(report)
    ovl_count = _safe_nonneg_int(metrics.get("total_overlap_pairs", 0))
    actionable_syms = _safe_nonneg_int(metrics.get("actionable_overlap_symbols", 0))
    if ovl_count == 0 and actionable_syms > 0:
        ovl_count = actionable_syms
    alias_count = _safe_nonneg_int(metrics.get("total_alias_pairs", 0))
    unm_count = _safe_nonneg_int(metrics.get("unmapped_count", 0))
    orphan_count = _safe_nonneg_int(metrics.get("orphan_count", 0))

    xcp_label, has_xcp = _extract_xcp_summary(report)
    parse_ms = _safe_finite_float(getattr(report, "parse_ms", 0.0), default=0.0)
    if parse_ms < 0.0:
        parse_ms = 0.0

    row2 = _Line(w, base_style=f"{p['ink']}{on_bg}")
    row2.add(" Health: ", f"{p['dim']}{on_bg}")
    ovl_style = f"bold {p['alert']}{on_bg}" if ovl_count > 0 else f"{p['ready']}{on_bg}"
    unm_style = f"bold {p['warn']}{on_bg}" if unm_count > 0 else f"{p['ready']}{on_bg}"
    orp_style = f"{p['warn']}{on_bg}" if orphan_count > 0 else f"{p['dim']}{on_bg}"
    row2.add(f"▲{ovl_count} OVL", ovl_style)
    if alias_count > 0:
        row2.add("  ", on_bg.strip())
        row2.add(f"≈{alias_count} alias", f"{p['dim']}{on_bg}")
    row2.add("  ", on_bg.strip())
    row2.add(f"?{unm_count} UNMAP", unm_style)
    row2.add("  ", on_bg.strip())
    row2.add(f"○{orphan_count} orphans", orp_style)
    fw = getattr(report, "firmware", None)
    if fw is not None:
        fw_fmt = _fw_fmt_label(getattr(fw, "firmware_format", None))
        fw_mapped = _safe_nonneg_int(getattr(fw, "mapped_symbols", 0))
        fw_partial = _safe_nonneg_int(getattr(fw, "partial_symbols", 0))
        fw_missing = _safe_nonneg_int(getattr(fw, "missing_symbols", 0))
        fw_addr = fw_mapped + fw_partial + fw_missing
        fw_cov = max(0.0, min(100.0, _safe_finite_float(getattr(fw, "coverage_pct", 0.0), 0.0)))
        fw_col = p["ready"] if fw_cov >= 80.0 else (p["warn"] if fw_cov > 0.0 else p["alert"])
        row2.add(" · ", sep_style)
        row2.add(f"{fw_fmt} {fw_mapped}/{fw_addr} ({fw_cov:.1f}%)", f"bold {fw_col}{on_bg}")
    row2.add(" · ", sep_style)
    row2.add(xcp_label, f"{p['ready'] if has_xcp else p['dim']}{on_bg}")
    row2.add(" · ", sep_style)
    row2.add(f"{parse_ms:.0f}ms", f"{p['dim']}{on_bg}")
    row2.pad(on_bg.strip())

    return [row1.build(), row2.build()]


def build_tree_entries(
    report: A2LReport,
    expanded_branches: set[str] | frozenset[str] | None,
) -> list[TreeEntry]:
    """Construct collapsible ASAP2 structural tree entries from ``A2LReport`` lists."""
    expanded: frozenset[str]
    if isinstance(expanded_branches, (set, frozenset)):
        expanded = frozenset(expanded_branches)
    else:
        expanded = frozenset()

    proj = _clean(getattr(report, "project_name", "")).strip() or "(unnamed)"
    mod = _clean(getattr(report, "module_name", "")).strip() or "(unnamed)"
    segments = [seg for seg in _safe_seq(getattr(report, "segments", None)) if seg is not None]
    symbols = [sym for sym in _safe_seq(getattr(report, "symbols", None)) if sym is not None]
    groups = [grp for grp in _safe_seq(getattr(report, "groups", None)) if grp is not None]
    functions = [fn for fn in _safe_seq(getattr(report, "functions", None)) if fn is not None]
    compu_methods = [
        cm for cm in _safe_seq(getattr(report, "compu_methods", None)) if cm is not None
    ]
    record_layouts = [
        rl for rl in _safe_seq(getattr(report, "record_layouts", None)) if rl is not None
    ]
    proto = getattr(report, "protocol", None)

    entries: list[TreeEntry] = [
        TreeEntry(
            key="root:project",
            section="overview",
            label=f"PROJECT {proj}",
            depth=0,
            expandable=False,
            expanded=True,
            color_token="accent",
        ),
        TreeEntry(
            key="root:module",
            section="overview",
            label=f"MODULE {mod}",
            depth=1,
            expandable=False,
            expanded=True,
            color_token="source",
        ),
    ]

    seg_expandable = bool(segments)
    seg_expanded = seg_expandable and ("sec:overview" in expanded)
    entries.append(
        TreeEntry(
            key="sec:overview",
            section="overview",
            label=f"MEMORY_SEGMENT ({len(segments)})",
            depth=2,
            expandable=seg_expandable,
            expanded=seg_expanded,
            color_token="accent",
        )
    )
    if seg_expanded:
        for idx, seg in enumerate(segments[:_MAX_TREE_SEGMENTS]):
            seg_name_raw = getattr(seg, "name", "")
            seg_clean = _clean(seg_name_raw).strip() or f"SEG_{idx}"
            tag_cnt = _safe_nonneg_int(getattr(seg, "tag_count", 0))
            entries.append(
                TreeEntry(
                    key=f"seg:{idx}:{seg_clean}",
                    section="symbols",
                    label=f"{seg_clean} ({tag_cnt})",
                    depth=3,
                    expandable=False,
                    expanded=False,
                    color_token=_segment_color_token(seg),
                    scope_kind="segment",
                    scope_name=seg_name_raw if isinstance(seg_name_raw, str) else seg_clean,
                )
            )

    entries.append(
        TreeEntry(
            key="sec:symbols",
            section="symbols",
            label=f"SYMBOLS ({len(symbols)})",
            depth=2,
            expandable=False,
            expanded=False,
            color_token="source",
        )
    )

    grp_expandable = bool(groups)
    grp_expanded = grp_expandable and ("sec:groups" in expanded)
    entries.append(
        TreeEntry(
            key="sec:groups",
            section="symbols",
            label=f"GROUP ({len(groups)})",
            depth=2,
            expandable=grp_expandable,
            expanded=grp_expanded,
            color_token="ready",
        )
    )
    if grp_expanded:
        for idx, grp in enumerate(groups[:_MAX_TREE_HIERARCHY]):
            grp_name_raw = getattr(grp, "name", "")
            g_clean = _clean(grp_name_raw).strip() or f"GRP_{idx}"
            entries.append(
                TreeEntry(
                    key=f"grp:{idx}:{g_clean}",
                    section="symbols",
                    label=g_clean,
                    depth=3,
                    expandable=False,
                    expanded=False,
                    color_token="ready",
                    scope_kind="group",
                    scope_name=grp_name_raw if isinstance(grp_name_raw, str) else g_clean,
                )
            )

    fn_expandable = bool(functions)
    fn_expanded = fn_expandable and ("sec:functions" in expanded)
    entries.append(
        TreeEntry(
            key="sec:functions",
            section="symbols",
            label=f"FUNCTION ({len(functions)})",
            depth=2,
            expandable=fn_expandable,
            expanded=fn_expanded,
            color_token="warn",
        )
    )
    if fn_expanded:
        for idx, fn in enumerate(functions[:_MAX_TREE_HIERARCHY]):
            fn_name_raw = getattr(fn, "name", "")
            f_clean = _clean(fn_name_raw).strip() or f"FN_{idx}"
            entries.append(
                TreeEntry(
                    key=f"fn:{idx}:{f_clean}",
                    section="symbols",
                    label=f_clean,
                    depth=3,
                    expandable=False,
                    expanded=False,
                    color_token="warn",
                    scope_kind="function",
                    scope_name=fn_name_raw if isinstance(fn_name_raw, str) else f_clean,
                )
            )

    entries.append(
        TreeEntry(
            key="sec:compu",
            section="compu",
            label=f"COMPU_METHOD ({len(compu_methods)})",
            depth=2,
            expandable=False,
            expanded=False,
            color_token="source",
        )
    )
    entries.append(
        TreeEntry(
            key="sec:layouts",
            section="layouts",
            label=f"RECORD_LAYOUT ({len(record_layouts)})",
            depth=2,
            expandable=False,
            expanded=False,
            color_token="ink",
        )
    )

    if_data_count = _safe_nonneg_int(getattr(proto, "if_data_count", 0)) if proto else 0
    adv_count = 0
    if proto is not None:
        adv_count = (
            _safe_nonneg_int(getattr(proto, "typedef_count", 0))
            + _safe_nonneg_int(getattr(proto, "instance_count", 0))
            + _safe_nonneg_int(getattr(proto, "blob_count", 0))
            + _safe_nonneg_int(getattr(proto, "transformer_count", 0))
        )
        if adv_count == 0:
            adv_items = _safe_seq(getattr(proto, "advanced_items", None))
            if adv_items:
                adv_count = len(adv_items)

    entries.append(
        TreeEntry(
            key="sec:protocol",
            section="protocol",
            label=f"IF_DATA XCP ({if_data_count}) · 1.7 ({adv_count})",
            depth=2,
            expandable=False,
            expanded=False,
            color_token="ready",
        )
    )

    metrics = _safe_summarize_audit_metrics(report)
    sev_counts = metrics.get("severity_counts", {})
    finding_count = _safe_nonneg_int(metrics.get("finding_count", 0))
    has_err = _safe_nonneg_int(sev_counts.get("ERROR", 0)) > 0
    has_warn = _safe_nonneg_int(sev_counts.get("WARNING", 0)) > 0
    audit_token = (
        "alert" if has_err else ("warn" if has_warn else ("dim" if finding_count > 0 else "ready"))
    )
    entries.append(
        TreeEntry(
            key="sec:audit",
            section="audit",
            label=f"! AUDIT ({finding_count})",
            depth=2,
            expandable=False,
            expanded=False,
            color_token=audit_token,
        )
    )

    return entries


def render_asap2_tree(
    entries: Sequence[TreeEntry],
    selected_idx: int,
    width: int,
    height: int,
    pal: Mapping[str, str] | None,
    *,
    focused: bool = False,
) -> list[Text]:
    """Render O(height) windowed ASAP2 structural tree strictly bounded to ``width`` x ``height``."""
    w = _clamp_width(width)
    h = _clamp_height(height)
    p = resolve_palette(pal)

    lines: list[Text] = [panel_rule("ASAP2 TREE", w, p, right="FOCUSED" if focused else "")]
    if h == 1:
        return lines

    body_h = h - 1
    total = len(entries)
    if total == 0:
        empty = _Line(w)
        empty.add("No tree entries.", p["dim"])
        lines.append(empty.build())
        return lines[:h]

    sel = _clamp_index(selected_idx, total)
    start, end = _window_bounds(total, sel, body_h)

    for idx in range(start, end):
        entry = entries[idx]
        is_sel = idx == sel
        on_sel = f" on {p['selected']}" if is_sel else ""
        row = _Line(w, base_style=on_sel.strip())

        if is_sel:
            row.add("▸", f"bold {p['accent']}{on_sel}")
        else:
            row.add(" ")

        indent_n = max(0, min(3, _safe_nonneg_int(entry.depth)))
        if indent_n:
            row.add(" " * indent_n, on_sel.strip())

        if entry.expandable:
            glyph = "▾ " if entry.expanded else "▸ "
            g_style = f"bold {p['accent']}{on_sel}" if is_sel else f"{p['dim']}{on_sel}"
            row.add(glyph, g_style)
        elif indent_n >= 3:
            row.add("· ", f"{p['track']}{on_sel}")
        else:
            row.add(" ", on_sel.strip())

        tok = entry.color_token if entry.color_token in DEFAULT_PALETTE else "ink"
        if is_sel:
            lbl_style = f"bold {p['ink']}{on_sel}"
        else:
            lbl_style = p[tok]
        row.add(entry.label, lbl_style)
        if is_sel:
            row.pad(on_sel.strip())
        lines.append(row.build())

    return lines[:h]


def filter_symbols(
    report: A2LReport,
    category: str = "ALL",
    query: str = "",
    *,
    scope_kind: str = "",
    scope_name: str = "",
) -> list[SymbolReport]:
    """Deterministically filter symbols by optional scope, category, and substring query."""
    symbols = [sym for sym in _safe_seq(getattr(report, "symbols", None)) if sym is not None]
    if not symbols:
        return []

    cat = category.strip().upper() if isinstance(category, str) else "ALL"
    if cat not in SYMBOL_FILTERS:
        cat = "ALL"

    sk = scope_kind.strip().lower() if isinstance(scope_kind, str) else ""
    sn = scope_name if isinstance(scope_name, str) else ""
    use_scope = sk in _VALID_SCOPES and bool(sn)

    scoped_names: set[str] | None = None
    if use_scope and sk in ("group", "function"):
        nodes = [
            n
            for n in _safe_seq(getattr(report, "groups" if sk == "group" else "functions", None))
            if n is not None
        ]
        names: set[str] = set()
        for node in nodes:
            if getattr(node, "name", None) == sn:
                names.update(_safe_seq(getattr(node, "def_chars", None)))
                names.update(_safe_seq(getattr(node, "ref_chars", None)))
                names.update(_safe_seq(getattr(node, "in_meas", None)))
                names.update(_safe_seq(getattr(node, "out_meas", None)))
                names.update(_safe_seq(getattr(node, "ref_meas", None)))
        scoped_names = names

    q = query.strip().lower() if isinstance(query, str) else ""

    matched: list[SymbolReport] = []
    for sym in symbols:
        if use_scope:
            if sk == "segment":
                if getattr(sym, "segment_name", "") != sn:
                    continue
            elif sk == "group":
                sym_grps = _safe_seq(getattr(sym, "groups", None))
                if sn not in sym_grps and (
                    scoped_names is None or getattr(sym, "name", "") not in scoped_names
                ):
                    continue
            elif sk == "function":
                sym_fns = _safe_seq(getattr(sym, "functions", None))
                if sn not in sym_fns and (
                    scoped_names is None or getattr(sym, "name", "") not in scoped_names
                ):
                    continue

        if cat != "ALL":
            k_up = sym.kind.strip().upper() if isinstance(getattr(sym, "kind", None), str) else ""
            s_up = (
                sym.section.strip().upper() if isinstance(getattr(sym, "section", None), str) else ""
            )
            if cat == "CURVE/MAP":
                if k_up not in _CURVE_MAP_KINDS:
                    continue
            elif cat == "MEASUREMENT":
                if k_up != "MEASUREMENT" and s_up != "MEASUREMENT":
                    continue
            elif cat == "AXIS_PTS":
                if k_up != "AXIS_PTS" and s_up != "AXIS_PTS":
                    continue
            elif cat == "ISSUES":
                if (
                    _safe_nonneg_int(getattr(sym, "overlap_count", 0)) <= 0
                    and not _actionable_issue_codes(sym)
                ):
                    continue

        if q:
            addr_hex = ""
            raw_addr = getattr(sym, "address", None)
            if (
                not isinstance(raw_addr, bool)
                and isinstance(raw_addr, int)
                and raw_addr >= 0
            ):
                addr_hex = f"0x{raw_addr:08x} 0x{raw_addr:x}"
            haystack = (
                getattr(sym, "name", ""),
                getattr(sym, "description", ""),
                getattr(sym, "unit", ""),
                getattr(sym, "kind", ""),
                getattr(sym, "compu_method", ""),
                getattr(sym, "record_layout", ""),
                getattr(sym, "segment_name", ""),
                addr_hex,
            )
            if not any(q in part.lower() for part in haystack if isinstance(part, str) and part):
                continue

        matched.append(sym)

    return matched


def render_param_card(
    sym: SymbolReport,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    max_snippet_lines: int = 8,
    sym_value: Any | None = None,
) -> list[Text]:
    """Render an expanded parameter record and sanitized raw A2L snippet."""
    w = _clamp_width(width)
    snip_limit = _clamp_snippet_lines(max_snippet_lines)
    p = resolve_palette(pal)

    k_col = kind_color(sym.kind, p)
    lines: list[Text] = [
        panel_rule(f"PARAM · {_clean(sym.name)}", w, p, right=_clean(sym.kind))
    ]

    # Row 1: Address, Length, Datatype, Segment
    r1 = _Line(w)
    r1.add(" Addr: ", p["dim"])
    addr_str = format_addr(sym.address).strip()
    has_valid_addr = (
        isinstance(sym.address, int) and not isinstance(sym.address, bool) and sym.address >= 0
    )
    r1.add(addr_str, f"bold {p['accent']}" if has_valid_addr else p["warn"])
    r1.add(" · ", p["track"])
    r1.add("Len: ", p["dim"])
    if isinstance(sym.length, int) and not isinstance(sym.length, bool) and sym.length >= 0:
        r1.add(format_bytes(sym.length), p["ink"])
    else:
        r1.add("-", p["dim"])
    r1.add(" · ", p["track"])
    r1.add("Type: ", p["dim"])
    r1.add(_clean(sym.datatype) or "-", k_col)
    r1.add(" · ", p["track"])
    r1.add("Seg: ", p["dim"])
    r1.add(_clean(sym.segment_name) or _clean(sym.memory_region) or "UNMAPPED", p["source"])
    lines.append(r1.build())

    # Optional Live Firmware Value row directly below Row 1 (strictly budget-capped)
    if sym_value is not None:
        st_up = _clean(getattr(sym_value, "status", "")).strip().upper() or "UNKNOWN"
        erased_ff = bool(getattr(sym_value, "erased_ff", False))
        present_b = _safe_nonneg_int(getattr(sym_value, "present_bytes", 0))
        expected_b = _safe_nonneg_int(getattr(sym_value, "expected_bytes", 0))
        disp_clean = _clean(getattr(sym_value, "display_value", "")).strip() or "—"
        raw_clean = _clean(getattr(sym_value, "raw_hex", "")).strip()

        if st_up == "MAPPED":
            st_col = p["warn"] if erased_ff else p["ready"]
            val_style = f"bold {p['warn']}" if erased_ff else f"bold {p['ready']}"
        elif st_up == "PARTIAL":
            st_col = p["warn"]
            val_style = p["warn"]
        elif st_up == "MISSING":
            st_col = p["alert"]
            val_style = p["dim"]
        else:
            st_col = p["dim"]
            val_style = p["dim"]

        fw_val_txt = f"{st_up} ({present_b}/{expected_b}B)"
        prefix_w = cell_len(" Value: ")
        fw_total_w = cell_len(" · ") + cell_len("FW: ") + cell_len(fw_val_txt)
        raw_prefix_w = cell_len(" · ") + cell_len("Raw: ")
        avail_after_fw = w - prefix_w - fw_total_w

        rv = _Line(w)
        rv.add(" Value: ", p["dim"])
        if raw_clean and avail_after_fw >= raw_prefix_w + 10:
            raw_min_cap = min(cell_len(raw_clean), max(6, min(24, avail_after_fw // 3)))
            val_cap = max(4, avail_after_fw - raw_prefix_w - raw_min_cap)
            rv.add(clip_text(disp_clean, val_cap), val_style)
            rv.add(" · ", p["track"])
            rv.add("FW: ", p["dim"])
            rv.add(fw_val_txt, f"bold {st_col}")
            rem_for_raw = rv.remaining - raw_prefix_w
            if rem_for_raw >= 4:
                rv.add(" · ", p["track"])
                rv.add("Raw: ", p["dim"])
                rv.add(clip_text(raw_clean, rem_for_raw), p["ink"])
        else:
            val_cap = max(1, avail_after_fw)
            rv.add(clip_text(disp_clean, val_cap), val_style)
            rv.add(" · ", p["track"])
            rv.add("FW: ", p["dim"])
            rv.add(fw_val_txt, f"bold {st_col}")
        lines.append(rv.build())

    # Row 2: COMPU_METHOD, RECORD_LAYOUT, Unit
    r2 = _Line(w)
    r2.add(" CM: ", p["dim"])
    r2.add(_clean(sym.compu_method) or "-", p["source"])
    r2.add(" · ", p["track"])
    r2.add("RL: ", p["dim"])
    r2.add(_clean(sym.record_layout) or "-", p["ink"])
    r2.add(" · ", p["track"])
    r2.add("Unit: ", p["dim"])
    r2.add(_clean(sym.unit) or "-", p["ready"])
    lines.append(r2.build())

    # Row 3: Limits, Endian, Access, Lines
    r3 = _Line(w)
    r3.add(" Limits: ", p["dim"])
    lo = _clean(sym.lower_limit).strip()
    hi = _clean(sym.upper_limit).strip()
    r3.add(f"[{lo}, {hi}]" if (lo or hi) else "-", p["ink"])
    r3.add(" · ", p["track"])
    r3.add("Endian: ", p["dim"])
    r3.add(_clean(sym.endian) or "-", p["dim"])
    r3.add(" · ", p["track"])
    r3.add("Access: ", p["dim"])
    acc_str = _clean(sym.access) or "-"
    if sym.virtual:
        acc_str = f"{acc_str} VIRTUAL"
    r3.add(acc_str, p["warn"] if sym.virtual else p["dim"])
    if isinstance(sym.line_start, int) and not isinstance(sym.line_start, bool) and sym.line_start > 0:
        r3.add(" · ", p["track"])
        has_valid_end = (
            isinstance(sym.line_end, int)
            and not isinstance(sym.line_end, bool)
            and sym.line_end >= sym.line_start
        )
        line_lbl = f"L{sym.line_start}-{sym.line_end}" if has_valid_end else f"L{sym.line_start}"
        r3.add(line_lbl, p["dim"])
    lines.append(r3.build())

    # Optional Description
    desc = _clean(sym.description).strip()
    if desc:
        rd = _Line(w)
        rd.add(" Desc: ", p["dim"])
        rd.add(desc, p["ink"])
        lines.append(rd.build())

    # Optional Axes / Symbol Link / Display ID
    extra_parts: list[tuple[str, str]] = []
    axes = _safe_seq(getattr(sym, "axes", None))
    if axes:
        axes_txt = ", ".join(_clean(a) for a in axes[:4])
        if len(axes) > 4:
            axes_txt += f" +{len(axes) - 4}"
        extra_parts.append(("Axes: ", axes_txt))
    sym_link = _clean(getattr(sym, "symbol_link", "")).strip()
    if sym_link:
        extra_parts.append(("Link: ", sym_link))
    disp_id = _clean(getattr(sym, "display_identifier", "")).strip()
    if disp_id:
        extra_parts.append(("Disp: ", disp_id))
    if extra_parts:
        re_line = _Line(w)
        re_line.add(" ")
        for i, (lbl, val) in enumerate(extra_parts):
            if i > 0:
                re_line.add(" · ", p["track"])
            re_line.add(lbl, p["dim"])
            re_line.add(val, p["ink"])
        lines.append(re_line.build())

    # Optional dedicated v1.2 metadata row (Mod, Mask, Ext, AddrType, Size unknown)
    meta_parts: list[tuple[str, str, str]] = []
    mod_name = _clean(getattr(sym, "module_name", "")).strip()
    if mod_name:
        meta_parts.append(("Mod: ", mod_name, p["source"]))
    raw_bm = getattr(sym, "bit_mask", None)
    if isinstance(raw_bm, int) and not isinstance(raw_bm, bool) and raw_bm > 0:
        meta_parts.append(("Mask: ", f"0x{raw_bm:04X}", p["accent"]))
    raw_ext = getattr(sym, "address_extension", 0)
    if isinstance(raw_ext, int) and not isinstance(raw_ext, bool) and raw_ext > 0:
        meta_parts.append(("Ext: ", f"0x{raw_ext:02X}", p["source"]))
    addr_type = _clean(getattr(sym, "address_type", "")).strip()
    if addr_type and addr_type.upper() != "DIRECT":
        meta_parts.append(("AddrType: ", addr_type, p["warn"]))
    if bool(getattr(sym, "size_unknown", False)):
        sz_reason = _clean(getattr(sym, "size_reason", "")).strip()
        sz_val = f"unknown ({sz_reason})" if sz_reason else "unknown"
        meta_parts.append(("Size: ", sz_val, p["warn"]))
    if meta_parts:
        rm = _Line(w)
        rm.add(" ")
        for i, (lbl, val, val_style) in enumerate(meta_parts):
            if i > 0:
                rm.add(" · ", p["track"])
            rm.add(lbl, p["dim"])
            rm.add(val, val_style)
        lines.append(rm.build())

    # Optional Issues / Overlaps / Informational Alias
    actionable_codes = _actionable_issue_codes(sym)
    ovl_n = _safe_nonneg_int(getattr(sym, "overlap_count", 0))
    ovl_sev = _clean(getattr(sym, "overlap_severity", "")).strip().upper()
    peers = tuple(
        tok
        for raw in _safe_seq(getattr(sym, "overlap_with", None))
        if (tok := _clean(raw).strip())
    )
    if actionable_codes or ovl_n > 0:
        ri = _Line(w)
        ri.add(" Issues: ", p["dim"])
        if actionable_codes:
            for idx, code in enumerate(actionable_codes[:6]):
                if idx > 0:
                    ri.add(", ", p["dim"])
                c_style = (
                    f"bold {p['alert']}"
                    if _is_error_issue_code(code, sym)
                    else f"bold {p['warn']}"
                )
                ri.add(code, c_style)
        if ovl_n > 0:
            if actionable_codes:
                ri.add(" · ", p["track"])
            ovl_style = f"bold {p['warn']}" if ovl_sev == "WARNING" else f"bold {p['alert']}"
            ri.add(f"▲{ovl_n} overlap(s)", ovl_style)
        elif ovl_sev == "INFO":
            ri.add(" · ", p["track"])
            ri.add(f"≈{len(peers)} alias (INFO)", p["dim"])
        lines.append(ri.build())
    elif ovl_sev == "INFO":
        ra = _Line(w)
        if peers:
            ra.add(f" Alias: ≈ {len(peers)} peer(s) (INFO)", p["dim"])
        else:
            ra.add(" Alias: INFO dual view", p["dim"])
        lines.append(ra.build())

    # Sanitized Raw A2L Snippet
    _append_snippet_block(
        lines,
        sym.raw_snippet,
        sym.line_start,
        sym.line_end,
        w,
        p,
        snip_limit,
    )
    return lines


def _render_overview_view(
    report: A2LReport,
    w: int,
    h: int,
    p: dict[str, str],
    cursor_idx: int,
    active_sym: SymbolReport | None,
    focused: bool,
) -> tuple[list[Text], int]:
    segments = [s for s in _safe_seq(getattr(report, "segments", None)) if s is not None]
    sel = _clamp_index(cursor_idx, len(segments))

    active_addr: int | None = None
    if active_sym is not None and not isinstance(active_sym.address, bool) and isinstance(active_sym.address, int):
        active_addr = active_sym.address
    elif segments:
        seg_cur = segments[sel]
        if not isinstance(seg_cur.base, bool) and isinstance(seg_cur.base, int):
            active_addr = seg_cur.base

    lines: list[Text] = [
        panel_rule(
            "OVERVIEW · SPATIAL MEMORY ATLAS",
            w,
            p,
            right="FOCUSED" if focused else f"{len(segments)} segs",
        )
    ]
    if len(lines) >= h:
        return (lines[:h], len(segments))

    atlas_rows = render_braille_atlas(report, w, p, active_address=active_addr, compact=(w < 60))
    lines.extend(atlas_rows)
    if len(lines) >= h:
        return (lines[:h], len(segments))

    # Reserve vertical space so §1 and §2 both render cleanly even with many segments.
    rem_after_atlas = max(0, h - len(lines))
    seg_cap = max(1, min(len(segments), max(2, (rem_after_atlas - 5) // 2))) if segments else 1

    # §1 MEMORY SEGMENT DOSSIER with Braille dot-matrix bars
    lines.append(panel_rule("§1 MEMORY SEGMENT DOSSIER", w, p, right=f"{len(segments)} declared"))
    if segments:
        bar_w = max(6, min(16, w // 5))
        name_w = max(8, min(16, w // 4))
        s_start, s_end = _window_bounds(len(segments), sel, seg_cap)
        for idx in range(s_start, s_end):
            if len(lines) >= h:
                break
            seg = segments[idx]
            is_sel = idx == sel and focused
            on_sel = f" on {p['selected']}" if is_sel else ""
            row = _Line(w, base_style=on_sel.strip())
            row.add("▸" if is_sel else " ", f"bold {p['accent']}{on_sel}" if is_sel else "")
            seg_tok = _segment_color_token(seg)
            row.add_padded(_clean(seg.name) or f"SEG_{idx}", name_w, f"bold {p[seg_tok]}{on_sel}")
            row.add(" ", on_sel.strip())
            if w >= 58:
                row.add(format_addr(seg.base), f"{p['dim']}{on_sel}")
                row.add(" ", on_sel.strip())
                row.add_padded(format_bytes(seg.size), 6, f"{p['ink']}{on_sel}")
                row.add(" ", on_sel.strip())
            occ = max(0.0, min(100.0, _safe_finite_float(seg.occupancy_pct, 0.0)))
            row.add_text(render_braille_bar(occ, 100.0, bar_w, p[seg_tok], p["track"]))
            row.add(f" {occ:5.1f}%", f"{p['ink']}{on_sel}")
            if w >= 66:
                row.add(f" {_safe_nonneg_int(seg.tag_count)} syms", f"{p['dim']}{on_sel}")
            ovl = _safe_nonneg_int(seg.overlap_count)
            if ovl > 0 and row.remaining >= 4:
                row.add(f" ▲{ovl}", f"bold {p['alert']}{on_sel}")
            if is_sel:
                row.pad(on_sel.strip())
            lines.append(row.build())

        unmapped = [c for c in _safe_seq(getattr(report, "unmapped_ranges", None)) if isinstance(c, Mapping)]
        if unmapped and len(lines) < h - 3:
            u_line = _Line(w)
            u_syms = sum(_safe_nonneg_int(_safe_map_get(c, "count", 0)) for c in unmapped)
            u_line.add(
                f" ? {len(unmapped)} unmapped cluster(s) ({u_syms or len(unmapped)} symbols outside segments)",
                p["warn"],
            )
            lines.append(u_line.build())
    else:
        no_seg = _Line(w)
        no_seg.add(" No MEMORY_SEGMENT blocks declared.", p["dim"])
        lines.append(no_seg.build())

    if len(lines) >= h:
        return (lines[:h], len(segments))

    # §2 SYMBOL COMPOSITION with Braille dot-matrix bars
    symbols = [s for s in _safe_seq(getattr(report, "symbols", None)) if s is not None]
    raw_kind_items = _safe_map_items(getattr(report, "kind_counts", None))
    kind_items: list[tuple[str, int]] = []
    if raw_kind_items:
        for k, v in raw_kind_items:
            cnt = _safe_nonneg_int(v)
            if cnt > 0:
                kind_items.append((_clean(k).strip() or "UNKNOWN", cnt))
    elif symbols:
        counts_map: dict[str, int] = {}
        for sym in symbols:
            k = _clean(getattr(sym, "kind", "")).strip() or "UNKNOWN"
            counts_map[k] = counts_map.get(k, 0) + 1
        kind_items = list(counts_map.items())
    kind_items.sort(key=lambda kv: (-kv[1], kv[0]))

    lines.append(panel_rule("§2 SYMBOL COMPOSITION", w, p, right=f"{len(symbols)} total"))
    if kind_items:
        total_syms = max(1, sum(c for _, c in kind_items))
        max_cnt = max(1, kind_items[0][1])
        bar_w = max(8, min(20, w // 4))
        max_kind_rows = max(1, min(len(kind_items), max(2, h - len(lines) - 3)))
        for k_name, cnt in kind_items[:max_kind_rows]:
            if len(lines) >= h:
                break
            row = _Line(w)
            row.add(" ")
            kc = kind_color(k_name, p)
            row.add_padded(k_name, 14, f"bold {kc}")
            row.add(" ")
            row.add_text(render_braille_bar(float(cnt), float(max_cnt), bar_w, kc, p["track"]))
            pct = (cnt * 100.0) / total_syms
            row.add(f" {cnt:>5d}", p["ink"])
            row.add(f" ({pct:4.1f}%)", p["dim"])
            lines.append(row.build())
    else:
        empty_k = _Line(w)
        empty_k.add(" No symbols recorded.", p["dim"])
        lines.append(empty_k.build())

    if len(lines) >= h:
        return (lines[:h], len(segments))

    # §3 PROTOCOL & SYSTEM CONSTANTS
    lines.append(panel_rule("§3 PROTOCOL & SYSTEM CONSTANTS", w, p, right="ASAP2"))
    if len(lines) < h:
        xcp_lbl, has_xcp = _extract_xcp_summary(report)
        proto = getattr(report, "protocol", None)
        p_row = _Line(w)
        p_row.add(" XCP: ", p["dim"])
        p_row.add(xcp_lbl, p["ready"] if has_xcp else p["dim"])
        if proto is not None:
            p_row.add(" · ", p["track"])
            p_row.add(f"A2ML={'yes' if proto.has_a2ml else 'no'}", p["ink"])
            p_row.add(" · ", p["track"])
            p_row.add(f"IF_DATA={_safe_nonneg_int(proto.if_data_count)}", p["source"])
            proto_events = _safe_seq(getattr(proto, "events", None))
            if proto_events:
                p_row.add(" · ", p["track"])
                p_row.add(f"Events={len(proto_events)}", p["dim"])
        lines.append(p_row.build())

    mod_par = getattr(report, "mod_par", None)
    sys_consts = _safe_map_get(mod_par, "system_constants", ())
    if isinstance(sys_consts, (list, tuple)) and sys_consts:
        for item in sys_consts:
            if len(lines) >= h:
                break
            c_row = _Line(w)
            c_row.add(" CONST ", p["dim"])
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                c_row.add(f"{_clean(item[0])} = {_clean(item[1])}", p["ink"])
            elif isinstance(item, Mapping):
                c_row.add(
                    f"{_clean(_safe_map_get(item, 'name', ''))} = {_clean(_safe_map_get(item, 'value', ''))}",
                    p["ink"],
                )
            else:
                c_row.add(_clean(item), p["ink"])
            lines.append(c_row.build())
    elif len(lines) < h:
        mod_common_items = _safe_map_items(getattr(report, "mod_common", None))
        if mod_common_items:
            pairs = [
                f"{_clean(k)}={_clean(v)}"
                for k, v in sorted(mod_common_items, key=lambda kv: str(kv[0]))[:4]
            ]
            mc_row = _Line(w)
            mc_row.add(" MOD_COMMON: ", p["dim"])
            mc_row.add(" · ".join(pairs), p["ink"])
            lines.append(mc_row.build())

    return (lines[:h], len(segments))


def _render_symbols_view(
    report: A2LReport,
    w: int,
    h: int,
    p: dict[str, str],
    sym_filter: str,
    search_query: str,
    scope_kind: str,
    scope_name: str,
    cursor_idx: int,
    active_sym: SymbolReport | None,
    focused: bool,
    active_sym_index: int | None = None,
) -> tuple[list[Text], int]:
    norm_filter = sym_filter.strip().upper() if isinstance(sym_filter, str) else "ALL"
    if norm_filter not in SYMBOL_FILTERS:
        norm_filter = "ALL"

    matched = filter_symbols(
        report,
        category=norm_filter,
        query=search_query,
        scope_kind=scope_kind,
        scope_name=scope_name,
    )
    total = len(matched)
    sel = _clamp_index(cursor_idx, total)

    title = f"SYMBOLS [{norm_filter}]"
    if scope_kind in _VALID_SCOPES and scope_name:
        title = f"{title} · {scope_kind}:{_clean(scope_name)}"
    q_clean = _clean(search_query).strip()
    all_sym_count = len([s for s in _safe_seq(getattr(report, "symbols", None)) if s is not None])
    right_lbl = f'"{clip_text(q_clean, 14)}" · {total}' if q_clean else f"{total}/{all_sym_count}"
    if focused:
        right_lbl = f"{right_lbl} · FOCUSED"

    lines: list[Text] = [panel_rule(title, w, p, right=right_lbl)]
    if len(lines) >= h:
        return (lines[:h], total)

    # Filter chip bar
    if h >= 4:
        chip_row = _Line(w)
        chip_row.add(" ")
        for f_name in SYMBOL_FILTERS:
            if f_name == norm_filter:
                chip_row.add(f" {f_name} ", f"bold {p['ground']} on {p['accent']}")
            else:
                chip_row.add(f" {f_name} ", p["dim"])
            chip_row.add(" ")
        if chip_row.remaining >= 18:
            chip_row.add("[f] cycle [/] find", p["dim"])
        lines.append(chip_row.build())

    if total == 0:
        empty1 = _Line(w)
        empty1.add(" No symbols match the current filter/search.", p["warn"])
        lines.append(empty1.build())
        if len(lines) < h:
            empty2 = _Line(w)
            empty2.add(" Press [f] to cycle filter or [/] to edit search.", p["dim"])
            lines.append(empty2.build())
        if active_sym is not None and len(lines) < h:
            rem_card = h - len(lines)
            sv = _resolve_symbol_value(report, active_sym, active_sym_index)
            snip_cap = max(0, min(8, rem_card - (7 if sv is not None else 6)))
            lines.extend(
                render_param_card(
                    active_sym,
                    w,
                    p,
                    max_snippet_lines=snip_cap,
                    sym_value=sv,
                )
            )
        return (lines[:h], 0)

    chosen_sym = active_sym if active_sym is not None else matched[sel]
    rem_h = max(0, h - len(lines))
    if rem_h >= 12:
        card_budget = min(max(8, rem_h // 2), 16)
        table_budget = max(3, rem_h - card_budget)
    elif rem_h >= 6:
        table_budget = max(2, rem_h // 2)
        card_budget = rem_h - table_budget
    else:
        table_budget = rem_h
        card_budget = 0

    # Column header if room
    list_rows_cap = table_budget
    kind_w = 11 if w >= 54 else 8
    addr_w = 10
    unit_w = 10 if w >= 68 else 0
    flag_w = 3
    name_w = max(8, w - 2 - kind_w - 1 - addr_w - (unit_w + 1 if unit_w else 0) - flag_w - 2)

    if table_budget >= 3:
        hdr = _Line(w)
        hdr.add("  ")
        hdr.add_padded("KIND", kind_w, p["dim"])
        hdr.add(" ")
        hdr.add_padded("NAME", name_w, p["dim"])
        hdr.add(" ")
        hdr.add_padded("ADDRESS", addr_w, p["dim"])
        if unit_w:
            hdr.add(" ")
            hdr.add_padded("UNIT", unit_w, p["dim"])
        lines.append(hdr.build())
        list_rows_cap = table_budget - 1

    start, end = _window_bounds(total, sel, list_rows_cap)
    for idx in range(start, end):
        if len(lines) >= h:
            break
        sym = matched[idx]
        is_sel = idx == sel
        on_sel = f" on {p['selected']}" if is_sel else ""
        row = _Line(w, base_style=on_sel.strip())
        row.add("▸ " if is_sel else "  ", f"bold {p['accent']}{on_sel}" if is_sel else "")
        kc = kind_color(sym.kind, p)
        row.add_padded(_clean(sym.kind) or "-", kind_w, f"{kc}{on_sel}")
        row.add(" ", on_sel.strip())
        row.add_padded(
            _clean(sym.name),
            name_w,
            f"bold {p['ink']}{on_sel}" if is_sel else f"{p['ink']}{on_sel}",
        )
        row.add(" ", on_sel.strip())
        row.add_padded(format_addr(sym.address).strip(), addr_w, f"{p['dim']}{on_sel}")
        if unit_w:
            row.add(" ", on_sel.strip())
            row.add_padded(_clean(sym.unit) or "-", unit_w, f"{p['ready']}{on_sel}")
        ovl_n = _safe_nonneg_int(getattr(sym, "overlap_count", 0))
        ovl_sev = _clean(getattr(sym, "overlap_severity", "")).strip().upper()
        actionable = _actionable_issue_codes(sym)
        if ovl_n > 0:
            ovl_tok = p["warn"] if ovl_sev == "WARNING" else p["alert"]
            row.add(" ▲", f"bold {ovl_tok}{on_sel}")
        elif actionable:
            iss_tok = p["alert"] if any(_is_error_issue_code(c, sym) for c in actionable) else p["warn"]
            row.add(" !", f"bold {iss_tok}{on_sel}")
        elif ovl_sev == "INFO":
            row.add(" ≈", f"{p['dim']}{on_sel}")
        if is_sel:
            row.pad(on_sel.strip())
        lines.append(row.build())

    if card_budget > 0 and len(lines) < h:
        avail_card = h - len(lines)
        sv = _resolve_symbol_value(report, chosen_sym, active_sym_index)
        snip_lines = max(0, min(8, avail_card - (7 if sv is not None else 6)))
        card = render_param_card(
            chosen_sym,
            w,
            p,
            max_snippet_lines=snip_lines,
            sym_value=sv,
        )
        lines.extend(card[:avail_card])

    return (lines[:h], total)


def _render_compu_view(
    report: A2LReport,
    w: int,
    h: int,
    p: dict[str, str],
    cursor_idx: int,
    focused: bool,
) -> tuple[list[Text], int]:
    items: list[CompuMethodReport] = [
        cm for cm in _safe_seq(getattr(report, "compu_methods", None)) if cm is not None
    ]
    total = len(items)
    sel = _clamp_index(cursor_idx, total)

    right_lbl = f"{total} total" + (" · FOCUSED" if focused else "")
    lines: list[Text] = [panel_rule("COMPU_METHOD", w, p, right=right_lbl)]
    if total == 0:
        if len(lines) < h:
            empty = _Line(w)
            empty.add(" No COMPU_METHOD definitions found.", p["dim"])
            lines.append(empty.build())
        return (lines[:h], 0)

    rem_h = max(0, h - len(lines))
    detail_h = min(max(6, rem_h // 2), 14) if rem_h >= 8 else 0
    list_h = max(1, rem_h - detail_h)

    start, end = _window_bounds(total, sel, list_h)
    name_w = max(10, min(28, w // 3))
    type_w = 12 if w >= 54 else 8
    for idx in range(start, end):
        if len(lines) >= h:
            break
        cm = items[idx]
        is_sel = idx == sel
        on_sel = f" on {p['selected']}" if is_sel else ""
        row = _Line(w, base_style=on_sel.strip())
        row.add("▸ " if is_sel else "  ", f"bold {p['accent']}{on_sel}" if is_sel else "")
        row.add_padded(
            _clean(cm.name),
            name_w,
            f"bold {p['ink']}{on_sel}" if is_sel else f"{p['source']}{on_sel}",
        )
        row.add(" ", on_sel.strip())
        row.add_padded(_clean(cm.conversion_type) or "-", type_w, f"{p['dim']}{on_sel}")
        row.add(" ", on_sel.strip())
        row.add(f"refs={_safe_nonneg_int(cm.ref_count)}", f"{p['ink']}{on_sel}")
        if cm.unused:
            row.add(" ORPHAN", f"bold {p['warn']}{on_sel}")
        if cm.unit and row.remaining >= 6:
            row.add(f" [{_clean(cm.unit)}]", f"{p['ready']}{on_sel}")
        if is_sel:
            row.pad(on_sel.strip())
        lines.append(row.build())

    if detail_h > 0 and len(lines) < h:
        cm = items[sel]
        lines.append(panel_rule(f"CM · {_clean(cm.name)}", w, p, right=_clean(cm.conversion_type)))
        if len(lines) < h:
            d1 = _Line(w)
            d1.add(" Formula: ", p["dim"])
            d1.add(_clean(cm.formula_summary) or "-", p["ink"])
            lines.append(d1.build())
        if len(lines) < h:
            d2 = _Line(w)
            d2.add(" Format: ", p["dim"])
            d2.add(_clean(cm.format_str) or "-", p["ink"])
            d2.add(" · ", p["track"])
            d2.add("Unit: ", p["dim"])
            d2.add(_clean(cm.unit) or "-", p["ready"])
            d2.add(" · ", p["track"])
            d2.add("Status: ", p["dim"])
            d2.add("ORPHAN" if cm.unused else f"USED ({cm.ref_count})", p["warn"] if cm.unused else p["ready"])
            lines.append(d2.build())
        tab_entries = _safe_seq(getattr(cm, "tab_entries", None))
        if tab_entries and len(lines) < h:
            dt = _Line(w)
            dt.add(" Table: ", p["dim"])
            dt.add(", ".join(_clean(e) for e in tab_entries[:4]), p["source"])
            lines.append(dt.build())
        rem_snip = h - len(lines) - 1
        if rem_snip > 0:
            _append_snippet_block(lines, cm.raw_snippet, cm.line_start, cm.line_end, w, p, min(6, rem_snip))

    return (lines[:h], total)


def _render_layouts_view(
    report: A2LReport,
    w: int,
    h: int,
    p: dict[str, str],
    cursor_idx: int,
    focused: bool,
) -> tuple[list[Text], int]:
    items: list[RecordLayoutReport] = [
        rl for rl in _safe_seq(getattr(report, "record_layouts", None)) if rl is not None
    ]
    total = len(items)
    sel = _clamp_index(cursor_idx, total)

    right_lbl = f"{total} total" + (" · FOCUSED" if focused else "")
    lines: list[Text] = [panel_rule("RECORD_LAYOUT", w, p, right=right_lbl)]
    if total == 0:
        if len(lines) < h:
            empty = _Line(w)
            empty.add(" No RECORD_LAYOUT definitions found.", p["dim"])
            lines.append(empty.build())
        return (lines[:h], 0)

    rem_h = max(0, h - len(lines))
    detail_h = min(max(6, rem_h // 2), 14) if rem_h >= 8 else 0
    list_h = max(1, rem_h - detail_h)

    start, end = _window_bounds(total, sel, list_h)
    name_w = max(10, min(28, w // 3))
    for idx in range(start, end):
        if len(lines) >= h:
            break
        rl = items[idx]
        is_sel = idx == sel
        on_sel = f" on {p['selected']}" if is_sel else ""
        row = _Line(w, base_style=on_sel.strip())
        row.add("▸ " if is_sel else "  ", f"bold {p['accent']}{on_sel}" if is_sel else "")
        row.add_padded(
            _clean(rl.name),
            name_w,
            f"bold {p['ink']}{on_sel}" if is_sel else f"{p['ink']}{on_sel}",
        )
        row.add(" ", on_sel.strip())
        row.add(f"refs={_safe_nonneg_int(rl.ref_count)}", f"{p['dim']}{on_sel}")
        if rl.unused:
            row.add(" ORPHAN", f"bold {p['warn']}{on_sel}")
        if rl.deposit_summary and row.remaining >= 8:
            row.add(f" · {_clean(rl.deposit_summary)}", f"{p['source']}{on_sel}")
        if is_sel:
            row.pad(on_sel.strip())
        lines.append(row.build())

    if detail_h > 0 and len(lines) < h:
        rl = items[sel]
        lines.append(panel_rule(f"RL · {_clean(rl.name)}", w, p, right=_clean(rl.byte_order) or "-"))
        if len(lines) < h:
            d1 = _Line(w)
            d1.add(" Deposit: ", p["dim"])
            d1.add(_clean(rl.deposit_summary) or "-", p["ink"])
            d1.add(" · ", p["track"])
            d1.add("Status: ", p["dim"])
            d1.add("ORPHAN" if rl.unused else f"USED ({rl.ref_count})", p["warn"] if rl.unused else p["ready"])
            lines.append(d1.build())
        rl_fields = _safe_seq(getattr(rl, "fields", None))
        if rl_fields and len(lines) < h:
            d2 = _Line(w)
            d2.add(" Fields: ", p["dim"])
            d2.add(", ".join(_clean(fld) for fld in rl_fields[:6]), p["source"])
            lines.append(d2.build())
        rem_snip = h - len(lines) - 1
        if rem_snip > 0:
            _append_snippet_block(lines, rl.raw_snippet, rl.line_start, rl.line_end, w, p, min(6, rem_snip))

    return (lines[:h], total)


def _render_protocol_view(
    report: A2LReport,
    w: int,
    h: int,
    p: dict[str, str],
    cursor_idx: int,
    focused: bool,
) -> tuple[list[Text], int]:
    proto = getattr(report, "protocol", None)
    if_cnt = _safe_nonneg_int(getattr(proto, "if_data_count", 0)) if proto else 0

    right_lbl = f"IF_DATA {if_cnt}" + (" · FOCUSED" if focused else "")
    lines: list[Text] = [panel_rule("PROTOCOL · IF_DATA XCP & ASAP2 1.7", w, p, right=right_lbl)]

    if proto is not None and len(lines) < h:
        s1 = _Line(w)
        s1.add(" A2ML: ", p["dim"])
        s1.add("yes" if proto.has_a2ml else "no", p["ready"] if proto.has_a2ml else p["dim"])
        s1.add(" · ", p["track"])
        s1.add("Layer: ", p["dim"])
        s1.add(_clean(proto.protocol_layer) or "-", p["source"])
        s1.add(" · ", p["track"])
        s1.add("DAQ: ", p["dim"])
        s1.add(_clean(proto.daq_summary) or "-", p["ink"])
        lines.append(s1.build())

    if proto is not None and len(lines) < h:
        s2 = _Line(w)
        s2.add(" ASAP2 1.7: ", p["dim"])
        s2.add(f"TYPEDEF={_safe_nonneg_int(proto.typedef_count)}", p["accent"])
        s2.add("  ")
        s2.add(f"INSTANCE={_safe_nonneg_int(proto.instance_count)}", p["source"])
        s2.add("  ")
        s2.add(f"BLOB={_safe_nonneg_int(proto.blob_count)}", p["ready"])
        s2.add("  ")
        s2.add(f"TRANSFORMER={_safe_nonneg_int(proto.transformer_count)}", p["warn"])
        lines.append(s2.build())

    nav_items: list[tuple[str, str, str, str]] = []
    if proto is not None:
        for k, v in sorted(_safe_map_items(getattr(proto, "xcp_can", None)), key=lambda kv: str(kv[0])):
            nav_items.append(("XCP_CAN", _clean(k), _clean(v), "source"))
        for ev in _safe_seq(getattr(proto, "events", None)):
            if ev is not None:
                nav_items.append(("EVENT", _clean(ev), "", "ready"))
        for item in _safe_seq(getattr(proto, "advanced_items", None)):
            if isinstance(item, Mapping):
                kind = _clean(_safe_map_get(item, "kind", "1.7")) or "1.7"
                nm = _clean(_safe_map_get(item, "name", ""))
                desc = _clean(_safe_map_get(item, "description", ""))
                nav_items.append((kind, nm, desc, "accent"))

    mod_par = getattr(report, "mod_par", None)
    if isinstance(mod_par, Mapping):
        for k, v in sorted(_safe_map_items(mod_par), key=lambda kv: str(kv[0])):
            if k != "system_constants":
                nav_items.append(("MOD_PAR", _clean(k), _clean(v), "dim"))
        sys_consts = _safe_map_get(mod_par, "system_constants", ())
        if isinstance(sys_consts, (list, tuple)):
            for sc in sys_consts:
                if isinstance(sc, (list, tuple)) and len(sc) >= 2:
                    nav_items.append(("SYS_CONST", _clean(sc[0]), _clean(sc[1]), "warn"))
                elif isinstance(sc, Mapping):
                    nav_items.append(
                        (
                            "SYS_CONST",
                            _clean(_safe_map_get(sc, "name", "")),
                            _clean(_safe_map_get(sc, "value", "")),
                            "warn",
                        )
                    )

    total = len(nav_items)
    if total == 0:
        if len(lines) < h:
            empty = _Line(w)
            empty.add(" No XCP/CAN, MOD_PAR, or ASAP2 1.7 protocol items declared.", p["dim"])
            lines.append(empty.build())
        return (lines[:h], 0)

    if len(lines) < h:
        lines.append(panel_rule("PARAMETERS & BLOCKS", w, p, right=f"{total} entries"))

    sel = _clamp_index(cursor_idx, total)
    cap = max(0, h - len(lines))
    start, end = _window_bounds(total, sel, cap)
    for idx in range(start, end):
        tag, key_s, val_s, tok = nav_items[idx]
        is_sel = idx == sel
        on_sel = f" on {p['selected']}" if is_sel else ""
        row = _Line(w, base_style=on_sel.strip())
        row.add("▸ " if is_sel else "  ", f"bold {p['accent']}{on_sel}" if is_sel else "")
        row.add_padded(tag, 11, f"bold {p.get(tok, p['ink'])}{on_sel}")
        row.add(" ", on_sel.strip())
        row.add(key_s, f"bold {p['ink']}{on_sel}" if is_sel else f"{p['ink']}{on_sel}")
        if val_s:
            row.add(" = ", f"{p['dim']}{on_sel}")
            row.add(val_s, f"{p['dim']}{on_sel}")
        if is_sel:
            row.pad(on_sel.strip())
        lines.append(row.build())

    return (lines[:h], total)


def _render_audit_view(
    report: A2LReport,
    w: int,
    h: int,
    p: dict[str, str],
    cursor_idx: int,
    focused: bool,
) -> tuple[list[Text], int]:
    metrics = _safe_summarize_audit_metrics(report)
    valid_findings: list[AuditFinding] = [
        f for f in _safe_seq(getattr(report, "findings", None)) if _is_valid_finding(f)
    ]
    total = len(valid_findings)
    sel = _clamp_index(cursor_idx, total)

    right_lbl = f"{total} findings" + (" · FOCUSED" if focused else "")
    lines: list[Text] = [panel_rule("INTEGRITY AUDIT", w, p, right=right_lbl)]
    if len(lines) >= h:
        return (lines[:h], total)

    raw_sev_counts = metrics.get("severity_counts", {})
    sev_counts = {
        "ERROR": _safe_nonneg_int(raw_sev_counts.get("ERROR", 0)),
        "WARNING": _safe_nonneg_int(raw_sev_counts.get("WARNING", 0)),
        "INFO": _safe_nonneg_int(raw_sev_counts.get("INFO", 0)),
    }
    code_counts: dict[str, int] = {}
    code_sev: dict[str, str] = {}
    code_rank: dict[str, int] = {}
    for f in valid_findings:
        s_up = _clean(getattr(f, "severity", "")).strip().upper()
        rank = _SEVERITY_RANK.get(s_up, 2)
        code = _clean(getattr(f, "code", "")).strip() or "UNKNOWN"
        code_counts[code] = code_counts.get(code, 0) + 1
        if code not in code_rank or rank < code_rank[code]:
            code_rank[code] = rank
            code_sev[code] = s_up if s_up in _SEVERITY_RANK else "INFO"

    sev_bar_w = max(8, min(18, w // 4))
    max_sev = max(1, max(sev_counts.values()))
    for sev_name in ("ERROR", "WARNING", "INFO"):
        if len(lines) >= h:
            break
        cnt = sev_counts[sev_name]
        sc = _severity_color(sev_name, p)
        row = _Line(w)
        row.add(" ")
        row.add_padded(sev_name, 9, f"bold {sc}")
        row.add(" ")
        row.add_text(render_braille_bar(float(cnt), float(max_sev), sev_bar_w, sc, p["track"]))
        row.add(f" {cnt:>4d}", p["ink"])
        lines.append(row.build())

    if code_counts and len(lines) < h - 3:
        code_w = 26 if w >= 64 else (20 if w >= 50 else 12)
        code_bar_w = max(6, min(18, w - code_w - 8))
        top_codes = sorted(code_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:4]
        max_code = max(1, top_codes[0][1])
        for code, cnt in top_codes:
            if len(lines) >= h - 2:
                break
            sc = _severity_color(code_sev.get(code, "INFO"), p)
            row = _Line(w)
            row.add(" ")
            row.add_padded(code, code_w, sc)
            row.add(" ")
            row.add_text(render_braille_bar(float(cnt), float(max_code), code_bar_w, sc, p["track"]))
            row.add(f" {cnt:>4d}", p["ink"])
            lines.append(row.build())

    ovl_p = _safe_nonneg_int(metrics.get("total_overlap_pairs", 0))
    ovl_s = _safe_nonneg_int(metrics.get("actionable_overlap_symbols", 0))
    alias_p = _safe_nonneg_int(metrics.get("total_alias_pairs", 0))
    alias_s = _safe_nonneg_int(metrics.get("alias_overlap_symbols", 0))
    parse_e = _safe_nonneg_int(metrics.get("total_parse_errors", 0))
    has_trunc = bool(metrics.get("has_truncation", False))
    has_totals = ovl_p > 0 or ovl_s > 0 or alias_p > 0 or alias_s > 0 or parse_e > 0

    if (has_totals or has_trunc) and (
        len(lines) < h - 2 or (total == 0 and len(lines) < h - 1)
    ):
        cap_suffix = " · capped" if has_trunc else ""
        full_totals = (
            f" Totals: {ovl_p} ovl ({ovl_s} sym) · {alias_p} alias ({alias_s} sym) · {parse_e} parse"
            f"{cap_suffix}"
        )
        use_compact = cell_len(full_totals) > w

        tot_row = _Line(w)
        tot_row.add(" Totals: ", p["dim"])
        ovl_tot_style = f"bold {p['alert']}" if (ovl_p > 0 or ovl_s > 0) else p["dim"]
        parse_tot_style = f"bold {p['alert']}" if parse_e > 0 else p["dim"]
        if not use_compact:
            tot_row.add(f"{ovl_p} ovl ({ovl_s} sym)", ovl_tot_style)
            tot_row.add(" · ", p["track"])
            tot_row.add(f"{alias_p} alias ({alias_s} sym)", p["dim"])
            tot_row.add(" · ", p["track"])
            tot_row.add(f"{parse_e} parse", parse_tot_style)
        else:
            tot_row.add(f"{ovl_p} ovl", ovl_tot_style)
            tot_row.add(" · ", p["track"])
            tot_row.add(f"{alias_p} alias", p["dim"])
            tot_row.add(" · ", p["track"])
            tot_row.add(f"{parse_e} parse", parse_tot_style)
        if has_trunc:
            tot_row.add(" · ", p["track"])
            tot_row.add("capped", f"bold {p['warn']}")
        lines.append(tot_row.build())

    if total == 0:
        if len(lines) < h:
            ok_row = _Line(w)
            if has_totals or has_trunc:
                ok_row.add(" No individual audit finding rows recorded.", p["dim"])
            else:
                ok_row.add(" Clean A2L — zero integrity audit findings.", p["ready"])
            lines.append(ok_row.build())
        return (lines[:h], 0)

    if len(lines) < h:
        lines.append(panel_rule("FINDINGS", w, p, right=f"{sel + 1}/{total}"))

    rem_rows = max(0, h - len(lines))
    show_detail = rem_rows >= 4
    list_cap = rem_rows - 1 if show_detail else rem_rows

    row_code_w = 26 if w >= 64 else (20 if w >= 52 else 12)
    start, end = _window_bounds(total, sel, list_cap)
    for idx in range(start, end):
        if len(lines) >= h:
            break
        f = valid_findings[idx]
        is_sel = idx == sel
        on_sel = f" on {p['selected']}" if is_sel else ""
        f_sev = getattr(f, "severity", "")
        f_code = getattr(f, "code", "")
        f_sym = getattr(f, "symbol", "")
        f_msg = getattr(f, "message", "")
        sc = _severity_color(f_sev, p)
        row = _Line(w, base_style=on_sel.strip())
        row.add("▸ " if is_sel else "  ", f"bold {p['accent']}{on_sel}" if is_sel else "")
        row.add(_severity_tag(f_sev), f"bold {sc}{on_sel}")
        row.add(" ", on_sel.strip())
        row.add_padded(_clean(f_code) or "-", row_code_w, f"{sc}{on_sel}")
        row.add(" ", on_sel.strip())
        sym_s = _clean(f_sym).strip()
        if sym_s:
            row.add(clip_text(sym_s, 18), f"bold {p['ink']}{on_sel}" if is_sel else f"{p['ink']}{on_sel}")
            row.add(" · ", f"{p['track']}{on_sel}")
        row.add(_clean(f_msg), f"{p['dim']}{on_sel}")
        if is_sel:
            row.pad(on_sel.strip())
        lines.append(row.build())

    if show_detail and len(lines) < h:
        cur = valid_findings[sel]
        cur_line = getattr(cur, "line", None)
        cur_addr = getattr(cur, "address", None)
        cur_msg = getattr(cur, "message", "")
        det = _Line(w)
        det.add(" Detail: ", p["dim"])
        if cur_line is not None and not isinstance(cur_line, bool) and isinstance(cur_line, int) and cur_line > 0:
            det.add(f"L{cur_line} ", p["accent"])
        if cur_addr is not None and not isinstance(cur_addr, bool) and isinstance(cur_addr, int) and cur_addr >= 0:
            det.add(f"{format_addr(cur_addr).strip()} ", p["source"])
        det.add(_clean(cur_msg), p["ink"])
        lines.append(det.build())

    return (lines[:h], total)


def render_center_view(
    report: A2LReport,
    section: str,
    width: int,
    height: int,
    pal: Mapping[str, str] | None,
    *,
    sym_filter: str = "ALL",
    search_query: str = "",
    scope_kind: str = "",
    scope_name: str = "",
    cursor_idx: int = 0,
    active_sym: SymbolReport | None = None,
    focused: bool = False,
    active_sym_index: int | None = None,
) -> tuple[list[Text], int]:
    """Render the O(height) viewport-windowed center view for the selected section."""
    w = _clamp_width(width)
    h = _clamp_height(height)
    p = resolve_palette(pal)

    sec = section.strip().lower() if isinstance(section, str) else "overview"
    if sec not in SECTION_IDS:
        sec = "overview"

    if sec == "overview":
        return _render_overview_view(report, w, h, p, cursor_idx, active_sym, focused)
    if sec == "symbols":
        return _render_symbols_view(
            report,
            w,
            h,
            p,
            sym_filter,
            search_query,
            scope_kind,
            scope_name,
            cursor_idx,
            active_sym,
            focused,
            active_sym_index=active_sym_index,
        )
    if sec == "compu":
        return _render_compu_view(report, w, h, p, cursor_idx, focused)
    if sec == "layouts":
        return _render_layouts_view(report, w, h, p, cursor_idx, focused)
    if sec == "protocol":
        return _render_protocol_view(report, w, h, p, cursor_idx, focused)
    return _render_audit_view(report, w, h, p, cursor_idx, focused)


def render_right_crossrefs(
    report: A2LReport,
    active_sym: SymbolReport | None,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    active_sym_index: int | None = None,
) -> list[Text]:
    """Render the right Cross-Refs dock bounded to ``width`` cells and ``<= 48`` lines."""
    w = _clamp_width(width)
    p = resolve_palette(pal)
    bar_w = max(6, min(14, w - 10))

    lines: list[Text] = [panel_rule("CROSS-REFS", w, p)]

    footer_lines: list[Text] = [
        panel_rule("EXPORT", w, p),
        _Line(w).build(),
    ]
    hint_line = _Line(w)
    hint_line.add(" [e] ", f"bold {p['accent']}")
    hint_line.add("Slide Export Bar", p["dim"])
    footer_lines[1] = hint_line.build()

    body_limit = _MAX_CROSSREF_LINES - len(footer_lines)

    if active_sym is None:
        r0 = _Line(w)
        r0.add(" Select a symbol to inspect.", p["dim"])
        lines.append(r0.build())

        segments = [s for s in _safe_seq(getattr(report, "segments", None)) if s is not None]
        if segments:
            seg = segments[0]
            occ = max(0.0, min(100.0, _safe_finite_float(getattr(seg, "occupancy_pct", 0.0), 0.0)))
            s_tok = _segment_color_token(seg)
            lines.append(panel_rule("TOP SEGMENT", w, p))
            s1 = _Line(w)
            s1.add(" " + (_clean(getattr(seg, "name", "")) or "SEG"), f"bold {p[s_tok]}")
            lines.append(s1.build())
            s2 = _Line(w)
            s2.add(" ")
            s2.add_text(render_braille_bar(occ, 100.0, bar_w, p[s_tok], p["track"]))
            s2.add(f" {occ:4.1f}%", p["ink"])
            lines.append(s2.build())

        lines = lines[:body_limit]
        lines.extend(footer_lines)
        return lines[:_MAX_CROSSREF_LINES]

    sym_mod = _clean(getattr(active_sym, "module_name", "")).strip()
    sym_ext = _safe_nonneg_int(getattr(active_sym, "address_extension", 0))

    # Active symbol header
    k_col = kind_color(getattr(active_sym, "kind", ""), p)
    sh1 = _Line(w)
    sh1.add(" " + _clean(getattr(active_sym, "name", "")), f"bold {k_col}")
    lines.append(sh1.build())
    sh2 = _Line(w)
    sh2.add(" " + format_addr(getattr(active_sym, "address", None)).strip(), p["accent"])
    sh2.add(" · ", p["track"])
    sh2.add(_clean(getattr(active_sym, "kind", "")) or "-", p["dim"])
    lines.append(sh2.build())

    # Compact FIRMWARE VALUE section directly under active symbol header when paired
    fw = getattr(report, "firmware", None)
    if fw is not None and len(lines) < body_limit - 1:
        fw_fmt = _fw_fmt_label(getattr(fw, "firmware_format", None))
        lines.append(panel_rule("FIRMWARE VALUE", w, p, right=fw_fmt))
        sv = _resolve_symbol_value(report, active_sym, active_sym_index)
        if sv is None:
            if len(lines) < body_limit:
                fv0 = _Line(w)
                fv0.add(" (no firmware entry)", p["dim"])
                lines.append(fv0.build())
        else:
            st_up = _clean(getattr(sv, "status", "")).strip().upper() or "UNKNOWN"
            erased_ff = bool(getattr(sv, "erased_ff", False))
            present_b = _safe_nonneg_int(getattr(sv, "present_bytes", 0))
            expected_b = _safe_nonneg_int(getattr(sv, "expected_bytes", 0))
            disp_clean = _clean(getattr(sv, "display_value", "")).strip() or "—"
            raw_clean = _clean(getattr(sv, "raw_hex", "")).strip()

            if st_up == "MAPPED":
                st_col = p["warn"] if erased_ff else p["ready"]
                val_style = f"bold {p['warn']}" if erased_ff else f"bold {p['ready']}"
            elif st_up == "PARTIAL":
                st_col = p["warn"]
                val_style = p["warn"]
            elif st_up == "MISSING":
                st_col = p["alert"]
                val_style = p["dim"]
            else:
                st_col = p["dim"]
                val_style = p["dim"]

            if len(lines) < body_limit:
                fv1 = _Line(w)
                fv1.add(" " + st_up, f"bold {st_col}")
                fv1.add(f" ({present_b}/{expected_b}B)", p["dim"])
                if erased_ff and fv1.remaining >= 6:
                    fv1.add(" 0xFF", f"bold {p['warn']}")
                lines.append(fv1.build())
            if len(lines) < body_limit:
                fv2 = _Line(w)
                fv2.add(" Val: ", p["dim"])
                fv2.add(disp_clean, val_style)
                lines.append(fv2.build())
            if raw_clean and len(lines) < body_limit:
                fv3 = _Line(w)
                fv3.add(" Raw: ", p["dim"])
                fv3.add(raw_clean, p["ink"])
                lines.append(fv3.build())

    # COMPU_METHOD cross-reference (same-module preferred, name-only fallback)
    lines.append(panel_rule("COMPU_METHOD", w, p))
    raw_cm_ref = getattr(active_sym, "compu_method", "")
    cm_name = _clean(raw_cm_ref).strip()
    compu_list = [
        cm for cm in _safe_seq(getattr(report, "compu_methods", None)) if cm is not None
    ]
    cm_match: CompuMethodReport | None = None
    if raw_cm_ref:
        cm_fallback: CompuMethodReport | None = None
        for cm in compu_list:
            if getattr(cm, "name", None) != raw_cm_ref:
                continue
            if cm_fallback is None:
                cm_fallback = cm
            if _clean(getattr(cm, "module_name", "")).strip() == sym_mod:
                cm_match = cm
                break
        if cm_match is None:
            cm_match = cm_fallback
    cm_row = _Line(w)
    cm_row.add(" " + (cm_name or "(none)"), f"bold {p['source']}" if cm_match else p["dim"])
    if cm_name and cm_name.upper() != "NO_COMPU_METHOD" and cm_match is None:
        cm_row.add(" MISSING", f"bold {p['alert']}")
    lines.append(cm_row.build())
    if cm_match is not None:
        f_row = _Line(w)
        f_row.add(
            " " + (_clean(getattr(cm_match, "formula_summary", "")) or _clean(getattr(cm_match, "conversion_type", "")) or "-"),
            p["ink"],
        )
        lines.append(f_row.build())
        u_row = _Line(w)
        u_row.add(" Unit: ", p["dim"])
        u_row.add(_clean(getattr(cm_match, "unit", "")) or "-", p["ready"])
        fmt_s = getattr(cm_match, "format_str", "")
        if fmt_s:
            u_row.add(" · ", p["track"])
            u_row.add(_clean(fmt_s), p["dim"])
        lines.append(u_row.build())

    # RECORD_LAYOUT cross-reference (same-module preferred, name-only fallback)
    lines.append(panel_rule("RECORD_LAYOUT", w, p))
    raw_rl_ref = getattr(active_sym, "record_layout", "")
    rl_name = _clean(raw_rl_ref).strip()
    layout_list = [
        rl for rl in _safe_seq(getattr(report, "record_layouts", None)) if rl is not None
    ]
    rl_match: RecordLayoutReport | None = None
    if raw_rl_ref:
        rl_fallback: RecordLayoutReport | None = None
        for rl in layout_list:
            if getattr(rl, "name", None) != raw_rl_ref:
                continue
            if rl_fallback is None:
                rl_fallback = rl
            if _clean(getattr(rl, "module_name", "")).strip() == sym_mod:
                rl_match = rl
                break
        if rl_match is None:
            rl_match = rl_fallback
    rl_row = _Line(w)
    rl_row.add(" " + (rl_name or "(none)"), f"bold {p['ink']}" if rl_match else p["dim"])
    lines.append(rl_row.build())
    if rl_match is not None:
        d_row = _Line(w)
        d_row.add(" " + (_clean(getattr(rl_match, "deposit_summary", "")) or "-"), p["dim"])
        lines.append(d_row.build())
        bo_s = getattr(rl_match, "byte_order", "")
        if bo_s:
            b_row = _Line(w)
            b_row.add(" Order: ", p["dim"])
            b_row.add(_clean(bo_s), p["source"])
            lines.append(b_row.build())

    # MEMORY_SEGMENT occupancy with Braille bar (same-module + extension preferred)
    lines.append(panel_rule("MEMORY_SEGMENT", w, p))
    seg_list = [seg for seg in _safe_seq(getattr(report, "segments", None)) if seg is not None]
    seg_match: MemorySegmentReport | None = None
    raw_seg_ref = getattr(active_sym, "segment_name", "")
    seg_ref_norm = _clean(raw_seg_ref).strip().lower() if raw_seg_ref is not None else ""
    if raw_seg_ref and seg_ref_norm != "(unmapped)":
        same_mod_ext: MemorySegmentReport | None = None
        same_mod: MemorySegmentReport | None = None
        same_ext: MemorySegmentReport | None = None
        name_any: MemorySegmentReport | None = None
        for seg in seg_list:
            if getattr(seg, "name", None) != raw_seg_ref:
                continue
            s_mod = _clean(getattr(seg, "module_name", "")).strip()
            s_ext = _safe_nonneg_int(getattr(seg, "address_extension", 0))
            if s_mod == sym_mod and s_ext == sym_ext and same_mod_ext is None:
                same_mod_ext = seg
                break
            if s_mod == sym_mod and same_mod is None:
                same_mod = seg
            if s_ext == sym_ext and same_ext is None:
                same_ext = seg
            if name_any is None:
                name_any = seg
        seg_match = same_mod_ext or same_mod or same_ext or name_any

    raw_sym_addr = getattr(active_sym, "address", None)
    if (
        seg_match is None
        and seg_ref_norm != "(unmapped)"
        and isinstance(raw_sym_addr, int)
        and not isinstance(raw_sym_addr, bool)
    ):
        addr_mod_ext: MemorySegmentReport | None = None
        addr_mod: MemorySegmentReport | None = None
        addr_any: MemorySegmentReport | None = None
        for seg in seg_list:
            s_base = getattr(seg, "base", None)
            s_end = getattr(seg, "end", None)
            if isinstance(s_base, bool) or not isinstance(s_base, int):
                continue
            if isinstance(s_end, bool) or not isinstance(s_end, int):
                s_end = s_base + _safe_nonneg_int(getattr(seg, "size", 0))
            if not (s_base <= raw_sym_addr < max(s_base + 1, s_end)):
                continue
            s_mod = _clean(getattr(seg, "module_name", "")).strip()
            s_ext = _safe_nonneg_int(getattr(seg, "address_extension", 0))
            if s_mod == sym_mod and s_ext == sym_ext and addr_mod_ext is None:
                addr_mod_ext = seg
                break
            if s_mod == sym_mod and addr_mod is None:
                addr_mod = seg
            if addr_any is None:
                addr_any = seg
        seg_match = addr_mod_ext or addr_mod or addr_any

    if seg_match is not None:
        s_tok = _segment_color_token(seg_match)
        occ = max(0.0, min(100.0, _safe_finite_float(getattr(seg_match, "occupancy_pct", 0.0), 0.0)))
        sg1 = _Line(w)
        sg1.add(" " + (_clean(getattr(seg_match, "name", "")) or "SEG"), f"bold {p[s_tok]}")
        sg1.add(f" ({format_bytes(getattr(seg_match, 'size', 0))})", p["dim"])
        lines.append(sg1.build())
        sg2 = _Line(w)
        sg2.add(" ")
        sg2.add_text(render_braille_bar(occ, 100.0, bar_w, p[s_tok], p["track"]))
        sg2.add(f" {occ:4.1f}%", p["ink"])
        lines.append(sg2.build())
    else:
        sg1 = _Line(w)
        sg1.add(" UNMAPPED", f"bold {p['warn']}")
        lines.append(sg1.build())
        sg2 = _Line(w)
        sg2.add(" ")
        sg2.add_text(render_braille_bar(0.0, 100.0, bar_w, p["warn"], p["track"]))
        sg2.add("  0.0%", p["dim"])
        lines.append(sg2.build())

    # Capped parent groups (<= 6 + "+N more")
    groups = _safe_seq(getattr(active_sym, "groups", None))
    if groups and len(lines) < body_limit - 1:
        lines.append(panel_rule(f"GROUPS ({len(groups)})", w, p))
        for g_name in groups[:_MAX_CROSSREF_ITEMS]:
            if len(lines) >= body_limit:
                break
            gl = _Line(w)
            gl.add(" · ", p["track"])
            gl.add(_clean(g_name), p["ready"])
            lines.append(gl.build())
        if len(groups) > _MAX_CROSSREF_ITEMS and len(lines) < body_limit:
            rem_g = _Line(w)
            rem_g.add(f" +{len(groups) - _MAX_CROSSREF_ITEMS} more", p["dim"])
            lines.append(rem_g.build())

    # Capped parent functions (<= 6 + "+N more")
    funcs = _safe_seq(getattr(active_sym, "functions", None))
    if funcs and len(lines) < body_limit - 1:
        lines.append(panel_rule(f"FUNCTIONS ({len(funcs)})", w, p))
        for fn_name in funcs[:_MAX_CROSSREF_ITEMS]:
            if len(lines) >= body_limit:
                break
            fl = _Line(w)
            fl.add(" · ", p["track"])
            fl.add(_clean(fn_name), p["warn"])
            lines.append(fl.build())
        if len(funcs) > _MAX_CROSSREF_ITEMS and len(lines) < body_limit:
            rem_f = _Line(w)
            rem_f.add(f" +{len(funcs) - _MAX_CROSSREF_ITEMS} more", p["dim"])
            lines.append(rem_f.build())

    # Capped overlap peers & actionable audit codes (<= 6 + "+N more")
    actionable_issues = _actionable_issue_codes(active_sym)
    peers = tuple(
        tok
        for raw in _safe_seq(getattr(active_sym, "overlap_with", None))
        if (tok := _clean(raw).strip())
    )
    ovl_cnt = _safe_nonneg_int(getattr(active_sym, "overlap_count", 0))
    ovl_sev = _clean(getattr(active_sym, "overlap_severity", "")).strip().upper()
    if len(lines) < body_limit - 1:
        lines.append(panel_rule("AUDIT & OVERLAPS", w, p))
        if not actionable_issues and not peers and ovl_cnt == 0 and ovl_sev != "INFO":
            cl = _Line(w)
            cl.add(" Clean (0 issues)", p["ready"])
            lines.append(cl.build())
        else:
            if (
                not actionable_issues
                and ovl_cnt == 0
                and ovl_sev == "INFO"
                and len(lines) < body_limit
            ):
                al = _Line(w)
                if w >= 32:
                    al.add(" Alias view (INFO · 0 conflicts)", p["dim"])
                elif w == 31:
                    al.add("Alias view (INFO · 0 conflicts)", p["dim"])
                else:
                    al.add(" Alias view (INFO · 0 ovl)", p["dim"])
                lines.append(al.build())
            if actionable_issues and len(lines) < body_limit:
                il = _Line(w)
                il.add(" Tags: ", p["dim"])
                tag_style = (
                    f"bold {p['alert']}"
                    if any(_is_error_issue_code(c, active_sym) for c in actionable_issues)
                    else f"bold {p['warn']}"
                )
                il.add(", ".join(actionable_issues[:_MAX_CROSSREF_ITEMS]), tag_style)
                if len(actionable_issues) > _MAX_CROSSREF_ITEMS:
                    il.add(f" +{len(actionable_issues) - _MAX_CROSSREF_ITEMS} more", p["dim"])
                lines.append(il.build())
            if ovl_cnt > 0 and not peers and not actionable_issues and len(lines) < body_limit:
                zl = _Line(w)
                z_style = f"bold {p['warn']}" if ovl_sev == "WARNING" else f"bold {p['alert']}"
                zl.add(f" ▲ {ovl_cnt} overlap(s)", z_style)
                lines.append(zl.build())
            peer_act_style = f"bold {p['warn']}" if ovl_sev == "WARNING" else f"bold {p['alert']}"
            for idx, peer in enumerate(peers[:_MAX_CROSSREF_ITEMS]):
                if len(lines) >= body_limit:
                    break
                pl = _Line(w)
                if idx < ovl_cnt:
                    pl.add(" ▲ ", peer_act_style)
                    pl.add(peer, p["ink"])
                else:
                    pl.add(" ≈ ", p["dim"])
                    pl.add(peer, p["dim"])
                lines.append(pl.build())
            if len(peers) > _MAX_CROSSREF_ITEMS and len(lines) < body_limit:
                rem_p = _Line(w)
                rem_p.add(f" +{len(peers) - _MAX_CROSSREF_ITEMS} more", p["dim"])
                lines.append(rem_p.build())

    lines = lines[:body_limit]
    lines.extend(footer_lines)
    return lines[:_MAX_CROSSREF_LINES]


def header_hit_action(line_plain: str, col_x: int) -> str | None:
    """Resolve a mouse click column on the modal header line to an action name."""
    if not isinstance(line_plain, str) or isinstance(col_x, bool) or not isinstance(col_x, int) or col_x < 0:
        return None
    line_cells = cell_len(line_plain)
    if line_cells < 54 or col_x >= line_cells:
        return None
    trimmed = line_plain.rstrip(" ")
    pair_tok = "[B Pair]"
    export_tok = "[E Export]"
    close_tok = "[Esc Close]"

    if line_cells >= 64:
        full_cluster = f"{pair_tok} {export_tok} {close_tok}"
        if trimmed.endswith(" " + full_cluster):
            cluster_pos = len(trimmed) - len(full_cluster)
            pair_start = cell_len(trimmed[:cluster_pos])
            pair_end = pair_start + cell_len(pair_tok)
            if pair_start <= col_x < pair_end:
                return "pair"
            export_start = pair_end + 1
            export_end = export_start + cell_len(export_tok)
            if export_start <= col_x < export_end:
                return "export"
            close_start = export_end + 1
            close_end = close_start + cell_len(close_tok)
            if close_start <= col_x < close_end:
                return "close"
            return None

    cluster = f"{export_tok} {close_tok}"
    if not trimmed.endswith(" " + cluster):
        return None
    cluster_pos = len(trimmed) - len(cluster)
    export_start = cell_len(trimmed[:cluster_pos])
    export_end = export_start + cell_len(export_tok)
    if export_start <= col_x < export_end:
        return "export"
    close_start = export_end + 1
    close_end = close_start + cell_len(close_tok)
    if close_start <= col_x < close_end:
        return "close"
    return None


def pair_bar_hit_action(line_plain: str, col_x: int) -> tuple[str, str] | None:
    """Resolve a mouse click column on line 0 of the Pair Bar to ``(kind, arg)``."""
    if not isinstance(line_plain, str) or isinstance(col_x, bool) or not isinstance(col_x, int) or col_x < 0:
        return None
    line_cells = cell_len(line_plain)
    if col_x >= line_cells:
        return None
    targets: tuple[tuple[str, tuple[str, str]], ...] = (
        ("[A] Apply", ("apply", "")),
        ("[P] Path", ("path", "")),
        ("[U] Unpair", ("unpair", "")),
        ("[Esc] Close", ("close", "")),
    )
    for token, action in targets:
        pos = line_plain.find(token)
        if pos < 0:
            continue
        tok_start = cell_len(line_plain[:pos])
        start = max(0, tok_start - 1)
        end = min(line_cells, tok_start + cell_len(token) + 1)
        if start <= col_x < end:
            return action
    return None


def render_pair_bar(
    target_path: str,
    paired_summary: Any | None,
    status_msg: str,
    status_kind: str,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    path_editing: bool = False,
) -> list[Text]:
    """Render the 2-line Option-B non-blocking slide-down firmware pair bar chrome."""
    w = _clamp_width(width)
    p = resolve_palette(pal)
    bg = p["elevated"]
    on_bg = f" on {bg}"

    sk = status_kind.strip().lower() if isinstance(status_kind, str) else "idle"
    if sk not in _VALID_STATUS_KINDS:
        sk = "idle"

    is_paired = paired_summary is not None
    fmt_lbl = "FW"
    mapped = 0
    addr = 0
    cov = 0.0
    if is_paired:
        fmt_lbl = _fw_fmt_label(getattr(paired_summary, "firmware_format", None))
        mapped = _safe_nonneg_int(getattr(paired_summary, "mapped_symbols", 0))
        partial = _safe_nonneg_int(getattr(paired_summary, "partial_symbols", 0))
        missing = _safe_nonneg_int(getattr(paired_summary, "missing_symbols", 0))
        addr = mapped + partial + missing
        cov = max(0.0, min(100.0, _safe_finite_float(getattr(paired_summary, "coverage_pct", 0.0), 0.0)))

    # Line 1: PAIR badge + 2-space-separated disjoint clickable pills + optional paired summary
    l1 = _Line(w, base_style=f"{p['ink']}{on_bg}")
    badge_bg = p["ready"] if is_paired else p["source"]
    l1.add(" PAIR ", f"bold {p['ground']} on {badge_bg}")
    l1.add(" ", on_bg.strip())
    l1.add("[A] Apply", f"bold {p['ready']}{on_bg}")
    l1.add("  ", on_bg.strip())
    l1.add("[P] Path", f"bold {p['source']}{on_bg}")
    l1.add("  ", on_bg.strip())
    l1.add("[U] Unpair", f"bold {p['warn']}{on_bg}" if is_paired else f"{p['dim']}{on_bg}")
    l1.add("  ", on_bg.strip())
    l1.add("[Esc] Close", f"{p['dim']}{on_bg}")

    if is_paired:
        cov_col = p["ready"] if cov >= 80.0 else (p["warn"] if cov > 0.0 else p["alert"])
        paired_badge = f"{fmt_lbl} {mapped}/{addr}"
        if l1.remaining >= 3 + cell_len(paired_badge):
            l1.add(" · ", f"{p['track']}{on_bg}")
            l1.add(paired_badge, f"bold {cov_col}{on_bg}")
    l1.pad(on_bg.strip())

    # Line 2: prioritize OK/ERR feedback, then EDIT PATH cue, then paired stats, then idle path hint
    l2 = _Line(w, base_style=f"{p['ink']}{on_bg}")
    status_clean = _clean(status_msg).strip()
    path_clean = _clean(target_path).strip() or "(none)"

    if status_clean:
        if sk == "ok":
            l2.add(" OK ", f"bold {p['ground']} on {p['ready']}")
            l2.add(" ", on_bg.strip())
            st_style = f"bold {p['ready']}{on_bg}"
        elif sk == "error":
            l2.add(" ERR ", f"bold {p['ground']} on {p['alert']}")
            l2.add(" ", on_bg.strip())
            st_style = f"bold {p['alert']}{on_bg}"
        else:
            l2.add(" ", on_bg.strip())
            st_style = f"{p['dim']}{on_bg}"
        l2.add(status_clean, st_style)
        if l2.remaining >= 10:
            l2.add(" · ", f"{p['track']}{on_bg}")
            l2.add(path_clean, f"{p['dim']}{on_bg}")
    elif path_editing:
        l2.add(" EDIT PATH ", f"bold {p['ground']} on {p['source']}")
        l2.add(" Enter=Apply · click pills above · Esc=Close · ", f"{p['dim']}{on_bg}")
        l2.add(path_clean, f"{p['ink']}{on_bg}")
    elif is_paired:
        cov_col = p["ready"] if cov >= 80.0 else (p["warn"] if cov > 0.0 else p["alert"])
        fw_fname = _clean(getattr(paired_summary, "firmware_filename", "")).strip() or path_clean
        l2.add(" Paired: ", f"{p['dim']}{on_bg}")
        l2.add(f"{fmt_lbl} {mapped}/{addr} ({cov:.1f}%)", f"bold {cov_col}{on_bg}")
        if l2.remaining >= 6:
            l2.add(" · ", f"{p['track']}{on_bg}")
            l2.add(fw_fname, f"{p['ink']}{on_bg}")
    else:
        l2.add(" Firmware: ", f"{p['dim']}{on_bg}")
        hint = " · [A] Apply · [P] Path · S19/HEX"
        hint_w = cell_len(hint)
        if l2.remaining > hint_w + 14:
            path_cap = l2.remaining - hint_w
            l2.add(clip_text(path_clean, path_cap), f"{p['ink']}{on_bg}")
            l2.add(hint, f"{p['dim']}{on_bg}")
        else:
            l2.add(path_clean, f"{p['ink']}{on_bg}")
    l2.pad(on_bg.strip())

    return [l1.build(), l2.build()]


def export_bar_hit_action(line_plain: str, col_x: int) -> tuple[str, str] | None:
    """Resolve a mouse click column on line 0 of the Export Bar to ``(kind, arg)``."""
    if not isinstance(line_plain, str) or isinstance(col_x, bool) or not isinstance(col_x, int) or col_x < 0:
        return None
    line_cells = cell_len(line_plain)
    if col_x >= line_cells:
        return None
    targets: tuple[tuple[str, tuple[str, str]], ...] = (
        ("[H] HTML", ("fmt", "html")),
        ("[M] MD", ("fmt", "md")),
        ("[C] CSV", ("fmt", "csv")),
        ("[X] JSON", ("fmt", "json")),
        ("[W] Write", ("write", "")),
        ("[P] Path", ("path", "")),
        ("[Esc] Close", ("close", "")),
    )
    for token, action in targets:
        pos = line_plain.find(token)
        if pos < 0:
            continue
        tok_start = cell_len(line_plain[:pos])
        start = max(0, tok_start - 1)
        end = min(line_cells, tok_start + cell_len(token) + 1)
        if start <= col_x < end:
            return action
    return None


def render_export_bar(
    selected_fmt: str,
    target_path: str,
    status_msg: str,
    status_kind: str,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    path_editing: bool = False,
) -> list[Text]:
    """Render the 2-line Option-B non-blocking slide-down export bar chrome."""
    w = _clamp_width(width)
    p = resolve_palette(pal)
    bg = p["elevated"]
    on_bg = f" on {bg}"

    fmt = selected_fmt.strip().lower() if isinstance(selected_fmt, str) else "html"
    if fmt == "markdown":
        fmt = "md"
    if fmt not in _VALID_EXPORT_FMTS:
        fmt = "html"

    sk = status_kind.strip().lower() if isinstance(status_kind, str) else "idle"
    if sk not in _VALID_STATUS_KINDS:
        sk = "idle"

    # Line 1: non-colliding format pills & write/path/close controls (all clickable + case-insensitive)
    l1 = _Line(w, base_style=f"{p['ink']}{on_bg}")
    l1.add(" EXPORT ", f"bold {p['ground']} on {p['accent']}")
    l1.add(" ", on_bg.strip())

    short_labels = {"html": "HTML", "md": "MD", "csv": "CSV", "json": "JSON"}
    for key_ch, fmt_id, _title, _desc in EXPORT_FORMAT_SPECS:
        pill = f"[{key_ch}] {short_labels[fmt_id]}"
        if fmt_id == fmt:
            l1.add(f" {pill} ", f"bold {p['ground']} on {p['accent']}")
        else:
            l1.add(f" {pill} ", f"{p['ink']} on {p['panel']}")
        l1.add(" ", on_bg.strip())

    l1.add("· ", f"{p['track']}{on_bg}")
    l1.add("[W] Write", f"bold {p['ready']}{on_bg}")
    l1.add("  ", on_bg.strip())
    l1.add("[P] Path", f"bold {p['source']}{on_bg}")
    l1.add("  ", on_bg.strip())
    l1.add("[Esc] Close", f"{p['dim']}{on_bg}")
    l1.pad(on_bg.strip())

    # Line 2: prioritize write confirmation/error status ahead of long target paths
    l2 = _Line(w, base_style=f"{p['ink']}{on_bg}")
    status_clean = _clean(status_msg).strip()
    path_clean = _clean(target_path).strip() or "(no path)"

    if status_clean:
        if sk == "ok":
            l2.add(" OK ", f"bold {p['ground']} on {p['ready']}")
            l2.add(" ", on_bg.strip())
            st_style = f"bold {p['ready']}{on_bg}"
        elif sk == "error":
            l2.add(" ERR ", f"bold {p['ground']} on {p['alert']}")
            l2.add(" ", on_bg.strip())
            st_style = f"bold {p['alert']}{on_bg}"
        else:
            l2.add(" ", on_bg.strip())
            st_style = f"{p['dim']}{on_bg}"
        l2.add(status_clean, st_style)
        if l2.remaining >= 10:
            l2.add(" · ", f"{p['track']}{on_bg}")
            l2.add(path_clean, f"{p['dim']}{on_bg}")
    elif path_editing:
        l2.add(" EDIT PATH ", f"bold {p['ground']} on {p['source']}")
        l2.add(" Enter=Write · click pills above · Esc=Close · ", f"{p['dim']}{on_bg}")
        l2.add(path_clean, f"{p['ink']}{on_bg}")
    else:
        l2.add(" Target: ", f"{p['dim']}{on_bg}")
        hint = " · <-/-> or h/m/c/x · w Write · click pills"
        hint_w = cell_len(hint)
        if l2.remaining > hint_w + 18:
            path_cap = l2.remaining - hint_w
            l2.add(clip_text(path_clean, path_cap), f"{p['ink']}{on_bg}")
            l2.add(hint, f"{p['dim']}{on_bg}")
        else:
            l2.add(path_clean, f"{p['ink']}{on_bg}")
    l2.pad(on_bg.strip())

    return [l1.build(), l2.build()]


def render_status_footer(
    section: str,
    focused_pane: str,
    sym_filter: str,
    search_query: str,
    export_open: bool,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    pair_open: bool = False,
    paired_label: str = "",
) -> Text:
    """Render the single non-wrapping status footer line with unshifted lowercase hints."""
    w = _clamp_width(width)
    p = resolve_palette(pal)
    bg = p["elevated"]
    on_bg = f" on {bg}"

    sec = section.strip().lower() if isinstance(section, str) else "overview"
    if sec not in SECTION_IDS:
        sec = "overview"
    pane = _clean(focused_pane).strip().lower() or "tree"
    flt = sym_filter.strip().upper() if isinstance(sym_filter, str) else "ALL"
    if flt not in SYMBOL_FILTERS:
        flt = "ALL"
    q_clean = _clean(search_query).strip()
    paired_clean = (
        clip_text(_clean(paired_label).strip(), 8)
        if isinstance(paired_label, str) and paired_label.strip()
        else ""
    )

    hints = "[Tab] Pane [j/k] Move [f] Filter [/] Search [b] Pair [e] Export [Esc] Close"
    hints_w = cell_len(hints)

    line = _Line(w, base_style=f"{p['ink']}{on_bg}")
    line.add(f" {sec.upper()}", f"bold {p['accent']}{on_bg}")
    line.add(" · ", f"{p['track']}{on_bg}")
    line.add(clip_text(pane, 10), f"{p['source']}{on_bg}")

    if flt != "ALL" or sec == "symbols":
        line.add(" · ", f"{p['track']}{on_bg}")
        line.add(flt, f"bold {p['warn']}{on_bg}" if flt != "ALL" else f"{p['dim']}{on_bg}")

    if q_clean:
        line.add(" · ", f"{p['track']}{on_bg}")
        line.add(f"/{clip_text(q_clean, 14)}", f"{p['ready']}{on_bg}")

    if export_open:
        line.add(" · ", f"{p['track']}{on_bg}")
        line.add("EXPORT", f"bold {p['accent']}{on_bg}")

    if pair_open:
        line.add(" · ", f"{p['track']}{on_bg}")
        line.add("PAIR", f"bold {p['accent']}{on_bg}")
    elif paired_clean:
        line.add(" · ", f"{p['track']}{on_bg}")
        line.add(paired_clean, f"bold {p['ready']}{on_bg}")

    if line.remaining >= hints_w + 2:
        gap = line.remaining - hints_w - 1
        if gap > 0:
            line.add(" " * gap, on_bg.strip())
        line.add(hints, f"{p['dim']}{on_bg}")
        line.add(" ", on_bg.strip())
    elif line.remaining >= 28:
        line.add(" · ", f"{p['track']}{on_bg}")
        line.add("[b] Pair [e] Export [Esc]", f"{p['dim']}{on_bg}")
    elif line.remaining >= 14:
        line.add(" · ", f"{p['track']}{on_bg}")
        line.add("[e] Export [Esc]", f"{p['dim']}{on_bg}")

    line.pad(on_bg.strip())
    return line.build()
