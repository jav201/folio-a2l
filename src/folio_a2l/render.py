"""Palette-aware, host-independent Rich rendering helpers for folio-a2l.

Provides safe palette resolution, cell-width text clipping, horizontal panel
rules, ASAP2 formatting helpers, proportional Braille dot-matrix bars, and the
3-row Spatial Memory Atlas without importing host or sibling packages or
``textual``.
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import math
import re
from types import MappingProxyType

from rich.cells import cell_len
from rich.color import Color, ColorParseError
from rich.text import Text

from folio_a2l.model import A2LReport, MemorySegmentReport, SymbolReport, sanitize_text

__all__ = [
    "DEFAULT_PALETTE",
    "MAX_ATLAS_ZONES",
    "MAX_RENDER_WIDTH",
    "MIN_DOSSIER_WIDTH",
    "clip_text",
    "format_addr",
    "format_bytes",
    "kind_color",
    "panel_rule",
    "render_braille_atlas",
    "render_braille_bar",
    "resolve_palette",
]

# Width and DoS bounds (pinned by interfaces.md)
MIN_DOSSIER_WIDTH: int = 20
MAX_RENDER_WIDTH: int = 512
MAX_ATLAS_ZONES: int = 24

# Canonical 12-token Corgi default palette
DEFAULT_PALETTE: MappingProxyType[str, str] = MappingProxyType(
    {
        "ground": "#0D0D0D",
        "panel": "#1A1A1A",
        "elevated": "#242424",
        "ink": "#F2F2F2",
        "dim": "#A0A0A0",
        "accent": "#FF8A3D",
        "source": "#5CB8E4",
        "ready": "#7BC96F",
        "warn": "#FFB000",
        "alert": "#FF5C5C",
        "track": "#3A3A3A",
        "selected": "#2D2118",
    }
)

# Strict full-string color token regex (\A...\Z rejects trailing newlines,
# 3-digit #RGB hex, whitespace, and Rich style/link modifiers).
_SAFE_COLOR_RE = re.compile(r"\A(?:#[0-9A-Fa-f]{6}|[a-zA-Z][a-zA-Z0-9_]{1,23})\Z")
_LINE_SEP_RE = re.compile(r"[\r\n\u2028\u2029]")

_ACCENT_KINDS = frozenset({"CURVE", "MAP", "CUBOID", "CUBE_4", "CUBE_5"})
_ATLAS_PREFIX_LEN = 11
_ATLAS_PREFIX_ROWS = ("ADDR ATLAS ", "DENSITY    ", "MARKERS    ")


@dataclass(frozen=True, slots=True)
class _AtlasZone:
    """Internal normalized address zone for Spatial Memory Atlas rendering."""

    label: str
    base: int
    end: int
    occupancy_pct: float
    overlap_count: int
    unmapped: bool
    color_key: str


def _is_valid_color(val: object) -> bool:
    """Return True iff ``val`` is a strict 6-digit hex or Rich-validated named color."""
    if type(val) is not str:
        return False
    if _SAFE_COLOR_RE.fullmatch(val) is None:
        return False
    try:
        Color.parse(val)
    except (ColorParseError, Exception):
        return False
    return True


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


def _safe_finite_float(value: object) -> float | None:
    """Return a finite float for non-bool numeric values, else ``None``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except (OverflowError, TypeError, ValueError):
        return None
    if not math.isfinite(fval):
        return None
    return fval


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


def _safe_nonneg_int(value: object) -> int:
    """Coerce a non-bool integer to a non-negative ``int``."""
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return int(value) if value > 0 else 0


def _clean_single_line(text: object) -> str:
    """Sanitize arbitrary text to a single line, stripping Unicode line separators."""
    return _LINE_SEP_RE.sub("", sanitize_text(text))


def resolve_palette(pal: Mapping[str, str] | None) -> dict[str, str]:
    """Resolve the 12 canonical palette tokens without mutating ``pal``."""
    resolved = dict(DEFAULT_PALETTE)
    try:
        if not isinstance(pal, Mapping):
            return resolved
    except Exception:
        return resolved

    for key in DEFAULT_PALETTE:
        try:
            raw = pal.get(key)
        except Exception:
            continue
        if _is_valid_color(raw):
            resolved[key] = raw
    return resolved


def clip_text(text: object, width: int) -> str:
    """Sanitize single-line text and truncate strictly by terminal cell width."""
    w = _clamp_int(width, 0, MAX_RENDER_WIDTH, 0)
    if w == 0:
        return ""

    clean = _clean_single_line(text)
    if cell_len(clean) <= w:
        return clean
    if w == 1:
        return "…"

    target = w - 1
    out: list[str] = []
    used = 0
    for ch in clean:
        ch_w = cell_len(ch)
        if used + ch_w > target:
            break
        out.append(ch)
        used += ch_w

    while out and cell_len("".join(out) + "…") > w:
        out.pop()

    return "".join(out) + "…"


def _pad_cell(text: str, width: int) -> str:
    """Clip and right-pad ``text`` with spaces to exact terminal cell ``width``."""
    clipped = clip_text(text, width)
    pad = width - cell_len(clipped)
    if pad > 0:
        return clipped + (" " * pad)
    return clipped


def panel_rule(
    title: str,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    right: str = "",
) -> Text:
    """Build a single non-wrapping horizontal section rule bounded to ``width`` cells."""
    w = _clamp_int(width, 1, MAX_RENDER_WIDTH, 1)
    p = resolve_palette(pal)
    title_clean = _clean_single_line(title).strip()
    right_clean = _clean_single_line(right).strip()

    rule = Text(no_wrap=True, overflow="crop")

    if not title_clean and not right_clean:
        rule.append("─" * w, style=p["track"])
        return rule

    if w <= 5:
        if title_clean:
            rule.append(clip_text(title_clean, w), style=f"bold {p['accent']}")
        else:
            rule.append(clip_text(right_clean, w), style=p["dim"])
        return rule

    if title_clean and right_clean:
        t_len = cell_len(title_clean)
        r_len = cell_len(right_clean)
        # Format: "── " (3) + title + " " (1) + "─"*mid (>=1) + " " (1) + right + " ──" (3)
        if 9 + t_len + r_len <= w:
            mid = w - (8 + t_len + r_len)
            rule.append("── ", style=p["track"])
            rule.append(title_clean, style=f"bold {p['accent']}")
            rule.append(" " + ("─" * mid) + " ", style=p["track"])
            rule.append(right_clean, style=p["dim"])
            rule.append(" ──", style=p["track"])
            return rule

        # Keep full title when enough budget remains for a meaningful clipped right label.
        max_right = w - (9 + t_len)
        if max_right >= 3:
            r_str = clip_text(right_clean, max_right)
            r_str_len = cell_len(r_str)
            mid = w - (8 + t_len + r_str_len)
            rule.append("── ", style=p["track"])
            rule.append(title_clean, style=f"bold {p['accent']}")
            rule.append(" " + ("─" * mid) + " ", style=p["track"])
            rule.append(r_str, style=p["dim"])
            rule.append(" ──", style=p["track"])
            return rule

    if title_clean:
        t_str = clip_text(title_clean, w - 5)
        tail = w - 4 - cell_len(t_str)
        rule.append("── ", style=p["track"])
        rule.append(t_str, style=f"bold {p['accent']}")
        rule.append(" " + ("─" * tail), style=p["track"])
        return rule

    r_str = clip_text(right_clean, w - 5)
    lead = w - 4 - cell_len(r_str)
    rule.append(("─" * lead) + " ", style=p["track"])
    rule.append(r_str, style=p["dim"])
    rule.append(" ──", style=p["track"])
    return rule


def kind_color(kind: object, pal: Mapping[str, str] | None) -> str:
    """Map an ASAP2 symbol kind to a resolved palette token."""
    p = resolve_palette(pal)
    if not isinstance(kind, str):
        return p["ink"]
    norm = kind.strip().upper()
    if norm in _ACCENT_KINDS:
        return p["accent"]
    if norm == "MEASUREMENT":
        return p["source"]
    if norm == "AXIS_PTS":
        return p["warn"]
    if norm == "ASCII":
        return p["ready"]
    return p["ink"]


def format_addr(addr: object) -> str:
    """Format a non-negative non-bool integer address as hex or ``'   (none) '``."""
    if isinstance(addr, bool) or not isinstance(addr, int) or addr < 0:
        return "   (none) "
    return f"0x{int(addr):08X}"


def format_bytes(size: object) -> str:
    """Format a non-negative non-bool integer byte count into compact B/K/M/G units."""
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        return "0B"
    n = int(size)
    if n >= 1024**3:
        return f"{n / (1024**3):.1f}G"
    if n >= 1024**2:
        return f"{n / (1024**2):.1f}M"
    if n >= 1024:
        return f"{n / 1024:.1f}K"
    return f"{n}B"


def render_braille_bar(
    value: float,
    maximum: float,
    width: int,
    filled_color: str,
    track_color: str,
) -> Text:
    """Render a proportional 2-subcolumn Braille dot-matrix bar of exact cell width."""
    w = _clamp_int(width, 1, MAX_RENDER_WIDTH, 1)
    fg = filled_color if _is_valid_color(filled_color) else DEFAULT_PALETTE["accent"]
    bg = track_color if _is_valid_color(track_color) else DEFAULT_PALETTE["track"]

    v = _safe_finite_float(value)
    m = _safe_finite_float(maximum)
    if v is None or m is None or m <= 0.0 or v <= 0.0:
        frac = 0.0
    elif v >= m:
        frac = 1.0
    else:
        ratio = v / m
        frac = max(0.0, min(1.0, ratio)) if math.isfinite(ratio) else 0.0

    subcols = max(0, min(w * 2, int(round(frac * w * 2))))
    full = subcols // 2
    half = subcols % 2
    empty = w - full - half

    bar = Text(no_wrap=True, overflow="crop")
    if full or half:
        bar.append(("⣿" * full) + ("⡇" if half else ""), style=fg)
    if empty:
        bar.append("⣀" * empty, style=bg)
    return bar


def _segment_color_key(seg: MemorySegmentReport) -> str:
    """Pick a semantic palette key for a declared MEMORY_SEGMENT."""
    raw_usage = getattr(seg, "usage", "")
    raw_kind = getattr(seg, "kind", "")
    usage = raw_usage.strip().upper() if isinstance(raw_usage, str) else ""
    kind = raw_kind.strip().upper() if isinstance(raw_kind, str) else ""
    if "CODE" in usage:
        return "ready"
    if "VAR" in usage or kind in {"RAM", "REGISTER"}:
        return "source"
    if "DATA" in usage or "CALIB" in usage or kind in {"FLASH", "ROM", "EEPROM"}:
        return "accent"
    return "accent"


def _build_atlas_zones(report: A2LReport) -> list[_AtlasZone]:
    """Build sorted declared + unmapped atlas zones with O(S + U log S) scoped overlap counts."""
    segments: list[MemorySegmentReport] = [
        seg for seg in _safe_seq(getattr(report, "segments", None)) if seg is not None
    ]
    unmapped_ranges = _safe_seq(getattr(report, "unmapped_ranges", None))
    symbols: list[SymbolReport] = [
        sym for sym in _safe_seq(getattr(report, "symbols", None)) if sym is not None
    ]

    all_unmapped_overlap_addrs: list[int] = []
    scoped_unmapped_overlap_addrs: dict[tuple[str, int], list[int]] = defaultdict(list)

    for sym in symbols:
        raw_seg = getattr(sym, "segment_name", "")
        seg_norm = _clean_single_line(raw_seg).strip() if raw_seg is not None else ""
        if seg_norm not in ("", "(unmapped)"):
            continue
        raw_addr = getattr(sym, "address", None)
        if isinstance(raw_addr, bool) or not isinstance(raw_addr, int):
            continue
        if _safe_nonneg_int(getattr(sym, "overlap_count", 0)) <= 0:
            continue
        addr_i = int(raw_addr)
        all_unmapped_overlap_addrs.append(addr_i)
        scope_key = (
            _clean_single_line(getattr(sym, "module_name", "")).strip(),
            _safe_nonneg_int(getattr(sym, "address_extension", 0)),
        )
        scoped_unmapped_overlap_addrs[scope_key].append(addr_i)

    all_unmapped_overlap_addrs.sort()
    for scope_addrs in scoped_unmapped_overlap_addrs.values():
        scope_addrs.sort()

    zones: list[_AtlasZone] = []

    for seg in segments:
        raw_base = getattr(seg, "base", None)
        if isinstance(raw_base, bool) or not isinstance(raw_base, int):
            continue
        base = int(raw_base)
        raw_size = _safe_nonneg_int(getattr(seg, "size", 0))
        raw_end = getattr(seg, "end", None)
        if not isinstance(raw_end, bool) and isinstance(raw_end, int) and raw_end >= base:
            end = int(raw_end)
        else:
            end = base + raw_size
        occ_val = _safe_finite_float(getattr(seg, "occupancy_pct", 0.0))
        occ = max(0.0, min(100.0, occ_val)) if occ_val is not None else 0.0
        ov = _safe_nonneg_int(getattr(seg, "overlap_count", 0))
        label = _clean_single_line(getattr(seg, "name", "")).strip() or "SEG"
        zones.append(
            _AtlasZone(
                label=label,
                base=base,
                end=end,
                occupancy_pct=occ,
                overlap_count=ov,
                unmapped=False,
                color_key=_segment_color_key(seg),
            )
        )

    for entry in unmapped_ranges:
        if not isinstance(entry, Mapping):
            continue
        try:
            raw_start = entry.get("start")
            raw_end = entry.get("end")
            raw_count = entry.get("count")
            has_scope_meta = ("module_name" in entry) or ("address_extension" in entry)
            raw_mod = entry.get("module_name", "") if has_scope_meta else ""
            raw_ext = entry.get("address_extension", 0) if has_scope_meta else 0
        except Exception:
            continue
        if isinstance(raw_start, bool) or not isinstance(raw_start, int):
            continue
        u_start = int(raw_start)
        if not isinstance(raw_end, bool) and isinstance(raw_end, int) and raw_end >= u_start:
            u_end = int(raw_end)
        else:
            u_end = u_start
        u_count = _safe_nonneg_int(raw_count)

        if has_scope_meta:
            entry_scope = (
                _clean_single_line(raw_mod).strip(),
                _safe_nonneg_int(raw_ext),
            )
            addrs = scoped_unmapped_overlap_addrs.get(entry_scope, ())
        else:
            addrs = all_unmapped_overlap_addrs

        lo = bisect.bisect_left(addrs, u_start)
        hi = bisect.bisect_left(addrs, max(u_start + 1, u_end))
        u_overlaps = hi - lo

        occ = min(100.0, max(25.0, float(u_count) * 15.0)) if u_count > 0 else 0.0
        label = f"?0x{u_start:X}" if u_start >= 0 else f"?{u_start}"
        zones.append(
            _AtlasZone(
                label=label,
                base=u_start,
                end=u_end,
                occupancy_pct=occ,
                overlap_count=u_overlaps,
                unmapped=True,
                color_key="warn",
            )
        )

    zones.sort(key=lambda z: (z.base, 1 if z.unmapped else 0, z.end, z.label))
    return zones


def _append_merged_cells(line: Text, cells: list[tuple[str, str]]) -> None:
    """Append consecutive same-style characters as single runs to bound Rich segments."""
    if not cells:
        return
    run_chars: list[str] = [cells[0][0]]
    run_style = cells[0][1]
    for ch, st in cells[1:]:
        if st == run_style:
            run_chars.append(ch)
        else:
            line.append("".join(run_chars), style=run_style)
            run_chars = [ch]
            run_style = st
    line.append("".join(run_chars), style=run_style)


def render_braille_atlas(
    report: A2LReport,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    active_address: int | None = None,
    compact: bool = False,
) -> list[Text]:
    """Render a 3-row Braille Spatial Memory Atlas bounded strictly within ``width``."""
    p = resolve_palette(pal)
    w = _clamp_int(width, MIN_DOSSIER_WIDTH, MAX_RENDER_WIDTH, 48)
    zones = _build_atlas_zones(report)

    if not zones:
        return [
            Text(
                clip_text("No declared memory segments or addresses.", w),
                style=p["dim"],
                no_wrap=True,
                overflow="crop",
            )
        ]

    show_prefix = (not compact) and (w >= 60)
    prefix_w = _ATLAS_PREFIX_LEN if show_prefix else 0
    usable = w - prefix_w

    max_visible = min(MAX_ATLAS_ZONES, max(1, (usable + 1) // 4))

    active_addr: int | None = (
        int(active_address)
        if (not isinstance(active_address, bool) and isinstance(active_address, int))
        else None
    )
    active_idx: int | None = None
    if active_addr is not None:
        for idx, z in enumerate(zones):
            if z.base <= active_addr < max(z.base + 1, z.end):
                active_idx = idx
                break

    n = len(zones)
    if n <= max_visible:
        visible = zones
        hidden = 0
        ov_tag = ""
        ov_w = 0
        zones_budget = usable
    else:
        k = max_visible
        for _ in range(3):
            k = max(1, min(k, n - 1, MAX_ATLAS_ZONES))
            hidden = n - k
            ov_tag = f"+{hidden}"
            ov_w = max(4, cell_len(ov_tag))
            if 1 + ov_w >= usable:
                ov_w = max(1, usable - 2)
                ov_tag = clip_text(ov_tag, ov_w)
                ov_w = max(1, cell_len(ov_tag))
            rem = usable - 1 - ov_w
            k_fit = min(MAX_ATLAS_ZONES, max(1, (rem + 1) // 4))
            k_next = min(k, k_fit)
            if k_next == k:
                break
            k = k_next

        hidden = n - k
        ov_tag = f"+{hidden}"
        ov_w = max(4, cell_len(ov_tag))
        if 1 + ov_w >= usable:
            ov_w = max(1, usable - 2)
            ov_tag = clip_text(ov_tag, ov_w)
            ov_w = max(1, cell_len(ov_tag))
        zones_budget = usable - 1 - ov_w

        if active_idx is None:
            start_idx = 0
        else:
            start_idx = max(0, min(n - k, active_idx - (k // 2)))
        visible = zones[start_idx : start_idx + k]

    m = len(visible)
    seps = m - 1
    inner_total = max(m, zones_budget - seps)
    base_w, extra = divmod(inner_total, m)
    zone_widths = [base_w + (1 if i < extra else 0) for i in range(m)]

    r1 = Text(no_wrap=True, overflow="crop")
    r2 = Text(no_wrap=True, overflow="crop")
    r3 = Text(no_wrap=True, overflow="crop")

    if show_prefix:
        r1.append(_ATLAS_PREFIX_ROWS[0], style=p["dim"])
        r2.append(_ATLAS_PREFIX_ROWS[1], style=p["dim"])
        r3.append(_ATLAS_PREFIX_ROWS[2], style=p["dim"])

    cursor_style = f"bold {p['accent']}"
    alert_style = p["alert"]
    warn_style = p["warn"]
    dim_style = p["dim"]
    track_style = p["track"]

    r3_cells: list[tuple[str, str]] = []

    for i, (z, zw) in enumerate(zip(visible, zone_widths)):
        if i > 0:
            r1.append("│", style=track_style)
            r2.append("│", style=track_style)
            r3_cells.append(("│", track_style))

        has_cursor = (
            active_addr is not None and z.base <= active_addr < max(z.base + 1, z.end)
        )
        has_overlap = z.overlap_count > 0
        has_unmapped = z.unmapped

        # Row 1: zone label padded to exact zw cells
        lbl_style = f"bold {p['ink']}" if has_cursor else (warn_style if has_unmapped else p["ink"])
        r1.append(_pad_cell(z.label, zw), style=lbl_style)

        # Row 2: Braille occupancy bar of exact zw cells
        bar = render_braille_bar(z.occupancy_pct, 100.0, zw, p[z.color_key], track_style)
        r2.append_text(bar)

        # Row 3: prioritized markers (◆ > ▲ > ?) inside exact zw cells
        zone_cells: list[tuple[str, str]] = [(" ", dim_style)] * zw
        used_pos: set[int] = set()
        if has_cursor:
            if zw == 1:
                pos = 0
            else:
                span = max(1, z.end - z.base)
                pos = min(zw - 1, max(0, ((active_addr - z.base) * zw) // span))
            zone_cells[pos] = ("◆", cursor_style)
            used_pos.add(pos)

        secondary: list[tuple[str, str]] = []
        if has_overlap:
            secondary.append(("▲", alert_style))
        if has_unmapped:
            secondary.append(("?", warn_style))

        for marker_ch, marker_st in secondary:
            for slot in range(zw):
                if slot not in used_pos:
                    zone_cells[slot] = (marker_ch, marker_st)
                    used_pos.add(slot)
                    break

        r3_cells.extend(zone_cells)

    if hidden > 0:
        r1.append("│", style=track_style)
        r1.append(_pad_cell(ov_tag, ov_w), style=dim_style)
        r2.append("│", style=track_style)
        r2.append("·" * ov_w, style=track_style)
        r3_cells.append(("│", track_style))
        r3_cells.extend([(" ", dim_style)] * ov_w)

    _append_merged_cells(r3, r3_cells)
    return [r1, r2, r3]
