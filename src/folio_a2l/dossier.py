"""Lexical A2L path matching and compact Option-B Dossier preview rendering.

Zero imports of host or sibling packages or ``textual``; uses only Python stdlib
and ``rich.text`` / ``rich.cells`` plus ``folio_a2l`` core and render helpers.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import math
import os
from pathlib import Path, PurePath
import re
from types import SimpleNamespace

from rich.cells import cell_len
from rich.text import Text

from .audit import analyze_a2l
from .export_text import summarize_audit_metrics
from .model import A2LReport, DEFAULT_MAX_A2L_BYTES, SymbolReport, sanitize_text
from .render import (
    clip_text,
    format_addr,
    kind_color,
    panel_rule,
    render_braille_atlas,
    resolve_palette,
)

try:
    from .render import MAX_RENDER_WIDTH
except ImportError:  # pragma: no cover - pinned constant fallback
    MAX_RENDER_WIDTH = 512

__all__ = [
    "MAX_DOSSIER_LINES",
    "MIN_DOSSIER_WIDTH",
    "SUPPORTED_A2L_EXTENSIONS",
    "coerce_supported_a2l_path",
    "is_supported_a2l_path",
    "render_dossier_for_path",
]

SUPPORTED_A2L_EXTENSIONS: tuple[str, ...] = (".a2l",)
MAX_DOSSIER_LINES: int = 36
MIN_DOSSIER_WIDTH: int = 20

_DEFAULT_DOSSIER_WIDTH: int = 48
_WIDE_CHIPS_MIN_WIDTH: int = 34
_TOP_CURVES_LIMIT: int = 5
_MAX_ERROR_DETAIL_LINES: int = 3

_CURVE_MAP_KINDS: frozenset[str] = frozenset(
    {"CURVE", "MAP", "CUBOID", "CUBE_4", "CUBE_5"}
)
_PREFERRED_CURVE_KINDS: frozenset[str] = frozenset({"CURVE", "MAP"})

_KIND_DISPLAY_TAGS: dict[str, str] = {
    "CHARACTERISTIC": "CHAR",
    "MEASUREMENT": "MEAS",
    "AXIS_PTS": "AXIS",
    "CURVE": "CURVE",
    "MAP": "MAP",
    "CUBOID": "CUBOID",
    "CUBE_4": "CUBE_4",
    "CUBE_5": "CUBE_5",
    "VALUE": "VALUE",
    "VAL_BLK": "VALBLK",
    "ASCII": "ASCII",
}

# Reject embedded NUL/C0/C1/DEL (0x00..0x1f, 0x7f..0x9f) and Unicode
# line/paragraph/bidi override/isolate characters.
_FORBIDDEN_PATH_CHARS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)
_LINE_SEP_RE = re.compile(r"[\r\n\u2028\u2029]+")
_RAW_PATHS_DESC = getattr(PurePath, "_raw_paths", None)


def _has_trailing_raw_separator(path: Path) -> bool:
    """Detect trailing directory separators stripped by stdlib ``PurePath``."""
    if _RAW_PATHS_DESC is None or type(path).__fspath__ is not PurePath.__fspath__:
        return False
    try:
        raw_parts = _RAW_PATHS_DESC.__get__(path)
    except AttributeError:
        return False
    if type(raw_parts) is not list:
        return False
    for part in reversed(raw_parts):
        if type(part) is str and part:
            if part in (".", "..") or part.endswith(("/", "\\", "/.", "\\.")):
                return True
            return False
    return False


def coerce_supported_a2l_path(path: object) -> Path | None:
    """Validate and coerce ``path`` into a fresh canonical ``Path`` with zero FS I/O.

    Enforces:
    1. Strict C-level ``issubclass(type(path), Path)`` check (immune to forged
       ``@property def __class__``).
    2. At most one ``os.fspath(path)`` invocation (immune to stateful subclasses
       toggling paths between check and load).
    3. Exact built-in non-empty ``str`` without NUL, C0/C1/DEL, Unicode
       line/paragraph/bidi characters, or trailing path separators.
    4. Case-insensitive ``.a2l`` extension with a non-empty stem.
    """
    if not issubclass(type(path), Path):
        return None

    try:
        raw = os.fspath(path)
    except Exception:
        return None

    if type(raw) is not str or not raw:
        return None

    if _FORBIDDEN_PATH_CHARS_RE.search(raw):
        return None

    if raw.endswith(("/", "\\", "/.", "\\.")):
        return None

    if _has_trailing_raw_separator(path):
        return None

    try:
        canon = Path(raw)
    except Exception:
        return None

    if canon.suffix.lower() not in SUPPORTED_A2L_EXTENSIONS:
        return None

    return canon


def is_supported_a2l_path(path: object) -> bool:
    """Return strict ``bool`` indicating whether ``path`` is a supported ``.a2l`` Path."""
    return coerce_supported_a2l_path(path) is not None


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


def _map_nonneg_int(mapping: Mapping[object, object], key: str) -> int:
    """Safely read a non-negative integer value from a mapping without raising."""
    try:
        return _safe_nonneg_int(mapping.get(key, 0))
    except Exception:
        return 0


def _pick_width_fit_runs(
    candidates: list[list[tuple[str, str]]],
    width: int,
) -> list[tuple[str, str]]:
    """Choose the longest styled run sequence whose plain cell length fits within ``width``."""
    for cand in candidates:
        plain = "".join(_clean_line(piece) for piece, _ in cand)
        if cell_len(plain) <= width:
            return cand
    return candidates[-1]


def _clamp_dossier_width(width: object) -> int:
    if isinstance(width, bool) or not isinstance(width, int):
        return _DEFAULT_DOSSIER_WIDTH
    return max(MIN_DOSSIER_WIDTH, min(MAX_RENDER_WIDTH, width))


def _clean_line(raw: object) -> str:
    """Sanitize arbitrary text into a single line free of ANSI, controls, bidi, and LS/PS."""
    if raw is None:
        text = ""
    elif type(raw) is str:
        text = raw
    else:
        text = str(raw)
    text = _LINE_SEP_RE.sub(" ", text)
    text = sanitize_text(text, multiline=False)
    return text.replace("\u2028", "").replace("\u2029", "")


def _blank_line() -> Text:
    return Text("", no_wrap=True, overflow="crop")


def _build_clipped_line(runs: list[tuple[str, str]], width: int) -> Text:
    """Build a single non-wrapping styled ``Text`` line bounded strictly to ``width`` cells."""
    cleaned: list[tuple[str, str]] = []
    for raw_text, style in runs:
        piece = _clean_line(raw_text)
        if piece:
            cleaned.append((piece, style))

    line = Text(no_wrap=True, overflow="crop")
    if width <= 0 or not cleaned:
        return line

    full_plain = "".join(piece for piece, _ in cleaned)
    if cell_len(full_plain) <= width:
        for piece, style in cleaned:
            line.append(piece, style=style)
        return line

    budget = max(0, width - 1)
    used = 0
    last_style = cleaned[0][1]

    for piece, style in cleaned:
        last_style = style
        piece_w = cell_len(piece)
        if used + piece_w <= budget:
            line.append(piece, style=style)
            used += piece_w
            continue

        partial_chars: list[str] = []
        for ch in piece:
            ch_w = cell_len(ch)
            if used + ch_w > budget:
                break
            partial_chars.append(ch)
            used += ch_w
        if partial_chars:
            line.append("".join(partial_chars), style=style)
        break

    if width >= 1 and used + 1 <= width:
        line.append("…", style=last_style)

    return line


def _ensure_line_bounds(line: Text, width: int, fallback_style: str) -> Text:
    """Ensure a ``Text`` renderable is single-line, non-wrapping, and ``<= width`` cells."""
    plain = line.plain
    if (
        cell_len(plain) <= width
        and "\n" not in plain
        and "\r" not in plain
        and "\u2028" not in plain
        and "\u2029" not in plain
    ):
        line.no_wrap = True
        line.overflow = "crop"
        return line
    return Text(
        clip_text(_clean_line(plain), width),
        style=fallback_style,
        no_wrap=True,
        overflow="crop",
    )


def _wrap_error_lines(
    message: str,
    width: int,
    style: str,
    *,
    max_lines: int = _MAX_ERROR_DETAIL_LINES,
) -> list[Text]:
    """Wrap sanitized single-line error text into at most ``max_lines`` bounded lines."""
    clean = " ".join(_clean_line(message).split())
    if not clean or width <= 0 or max_lines <= 0:
        return []

    out: list[Text] = []
    remaining = clean

    for line_idx in range(max_lines):
        if not remaining:
            break
        if line_idx == max_lines - 1 or cell_len(remaining) <= width:
            out.append(
                Text(
                    clip_text(remaining, width),
                    style=style,
                    no_wrap=True,
                    overflow="crop",
                )
            )
            break

        # Find longest prefix that fits within ``width`` cells in O(L) time.
        fit_end = 0
        used = 0
        for idx, ch in enumerate(remaining):
            ch_w = cell_len(ch)
            if used + ch_w > width:
                break
            used += ch_w
            fit_end = idx + 1

        if fit_end <= 0:
            out.append(
                Text(
                    clip_text(remaining, width),
                    style=style,
                    no_wrap=True,
                    overflow="crop",
                )
            )
            break

        # Prefer splitting on whitespace if there is a space in the latter half.
        split_at = remaining.rfind(" ", 0, fit_end)
        if split_at >= max(1, fit_end // 2):
            chunk = remaining[:split_at].rstrip()
            remaining = remaining[split_at + 1 :].lstrip()
        else:
            chunk = remaining[:fit_end]
            remaining = remaining[fit_end:].lstrip()

        out.append(
            Text(
                clip_text(chunk, width),
                style=style,
                no_wrap=True,
                overflow="crop",
            )
        )

    return out


def _join_dossier_lines(lines: list[Text]) -> Text:
    capped = lines[:MAX_DOSSIER_LINES]
    joined = Text("\n", no_wrap=True, overflow="crop").join(capped)
    joined.no_wrap = True
    joined.overflow = "crop"
    return joined


def _render_error_notice(
    canon: Path,
    exc: BaseException,
    width: int,
    pal: dict[str, str],
) -> Text:
    """Render a compact, sanitized, bounded Rich error notice without raising."""
    filename = _clean_line(canon.name or str(canon)) or "(unnamed.a2l)"
    badge = " A2L "
    name_budget = max(0, width - cell_len(badge) - 1)
    header = _build_clipped_line(
        [
            (badge, f"bold {pal['ground']} on {pal['alert']}"),
            (" ", pal["dim"]),
            (clip_text(filename, name_budget), f"bold {pal['ink']}"),
        ],
        width,
    )

    detail = _clean_line(str(exc)).strip()
    if not detail:
        detail = _clean_line(type(exc).__name__) or "Unable to read A2L file"

    lines: list[Text] = [
        header,
        _ensure_line_bounds(panel_rule("A2L ERROR", width, pal), width, pal["dim"]),
    ]
    lines.extend(_wrap_error_lines(detail, width, pal["alert"]))
    lines.append(
        Text(
            clip_text("Check file path, permissions, or size limit.", width),
            style=pal["dim"],
            no_wrap=True,
            overflow="crop",
        )
    )
    return _join_dossier_lines(lines)


def _format_subtitle(report: A2LReport, width: int, pal: dict[str, str]) -> Text:
    ver = _clean_line(report.asap2_version).strip()
    parts: list[str] = [f"ASAP2 {ver}" if ver else "ASAP2"]

    project = _clean_line(report.project_name or report.module_name).strip()
    if project:
        parts.append(project)

    byte_order = ""
    mod_common = getattr(report, "mod_common", None)
    if isinstance(mod_common, Mapping):
        for key in ("BYTE_ORDER", "byte_order"):
            try:
                raw_bo = mod_common.get(key)
            except Exception:
                raw_bo = None
            if raw_bo is not None:
                byte_order = _clean_line(raw_bo).strip()
                break
    if byte_order:
        parts.append(byte_order)

    raw_ms = report.parse_ms
    if (
        isinstance(raw_ms, (int, float))
        and not isinstance(raw_ms, bool)
        and math.isfinite(raw_ms)
        and raw_ms >= 0.0
    ):
        ms_val = float(raw_ms)
    else:
        ms_val = 0.0
    parts.append(f"{ms_val:.1f}ms")

    return Text(
        clip_text(" · ".join(parts), width),
        style=pal["dim"],
        no_wrap=True,
        overflow="crop",
    )


def _render_telemetry_lines(
    report: A2LReport,
    width: int,
    pal: dict[str, str],
) -> list[Text]:
    symbols = [s for s in _safe_seq(getattr(report, "symbols", None)) if s is not None]
    compu_methods = [
        cm for cm in _safe_seq(getattr(report, "compu_methods", None)) if cm is not None
    ]
    record_layouts = [
        rl for rl in _safe_seq(getattr(report, "record_layouts", None)) if rl is not None
    ]
    raw_sec = getattr(report, "section_counts", None)
    sec_counts = raw_sec if isinstance(raw_sec, Mapping) else {}

    char_count = (
        sum(
            1
            for s in symbols
            if _clean_line(getattr(s, "section", "")).strip().upper() == "CHARACTERISTIC"
        )
        or _map_nonneg_int(sec_counts, "CHARACTERISTIC")
    )
    meas_count = (
        sum(
            1
            for s in symbols
            if _clean_line(getattr(s, "section", "")).strip().upper() == "MEASUREMENT"
        )
        or _map_nonneg_int(sec_counts, "MEASUREMENT")
    )
    axis_count = (
        sum(
            1
            for s in symbols
            if _clean_line(getattr(s, "section", "")).strip().upper() == "AXIS_PTS"
        )
        or _map_nonneg_int(sec_counts, "AXIS_PTS")
    )
    cm_count = len(compu_methods)
    rl_count = len(record_layouts)

    try:
        metrics = summarize_audit_metrics(report)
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
        metrics = summarize_audit_metrics(proxy)  # type: ignore[arg-type]
    ovl_count = _safe_nonneg_int(metrics.get("total_overlap_pairs", 0))
    actionable_syms = _safe_nonneg_int(metrics.get("actionable_overlap_symbols", 0))
    if ovl_count == 0 and actionable_syms > 0:
        ovl_count = actionable_syms
    alias_count = _safe_nonneg_int(metrics.get("total_alias_pairs", 0))
    unm_count = _safe_nonneg_int(metrics.get("unmapped_count", 0))
    orphan_count = _safe_nonneg_int(metrics.get("orphan_count", 0))

    if width >= _WIDE_CHIPS_MIN_WIDTH:
        inv_runs: list[tuple[str, str]] = [
            ("CHAR ", pal["dim"]),
            (str(char_count), f"bold {pal['accent']}"),
            (" · ", pal["dim"]),
            ("MEAS ", pal["dim"]),
            (str(meas_count), f"bold {pal['source']}"),
            (" · ", pal["dim"]),
            ("AXIS ", pal["dim"]),
            (str(axis_count), f"bold {pal['warn']}"),
            (" · ", pal["dim"]),
            ("CM/RL ", pal["dim"]),
            (f"{cm_count}/{rl_count}", pal["ink"]),
        ]
    elif width >= 24:
        inv_runs = [
            ("C:", pal["dim"]),
            (str(char_count), f"bold {pal['accent']}"),
            (" ", pal["dim"]),
            ("M:", pal["dim"]),
            (str(meas_count), f"bold {pal['source']}"),
            (" ", pal["dim"]),
            ("A:", pal["dim"]),
            (str(axis_count), f"bold {pal['warn']}"),
            (" ", pal["dim"]),
            ("CM/RL ", pal["dim"]),
            (f"{cm_count}/{rl_count}", pal["ink"]),
        ]
    else:
        inv_runs = [
            ("C:", pal["dim"]),
            (str(char_count), f"bold {pal['accent']}"),
            (" ", pal["dim"]),
            ("M:", pal["dim"]),
            (str(meas_count), f"bold {pal['source']}"),
            (" ", pal["dim"]),
            ("A:", pal["dim"]),
            (str(axis_count), f"bold {pal['warn']}"),
            (" ", pal["dim"]),
            (f"{cm_count}/{rl_count}", pal["ink"]),
        ]

    ovl_style = f"bold {pal['alert']}" if ovl_count > 0 else pal["dim"]
    alias_style = pal["dim"]
    unm_style = f"bold {pal['warn']}" if unm_count > 0 else pal["dim"]
    orph_style = pal["warn"] if orphan_count > 0 else pal["dim"]

    if alias_count == 0:
        candidates: list[list[tuple[str, str]]] = [
            [
                (f"▲ {ovl_count} overlaps", ovl_style),
                (" · ", pal["dim"]),
                (f"? {unm_count} unmapped", unm_style),
                (" · ", pal["dim"]),
                (f"○ {orphan_count} orphan", orph_style),
            ],
            [
                (f"▲ {ovl_count} ovl", ovl_style),
                (" · ", pal["dim"]),
                (f"? {unm_count} unm", unm_style),
                (" · ", pal["dim"]),
                (f"○ {orphan_count} orph", orph_style),
            ],
            [
                (f"▲{ovl_count} ovl", ovl_style),
                (" ", pal["dim"]),
                (f"?{unm_count} unm", unm_style),
                (" ", pal["dim"]),
                (f"○{orphan_count}", orph_style),
            ],
        ]
    else:
        candidates = [
            [
                (f"▲ {ovl_count} ovl", ovl_style),
                (" · ", pal["dim"]),
                (f"≈ {alias_count} alias", alias_style),
                (" · ", pal["dim"]),
                (f"? {unm_count} unm", unm_style),
                (" · ", pal["dim"]),
                (f"○ {orphan_count} orph", orph_style),
            ],
            [
                (f"▲{ovl_count} ovl", ovl_style),
                (" · ", pal["dim"]),
                (f"≈{alias_count} alias", alias_style),
                (" · ", pal["dim"]),
                (f"?{unm_count} unm", unm_style),
                (" · ", pal["dim"]),
                (f"○{orphan_count}", orph_style),
            ],
            [
                (f"▲{ovl_count} ovl", ovl_style),
                (" ", pal["dim"]),
                (f"≈{alias_count} al", alias_style),
                (" ", pal["dim"]),
                (f"?{unm_count} u", unm_style),
                (" ", pal["dim"]),
                (f"○{orphan_count}", orph_style),
            ],
            [
                (f"▲{ovl_count}", ovl_style),
                (" ", pal["dim"]),
                (f"≈{alias_count}", alias_style),
                (" ", pal["dim"]),
                (f"?{unm_count}", unm_style),
                (" ", pal["dim"]),
                (f"○{orphan_count}", orph_style),
            ],
        ]

    audit_runs = _pick_width_fit_runs(candidates, width)

    return [
        _build_clipped_line(inv_runs, width),
        _build_clipped_line(audit_runs, width),
    ]


def _select_top_curves_maps(report: A2LReport) -> list[SymbolReport]:
    """Select up to 5 CURVE/MAP/CUBOID/CUBE_4/CUBE_5 symbols, preferring CURVE/MAP."""
    symbols = [s for s in _safe_seq(getattr(report, "symbols", None)) if s is not None]
    curves_maps = [s for s in symbols if getattr(s, "kind", "") in _CURVE_MAP_KINDS]
    if curves_maps:
        ordered = sorted(
            curves_maps,
            key=lambda s: (0 if getattr(s, "kind", "") in _PREFERRED_CURVE_KINDS else 1),
        )
        return ordered[:_TOP_CURVES_LIMIT]
    return list(symbols[:_TOP_CURVES_LIMIT])


def _format_symbol_line(
    sym: SymbolReport,
    width: int,
    pal: dict[str, str],
) -> Text:
    raw_kind = _clean_line(getattr(sym, "kind", "") or getattr(sym, "section", "") or "SYM").strip()
    tag_source = _KIND_DISPLAY_TAGS.get(raw_kind.upper(), raw_kind or "SYM")
    kind_col_w = 6
    kind_tag = clip_text(tag_source, kind_col_w)
    kind_pad = " " * max(0, kind_col_w - cell_len(kind_tag))
    k_style = f"bold {kind_color(getattr(sym, 'kind', ''), pal)}"

    sym_name = _clean_line(getattr(sym, "name", "")) or "(unnamed)"

    if width >= 30:
        addr_str = _clean_line(format_addr(getattr(sym, "address", None)))
        addr_w = cell_len(addr_str)
        name_budget = width - kind_col_w - 1 - 1 - addr_w
        if name_budget >= 4:
            clipped_name = clip_text(sym_name, name_budget)
            name_pad = " " * max(0, name_budget - cell_len(clipped_name))
            ovl_n = _safe_nonneg_int(getattr(sym, "overlap_count", 0))
            if ovl_n > 0:
                ovl_sev = _clean_line(getattr(sym, "overlap_severity", "")).strip().upper()
                addr_style = pal["warn"] if ovl_sev == "WARNING" else pal["alert"]
            else:
                addr_style = pal["dim"]
            return _build_clipped_line(
                [
                    (kind_tag + kind_pad, k_style),
                    (" ", pal["dim"]),
                    (clipped_name + name_pad, pal["ink"]),
                    (" ", pal["dim"]),
                    (addr_str, addr_style),
                ],
                width,
            )

    name_budget = max(0, width - kind_col_w - 1)
    clipped_name = clip_text(sym_name, name_budget)
    return _build_clipped_line(
        [
            (kind_tag + kind_pad, k_style),
            (" ", pal["dim"]),
            (clipped_name, pal["ink"]),
        ],
        width,
    )


def _render_action_chips(width: int, pal: dict[str, str]) -> list[Text]:
    chip_inspect = " I Inspect A2L "
    chip_export = " E Export HTML/MD "
    inspect_style = f"bold {pal['ground']} on {pal['accent']}"
    export_style = f"bold {pal['ground']} on {pal['source']}"

    if (
        width >= _WIDE_CHIPS_MIN_WIDTH
        and cell_len(chip_inspect) + 1 + cell_len(chip_export) <= width
    ):
        return [
            _build_clipped_line(
                [
                    (chip_inspect, inspect_style),
                    (" ", pal["dim"]),
                    (chip_export, export_style),
                ],
                width,
            )
        ]

    return [
        Text(
            clip_text(chip_inspect, width),
            style=inspect_style,
            no_wrap=True,
            overflow="crop",
        ),
        Text(
            clip_text(chip_export, width),
            style=export_style,
            no_wrap=True,
            overflow="crop",
        ),
    ]


def render_dossier_for_path(
    path: object,
    width: int,
    pal: Mapping[str, str] | None,
    *,
    max_bytes: int = DEFAULT_MAX_A2L_BYTES,
) -> Text | None:
    """Render the compact Option-B Dossier preview for a local ``.a2l`` file.

    Returns ``None`` for unsupported or malformed paths (after a single
    ``os.fspath`` fetch), or a single non-wrapping Rich ``Text`` renderable
    bounded to ``<= MAX_DOSSIER_LINES`` lines and ``<= clamped_width`` cells
    per line. Never mutates ``pal`` and never propagates ``OSError`` or
    ``ValueError`` from analysis.
    """
    canon = coerce_supported_a2l_path(path)
    if canon is None:
        return None

    w = _clamp_dossier_width(width)
    p = resolve_palette(pal)

    try:
        report = analyze_a2l(canon, max_bytes=max_bytes)
    except (OSError, ValueError) as exc:
        return _render_error_notice(canon, exc, w, p)

    # 1. Header line: badge + clipped filename
    badge = " A2L "
    filename = _clean_line(report.filename or canon.name) or "(unnamed.a2l)"
    name_budget = max(0, w - cell_len(badge) - 1)
    header_line = _build_clipped_line(
        [
            (badge, f"bold {p['ground']} on {p['accent']}"),
            (" ", p["dim"]),
            (clip_text(filename, name_budget), f"bold {p['ink']}"),
        ],
        w,
    )

    # 2. Subtitle line
    subtitle_line = _format_subtitle(report, w, p)

    lines: list[Text] = [
        header_line,
        subtitle_line,
        _blank_line(),
        _ensure_line_bounds(
            panel_rule("SPATIAL MEMORY ATLAS", w, p), w, p["dim"]
        ),
    ]

    # 4. Compact Braille Spatial Memory Atlas
    atlas_lines = render_braille_atlas(report, w, p, compact=True)
    for atlas_line in atlas_lines:
        lines.append(_ensure_line_bounds(atlas_line, w, p["dim"]))

    # 5-6. Live Telemetry & Audit
    lines.append(_blank_line())
    lines.append(
        _ensure_line_bounds(
            panel_rule("LIVE TELEMETRY & AUDIT", w, p), w, p["dim"]
        )
    )
    lines.extend(_render_telemetry_lines(report, w, p))

    # 7-8. Top Curves / Maps
    lines.append(_blank_line())
    lines.append(
        _ensure_line_bounds(panel_rule("TOP CURVES / MAPS", w, p), w, p["dim"])
    )
    top_syms = _select_top_curves_maps(report)
    if top_syms:
        for sym in top_syms:
            lines.append(_format_symbol_line(sym, w, p))
    else:
        lines.append(
            Text(
                clip_text("No curves or maps declared.", w),
                style=p["dim"],
                no_wrap=True,
                overflow="crop",
            )
        )

    # 9-10. Responsive Action Chips
    lines.append(_blank_line())
    lines.extend(_render_action_chips(w, p))

    return _join_dossier_lines(lines)
