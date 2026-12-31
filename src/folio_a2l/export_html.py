"""Standalone offline zero-CDN interactive HTML report renderer and exporter for folio-a2l."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
import html
import json
import math
from pathlib import Path
from typing import Any

from .export_text import (
    atomic_write_text,
    summarize_audit_metrics,
    validate_output_path,
)
from .model import A2LReport, sanitize_text
from .rule_catalog import (
    CRITICALITY_META,
    CRITICALITY_ORDER,
    RULE_BY_ID,
    RULE_CATALOG,
    build_rule_coverage,
    resolve_rule,
    rule_catalog_dicts,
)

__all__ = (
    "build_memory_svg",
    "render_html_report",
    "export_html_report",
)

_SVG_WIDTH: float = 1040.0
_SVG_HEIGHT: int = 158
_SVG_PAD_X: float = 18.0


def _esc_html_raw(text: str) -> str:
    """HTML-escape ``text`` (all 5 HTML chars plus U+2028/U+2029 line separators)."""
    return (
        html.escape(text, quote=True)
        .replace("\u2028", "&#x2028;")
        .replace("\u2029", "&#x2029;")
    )


def _esc(value: object) -> str:
    """Sanitize and HTML-escape arbitrary A2L text including quotes and line separators."""
    return _esc_html_raw(sanitize_text(value))


def _fmt_num(val: float) -> str:
    """Format an SVG coordinate compactly without unnecessary trailing zeros."""
    rounded = round(val, 2)
    if rounded == int(rounded):
        return str(int(rounded))
    return f"{rounded:.2f}".rstrip("0").rstrip(".")


def _safe_float(value: object, default: float = 0.0) -> float:
    """Return a finite float or ``default``."""
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        try:
            fval = float(value)
        except OverflowError:
            return default
        return fval if math.isfinite(fval) else default
    return default


def _safe_nonneg_int(value: object) -> int:
    """Coerce a non-bool finite integer or float to a non-negative ``int``."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if value > 0 else 0
    if isinstance(value, float):
        if math.isfinite(value) and value > 0.0:
            return int(value)
        return 0
    return 0


def _safe_seq(value: object) -> tuple[Any, ...]:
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


def _compute_zone_boxes(
    weights: list[float],
    *,
    svg_w: float = _SVG_WIDTH,
    pad_x: float = _SVG_PAD_X,
) -> list[tuple[float, float]]:
    """Compute strictly positive ``(x, width)`` boxes fitting within ``[pad_x, svg_w - pad_x]``.

    Adaptively shrinks inter-box gap down to 0 and minimum box width below 112 px
    as zone count grows, with proportional weight distribution and a uniform fallback
    whenever total weight is non-positive or non-finite.
    """
    n = len(weights)
    if n <= 0:
        return []

    inner_w = max(1.0, svg_w - 2.0 * pad_x)
    if n == 1:
        gap = 0.0
    else:
        max_gap_budget = inner_w * 0.25
        ideal_gap = min(10.0, max_gap_budget / (n - 1))
        per_zone_raw = inner_w / n
        if per_zone_raw < 20.0:
            gap = 0.0
        elif per_zone_raw < 40.0:
            gap = min(ideal_gap, 4.0)
        else:
            gap = ideal_gap

    usable_w = max(1.0, inner_w - gap * max(0, n - 1))
    avg_w = usable_w / n
    min_w = 112.0 if avg_w >= 112.0 else avg_w * 0.65

    clean_weights = [
        float(w) if (isinstance(w, (int, float)) and not isinstance(w, bool) and math.isfinite(w) and w > 0.0) else 0.0
        for w in weights
    ]
    total_weight = sum(clean_weights)

    if total_weight > 0.0 and math.isfinite(total_weight):
        extra_w = max(0.0, usable_w - min_w * n)
        raw_widths = [min_w + extra_w * (w / total_weight) for w in clean_weights]
        raw_sum = sum(raw_widths)
        scale = usable_w / raw_sum if raw_sum > 0.0 and math.isfinite(raw_sum) else 1.0
        widths = [w * scale for w in raw_widths]
    else:
        widths = [avg_w for _ in range(n)]

    right_bound = svg_w - pad_x
    boxes: list[tuple[float, float]] = []
    cursor = pad_x
    for idx, width in enumerate(widths):
        x0 = round(cursor, 2)
        raw_end = right_bound if idx == n - 1 else min(right_bound, cursor + width)
        x1 = round(raw_end, 2)
        bw = round(x1 - x0, 2)
        if bw <= 0.0:
            bw = round(max(0.01, min(width, svg_w)), 4)
            x0 = round(min(cursor, svg_w - bw), 4)
        boxes.append((x0, bw))
        cursor = raw_end + gap

    return boxes


def build_memory_svg(report: A2LReport) -> str:
    """Build an inline HTML5 SVG proportional memory segment and unmapped-cluster map.

    Omits ``xmlns`` so emitted HTML contains zero ``http://`` or ``https://`` URLs.
    Guarantees strictly positive ``width > 0`` and ``x + width <= 1040`` for every
    ``<rect>`` element across any number of zones, scopes unmapped overlap badges
    strictly to matching unmapped actionable symbols by ``(module_name, address_extension)``,
    and returns a clean empty-state paragraph when both ``segments`` and
    ``unmapped_ranges`` are empty.
    """
    zones: list[dict[str, Any]] = []
    symbols = _safe_seq(getattr(report, "symbols", None))
    unmapped_ranges = _safe_seq(getattr(report, "unmapped_ranges", None))
    segments = _safe_seq(getattr(report, "segments", None))

    all_unmapped_ovl_addrs: list[int] = []
    unmapped_ovl_by_scope: dict[tuple[str, int], list[int]] = defaultdict(list)

    for sym in symbols:
        if sym is None:
            continue
        raw_seg = getattr(sym, "segment_name", "")
        seg_name = "" if raw_seg is None else (raw_seg if isinstance(raw_seg, str) else str(raw_seg))
        if seg_name not in ("", "(unmapped)"):
            continue
        raw_addr = getattr(sym, "address", None)
        if not isinstance(raw_addr, int) or isinstance(raw_addr, bool):
            continue
        if _safe_nonneg_int(getattr(sym, "overlap_count", 0)) <= 0:
            continue
        all_unmapped_ovl_addrs.append(raw_addr)
        scope_key = (
            sanitize_text(getattr(sym, "module_name", "")),
            _safe_nonneg_int(getattr(sym, "address_extension", 0)),
        )
        unmapped_ovl_by_scope[scope_key].append(raw_addr)

    all_unmapped_ovl_addrs.sort()
    for addr_list in unmapped_ovl_by_scope.values():
        addr_list.sort()

    for ur in unmapped_ranges:
        if not isinstance(ur, Mapping):
            continue
        start = _safe_nonneg_int(ur.get("start", 0))
        raw_end = ur.get("end")
        end = _safe_nonneg_int(raw_end) if raw_end is not None else start
        if end < start:
            end = start
        effective_end = max(end, start + 1)
        count = _safe_nonneg_int(ur.get("count", 0))
        if "module_name" in ur or "address_extension" in ur:
            ur_scope = (
                sanitize_text(ur.get("module_name", "")),
                _safe_nonneg_int(ur.get("address_extension", 0)),
            )
            scope_addrs = unmapped_ovl_by_scope.get(ur_scope, ())
        else:
            scope_addrs = all_unmapped_ovl_addrs
        ovl = bisect_left(scope_addrs, effective_end) - bisect_left(scope_addrs, start)
        zones.append(
            {
                "name": f"UNMAPPED 0x{start:X}",
                "kind": "UNMAPPED",
                "base": start,
                "end": end,
                "size": max(1, end - start),
                "tags": count,
                "occ_pct": 100.0,
                "ovl": ovl,
                "filter_seg": "(unmapped)",
            }
        )

    for seg in segments:
        if seg is None:
            continue
        seg_name_clean = sanitize_text(getattr(seg, "name", ""))
        zones.append(
            {
                "name": seg_name_clean,
                "kind": sanitize_text(getattr(seg, "kind", "")),
                "base": _safe_nonneg_int(getattr(seg, "base", 0)),
                "end": _safe_nonneg_int(getattr(seg, "end", 0)),
                "size": _safe_nonneg_int(getattr(seg, "size", 0)),
                "tags": _safe_nonneg_int(getattr(seg, "tag_count", 0)),
                "occ_pct": _safe_float(getattr(seg, "occupancy_pct", 0.0), 0.0),
                "ovl": _safe_nonneg_int(getattr(seg, "overlap_count", 0)),
                "filter_seg": getattr(seg, "name", ""),
            }
        )

    if not zones:
        return '<p class="muted">No MEMORY_SEGMENT or addressed symbols declared.</p>'

    zones.sort(key=lambda z: (int(z["base"]), str(z["name"])))
    weights = [float(max(0, int(z["tags"])) + 4) for z in zones]
    boxes = _compute_zone_boxes(weights, svg_w=_SVG_WIDTH, pad_x=_SVG_PAD_X)

    parts: list[str] = [
        f'<svg class="mem-svg" viewBox="0 0 {int(_SVG_WIDTH)} {_SVG_HEIGHT}" '
        'role="img" aria-label="A2L Memory Segment Map">',
        "<defs>",
    ]

    for idx, (x, bw) in enumerate(boxes):
        clip_pad = min(4.0, bw * 0.15)
        clip_x = round(x + clip_pad, 2)
        clip_w = round(max(bw - 2.0 * clip_pad, bw * 0.5), 2)
        if clip_w <= 0.0:
            clip_x = x
            clip_w = bw
        elif clip_x + clip_w > _SVG_WIDTH:
            clip_w = round(max(0.01, _SVG_WIDTH - clip_x), 2)
        clip_rx = min(6.0, clip_w * 0.25)
        parts.append(
            f'<clipPath id="seg-clip-{idx}">'
            f'<rect x="{_fmt_num(clip_x)}" y="28" width="{_fmt_num(clip_w)}" '
            f'height="82" rx="{_fmt_num(clip_rx)}" />'
            "</clipPath>"
        )

    parts.append("</defs>")
    parts.append(
        '<text x="18" y="18" class="svg-kicker">'
        "ADDRESS SPACE MAP (CLICK ANY BLOCK TO FILTER SYMBOLS)"
        "</text>"
    )

    total_symbols = max(1, len(symbols))
    last_axis_x = -1e9
    last_idx = len(zones) - 1

    for idx, (zone, (x, bw)) in enumerate(zip(zones, boxes)):
        zkind = str(zone["kind"])
        zname_raw = str(zone["name"])
        fseg = _esc_html_raw(str(zone["filter_seg"]))
        tags = int(zone["tags"])
        ovl = int(zone["ovl"])
        base = int(zone["base"])
        end = int(zone["end"])
        fill_cls = (
            "seg-unmap"
            if zkind == "UNMAPPED"
            else ("seg-flash" if zkind == "FLASH" else "seg-ext")
        )

        title_budget = max(4, int((bw - (58.0 if ovl > 0 and bw >= 70.0 else 18.0)) // 7))
        lbl = (
            zname_raw
            if len(zname_raw) <= title_budget
            else zname_raw[: max(3, title_budget - 1)] + "…"
        )
        meta_raw = f"{zkind} · {tags}t" if bw < 150.0 else f"{zkind} · {tags} syms"
        end_inclusive = max(base, end - 1) if end > base else base
        addr_raw = (
            f"0x{base:08X}..0x{end_inclusive:08X}"
            if bw >= 190.0
            else f"0x{base:08X}"
        )
        tooltip = (
            f"{zname_raw} ({zkind}) 0x{base:08X}..0x{end_inclusive:08X} · "
            f"{tags} symbol(s) · {ovl} overlap(s)"
        )

        box_rx = min(8.0, bw * 0.25)
        parts.append(f'<g class="svg-seg" data-seg="{fseg}" tabindex="0" role="button">')
        parts.append(f"<title>{_esc_html_raw(tooltip)}</title>")
        parts.append(
            f'<rect x="{_fmt_num(x)}" y="28" width="{_fmt_num(bw)}" height="82" '
            f'rx="{_fmt_num(box_rx)}" class="seg-box {fill_cls}" />'
        )
        parts.append(f'<g clip-path="url(#seg-clip-{idx})">')

        if tags > 0:
            occ_pad = min(6.0, bw * 0.15)
            occ_max = round(bw - 2.0 * occ_pad, 2)
            if occ_max > 0.0:
                ratio = min(1.0, max(0.14, (tags / total_symbols) * 2.2))
                occ_w = round(min(occ_max, max(min(8.0, occ_max), occ_max * ratio)), 2)
                occ_x = round(x + occ_pad, 2)
                if occ_w > 0.0 and occ_x + occ_w <= _SVG_WIDTH:
                    occ_rx = min(4.0, occ_w * 0.25)
                    parts.append(
                        f'<rect x="{_fmt_num(occ_x)}" y="86" width="{_fmt_num(occ_w)}" '
                        f'height="18" rx="{_fmt_num(occ_rx)}" class="seg-fill {fill_cls}" />'
                    )

        if ovl > 0:
            if bw >= 54.0:
                pill_w = 42.0
                pill_x = round(x + bw - 48.0, 2)
            else:
                pill_pad = min(4.0, bw * 0.1)
                pill_w = round(min(42.0, max(bw - 2.0 * pill_pad, bw * 0.5)), 2)
                pill_x = round(max(x, x + bw - pill_pad - pill_w), 2)
            if pill_w <= 0.0:
                pill_w = bw
                pill_x = x
            if pill_x + pill_w > _SVG_WIDTH:
                pill_w = round(max(0.01, _SVG_WIDTH - pill_x), 2)
            pill_cx = round(pill_x + pill_w / 2.0, 2)
            pill_rx = min(4.0, pill_w * 0.25)
            parts.append(
                f'<rect x="{_fmt_num(pill_x)}" y="34" width="{_fmt_num(pill_w)}" '
                f'height="18" rx="{_fmt_num(pill_rx)}" class="seg-ovl-pill" />'
            )
            parts.append(
                f'<text x="{_fmt_num(pill_cx)}" y="47" text-anchor="middle" '
                f'class="svg-ovl-txt">▲{ovl}</text>'
            )

        txt_x = round(x + min(10.0, bw * 0.2), 2)
        parts.append(
            f'<text x="{_fmt_num(txt_x)}" y="48" class="svg-seg-name">'
            f"{_esc_html_raw(lbl)}</text>"
        )
        parts.append(
            f'<text x="{_fmt_num(txt_x)}" y="65" class="svg-seg-meta">'
            f"{_esc_html_raw(meta_raw)}</text>"
        )
        parts.append(
            f'<text x="{_fmt_num(txt_x)}" y="80" class="svg-seg-addr">'
            f"{_esc_html_raw(addr_raw)}</text>"
        )
        parts.append("</g>")

        axis_x = round(min(x + 4.0, _SVG_WIDTH - 76.0), 2)
        if bw >= 62.0 or idx == 0 or (axis_x - last_axis_x >= 78.0 and (idx == last_idx or _SVG_WIDTH - axis_x >= 86.0)):
            parts.append(
                f'<text x="{_fmt_num(axis_x)}" y="128" class="svg-axis">'
                f"0x{base:08X}</text>"
            )
            last_axis_x = axis_x

        parts.append("</g>")

    parts.append(
        '<text x="18" y="148" class="svg-legend">'
        "Cyan: FLASH segment   ·   Amber: Unmapped addresses outside MEMORY_SEGMENT   ·   "
        "Red ▲: Overlapping address spans   ·   Muted: NOT_IN_ECU"
        "</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _serialize_embedded_json(payload: dict[str, Any]) -> str:
    """Serialize payload as strict RFC 8259 JSON safe for inline HTML ``<script>`` embedding."""
    raw = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _fw_get(obj: Any, key: str, default: Any = None) -> Any:
    """Read ``key`` safely from either a Mapping or an arbitrary object."""
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _safe_nonneg_int(value: object, default: int = 0) -> int:
    """Return a non-negative int (rejecting bool and non-int values) or ``default``."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value if value >= 0 else default
    return default


def _safe_opt_addr(value: object) -> int | None:
    """Return a non-negative integer address or ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    return None


def _safe_pct(value: object, default: float = 0.0) -> float:
    """Return a finite percentage clamped to ``[0.0, 100.0]``."""
    fval = _safe_float(value, default)
    if fval < 0.0:
        return 0.0
    if fval > 100.0:
        return 100.0
    return fval


def _safe_str_val(value: object, default: str = "") -> str:
    """Coerce ``value`` to a JSON-safe string without stripping CSV-relevant characters."""
    if value is None:
        return default
    if isinstance(value, str):
        return value
    return str(value)


def _safe_json_scalar(value: object) -> str | int | float | None:
    """Coerce a raw/physical numeric or text value into a strict RFC 8259 JSON scalar."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return value
    return str(value)


def _safe_sample_item(value: object) -> str | int | float | bool:
    """Coerce one ``sample_values`` element into a strict RFC 8259 JSON primitive."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value
    return "" if value is None else str(value)


def _is_fw_entry_obj(value: Any) -> bool:
    """Return True if ``value`` looks like a Mapping or attribute-bearing object."""
    if value is None:
        return False
    if isinstance(value, Mapping):
        return True
    return not isinstance(
        value, (str, bytes, bytearray, int, float, bool, list, tuple, set, frozenset)
    )


def _normalize_symbol_value(sv: Any, *, default_name: str = "") -> dict[str, Any]:
    """Normalize a SymbolValue dataclass, Mapping, or duck-typed object into a JSON-safe dict."""
    raw_name = _fw_get(sv, "name", None)
    name = _safe_str_val(raw_name, default_name) if raw_name is not None else default_name
    raw_status = _fw_get(sv, "status", None)
    status = _safe_str_val(raw_status, "NO_ADDR") if raw_status is not None else "NO_ADDR"
    raw_erased = _fw_get(sv, "erased_ff", False)
    erased_ff = raw_erased if isinstance(raw_erased, bool) else False
    raw_samples = _fw_get(sv, "sample_values", None)
    if isinstance(raw_samples, (list, tuple)):
        sample_values = [_safe_sample_item(item) for item in raw_samples]
    else:
        sample_values = []
    return {
        "name": name,
        "status": status,
        "address": _safe_opt_addr(_fw_get(sv, "address", None)),
        "expected_bytes": _safe_nonneg_int(_fw_get(sv, "expected_bytes", 0), 0),
        "present_bytes": _safe_nonneg_int(_fw_get(sv, "present_bytes", 0), 0),
        "erased_ff": erased_ff,
        "raw_hex": _safe_str_val(_fw_get(sv, "raw_hex", ""), ""),
        "raw_value": _safe_json_scalar(_fw_get(sv, "raw_value", None)),
        "physical_value": _safe_json_scalar(_fw_get(sv, "physical_value", None)),
        "physical_text": _safe_str_val(_fw_get(sv, "physical_text", ""), ""),
        "unit": _safe_str_val(_fw_get(sv, "unit", ""), ""),
        "display_value": _safe_str_val(_fw_get(sv, "display_value", ""), ""),
        "sample_values": sample_values,
    }


def _normalize_firmware_payload(fw: Any) -> dict[str, Any] | None:
    """Normalize dataclass, Mapping, or duck-typed ``report.firmware`` into a strict JSON-safe dict."""
    if fw is None:
        return None

    raw_warnings = _fw_get(fw, "warnings", None)
    if isinstance(raw_warnings, (list, tuple)):
        warnings = [_safe_str_val(w, "") for w in raw_warnings]
    else:
        warnings = []

    raw_sv_map = _fw_get(fw, "symbol_values", None)
    symbol_values: dict[str, dict[str, Any]] = {}
    if isinstance(raw_sv_map, Mapping):
        for key, val in raw_sv_map.items():
            if not _is_fw_entry_obj(val):
                continue
            k_str = _safe_str_val(key, "")
            symbol_values[k_str] = _normalize_symbol_value(val, default_name=k_str)

    raw_dup_map = _fw_get(fw, "duplicate_symbol_values", None)
    duplicate_symbol_values: dict[str, dict[str, Any]] = {}
    if isinstance(raw_dup_map, Mapping):
        for key, val in raw_dup_map.items():
            if not _is_fw_entry_obj(val):
                continue
            k_str = _safe_str_val(key, "")
            duplicate_symbol_values[k_str] = _normalize_symbol_value(val, default_name="")

    raw_fmt = _fw_get(fw, "firmware_format", "")
    fw_fmt = raw_fmt if isinstance(raw_fmt, str) else ""
    return {
        "firmware_path": _safe_str_val(_fw_get(fw, "firmware_path", ""), ""),
        "firmware_filename": _safe_str_val(_fw_get(fw, "firmware_filename", ""), ""),
        "firmware_format": fw_fmt,
        "size_bytes": _safe_nonneg_int(_fw_get(fw, "size_bytes", 0), 0),
        "total_data_bytes": _safe_nonneg_int(_fw_get(fw, "total_data_bytes", 0), 0),
        "segment_count": _safe_nonneg_int(_fw_get(fw, "segment_count", 0), 0),
        "min_address": _safe_opt_addr(_fw_get(fw, "min_address", None)),
        "max_address": _safe_opt_addr(_fw_get(fw, "max_address", None)),
        "start_address": _safe_opt_addr(_fw_get(fw, "start_address", None)),
        "header": _safe_str_val(_fw_get(fw, "header", ""), ""),
        "record_count": _safe_nonneg_int(_fw_get(fw, "record_count", 0), 0),
        "overlap_count": _safe_nonneg_int(_fw_get(fw, "overlap_count", 0), 0),
        "checksum_errors": _safe_nonneg_int(_fw_get(fw, "checksum_errors", 0), 0),
        "warnings": warnings,
        "mapped_symbols": _safe_nonneg_int(_fw_get(fw, "mapped_symbols", 0), 0),
        "partial_symbols": _safe_nonneg_int(_fw_get(fw, "partial_symbols", 0), 0),
        "missing_symbols": _safe_nonneg_int(_fw_get(fw, "missing_symbols", 0), 0),
        "no_addr_symbols": _safe_nonneg_int(_fw_get(fw, "no_addr_symbols", 0), 0),
        "erased_ff_symbols": _safe_nonneg_int(_fw_get(fw, "erased_ff_symbols", 0), 0),
        "decoded_symbols": _safe_nonneg_int(_fw_get(fw, "decoded_symbols", 0), 0),
        "coverage_pct": _safe_pct(_fw_get(fw, "coverage_pct", 0.0), 0.0),
        "symbol_values": symbol_values,
        "duplicate_symbol_values": duplicate_symbol_values,
    }


def _fw_fmt_label(fmt: object) -> str:
    """Normalize a firmware format tag to a compact safe display pill label."""
    if not isinstance(fmt, str):
        return "FW"
    raw = sanitize_text(fmt).strip()
    low = raw.lower()
    if low == "srec":
        return "S19"
    if low == "ihex":
        return "HEX"
    if not raw:
        return "FW"
    cleaned = "".join(ch for ch in raw.upper() if ch.isalnum() or ch in ("_", "-"))[:16]
    return cleaned or "FW"


def _fmt_hex_addr(addr: int | None) -> str:
    """Format a non-negative integer address as 0xXXXXXXXX or em-dash."""
    if isinstance(addr, int) and not isinstance(addr, bool) and addr >= 0:
        return f"0x{addr:08X}"
    return "—"


def _render_firmware_banner(fw_payload: dict[str, Any] | None) -> str:
    """Render the server-side HTML-escaped Paired Firmware KPI banner when paired."""
    if fw_payload is None:
        return ""

    fw_path = fw_payload.get("firmware_path", "")
    fw_filename = (
        sanitize_text(fw_payload.get("firmware_filename", "")).strip()
        or (sanitize_text(Path(fw_path).name).strip() if fw_path else "")
        or "—"
    )
    fmt_label = _fw_fmt_label(fw_payload.get("firmware_format", ""))
    data_bytes = _safe_nonneg_int(fw_payload.get("total_data_bytes", 0), 0)
    size_bytes = _safe_nonneg_int(fw_payload.get("size_bytes", 0), 0)
    seg_count = _safe_nonneg_int(fw_payload.get("segment_count", 0), 0)
    rec_count = _safe_nonneg_int(fw_payload.get("record_count", 0), 0)
    min_addr = _safe_opt_addr(fw_payload.get("min_address", None))
    max_addr = _safe_opt_addr(fw_payload.get("max_address", None))
    start_addr = _safe_opt_addr(fw_payload.get("start_address", None))

    if min_addr is not None and max_addr is not None:
        addr_range = f"0x{min_addr:08X} .. 0x{max_addr:08X}"
    else:
        addr_range = "—"
    start_addr_str = _fmt_hex_addr(start_addr)

    mapped = _safe_nonneg_int(fw_payload.get("mapped_symbols", 0), 0)
    partial = _safe_nonneg_int(fw_payload.get("partial_symbols", 0), 0)
    missing = _safe_nonneg_int(fw_payload.get("missing_symbols", 0), 0)
    erased_ff = _safe_nonneg_int(fw_payload.get("erased_ff_symbols", 0), 0)
    decoded = _safe_nonneg_int(fw_payload.get("decoded_symbols", 0), 0)
    cov_pct = _safe_pct(fw_payload.get("coverage_pct", 0.0), 0.0)
    addr_syms = mapped + partial + missing
    raw_warnings = fw_payload.get("warnings", [])
    warn_count = len(raw_warnings) if isinstance(raw_warnings, (list, tuple)) else 0
    overlaps = _safe_nonneg_int(fw_payload.get("overlap_count", 0), 0)
    csum_errs = _safe_nonneg_int(fw_payload.get("checksum_errors", 0), 0)
    header_raw = sanitize_text(fw_payload.get("header", "")).strip()

    header_html = (
        f'\n        <div class="fw-banner-hdr mono"><span class="muted">S0 Header:</span> {_esc(header_raw)}</div>'
        if header_raw
        else ""
    )
    erased_style = ' style="color:var(--warn)"' if erased_ff > 0 else ""
    warn_style = ' style="color:var(--warn)"' if warn_count > 0 else ""

    return (
        '      <div class="subcard fw-banner" id="fwBanner">\n'
        '        <div class="fw-banner-head">\n'
        "          <h3>Paired Firmware Summary</h3>\n"
        '          <div class="fw-banner-meta">\n'
        f'            <span class="pill p-source">{_esc(fmt_label)}</span>\n'
        f'            <strong class="mono">{_esc(fw_filename)}</strong>\n'
        f'            <span class="muted mono">{size_bytes:,} B file</span>\n'
        "          </div>\n"
        "        </div>\n"
        '        <div class="fw-banner-grid">\n'
        f'          <div class="fw-stat"><div class="fw-stat-lbl">Data Bytes</div><div class="fw-stat-val mono">{data_bytes:,} B</div><div class="fw-stat-sub">{seg_count} segment(s) · {rec_count:,} rec</div></div>\n'
        f'          <div class="fw-stat"><div class="fw-stat-lbl">Address Range</div><div class="fw-stat-val mono">{_esc(addr_range)}</div><div class="fw-stat-sub">Start: {_esc(start_addr_str)}</div></div>\n'
        f'          <div class="fw-stat"><div class="fw-stat-lbl">Coverage</div><div class="fw-stat-val mono">{mapped}/{addr_syms} ({cov_pct:.1f}%)</div><div class="fw-stat-sub">{partial} partial · {missing} missing</div></div>\n'
        f'          <div class="fw-stat"><div class="fw-stat-lbl">Decoded Values</div><div class="fw-stat-val mono">{decoded}</div><div class="fw-stat-sub">Physical / text decoded</div></div>\n'
        f'          <div class="fw-stat"><div class="fw-stat-lbl">Erased 0xFF</div><div class="fw-stat-val mono"{erased_style}>{erased_ff}</div><div class="fw-stat-sub">All-0xFF spans</div></div>\n'
        f'          <div class="fw-stat"><div class="fw-stat-lbl">Warnings</div><div class="fw-stat-val mono"{warn_style}>{warn_count}</div><div class="fw-stat-sub">{overlaps} ovl · {csum_errs} csum</div></div>\n'
        "        </div>"
        f"{header_html}\n"
        "      </div>\n\n"
    )


def _build_payload(
    report: A2LReport,
    sev_counts: Counter[str],
    code_counts: Counter[str],
) -> dict[str, Any]:
    """Build the complete JSON-safe structured explorer payload without mutating ``report``."""
    metrics = summarize_audit_metrics(report)
    data = report.to_dict()
    as_list = lambda val: val if isinstance(val, list) else []
    as_dict = lambda val, default: val if isinstance(val, dict) else default
    raw_av2 = (
        dict(data["audit_summary"])
        if isinstance(data.get("audit_summary"), dict)
        else None
    )
    if raw_av2 is not None:
        cov = build_rule_coverage(
            raw_av2.get("raw_counts_by_code"),
            raw_av2.get("truncated_by_code"),
        )
        raw_av2["criticality_counts"] = cov["criticality_counts"]
        raw_av2["rule_counts"] = cov["rule_counts"]
        raw_av2["rule_coverage"] = {
            "total_rules": cov["total_rules"],
            "triggered_rules": cov["triggered_rules"],
            "passed_rules": cov["passed_rules"],
        }
        for key in ("island_clusters", "pattern_clusters"):
            items = raw_av2.get(key)
            if isinstance(items, list):
                enriched_list: list[dict[str, Any]] = []
                for cl in items:
                    if isinstance(cl, dict):
                        copy_cl = dict(cl)
                        rule = resolve_rule(
                            str(copy_cl.get("code", "")),
                            str(copy_cl.get("severity", "")),
                        )
                        copy_cl["rule_id"] = rule.rule_id
                        copy_cl["criticality"] = rule.criticality
                        enriched_list.append(copy_cl)
                raw_av2[key] = enriched_list
        raw_av2["rule_catalog"] = rule_catalog_dicts()

    return {
        "meta": {
            "filename": data.get("filename", ""),
            "path": data.get("path", ""),
            "size_bytes": _safe_nonneg_int(data.get("size_bytes", 0)),
            "line_count": _safe_nonneg_int(data.get("line_count", 0)),
            "parse_ms": _safe_float(data.get("parse_ms", 0.0), 0.0),
            "asap2_version": data.get("asap2_version", ""),
            "project_name": data.get("project_name", ""),
            "project_comment": data.get("project_comment", ""),
            "header_comment": data.get("header_comment", ""),
            "header_version": data.get("header_version", ""),
            "project_no": data.get("project_no", ""),
            "module_name": data.get("module_name", ""),
            "mod_common": as_dict(data.get("mod_common"), {}),
            "mod_par": as_dict(data.get("mod_par"), {"system_constants": []}),
            "kind_counts": as_dict(data.get("kind_counts"), {}),
            "region_counts": as_dict(data.get("region_counts"), {}),
            "section_counts": as_dict(data.get("section_counts"), {}),
            "sev_counts": dict(sev_counts),
            "code_counts": dict(code_counts),
            "total_overlap_pairs": metrics["total_overlap_pairs"],
            "total_error_overlap_pairs": _safe_nonneg_int(
                getattr(report, "total_error_overlap_pairs", 0)
            ),
            "total_warning_overlap_pairs": _safe_nonneg_int(
                getattr(report, "total_warning_overlap_pairs", 0)
            ),
            "total_alias_pairs": metrics["total_alias_pairs"],
            "total_parse_errors": metrics["total_parse_errors"],
            "actionable_overlap_symbols": metrics["actionable_overlap_symbols"],
            "alias_overlap_symbols": metrics["alias_overlap_symbols"],
            "has_truncation": metrics["has_truncation"],
        },
        "segments": as_list(data.get("segments")),
        "unmapped_ranges": as_list(data.get("unmapped_ranges")),
        "symbols": as_list(data.get("symbols")),
        "groups": as_list(data.get("groups")),
        "functions": as_list(data.get("functions")),
        "compu_methods": as_list(data.get("compu_methods")),
        "record_layouts": as_list(data.get("record_layouts")),
        "protocol": as_dict(data.get("protocol"), {}),
        "findings": as_list(data.get("findings")),
        "firmware": _normalize_firmware_payload(getattr(report, "firmware", None)),
        "audit_summary": raw_av2,
    }


_REPORT_CSS = r"""
  :root, html[data-theme="dark"] {
    --bg: #0D0D0D;
    --panel: #16181D;
    --elevated: #1F232B;
    --border: #2C323E;
    --ink: #F2F2F2;
    --dim: #9AA4B5;
    --accent: #FF8A3D;
    --accent-soft: rgba(255, 138, 61, 0.16);
    --source: #5CB8E4;
    --source-soft: rgba(92, 184, 228, 0.16);
    --ready: #7BC96F;
    --ready-soft: rgba(123, 201, 111, 0.15);
    --warn: #FFB000;
    --warn-soft: rgba(255, 176, 0, 0.16);
    --alert: #FF5C5C;
    --alert-soft: rgba(255, 92, 92, 0.16);
    --code-bg: #101217;
    --selected: #2D2118;
  }
  html[data-theme="light"] {
    --bg: #EAE2D0;
    --panel: #F6F1E6;
    --elevated: #E4DAC4;
    --border: #C4B89E;
    --ink: #1C1A15;
    --dim: #5E584B;
    --accent: #23438C;
    --accent-soft: rgba(35, 67, 140, 0.13);
    --source: #1B6B6B;
    --source-soft: rgba(27, 107, 107, 0.13);
    --ready: #2B6E3A;
    --ready-soft: rgba(43, 110, 58, 0.13);
    --warn: #9A5B00;
    --warn-soft: rgba(154, 91, 0, 0.14);
    --alert: #B32424;
    --alert-soft: rgba(179, 36, 36, 0.14);
    --code-bg: #EDE6D6;
    --selected: #DCD0B8;
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Ubuntu, sans-serif;
    line-height: 1.48;
  }
  .mono { font-family: "DejaVu Sans Mono", "JetBrains Mono", Consolas, monospace; }
  .muted { color: var(--dim); }

  /* Top sticky header */
  .topbar {
    position: sticky;
    top: 0;
    z-index: 50;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    padding: 10px 18px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
  }
  .brand-pill {
    background: var(--accent);
    color: #0D0D0D;
    font-weight: 800;
    font-size: 12px;
    padding: 3px 9px;
    border-radius: 5px;
    letter-spacing: 0.04em;
  }
  html[data-theme="light"] .brand-pill { color: #FFFFFF; }
  .topbar-title { font-weight: 700; font-size: 15px; }
  .topbar-sub { font-size: 12px; color: var(--dim); }
  .omnibox-wrap { margin-left: auto; display: flex; align-items: center; gap: 8px; flex: 1 1 260px; max-width: 460px; }
  .omnibox {
    width: 100%;
    padding: 6px 11px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--ink);
    font-size: 13px;
  }
  .omnibox:focus { outline: 2px solid var(--accent); border-color: var(--accent); }
  .btn {
    padding: 6px 11px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--elevated);
    color: var(--ink);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  .btn:hover:not(:disabled) { border-color: var(--accent); }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn-accent { background: var(--accent); color: #0D0D0D; border-color: var(--accent); }
  html[data-theme="light"] .btn-accent { color: #FFFFFF; }

  /* Shell layout */
  .shell {
    display: grid;
    grid-template-columns: 240px minmax(0, 1fr);
    min-height: calc(100vh - 52px);
  }
  .sidebar {
    position: sticky;
    top: 52px;
    height: calc(100vh - 52px);
    overflow-y: auto;
    padding: 16px 12px;
    background: var(--panel);
    border-right: 1px solid var(--border);
  }
  .toc-hdr {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    color: var(--dim);
    margin: 8px 8px 6px;
    text-transform: uppercase;
  }
  .toc-link {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 7px 10px;
    margin: 2px 0;
    border-radius: 6px;
    color: var(--ink);
    text-decoration: none;
    font-size: 13px;
  }
  .toc-link:hover, .toc-link.active { background: var(--selected); color: var(--accent); }
  .toc-badge {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 10px;
    background: var(--elevated);
    color: var(--dim);
  }
  .toc-badge.warn { background: var(--warn-soft); color: var(--warn); }
  .toc-badge.alert { background: var(--alert-soft); color: var(--alert); }
  .main { padding: 20px 26px 64px; max-width: 1380px; }

  /* Sections & cards */
  section.block {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 20px;
    scroll-margin-top: 66px;
  }
  .sec-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 10px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 10px;
    margin-bottom: 14px;
  }
  .sec-head h2 { margin: 0; font-size: 17px; color: var(--accent); }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }
  .kpi-card {
    background: var(--elevated);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
  }
  .kpi-lbl { font-size: 11px; color: var(--dim); text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi-val { font-size: 20px; font-weight: 800; margin-top: 2px; }
  .kpi-sub { font-size: 11px; color: var(--dim); margin-top: 2px; }
  .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .subcard {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .subcard h3 { margin: 0 0 10px; font-size: 13px; color: var(--source); text-transform: uppercase; letter-spacing: 0.05em; }
  .fw-banner {
    margin-bottom: 16px;
    border-left: 3px solid var(--source);
    background: var(--elevated);
  }
  .fw-banner-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 10px;
  }
  .fw-banner-head h3 { margin: 0; }
  .fw-banner-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    color: var(--ink);
  }
  .fw-banner-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
    gap: 8px;
  }
  .fw-stat {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 7px 10px;
  }
  .fw-stat-lbl {
    font-size: 10.5px;
    color: var(--dim);
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .fw-stat-val {
    font-size: 13px;
    font-weight: 700;
    color: var(--ink);
    margin-top: 2px;
  }
  .fw-stat-sub {
    font-size: 11px;
    color: var(--dim);
    margin-top: 1px;
  }
  .fw-banner-hdr {
    margin-top: 8px;
    font-size: 11.5px;
    color: var(--dim);
  }

  /* Kind bars */
  .kbar-row {
    display: grid;
    grid-template-columns: 118px 1fr 94px;
    align-items: center;
    gap: 10px;
    margin: 6px 0;
    cursor: pointer;
    padding: 2px 4px;
    border-radius: 4px;
  }
  .kbar-row:hover { background: var(--elevated); }
  .kbar-lbl { font-size: 12px; font-weight: 700; }
  .kbar-track { height: 10px; background: var(--elevated); border-radius: 5px; overflow: hidden; }
  .kbar-fill { height: 100%; border-radius: 5px; }
  .bar-accent { background: var(--accent); }
  .bar-cyan { background: var(--source); }
  .bar-green { background: var(--ready); }
  .bar-warn { background: var(--warn); }
  .kbar-val { font-size: 12px; text-align: right; }

  /* SVG Memory Map */
  .mem-svg { width: 100%; height: auto; display: block; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 14px; }
  .svg-kicker { fill: var(--dim); font-size: 11px; font-weight: 700; letter-spacing: 0.06em; }
  .svg-seg { cursor: pointer; }
  .svg-seg:hover .seg-box, .svg-seg:focus .seg-box { stroke-width: 2.2; }
  .seg-box { fill: var(--panel); stroke-width: 1.4; }
  .seg-box.seg-flash { stroke: var(--source); }
  .seg-box.seg-unmap { stroke: var(--warn); }
  .seg-box.seg-ext { stroke: var(--dim); }
  .seg-fill.seg-flash { fill: var(--source); opacity: 0.85; }
  .seg-fill.seg-unmap { fill: var(--warn); opacity: 0.85; }
  .seg-fill.seg-ext { fill: var(--dim); opacity: 0.6; }
  .seg-ovl-pill { fill: var(--alert); }
  .svg-ovl-txt { fill: #0D0D0D; font-size: 10px; font-weight: 800; }
  .svg-seg-name { fill: var(--ink); font-size: 12px; font-weight: 700; }
  .svg-seg-meta { fill: var(--dim); font-size: 11px; }
  .svg-seg-addr { fill: var(--source); font-size: 10px; font-family: monospace; }
  .svg-axis { fill: var(--dim); font-size: 10px; font-family: monospace; }
  .svg-legend { fill: var(--dim); font-size: 10.5px; }

  /* Tables, pills, filters */
  .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
  .chip {
    padding: 4px 10px;
    border-radius: 14px;
    border: 1px solid var(--border);
    background: var(--elevated);
    color: var(--ink);
    font-size: 12px;
    cursor: pointer;
  }
  .chip.active { background: var(--accent); color: #0D0D0D; border-color: var(--accent); font-weight: 700; }
  html[data-theme="light"] .chip.active { color: #FFFFFF; }
  .chip.warn.active { background: var(--warn); color: #0D0D0D; border-color: var(--warn); }
  .chip.alert.active { background: var(--alert); color: #0D0D0D; border-color: var(--alert); }
  .input-sm {
    padding: 5px 10px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--ink);
    font-size: 12.5px;
    min-width: 210px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { padding: 7px 9px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--dim); background: var(--elevated); }
  th.sortable { cursor: pointer; user-select: none; }
  th.sortable:hover { color: var(--accent); }
  tbody tr.clickable { cursor: pointer; }
  tbody tr.clickable:hover { background: var(--elevated); }
  tbody tr.selected-row { background: var(--selected); }
  .pill {
    display: inline-block;
    font-size: 10.5px;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 4px;
    white-space: nowrap;
  }
  .p-accent { background: var(--accent-soft); color: var(--accent); }
  .p-source { background: var(--source-soft); color: var(--source); }
  .p-ready { background: var(--ready-soft); color: var(--ready); }
  .p-warn { background: var(--warn-soft); color: var(--warn); }
  .p-alert { background: var(--alert-soft); color: var(--alert); }
  .p-dim { background: var(--elevated); color: var(--dim); }

  /* Pinned parameter detail drawer */
  .detail-drawer {
    margin-top: 14px;
    background: var(--bg);
    border: 1px solid var(--accent);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin-top: 10px; }
  pre.a2l-code {
    margin: 8px 0 0;
    padding: 10px 12px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow-x: auto;
    font-size: 11.5px;
    line-height: 1.42;
    max-height: 280px;
  }
  .sym-jump {
    display: inline-block;
    margin: 2px 4px 2px 0;
    padding: 2px 7px;
    border-radius: 4px;
    background: var(--source-soft);
    color: var(--source);
    font-size: 11.5px;
    font-family: monospace;
    cursor: pointer;
    border: none;
  }
  .sym-jump:hover { background: var(--accent); color: #0D0D0D; }
  details.tree-card {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 8px 12px;
    margin-bottom: 8px;
  }
  details.tree-card summary { cursor: pointer; font-weight: 700; font-size: 13px; }
  .pager { display: flex; align-items: center; justify-content: space-between; margin-top: 10px; font-size: 12px; color: var(--dim); }

  @media (max-width: 920px) {
    .shell { grid-template-columns: 1fr; }
    .sidebar { position: static; height: auto; border-right: none; border-bottom: 1px solid var(--border); }
  }
  @media print {
    .topbar, .sidebar, .toolbar, .pager, .btn { display: none !important; }
    .shell { display: block; }
  /* Audit v2 Variant C+ Spatial Atlas & Split Forensic Workbench */
  .av2-verdict {
    display: inline-block;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 0.06em;
    padding: 2px 9px;
    border-radius: 999px;
    margin-left: 8px;
    vertical-align: middle;
  }
  .av2-v-BLOCK { background: var(--alert); color: #FFFFFF; }
  .av2-v-WARN { background: var(--warn); color: #111111; }
  .av2-v-PASS { background: var(--ready); color: #0D0D0D; }
  .av2-gates {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 8px;
    margin: 10px 0 12px;
  }
  .av2-gate {
    text-align: left;
    background: var(--elevated);
    border: 1px solid var(--border);
    border-top: 3px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    color: var(--ink);
    cursor: pointer;
    font-family: inherit;
  }
  .av2-gate:hover { border-color: var(--accent); }
  .av2-gate.active { box-shadow: inset 0 0 0 1px var(--accent); border-color: var(--accent); background: var(--selected); }
  .av2-gate.g-BLOCK { border-top-color: var(--alert); }
  .av2-gate.g-WARN { border-top-color: var(--warn); }
  .av2-gate.g-PASS { border-top-color: var(--ready); }
  .av2-gate-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 4px; }
  .av2-gate-name { font-size: 11px; font-weight: 700; letter-spacing: 0.03em; }
  .av2-gate-nums { font-size: 11px; color: var(--dim); }
  .av2-atlas {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 0 0 12px;
    padding: 8px 10px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    align-items: center;
  }
  .av2-atlas-lbl { font-size: 11px; font-weight: 700; color: var(--dim); text-transform: uppercase; letter-spacing: 0.05em; margin-right: 4px; }
  .av2-zone {
    border: 1px solid var(--border);
    background: var(--elevated);
    color: var(--ink);
    border-radius: 6px;
    padding: 4px 9px;
    font-size: 11.5px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .av2-zone:hover { border-color: var(--accent); }
  .av2-zone.active { background: var(--accent); color: #0D0D0D; border-color: var(--accent); font-weight: 700; }
  html[data-theme="light"] .av2-zone.active { color: #FFFFFF; }
  .av2-zone.z-err { border-left: 3px solid var(--alert); }
  .av2-zone.z-warn { border-left: 3px solid var(--warn); }
  .av2-ctrl {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 12px;
  }
  .av2-seg {
    display: inline-flex;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 2px;
    gap: 2px;
  }
  .av2-seg button {
    border: none;
    background: transparent;
    color: var(--dim);
    font-size: 12px;
    font-weight: 600;
    padding: 4px 9px;
    border-radius: 5px;
    cursor: pointer;
  }
  .av2-seg button.active { background: var(--accent); color: #0D0D0D; }
  html[data-theme="light"] .av2-seg button.active { color: #FFFFFF; }
  .av2-wb {
    display: grid;
    grid-template-columns: minmax(0, 1.05fr) minmax(0, 1.15fr);
    gap: 14px;
    align-items: start;
  }
  .av2-panel {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
  }
  .av2-stream-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin-bottom: 8px;
    font-size: 12px;
    color: var(--dim);
  }
  .av2-stream-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 540px;
    overflow-y: auto;
  }
  .av2-card {
    text-align: left;
    width: 100%;
    background: var(--panel);
    border: 1px solid var(--border);
    border-left: 3px solid var(--border);
    border-radius: 7px;
    padding: 8px 10px;
    color: var(--ink);
    cursor: pointer;
    font-family: inherit;
  }
  .av2-card:hover { border-color: var(--accent); }
  .av2-card.selected { background: var(--selected); border-color: var(--accent); }
  .av2-card.c-ERROR { border-left-color: var(--alert); }
  .av2-card.c-WARNING { border-left-color: var(--warn); }
  .av2-card.c-INFO { border-left-color: var(--source); }
  .av2-card-top { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 4px; }
  .av2-card-hl { font-size: 12.5px; font-weight: 600; color: var(--ink); margin-bottom: 3px; word-break: break-word; }
  .av2-card-meta { font-size: 11px; color: var(--dim); display: flex; flex-wrap: wrap; gap: 8px; }
  .av2-pager { display: flex; gap: 8px; align-items: center; justify-content: space-between; margin-top: 10px; font-size: 12px; }
  .av2-insp-tabs { display: flex; gap: 6px; border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 10px; flex-wrap: wrap; }
  .av2-proof {
    background: var(--alert-soft);
    border: 1px solid var(--alert);
    border-radius: 7px;
    padding: 9px 11px;
    margin: 8px 0;
    font-size: 12px;
  }
  .av2-proof.p-info-box { background: var(--source-soft); border-color: var(--source); }
  .av2-action {
    background: var(--elevated);
    border: 1px solid var(--border);
    border-left: 3px solid var(--accent);
    border-radius: 6px;
    padding: 8px 10px;
    margin: 8px 0;
    font-size: 12px;
  }
  .av2-geom {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    margin: 8px 0;
  }
  .av2-geom-track {
    height: 12px;
    background: var(--elevated);
    border-radius: 4px;
    overflow: hidden;
    display: flex;
    margin: 6px 0 4px;
  }
  .av2-geom-ok { background: var(--ready); height: 100%; }
  .av2-geom-ov { background: var(--alert); height: 100%; }
  .av2-hidden { display: none !important; }

  /* Guided Triage (P0-P3 Criticality, Side-by-Side VS, Delimited Memory Blocks, Compact Quick Guide) */
  :root, html[data-theme="dark"] {
    --gt-p0: #ff6b6b; --gt-p0-bg: rgba(255, 107, 107, 0.13); --gt-p0-bd: rgba(255, 107, 107, 0.44);
    --gt-p1: #f59f45; --gt-p1-bg: rgba(245, 159, 69, 0.13); --gt-p1-bd: rgba(245, 159, 69, 0.42);
    --gt-p2: #f4d35e; --gt-p2-bg: rgba(244, 211, 94, 0.12); --gt-p2-bd: rgba(244, 211, 94, 0.38);
    --gt-p3: #7dd3fc; --gt-p3-bg: rgba(125, 211, 252, 0.11); --gt-p3-bd: rgba(125, 211, 252, 0.34);
    --gt-ok: #3dd68c; --gt-ok-bg: rgba(61, 214, 140, 0.12); --gt-ok-bd: rgba(61, 214, 140, 0.38);
    --gt-proof: #c084fc; --gt-proof-bg: rgba(192, 132, 252, 0.15); --gt-proof-bd: rgba(192, 132, 252, 0.42);
    --gt-blue: #6ea8fe;
  }
  html[data-theme="light"] {
    --gt-p0: #c81e1e; --gt-p0-bg: #fee2e2; --gt-p0-bd: #f87171;
    --gt-p1: #b45309; --gt-p1-bg: #ffedd5; --gt-p1-bd: #fb923c;
    --gt-p2: #854d0e; --gt-p2-bg: #fef9c3; --gt-p2-bd: #facc15;
    --gt-p3: #0369a1; --gt-p3-bg: #e0f2fe; --gt-p3-bd: #7dd3fc;
    --gt-ok: #0f766e; --gt-ok-bg: #d1fae5; --gt-ok-bd: #34d399;
    --gt-proof: #6d28d9; --gt-proof-bg: #ede9fe; --gt-proof-bd: #a78bfa;
    --gt-blue: #1d4ed8;
  }
  .gt-hero { background: var(--panel); border: 1px solid var(--border); border-left: 6px solid var(--gt-ok); border-radius: 10px; padding: 16px 20px; }
  .gt-hero.h-BLOCK { border-color: var(--gt-p0-bd); border-left-color: var(--gt-p0); }
  .gt-hero.h-WARN { border-color: var(--gt-p1-bd); border-left-color: var(--gt-p1); }
  .gt-hero-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; }
  .gt-stamp { display: inline-block; padding: 4px 11px; border-radius: 999px; font-weight: 800; font-size: 11.5px; letter-spacing: 0.05em; border: 1px solid transparent; margin-bottom: 6px; }
  .gt-stamp.s-BLOCK { background: var(--gt-p0-bg); color: var(--gt-p0); border-color: var(--gt-p0-bd); }
  .gt-stamp.s-WARN { background: var(--gt-p1-bg); color: var(--gt-p1); border-color: var(--gt-p1-bd); }
  .gt-stamp.s-PASS { background: var(--gt-ok-bg); color: var(--gt-ok); border-color: var(--gt-ok-bd); }
  .gt-tier-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 12px; }
  .gt-tier-card { display: block; text-decoration: none; color: var(--ink); background: var(--elevated); border: 1px solid var(--border); border-top: 4px solid var(--border); border-radius: 8px; padding: 11px 13px; }
  .gt-tier-card:hover { border-color: var(--gt-blue); }
  .gt-tier-card.p0 { border-top-color: var(--gt-p0); } .gt-tier-card.p1 { border-top-color: var(--gt-p1); }
  .gt-tier-card.p2 { border-top-color: var(--gt-p2); } .gt-tier-card.p3 { border-top-color: var(--gt-p3); opacity: 0.88; }
  .gt-tc-k { font-weight: 800; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  .gt-tier-card.p0 .gt-tc-k, .gt-tier-card.p0 .gt-tc-v { color: var(--gt-p0); }
  .gt-tier-card.p1 .gt-tc-k, .gt-tier-card.p1 .gt-tc-v { color: var(--gt-p1); }
  .gt-tier-card.p2 .gt-tc-k, .gt-tier-card.p2 .gt-tc-v { color: var(--gt-p2); }
  .gt-tier-card.p3 .gt-tc-k, .gt-tier-card.p3 .gt-tc-v { color: var(--gt-p3); }
  .gt-tc-v { font-size: 26px; font-weight: 800; line-height: 1.15; margin: 3px 0; }
  .gt-tc-d { font-size: 11.5px; color: var(--dim); }
  .gt-guarantee { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; background: var(--elevated); border: 1px solid var(--border); border-radius: 7px; padding: 8px 12px; font-size: 12px; margin-bottom: 10px; }
  .gt-rule-badge, .gt-rule-static { display: inline-flex; align-items: stretch; border-radius: 5px; overflow: hidden; border: 1px solid var(--border); font-weight: 800; font-size: 11px; line-height: 1; text-decoration: none; white-space: nowrap; vertical-align: middle; }
  .gt-rule-badge:hover { filter: brightness(1.12); }
  .gt-rb-t { padding: 4px 6px; }
  .gt-rb-i { padding: 4px 7px; background: var(--panel); color: var(--ink); }
  .gt-rule-badge.p0, .gt-rule-static.p0 { border-color: var(--gt-p0-bd); } .gt-rule-badge.p0 .gt-rb-t, .gt-rule-static.p0 .gt-rb-t { background: var(--gt-p0); color: #120808; }
  .gt-rule-badge.p1, .gt-rule-static.p1 { border-color: var(--gt-p1-bd); } .gt-rule-badge.p1 .gt-rb-t, .gt-rule-static.p1 .gt-rb-t { background: var(--gt-p1); color: #140d04; }
  .gt-rule-badge.p2, .gt-rule-static.p2 { border-color: var(--gt-p2-bd); } .gt-rule-badge.p2 .gt-rb-t, .gt-rule-static.p2 .gt-rb-t { background: var(--gt-p2); color: #1a1504; }
  .gt-rule-badge.p3, .gt-rule-static.p3 { border-color: var(--gt-p3-bd); } .gt-rule-badge.p3 .gt-rb-t, .gt-rule-static.p3 .gt-rb-t { background: var(--gt-p3); color: #051622; }
  .gt-proof-pill { display: inline-block; padding: 2px 7px; border-radius: 4px; font-weight: 800; font-size: 10.5px; background: var(--gt-proof-bg); color: var(--gt-proof); border: 1px solid var(--gt-proof-bd); }
  .gt-step-hd { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 6px; margin: 18px 0 10px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
  .gt-step-hd h3 { margin: 0; font-size: 14.5px; color: var(--ink); }
  .gt-qbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; padding: 8px 12px; border-radius: 7px; margin: 10px 0 8px; background: var(--elevated); border: 1px solid var(--border); border-left: 4px solid var(--border); }
  .gt-qbar.p0 { border-left-color: var(--gt-p0); } .gt-qbar.p1 { border-left-color: var(--gt-p1); } .gt-qbar.p2 { border-left-color: var(--gt-p2); }
  details.gt-card { background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 8px; margin-bottom: 10px; overflow: hidden; }
  details.gt-card.p0 { border-left-color: var(--gt-p0); } details.gt-card.p1 { border-left-color: var(--gt-p1); } details.gt-card.p2 { border-left-color: var(--gt-p2); }
  details.gt-card > summary { cursor: pointer; list-style: none; padding: 10px 14px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
  details.gt-card > summary::-webkit-details-marker { display: none; }
  details.gt-card > summary:hover { background: var(--elevated); }
  .gt-card-body { padding: 12px 15px 14px; border-top: 1px solid var(--border); background: var(--elevated); display: flex; flex-direction: column; gap: 10px; }
  .gt-vs-grid { display: grid; grid-template-columns: 1fr auto 1fr; gap: 10px; align-items: stretch; }
  .gt-vs-col { background: var(--panel); border: 1px solid var(--border); border-radius: 7px; padding: 9px 12px; display: flex; flex-direction: column; gap: 4px; }
  .gt-vs-col.left { border-top: 3px solid var(--gt-blue); } .gt-vs-col.right { border-top: 3px solid var(--gt-ok); }
  .gt-vs-eye { font-size: 10px; font-weight: 700; text-transform: uppercase; color: var(--dim); letter-spacing: 0.04em; }
  .gt-vs-ttl { font-size: 12.5px; font-weight: 800; color: var(--ink); padding-bottom: 4px; border-bottom: 1px solid var(--border); }
  .gt-vs-row { display: flex; justify-content: space-between; gap: 8px; font-size: 11.5px; padding: 1px 0; }
  .gt-vs-k { color: var(--dim); white-space: nowrap; }
  .gt-vs-v { text-align: right; word-break: break-word; }
  .gt-vs-v.hi-p0 { color: var(--gt-p0); font-weight: 700; } .gt-vs-v.hi-p1 { color: var(--gt-p1); font-weight: 700; } .gt-vs-v.hi-p2 { color: var(--gt-p2); font-weight: 700; }
  .gt-vs-mid { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 5px; min-width: 92px; }
  .gt-vs-orb { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--panel); border: 1.5px solid var(--border); font-weight: 800; font-size: 10.5px; }
  .gt-vs-delta { padding: 2px 7px; border-radius: 5px; font-weight: 800; font-size: 10px; text-align: center; border: 1px solid transparent; white-space: nowrap; }
  .gt-vs-delta.p0 { background: var(--gt-p0-bg); color: var(--gt-p0); border-color: var(--gt-p0-bd); }
  .gt-vs-delta.p1 { background: var(--gt-p1-bg); color: var(--gt-p1); border-color: var(--gt-p1-bd); }
  .gt-vs-delta.p2 { background: var(--gt-p2-bg); color: var(--gt-p2); border-color: var(--gt-p2-bd); }
  .gt-mem { background: var(--panel); border: 1px solid var(--border); border-radius: 7px; padding: 10px 12px; }
  .gt-mem-head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; font-size: 11px; font-weight: 700; margin-bottom: 8px; }
  .gt-mem-row { display: grid; grid-template-columns: 104px 1fr; gap: 8px; align-items: center; margin-bottom: 5px; }
  .gt-mem-lbl { font-size: 10.5px; color: var(--dim); text-align: right; white-space: nowrap; }
  .gt-mem-ruler { position: relative; height: 28px; border-bottom: 1px solid var(--border); }
  .gt-tick { position: absolute; bottom: 2px; display: flex; flex-direction: column; line-height: 1.1; white-space: nowrap; font-size: 10px; }
  .gt-tick.tl { transform: translateX(0); } .gt-tick.tlp { transform: translateX(0); padding-left: 5px; }
  .gt-tick.tm { transform: translateX(-50%); text-align: center; }
  .gt-tick.tr { transform: translateX(-100%); text-align: right; } .gt-tick.trp { transform: translateX(-100%); text-align: right; padding-right: 5px; }
  .gt-tick.danger { color: var(--gt-p0); font-weight: 700; }
  .gt-canvas { position: relative; height: 30px; background: var(--elevated); border: 1px solid var(--border); border-radius: 4px; overflow: hidden; }
  .gt-fence { position: absolute; top: 0; bottom: 0; border-left: 1.5px dashed var(--dim); z-index: 4; pointer-events: none; }
  .gt-fence.danger { border-left: 2px dashed var(--gt-p0); }
  .gt-mblk { position: absolute; top: 3px; bottom: 3px; border-radius: 3px; display: flex; align-items: center; justify-content: center; padding: 0 5px; font-size: 10.5px; font-weight: 700; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; border: 1.5px solid transparent; z-index: 2; }
  .gt-mblk.a { background: rgba(110, 168, 254, 0.22); border-color: var(--gt-blue); color: var(--ink); }
  .gt-mblk.b { background: rgba(61, 214, 140, 0.20); border-color: var(--gt-ok); color: var(--ink); }
  .gt-mblk.ov { background: repeating-linear-gradient(-45deg, rgba(255, 107, 107, 0.34), rgba(255, 107, 107, 0.34) 6px, rgba(255, 107, 107, 0.16) 6px, rgba(255, 107, 107, 0.16) 12px); border-color: var(--gt-p0); color: var(--ink); z-index: 3; }
  .gt-mblk.empty { background: transparent; border: 1px dashed var(--dim); color: var(--dim); }
  .gt-fix { background: var(--gt-ok-bg); border: 1px solid var(--gt-ok-bd); border-radius: 6px; padding: 8px 11px; font-size: 12px; }
  .gt-p3-rollup { background: var(--panel); border: 1px dashed var(--border); border-radius: 7px; padding: 10px 14px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-top: 8px; }
  .gt-qk-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 10px; }
  .gt-qk { background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 11.5px; }
  .gt-qk.p0 { border-left-color: var(--gt-p0); } .gt-qk.p1 { border-left-color: var(--gt-p1); } .gt-qk.p2 { border-left-color: var(--gt-p2); } .gt-qk.p3 { border-left-color: var(--gt-p3); }
  .gt-qr-list { border: 1px solid var(--border); border-radius: 8px; background: var(--panel); overflow: hidden; }
  details.gt-qr-item { scroll-margin-top: 72px; border-bottom: 1px solid var(--border); }
  details.gt-qr-item:last-child { border-bottom: none; }
  details.gt-qr-item:target { background: var(--selected); box-shadow: inset 3px 0 0 var(--gt-blue); }
  details.gt-qr-item > summary { cursor: pointer; list-style: none; padding: 7px 12px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
  details.gt-qr-item > summary::-webkit-details-marker { display: none; }
  details.gt-qr-item > summary:hover { background: var(--elevated); }
  .gt-deploy-btn { padding: 2px 8px; border-radius: 5px; border: 1px solid var(--border); background: var(--elevated); color: var(--gt-blue); font-size: 11px; font-weight: 700; }
  .gt-qr-detail { padding: 10px 14px 12px; background: var(--elevated); border-top: 1px solid var(--border); }
  .gt-qr-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; font-size: 12px; margin-top: 6px; }
  @media (max-width: 1020px) {
    .av2-gates { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .av2-wb, .gt-vs-grid, .gt-qr-grid { grid-template-columns: 1fr; }
    .gt-tier-grid, .gt-qk-grid { grid-template-columns: repeat(2, 1fr); }
  }
  @media print {
    .av2-stream-list { max-height: none; overflow: visible; }
    .av2-ctrl, .av2-pager { display: none; }
    section.block { break-inside: avoid; border: 1px solid #999; }
    .fw-banner { break-inside: avoid; border: 1px solid var(--border); border-left: 3px solid var(--source); background: var(--panel); }
  }
"""

_REPORT_JS_BODY = r"""
"use strict";
const state = {
  symQuery: "",
  symKind: "ALL",
  symSeg: "ALL",
  symIssuesOnly: false,
  symOvlOnly: false,
  symSort: "address",
  symAsc: true,
  symPage: 0,
  pageSize: 20,
  selectedSymIdx: null,
  treeTab: "groups",
  compuQuery: "",
  compuUnused: false,
  rlQuery: "",
  rlUnused: false,
  auditCode: "ALL",
  av2Mode: "island",
  av2Sev: "EW",
  av2Gate: "ALL",
  av2Zone: "ALL",
  av2Code: "ALL",
  av2Query: "",
  av2Limit: 50,
  av2SelectedId: null,
  av2InspTab: "forensics",
};

const ESC_MAP = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC_MAP[c]);

const _isNonNumeric = (v) =>
  v === null ||
  v === undefined ||
  typeof v === "boolean" ||
  typeof v === "object" ||
  (typeof v === "string" && !v.trim());

function hasOwn(obj, key) {
  return obj !== null && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key);
}

const FW_STATUS_CLASS = Object.freeze({
  MAPPED: "p-ready",
  PARTIAL: "p-warn",
  MISSING: "p-alert",
  NO_ADDR: "p-dim",
});

function isPaired() {
  return REPORT.firmware !== null && typeof REPORT.firmware === "object" && !Array.isArray(REPORT.firmware);
}

function getFwValue(symIdx, symName) {
  if (!isPaired()) return null;
  const dups = REPORT.firmware.duplicate_symbol_values;
  if (
    dups !== null &&
    typeof dups === "object" &&
    !Array.isArray(dups) &&
    symIdx !== null &&
    symIdx !== undefined
  ) {
    const k = String(symIdx);
    if (hasOwn(dups, k) && dups[k] !== null && typeof dups[k] === "object" && dups[k].name === symName) {
      return dups[k];
    }
  }
  const map = REPORT.firmware.symbol_values;
  if (map !== null && typeof map === "object" && !Array.isArray(map)) {
    const nameKey = String(symName ?? "");
    if (hasOwn(map, nameKey) && map[nameKey] !== null && typeof map[nameKey] === "object") {
      return map[nameKey];
    }
  }
  return null;
}

function fwStatusPill(sv) {
  if (!sv || typeof sv !== "object") {
    return `<span class="pill p-dim">NO_ADDR</span>`;
  }
  const rawSt = String(sv.status || "NO_ADDR").toUpperCase();
  const cls = sv.erased_ff
    ? "p-warn"
    : (hasOwn(FW_STATUS_CLASS, rawSt) ? FW_STATUS_CLASS[rawSt] : "p-dim");
  return `<span class="pill ${cls}">${esc(rawSt)}</span>`;
}

const fmtHex = (v) => {
  if (_isNonNumeric(v)) return "—";
  const num = Number(v);
  if (!Number.isFinite(num)) return "—";
  const sign = num < 0 ? "-" : "";
  return sign + "0x" + Math.abs(Math.trunc(num)).toString(16).toUpperCase().padStart(8, "0");
};

const fmtCsvHex = (v) => {
  if (_isNonNumeric(v)) return "";
  const num = Number(v);
  if (!Number.isFinite(num)) return "";
  const sign = num < 0 ? "-" : "";
  return sign + "0x" + Math.abs(Math.trunc(num)).toString(16).toUpperCase().padStart(8, "0");
};

const fmtShortHex = (v, pad = 2) => {
  if (_isNonNumeric(v)) return "";
  const num = Number(v);
  if (!Number.isFinite(num)) return "";
  const sign = num < 0 ? "-" : "";
  return sign + "0x" + Math.abs(Math.trunc(num)).toString(16).toUpperCase().padStart(pad, "0");
};

const safeNonneg = (v) => {
  if (_isNonNumeric(v)) return 0;
  const num = Number(v);
  return Number.isFinite(num) && num > 0 ? Math.trunc(num) : 0;
};

const cleanCode = (raw) =>
  String(raw ?? "")
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g, "")
    .replace(/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\r\n\u2028\u2029]/g, "")
    .trim();

const ERROR_ISSUE_CODES = new Set([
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
  "AXIS_COUNT_MISMATCH",
  "RAT_FUNC_ZERO_DENOM",
  "FW_CHECKSUM_ERROR",
  "FW_OVERLAP_CONFLICT",
  "CROSS_S19_PARTIAL_OUT_OF_RANGE",
  "CROSS_S19_AXIS_COUNT_MISMATCH",
  "CROSS_S19_FLOAT_NAN_INF",
  "CROSS_S19_AXIS_NOT_MONOTONIC",
]);
const INFO_ISSUE_CODES = new Set([
  "ADDR_OVERLAP_ALIAS",
  "ADDR_BITFIELD_VIEW",
  "ADDR_SUBVIEW",
  "ORPHAN_COMPU",
  "ORPHAN_LAYOUT",
  "ORPHAN_COMPU_TAB",
  "NO_MEMORY_SEGMENTS",
  "FINDINGS_TRUNCATED",
  "FIX_AXIS_WITH_NO_AXIS_PTS",
]);
const ALIAS_OVERLAP_CODES = new Set([
  "ADDR_OVERLAP_ALIAS",
  "ADDR_BITFIELD_VIEW",
  "ADDR_SUBVIEW",
]);
const SEV_PILL_MAP = {
  ERROR: "p-alert",
  WARNING: "p-warn",
  INFO: "p-dim",
};

function issuePillClass(code, sym) {
  const norm = String(code ?? "").trim();
  if (norm === "MISSING_ADDR") {
    return sym && String(sym.section || "").trim().toUpperCase() === "MEASUREMENT"
      ? "p-warn"
      : "p-alert";
  }
  if (ERROR_ISSUE_CODES.has(norm)) return "p-alert";
  if (INFO_ISSUE_CODES.has(norm)) return "p-dim";
  return "p-warn";
}

const fmtBytes = (n) => {
  const num = Number(n);
  if (!Number.isFinite(num)) return "0 B";
  return num >= 1048576
    ? (num / 1048576).toFixed(1) + " MiB"
    : num >= 1024
      ? (num / 1024).toFixed(1) + " KiB"
      : num + " B";
};

const FINITE_LIMIT_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;
const CSV_HEADERS = [
  "name",
  "section",
  "kind",
  "address",
  "length",
  "datatype",
  "segment",
  "memory_region",
  "compu_method",
  "record_layout",
  "unit",
  "lower_limit",
  "upper_limit",
  "groups",
  "functions",
  "issues",
];
const CSV_PAIRED_HEADERS = CSV_HEADERS.concat([
  "fw_status",
  "raw_hex",
  "physical_value",
]);

function isFiniteNumericLimit(val) {
  if (!FINITE_LIMIT_RE.test(val)) return false;
  return Number.isFinite(Number(val));
}

function neutralizeCsvCell(raw, isLimitCol) {
  const s = String(raw ?? "");
  if (!s) return "";
  if (isLimitCol && isFiniteNumericLimit(s)) return s;
  const first = s.charAt(0);
  const trimmed = s.replace(/^[ \t\r\n]+/, "");
  const trimmedFirst = trimmed.charAt(0);
  if (
    first === "=" || first === "+" || first === "-" || first === "@" ||
    first === "\t" || first === "\r" || first === "\n" ||
    trimmedFirst === "=" || trimmedFirst === "+" || trimmedFirst === "-" || trimmedFirst === "@"
  ) {
    return "'" + s;
  }
  return s;
}

function quoteCsvCell(val) {
  const s = String(val);
  if (/[",\r\n]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"';
  }
  return s;
}

function buildCsvSlice(rows) {
  const paired = isPaired();
  const headers = paired ? CSV_PAIRED_HEADERS : CSV_HEADERS;
  const lines = [headers.map(quoteCsvCell).join(",")];
  for (const r of rows) {
    const actionableIssues = (Array.isArray(r.issue_codes) ? r.issue_codes : []).filter(
      (c) => !ALIAS_OVERLAP_CODES.has(String(c ?? "").trim())
    );
    const rawCells = [
      r.name,
      r.section,
      r.kind,
      fmtCsvHex(r.address),
      r.length === null || r.length === undefined || typeof r.length === "boolean" ? "" : String(r.length),
      r.datatype,
      r.segment_name,
      r.memory_region,
      r.compu_method,
      r.record_layout,
      r.unit,
      r.lower_limit,
      r.upper_limit,
      (r.groups || []).join(";"),
      (r.functions || []).join(";"),
      actionableIssues.join(";"),
    ];
    if (paired) {
      const sv = getFwValue(r._origIdx, r.name);
      rawCells.push(
        sv && sv.status !== null && sv.status !== undefined ? sv.status : "",
        sv && sv.raw_hex !== null && sv.raw_hex !== undefined ? sv.raw_hex : "",
        sv && sv.display_value !== null && sv.display_value !== undefined ? sv.display_value : ""
      );
    }
    const encoded = rawCells.map((val, idx) => {
      const isLimit = idx === 11 || idx === 12 || idx === 18;
      return quoteCsvCell(neutralizeCsvCell(val, isLimit));
    });
    lines.push(encoded.join(","));
  }
  return lines.join("\r\n") + "\r\n";
}

function kindPill(k) {
  const cls = ["CURVE", "MAP", "CUBOID", "CUBE_4", "CUBE_5"].includes(k)
    ? "p-accent"
    : k === "MEASUREMENT"
      ? "p-source"
      : k === "AXIS_PTS"
        ? "p-warn"
        : "p-ready";
  return `<span class="pill ${cls}">${esc(k)}</span>`;
}

function renderSegments() {
  const tb = document.getElementById("segTableBody");
  const segList = Array.isArray(REPORT.segments) ? REPORT.segments : [];
  let rows = segList.filter((s) => s && typeof s === "object").map((s) => {
    const baseNum = _isNonNumeric(s.base) ? null : Number(s.base);
    const endNum = _isNonNumeric(s.end) ? null : Number(s.end);
    const sizeVal = safeNonneg(s.size);
    const occBytes = safeNonneg(s.occupied_bytes);
    const ovlCnt = safeNonneg(s.overlap_count);
    const tagCnt = safeNonneg(s.tag_count);
    const endAddr = (baseNum !== null && Number.isFinite(baseNum))
      ? (sizeVal > 0 && endNum !== null && Number.isFinite(endNum) ? Math.max(baseNum, endNum - 1) : baseNum)
      : null;
    return `
    <tr class="clickable" data-filter-seg="${esc(s.name)}">
      <td class="mono"><strong>${esc(s.name)}</strong></td>
      <td class="mono muted">${esc(s.usage)}</td>
      <td><span class="pill ${s.kind === "FLASH" ? "p-source" : "p-dim"}">${esc(s.kind)}</span></td>
      <td class="mono">${fmtHex(baseNum)}</td>
      <td class="mono">${fmtHex(endAddr)}</td>
      <td class="mono">${fmtBytes(sizeVal)}</td>
      <td class="mono">${esc(tagCnt)}</td>
      <td class="mono">${fmtBytes(occBytes)} (${esc(s.occupancy_pct)}%)</td>
      <td>${ovlCnt > 0 ? `<span class="pill p-alert">▲ ${esc(ovlCnt)}</span>` : `<span class="pill p-ready">clean</span>`}</td>
      <td class="mono muted">L${esc(s.line_start)}</td>
    </tr>`;
  }).join("");

  const unmappedList = Array.isArray(REPORT.unmapped_ranges) ? REPORT.unmapped_ranges : [];
  for (const ur of unmappedList) {
    if (!ur || typeof ur !== "object") continue;
    const start = _isNonNumeric(ur.start) ? 0 : (Number.isFinite(Number(ur.start)) ? Math.trunc(Number(ur.start)) : 0);
    const end = _isNonNumeric(ur.end) ? start : (Number.isFinite(Number(ur.end)) ? Math.trunc(Number(ur.end)) : start);
    const endInc = Math.max(start, end - 1);
    const span = Math.max(1, end - start);
    const urCount = safeNonneg(ur.count);
    rows += `
    <tr class="clickable" data-filter-seg="(unmapped)">
      <td class="mono" style="color:var(--warn)"><strong>!UNMAPPED_CLUSTER</strong></td>
      <td class="muted">OUTSIDE</td>
      <td><span class="pill p-warn">UNMAPPED</span></td>
      <td class="mono">${fmtHex(_isNonNumeric(ur.start) ? null : start)}</td>
      <td class="mono">${fmtHex(_isNonNumeric(ur.start) && _isNonNumeric(ur.end) ? null : endInc)}</td>
      <td class="mono">${fmtBytes(span)}</td>
      <td class="mono">${esc(urCount)}</td>
      <td class="muted">outside segments</td>
      <td><span class="pill p-warn">? check</span></td>
      <td class="muted">—</td>
    </tr>`;
  }

  if (!rows) {
    rows = `<tr><td colspan="10" class="muted">No MEMORY_SEGMENT or unmapped clusters declared.</td></tr>`;
  }

  tb.innerHTML = rows;
  tb.querySelectorAll("tr[data-filter-seg]").forEach((tr) => {
    tr.addEventListener("click", () => filterBySegment(tr.dataset.filterSeg));
  });
  document.querySelectorAll(".svg-seg").forEach((g) => {
    g.addEventListener("click", () => filterBySegment(g.dataset.seg));
    g.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        filterBySegment(g.dataset.seg);
      }
    });
  });
}

function filterBySegment(segName) {
  state.symSeg = segName;
  state.symPage = 0;
  const segSel = document.getElementById("symSegSel");
  if (segSel) segSel.value = segName;
  renderSymbols();
  document.getElementById("sec-symbols").scrollIntoView({ behavior: "smooth" });
}

function jumpToSymbol(symName) {
  const found = (REPORT.symbols || []).find((s) => s.name === symName);
  if (!found) return;
  state.symQuery = "";
  state.symKind = "ALL";
  state.symSeg = "ALL";
  state.symIssuesOnly = false;
  state.symOvlOnly = false;
  state.selectedSymIdx = found._origIdx;
  document.getElementById("symSearch").value = "";
  document.getElementById("symKindSel").value = "ALL";
  document.getElementById("symSegSel").value = "ALL";
  document.getElementById("symIssueChip").classList.remove("active");
  document.getElementById("symOvlChip").classList.remove("active");
  const filtered = getFilteredSymbols();
  const idx = filtered.findIndex((s) => s._origIdx === found._origIdx);
  if (idx >= 0) state.symPage = Math.floor(idx / state.pageSize);
  renderSymbols();
  document.getElementById("symDetailDrawer").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function getFilteredSymbols() {
  const q = state.symQuery.trim().toLowerCase();
  const paired = isPaired();
  const list = (REPORT.symbols || []).filter((s) => {
    if (state.symKind !== "ALL" && s.kind !== state.symKind) return false;
    if (state.symSeg !== "ALL" && s.segment_name !== state.symSeg) return false;
    if (state.symIssuesOnly) {
      const actionable = (Array.isArray(s.issue_codes) ? s.issue_codes : []).filter(
        (c) => !ALIAS_OVERLAP_CODES.has(String(c ?? "").trim())
      );
      if (actionable.length === 0) return false;
    }
    if (state.symOvlOnly && !(typeof s.overlap_count !== "boolean" && Number(s.overlap_count) > 0)) return false;
    if (q) {
      const hayParts = [
        s.name,
        s.description,
        fmtHex(s.address),
        s.compu_method,
        s.record_layout,
        s.unit,
        s.module_name,
        (s.groups || []).join(" "),
        (s.functions || []).join(" "),
        (s.issue_codes || []).join(" "),
      ];
      if (paired) {
        const sv = getFwValue(s._origIdx, s.name);
        if (sv) {
          hayParts.push(sv.display_value, sv.status, sv.raw_hex);
        }
      }
      const hay = hayParts.join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const dir = state.symAsc ? 1 : -1;
  list.sort((a, b) => {
    const isNum = state.symSort === "address" || state.symSort === "length";
    const va = a[state.symSort] ?? (isNum ? -1 : "");
    const vb = b[state.symSort] ?? (isNum ? -1 : "");
    if (va < vb) return -1 * dir;
    if (va > vb) return 1 * dir;
    return (a._origIdx ?? 0) - (b._origIdx ?? 0);
  });
  return list;
}

function renderDetailDrawer(sym) {
  const host = document.getElementById("symDetailDrawer");
  if (!sym) {
    host.innerHTML = `<div class="muted">Select any symbol row above to inspect its full technical card, COMPU_METHOD formula, RECORD_LAYOUT, axes, cross-references, and raw A2L snippet.</div>`;
    return;
  }
  const cm = (REPORT.compu_methods || []).find((c) => c.name === sym.compu_method);
  const rl = (REPORT.record_layouts || []).find((r) => r.name === sym.record_layout);
  const axes = sym.axes || [];
  const axesHtml = axes.length
    ? axes.map((ax) => `<div class="mono" style="font-size:11.5px;margin:2px 0">• ${esc(ax)}</div>`).join("")
    : `<span class="muted">Scalar / no axes</span>`;
  const normOvlSev = String(sym.overlap_severity || "").trim().toUpperCase();
  const ovlSevClass = SEV_PILL_MAP[normOvlSev] || "";
  const peers = sym.overlap_with || [];
  const peersHtml = peers.length
    ? peers.map((p) => `<button class="sym-jump" type="button" data-jump="${esc(p)}">${esc(p)}</button>`).join("")
    : (normOvlSev === "INFO"
        ? `<span class="pill p-dim">Alias view</span>`
        : `<span class="pill p-ready">No overlaps</span>`);
  const cmTabHtml = cm && (cm.tab_entries || []).length
    ? `<div class="mono muted" style="font-size:11px;margin-top:4px">${cm.tab_entries.slice(0, 6).map(esc).join(" · ")}</div>`
    : "";

  const extHex = fmtShortHex(sym.address_extension, 2);
  const extStr = (extHex && Number(sym.address_extension) !== 0)
    ? extHex
    : (typeof sym.address_extension === "string" && sym.address_extension.trim() && sym.address_extension.trim() !== "0"
        ? sym.address_extension.trim()
        : "");
  const bitMaskHex = fmtShortHex(sym.bit_mask, 4);
  const bitMaskStr = bitMaskHex || (
    typeof sym.bit_mask === "string" && sym.bit_mask.trim() ? sym.bit_mask.trim() : ""
  );

  const extraMeta = [
    sym.module_name ? `Module: ${sym.module_name}` : "",
    sym.access ? `Access: ${sym.access}` : "",
    sym.virtual ? "VIRTUAL" : "",
    sym.symbol_link ? `Link: ${sym.symbol_link}` : "",
    sym.display_identifier ? `Display: ${sym.display_identifier}` : "",
  ].filter(Boolean).join(" · ");

  const issues = Array.isArray(sym.issue_codes) ? sym.issue_codes : [];
  const statusPillsHtml = issues.length
    ? issues.map((c) => `<span class="pill ${issuePillClass(c, sym)}" style="margin-left:4px">${esc(c)}</span>`).join("")
    : (normOvlSev === "INFO"
        ? `<span class="pill p-dim">ALIAS VIEW</span>`
        : `<span class="pill p-ready">CLEAN</span>`);

  const lenDisplay = (sym.length !== null && sym.length !== undefined && typeof sym.length !== "boolean")
    ? `${esc(sym.length)} B`
    : (sym.size_unknown ? "unknown" : "? B");
  const addrExtHtml = extStr ? ` · Ext: <strong>${esc(extStr)}</strong>` : "";
  const addrTypeHtml = sym.address_type
    ? `<div class="mono" style="font-size:12px">AddrType: ${esc(sym.address_type)}</div>`
    : "";
  const bitMaskHtml = (bitMaskStr || sym.bit_operation)
    ? `<div class="mono" style="font-size:12px">${bitMaskStr ? `BIT_MASK: <strong>${esc(bitMaskStr)}</strong>` : ""}${bitMaskStr && sym.bit_operation ? " · " : ""}${sym.bit_operation ? `BitOp: ${esc(sym.bit_operation)}` : ""}</div>`
    : "";
  const sizeUnknownHtml = sym.size_unknown
    ? `<div class="mono muted" style="font-size:11.5px">Size unknown${sym.size_reason ? `: ${esc(sym.size_reason)}` : ""}</div>`
    : (sym.size_reason ? `<div class="mono muted" style="font-size:11.5px">Size note: ${esc(sym.size_reason)}</div>` : "");
  const ovlSevHtml = normOvlSev
    ? `<div style="margin-top:4px;font-size:12px"><span class="muted">Overlap severity:</span> ${ovlSevClass ? `<span class="pill ${ovlSevClass}">${esc(normOvlSev)}</span>` : `<span class="mono">${esc(normOvlSev)}</span>`}</div>`
    : "";

  let fwCardHtml = "";
  if (isPaired()) {
    const sv = getFwValue(sym._origIdx, sym.name);
    const pillHtml = fwStatusPill(sv);
    const erasedHtml = sv && sv.erased_ff ? ` <span class="pill p-warn">ERASED 0xFF</span>` : "";
    const hasDisp =
      sv &&
      sv.display_value !== null &&
      sv.display_value !== undefined &&
      String(sv.display_value) !== "";
    const dispHtml = hasDisp ? esc(sv.display_value) : "—";
    const presentHtml =
      sv && sv.present_bytes !== null && sv.present_bytes !== undefined
        ? esc(sv.present_bytes)
        : "0";
    const expectedHtml =
      sv && sv.expected_bytes !== null && sv.expected_bytes !== undefined
        ? esc(sv.expected_bytes)
        : "0";
    const rawHexHtml = sv && sv.raw_hex ? esc(sv.raw_hex) : "—";
    const samples = sv && Array.isArray(sv.sample_values) ? sv.sample_values.slice(0, 8) : [];
    const samplesHtml = samples.length
      ? `<div class="mono muted" style="font-size:11.5px;margin-top:4px">Samples : ${samples.map(esc).join(" · ")}</div>`
      : "";
    fwCardHtml = `
      <div class="subcard">
        <h3>Paired Firmware Value</h3>
        <div style="margin-bottom:4px">${pillHtml}${erasedHtml}</div>
        <div class="mono" style="font-size:12px">Value   : <strong>${dispHtml}</strong></div>
        <div class="mono" style="font-size:12px">Coverage: ${presentHtml} / ${expectedHtml} B</div>
        <div class="mono muted" style="font-size:11.5px;word-break:break-all">Raw Hex : ${rawHexHtml}</div>
        ${samplesHtml}
      </div>`;
  }

  host.innerHTML = `
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
      <div>${kindPill(sym.kind)} <strong class="mono" style="font-size:14px;margin-left:6px">${esc(sym.name)}</strong>
        <span class="muted mono" style="margin-left:8px">L${esc(sym.line_start)}..${esc(sym.line_end)}</span></div>
      <div>${statusPillsHtml}</div>
    </div>
    ${sym.description ? `<div class="muted" style="font-style:italic;margin-top:4px">&quot;${esc(sym.description)}&quot;</div>` : ""}
    ${extraMeta ? `<div class="mono muted" style="font-size:11.5px;margin-top:4px">${esc(extraMeta)}</div>` : ""}
    <div class="detail-grid">
      <div class="subcard">
        <h3>Address &amp; Storage</h3>
        <div class="mono" style="font-size:12px">ECU Addr: <strong>${fmtHex(sym.address)}</strong> (${lenDisplay})${addrExtHtml}</div>
        <div class="mono" style="font-size:12px">Segment : ${esc(sym.segment_name)} [${esc(sym.memory_region)}]</div>
        <div class="mono" style="font-size:12px">Datatype: ${esc(sym.datatype || "via RECORD_LAYOUT")} · ${esc(sym.endian || "n/a")}</div>
        ${addrTypeHtml}
        ${bitMaskHtml}
        ${sizeUnknownHtml}
        <div class="mono" style="font-size:12px">Limits  : [${esc(sym.lower_limit)} .. ${esc(sym.upper_limit)}] ${esc(sym.unit)}</div>
      </div>
      <div class="subcard">
        <h3>Conversion &amp; Layout</h3>
        <div class="mono" style="font-size:12px">COMPU : <strong>${esc(sym.compu_method || "NO_COMPU_METHOD")}</strong></div>
        <div class="mono muted" style="font-size:11.5px">${cm ? esc(cm.conversion_type + " · " + cm.formula_summary) : "—"}</div>
        ${cmTabHtml}
        <div class="mono" style="font-size:12px;margin-top:6px">LAYOUT: <strong>${esc(sym.record_layout || "—")}</strong></div>
        <div class="mono muted" style="font-size:11.5px">${rl ? esc(rl.deposit_summary) : "—"}</div>
      </div>
      <div class="subcard">
        <h3>Axes, Groups &amp; Overlaps</h3>
        ${axesHtml}
        <div style="margin-top:6px;font-size:12px"><span class="muted">Groups:</span> ${esc((sym.groups || []).join(", ") || "—")}</div>
        <div style="font-size:12px"><span class="muted">Funcs :</span> ${esc((sym.functions || []).join(", ") || "—")}</div>
        ${ovlSevHtml}
        <div style="margin-top:6px;font-size:12px"><span class="muted">Overlap peers:</span> ${peersHtml}</div>
      </div>${fwCardHtml}
    </div>
    ${sym.raw_snippet ? `<div style="margin-top:10px"><span class="muted mono" style="font-size:11px">RAW A2L BLOCK (L${esc(sym.line_start)}..${esc(sym.line_end)})</span><pre class="a2l-code mono">${esc(sym.raw_snippet)}</pre></div>` : ""}
  `;
  host.querySelectorAll("button[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => jumpToSymbol(btn.dataset.jump));
  });
}

function renderSymbols() {
  const paired = isPaired();
  const filtered = getFilteredSymbols();
  const maxPage = Math.max(0, Math.ceil(filtered.length / state.pageSize) - 1);
  if (state.symPage > maxPage) state.symPage = maxPage;
  const start = state.symPage * state.pageSize;
  const slice = filtered.slice(start, start + state.pageSize);

  const hasSelected =
    state.selectedSymIdx !== null &&
    state.selectedSymIdx !== undefined &&
    filtered.some((s) => s._origIdx === state.selectedSymIdx);
  if (!hasSelected) {
    const pref = slice[0] || null;
    state.selectedSymIdx = pref ? pref._origIdx : null;
  }

  document.getElementById("symCountBadge").textContent = `${filtered.length} / ${(REPORT.symbols || []).length} shown`;
  document.getElementById("symPagerInfo").textContent = filtered.length
    ? `Rows ${start + 1}–${Math.min(filtered.length, start + state.pageSize)} of ${filtered.length} (Page ${state.symPage + 1}/${maxPage + 1})`
    : "No matching symbols";

  const prevBtn = document.getElementById("symPrevBtn");
  const nextBtn = document.getElementById("symNextBtn");
  prevBtn.disabled = state.symPage <= 0;
  nextBtn.disabled = state.symPage >= maxPage;

  const tb = document.getElementById("symTableBody");
  if (!slice.length) {
    tb.innerHTML = `<tr><td colspan="${paired ? 9 : 8}" class="muted">No symbols match the current filter.</td></tr>`;
  } else {
    tb.innerHTML = slice.map((s) => {
      const sel =
        state.selectedSymIdx !== null &&
        state.selectedSymIdx !== undefined &&
        s._origIdx === state.selectedSymIdx
          ? "selected-row"
          : "";
      const codes = Array.isArray(s.issue_codes) ? s.issue_codes : [];
      const flags = codes
        .map((c) => `<span class="pill ${issuePillClass(c, s)}">${esc(String(c ?? "").replace("_ADDR", ""))}</span>`)
        .join(" ");
      const normOvlSev = String(s.overlap_severity || "").trim().toUpperCase();
      const fallbackPill = normOvlSev === "INFO"
        ? `<span class="pill p-dim">ALIAS</span>`
        : `<span class="pill p-ready">OK</span>`;
      const lenStr = s.length !== null && s.length !== undefined && typeof s.length !== "boolean"
        ? esc(s.length) + "B"
        : (s.size_unknown ? "? B" : "—");
      let fwCell = "";
      if (paired) {
        const sv = getFwValue(s._origIdx, s.name);
        const hasDisp =
          sv &&
          sv.display_value !== null &&
          sv.display_value !== undefined &&
          String(sv.display_value) !== "";
        const disp = hasDisp ? esc(sv.display_value) : "—";
        fwCell = `\n          <td>${fwStatusPill(sv)} <span class="mono">${disp}</span></td>`;
      }
      return `
        <tr class="clickable ${sel}" data-sym-idx="${esc(s._origIdx)}" data-sym="${esc(s.name)}">
          <td class="mono"><strong>${esc(s.name)}</strong></td>
          <td>${kindPill(s.kind)}</td>
          <td class="mono">${fmtHex(s.address)}</td>
          <td class="mono">${lenStr}</td>
          <td class="mono ${s.segment_name === "(unmapped)" ? "muted" : ""}">${esc(s.segment_name)}</td>
          <td class="mono muted">${esc(s.compu_method || "—")}</td>
          <td class="mono muted">${esc(s.lower_limit)}..${esc(s.upper_limit)} ${esc(s.unit)}</td>
          <td>${flags || fallbackPill}</td>${fwCell}
        </tr>`;
    }).join("");
  }

  tb.querySelectorAll("tr[data-sym-idx]").forEach((tr) => {
    tr.addEventListener("click", () => {
      const parsed = Number.parseInt(tr.dataset.symIdx, 10);
      if (Number.isInteger(parsed) && parsed >= 0) {
        state.selectedSymIdx = parsed;
        renderSymbols();
      }
    });
  });

  const activeObj =
    state.selectedSymIdx !== null && state.selectedSymIdx !== undefined
      ? (filtered.find((s) => s._origIdx === state.selectedSymIdx) || null)
      : null;
  renderDetailDrawer(activeObj);
}

function renderHierarchy() {
  const host = document.getElementById("hierarchyHost");
  const items = state.treeTab === "groups" ? (REPORT.groups || []) : (REPORT.functions || []);
  if (!items.length) {
    const label = state.treeTab === "groups" ? "GROUP" : "FUNCTION";
    host.innerHTML = `<p class="muted">No ${label} blocks declared.</p>`;
    return;
  }
  host.innerHTML = items.map((n, i) => {
    const pills = (list, lbl) => list.length
      ? `<div style="margin-top:6px"><span class="muted" style="font-size:11px">${esc(lbl)} (${list.length}): </span>` +
        list.map((s) => `<button class="sym-jump" type="button" data-jump="${esc(s)}">${esc(s)}</button>`).join("") +
        `</div>`
      : "";
    const children = n.children || [];
    const sub = children.length
      ? `<div class="muted" style="font-size:12px;margin-top:4px">Sub-nodes: <span class="mono">${esc(children.join(", "))}</span></div>`
      : "";
    const rootTag = n.is_root ? `<span class="pill p-accent" style="margin-left:6px">ROOT</span>` : "";
    return `
      <details class="tree-card" ${i < 3 ? "open" : ""}>
        <summary class="mono">${esc(n.name)} ${rootTag} <span class="muted" style="font-weight:400;margin-left:8px">${esc(n.description)} (L${esc(n.line_start)})</span></summary>
        ${sub}
        ${pills(n.def_chars || [], "DEF_CHARACTERISTIC")}
        ${pills(n.ref_chars || [], "REF_CHARACTERISTIC")}
        ${pills(n.in_meas || [], "IN_MEASUREMENT")}
        ${pills(n.out_meas || [], "OUT_MEASUREMENT")}
        ${pills(n.ref_meas || [], "REF_MEASUREMENT")}
      </details>`;
  }).join("");
  host.querySelectorAll("button[data-jump]").forEach((b) => {
    b.addEventListener("click", () => jumpToSymbol(b.dataset.jump));
  });
}

function renderCompu() {
  const q = state.compuQuery.trim().toLowerCase();
  const list = (REPORT.compu_methods || []).filter((c) => {
    if (state.compuUnused && !c.unused) return false;
    if (q) {
      const hay = [c.name, c.conversion_type, c.formula_summary, c.unit, c.tab_ref, (c.tab_entries || []).join(" ")].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const body = document.getElementById("compuBody");
  if (!list.length) {
    body.innerHTML = `<tr><td colspan="6" class="muted">No COMPU_METHOD entries match the current filter.</td></tr>`;
    return;
  }
  body.innerHTML = list.map((c) => {
    const entries = c.tab_entries || [];
    const tabHtml = entries.length
      ? `<div class="muted" style="font-size:11px">${entries.slice(0, 5).map(esc).join(" · ")}${entries.length > 5 ? ` (+${entries.length - 5} more)` : ""}</div>`
      : "";
    return `
    <tr>
      <td class="mono"><strong>${esc(c.name)}</strong></td>
      <td><span class="pill p-source">${esc(c.conversion_type)}</span></td>
      <td class="mono">${esc(c.formula_summary)}${tabHtml}</td>
      <td class="mono muted">${esc(c.unit || "—")} ${esc(c.format_str)}</td>
      <td class="mono">${esc(c.ref_count)}</td>
      <td>${c.unused ? `<span class="pill p-warn">ORPHAN</span>` : `<span class="pill p-ready">USED</span>`}</td>
    </tr>`;
  }).join("");
}

function renderLayouts() {
  const q = state.rlQuery.trim().toLowerCase();
  const list = (REPORT.record_layouts || []).filter((r) => {
    if (state.rlUnused && !r.unused) return false;
    if (q && !(r.name + " " + r.deposit_summary + " " + (r.fields || []).join(" ")).toLowerCase().includes(q)) return false;
    return true;
  });
  const body = document.getElementById("rlBody");
  if (!list.length) {
    body.innerHTML = `<tr><td colspan="5" class="muted">No RECORD_LAYOUT entries match the current filter.</td></tr>`;
    return;
  }
  body.innerHTML = list.map((r) => `
    <tr>
      <td class="mono"><strong>${esc(r.name)}</strong></td>
      <td class="mono">${esc(r.deposit_summary)}</td>
      <td class="mono muted" style="font-size:11px">${(r.fields || []).slice(0, 3).map(esc).join(" | ") || "—"}</td>
      <td class="mono">${esc(r.ref_count)}</td>
      <td>${r.unused ? `<span class="pill p-warn">ORPHAN</span>` : `<span class="pill p-ready">USED</span>`}</td>
    </tr>`).join("");
}

function renderProtocol() {
  const p = REPORT.protocol || {};
  const xcpRows = Object.entries(p.xcp_can || {}).map(([k, v]) =>
    `<tr><td class="mono muted">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`
  ).join("") || `<tr><td colspan="2" class="muted">No XCP_ON_CAN block declared</td></tr>`;
  const events = p.events || [];
  document.getElementById("protoCards").innerHTML = `
    <div class="subcard">
      <h3>XCP_ON_CAN Transport</h3>
      <table><tbody>${xcpRows}</tbody></table>
    </div>
    <div class="subcard">
      <h3>Protocol Layer, DAQ &amp; Events</h3>
      <div class="mono" style="font-size:12px"><strong>PROTOCOL_LAYER:</strong> ${esc(p.protocol_layer || "—")}</div>
      <div class="mono" style="font-size:12px;margin-top:6px"><strong>DAQ:</strong> ${esc(p.daq_summary || "—")}</div>
      <div class="mono" style="font-size:12px;margin-top:6px"><strong>EVENTS:</strong> ${events.length ? events.map(esc).join(" · ") : "none"}</div>
      <div class="mono muted" style="font-size:12px;margin-top:8px">TYPEDEF=${esc(p.typedef_count ?? 0)} · INSTANCE=${esc(p.instance_count ?? 0)} · BLOB=${esc(p.blob_count ?? 0)} · TRANSFORMER=${esc(p.transformer_count ?? 0)}</div>
    </div>`;
  const adv = p.advanced_items || [];
  document.getElementById("advBody").innerHTML = adv.map((a) => `
    <tr>
      <td><span class="pill p-accent">${esc(a.kind ?? "")}</span></td>
      <td class="mono"><strong>${esc(a.name ?? "")}</strong></td>
      <td class="muted">${esc(a.description || "—")}</td>
      <td class="mono muted">L${esc(a.line ?? "")}</td>
    </tr>`).join("") || `<tr><td colspan="4" class="muted">None declared</td></tr>`;
}

function renderAudit() {
  const meta = REPORT.meta || {};
  const codes = meta.code_counts || {};
  const sevCounts = meta.sev_counts || {};
  const rawFindings = Array.isArray(REPORT.findings) ? REPORT.findings : [];
  const findings = rawFindings.filter(
    (f) => f !== null && typeof f === "object" && ("severity" in f || "code" in f)
  );

  const codeRank = Object.create(null);
  const rankOf = (sev, code) => {
    const ns = cleanCode(sev).toUpperCase();
    const nc = cleanCode(code);
    if (ns === "ERROR" || nc === "ADDR_OVERLAP") return 0;
    if (ns === "WARNING") return 1;
    return 2;
  };
  for (const f of findings) {
    const c = cleanCode(f.code);
    if (!c) continue;
    const r = rankOf(f.severity, c);
    if (codeRank[c] === undefined || r < codeRank[c]) codeRank[c] = r;
  }

  const chipHost = document.getElementById("auditChips");
  const allCodes = ["ALL", ...Object.keys(codes)];
  chipHost.innerHTML = allCodes.map((c) => {
    const cnt = c === "ALL" ? findings.length : codes[c];
    const act = state.auditCode === c ? "active" : "";
    let extra = "";
    if (c !== "ALL") {
      const r = codeRank[c] !== undefined
        ? codeRank[c]
        : (ERROR_ISSUE_CODES.has(c) ? 0 : (INFO_ISSUE_CODES.has(c) ? 2 : 1));
      extra = r === 0 ? "alert" : (r === 1 ? "warn" : "");
    }
    return `<button class="chip ${extra} ${act}" type="button" data-acode="${esc(c)}">${esc(c)} (${esc(cnt)})</button>`;
  }).join("");
  chipHost.querySelectorAll("button[data-acode]").forEach((b) => {
    b.addEventListener("click", () => {
      state.auditCode = b.dataset.acode;
      renderAudit();
    });
  });

  const eCnt = safeNonneg(sevCounts.ERROR);
  const wCnt = safeNonneg(sevCounts.WARNING);
  const iCnt = safeNonneg(sevCounts.INFO);
  const ovlPairs = safeNonneg(meta.total_overlap_pairs);
  const ovlSyms = safeNonneg(meta.actionable_overlap_symbols);
  const aliasPairs = safeNonneg(meta.total_alias_pairs);
  const aliasSyms = safeNonneg(meta.alias_overlap_symbols);
  const parseErrs = safeNonneg(meta.total_parse_errors);
  const summaryEl = document.getElementById("auditSummary");
  if (summaryEl) {
    const parts = [
      `${eCnt} ERROR, ${wCnt} WARNING, ${iCnt} INFO`,
      `Overlaps: ${ovlPairs} pair(s) (${ovlSyms} sym(s))`,
      `Aliases: ${aliasPairs} pair(s) (${aliasSyms} sym(s))`,
      `Parse errors: ${parseErrs}`,
    ];
    if (meta.has_truncation) parts.push("Finding rows capped at display limits");
    summaryEl.innerHTML = esc(parts.join(" · "));
  }

  const list = findings.filter(
    (f) => state.auditCode === "ALL" || cleanCode(f.code) === state.auditCode
  );
  document.getElementById("auditCount").textContent = `${list.length} finding(s)`;
  const symNameSet = new Set(
    (Array.isArray(REPORT.symbols) ? REPORT.symbols : [])
      .filter((s) => s && typeof s === "object")
      .map((s) => s.name)
  );
  const body = document.getElementById("auditBody");

  if (!list.length) {
    const hasTotals = ovlPairs > 0 || aliasPairs > 0 || parseErrs > 0 || ovlSyms > 0 || aliasSyms > 0;
    const emptyMsg = findings.length > 0
      ? "No findings match the selected code."
      : (hasTotals ? "No individual audit finding rows recorded." : "No audit findings — report is clean.");
    body.innerHTML = `<tr><td colspan="5" class="muted">${esc(emptyMsg)}</td></tr>`;
    renderAuditV2();
    return;
  }

  const maxRows = 250;
  let rowsHtml = list.slice(0, maxRows).map((f) => {
    const normSev = cleanCode(f.severity).toUpperCase();
    const normCode = cleanCode(f.code);
    const sc = (normSev === "ERROR" || normCode === "ADDR_OVERLAP")
      ? "p-alert"
      : (normSev === "WARNING" ? "p-warn" : "p-dim");
    const symCell = f.symbol && symNameSet.has(f.symbol)
      ? `<button class="sym-jump" type="button" data-jump="${esc(f.symbol)}">${esc(f.symbol)}</button>`
      : `<span class="mono">${esc(f.symbol || "—")}</span>`;
    return `
      <tr>
        <td><span class="pill ${sc}">${esc(f.severity)}</span></td>
        <td class="mono">${esc(f.code)}</td>
        <td>${symCell}</td>
        <td class="mono muted">${fmtHex(f.address)}</td>
        <td>${esc(f.message)}</td>
      </tr>`;
  }).join("");

  if (list.length > maxRows) {
    rowsHtml += `<tr><td colspan="5" class="muted">Showing first ${maxRows} of ${list.length} findings — use Download Full JSON for the complete list.</td></tr>`;
  }

  body.innerHTML = rowsHtml;
  body.querySelectorAll("button[data-jump]").forEach((b) => {
    b.addEventListener("click", () => jumpToSymbol(b.dataset.jump));
  });
  renderAuditV2();
}

function av2RecommendedAction(code, tag) {
  const t = String(tag || "");
  if (t.startsWith("PROVEN_DATATYPE_")) {
    return "S19 header confirms declared dimensions: update A2L RECORD_LAYOUT datatype width to match ELF element size before allowing calibration writes.";
  }
  if (t.startsWith("PROVEN_AXIS_DIM_")) {
    return "S19 header proves smaller runtime array dimensions: update A2L AXIS_DESCR point counts to match compiled C array dimensions.";
  }
  if (t === "PROVEN_NO_INLINE_HEADER") {
    return "S19 proves C object has no inline NO_AXIS_PTS header: switch RECORD_LAYOUT to a headerless FNC_VALUES layout.";
  }
  const map = {
    ADDR_OVERLAP_PARTIAL: "Inspect linker .map size vs A2L RECORD_LAYOUT and axis dimensions; verify S19 boundary bytes before allowing writes.",
    ADDR_OVERLAP_BITFIELD_RW: "Spot-check container word + bit-flag pairs; normal for switch-word calibration (avoid editing both simultaneously).",
    ADDR_OVERLAP_CAL_EXACT: "Spot-check exact collision; add shared SYMBOL_LINK if intentional alias/union.",
    ADDR_OVERLAP_PARTIAL_MEAS: "Read-only RAM view overlap; add SYMBOL_LINK struct paths to downgrade to INFO subviews.",
    AXIS_COUNT_MISMATCH: "Fix AXIS_DESCR block count to match CURVE(1)/MAP(2)/CUBOID(3)/CUBE_4(4)/CUBE_5(5).",
    RAT_FUNC_ZERO_DENOM: "Fix COMPU_METHOD COEFFS so denominator (d, e, f) is non-zero.",
    LIMIT_EXCEEDS_DATATYPE: "Tighten LOWER_LIMIT..UPPER_LIMIT to fit the integer datatype range.",
    UNALIGNED_ADDRESS: "Verify ECU address against MOD_COMMON / RECORD_LAYOUT ALIGNMENT_* requirements.",
    FIX_AXIS_WITH_NO_AXIS_PTS: "Confirm C struct physically stores inline NO_AXIS_PTS_* headers alongside FIX_AXIS.",
    FW_CHECKSUM_ERROR: "Regenerate firmware S19/HEX image — invalid record checksums detected.",
    FW_OVERLAP_CONFLICT: "Fix linker script or S19/HEX merge pipeline — conflicting data records at same address.",
    CROSS_S19_PARTIAL_OUT_OF_RANGE: "Symbol span crosses firmware segment boundary — verify A2L length and flash build coverage.",
    CROSS_S19_AXIS_COUNT_MISMATCH: "Reconcile stored NO_AXIS_PTS value in Flash against A2L AXIS_DESCR max points.",
    CROSS_S19_FLOAT_NAN_INF: "Replace non-finite IEEE float in Flash with a valid calibrated value before flashing ECU.",
    CROSS_S19_AXIS_NOT_MONOTONIC: "Repair non-monotonic AXIS_PTS breakpoints in Flash — breaks binary-search interpolation.",
    CROSS_S19_ALL_FF_ERASED: "Confirm whether 100% 0xFF flash region is intentionally unused or unprogrammed.",
    CROSS_S19_VALUE_OUT_OF_LIMITS: "Review decoded physical Flash value against A2L LOWER_LIMIT..UPPER_LIMIT.",
    CROSS_S19_INVALID_ENUM: "Verify raw integer value in Flash against COMPU_VTAB enumeration.",
  };
  return hasOwn(map, code) ? map[code] : "Review finding details against linker .map and A2L generator configuration.";
}

function av2ClusterZone(cl, segments) {
  const addr = cl && cl.addr_start;
  if (addr === null || addr === undefined || !Number.isFinite(Number(addr))) {
    return "GLOBAL";
  }
  const num = Number(addr);
  for (const seg of segments) {
    if (seg && Number(seg.base) <= num && num < Number(seg.end)) {
      return String(seg.name || "(segment)");
    }
  }
  return "(unmapped)";
}

function buildAuditClustersCsv(clusters) {
  const hdr = [
    "cluster_id",
    "severity",
    "domain",
    "code",
    "root_cause_tag",
    "raw_finding_count",
    "primary_symbol",
    "record_layout",
    "addr_start",
    "addr_end",
    "headline",
    "affected_symbols",
    "forensics",
  ];
  const lines = [hdr.join(",")];
  for (const cl of clusters || []) {
    if (!cl || typeof cl !== "object") continue;
    const row = [
      cl.cluster_id || "",
      cl.severity || "",
      cl.domain || "",
      cl.code || "",
      cl.root_cause_tag || "",
      String(safeNonneg(cl.raw_finding_count)),
      cl.primary_symbol || "",
      cl.record_layout || "",
      cl.addr_start !== null && cl.addr_start !== undefined ? fmtHex(cl.addr_start) : "",
      cl.addr_end !== null && cl.addr_end !== undefined ? fmtHex(cl.addr_end) : "",
      cl.headline || "",
      Array.isArray(cl.affected_symbols) ? cl.affected_symbols.join(";") : "",
      Array.isArray(cl.forensics_summary) ? cl.forensics_summary.join(" | ") : "",
    ].map((v) => quoteCsvCell(neutralizeCsvCell(v, false)));
    lines.push(row.join(","));
  }
  return lines.join("\r\n") + "\r\n";
}

function av2GetFilteredClusters(av2) {
  const segments = Array.isArray(REPORT.segments) ? REPORT.segments : [];
  const src = state.av2Mode === "pattern"
    ? (Array.isArray(av2.pattern_clusters) ? av2.pattern_clusters : [])
    : (Array.isArray(av2.island_clusters) ? av2.island_clusters : []);
  const q = String(state.av2Query || "").trim().toLowerCase();
  return src.filter((cl) => {
    if (!cl || typeof cl !== "object") return false;
    const sev = String(cl.severity || "").toUpperCase();
    if (state.av2Sev === "ERROR" && sev !== "ERROR") return false;
    if (state.av2Sev === "EW" && sev !== "ERROR" && sev !== "WARNING") return false;
    if (state.av2Gate !== "ALL" && String(cl.domain || "") !== state.av2Gate) return false;
    if (state.av2Code !== "ALL" && String(cl.code || "") !== state.av2Code) return false;
    if (state.av2Zone !== "ALL" && av2ClusterZone(cl, segments) !== state.av2Zone) return false;
    if (q) {
      const hay = [
        cl.cluster_id,
        cl.code,
        cl.primary_symbol,
        cl.record_layout,
        cl.headline,
        cl.root_cause_tag,
        cl.addr_start !== null && cl.addr_start !== undefined ? fmtHex(cl.addr_start) : "",
        ...(Array.isArray(cl.affected_symbols) ? cl.affected_symbols : []),
        ...(Array.isArray(cl.forensics_summary) ? cl.forensics_summary : []),
      ].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function renderAuditV2() {
  const root = document.getElementById("auditV2Root");
  const rawWrap = document.getElementById("auditRawWrap");
  const av2 = REPORT.audit_summary;
  if (!root) return;
  if (!av2 || typeof av2 !== "object") {
    root.classList.add("av2-hidden");
    if (rawWrap) rawWrap.classList.remove("av2-hidden");
    return;
  }
  root.classList.remove("av2-hidden");

  const verdictEl = document.getElementById("auditVerdict");
  if (verdictEl) {
    const v = String(av2.overall_verdict || "PASS").toUpperCase();
    verdictEl.className = `av2-verdict av2-v-${v === "BLOCK" || v === "WARN" ? v : "PASS"}`;
    verdictEl.textContent = v;
  }

  // 1) 5-Domain Verification Gate Strip
  const gatesHost = document.getElementById("auditGatesStrip");
  const gates = Array.isArray(av2.gates) ? av2.gates : [];
  if (gatesHost) {
    gatesHost.innerHTML = gates.map((g) => {
      const dom = String(g.domain || "");
      const st = String(g.status || "PASS").toUpperCase();
      const act = state.av2Gate === dom ? "active" : "";
      const stCls = st === "BLOCK" ? "p-alert" : (st === "WARN" ? "p-warn" : "p-ready");
      const capTxt = safeNonneg(g.truncated_detail_rows) > 0
        ? ` · ${safeNonneg(g.truncated_detail_rows)} capped`
        : "";
      return `<button type="button" class="av2-gate g-${esc(st)} ${act}" data-gate="${esc(dom)}">` +
        `<div class="av2-gate-top"><span class="av2-gate-name mono">${esc(dom)}</span><span class="pill ${stCls}">${esc(st)}</span></div>` +
        `<div class="av2-gate-nums mono">E:${safeNonneg(g.error_count)} W:${safeNonneg(g.warning_count)} I:${safeNonneg(g.info_count)} · ${safeNonneg(g.actionable_clusters)} cl.${esc(capTxt)}</div>` +
        `</button>`;
    }).join("");
    gatesHost.querySelectorAll("button[data-gate]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const d = btn.dataset.gate;
        state.av2Gate = state.av2Gate === d ? "ALL" : d;
        state.av2Limit = 50;
        if (state.av2Mode === "ledger" || state.av2Mode === "raw") state.av2Mode = "island";
        renderAuditV2();
      });
    });
  }

  // 2) Spatial Memory Atlas Zone Bar (segments + unmapped + dedicated Global / Unaddressed)
  const atlasHost = document.getElementById("auditAtlasBar");
  const segments = Array.isArray(REPORT.segments) ? REPORT.segments : [];
  const allIslands = Array.isArray(av2.island_clusters) ? av2.island_clusters : [];
  const zoneCounts = Object.create(null);
  for (const cl of allIslands) {
    const z = av2ClusterZone(cl, segments);
    if (!zoneCounts[z]) zoneCounts[z] = { err: 0, warn: 0, total: 0 };
    zoneCounts[z].total++;
    if (cl.severity === "ERROR") zoneCounts[z].err++;
    else if (cl.severity === "WARNING") zoneCounts[z].warn++;
  }
  if (atlasHost) {
    const zoneOrder = ["ALL"];
    for (const seg of segments) {
      const nm = String(seg.name || "");
      if (nm && !zoneOrder.includes(nm)) zoneOrder.push(nm);
    }
    if (zoneCounts["(unmapped)"]) zoneOrder.push("(unmapped)");
    zoneOrder.push("GLOBAL");
    let zHtml = `<span class="av2-atlas-lbl">Spatial Atlas</span>`;
    for (const z of zoneOrder) {
      const zc = zoneCounts[z] || { err: 0, warn: 0, total: 0 };
      const label = z === "ALL" ? "All Zones" : (z === "GLOBAL" ? "(Global / Unaddressed)" : z);
      const act = state.av2Zone === z ? "active" : "";
      const heat = z !== "ALL" ? (zc.err > 0 ? "z-err" : (zc.warn > 0 ? "z-warn" : "")) : "";
      const badge = z === "ALL"
        ? `${allIslands.length}`
        : `E:${zc.err} W:${zc.warn}`;
      zHtml += `<button type="button" class="av2-zone ${heat} ${act}" data-zone="${esc(z)}"><span>${esc(label)}</span><span class="mono muted" style="font-size:10.5px">${esc(badge)}</span></button>`;
    }
    atlasHost.innerHTML = zHtml;
    atlasHost.querySelectorAll("button[data-zone]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.av2Zone = btn.dataset.zone;
        state.av2Limit = 50;
        if (state.av2Mode === "ledger" || state.av2Mode === "raw") state.av2Mode = "island";
        renderAuditV2();
      });
    });
  }

  // Sync mode & severity control button active states
  const modeBtns = {
    island: "av2ModeIsland",
    pattern: "av2ModePattern",
    ledger: "av2ModeLedger",
    raw: "av2ModeRaw",
  };
  for (const [m, id] of Object.entries(modeBtns)) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("active", state.av2Mode === m);
  }
  const sevBtns = { ERROR: "av2SevErr", EW: "av2SevEw", ALL: "av2SevAll" };
  for (const [s, id] of Object.entries(sevBtns)) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("active", state.av2Sev === s);
  }

  const wbEl = document.getElementById("av2Workbench");
  const ledgerEl = document.getElementById("av2LedgerWrap");
  if (wbEl) wbEl.classList.toggle("av2-hidden", state.av2Mode !== "island" && state.av2Mode !== "pattern");
  if (ledgerEl) ledgerEl.classList.toggle("av2-hidden", state.av2Mode !== "ledger");
  if (rawWrap) rawWrap.classList.toggle("av2-hidden", state.av2Mode !== "raw");

  // 3) Always update Untruncated Code Accounting Ledger
  const ledgerBody = document.getElementById("av2LedgerBody");
  if (ledgerBody) {
    const rawByCode = av2.raw_counts_by_code || {};
    const truncByCode = av2.truncated_by_code || {};
    const clByCode = Object.create(null);
    const metaByCode = Object.create(null);
    for (const cl of allIslands) {
      const c = String(cl.code || "");
      clByCode[c] = (clByCode[c] || 0) + 1;
      if (!metaByCode[c]) metaByCode[c] = { sev: cl.severity, dom: cl.domain };
    }
    const entries = Object.entries(rawByCode);
    if (!entries.length) {
      ledgerBody.innerHTML = `<tr><td colspan="6" class="muted">Zero findings across all domains — clean audit.</td></tr>`;
    } else {
      ledgerBody.innerHTML = entries.map(([code, rawCnt]) => {
        const m = metaByCode[code] || {
          sev: ERROR_ISSUE_CODES.has(code) ? "ERROR" : (INFO_ISSUE_CODES.has(code) ? "INFO" : "WARNING"),
          dom: "A2L_STRUCTURE",
        };
        const sc = m.sev === "ERROR" ? "p-alert" : (m.sev === "WARNING" ? "p-warn" : "p-dim");
        const bCls = m.sev === "ERROR" ? "alert" : (m.sev === "WARNING" ? "warn" : "");
        const capped = safeNonneg(truncByCode[code]);
        return `<tr>` +
          `<td><span class="pill ${sc}">${esc(m.sev)}</span></td>` +
          `<td class="mono muted">${esc(m.dom)}</td>` +
          `<td><button type="button" class="sym-jump mono ${bCls}" data-lcode="${esc(code)}">${esc(code)}</button></td>` +
          `<td class="mono">${safeNonneg(rawCnt)}</td>` +
          `<td class="mono">${safeNonneg(clByCode[code])}</td>` +
          `<td class="mono ${capped > 0 ? "muted" : ""}">${capped > 0 ? `${capped} omitted` : "0"}</td>` +
          `</tr>`;
      }).join("");
      ledgerBody.querySelectorAll("button[data-lcode]").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.av2Code = btn.dataset.lcode;
          state.av2Sev = "ALL";
          state.av2Mode = "island";
          state.av2Limit = 50;
          renderAuditV2();
        });
      });
    }
  }

  // 4) Split Workbench: Left Actionable Defect Stream + Right 3-Tab Forensic Inspector
  const filtered = av2GetFilteredClusters(av2);
  const streamMeta = document.getElementById("av2StreamMeta");
  const streamList = document.getElementById("av2StreamList");
  const pagerEl = document.getElementById("av2Pager");
  const shown = filtered.slice(0, state.av2Limit);

  if (streamMeta) {
    const activeTags = [];
    if (state.av2Gate !== "ALL") activeTags.push(`gate=${state.av2Gate}`);
    if (state.av2Zone !== "ALL") activeTags.push(`zone=${state.av2Zone}`);
    if (state.av2Code !== "ALL") activeTags.push(`code=${state.av2Code}`);
    const tagTxt = activeTags.length ? ` · [${activeTags.join(", ")}]` : "";
    streamMeta.textContent = `Showing 1..${shown.length} of ${filtered.length} cluster(s)${tagTxt}`;
  }

  if (!filtered.some((c) => c.cluster_id === state.av2SelectedId)) {
    state.av2SelectedId = filtered.length ? filtered[0].cluster_id : null;
  }

  if (streamList) {
    if (!shown.length) {
      streamList.innerHTML = `<div class="muted" style="padding:14px">No actionable clusters match the active filters.</div>`;
    } else {
      streamList.innerHTML = shown.map((cl) => {
        const sev = String(cl.severity || "INFO").toUpperCase();
        const sc = sev === "ERROR" ? "p-alert" : (sev === "WARNING" ? "p-warn" : "p-dim");
        const sel = cl.cluster_id === state.av2SelectedId ? "selected" : "";
        const spanTxt = cl.addr_start !== null && cl.addr_start !== undefined
          ? `${fmtHex(cl.addr_start)}${cl.addr_end && cl.addr_end > cl.addr_start ? ".." + fmtHex(cl.addr_end) : ""}`
          : "(global)";
        const tagBadge = cl.root_cause_tag && cl.root_cause_tag !== cl.code
          ? `<span class="pill p-source">${esc(cl.root_cause_tag)}</span>`
          : "";
        return `<button type="button" class="av2-card c-${esc(sev)} ${sel}" data-cid="${esc(cl.cluster_id)}">` +
          `<div class="av2-card-top"><span class="pill ${sc}">${esc(sev)}</span><span class="mono" style="font-size:11px;font-weight:700">${esc(cl.cluster_id)}</span><span class="mono muted" style="font-size:11px">${esc(cl.code)}</span>${tagBadge}</div>` +
          `<div class="av2-card-hl">${esc(cl.headline)}</div>` +
          `<div class="av2-card-meta mono"><span>${safeNonneg(cl.raw_finding_count)} raw row(s)</span><span>${esc(cl.domain)}</span><span>${esc(spanTxt)}</span></div>` +
          `</button>`;
      }).join("");
      streamList.querySelectorAll("button[data-cid]").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.av2SelectedId = btn.dataset.cid;
          renderAuditV2();
        });
      });
    }
  }

  if (pagerEl) {
    if (shown.length < filtered.length) {
      pagerEl.innerHTML = `<span class="muted mono">${filtered.length - shown.length} more cluster(s)</span>` +
        `<div style="display:flex;gap:6px"><button type="button" class="btn" id="av2LoadMoreBtn">Load +50</button><button type="button" class="btn" id="av2ShowAllBtn">Show All (${filtered.length})</button></div>`;
      const lm = document.getElementById("av2LoadMoreBtn");
      const sa = document.getElementById("av2ShowAllBtn");
      if (lm) lm.addEventListener("click", () => { state.av2Limit += 50; renderAuditV2(); });
      if (sa) sa.addEventListener("click", () => { state.av2Limit = filtered.length; renderAuditV2(); });
    } else {
      pagerEl.innerHTML = `<span class="muted mono">${filtered.length ? `All ${filtered.length} cluster(s) displayed` : ""}</span>`;
    }
  }

  // 5) Right 3-Tab Forensic Inspector
  const inspHost = document.getElementById("av2Inspector");
  if (!inspHost) return;
  const selCl = filtered.find((c) => c.cluster_id === state.av2SelectedId) || null;
  if (!selCl) {
    inspHost.innerHTML = `<div class="muted" style="padding:16px">Select a cluster on the left to inspect forensics, underlying findings, and A2L metadata.</div>`;
    return;
  }

  const symByName = Object.create(null);
  for (const s of (Array.isArray(REPORT.symbols) ? REPORT.symbols : [])) {
    if (s && s.name && !symByName[s.name]) symByName[s.name] = s;
  }
  const rlByName = Object.create(null);
  for (const r of (Array.isArray(REPORT.record_layouts) ? REPORT.record_layouts : [])) {
    if (r && r.name && !rlByName[r.name]) rlByName[r.name] = r;
  }
  const pSym = symByName[selCl.primary_symbol] || null;
  const pRl = pSym && pSym.record_layout ? rlByName[pSym.record_layout] : (selCl.record_layout ? rlByName[selCl.record_layout] : null);

  const sev = String(selCl.severity || "INFO").toUpperCase();
  const sc = sev === "ERROR" ? "p-alert" : (sev === "WARNING" ? "p-warn" : "p-dim");
  const tabHtml = `<div class="av2-insp-tabs">` +
    `<button type="button" class="chip ${state.av2InspTab === "forensics" ? "active" : ""}" data-itab="forensics">1. Forensics &amp; Geometry</button>` +
    `<button type="button" class="chip ${state.av2InspTab === "raw" ? "active" : ""}" data-itab="raw">2. Underlying Findings (${(selCl.sample_findings || []).length}/${safeNonneg(selCl.raw_finding_count)})</button>` +
    `<button type="button" class="chip ${state.av2InspTab === "meta" ? "active" : ""}" data-itab="meta">3. A2L Symbol &amp; Layout</button>` +
    `</div>`;

  let bodyHtml = "";
  if (state.av2InspTab === "forensics") {
    const hints = Array.isArray(selCl.forensics_summary) ? selCl.forensics_summary : [];
    const proofsHtml = hints.map((h) => {
      const isS19 = String(h).includes("S19 PROVES") || String(h).includes("EXACT ");
      return `<div class="av2-proof ${isS19 ? "" : "p-info-box"} mono">${esc(h)}</div>`;
    }).join("");

    // Flash geometry bar for partial overlaps when primary + peer symbols are available
    let geomHtml = "";
    const aff = Array.isArray(selCl.affected_symbols) ? selCl.affected_symbols : [];
    if (selCl.code === "ADDR_OVERLAP_PARTIAL" && aff.length >= 2) {
      const resolvedSyms = aff
        .map((n) => symByName[n])
        .filter((s) => s && s.address !== null && s.address !== undefined && s.length > 0)
        .sort((a, b) => Number(a.address) - Number(b.address));
      if (resolvedSyms.length >= 2) {
        const s0 = resolvedSyms[0];
        const s1 = resolvedSyms[1];
        const gap = Math.max(0, Number(s1.address) - Number(s0.address));
        const a2lLen = Number(s0.length);
        const overrun = Math.max(0, (Number(s0.address) + a2lLen) - Number(s1.address));
        if (a2lLen > 0 && overrun > 0) {
          const okPct = Math.max(0, Math.min(100, Math.round((gap / a2lLen) * 100)));
          const ovPct = 100 - okPct;
          geomHtml = `<div class="av2-geom">` +
            `<div class="mono" style="font-size:11.5px;font-weight:700">Flash Geometry: ${esc(s0.name)} (${a2lLen} B) vs ${esc(s1.name)} @ ${fmtHex(s1.address)}</div>` +
            `<div class="av2-geom-track"><div class="av2-geom-ok" style="width:${okPct}%"></div><div class="av2-geom-ov" style="width:${ovPct}%"></div></div>` +
            `<div class="mono muted" style="font-size:11px">Linker gap: ${gap} B (${okPct}%) · Overrun: ${overrun} B (${ovPct}%)</div>` +
            `</div>`;
        }
      }
    }

    const affHtml = aff.length
      ? `<div style="margin-top:10px"><div class="muted" style="font-size:11.5px;margin-bottom:5px">Affected Symbols (${aff.length})</div><div style="display:flex;flex-wrap:wrap;gap:5px">` +
        aff.map((nm) => symByName[nm]
          ? `<button type="button" class="sym-jump mono" data-jump="${esc(nm)}">${esc(nm)}</button>`
          : `<span class="pill p-dim mono">${esc(nm)}</span>`
        ).join("") + `</div></div>`
      : "";

    bodyHtml = `<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:6px">` +
      `<span class="pill ${sc}">${esc(sev)}</span><span class="mono" style="font-weight:700">${esc(selCl.cluster_id)}</span>` +
      `<span class="pill p-dim mono">${esc(selCl.domain)}</span><span class="pill p-source mono">${esc(selCl.root_cause_tag || selCl.code)}</span></div>` +
      `<div style="font-weight:700;font-size:13.5px;margin-bottom:6px">${esc(selCl.headline)}</div>` +
      `<div class="mono muted" style="font-size:11.5px;margin-bottom:8px">Exact raw findings: ${safeNonneg(selCl.raw_finding_count)} · Primary: ${esc(selCl.primary_symbol || "—")} · Layout: ${esc(selCl.record_layout || "—")}</div>` +
      geomHtml + proofsHtml +
      `<div class="av2-action"><strong>Recommended Action:</strong> ${esc(av2RecommendedAction(selCl.code, selCl.root_cause_tag))}</div>` +
      affHtml;
  } else if (state.av2InspTab === "raw") {
    const samples = Array.isArray(selCl.sample_findings) ? selCl.sample_findings : [];
    if (!samples.length) {
      bodyHtml = `<div class="muted">No sample raw finding rows captured (aggregate cluster representing ${safeNonneg(selCl.raw_finding_count)} exact row(s)).</div>`;
    } else {
      bodyHtml = `<div style="overflow-x:auto"><table><thead><tr><th>Sev</th><th>Code</th><th>Symbol</th><th>Addr</th><th>Line</th><th>Message</th></tr></thead><tbody>` +
        samples.map((sf) => `<tr><td><span class="pill ${sf.severity === "ERROR" ? "p-alert" : (sf.severity === "WARNING" ? "p-warn" : "p-dim")}">${esc(sf.severity)}</span></td>` +
          `<td class="mono">${esc(sf.code)}</td><td class="mono">${esc(sf.symbol || "—")}</td>` +
          `<td class="mono muted">${fmtHex(sf.address)}</td><td class="mono muted">${sf.line ? esc(sf.line) : "—"}</td>` +
          `<td>${esc(sf.message)}</td></tr>`).join("") +
        `</tbody></table></div>`;
      if (safeNonneg(selCl.raw_finding_count) > samples.length) {
        bodyHtml += `<div class="muted mono" style="font-size:11px;margin-top:6px">Showing ${samples.length} sample row(s) of ${safeNonneg(selCl.raw_finding_count)} exact findings in this cluster.</div>`;
      }
    }
  } else {
    if (!pSym && !pRl) {
      bodyHtml = `<div class="muted">No A2L symbol or RECORD_LAYOUT metadata bound to this cluster (global/firmware/file-level finding).</div>`;
    } else {
      let metaParts = "";
      if (pSym) {
        const fwv = getFwValue(pSym._origIdx, pSym.name);
        const fwRow = fwv ? `<tr><th>Firmware Value</th><td class="mono">${esc(fwv.display_value || fwv.status)} (${esc(fwv.raw_hex || "—")})</td></tr>` : "";
        metaParts += `<table><tbody>` +
          `<tr><th>Symbol</th><td class="mono">${esc(pSym.name)} (${esc(pSym.section)} / ${esc(pSym.kind)})</td></tr>` +
          `<tr><th>Address &amp; Size</th><td class="mono">${fmtHex(pSym.address)} · ${pSym.length ? esc(pSym.length) + " B" : "unknown"} · ${esc(pSym.segment_name || "(unmapped)")}</td></tr>` +
          `<tr><th>Datatype &amp; Endian</th><td class="mono">${esc(pSym.datatype || "—")} · ${esc(pSym.endian || "—")} · ${esc(pSym.access || "—")}</td></tr>` +
          `<tr><th>Limits &amp; Compu</th><td class="mono">[${esc(pSym.lower_limit || "—")} .. ${esc(pSym.upper_limit || "—")}] · ${esc(pSym.compu_method || "—")}</td></tr>` +
          `<tr><th>Axes</th><td class="mono">${(pSym.axes && pSym.axes.length) ? esc(pSym.axes.join(" | ")) : "—"}</td></tr>` +
          fwRow +
          `</tbody></table>`;
        if (pSym.raw_snippet) {
          metaParts += `<div class="muted" style="font-size:11px;margin:8px 0 4px">Raw A2L Block</div><pre class="code-box mono" style="font-size:11px;max-height:180px;overflow:auto">${esc(pSym.raw_snippet)}</pre>`;
        }
      }
      if (pRl) {
        metaParts += `<div class="muted" style="font-size:11px;margin:8px 0 4px">RECORD_LAYOUT: ${esc(pRl.name)}</div>` +
          `<pre class="code-box mono" style="font-size:11px;max-height:140px;overflow:auto">${esc((pRl.fields || []).join("\n") || pRl.deposit_summary || "")}</pre>`;
      }
      bodyHtml = metaParts;
    }
  }

  inspHost.innerHTML = tabHtml + bodyHtml;
  inspHost.querySelectorAll("button[data-itab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.av2InspTab = btn.dataset.itab;
      renderAuditV2();
    });
  });
  inspHost.querySelectorAll("button[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => jumpToSymbol(btn.dataset.jump));
  });
}

function downloadBlob(filename, mime, content) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 500);
}

function init() {
  (REPORT.symbols || []).forEach((s, idx) => {
    if (s && typeof s === "object" && !hasOwn(s, "_origIdx")) {
      Object.defineProperty(s, "_origIdx", {
        value: idx,
        enumerable: false,
        writable: false,
        configurable: false,
      });
    }
  });

  const kindSel = document.getElementById("symKindSel");
  const kindCounts = (REPORT.meta && REPORT.meta.kind_counts) || {};
  kindSel.innerHTML = `<option value="ALL">All Kinds (${(REPORT.symbols || []).length})</option>` +
    Object.entries(kindCounts).map(([k, v]) => `<option value="${esc(k)}">${esc(k)} (${esc(v)})</option>`).join("");

  const segSel = document.getElementById("symSegSel");
  const segSet = new Set();
  for (const seg of (REPORT.segments || [])) segSet.add(seg.name);
  for (const sym of (REPORT.symbols || [])) {
    if (sym.segment_name) segSet.add(sym.segment_name);
  }
  if ((REPORT.unmapped_ranges || []).length > 0) segSet.add("(unmapped)");
  segSel.innerHTML = `<option value="ALL">All Segments</option>` +
    Array.from(segSet).map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("");

  document.getElementById("themeBtn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
  });
  document.getElementById("printBtn").addEventListener("click", () => window.print());

  document.querySelectorAll(".toc-link").forEach((link) => {
    link.addEventListener("click", () => {
      document.querySelectorAll(".toc-link").forEach((el) => el.classList.remove("active"));
      link.classList.add("active");
    });
  });

  document.getElementById("symSearch").addEventListener("input", (e) => {
    state.symQuery = e.target.value;
    state.symPage = 0;
    renderSymbols();
  });
  document.getElementById("omnibox").addEventListener("input", (e) => {
    const val = e.target.value;
    state.symQuery = val;
    state.compuQuery = val;
    state.rlQuery = val;
    document.getElementById("symSearch").value = val;
    document.getElementById("compuSearch").value = val;
    document.getElementById("rlSearch").value = val;
    state.symPage = 0;
    renderSymbols();
    renderCompu();
    renderLayouts();
  });
  document.addEventListener("keydown", (e) => {
    const tag = document.activeElement ? document.activeElement.tagName : "";
    if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT") {
      e.preventDefault();
      document.getElementById("omnibox").focus();
    }
  });

  kindSel.addEventListener("change", (e) => { state.symKind = e.target.value; state.symPage = 0; renderSymbols(); });
  segSel.addEventListener("change", (e) => { state.symSeg = e.target.value; state.symPage = 0; renderSymbols(); });
  document.getElementById("symIssueChip").addEventListener("click", (e) => {
    state.symIssuesOnly = !state.symIssuesOnly;
    e.currentTarget.classList.toggle("active", state.symIssuesOnly);
    state.symPage = 0;
    renderSymbols();
  });
  document.getElementById("symOvlChip").addEventListener("click", (e) => {
    state.symOvlOnly = !state.symOvlOnly;
    e.currentTarget.classList.toggle("active", state.symOvlOnly);
    state.symPage = 0;
    renderSymbols();
  });
  document.getElementById("symResetBtn").addEventListener("click", () => {
    state.symQuery = "";
    state.symKind = "ALL";
    state.symSeg = "ALL";
    state.symIssuesOnly = false;
    state.symOvlOnly = false;
    state.symPage = 0;
    document.getElementById("symSearch").value = "";
    kindSel.value = "ALL";
    segSel.value = "ALL";
    document.getElementById("symIssueChip").classList.remove("active");
    document.getElementById("symOvlChip").classList.remove("active");
    renderSymbols();
  });
  document.getElementById("symPrevBtn").addEventListener("click", () => {
    if (state.symPage > 0) {
      state.symPage--;
      renderSymbols();
    }
  });
  document.getElementById("symNextBtn").addEventListener("click", () => {
    state.symPage++;
    renderSymbols();
  });

  document.querySelectorAll("th.sortable").forEach((th) => {
    th.addEventListener("click", () => {
      const k = th.dataset.sort;
      if (state.symSort === k) state.symAsc = !state.symAsc;
      else {
        state.symSort = k;
        state.symAsc = true;
      }
      renderSymbols();
    });
  });
  document.querySelectorAll(".kbar-row[data-jump-kind]").forEach((row) => {
    row.addEventListener("click", () => {
      state.symKind = row.dataset.jumpKind;
      kindSel.value = state.symKind;
      state.symPage = 0;
      renderSymbols();
      document.getElementById("sec-symbols").scrollIntoView({ behavior: "smooth" });
    });
  });

  document.getElementById("tabGroups").addEventListener("click", () => {
    state.treeTab = "groups";
    document.getElementById("tabGroups").classList.add("active");
    document.getElementById("tabFuncs").classList.remove("active");
    renderHierarchy();
  });
  document.getElementById("tabFuncs").addEventListener("click", () => {
    state.treeTab = "functions";
    document.getElementById("tabFuncs").classList.add("active");
    document.getElementById("tabGroups").classList.remove("active");
    renderHierarchy();
  });
  document.getElementById("expandTreeBtn").addEventListener("click", () => {
    document.querySelectorAll("details.tree-card").forEach((d) => { d.open = true; });
  });
  document.getElementById("collapseTreeBtn").addEventListener("click", () => {
    document.querySelectorAll("details.tree-card").forEach((d) => { d.open = false; });
  });

  document.getElementById("compuSearch").addEventListener("input", (e) => { state.compuQuery = e.target.value; renderCompu(); });
  document.getElementById("compuUnusedChip").addEventListener("click", (e) => {
    state.compuUnused = !state.compuUnused;
    e.currentTarget.classList.toggle("active", state.compuUnused);
    renderCompu();
  });
  document.getElementById("rlSearch").addEventListener("input", (e) => { state.rlQuery = e.target.value; renderLayouts(); });
  document.getElementById("rlUnusedChip").addEventListener("click", (e) => {
    state.rlUnused = !state.rlUnused;
    e.currentTarget.classList.toggle("active", state.rlUnused);
    renderLayouts();
  });

  const safeBaseName = (String((REPORT.meta && REPORT.meta.filename) || "a2l_report")
    .replace(/\.a2l$/i, "")
    .replace(/[^A-Za-z0-9._-]+/g, "_")) || "a2l_report";

  document.getElementById("exportCsvBtn").addEventListener("click", () => {
    const csv = buildCsvSlice(getFilteredSymbols());
    downloadBlob(safeBaseName + "_symbols.csv", "text/csv;charset=utf-8", csv);
  });
  document.getElementById("exportJsonBtn").addEventListener("click", () => {
    downloadBlob(safeBaseName + "_report.json", "application/json;charset=utf-8", JSON.stringify(REPORT, null, 2));
  });

  const bindClick = (id, fn) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", fn);
  };
  bindClick("av2ModeIsland", () => { state.av2Mode = "island"; state.av2Limit = 50; renderAuditV2(); });
  bindClick("av2ModePattern", () => { state.av2Mode = "pattern"; state.av2Limit = 50; renderAuditV2(); });
  bindClick("av2ModeLedger", () => { state.av2Mode = "ledger"; renderAuditV2(); });
  bindClick("av2ModeRaw", () => { state.av2Mode = "raw"; renderAuditV2(); });
  bindClick("av2SevErr", () => { state.av2Sev = "ERROR"; state.av2Limit = 50; renderAuditV2(); });
  bindClick("av2SevEw", () => { state.av2Sev = "EW"; state.av2Limit = 50; renderAuditV2(); });
  bindClick("av2SevAll", () => { state.av2Sev = "ALL"; state.av2Limit = 50; renderAuditV2(); });
  bindClick("av2ClearFilters", () => {
    state.av2Gate = "ALL";
    state.av2Zone = "ALL";
    state.av2Code = "ALL";
    state.av2Sev = "EW";
    state.av2Query = "";
    state.av2Limit = 50;
    const sEl = document.getElementById("av2Search");
    if (sEl) sEl.value = "";
    renderAuditV2();
  });
  const av2SearchEl = document.getElementById("av2Search");
  if (av2SearchEl) {
    av2SearchEl.addEventListener("input", (e) => {
      state.av2Query = e.target.value;
      state.av2Limit = 50;
      renderAuditV2();
    });
  }
  bindClick("exportAuditCsvBtn", () => {
    const av2 = REPORT.audit_summary;
    const clusters = av2 ? av2GetFilteredClusters(av2) : [];
    downloadBlob(safeBaseName + "_audit_clusters.csv", "text/csv;charset=utf-8", buildAuditClustersCsv(clusters));
  });

  // Guided Triage controls: 33-Rule Coverage Matrix filter + Quick Guide filter/search/deploy + #rule-XXX auto-deploy
  const gtCovRows = Array.from(document.querySelectorAll("#gtCovTable tbody tr"));
  function applyGtCov(mode) {
    gtCovRows.forEach((tr) => {
      const hit = tr.getAttribute("data-hit") === "1";
      tr.style.display = (mode === "all" || (mode === "triggered" && hit) || (mode === "passed" && !hit)) ? "" : "none";
    });
  }
  if (gtCovRows.length) {
    applyGtCov("triggered");
    document.querySelectorAll("#gtCovFilters button[data-cov]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#gtCovFilters button[data-cov]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        applyGtCov(btn.getAttribute("data-cov"));
      });
    });
  }
  let gtTier = "ALL";
  let gtAllOpen = false;
  const gtSearch = document.getElementById("gtGuideSearch");
  const gtDeployBtn = document.getElementById("gtDeployAllBtn");
  const gtQrItems = Array.from(document.querySelectorAll("#gtQrList details.gt-qr-item"));
  function applyGtGuide() {
    const q = gtSearch ? String(gtSearch.value || "").trim().toLowerCase() : "";
    gtQrItems.forEach((item) => {
      const okT = gtTier === "ALL" || item.getAttribute("data-tier") === gtTier;
      const okQ = !q || String(item.getAttribute("data-search") || "").includes(q);
      item.style.display = (okT && okQ) ? "" : "none";
    });
  }
  document.querySelectorAll("#gtGuideFilters button[data-gtier]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#gtGuideFilters button[data-gtier]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      gtTier = btn.getAttribute("data-gtier") || "ALL";
      applyGtGuide();
    });
  });
  if (gtSearch) gtSearch.addEventListener("input", applyGtGuide);
  if (gtDeployBtn) {
    gtDeployBtn.addEventListener("click", () => {
      gtAllOpen = !gtAllOpen;
      gtQrItems.forEach((it) => { if (it.style.display !== "none") it.open = gtAllOpen; });
      gtDeployBtn.textContent = gtAllOpen ? "Collapse All" : "Deploy All Details";
    });
  }
  function gtAutoDeployRule(hashStr) {
    if (!hashStr || !hashStr.startsWith("#rule-")) return;
    gtTier = "ALL";
    if (gtSearch) gtSearch.value = "";
    document.querySelectorAll("#gtGuideFilters button[data-gtier]").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-gtier") === "ALL");
    });
    applyGtGuide();
    const target = document.getElementById(hashStr.slice(1));
    if (target && target.tagName === "DETAILS") target.open = true;
  }
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("hashchange", () => {
      if (typeof location !== "undefined") gtAutoDeployRule(location.hash);
    });
  }
  document.querySelectorAll('a[href^="#rule-"]').forEach((a) => {
    a.addEventListener("click", () => gtAutoDeployRule(a.getAttribute("href")));
  });
  if (typeof location !== "undefined" && location.hash && location.hash.startsWith("#rule-")) {
    gtAutoDeployRule(location.hash);
  }

  renderSegments();
  renderSymbols();
  renderHierarchy();
  renderCompu();
  renderLayouts();
  renderProtocol();
  renderAudit();
}
init();
"""


def _fmt_hex_addr(addr: Any) -> str:
    if isinstance(addr, int) and not isinstance(addr, bool):
        return f"0x{addr:08X}"
    return "—"


def _gt_rule_badge(rule_id: str) -> str:
    r = RULE_BY_ID.get(rule_id) or RULE_BY_ID["STR-007"]
    cls = r.criticality.lower()
    return (
        f'<a class="gt-rule-badge {cls} mono" href="#rule-{_esc(r.rule_id)}" '
        f'title="{_esc(r.title)} — click to deploy details">'
        f'<span class="gt-rb-t">{_esc(r.criticality)}</span>'
        f'<span class="gt-rb-i">{_esc(r.rule_id)}</span></a>'
    )


def _render_guided_triage_sections(
    report: A2LReport,
    payload: Mapping[str, Any],
) -> tuple[str, str]:
    """Render Step 1 (top-of-report Decision Banner) and Steps 2-4 (Side-by-Side VS
    Action Queue + Delimited Memory Blocks + 33-Rule Coverage Matrix + Compact Quick Guide)."""
    av2 = payload.get("audit_summary")
    if not isinstance(av2, Mapping):
        return "", ""

    cov = build_rule_coverage(
        av2.get("raw_counts_by_code"),
        av2.get("truncated_by_code"),
    )
    tier_counts = cov["criticality_counts"]
    rule_counts = cov["rule_counts"]

    islands = list(_safe_seq(av2.get("island_clusters")))
    symbols = list(_safe_seq(payload.get("symbols")))
    segments = list(_safe_seq(payload.get("segments")))
    sym_by_name: dict[str, Mapping[str, Any]] = {}
    for s in symbols:
        if isinstance(s, Mapping) and s.get("name") and str(s["name"]) not in sym_by_name:
            sym_by_name[str(s["name"])] = s

    p0_cl: list[Mapping[str, Any]] = []
    p1_cl: list[Mapping[str, Any]] = []
    p2_cl: list[Mapping[str, Any]] = []
    p3_cl: list[Mapping[str, Any]] = []
    for cl in islands:
        if not isinstance(cl, Mapping):
            continue
        tier = str(cl.get("criticality") or resolve_rule(str(cl.get("code", "")), str(cl.get("severity", ""))).criticality)
        if tier == "P0":
            p0_cl.append(cl)
        elif tier == "P1":
            p1_cl.append(cl)
        elif tier == "P2":
            p2_cl.append(cl)
        else:
            p3_cl.append(cl)

    verdict = str(av2.get("overall_verdict") or "PASS").upper()
    if verdict not in ("BLOCK", "WARN", "PASS"):
        verdict = "PASS"
    stamp_txt = (
        "DO NOT FLASH · BLOCKED"
        if verdict == "BLOCK"
        else ("REVIEW REQUIRED" if verdict == "WARN" else "READY · ALL CHECKS PASSED")
    )
    hero_title = (
        f"{len(p0_cl)} Release Blocker(s) (P0) Must Be Fixed Before Flashing"
        if p0_cl
        else (
            f"0 Blockers · {len(p1_cl) + len(p2_cl)} Warning(s) to Review"
            if (p1_cl or p2_cl)
            else "All 33 Verification Rules Clean — Ready for Release"
        )
    )
    p3_raw = tier_counts["P3"]
    hero_sub = (
        f"Prioritized into P0/P1/P2 root-cause cards with side-by-side VS comparisons and delimited memory blocks. "
        + (f"{p3_raw:,} benign P3 notices (aliases/subviews) rolled up out of your action queue." if p3_raw else "Zero P3 informational notices.")
    )

    step1_html = (
        '    <!-- Guided Triage Step 1: Decision First -->\n'
        '    <section id="sec-triage" class="block">\n'
        '      <div class="sec-head">\n'
        '        <h2>Guided Triage · Step 1: Release Decision &amp; Criticality Map</h2>\n'
        '        <span class="muted">Click any tier card to jump to Step 2 · Click any <code>P0 · OVL-001</code> tag to deploy its Quick Guide</span>\n'
        '      </div>\n'
        f'      <div class="gt-hero h-{verdict}">\n'
        '        <div class="gt-hero-top">\n'
        '          <div>\n'
        f'            <div class="gt-stamp s-{verdict} mono">{stamp_txt}</div>\n'
        f'            <div style="font-size:18px;font-weight:800;margin-bottom:4px">{_esc(hero_title)}</div>\n'
        f'            <div class="muted" style="font-size:12.5px">{_esc(hero_sub)}</div>\n'
        '          </div>\n'
        '          <div style="display:flex;gap:6px;flex-wrap:wrap">\n'
        '            <a class="btn" href="#gt-step2">2. Action Queue</a>\n'
        '            <a class="btn" href="#gt-step3">3. 33-Rule Matrix</a>\n'
        '            <a class="btn" href="#gt-step4">4. Quick Guide</a>\n'
        '          </div>\n'
        '        </div>\n'
        '        <div class="gt-tier-grid">\n'
        f'          <a class="gt-tier-card p0" href="#gt-p0"><div class="gt-tc-k mono">P0 · Blocker</div><div class="gt-tc-v mono">{len(p0_cl)}</div><div class="gt-tc-d">{tier_counts["P0"]:,} raw hit(s) · Fix immediately</div></a>\n'
        f'          <a class="gt-tier-card p1" href="#gt-p1"><div class="gt-tc-k mono">P1 · High</div><div class="gt-tc-v mono">{len(p1_cl)}</div><div class="gt-tc-d">{tier_counts["P1"]:,} raw hit(s) · Verify or waive</div></a>\n'
        f'          <a class="gt-tier-card p2" href="#gt-p2"><div class="gt-tc-k mono">P2 · Medium</div><div class="gt-tc-v mono">{len(p2_cl)}</div><div class="gt-tc-d">{tier_counts["P2"]:,} raw hit(s) · A2L hygiene</div></a>\n'
        f'          <a class="gt-tier-card p3" href="#gt-p3"><div class="gt-tc-k mono">P3 · Info (Rolled Up)</div><div class="gt-tc-v mono">{p3_raw:,}</div><div class="gt-tc-d">Benign aliases/subviews · 0 flash risk</div></a>\n'
        '        </div>\n'
        '        <div class="gt-guarantee">\n'
        f'          <div><strong>Completeness Guarantee:</strong> Checked <strong>{cov["total_rules"]} rules</strong> across 5 domains &rarr; '
        f'<span class="pill p-ready">{cov["passed_rules"]} Passed (0 hits)</span> '
        f'<span class="pill {"p-alert" if cov["triggered_rules"] else "p-ready"}">{cov["triggered_rules"]} Triggered</span></div>\n'
        '          <a href="#gt-step3">Verify full 33-rule matrix &rarr;</a>\n'
        '        </div>\n'
        '      </div>\n'
        '    </section>\n\n'
    )

    def _render_card(cl: Mapping[str, Any], tier_cls: str, *, open_default: bool) -> str:
        code = str(cl.get("code") or "")
        rule = resolve_rule(code, str(cl.get("severity") or ""))
        cid = str(cl.get("cluster_id") or "")
        headline = str(cl.get("headline") or code)
        tag = str(cl.get("root_cause_tag") or "")
        proof_pill = (
            f'<span class="gt-proof-pill mono">{_esc(tag)}</span>'
            if tag and tag != code
            else ""
        )
        addr_s = cl.get("addr_start")
        addr_e = cl.get("addr_end")
        span_txt = (
            f"{_fmt_hex_addr(addr_s)}..{_fmt_hex_addr(addr_e)}"
            if isinstance(addr_s, int) and isinstance(addr_e, int) and addr_e > addr_s
            else (_fmt_hex_addr(addr_s) if isinstance(addr_s, int) else "(Global)")
        )
        aff = [str(n) for n in _safe_seq(cl.get("affected_symbols")) if n]
        hints = [str(h) for h in _safe_seq(cl.get("forensics_summary")) if h]
        samples = [sf for sf in _safe_seq(cl.get("sample_findings")) if isinstance(sf, Mapping)]

        # Build Side-by-Side VS Panel + Delimited Memory Region Diagram (for overlaps & partial OOR)
        p_sym_name = str(cl.get("primary_symbol") or (aff[0] if aff else ""))
        s0 = sym_by_name.get(p_sym_name)
        peer_sym = None
        if len(aff) >= 2:
            resolved = [
                sym_by_name[n]
                for n in aff
                if n in sym_by_name and isinstance(sym_by_name[n].get("address"), int)
            ]
            resolved.sort(key=lambda x: int(x["address"]))
            if len(resolved) >= 2:
                s0, peer_sym = resolved[0], resolved[1]

        vs_html = ""
        mem_html = ""
        if s0 is not None and peer_sym is not None and isinstance(s0.get("address"), int) and isinstance(peer_sym.get("address"), int):
            a0 = int(s0["address"])
            l0 = _safe_nonneg_int(s0.get("length"))
            a1 = int(peer_sym["address"])
            l1 = _safe_nonneg_int(peer_sym.get("length"))
            gap = max(0, a1 - a0)
            ov = max(0, (a0 + l0) - a1) if l0 > 0 else 0
            delta_lbl = f"+{ov:,} B OVERLAP" if ov > 0 else "COLLISION"
            left_rows = [
                ("Range", f"{_fmt_hex_addr(a0)}..{_fmt_hex_addr(a0 + l0)}", True),
                ("Declared Size", f"{l0:,} B" if l0 else "unknown", True),
                ("Datatype / Layout", f"{s0.get('datatype') or '—'} · {s0.get('record_layout') or '—'}", False),
            ]
            right_rows = [
                ("Peer Range", f"{_fmt_hex_addr(a1)}..{_fmt_hex_addr(a1 + l1)}", True),
                ("Linker Gap", f"{gap:,} B (0x{gap:X})", True),
                ("Proof / Evidence", hints[0] if hints else f"{peer_sym.get('datatype') or '—'} · {peer_sym.get('record_layout') or '—'}", bool(hints)),
            ]
            vs_html = _build_vs_html(
                "Symbol A · Declared (A2L)", str(s0.get("name") or p_sym_name), left_rows,
                "Symbol B · Adjacent Peer / Live S19", str(peer_sym.get("name") or ""), right_rows,
                delta_lbl, tier_cls,
            )
            if l0 > 0 and ov > 0:
                total = max(l0, gap + max(l1, 1), 1)
                a_end_pct = min(100.0, (l0 / total) * 100.0)
                b_start_pct = min(94.0, max(6.0, (gap / total) * 100.0)) if gap > 0 else 0.0
                ov_end_pct = min(100.0, max(b_start_pct + 4.0, (min(a0 + l0, a1 + max(l1, 1)) - a0) / total * 100.0))
                b_end_pct = min(100.0, max(ov_end_pct, ((gap + max(l1, 1)) / total) * 100.0))
                a_clean_w = max(0.0, b_start_pct)
                a_ov_w = max(4.0, a_end_pct - b_start_pct)
                b_ov_w = max(4.0, ov_end_pct - b_start_pct)
                b_clean_w = max(0.0, b_end_pct - ov_end_pct)
                ticks = [
                    (0.0, _fmt_hex_addr(a0), "A start", "tl", False),
                    (b_start_pct, _fmt_hex_addr(a1), f"B start (gap {gap:,} B)", "trp", True),
                    (ov_end_pct, _fmt_hex_addr(min(a0 + l0, a1 + max(l1, 1))), f"Overlap {ov:,} B", "tlp", True),
                    (100.0, _fmt_hex_addr(max(a0 + l0, a1 + l1)), "Span end", "tr", False),
                ]
                mem_html = _build_mem_blocks_html(
                    f"Memory Region Blocks — {s0.get('segment_name') or '(unmapped)'}",
                    ticks,
                    [
                        ("Symbol A (A2L)", [(0.0, a_clean_w, "a", f"{s0.get('name')} ({gap:,} B)"), (b_start_pct, a_ov_w, "ov", f"+{ov:,} B")]),
                        ("Symbol B (Peer)", [(b_start_pct, b_ov_w, "ov", f"{ov:,} B hit"), (ov_end_pct, b_clean_w, "b", f"{peer_sym.get('name')}")]),
                    ],
                )
        else:
            left_rows = [
                ("Symbol / Target", p_sym_name or "Global", False),
                ("Location", f"{span_txt} · {(s0.get('segment_name') if s0 else '(global)') or '(unmapped)'}", False),
                ("Declared", f"{s0.get('datatype') or '—'} · {s0.get('record_layout') or '—'}" if s0 else rule.title, False),
            ]
            right_rows = [
                ("Rule / Code", f"{rule.rule_id} ({code})", True),
                ("Observed", hints[0] if hints else (str(samples[0].get("message", "")) if samples else headline), True),
                ("Exact Raw Hits", f"{_safe_nonneg_int(cl.get('raw_finding_count', 1)):,}", False),
            ]
            vs_html = _build_vs_html(
                "Declared / Expected", p_sym_name or rule.domain, left_rows,
                "Observed / Audit Finding", tag or code, right_rows,
                f"{rule.criticality} · {rule.rule_id}", tier_cls,
            )

        raw_rows = "".join(
            f'<tr><td class="mono">{_esc(sf.get("severity"))}</td><td class="mono">{_esc(sf.get("code"))}</td>'
            f'<td class="mono">{_esc(sf.get("symbol") or "—")}</td><td class="mono muted">{_fmt_hex_addr(sf.get("address"))}</td>'
            f'<td>{_esc(sf.get("message"))}</td></tr>'
            for sf in samples
        )
        raw_drawer = (
            '<details class="sub-drawer" style="background:var(--panel);border:1px solid var(--border);border-radius:6px">'
            f'<summary style="cursor:pointer;padding:6px 10px;font-size:11.5px;color:var(--gt-blue)" class="mono">Raw findings ({len(samples)} of {_safe_nonneg_int(cl.get("raw_finding_count", len(samples)))})</summary>'
            '<div style="padding:8px 10px;overflow-x:auto"><table><thead><tr><th>Sev</th><th>Code</th><th>Symbol</th><th>Addr</th><th>Message</th></tr></thead>'
            f'<tbody>{raw_rows or "<tr><td colspan=5 class=muted>Aggregated cluster.</td></tr>"}</tbody></table></div></details>'
        )
        open_attr = " open" if open_default else ""
        return (
            f'<details class="gt-card {tier_cls}" id="gt-cl-{_esc(cid)}"{open_attr}>'
            '<summary>'
            '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:7px;flex:1 1 380px">'
            f'{_gt_rule_badge(rule.rule_id)}'
            f'<strong style="font-size:13px">{_esc(headline)}</strong>'
            '</div>'
            '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:7px">'
            f'{proof_pill}<span class="mono muted" style="font-size:11px">{_esc(span_txt)}</span>'
            '</div>'
            '</summary>'
            '<div class="gt-card-body">'
            f'{vs_html}{mem_html}'
            f'<div class="gt-fix"><strong>Recommended Fix:</strong> {_esc(rule.action)}</div>'
            f'{raw_drawer}'
            '</div></details>'
        )

    p0_cards = "".join(_render_card(c, "p0", open_default=True) for c in p0_cl[:40])
    p1_cards = "".join(_render_card(c, "p1", open_default=False) for c in p1_cl[:40])
    p2_cards = "".join(_render_card(c, "p2", open_default=False) for c in p2_cl[:40])

    # Step 3: Complete 33-Rule Coverage Matrix
    tier_ord = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    cov_rows: list[str] = []
    for r in sorted(RULE_CATALOG, key=lambda x: (tier_ord[x.criticality], x.rule_id)):
        rc = rule_counts[r.rule_id]
        hit = rc["raw"] > 0
        st_cls = "p-alert" if (hit and r.criticality == "P0") else ("p-warn" if (hit and r.criticality in ("P1", "P2")) else ("p-dim" if hit else "p-ready"))
        st_lbl = "BLOCK" if (hit and r.criticality == "P0") else ("REVIEW" if (hit and r.criticality in ("P1", "P2")) else ("INFO" if hit else "PASS"))
        cov_rows.append(
            f'<tr data-hit="{"1" if hit else "0"}" style="{"opacity:0.72" if not hit else ""}">'
            f'<td>{_gt_rule_badge(r.rule_id)}</td>'
            f'<td><strong>{_esc(r.title)}</strong></td>'
            f'<td class="mono muted">{_esc(r.domain)}</td>'
            f'<td><span class="pill {st_cls}">{st_lbl}</span></td>'
            f'<td class="mono">{rc["raw"]:,}</td>'
            f'<td class="mono">{rc["emitted"]:,}</td>'
            f'<td class="mono">{rc["truncated"]:,}</td>'
            '</tr>'
        )

    # Step 4: Compact Quick Guide + Deploy button
    qk_html = "".join(
        f'<div class="gt-qk {t.lower()}"><div class="mono" style="font-weight:800">{_esc(CRITICALITY_META[t]["label"])}</div>'
        f'<div class="muted">{_esc(CRITICALITY_META[t]["short"])}</div></div>'
        for t in CRITICALITY_ORDER
    )
    qr_items: list[str] = []
    for r in sorted(RULE_CATALOG, key=lambda x: (tier_ord[x.criticality], x.rule_id)):
        rc = rule_counts[r.rule_id]
        cls = r.criticality.lower()
        hit_pill = (
            f'<span class="pill {"p-alert" if r.criticality == "P0" else ("p-warn" if r.criticality in ("P1", "P2") else "p-dim")}">{rc["raw"]:,} hit</span>'
            if rc["raw"] > 0
            else '<span class="pill p-ready">PASS</span>'
        )
        skey = f"{r.rule_id} {' '.join(r.codes)} {r.title} {r.domain} {r.quick} {r.meaning}".lower()
        qr_items.append(
            f'<details class="gt-qr-item" id="rule-{_esc(r.rule_id)}" data-tier="{_esc(r.criticality)}" data-search="{_esc(skey)}">'
            '<summary>'
            '<div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;flex:1 1 380px">'
            f'<span class="gt-rule-static {cls} mono"><span class="gt-rb-t">{_esc(r.criticality)}</span><span class="gt-rb-i">{_esc(r.rule_id)}</span></span>'
            f'<strong style="font-size:12.5px">{_esc(r.title)}</strong>'
            f'<span class="muted" style="font-size:12px">{_esc(r.quick)}</span>'
            '</div>'
            f'<div style="display:flex;align-items:center;gap:7px">{hit_pill}<span class="gt-deploy-btn mono">Details &#9662;</span></div>'
            '</summary>'
            '<div class="gt-qr-detail">'
            f'<div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;font-size:11.5px" class="muted">'
            f'<span>Codes: <code class="mono">{_esc(", ".join(r.codes))}</code> · Domain: <code class="mono">{_esc(r.domain)}</code></span>'
            '<a href="#gt-step2" class="mono">&uarr; Back to Action Queue</a></div>'
            '<div class="gt-qr-grid">'
            f'<div><div class="muted mono" style="font-size:10.5px;text-transform:uppercase">What it means</div><div>{_esc(r.meaning)}</div></div>'
            f'<div><div class="muted mono" style="font-size:10.5px;text-transform:uppercase">ECU / Calibration Risk</div><div>{_esc(r.risk)}</div></div>'
            f'<div><div class="muted mono" style="font-size:10.5px;text-transform:uppercase">How to Resolve</div><div>{_esc(r.action)}</div></div>'
            '</div></div></details>'
        )

    steps234_html = (
        '<div id="gtGuidedFlow">\n'
        '  <div class="gt-step-hd" id="gt-step2"><h3>Step 2 · Prioritized Action Queue (Side-by-Side VS &amp; Delimited Memory Blocks)</h3>'
        '  <span class="muted" style="font-size:12px">Left = Declared / Symbol A · Right = Adjacent Peer / Live S19</span></div>\n'
        f'  <div id="gt-p0"><div class="gt-qbar p0"><strong>P0 — Release Blockers ({len(p0_cl)} root cause(s))</strong><span class="pill p-alert">FIX FIRST</span></div>'
        f'  {p0_cards or "<div class=muted style=padding:8px>0 P0 blockers.</div>"}</div>\n'
        f'  <div id="gt-p1"><div class="gt-qbar p1"><strong>P1 — High Priority Verification ({len(p1_cl)} item(s))</strong><span class="pill p-warn">REVIEW / WAIVE</span></div>'
        f'  {p1_cards or "<div class=muted style=padding:8px>0 P1 warnings.</div>"}</div>\n'
        f'  <div id="gt-p2"><div class="gt-qbar p2"><strong>P2 — Medium Hygiene ({len(p2_cl)} item(s))</strong><span class="pill p-dim">TRACK</span></div>'
        f'  {p2_cards or "<div class=muted style=padding:8px>0 P2 hygiene notices.</div>"}</div>\n'
        f'  <div id="gt-p3" class="gt-p3-rollup"><div><strong>P3 — Informational Notices Rolled Up ({p3_raw:,} exact occurrences across {len(p3_cl)} cluster(s))</strong>'
        f'  <div class="muted" style="font-size:12px">Benign RAM aliases, mirrors, subviews, and 0x0 placeholders are rolled out of the action queue.</div></div>'
        f'  <a class="btn" href="#rule-OVL-005">Deploy OVL-005 details &rarr;</a></div>\n'
        '  <div class="gt-step-hd" id="gt-step3"><h3>Step 3 · Complete 33-Rule Coverage Matrix (Nothing Missed)</h3>'
        f'  <span class="muted" style="font-size:12px">{cov["triggered_rules"]} triggered · {cov["passed_rules"]} passed with 0 hits</span></div>\n'
        '  <div class="toolbar" id="gtCovFilters">'
        f'    <button type="button" class="chip active" data-cov="triggered">Triggered ({cov["triggered_rules"]})</button>'
        f'    <button type="button" class="chip" data-cov="all">All {cov["total_rules"]} Rules</button>'
        f'    <button type="button" class="chip" data-cov="passed">Passed Only ({cov["passed_rules"]})</button>'
        '  </div>\n'
        '  <div style="overflow-x:auto;margin-bottom:14px"><table id="gtCovTable"><thead><tr>'
        '    <th>Rule ID</th><th>Check Name</th><th>Domain</th><th>Verdict</th><th>Exact Raw</th><th>Emitted</th><th>Truncated</th>'
        f'  </tr></thead><tbody>{"".join(cov_rows)}</tbody></table></div>\n'
        '  <div class="gt-step-hd" id="gt-step4"><h3>Step 4 · Criticality Quick Guide &amp; Error Index (33 Rules)</h3>'
        '  <span class="muted" style="font-size:12px">Click <code>Details &#9662;</code> on any rule (or any badge above) to deploy full guidance</span></div>\n'
        f'  <div class="gt-qk-grid">{qk_html}</div>\n'
        '  <div class="toolbar" id="gtGuideFilters">'
        f'    <button type="button" class="chip active" data-gtier="ALL">All ({cov["total_rules"]})</button>'
        '    <button type="button" class="chip" data-gtier="P0">P0</button>'
        '    <button type="button" class="chip" data-gtier="P1">P1</button>'
        '    <button type="button" class="chip" data-gtier="P2">P2</button>'
        '    <button type="button" class="chip" data-gtier="P3">P3</button>'
        '    <input id="gtGuideSearch" class="input-sm" type="search" placeholder="Search ID or keyword (OVL-001, NaN)…">'
        '    <button type="button" class="btn" id="gtDeployAllBtn">Deploy All Details</button>'
        '  </div>\n'
        f'  <div class="gt-qr-list" id="gtQrList">{"".join(qr_items)}</div>\n'
        '  <div class="gt-step-hd" style="margin-top:22px"><h3>Advanced Forensic Workbench (Full Search, Spatial Atlas &amp; CSV Export)</h3></div>\n'
        '</div>\n'
    )
    return step1_html, steps234_html


def _build_vs_html(
    left_label: str,
    left_title: str,
    left_rows: list[tuple[str, str, bool]],
    right_label: str,
    right_title: str,
    right_rows: list[tuple[str, str, bool]],
    delta_badge: str,
    tier_cls: str,
) -> str:
    def _mk_rows(rows: list[tuple[str, str, bool]]) -> str:
        return "".join(
            f'<div class="gt-vs-row"><span class="gt-vs-k">{_esc(k)}</span>'
            f'<span class="gt-vs-v mono {f"hi-{tier_cls}" if hi else ""}">{_esc(v)}</span></div>'
            for k, v, hi in rows
        )

    return (
        '<div class="gt-vs-grid">'
        f'<div class="gt-vs-col left"><div class="gt-vs-eye mono">{_esc(left_label)}</div>'
        f'<div class="gt-vs-ttl mono">{_esc(left_title)}</div>{_mk_rows(left_rows)}</div>'
        f'<div class="gt-vs-mid"><div class="gt-vs-orb mono">VS</div>'
        f'<div class="gt-vs-delta {tier_cls} mono">{_esc(delta_badge)}</div></div>'
        f'<div class="gt-vs-col right"><div class="gt-vs-eye mono">{_esc(right_label)}</div>'
        f'<div class="gt-vs-ttl mono">{_esc(right_title)}</div>{_mk_rows(right_rows)}</div>'
        '</div>'
    )


def _build_mem_blocks_html(
    title: str,
    ticks: list[tuple[float, str, str, str, bool]],
    tracks: list[tuple[str, list[tuple[float, float, str, str]]]],
) -> str:
    fences = "".join(
        f'<div class="gt-fence{" danger" if danger else ""}" style="left:{pct:.1f}%"></div>'
        for pct, _a, _l, _al, danger in ticks
    )
    tick_els = "".join(
        f'<div class="gt-tick {align}{" danger" if danger else ""} mono" style="left:{pct:.1f}%">'
        f'<span>{_esc(addr)}</span><span style="font-size:9.5px;opacity:0.85">{_esc(lbl)}</span></div>'
        for pct, addr, lbl, align, danger in ticks
    )
    track_html: list[str] = []
    for name, blocks in tracks:
        blks = "".join(
            f'<div class="gt-mblk {cls} mono" style="left:{l:.1f}%;width:{max(w, 0.0):.1f}%" title="{_esc(txt)}"><span>{_esc(txt)}</span></div>'
            for l, w, cls, txt in blocks
            if w > 0.1
        )
        track_html.append(
            f'<div class="gt-mem-row"><div class="gt-mem-lbl mono">{_esc(name)}</div>'
            f'<div class="gt-canvas">{fences}{blks}</div></div>'
        )
    return (
        '<div class="gt-mem">'
        f'<div class="gt-mem-head mono"><span>{_esc(title)}</span>'
        '<span class="muted">Blue: Symbol A · Green: Peer · Hatched Red: Collision</span></div>'
        f'<div class="gt-mem-row"><div class="gt-mem-lbl mono">Boundary</div><div class="gt-mem-ruler">{tick_els}</div></div>'
        f'{"".join(track_html)}</div>'
    )


def render_html_report(report: A2LReport) -> str:
    """Render a standalone zero-CDN offline 8-section UTF-8 HTML5 A2L report.

    Treats ``report`` as strictly read-only. Escapes all server-rendered A2L
    values, strictly RFC 8259 Unicode-escapes the embedded JSON payload, uses
    5-character client-side DOM escaping with zero inline ``on*=`` attributes,
    and emits zero ``http://`` or ``https://`` URLs.
    """
    metrics = summarize_audit_metrics(report)
    sev_counts = Counter(metrics["severity_counts"])
    code_counts = Counter(metrics["code_counts"])
    mem_svg = build_memory_svg(report)

    payload = _build_payload(report, sev_counts, code_counts)
    fw_payload = payload["firmware"]
    payload_json = _serialize_embedded_json(payload)
    fw_banner_html = _render_firmware_banner(fw_payload)
    fw_th_html = "              <th>FW Value</th>\n" if fw_payload is not None else ""
    gt_step1_html, gt_steps234_html = _render_guided_triage_sections(report, payload)

    symbols = _safe_seq(getattr(report, "symbols", None))
    segments = _safe_seq(getattr(report, "segments", None))
    unmapped_ranges = _safe_seq(getattr(report, "unmapped_ranges", None))
    groups = _safe_seq(getattr(report, "groups", None))
    functions = _safe_seq(getattr(report, "functions", None))
    compu_methods = _safe_seq(getattr(report, "compu_methods", None))
    record_layouts = _safe_seq(getattr(report, "record_layouts", None))

    fname_clean = sanitize_text(getattr(report, "filename", "")) or "untitled.a2l"
    title_esc = _esc(f"A2L Analysis Report — {fname_clean}")
    fname_esc = _esc(fname_clean)
    proj_parts = [
        p
        for p in (
            sanitize_text(getattr(report, "project_name", "")),
            sanitize_text(getattr(report, "module_name", "")),
        )
        if p
    ]
    proj_esc = _esc(" / ".join(proj_parts) if proj_parts else "—")
    ver_esc = _esc(getattr(report, "asap2_version", "") or "—")
    hdr_ver_esc = _esc(getattr(report, "header_version", "") or "—")
    proj_no_esc = _esc(getattr(report, "project_no", "") or "—")
    hdr_cmt_esc = _esc(getattr(report, "header_comment", "") or "—")

    size_bytes = _safe_nonneg_int(getattr(report, "size_bytes", 0))
    line_count = _safe_nonneg_int(getattr(report, "line_count", 0))
    parse_ms = _safe_float(getattr(report, "parse_ms", 0.0), 0.0)

    # Symbol breakdown bars
    raw_kind_counts = getattr(report, "kind_counts", None)
    kind_counts_map = raw_kind_counts if isinstance(raw_kind_counts, Mapping) else {}
    max_k = max((_safe_nonneg_int(v) for v in kind_counts_map.values()), default=0) or 1
    total_syms = max(1, len(symbols))
    kind_bars_html: list[str] = []
    for k, raw_cnt in kind_counts_map.items():
        cnt = _safe_nonneg_int(raw_cnt)
        pct = round((cnt / max_k) * 100.0, 1)
        share = round((cnt / total_syms) * 100.0, 1)
        cls = (
            "bar-accent"
            if k in ("CURVE", "MAP", "CUBOID", "CUBE_4", "CUBE_5")
            else ("bar-cyan" if k == "MEASUREMENT" else ("bar-warn" if k == "AXIS_PTS" else "bar-green"))
        )
        k_esc = _esc(k)
        kind_bars_html.append(
            f'<div class="kbar-row" data-jump-kind="{k_esc}" title="Click to filter Symbols by {k_esc}">'
            f'<span class="kbar-lbl">{k_esc}</span>'
            f'<div class="kbar-track"><div class="kbar-fill {cls}" style="width:{pct}%"></div></div>'
            f'<span class="kbar-val">{cnt} <span class="muted">({share}%)</span></span>'
            "</div>"
        )
    kind_bars_str = (
        "\n".join(kind_bars_html)
        if kind_bars_html
        else '<p class="muted" style="font-size:12px;margin:4px 0">No symbols declared.</p>'
    )

    raw_mod_common = getattr(report, "mod_common", None)
    mod_common_items = raw_mod_common.items() if isinstance(raw_mod_common, Mapping) else ()
    mod_common_rows = "".join(
        f"<tr><td class='mono muted'>{_esc(k)}</td><td class='mono'>{_esc(v)}</td></tr>"
        for k, v in mod_common_items
    ) or "<tr><td colspan='2' class='muted'>Not declared</td></tr>"

    raw_mod_par = getattr(report, "mod_par", None)
    mod_par = raw_mod_par if isinstance(raw_mod_par, Mapping) else {}
    raw_sys_consts = mod_par.get("system_constants", [])
    sys_consts = raw_sys_consts if isinstance(raw_sys_consts, (list, tuple)) else []
    sys_const_html = (
        "".join(f"<li class='mono'>{_esc(sc)}</li>" for sc in sys_consts)
        or "<li class='muted'>None</li>"
    )

    raw_sec_counts = getattr(report, "section_counts", None)
    sec_counts_map = raw_sec_counts if isinstance(raw_sec_counts, Mapping) else {}
    char_count = (
        _safe_nonneg_int(sec_counts_map["CHARACTERISTIC"])
        if "CHARACTERISTIC" in sec_counts_map
        else sum(1 for s in symbols if s is not None and getattr(s, "section", "") == "CHARACTERISTIC")
    )
    meas_count = (
        _safe_nonneg_int(sec_counts_map["MEASUREMENT"])
        if "MEASUREMENT" in sec_counts_map
        else sum(1 for s in symbols if s is not None and getattr(s, "section", "") == "MEASUREMENT")
    )
    axis_count = (
        _safe_nonneg_int(sec_counts_map["AXIS_PTS"])
        if "AXIS_PTS" in sec_counts_map
        else sum(1 for s in symbols if s is not None and getattr(s, "section", "") == "AXIS_PTS")
    )

    err_count = metrics["severity_counts"]["ERROR"]
    warn_count = metrics["severity_counts"]["WARNING"]
    info_count = metrics["severity_counts"]["INFO"]
    finding_count = metrics["finding_count"]
    orphan_compu = _safe_nonneg_int(code_counts.get("ORPHAN_COMPU", 0))
    orphan_layout = _safe_nonneg_int(code_counts.get("ORPHAN_LAYOUT", 0))
    orphan_tab = _safe_nonneg_int(code_counts.get("ORPHAN_COMPU_TAB", 0))
    compu_layout_sub = (
        f"{orphan_compu} + {orphan_layout} unused · {orphan_tab} orphan tab(s)"
        if orphan_tab > 0
        else f"{orphan_compu} + {orphan_layout} unused"
    )

    total_overlap_pairs = metrics["total_overlap_pairs"]
    total_alias_pairs = metrics["total_alias_pairs"]
    total_parse_errors = metrics["total_parse_errors"]
    actionable_overlap_symbols = metrics["actionable_overlap_symbols"]
    alias_overlap_symbols = metrics["alias_overlap_symbols"]
    unmapped_count = metrics["unmapped_count"]

    ovl_color = "var(--alert)" if total_overlap_pairs > 0 else "var(--ready)"
    ovl_sub = f"{actionable_overlap_symbols} conflict sym(s) · {total_alias_pairs} alias pair(s)"
    unmapped_color = "var(--warn)" if unmapped_count > 0 else "var(--ready)"
    unmapped_sub = (
        "No MEMORY_SEGMENT declared"
        if ("NO_MEMORY_SEGMENTS" in code_counts and unmapped_count == 0)
        else "Outside MEMORY_SEGMENT"
    )

    audit_badge_cls = (
        "toc-badge alert"
        if err_count > 0
        else ("toc-badge warn" if warn_count > 0 else "toc-badge")
    )

    audit_summary_parts = [
        f"{err_count} ERROR, {warn_count} WARNING, {info_count} INFO",
        f"Overlaps: {total_overlap_pairs} pair(s) ({actionable_overlap_symbols} sym(s))",
        f"Aliases: {total_alias_pairs} pair(s) ({alias_overlap_symbols} sym(s))",
        f"Parse errors: {total_parse_errors}",
    ]
    if metrics["has_truncation"]:
        audit_summary_parts.append("Finding rows capped at display limits")
    audit_summary_esc = _esc(" · ".join(audit_summary_parts))

    proto = getattr(report, "protocol", None)
    if_data_count = _safe_nonneg_int(getattr(proto, "if_data_count", 0)) if proto is not None else 0
    a2ml_state = "present" if (proto is not None and bool(getattr(proto, "has_a2ml", False))) else "absent"

    script_block = (
        'const REPORT = JSON.parse(document.getElementById("reportData").textContent);\n'
        f"{_REPORT_JS_BODY}"
    )

    audit_summary_obj = getattr(report, "audit_summary", None)
    av2_verdict = (
        str(getattr(audit_summary_obj, "overall_verdict", "PASS") or "PASS").upper()
        if audit_summary_obj is not None
        else ("BLOCK" if err_count > 0 else ("WARN" if warn_count > 0 else "PASS"))
    )
    if av2_verdict not in ("BLOCK", "WARN", "PASS"):
        av2_verdict = "PASS"
    av2_verdict_html = (
        f'<span id="auditVerdict" class="av2-verdict av2-v-{av2_verdict}">{av2_verdict}</span>'
    )
    av2_gates_ssr = ""
    if audit_summary_obj is not None:
        gate_cards: list[str] = []
        for g in _safe_seq(getattr(audit_summary_obj, "gates", None)):
            g_dom = _esc(getattr(g, "domain", ""))
            g_st = str(getattr(g, "status", "PASS") or "PASS").upper()
            if g_st not in ("BLOCK", "WARN", "PASS"):
                g_st = "PASS"
            g_cls = "p-alert" if g_st == "BLOCK" else ("p-warn" if g_st == "WARN" else "p-ready")
            ge = _safe_nonneg_int(getattr(g, "error_count", 0))
            gw = _safe_nonneg_int(getattr(g, "warning_count", 0))
            gi = _safe_nonneg_int(getattr(g, "info_count", 0))
            gc = _safe_nonneg_int(getattr(g, "actionable_clusters", 0))
            gate_cards.append(
                f'<button type="button" class="av2-gate g-{g_st}" data-gate="{g_dom}">'
                f'<div class="av2-gate-top"><span class="av2-gate-name mono">{g_dom}</span>'
                f'<span class="pill {g_cls}">{g_st}</span></div>'
                f'<div class="av2-gate-nums mono">E:{ge} W:{gw} I:{gi} · {gc} cl.</div>'
                f"</button>"
            )
        av2_gates_ssr = "".join(gate_cards)
    av2_root_cls = "av2-hidden" if audit_summary_obj is None else ""
    av2_raw_cls = "av2-hidden" if audit_summary_obj is not None else ""

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en" data-theme="dark">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{title_esc}</title>\n"
        f"<style>{_REPORT_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '<header class="topbar">\n'
        '  <span class="brand-pill">FOLIO-A2L · REPORT</span>\n'
        "  <div>\n"
        f'    <div class="topbar-title mono">{fname_esc}</div>\n'
        f'    <div class="topbar-sub">ASAP2 {ver_esc} · {proj_esc} · {line_count:,} lines · parsed in {parse_ms:.1f} ms via folio-a2l</div>\n'
        "  </div>\n"
        '  <div class="omnibox-wrap">\n'
        '    <input id="omnibox" class="omnibox" type="search" placeholder="Global search (/): symbol, 0x address, group, COMPU, issue…" aria-label="Global report search">\n'
        "  </div>\n"
        '  <button class="btn" id="themeBtn" type="button">Light / Dark</button>\n'
        '  <button class="btn" id="printBtn" type="button">Print / PDF</button>\n'
        "</header>\n\n"
        '<div class="shell">\n'
        '  <nav class="sidebar" aria-label="Report Sections">\n'
        '    <div class="toc-hdr">Report Sections</div>\n'
        f'    <a class="toc-link active" href="#sec-triage"><span>0. Guided Triage</span><span class="{audit_badge_cls}">{av2_verdict}</span></a>\n'
        f'    <a class="toc-link" href="#sec-overview"><span>1. Executive Overview</span><span class="toc-badge">{ver_esc}</span></a>\n'
        f'    <a class="toc-link" href="#sec-memory"><span>2. Memory Map</span><span class="toc-badge">{len(segments)} seg</span></a>\n'
        f'    <a class="toc-link" href="#sec-symbols"><span>3. Symbol Explorer</span><span class="toc-badge">{len(symbols)}</span></a>\n'
        f'    <a class="toc-link" href="#sec-hierarchy"><span>4. Groups &amp; Functions</span><span class="toc-badge">{len(groups) + len(functions)}</span></a>\n'
        f'    <a class="toc-link" href="#sec-compu"><span>5. COMPU_METHOD</span><span class="toc-badge">{len(compu_methods)}</span></a>\n'
        f'    <a class="toc-link" href="#sec-layouts"><span>6. RECORD_LAYOUT</span><span class="toc-badge">{len(record_layouts)}</span></a>\n'
        f'    <a class="toc-link" href="#sec-protocol"><span>7. XCP &amp; ASAP2 1.7</span><span class="toc-badge">{if_data_count}</span></a>\n'
        f'    <a class="toc-link" href="#sec-audit"><span>8. Integrity Audit</span><span class="{audit_badge_cls}">{finding_count}</span></a>\n\n'
        '    <div class="toc-hdr" style="margin-top:16px">Quick Slice Export</div>\n'
        '    <div style="display:flex;flex-direction:column;gap:6px;padding:0 6px;">\n'
        '      <button class="btn" id="exportCsvBtn" type="button">Download Filtered CSV</button>\n'
        '      <button class="btn" id="exportJsonBtn" type="button">Download Full JSON</button>\n'
        "    </div>\n"
        '    <div class="toc-hdr" style="margin-top:16px">Provenance</div>\n'
        '    <div class="muted" style="font-size:11px;padding:0 8px;">\n'
        '      100% offline single-file HTML report (zero external CDN calls). Generated standalone by <span class="mono">folio-a2l</span>.\n'
        "    </div>\n"
        "  </nav>\n\n"
        '  <main class="main">\n'
        f"{gt_step1_html}"
        "    <!-- §1 Executive Overview -->\n"
        '    <section id="sec-overview" class="block">\n'
        '      <div class="sec-head">\n'
        "        <h2>§1 Executive Overview &amp; ECU Identity</h2>\n"
        f'        <span class="muted mono">{size_bytes:,} B · {line_count:,} lines · {hdr_ver_esc}</span>\n'
        "      </div>\n"
        '      <div class="kpi-grid">\n'
        f'        <div class="kpi-card"><div class="kpi-lbl">Symbols Total</div><div class="kpi-val">{len(symbols)}</div><div class="kpi-sub">{char_count} CHAR · {meas_count} MEAS · {axis_count} AXIS</div></div>\n'
        f'        <div class="kpi-card"><div class="kpi-lbl">Memory Segments</div><div class="kpi-val" style="color:var(--source)">{len(segments)}</div><div class="kpi-sub">{len(unmapped_ranges)} unmapped cluster(s)</div></div>\n'
        f'        <div class="kpi-card"><div class="kpi-lbl">Groups / Functions</div><div class="kpi-val">{len(groups)} / {len(functions)}</div><div class="kpi-sub">Cross-linked hierarchy</div></div>\n'
        f'        <div class="kpi-card"><div class="kpi-lbl">Compu / Layouts</div><div class="kpi-val">{len(compu_methods)} / {len(record_layouts)}</div><div class="kpi-sub">{compu_layout_sub}</div></div>\n'
        f'        <div class="kpi-card"><div class="kpi-lbl">Address Overlaps</div><div class="kpi-val" style="color:{ovl_color}">{total_overlap_pairs}</div><div class="kpi-sub">{ovl_sub}</div></div>\n'
        f'        <div class="kpi-card"><div class="kpi-lbl">Unmapped Addrs</div><div class="kpi-val" style="color:{unmapped_color}">{unmapped_count}</div><div class="kpi-sub">{unmapped_sub}</div></div>\n'
        "      </div>\n\n"
        f"{fw_banner_html}"
        '      <div class="two-col">\n'
        '        <div class="subcard">\n'
        "          <h3>Project &amp; MOD_COMMON Identity</h3>\n"
        "          <table>\n"
        "            <tbody>\n"
        f'              <tr><td class="mono muted">ASAP2_VERSION</td><td class="mono">{ver_esc}</td></tr>\n'
        f'              <tr><td class="mono muted">PROJECT / MODULE</td><td class="mono">{proj_esc}</td></tr>\n'
        f'              <tr><td class="mono muted">HEADER</td><td>{hdr_cmt_esc} ({hdr_ver_esc})</td></tr>\n'
        f'              <tr><td class="mono muted">PROJECT_NO</td><td class="mono">{proj_no_esc}</td></tr>\n'
        f"              {mod_common_rows}\n"
        "            </tbody>\n"
        "          </table>\n"
        "        </div>\n"
        '        <div class="subcard">\n'
        "          <h3>Symbol Breakdown by Kind (Click to Filter)</h3>\n"
        f"          {kind_bars_str}\n"
        '          <h3 style="margin-top:14px">MOD_PAR System Constants</h3>\n'
        f'          <ul style="margin:0;padding-left:18px;font-size:12px;">{sys_const_html}</ul>\n'
        "        </div>\n"
        "      </div>\n"
        "    </section>\n\n"
        "    <!-- §2 Interactive Memory Map -->\n"
        '    <section id="sec-memory" class="block">\n'
        '      <div class="sec-head">\n'
        "        <h2>§2 Memory Segment &amp; Address-Density Map</h2>\n"
        '        <span class="muted">Click any block in the map or row below to filter §3 Symbol Explorer</span>\n'
        "      </div>\n"
        f"      {mem_svg}\n"
        '      <div style="overflow-x:auto">\n'
        "        <table>\n"
        "          <thead><tr><th>Segment</th><th>Usage</th><th>Kind</th><th>Base</th><th>End</th><th>Size</th><th>Symbols</th><th>Occupied</th><th>Overlaps</th><th>Line</th></tr></thead>\n"
        '          <tbody id="segTableBody"></tbody>\n'
        "        </table>\n"
        "      </div>\n"
        "    </section>\n\n"
        "    <!-- §3 Interactive Symbol Explorer -->\n"
        '    <section id="sec-symbols" class="block">\n'
        '      <div class="sec-head">\n'
        "        <h2>§3 Symbol Explorer (CHARACTERISTIC · MEASUREMENT · AXIS_PTS)</h2>\n"
        '        <span id="symCountBadge" class="muted mono"></span>\n'
        "      </div>\n"
        '      <div class="toolbar">\n'
        '        <input id="symSearch" class="input-sm" type="search" placeholder="Filter name, 0x addr, unit, compu…">\n'
        '        <select id="symKindSel" class="input-sm" style="min-width:140px"></select>\n'
        '        <select id="symSegSel" class="input-sm" style="min-width:150px"></select>\n'
        '        <button class="chip" id="symIssueChip" type="button">Issues Only</button>\n'
        '        <button class="chip alert" id="symOvlChip" type="button">Overlaps Only</button>\n'
        '        <button class="btn" id="symResetBtn" type="button">Reset Filters</button>\n'
        "      </div>\n"
        '      <div style="overflow-x:auto">\n'
        "        <table>\n"
        "          <thead>\n"
        "            <tr>\n"
        '              <th class="sortable" data-sort="name">Symbol Name ↕</th>\n'
        '              <th class="sortable" data-sort="kind">Kind ↕</th>\n'
        '              <th class="sortable" data-sort="address">Address ↕</th>\n'
        '              <th class="sortable" data-sort="length">Size ↕</th>\n'
        "              <th>Segment</th>\n"
        "              <th>COMPU_METHOD</th>\n"
        "              <th>Limits / Unit</th>\n"
        "              <th>Flags</th>\n"
        f"{fw_th_html}"
        "            </tr>\n"
        "          </thead>\n"
        '          <tbody id="symTableBody"></tbody>\n'
        "        </table>\n"
        "      </div>\n"
        '      <div class="pager">\n'
        '        <span id="symPagerInfo"></span>\n'
        '        <div style="display:flex;gap:6px">\n'
        '          <button class="btn" id="symPrevBtn" type="button">← Prev</button>\n'
        '          <button class="btn" id="symNextBtn" type="button">Next →</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div id="symDetailDrawer" class="detail-drawer"></div>\n'
        "    </section>\n\n"
        "    <!-- §4 Hierarchy Tree -->\n"
        '    <section id="sec-hierarchy" class="block">\n'
        '      <div class="sec-head">\n'
        "        <h2>§4 GROUP &amp; FUNCTION Hierarchy</h2>\n"
        '        <div style="display:flex;gap:6px">\n'
        f'          <button class="chip active" id="tabGroups" type="button">GROUPs ({len(groups)})</button>\n'
        f'          <button class="chip" id="tabFuncs" type="button">FUNCTIONs ({len(functions)})</button>\n'
        '          <button class="btn" id="expandTreeBtn" type="button">Expand All</button>\n'
        '          <button class="btn" id="collapseTreeBtn" type="button">Collapse All</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div id="hierarchyHost"></div>\n'
        "    </section>\n\n"
        "    <!-- §5 COMPU_METHOD -->\n"
        '    <section id="sec-compu" class="block">\n'
        '      <div class="sec-head">\n'
        "        <h2>§5 Conversions (COMPU_METHOD &amp; COMPU_TAB / VTAB)</h2>\n"
        '        <div style="display:flex;gap:8px;align-items:center">\n'
        '          <input id="compuSearch" class="input-sm" type="search" placeholder="Search COMPU_METHOD…">\n'
        f'          <button class="chip warn" id="compuUnusedChip" type="button">Unused Only ({orphan_compu})</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div style="overflow-x:auto">\n'
        "        <table>\n"
        "          <thead><tr><th>Name</th><th>Type</th><th>Formula / Table Ref</th><th>Unit / Format</th><th>Refs</th><th>Status</th></tr></thead>\n"
        '          <tbody id="compuBody"></tbody>\n'
        "        </table>\n"
        "      </div>\n"
        "    </section>\n\n"
        "    <!-- §6 RECORD_LAYOUT -->\n"
        '    <section id="sec-layouts" class="block">\n'
        '      <div class="sec-head">\n'
        "        <h2>§6 RECORD_LAYOUT Reference</h2>\n"
        '        <div style="display:flex;gap:8px;align-items:center">\n'
        '          <input id="rlSearch" class="input-sm" type="search" placeholder="Search RECORD_LAYOUT…">\n'
        f'          <button class="chip warn" id="rlUnusedChip" type="button">Unused Only ({orphan_layout})</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div style="overflow-x:auto">\n'
        "        <table>\n"
        "          <thead><tr><th>Name</th><th>FNC_VALUES / Deposit Summary</th><th>Fields</th><th>Refs</th><th>Status</th></tr></thead>\n"
        '          <tbody id="rlBody"></tbody>\n'
        "        </table>\n"
        "      </div>\n"
        "    </section>\n\n"
        "    <!-- §7 Protocol & ASAP2 1.7 -->\n"
        '    <section id="sec-protocol" class="block">\n'
        '      <div class="sec-head">\n'
        "        <h2>§7 XCP / IF_DATA / DAQ &amp; ASAP2 1.7 Advanced Blocks</h2>\n"
        f'        <span class="muted">A2ML: {a2ml_state} · {if_data_count} IF_DATA block(s)</span>\n'
        "      </div>\n"
        '      <div class="two-col" id="protoCards"></div>\n'
        '      <div style="overflow-x:auto;margin-top:14px">\n'
        "        <table>\n"
        "          <thead><tr><th>Block Kind</th><th>Name</th><th>Description</th><th>Line</th></tr></thead>\n"
        '          <tbody id="advBody"></tbody>\n'
        "        </table>\n"
        "      </div>\n"
        "    </section>\n\n"
        "    <!-- §8 Integrity Audit -->\n"
        '    <section id="sec-audit" class="block">\n'
        '      <div class="sec-head">\n'
        f"        <h2>§8 Integrity &amp; Hygiene Audit {av2_verdict_html}</h2>\n"
        f'        <span id="auditCount" class="muted mono">{finding_count} finding(s)</span>\n'
        "      </div>\n"
        f'      <div id="auditSummary" class="muted mono" style="font-size:12px;margin-bottom:10px">{audit_summary_esc}</div>\n'
        f"{gt_steps234_html}"
        f'      <div id="auditV2Root" class="{av2_root_cls}">\n'
        f'        <div id="auditGatesStrip" class="av2-gates">{av2_gates_ssr}</div>\n'
        '        <div id="auditAtlasBar" class="av2-atlas"></div>\n'
        '        <div class="av2-ctrl">\n'
        '          <div class="av2-seg" role="group" aria-label="Audit View Mode">\n'
        '            <button type="button" id="av2ModeIsland" class="active">Actionable Islands</button>\n'
        '            <button type="button" id="av2ModePattern">Pattern Buckets</button>\n'
        '            <button type="button" id="av2ModeLedger">Code Ledger</button>\n'
        '            <button type="button" id="av2ModeRaw">Raw Findings</button>\n'
        "          </div>\n"
        '          <div class="av2-seg" role="group" aria-label="Severity Filter">\n'
        '            <button type="button" id="av2SevErr">ERROR</button>\n'
        '            <button type="button" id="av2SevEw" class="active">E+W</button>\n'
        '            <button type="button" id="av2SevAll">ALL</button>\n'
        "          </div>\n"
        '          <input id="av2Search" class="input-sm" type="search" placeholder="Filter symbol, code, layout, 0x…">\n'
        '          <button type="button" class="btn" id="av2ClearFilters">Reset Filters</button>\n'
        '          <button type="button" class="btn" id="exportAuditCsvBtn">Export Clusters CSV</button>\n'
        "        </div>\n"
        '        <div id="av2Workbench" class="av2-wb">\n'
        '          <div class="av2-panel">\n'
        '            <div class="av2-stream-head"><span id="av2StreamMeta" class="mono"></span></div>\n'
        '            <div id="av2StreamList" class="av2-stream-list"></div>\n'
        '            <div id="av2Pager" class="av2-pager"></div>\n'
        "          </div>\n"
        '          <div id="av2Inspector" class="av2-panel"></div>\n'
        "        </div>\n"
        '        <div id="av2LedgerWrap" class="av2-hidden" style="overflow-x:auto;margin-bottom:12px">\n'
        "          <table>\n"
        "            <thead><tr><th>Severity</th><th>Domain</th><th>Code (click to filter)</th><th>Exact Total</th><th>Islands</th><th>Capped Rows</th></tr></thead>\n"
        '            <tbody id="av2LedgerBody"></tbody>\n'
        "          </table>\n"
        "        </div>\n"
        "      </div>\n"
        f'      <div id="auditRawWrap" class="{av2_raw_cls}">\n'
        '        <div class="toolbar" id="auditChips"></div>\n'
        '        <div style="overflow-x:auto">\n'
        "          <table>\n"
        "            <thead><tr><th>Severity</th><th>Code</th><th>Symbol / Target</th><th>Address</th><th>Message</th></tr></thead>\n"
        '            <tbody id="auditBody"></tbody>\n'
        "          </table>\n"
        "        </div>\n"
        "      </div>\n"
        "    </section>\n"
        "  </main>\n"
        "</div>\n\n"
        f'<script id="reportData" type="application/json">\n{payload_json}\n</script>\n'
        f"<script>\n{script_block}\n</script>\n"
        "</body>\n"
        "</html>\n"
    )


def export_html_report(report: A2LReport, out_path: object) -> tuple[Path, int]:
    """Validate ``out_path`` fail-fast and atomically write the standalone HTML report."""
    target = validate_output_path(out_path)
    html_doc = render_html_report(report)
    return atomic_write_text(target, html_doc)
