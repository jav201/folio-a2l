"""Core audit engine and end-to-end A2L analysis pipeline for folio-a2l.

Pure Python 3.12 standard library only (zero third-party dependencies).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import heapq
import math
import os
import re
import stat
import time
from typing import Any

from folio_a2l.cache import (
    compute_content_hash,
    get_cached_report,
    is_cache_disabled,
    store_cached_report,
)
from folio_a2l.clustering import build_audit_summary_v2
from folio_a2l.model import (
    A2LReport,
    AuditFinding,
    AuditSummaryV2,
    CompuMethodReport,
    DEFAULT_MAX_A2L_BYTES,
    HierarchyNode,
    MAX_ADDRESS_SPACE,
    MAX_ALIGNMENT_BYTES,
    MAX_ERROR_CLUSTER_WITNESSES,
    MAX_OVERLAP_FINDINGS,
    MAX_OVERLAP_PEERS,
    MAX_PARSE_ERRORS,
    MemorySegmentReport,
    ParserDiagnostic,
    ProtocolReport,
    RecordLayoutReport,
    SEVERITY_RANK,
    SymbolReport,
    UNMAPPED_CLUSTER_GAP,
    sanitize_text,
    validate_input_path,
)
from folio_a2l.parser import (
    build_section_tree,
    detect_binary_or_utf16,
    extract_compu_and_layouts,
    extract_hierarchy,
    extract_includes,
    extract_memory_segments,
    extract_metadata,
    extract_protocol,
    extract_symbols,
    flatten_sections,
    strip_a2l_comments,
)

_SEG_KIND_TO_REGION: dict[str, str] = {
    "FLASH": "flash",
    "RAM": "ram",
    "ROM": "rom",
    "EEPROM": "eeprom",
    "NOT_IN_ECU": "not_in_ecu",
}

_COMPU_SENTINELS: frozenset[str] = frozenset({"", "NO_COMPU_METHOD"})

_MEAS_WRITABLE_ACCESS: frozenset[str] = frozenset(
    {"READ_WRITE", "RW", "CALIBRATION", "WRITE"}
)

_CHAR_READONLY_ACCESS: frozenset[str] = frozenset(
    {"READ_ONLY", "RO", "NO_CALIBRATION", "NOT_IN_MCD_SYSTEM", "OFFLINE_CALIBRATION"}
)

_SYNTHETIC_TREE_TRUNC_PREFIX: str = "Additional parse errors truncated"
_SYNTHETIC_TREE_TRUNC_RE = re.compile(
    r"^Additional parse errors truncated \((\d+) more not shown"
)

# Backstop for pathological distinct-span bitmask cliques where > 512 distinct masks
# overlap within an 8-byte window.
_MAX_PATHOLOGICAL_BITMASK_CHECKS: int = 500_000

_EXPECTED_AXES_BY_KIND: dict[str, int] = {
    "CURVE": 1,
    "MAP": 2,
    "CUBOID": 3,
    "CUBE_4": 4,
    "CUBE_5": 5,
}

_INT_DATATYPE_LIMITS: dict[str, tuple[float, float]] = {
    "UBYTE": (0.0, 255.0),
    "SBYTE": (-128.0, 127.0),
    "UWORD": (0.0, 65535.0),
    "SWORD": (-32768.0, 32767.0),
    "ULONG": (0.0, 4294967295.0),
    "SLONG": (-2147483648.0, 2147483647.0),
}

_DATATYPE_TO_ALIGN_KEY: dict[str, str] = {
    "UBYTE": "ALIGNMENT_BYTE",
    "SBYTE": "ALIGNMENT_BYTE",
    "BYTE": "ALIGNMENT_BYTE",
    "UWORD": "ALIGNMENT_WORD",
    "SWORD": "ALIGNMENT_WORD",
    "WORD": "ALIGNMENT_WORD",
    "ULONG": "ALIGNMENT_LONG",
    "SLONG": "ALIGNMENT_LONG",
    "LONG": "ALIGNMENT_LONG",
    "A_UINT64": "ALIGNMENT_INT64",
    "A_INT64": "ALIGNMENT_INT64",
    "UINT64": "ALIGNMENT_INT64",
    "INT64": "ALIGNMENT_INT64",
    "FLOAT16_IEEE": "ALIGNMENT_FLOAT16_IEEE",
    "FLOAT32_IEEE": "ALIGNMENT_FLOAT32_IEEE",
    "FLOAT64_IEEE": "ALIGNMENT_FLOAT64_IEEE",
}

_ALIGNMENT_DIRECTIVE_KEYS: frozenset[str] = frozenset(_DATATYPE_TO_ALIGN_KEY.values())


def _parse_valid_alignment_int(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            val = int(s, 0)
        except ValueError:
            return None
    else:
        return None
    if 1 <= val <= MAX_ALIGNMENT_BYTES and (val & (val - 1)) == 0:
        return val
    return None


def _layout_has_no_axis_pts(rl_data: dict[str, Any] | None) -> bool:
    if not rl_data:
        return False
    for it in rl_data.get("layout_items") or ():
        if str(it.get("keyword", "")).strip().upper().startswith("NO_AXIS_PTS_"):
            return True
    for fld in rl_data.get("fields") or ():
        if str(fld).lstrip().upper().startswith("NO_AXIS_PTS_"):
            return True
    return False


def _required_symbol_alignment(
    sym: dict[str, Any],
    rl_data: dict[str, Any] | None,
    mod_aligns: dict[str, int],
) -> int:
    """Resolve effective ASAP2 alignment requirement (RECORD_LAYOUT > MOD_COMMON > default 1)."""
    rl_aligns_raw = rl_data.get("alignments") if rl_data else None
    rl_aligns: dict[str, int] = rl_aligns_raw if isinstance(rl_aligns_raw, dict) else {}
    if not rl_aligns and not mod_aligns:
        return 1

    datatypes: list[str] = []
    if rl_data:
        for it in rl_data.get("layout_items") or ():
            kw = str(it.get("keyword", "")).strip().upper()
            if kw == "RESERVED":
                continue
            dt = str(it.get("datatype", "")).strip().upper()
            if dt in _DATATYPE_TO_ALIGN_KEY:
                datatypes.append(dt)
    if not datatypes:
        sym_dt = str(sym.get("datatype", "")).strip().upper()
        if sym_dt in _DATATYPE_TO_ALIGN_KEY:
            datatypes.append(sym_dt)

    req = 1
    for dt in datatypes:
        akey = _DATATYPE_TO_ALIGN_KEY[dt]
        if akey in rl_aligns:
            val = _parse_valid_alignment_int(rl_aligns[akey])
            if val is not None and val > req:
                req = val
        elif akey in mod_aligns:
            val = mod_aligns[akey]
            if val > req:
                req = val
    return req


def _fmt_addr(addr: int) -> str:
    """Format an ECU address as uppercase hex (8-digit padded within 32-bit)."""
    if 0 <= addr <= 0xFFFFFFFF:
        return f"0x{addr:08X}"
    return f"0x{addr:X}"


def _fmt_span(start: int, end: int) -> str:
    """Format a half-open ECU address span ``[start..end)``."""
    return f"[{_fmt_addr(start)}..{_fmt_addr(end)})"


def _fmt_mask(mask: int) -> str:
    """Format a positive BIT_MASK as uppercase hex."""
    if 0 <= mask <= 0xFFFF:
        return f"0x{mask:04X}"
    return f"0x{mask:X}"


def _span_length(length: int | None) -> int:
    """Return a positive byte span length (>= 1) for address geometry."""
    if length is None or isinstance(length, bool) or length < 1:
        return 1
    return int(length)


def _get_mod_idx(obj: dict[str, Any]) -> int:
    """Extract integer module_index defaulting to -1 for legacy unscoped inputs."""
    val = obj.get("module_index", -1)
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return -1


def _get_addr_ext(obj: dict[str, Any]) -> int:
    """Extract integer address_extension defaulting to 0."""
    val = obj.get("address_extension", 0)
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return 0


def _is_writable(sym: dict[str, Any]) -> bool:
    """Return True iff the symbol can be written by calibration/measurement tools."""
    sec = str(sym.get("section", "")).strip().upper()
    acc = str(sym.get("access", "")).strip().upper()
    if sec == "MEASUREMENT":
        return acc in _MEAS_WRITABLE_ACCESS
    return acc not in _CHAR_READONLY_ACCESS


def _parse_limit_float(raw: object) -> float | None:
    """Parse a finite numeric limit (decimal float or 0x hex int) without raising."""
    s = str(raw).strip() if raw is not None else ""
    if not s or len(s) > 64:
        return None
    try:
        if s.startswith(("0x", "0X", "-0x", "-0X", "+0x", "+0X")):
            val = float(int(s, 16))
        else:
            val = float(s)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(val):
        return None
    return val


def _span_bounds(item: dict[str, Any]) -> tuple[int, int]:
    """Resolve ``(start, end)`` from either span dicts or raw symbol dicts."""
    start_raw = item.get("start")
    if start_raw is None:
        addr_raw = item.get("address")
        start = 0 if addr_raw is None else int(addr_raw)
    else:
        start = int(start_raw)

    end_raw = item.get("end")
    if end_raw is None:
        end = start + _span_length(item.get("length"))
    else:
        end = int(end_raw)
    return start, end


def _declared_length(item: dict[str, Any], start: int, end: int) -> int | None:
    """Return declared positive byte length for BIT_MASK sizing, or None if unknown."""
    if item.get("size_unknown"):
        return None
    if "length" in item:
        raw_len = item["length"]
        if raw_len is None or isinstance(raw_len, bool):
            return None
        return int(raw_len)
    return end - start


def _positive_bit_mask(item: dict[str, Any]) -> int | None:
    """Return strictly positive integer BIT_MASK, or None."""
    raw_bm = item.get("bit_mask")
    if isinstance(raw_bm, int) and not isinstance(raw_bm, bool) and raw_bm > 0:
        return raw_bm
    return None


def _is_struct_subview_link(parent_link: str, child_link: str) -> bool:
    """Return True iff parent_link and child_link share a non-empty struct/array base."""
    if not parent_link or not child_link:
        return False
    if parent_link == child_link:
        return True
    return child_link.startswith((parent_link + ".", parent_link + "["))


def _parent_link_prefixes(link: str) -> list[str]:
    """Return all strict parent prefixes before '.' or '[' delimiters in link."""
    if not link:
        return []
    prefixes: list[str] = []
    for idx, ch in enumerate(link):
        if idx > 0 and ch in (".", "["):
            prefixes.append(link[:idx])
    return prefixes


def _merge_interval_bytes(intervals: list[tuple[int, int]]) -> int:
    """Compute total bytes covered by the union of half-open intervals [s, e)."""
    if not intervals:
        return 0
    sorted_iv = sorted(intervals)
    total = 0
    cur_s, cur_e = sorted_iv[0]
    for s, e in sorted_iv[1:]:
        if s <= cur_e:
            if e > cur_e:
                cur_e = e
        else:
            total += cur_e - cur_s
            cur_s, cur_e = s, e
    total += cur_e - cur_s
    return total


def _cluster_unmapped(
    spans: list[tuple[int, int, str]],
    *,
    module_name: str = "",
    address_extension: int = 0,
) -> list[dict[str, Any]]:
    """Merge unmapped address spans separated by at most UNMAPPED_CLUSTER_GAP."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda item: (item[0], item[1], item[2]))
    clusters: list[dict[str, Any]] = []
    cur_start, cur_end, first_name = ordered[0]
    cur_count = 1
    cur_sample: list[str] = [first_name]

    def _make_cluster(s: int, e: int, cnt: int, sample: list[str]) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "start": s,
            "end": e,
            "count": cnt,
            "sample": sample,
        }
        if module_name:
            entry["module_name"] = module_name
        if address_extension != 0:
            entry["address_extension"] = address_extension
        return entry

    for s, e, name in ordered[1:]:
        if s <= cur_end + UNMAPPED_CLUSTER_GAP:
            if e > cur_end:
                cur_end = e
            cur_count += 1
            if len(cur_sample) < 4 and name not in cur_sample:
                cur_sample.append(name)
        else:
            clusters.append(_make_cluster(cur_start, cur_end, cur_count, cur_sample))
            cur_start, cur_end = s, e
            cur_count = 1
            cur_sample = [name]

    clusters.append(_make_cluster(cur_start, cur_end, cur_count, cur_sample))
    return clusters


class _Fenwick:
    """Compact 1-based Fenwick tree (Binary Indexed Tree) for O(log M) prefix sums."""

    __slots__ = ("_n", "_tree")

    def __init__(self, size: int) -> None:
        self._n = size
        self._tree = [0] * (size + 1)

    def add(self, idx: int, delta: int) -> None:
        if delta == 0:
            return
        n = self._n
        tree = self._tree
        i = idx
        while i <= n:
            tree[i] += delta
            i += i & -i

    def query(self, idx: int) -> int:
        if idx <= 0:
            return 0
        tree = self._tree
        s = 0
        i = min(idx, self._n)
        while i > 0:
            s += tree[i]
            i -= i & -i
        return s


def _count_overlapping_pairs(intervals: list[tuple[int, int]]) -> int:
    """Count unordered overlapping half-open interval pairs in O(N log N)."""
    valid = [(s, e) for s, e in intervals if s < e]
    n = len(valid)
    if n < 2:
        return 0
    starts = sorted(iv[0] for iv in valid)
    ends = sorted(iv[1] for iv in valid)
    total_deg = 0
    for s, e in valid:
        deg = bisect_left(starts, e) - bisect_right(ends, s) - 1
        if deg > 0:
            total_deg += deg
    return total_deg // 2


# ---------------------------------------------------------------------------
# Node 1: _bitmask_byte_bits
# ---------------------------------------------------------------------------


def _bitmask_byte_bits(
    address: int,
    byte_length: int,
    endian: str,
    bit_mask: int,
) -> dict[int, int] | None:
    """Map a positive scalar BIT_MASK onto concrete ECU byte addresses.

    Honors MSB_LAST/LITTLE_ENDIAN, MSB_FIRST/BIG_ENDIAN, MSB_FIRST_MSW_LAST,
    and MSB_LAST_MSW_FIRST. Returns None (fail-safe full unmasked span) on
    oversized containers (> 8 bytes), non-positive or overflowing bitmasks,
    odd word-swapped sizes (> 1), or unknown byte orders without large-shift
    allocation.
    """
    if (
        isinstance(byte_length, bool)
        or isinstance(bit_mask, bool)
        or byte_length <= 0
        or byte_length > 8
        or bit_mask <= 0
        or bit_mask.bit_length() > 8 * byte_length
    ):
        return None

    norm_endian = endian.strip().upper() if endian else ""
    if norm_endian in ("", "MSB_LAST", "LITTLE_ENDIAN"):
        mode = 0
    elif norm_endian in ("MSB_FIRST", "BIG_ENDIAN"):
        mode = 1
    elif norm_endian == "MSB_FIRST_MSW_LAST":
        if byte_length > 1 and byte_length % 2 != 0:
            return None
        mode = 2
    elif norm_endian == "MSB_LAST_MSW_FIRST":
        if byte_length > 1 and byte_length % 2 != 0:
            return None
        mode = 3
    else:
        return None

    byte_bits: dict[int, int] = {}
    for v in range(byte_length):
        byte_val = (bit_mask >> (8 * v)) & 0xFF
        if byte_val == 0:
            continue
        if mode == 0:
            mem_off = v
        elif mode == 1:
            mem_off = byte_length - 1 - v
        elif mode == 2:
            mem_off = 0 if byte_length == 1 else (v ^ 1)
        else:
            mem_off = 0 if byte_length == 1 else ((byte_length - 1 - v) ^ 1)
        byte_bits[address + mem_off] = byte_val

    return byte_bits if byte_bits else None


# ---------------------------------------------------------------------------
# Node 2: _classify_overlap_pair
# ---------------------------------------------------------------------------


def _classify_overlap_pair(
    a: dict[str, Any],
    b: dict[str, Any],
    seg_name: str,
) -> tuple[str, str, str] | None:
    """Exhaustively classify two same-scope overlapping symbols.

    Returns ``None`` for same-name duplicates or disjoint BIT_MASK footprints,
    otherwise ``(severity, code, ste100_message)``.
    """
    a_name = sanitize_text(a.get("name", ""))
    b_name = sanitize_text(b.get("name", ""))
    a_mod = _get_mod_idx(a)
    b_mod = _get_mod_idx(b)

    # 1. Same non-empty name in same module -> handled by DUPLICATE_SYMBOL.
    if a_name and a_name == b_name and a_mod == b_mod:
        return None

    a_start, a_end = _span_bounds(a)
    b_start, b_end = _span_bounds(b)
    if a_end <= b_start or b_end <= a_start:
        return None

    overlap_bytes = min(a_end, b_end) - max(a_start, b_start)
    seg_label = sanitize_text(seg_name or str(a.get("seg_name", "(unmapped)")))
    a_rw = _is_writable(a)
    b_rw = _is_writable(b)

    # 2. Positive BIT_MASK evaluation (fail-safe to full unmasked span if None).
    a_bm = _positive_bit_mask(a)
    b_bm = _positive_bit_mask(b)
    a_bits: dict[int, int] | None = None
    b_bits: dict[int, int] | None = None

    if a_bm is not None:
        a_decl_len = _declared_length(a, a_start, a_end)
        if a_decl_len is not None:
            a_bits = _bitmask_byte_bits(
                a_start, a_decl_len, str(a.get("endian", "")), a_bm
            )
    if b_bm is not None:
        b_decl_len = _declared_length(b, b_start, b_end)
        if b_decl_len is not None:
            b_bits = _bitmask_byte_bits(
                b_start, b_decl_len, str(b.get("endian", "")), b_bm
            )

    if a_bits is not None and b_bits is not None:
        shared = any(
            (a_bits[addr] & b_bits[addr]) != 0 for addr in a_bits if addr in b_bits
        )
        if not shared:
            return None
        assert a_bm is not None and b_bm is not None
        if a_rw and b_rw:
            return (
                "WARNING",
                "ADDR_OVERLAP_BITFIELD_RW",
                sanitize_text(
                    f"Writable '{a_name}' {_fmt_span(a_start, a_end)} "
                    f"(BIT_MASK {_fmt_mask(a_bm)}) shares bits with writable "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} "
                    f"(BIT_MASK {_fmt_mask(b_bm)}) ({overlap_bytes} B) in {seg_label}."
                ),
            )
        return (
            "INFO",
            "ADDR_BITFIELD_VIEW",
            sanitize_text(
                f"Bitfield '{a_name}' {_fmt_span(a_start, a_end)} "
                f"(BIT_MASK {_fmt_mask(a_bm)}) shares read-safe bits with "
                f"'{b_name}' {_fmt_span(b_start, b_end)} "
                f"(BIT_MASK {_fmt_mask(b_bm)}) ({overlap_bytes} B) in {seg_label}."
            ),
        )

    if (a_bits is not None) ^ (b_bits is not None):
        if a_bits is not None:
            m_name, m_start, m_end, m_bits, m_bm = a_name, a_start, a_end, a_bits, a_bm
            u_name, u_start, u_end = b_name, b_start, b_end
        else:
            assert b_bits is not None
            m_name, m_start, m_end, m_bits, m_bm = b_name, b_start, b_end, b_bits, b_bm
            u_name, u_start, u_end = a_name, a_start, a_end

        if not any(u_start <= addr < u_end for addr in m_bits):
            return None

        if u_start <= m_start and m_end <= u_end:
            assert m_bm is not None
            if a_rw and b_rw:
                return (
                    "WARNING",
                    "ADDR_OVERLAP_BITFIELD_RW",
                    sanitize_text(
                        f"Writable '{m_name}' {_fmt_span(m_start, m_end)} "
                        f"(BIT_MASK {_fmt_mask(m_bm)}) shares bits with writable "
                        f"'{u_name}' {_fmt_span(u_start, u_end)} "
                        f"({overlap_bytes} B) in {seg_label}."
                    ),
                )
            return (
                "INFO",
                "ADDR_BITFIELD_VIEW",
                sanitize_text(
                    f"Bitfield '{m_name}' {_fmt_span(m_start, m_end)} "
                    f"(BIT_MASK {_fmt_mask(m_bm)}) views bits inside "
                    f"'{u_name}' {_fmt_span(u_start, u_end)} "
                    f"({overlap_bytes} B) in {seg_label}."
                ),
            )
        # Non-enclosed unmasked + masked sharing bits falls through to step 4.

    a_sec = str(a.get("section", "")).strip().upper()
    b_sec = str(b.get("section", "")).strip().upper()
    a_link = str(a.get("symbol_link", "")).strip()
    b_link = str(b.get("symbol_link", "")).strip()
    a_off_raw = a.get("symbol_link_offset")
    b_off_raw = b.get("symbol_link_offset")
    a_off = 0 if a_off_raw is None else int(a_off_raw)
    b_off = 0 if b_off_raw is None else int(b_off_raw)
    a_axis_refs_raw = a.get("axis_refs") or ()
    b_axis_refs_raw = b.get("axis_refs") or ()
    a_axis_refs = (
        frozenset(sanitize_text(r) for r in a_axis_refs_raw if r)
        if a_axis_refs_raw
        else ()
    )
    b_axis_refs = (
        frozenset(sanitize_text(r) for r in b_axis_refs_raw if r)
        if b_axis_refs_raw
        else ()
    )

    # 3. Unmasked exact span.
    if a_start == b_start and a_end == b_end:
        if a_link and a_link == b_link and a_off == b_off:
            return (
                "INFO",
                "ADDR_OVERLAP_ALIAS",
                sanitize_text(
                    f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} aliases "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} via SYMBOL_LINK "
                    f"'{a_link}' ({overlap_bytes} B) in {seg_label}."
                ),
            )
        if (b_name and b_name in a_axis_refs) or (a_name and a_name in b_axis_refs):
            p_name, c_name = (a_name, b_name) if (b_name and b_name in a_axis_refs) else (b_name, a_name)
            return (
                "INFO",
                "ADDR_SUBVIEW",
                sanitize_text(
                    f"Subview '{c_name}' {_fmt_span(a_start, a_end)} matches "
                    f"referenced parent '{p_name}' {_fmt_span(b_start, b_end)} "
                    f"({overlap_bytes} B) in {seg_label}."
                ),
            )
        if not a_rw and not b_rw:
            return (
                "INFO",
                "ADDR_OVERLAP_ALIAS",
                sanitize_text(
                    f"Read-only '{a_name}' {_fmt_span(a_start, a_end)} aliases "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} ({overlap_bytes} B) in {seg_label}."
                ),
            )
        is_cal_meas_mirror = (
            (a_sec in ("CHARACTERISTIC", "AXIS_PTS") and b_sec == "MEASUREMENT" and not b_rw)
            or (b_sec in ("CHARACTERISTIC", "AXIS_PTS") and a_sec == "MEASUREMENT" and not a_rw)
        )
        if is_cal_meas_mirror:
            return (
                "INFO",
                "ADDR_OVERLAP_ALIAS",
                sanitize_text(
                    f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} mirrors "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} ({overlap_bytes} B) in {seg_label}."
                ),
            )
        return (
            "WARNING",
            "ADDR_OVERLAP_CAL_EXACT",
            sanitize_text(
                f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} collides exactly "
                f"with '{b_name}' {_fmt_span(b_start, b_end)} ({overlap_bytes} B) in {seg_label}."
            ),
        )

    # 4. Unmasked non-exact span (or non-enclosed masked+unmasked fallback).
    if a_start <= b_start and b_end <= a_end:
        if b_name and b_name in a_axis_refs:
            return (
                "INFO",
                "ADDR_SUBVIEW",
                sanitize_text(
                    f"Subview '{b_name}' {_fmt_span(b_start, b_end)} lies inside "
                    f"referenced parent '{a_name}' {_fmt_span(a_start, a_end)} "
                    f"({overlap_bytes} B) in {seg_label}."
                ),
            )
        if _is_struct_subview_link(a_link, b_link):
            return (
                "INFO",
                "ADDR_SUBVIEW",
                sanitize_text(
                    f"Subview '{b_name}' {_fmt_span(b_start, b_end)} lies inside "
                    f"'{a_name}' {_fmt_span(a_start, a_end)} via SYMBOL_LINK "
                    f"'{a_link}' ({overlap_bytes} B) in {seg_label}."
                ),
            )
    elif b_start <= a_start and a_end <= b_end:
        if a_name and a_name in b_axis_refs:
            return (
                "INFO",
                "ADDR_SUBVIEW",
                sanitize_text(
                    f"Subview '{a_name}' {_fmt_span(a_start, a_end)} lies inside "
                    f"referenced parent '{b_name}' {_fmt_span(b_start, b_end)} "
                    f"({overlap_bytes} B) in {seg_label}."
                ),
            )
        if _is_struct_subview_link(b_link, a_link):
            return (
                "INFO",
                "ADDR_SUBVIEW",
                sanitize_text(
                    f"Subview '{a_name}' {_fmt_span(a_start, a_end)} lies inside "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} via SYMBOL_LINK "
                    f"'{b_link}' ({overlap_bytes} B) in {seg_label}."
                ),
            )

    if a_sec == "MEASUREMENT" and b_sec == "MEASUREMENT" and not a_rw and not b_rw:
        return (
            "WARNING",
            "ADDR_OVERLAP_PARTIAL_MEAS",
            sanitize_text(
                f"Read-only MEASUREMENT '{a_name}' {_fmt_span(a_start, a_end)} "
                f"partially overlaps '{b_name}' {_fmt_span(b_start, b_end)} "
                f"by {overlap_bytes} B in {seg_label}."
            ),
        )

    return (
        "ERROR",
        "ADDR_OVERLAP_PARTIAL",
        sanitize_text(
            f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} partially overlaps "
            f"'{b_name}' {_fmt_span(b_start, b_end)} by {overlap_bytes} B in {seg_label}."
        ),
    )


# ---------------------------------------------------------------------------
# Node 3: _detect_overlaps (O(N) exact-span collapsing + O(N log N) staggered)
# ---------------------------------------------------------------------------


class _SpanRec:
    """Precomputed lightweight span record for fast overlap detection."""

    __slots__ = (
        "pos",
        "sym_idx",
        "raw",
        "start",
        "end",
        "name",
        "section",
        "seg_name",
        "line_start",
        "writable",
        "is_meas_ro",
        "exact_cat",
        "link",
        "link_off",
        "axis_refs",
        "byte_bits",
        "bits_key",
        "canon_mask",
        "sort_key",
    )

    def __init__(self, pos: int, raw: dict[str, Any]) -> None:
        self.pos = pos
        raw_sym_idx = raw.get("sym_idx")
        self.sym_idx: int = (
            int(raw_sym_idx)
            if isinstance(raw_sym_idx, int) and not isinstance(raw_sym_idx, bool)
            else pos
        )
        self.raw = raw
        start, end = _span_bounds(raw)
        self.start = start
        self.end = end
        raw_name = raw.get("name", "")
        if isinstance(raw_name, str) and raw_name.isascii() and raw_name.isprintable():
            self.name = raw_name
        else:
            self.name = sanitize_text(raw_name)
        self.section = str(raw.get("section", "")).strip().upper()
        self.seg_name = str(raw.get("seg_name", "(unmapped)"))
        self.line_start = int(raw.get("line_start", 0))
        self.writable = _is_writable(raw)
        self.is_meas_ro = self.section == "MEASUREMENT" and not self.writable
        # Exact-span unmasked category: 0=CAL_RW, 1=CAL_RO, 2=MEAS_RW, 3=MEAS_RO
        if self.section == "MEASUREMENT":
            self.exact_cat = 2 if self.writable else 3
        else:
            self.exact_cat = 0 if self.writable else 1
        self.link = str(raw.get("symbol_link", "")).strip()
        raw_off = raw.get("symbol_link_offset")
        self.link_off = 0 if raw_off is None else int(raw_off)
        raw_axis_refs = raw.get("axis_refs")
        if raw_axis_refs:
            self.axis_refs: frozenset[str] = frozenset(
                r if (isinstance(r, str) and r.isascii() and r.isprintable()) else sanitize_text(r)
                for r in raw_axis_refs
                if r
            )
        else:
            self.axis_refs = frozenset()

        bm = _positive_bit_mask(raw)
        byte_bits: dict[int, int] | None = None
        if bm is not None:
            decl_len = _declared_length(raw, start, end)
            if decl_len is not None:
                byte_bits = _bitmask_byte_bits(
                    start, decl_len, str(raw.get("endian", "")), bm
                )
        self.byte_bits = byte_bits
        if byte_bits is not None:
            items = tuple(sorted(byte_bits.items()))
            self.bits_key: tuple[tuple[int, int], ...] | None = items
            cm = 0
            for b_addr, b_val in items:
                shift = 8 * (b_addr - start)
                if 0 <= shift < 64:
                    cm |= b_val << shift
            self.canon_mask = cm
        else:
            self.bits_key = None
            self.canon_mask = 0

        self.sort_key = (
            self.start,
            self.end,
            self.name,
            self.line_start,
            self.section,
            self.pos,
        )


def _exact_unmasked_baseline(cat: int, counts: tuple[int, int, int, int]) -> tuple[int, int]:
    """Return ``(warn_peers, info_peers)`` baseline counts for category ``cat`` inside a group."""
    c0, c1, c2, c3 = counts
    if cat == 0:  # CAL_RW
        return (max(0, c0 - 1) + c1 + c2, c3)
    if cat == 1:  # CAL_RO
        return (c0 + c2, max(0, c1 - 1) + c3)
    if cat == 2:  # MEAS_RW
        return (c0 + c1 + max(0, c2 - 1) + c3, 0)
    # cat == 3: MEAS_RO
    return (c2, c0 + c1 + max(0, c3 - 1))


def _exact_unmasked_pair_is_warn(cat_a: int, cat_b: int) -> bool:
    """Return True iff the default exact-span unmasked classification is WARNING."""
    if cat_a == 2 or cat_b == 2:  # MEAS_RW vs anything -> WARNING
        return True
    if cat_a == 0 and cat_b in (0, 1):  # CAL_RW vs CAL_RW/CAL_RO -> WARNING
        return True
    if cat_b == 0 and cat_a == 1:
        return True
    return False


def _add_same_name_cross_count(
    names_a: Counter[str],
    names_b: Counter[str],
) -> int:
    """Count same-non-empty-name pairs between two name counters in O(min(|A|, |B|))."""
    if len(names_a) > len(names_b):
        names_a, names_b = names_b, names_a
    total = 0
    for nm, cnt_a in names_a.items():
        if nm:
            cnt_b = names_b.get(nm, 0)
            if cnt_b:
                total += cnt_a * cnt_b
    return total


def _staggered_interval_overlaps(
    group_a: list[_SpanRec],
    group_b: list[_SpanRec],
) -> dict[int, int]:
    """Count strictly staggered overlaps of each rec in group_a against group_b in O((|A|+|B|) log |B|)."""
    if not group_a or not group_b:
        return {}
    b_starts = sorted(r.start for r in group_b)
    b_ends = sorted(r.end for r in group_b)
    b_span_counts: Counter[tuple[int, int]] = Counter(
        (r.start, r.end) for r in group_b
    )
    out: dict[int, int] = {}
    for r in group_a:
        total = bisect_left(b_starts, r.end) - bisect_right(b_ends, r.start)
        exact = b_span_counts.get((r.start, r.end), 0)
        staggered = total - exact
        if staggered > 0:
            out[r.pos] = staggered
    return out


def _count_strict_enclosures_same_set(
    recs: list[_SpanRec],
) -> tuple[dict[int, int], dict[int, int]]:
    """For each rec in ``recs``, count staggered strictly-enclosed/enclosing peers split by (mro, other)."""
    if len(recs) < 2:
        return {}, {}

    buckets_map: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
    for r in recs:
        buckets_map[(r.start, r.end)].append(r)
    if len(buckets_map) < 2:
        return {}, {}

    # Sort exact-span buckets by (start ASC, end DESC) so strictly enclosing buckets precede enclosed ones.
    sorted_keys = sorted(buckets_map.keys(), key=lambda k: (k[0], -k[1]))
    unique_ends = sorted({k[1] for k in sorted_keys})
    end_rank = {e: i + 1 for i, e in enumerate(unique_ends)}
    m = len(unique_ends)

    enc_mro: dict[int, int] = defaultdict(int)
    enc_other: dict[int, int] = defaultdict(int)

    # Forward pass: count earlier buckets with end >= cur.end (strictly enclosing cur).
    bit_mro = _Fenwick(m)
    bit_other = _Fenwick(m)
    seen_mro = 0
    seen_other = 0
    for key in sorted_keys:
        b_recs = buckets_map[key]
        rk = end_rank[key[1]]
        above_mro = seen_mro - bit_mro.query(rk - 1)
        above_other = seen_other - bit_other.query(rk - 1)
        if above_mro or above_other:
            for r in b_recs:
                if above_mro:
                    enc_mro[r.pos] += above_mro
                if above_other:
                    enc_other[r.pos] += above_other
        bm = sum(1 for r in b_recs if r.is_meas_ro)
        bo = len(b_recs) - bm
        if bm:
            bit_mro.add(rk, bm)
            seen_mro += bm
        if bo:
            bit_other.add(rk, bo)
            seen_other += bo

    # Reverse pass: count later buckets with end <= cur.end (strictly enclosed by cur).
    bit_mro_rev = _Fenwick(m)
    bit_other_rev = _Fenwick(m)
    for key in reversed(sorted_keys):
        b_recs = buckets_map[key]
        rk = end_rank[key[1]]
        below_mro = bit_mro_rev.query(rk)
        below_other = bit_other_rev.query(rk)
        if below_mro or below_other:
            for r in b_recs:
                if below_mro:
                    enc_mro[r.pos] += below_mro
                if below_other:
                    enc_other[r.pos] += below_other
        bm = sum(1 for r in b_recs if r.is_meas_ro)
        bo = len(b_recs) - bm
        if bm:
            bit_mro_rev.add(rk, bm)
        if bo:
            bit_other_rev.add(rk, bo)

    return enc_mro, enc_other


def _count_u_encloses_m(
    u_recs: list[_SpanRec],
    m_recs: list[_SpanRec],
) -> tuple[dict[int, tuple[int, int]], dict[int, tuple[int, int]]]:
    """Count staggered pairs where u in u_recs strictly encloses m in m_recs in O((|U|+|M|) log N).

    Returns ``(u_counts, m_counts)`` mapping ``pos -> (rw_partner_count, ro_partner_count)``.
    """
    if not u_recs or not m_recs:
        return {}, {}

    u_buckets: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
    for r in u_recs:
        u_buckets[(r.start, r.end)].append(r)
    m_buckets: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
    for r in m_recs:
        m_buckets[(r.start, r.end)].append(r)

    all_ends = sorted({k[1] for k in u_buckets} | {k[1] for k in m_buckets})
    end_rank = {e: i + 1 for i, e in enumerate(all_ends)}
    rank_size = len(all_ends)

    # Events: (start, -end, kind, key) where kind=0 for M and kind=1 for U so exact-span
    # (start, end) puts M before U in forward pass (excluding exact-span matches!).
    events: list[tuple[int, int, int, tuple[int, int]]] = []
    for k in m_buckets:
        events.append((k[0], -k[1], 0, k))
    for k in u_buckets:
        events.append((k[0], -k[1], 1, k))
    events.sort()

    m_counts: dict[int, tuple[int, int]] = {}
    u_counts: dict[int, tuple[int, int]] = {}

    # Forward pass: query how many earlier U buckets have u.end >= m.end.
    bit_u_rw = _Fenwick(rank_size)
    bit_u_ro = _Fenwick(rank_size)
    seen_u_rw = 0
    seen_u_ro = 0
    for _s, _ne, kind, key in events:
        rk = end_rank[key[1]]
        if kind == 1:
            b = u_buckets[key]
            rw_c = sum(1 for r in b if r.writable)
            ro_c = len(b) - rw_c
            if rw_c:
                bit_u_rw.add(rk, rw_c)
                seen_u_rw += rw_c
            if ro_c:
                bit_u_ro.add(rk, ro_c)
                seen_u_ro += ro_c
        else:
            cnt_rw = seen_u_rw - bit_u_rw.query(rk - 1)
            cnt_ro = seen_u_ro - bit_u_ro.query(rk - 1)
            if cnt_rw or cnt_ro:
                for r in m_buckets[key]:
                    m_counts[r.pos] = (cnt_rw, cnt_ro)

    # Reverse pass: exact-span puts U before M, so U only queries later M with m.end <= u.end.
    bit_m_rw = _Fenwick(rank_size)
    bit_m_ro = _Fenwick(rank_size)
    for _s, _ne, kind, key in reversed(events):
        rk = end_rank[key[1]]
        if kind == 0:
            b = m_buckets[key]
            rw_c = sum(1 for r in b if r.writable)
            ro_c = len(b) - rw_c
            if rw_c:
                bit_m_rw.add(rk, rw_c)
            if ro_c:
                bit_m_ro.add(rk, ro_c)
        else:
            cnt_rw = bit_m_rw.query(rk)
            cnt_ro = bit_m_ro.query(rk)
            if cnt_rw or cnt_ro:
                for r in u_buckets[key]:
                    u_counts[r.pos] = (cnt_rw, cnt_ro)

    return u_counts, m_counts


def _count_p_encloses_c_mro(
    p_recs: list[_SpanRec],
    c_recs: list[_SpanRec],
) -> tuple[dict[int, tuple[int, int]], dict[int, tuple[int, int]]]:
    """Count staggered pairs where p in p_recs strictly encloses c in c_recs in O((|P|+|C|) log N).

    Returns ``(p_counts, c_counts)`` mapping ``pos -> (mro_partner_count, other_partner_count)``.
    """
    if not p_recs or not c_recs:
        return {}, {}

    p_buckets: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
    for r in p_recs:
        if r.start < r.end:
            p_buckets[(r.start, r.end)].append(r)
    c_buckets: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
    for r in c_recs:
        if r.start < r.end:
            c_buckets[(r.start, r.end)].append(r)
    if not p_buckets or not c_buckets:
        return {}, {}

    all_ends = sorted({k[1] for k in p_buckets} | {k[1] for k in c_buckets})
    end_rank = {e: i + 1 for i, e in enumerate(all_ends)}
    rank_size = len(all_ends)

    # Events: (start, -end, kind, key) with kind=0 for C and kind=1 for P so exact-span
    # ties put C before P in forward pass (and P before C in reverse pass), excluding exact spans.
    events: list[tuple[int, int, int, tuple[int, int]]] = []
    for k in c_buckets:
        events.append((k[0], -k[1], 0, k))
    for k in p_buckets:
        events.append((k[0], -k[1], 1, k))
    events.sort()

    c_counts: dict[int, tuple[int, int]] = {}
    p_counts: dict[int, tuple[int, int]] = {}

    bit_p_mro = _Fenwick(rank_size)
    bit_p_oth = _Fenwick(rank_size)
    seen_p_mro = 0
    seen_p_oth = 0
    for _s, _ne, kind, key in events:
        rk = end_rank[key[1]]
        if kind == 1:
            b = p_buckets[key]
            mro_c = sum(1 for r in b if r.is_meas_ro)
            oth_c = len(b) - mro_c
            if mro_c:
                bit_p_mro.add(rk, mro_c)
                seen_p_mro += mro_c
            if oth_c:
                bit_p_oth.add(rk, oth_c)
                seen_p_oth += oth_c
        else:
            cnt_mro = seen_p_mro - bit_p_mro.query(rk - 1)
            cnt_oth = seen_p_oth - bit_p_oth.query(rk - 1)
            if cnt_mro or cnt_oth:
                for r in c_buckets[key]:
                    c_counts[r.pos] = (cnt_mro, cnt_oth)

    bit_c_mro = _Fenwick(rank_size)
    bit_c_oth = _Fenwick(rank_size)
    for _s, _ne, kind, key in reversed(events):
        rk = end_rank[key[1]]
        if kind == 0:
            b = c_buckets[key]
            mro_c = sum(1 for r in b if r.is_meas_ro)
            oth_c = len(b) - mro_c
            if mro_c:
                bit_c_mro.add(rk, mro_c)
            if oth_c:
                bit_c_oth.add(rk, oth_c)
        else:
            cnt_mro = bit_c_mro.query(rk)
            cnt_oth = bit_c_oth.query(rk)
            if cnt_mro or cnt_oth:
                for r in p_buckets[key]:
                    p_counts[r.pos] = (cnt_mro, cnt_oth)

    return p_counts, c_counts


def _root_link_base(link: str) -> str:
    """Return root base identifier before the first '.' or '[' delimiter, or '' if empty."""
    if not link:
        return ""
    dot = link.find(".")
    brk = link.find("[")
    if dot == -1:
        return link if brk == -1 else link[:brk]
    if brk == -1:
        return link[:dot]
    return link[: dot if dot < brk else brk]


def _detect_overlaps_impl(
    spans: list[dict[str, Any]],
    *,
    detail_out: dict[str, Any] | None = None,
) -> tuple[
    dict[int, int],
    dict[int, str],
    dict[int, tuple[str, ...]],
    list[AuditFinding],
    dict[str, int],
    dict[int, set[str]],
]:
    """Internal overlap engine returning exact actionable issue codes alongside the 5-tuple."""
    empty_stats: dict[str, int] = {
        "total_overlap_pairs": 0,
        "total_error_overlap_pairs": 0,
        "total_warning_overlap_pairs": 0,
        "total_alias_pairs": 0,
        "actionable_overlap_symbols": 0,
        "alias_overlap_symbols": 0,
    }
    if len(spans) < 2:
        if detail_out is not None:
            detail_out.update(
                {
                    "code_pairs": {},
                    "witnesses": [],
                    "err_extra_edges": [],
                    "sym_err_cnt": {},
                    "sym_warn_cnt": {},
                    "sym_info_cnt": {},
                    "sym_codes": {},
                    "sym_info_codes": {},
                    "act_peers_by_sym": {},
                    "info_peers_by_sym": {},
                }
            )
        return {}, {}, {}, [], empty_stats, {}

    # Partition spans by (module_index, address_extension).
    scoped_raw: dict[tuple[int, int], list[tuple[int, dict[str, Any]]]] = defaultdict(list)
    for pos, sp in enumerate(spans):
        scoped_raw[(_get_mod_idx(sp), _get_addr_ext(sp))].append((pos, sp))

    # Three bounded 200-entry severity buffers across all scopes.
    err_findings: list[AuditFinding] = []
    warn_findings: list[AuditFinding] = []
    info_findings: list[AuditFinding] = []

    sym_err_cnt: dict[int, int] = defaultdict(int)
    sym_warn_cnt: dict[int, int] = defaultdict(int)
    sym_info_cnt: dict[int, int] = defaultdict(int)
    code_deg: dict[str, int] = defaultdict(int)
    sym_codes: dict[int, set[str]] = defaultdict(set)
    sym_info_codes: dict[int, set[str]] = defaultdict(set)
    act_peers_by_sym: dict[int, set[str]] = defaultdict(set)
    info_peers_by_sym: dict[int, set[str]] = defaultdict(set)
    witnesses: list[tuple[str, str, int, int, AuditFinding]] = []
    err_extra_edges: list[tuple[int, int]] = []

    def _emit_finding(r1: _SpanRec, r2: _SpanRec) -> tuple[str, str] | None:
        """Classify canonical ordered pair (r1, r2) and push into bounded buffer if needed."""
        a_rec, b_rec = (r1, r2) if r1.sort_key <= r2.sort_key else (r2, r1)
        res = _classify_overlap_pair(a_rec.raw, b_rec.raw, a_rec.seg_name)
        if res is None:
            return None
        sev, code, msg = res
        buf = (
            err_findings
            if sev == "ERROR"
            else (warn_findings if sev == "WARNING" else info_findings)
        )
        if len(buf) < MAX_OVERLAP_FINDINGS:
            finding = AuditFinding(
                severity=sev,
                code=code,
                symbol=a_rec.name,
                address=a_rec.start,
                line=a_rec.line_start or None,
                message=msg,
            )
            buf.append(finding)
            if detail_out is not None:
                witnesses.append((sev, code, a_rec.sym_idx, b_rec.sym_idx, finding))
        return sev, code

    def _record_peer_pair(r1: _SpanRec, r2: _SpanRec, is_actionable: bool) -> None:
        if r1.name and r1.name == r2.name:
            return
        if is_actionable:
            p1 = act_peers_by_sym[r1.sym_idx]
            if len(p1) < MAX_OVERLAP_PEERS and r2.name:
                p1.add(r2.name)
            p2 = act_peers_by_sym[r2.sym_idx]
            if len(p2) < MAX_OVERLAP_PEERS and r1.name:
                p2.add(r1.name)
        else:
            p1 = info_peers_by_sym[r1.sym_idx]
            if len(p1) < MAX_OVERLAP_PEERS and r2.name:
                p1.add(r2.name)
            p2 = info_peers_by_sym[r2.sym_idx]
            if len(p2) < MAX_OVERLAP_PEERS and r1.name:
                p2.add(r1.name)

    def _fill_peers_from_pool(
        r: _SpanRec,
        candidates: list[_SpanRec],
        is_actionable: bool,
        *,
        skip_same_link: bool = False,
        only_same_link: bool = False,
        skip_axis: bool = False,
    ) -> None:
        target = act_peers_by_sym[r.sym_idx] if is_actionable else info_peers_by_sym[r.sym_idx]
        if len(target) >= MAX_OVERLAP_PEERS:
            return
        for cand in candidates:
            if cand.pos == r.pos:
                continue
            if r.name and r.name == cand.name:
                continue
            if not cand.name or cand.name in target:
                continue
            same_lk = bool(r.link and r.link == cand.link and r.link_off == cand.link_off)
            if skip_same_link and same_lk:
                continue
            if only_same_link and not same_lk:
                continue
            if skip_axis and (
                (cand.name in r.axis_refs) or (r.name in cand.axis_refs)
            ):
                continue
            target.add(cand.name)
            if len(target) >= MAX_OVERLAP_PEERS:
                break

    def _distinct_name_reps(
        recs: list[_SpanRec],
        limit: int = MAX_OVERLAP_PEERS + 2,
    ) -> list[_SpanRec]:
        seen: set[str] = set()
        out: list[_SpanRec] = []
        for r in recs:
            if r.name and r.name not in seen:
                seen.add(r.name)
                out.append(r)
                if len(out) >= limit:
                    break
        return out

    def _diverse_link_reps(
        recs: list[_SpanRec],
        limit: int = (MAX_OVERLAP_PEERS * 2) + 4,
    ) -> tuple[list[_SpanRec], bool]:
        """Collect distinct-name reps preserving unlinked and cross-root-link diversity."""
        seen: set[str] = set()
        root_cnt: Counter[str] = Counter()
        out: list[_SpanRec] = []
        truncated_links = False
        unlinked_cap = MAX_OVERLAP_PEERS + 2
        unlinked_seen = 0
        for r in recs:
            if not r.name or r.name in seen:
                continue
            if not r.link:
                if unlinked_seen >= unlinked_cap:
                    continue
                if len(out) >= limit:
                    truncated_links = True
                    continue
                seen.add(r.name)
                out.append(r)
                unlinked_seen += 1
            else:
                root = _root_link_base(r.link)
                if root_cnt[root] >= 2:
                    continue
                if len(out) >= limit:
                    truncated_links = True
                    continue
                seen.add(r.name)
                out.append(r)
                root_cnt[root] += 1
        # Backfill up to MAX_OVERLAP_PEERS + 2 so single-link buckets still provide full peers.
        min_fill = MAX_OVERLAP_PEERS + 2
        if len(out) < min_fill:
            for r in recs:
                if not r.name or r.name in seen:
                    continue
                seen.add(r.name)
                out.append(r)
                if len(out) >= min_fill:
                    break
        return out, truncated_links

    for scope_key in sorted(scoped_raw.keys()):
        raw_items = scoped_raw[scope_key]
        if len(raw_items) < 2:
            continue

        recs = [_SpanRec(pos, sp) for pos, sp in raw_items]
        recs.sort(key=lambda r: r.sort_key)

        # Split scope into exact-span buckets for Case A and U / M sets for Case B.
        exact_buckets: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
        u_recs: list[_SpanRec] = []
        m_recs: list[_SpanRec] = []
        for r in recs:
            exact_buckets[(r.start, r.end)].append(r)
            if r.bits_key is None:
                u_recs.append(r)
            else:
                m_recs.append(r)

        # ===================================================================
        # CASE A: Exact-span buckets (O(N) equivalence collapsing)
        # ===================================================================
        for span_key in sorted(exact_buckets.keys()):
            bucket = exact_buckets[span_key]
            if len(bucket) < 2:
                continue

            b_unmasked = [r for r in bucket if r.bits_key is None]
            b_masked = [r for r in bucket if r.bits_key is not None]

            # --- A1: b_masked x b_masked ---
            if len(b_masked) >= 2:
                m_class_map: dict[tuple[int, bool], list[_SpanRec]] = defaultdict(list)
                for r in b_masked:
                    m_class_map[(r.canon_mask, r.writable)].append(r)
                m_classes = [
                    (ckey[0], ckey[1], m_class_map[ckey])
                    for ckey in sorted(m_class_map.keys())
                ]
                m_name_counts = [
                    Counter(r.name for r in c_recs if r.name)
                    for _, _, c_recs in m_classes
                ]
                m_reps = [
                    _distinct_name_reps(c_recs)
                    for _, _, c_recs in m_classes
                ]

                # Intra-class pairs (all share identical non-zero canon_mask).
                for ci, (_cmask, c_rw, c_recs) in enumerate(m_classes):
                    k = len(c_recs)
                    if k < 2:
                        continue
                    nc = m_name_counts[ci]
                    reps = m_reps[ci]
                    for r in c_recs:
                        same_n = nc.get(r.name, 1) if r.name else 1
                        deg = k - same_n
                        if deg <= 0:
                            continue
                        if c_rw:
                            sym_warn_cnt[r.sym_idx] += deg
                            code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg
                            sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                        else:
                            sym_info_cnt[r.sym_idx] += deg
                            code_deg["ADDR_BITFIELD_VIEW"] += deg
                            sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                        _fill_peers_from_pool(r, reps, c_rw)

                    buf = warn_findings if c_rw else info_findings
                    if len(buf) < MAX_OVERLAP_FINDINGS:
                        for i in range(k):
                            if len(buf) >= MAX_OVERLAP_FINDINGS:
                                break
                            ri = c_recs[i]
                            for j in range(i + 1, k):
                                if len(buf) >= MAX_OVERLAP_FINDINGS:
                                    break
                                rj = c_recs[j]
                                if ri.name and ri.name == rj.name:
                                    continue
                                _emit_finding(ri, rj)

                # Cross-class pairs (different (canon_mask, writable)).
                c_len = len(m_classes)
                if c_len <= 512:
                    for i in range(c_len):
                        cm1, rw1, recs1 = m_classes[i]
                        nc1 = m_name_counts[i]
                        reps1 = m_reps[i]
                        k1 = len(recs1)
                        for j in range(i + 1, c_len):
                            cm2, rw2, recs2 = m_classes[j]
                            if (cm1 & cm2) == 0:
                                continue
                            nc2 = m_name_counts[j]
                            reps2 = m_reps[j]
                            k2 = len(recs2)
                            is_warn = rw1 and rw2
                            for r in recs1:
                                same_n = nc2.get(r.name, 0) if r.name else 0
                                deg = k2 - same_n
                                if deg <= 0:
                                    continue
                                if is_warn:
                                    sym_warn_cnt[r.sym_idx] += deg
                                    code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg
                                    sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                                else:
                                    sym_info_cnt[r.sym_idx] += deg
                                    code_deg["ADDR_BITFIELD_VIEW"] += deg
                                    sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                                _fill_peers_from_pool(r, reps2, is_warn)
                            for r in recs2:
                                same_n = nc1.get(r.name, 0) if r.name else 0
                                deg = k1 - same_n
                                if deg <= 0:
                                    continue
                                if is_warn:
                                    sym_warn_cnt[r.sym_idx] += deg
                                    code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg
                                    sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                                else:
                                    sym_info_cnt[r.sym_idx] += deg
                                    code_deg["ADDR_BITFIELD_VIEW"] += deg
                                    sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                                _fill_peers_from_pool(r, reps1, is_warn)

                            buf = warn_findings if is_warn else info_findings
                            if len(buf) < MAX_OVERLAP_FINDINGS:
                                for r1 in recs1:
                                    if len(buf) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    for r2 in recs2:
                                        if len(buf) >= MAX_OVERLAP_FINDINGS:
                                            break
                                        if r1.name and r1.name == r2.name:
                                            continue
                                        _emit_finding(r1, r2)
                else:
                    # Pathological > 512 distinct masks on the same exact span:
                    # Exact SOS DP if active bits <= 16, else exact O(64 * C) per-bit bitsets.
                    all_bits_union = 0
                    for cm, _, _ in m_classes:
                        all_bits_union |= cm
                    bit_positions = [
                        b for b in range(64) if (all_bits_union >> b) & 1
                    ]
                    nb = len(bit_positions)
                    orig_to_bit = {orig_b: idx_b for idx_b, orig_b in enumerate(bit_positions)}

                    # Same-name adjustment per name across all b_masked.
                    by_nm_m: dict[str, list[_SpanRec]] = defaultdict(list)
                    for r in b_masked:
                        if r.name:
                            by_nm_m[r.name].append(r)
                    same_nm_warn: dict[int, int] = defaultdict(int)
                    same_nm_info: dict[int, int] = defaultdict(int)
                    for nm_group in by_nm_m.values():
                        ng_len = len(nm_group)
                        if ng_len < 2:
                            continue
                        if ng_len <= 64:
                            for a_i in range(ng_len):
                                ra = nm_group[a_i]
                                for b_i in range(a_i + 1, ng_len):
                                    rb = nm_group[b_i]
                                    if ra.canon_mask & rb.canon_mask:
                                        if ra.writable and rb.writable:
                                            same_nm_warn[ra.pos] += 1
                                            same_nm_warn[rb.pos] += 1
                                        else:
                                            same_nm_info[ra.pos] += 1
                                            same_nm_info[rb.pos] += 1
                        else:
                            ng_rw_b = [0] * 64
                            ng_ro_b = [0] * 64
                            for idx_n, rn in enumerate(nm_group):
                                bit_n = 1 << idx_n
                                target_arr = ng_rw_b if rn.writable else ng_ro_b
                                rem_n = rn.canon_mask
                                while rem_n:
                                    lsb_n = rem_n & -rem_n
                                    target_arr[lsb_n.bit_length() - 1] |= bit_n
                                    rem_n ^= lsb_n
                            for idx_n, rn in enumerate(nm_group):
                                rw_m = 0
                                ro_m = 0
                                rem_n = rn.canon_mask
                                while rem_n:
                                    lsb_n = rem_n & -rem_n
                                    b_n = lsb_n.bit_length() - 1
                                    rw_m |= ng_rw_b[b_n]
                                    ro_m |= ng_ro_b[b_n]
                                    rem_n ^= lsb_n
                                self_m = ~(1 << idx_n)
                                rw_c = (rw_m & self_m).bit_count()
                                ro_c = (ro_m & self_m).bit_count()
                                if rn.writable:
                                    if rw_c:
                                        same_nm_warn[rn.pos] += rw_c
                                    if ro_c:
                                        same_nm_info[rn.pos] += ro_c
                                else:
                                    tot_c = rw_c + ro_c
                                    if tot_c:
                                        same_nm_info[rn.pos] += tot_c

                    # Per-bit class lists and cross-class-diverse representative pools.
                    bit_rw_cls: list[list[int]] = [[] for _ in range(nb)]
                    bit_ro_cls: list[list[int]] = [[] for _ in range(nb)]
                    for idx_c, (cm_raw, c_rw, _recs) in enumerate(m_classes):
                        target_cls = bit_rw_cls if c_rw else bit_ro_cls
                        rem_c = cm_raw
                        while rem_c:
                            lsb_c = rem_c & -rem_c
                            target_cls[orig_to_bit[lsb_c.bit_length() - 1]].append(idx_c)
                            rem_c ^= lsb_c

                    rep_cap = MAX_OVERLAP_PEERS + 2
                    bit_rw_reps: list[list[_SpanRec]] = [[] for _ in range(nb)]
                    bit_ro_reps: list[list[_SpanRec]] = [[] for _ in range(nb)]
                    for bit in range(nb):
                        for cls_list, rep_out in (
                            (bit_rw_cls[bit], bit_rw_reps[bit]),
                            (bit_ro_cls[bit], bit_ro_reps[bit]),
                        ):
                            seen_rep_nm: set[str] = set()
                            # Pass 1: 1 rep per distinct class for cross-class diversity.
                            for ci in cls_list:
                                if len(rep_out) >= rep_cap:
                                    break
                                for rr in m_reps[ci]:
                                    if rr.name and rr.name not in seen_rep_nm:
                                        seen_rep_nm.add(rr.name)
                                        rep_out.append(rr)
                                        break
                            # Pass 2: backfill from remaining reps if under cap.
                            if len(rep_out) < rep_cap:
                                for ci in cls_list:
                                    if len(rep_out) >= rep_cap:
                                        break
                                    for rr in m_reps[ci]:
                                        if len(rep_out) >= rep_cap:
                                            break
                                        if rr.name and rr.name not in seen_rep_nm:
                                            seen_rep_nm.add(rr.name)
                                            rep_out.append(rr)

                    if nb <= 16:
                        full_m = (1 << nb) - 1
                        comp_masks: list[int] = []
                        for cm, _, _ in m_classes:
                            c_val = 0
                            rem_m = cm
                            while rem_m:
                                lsb_m = rem_m & -rem_m
                                c_val |= 1 << orig_to_bit[lsb_m.bit_length() - 1]
                                rem_m ^= lsb_m
                            comp_masks.append(c_val)

                        sos_rw = [0] * (1 << nb)
                        sos_ro = [0] * (1 << nb)
                        tot_rw = 0
                        tot_ro = 0
                        for idx_c, (_cm, c_rw, c_recs) in enumerate(m_classes):
                            sz = len(c_recs)
                            if c_rw:
                                sos_rw[comp_masks[idx_c]] += sz
                                tot_rw += sz
                            else:
                                sos_ro[comp_masks[idx_c]] += sz
                                tot_ro += sz
                        for bit in range(nb):
                            step = 1 << bit
                            for mask_v in range(1 << nb):
                                if mask_v & step:
                                    sos_rw[mask_v] += sos_rw[mask_v ^ step]
                                    sos_ro[mask_v] += sos_ro[mask_v ^ step]

                        for idx_c, (_cm, c_rw, c_recs) in enumerate(m_classes):
                            cm_c = comp_masks[idx_c]
                            comp = full_m ^ cm_c
                            hit_rw = tot_rw - sos_rw[comp]
                            hit_ro = tot_ro - sos_ro[comp]
                            # Subtract intra-class count already counted above.
                            if c_rw:
                                hit_rw -= len(c_recs)
                            else:
                                hit_ro -= len(c_recs)
                            nc_self = m_name_counts[idx_c]
                            for r in c_recs:
                                intra_sn = (nc_self.get(r.name, 1) - 1) if r.name else 0
                                if c_rw:
                                    cross_sn_w = max(0, same_nm_warn.get(r.pos, 0) - intra_sn)
                                    cross_sn_i = same_nm_info.get(r.pos, 0)
                                    deg_w = max(0, hit_rw - cross_sn_w)
                                    deg_i = max(0, hit_ro - cross_sn_i)
                                else:
                                    cross_sn_i = max(0, same_nm_info.get(r.pos, 0) - intra_sn)
                                    deg_w = 0
                                    deg_i = max(0, hit_rw + hit_ro - cross_sn_i)
                                if deg_w > 0:
                                    sym_warn_cnt[r.sym_idx] += deg_w
                                    code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg_w
                                    sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                                if deg_i > 0:
                                    sym_info_cnt[r.sym_idx] += deg_i
                                    code_deg["ADDR_BITFIELD_VIEW"] += deg_i
                                    sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                                need_act = (
                                    c_rw
                                    and deg_w > 0
                                    and len(act_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                )
                                need_inf = (
                                    deg_i > 0
                                    and len(info_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                )
                                if need_act or need_inf:
                                    rem_p = cm_c
                                    while rem_p and (need_act or need_inf):
                                        lsb_p = rem_p & -rem_p
                                        bit = lsb_p.bit_length() - 1
                                        if need_act:
                                            _fill_peers_from_pool(r, bit_rw_reps[bit], True)
                                            need_act = len(act_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                        if need_inf:
                                            _fill_peers_from_pool(r, bit_ro_reps[bit], False)
                                            if not c_rw:
                                                _fill_peers_from_pool(r, bit_rw_reps[bit], False)
                                            need_inf = len(info_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                        rem_p ^= lsb_p
                    else:
                        # Exact O(64 * C) per-bit Python big-int bitset computation (>16 active bits).
                        rw_cls_bits = [0] * 64
                        ro_cls_bits = [0] * 64
                        rw_by_sz: dict[int, int] = defaultdict(int)
                        ro_by_sz: dict[int, int] = defaultdict(int)
                        for idx_c, (cm_raw, c_rw, c_recs) in enumerate(m_classes):
                            bit_c = 1 << idx_c
                            if c_rw:
                                rw_by_sz[len(c_recs)] |= bit_c
                                target_bits = rw_cls_bits
                            else:
                                ro_by_sz[len(c_recs)] |= bit_c
                                target_bits = ro_cls_bits
                            rem_c = cm_raw
                            while rem_c:
                                lsb_c = rem_c & -rem_c
                                target_bits[lsb_c.bit_length() - 1] |= bit_c
                                rem_c ^= lsb_c

                        rw_all_single = len(rw_by_sz) == 1 and 1 in rw_by_sz
                        ro_all_single = len(ro_by_sz) == 1 and 1 in ro_by_sz
                        rw_sz_items = tuple(rw_by_sz.items())
                        ro_sz_items = tuple(ro_by_sz.items())

                        for idx_c, (cm_raw, c_rw, c_recs) in enumerate(m_classes):
                            rw_nbrs = 0
                            ro_nbrs = 0
                            rem_c = cm_raw
                            while rem_c:
                                lsb_c = rem_c & -rem_c
                                orig_b = lsb_c.bit_length() - 1
                                rw_nbrs |= rw_cls_bits[orig_b]
                                ro_nbrs |= ro_cls_bits[orig_b]
                                rem_c ^= lsb_c
                            # Exclude self class (intra-class already counted above).
                            self_mask = ~(1 << idx_c)
                            rw_nbrs &= self_mask
                            ro_nbrs &= self_mask

                            if rw_nbrs == 0:
                                hit_rw = 0
                            elif rw_all_single:
                                hit_rw = rw_nbrs.bit_count()
                            else:
                                hit_rw = sum(
                                    sz * (rw_nbrs & sm).bit_count() for sz, sm in rw_sz_items
                                )
                            if ro_nbrs == 0:
                                hit_ro = 0
                            elif ro_all_single:
                                hit_ro = ro_nbrs.bit_count()
                            else:
                                hit_ro = sum(
                                    sz * (ro_nbrs & sm).bit_count() for sz, sm in ro_sz_items
                                )

                            nc_self = m_name_counts[idx_c]
                            for r in c_recs:
                                intra_sn = (nc_self.get(r.name, 1) - 1) if r.name else 0
                                if c_rw:
                                    cross_sn_w = max(0, same_nm_warn.get(r.pos, 0) - intra_sn)
                                    cross_sn_i = same_nm_info.get(r.pos, 0)
                                    deg_w = max(0, hit_rw - cross_sn_w)
                                    deg_i = max(0, hit_ro - cross_sn_i)
                                else:
                                    cross_sn_i = max(0, same_nm_info.get(r.pos, 0) - intra_sn)
                                    deg_w = 0
                                    deg_i = max(0, hit_rw + hit_ro - cross_sn_i)
                                if deg_w > 0:
                                    sym_warn_cnt[r.sym_idx] += deg_w
                                    code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg_w
                                    sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                                if deg_i > 0:
                                    sym_info_cnt[r.sym_idx] += deg_i
                                    code_deg["ADDR_BITFIELD_VIEW"] += deg_i
                                    sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                                need_act = (
                                    c_rw
                                    and deg_w > 0
                                    and len(act_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                )
                                need_inf = (
                                    deg_i > 0
                                    and len(info_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                )
                                if need_act or need_inf:
                                    rem_p = cm_raw
                                    while rem_p and (need_act or need_inf):
                                        lsb_p = rem_p & -rem_p
                                        bit = orig_to_bit[lsb_p.bit_length() - 1]
                                        if need_act:
                                            _fill_peers_from_pool(r, bit_rw_reps[bit], True)
                                            need_act = len(act_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                        if need_inf:
                                            _fill_peers_from_pool(r, bit_ro_reps[bit], False)
                                            if not c_rw:
                                                _fill_peers_from_pool(r, bit_rw_reps[bit], False)
                                            need_inf = len(info_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS
                                        rem_p ^= lsb_p

                    # Emit deduplicated cross-class findings up to MAX_OVERLAP_FINDINGS per severity.
                    seen_bit_pairs: set[tuple[int, int]] = set()
                    for bit in range(nb):
                        if (
                            len(warn_findings) >= MAX_OVERLAP_FINDINGS
                            and len(info_findings) >= MAX_OVERLAP_FINDINGS
                        ):
                            break
                        rw_cls_list = bit_rw_cls[bit]
                        ro_cls_list = bit_ro_cls[bit]

                        if len(warn_findings) < MAX_OVERLAP_FINDINGS and len(rw_cls_list) >= 2:
                            for ai in range(len(rw_cls_list)):
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                ci = rw_cls_list[ai]
                                recs_i = m_classes[ci][2]
                                nc_i = m_name_counts[ci]
                                for bi in range(ai + 1, len(rw_cls_list)):
                                    if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    cj = rw_cls_list[bi]
                                    recs_j = m_classes[cj][2]
                                    nc_j = m_name_counts[cj]
                                    if (
                                        len(nc_i) == 1
                                        and len(nc_j) == 1
                                        and len(recs_i) == sum(nc_i.values())
                                        and len(recs_j) == sum(nc_j.values())
                                        and next(iter(nc_i)) == next(iter(nc_j))
                                    ):
                                        continue
                                    for r1 in recs_i:
                                        if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                            break
                                        for r2 in recs_j:
                                            if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                                break
                                            if r1.name and r1.name == r2.name:
                                                continue
                                            pk = (
                                                (r1.pos, r2.pos)
                                                if r1.pos < r2.pos
                                                else (r2.pos, r1.pos)
                                            )
                                            if pk in seen_bit_pairs:
                                                continue
                                            seen_bit_pairs.add(pk)
                                            _emit_finding(r1, r2)

                        if len(info_findings) < MAX_OVERLAP_FINDINGS:
                            for ci in rw_cls_list:
                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                recs_i = m_classes[ci][2]
                                nc_i = m_name_counts[ci]
                                for cj in ro_cls_list:
                                    if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    recs_j = m_classes[cj][2]
                                    nc_j = m_name_counts[cj]
                                    if (
                                        len(nc_i) == 1
                                        and len(nc_j) == 1
                                        and len(recs_i) == sum(nc_i.values())
                                        and len(recs_j) == sum(nc_j.values())
                                        and next(iter(nc_i)) == next(iter(nc_j))
                                    ):
                                        continue
                                    for r1 in recs_i:
                                        if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                            break
                                        for r2 in recs_j:
                                            if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                                break
                                            if r1.name and r1.name == r2.name:
                                                continue
                                            pk = (
                                                (r1.pos, r2.pos)
                                                if r1.pos < r2.pos
                                                else (r2.pos, r1.pos)
                                            )
                                            if pk in seen_bit_pairs:
                                                continue
                                            seen_bit_pairs.add(pk)
                                            _emit_finding(r1, r2)

                            for ai in range(len(ro_cls_list)):
                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                ci = ro_cls_list[ai]
                                recs_i = m_classes[ci][2]
                                nc_i = m_name_counts[ci]
                                for bi in range(ai + 1, len(ro_cls_list)):
                                    if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    cj = ro_cls_list[bi]
                                    recs_j = m_classes[cj][2]
                                    nc_j = m_name_counts[cj]
                                    if (
                                        len(nc_i) == 1
                                        and len(nc_j) == 1
                                        and len(recs_i) == sum(nc_i.values())
                                        and len(recs_j) == sum(nc_j.values())
                                        and next(iter(nc_i)) == next(iter(nc_j))
                                    ):
                                        continue
                                    for r1 in recs_i:
                                        if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                            break
                                        for r2 in recs_j:
                                            if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                                break
                                            if r1.name and r1.name == r2.name:
                                                continue
                                            pk = (
                                                (r1.pos, r2.pos)
                                                if r1.pos < r2.pos
                                                else (r2.pos, r1.pos)
                                            )
                                            if pk in seen_bit_pairs:
                                                continue
                                            seen_bit_pairs.add(pk)
                                            _emit_finding(r1, r2)

            # --- A2: b_masked x b_unmasked (exact span -> unmasked always encloses masked) ---
            if b_masked and b_unmasked:
                u_rw = [r for r in b_unmasked if r.writable]
                u_ro = [r for r in b_unmasked if not r.writable]
                m_rw = [r for r in b_masked if r.writable]
                m_ro = [r for r in b_masked if not r.writable]

                u_rw_nc = Counter(r.name for r in u_rw if r.name)
                u_ro_nc = Counter(r.name for r in u_ro if r.name)
                m_rw_nc = Counter(r.name for r in m_rw if r.name)
                m_ro_nc = Counter(r.name for r in m_ro if r.name)

                u_rw_reps = _distinct_name_reps(u_rw)
                u_ro_reps = _distinct_name_reps(u_ro)
                m_rw_reps = _distinct_name_reps(m_rw)
                m_ro_reps = _distinct_name_reps(m_ro)

                # (u_rw, m_rw) -> WARNING: ADDR_OVERLAP_BITFIELD_RW
                if u_rw and m_rw:
                    for r in u_rw:
                        deg = len(m_rw) - (m_rw_nc.get(r.name, 0) if r.name else 0)
                        if deg > 0:
                            sym_warn_cnt[r.sym_idx] += deg
                            code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg
                            sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                            _fill_peers_from_pool(r, m_rw_reps, True)
                    for r in m_rw:
                        deg = len(u_rw) - (u_rw_nc.get(r.name, 0) if r.name else 0)
                        if deg > 0:
                            sym_warn_cnt[r.sym_idx] += deg
                            code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg
                            sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                            _fill_peers_from_pool(r, u_rw_reps, True)
                    if len(warn_findings) < MAX_OVERLAP_FINDINGS:
                        for ru in u_rw:
                            if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                break
                            for rm in m_rw:
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                if ru.name and ru.name == rm.name:
                                    continue
                                _emit_finding(ru, rm)

                # Other 3 combinations -> INFO: ADDR_BITFIELD_VIEW
                for left_list, left_nc, left_reps, right_list, right_nc, right_reps in (
                    (u_rw, u_rw_nc, u_rw_reps, m_ro, m_ro_nc, m_ro_reps),
                    (u_ro, u_ro_nc, u_ro_reps, m_rw, m_rw_nc, m_rw_reps),
                    (u_ro, u_ro_nc, u_ro_reps, m_ro, m_ro_nc, m_ro_reps),
                ):
                    if not left_list or not right_list:
                        continue
                    for r in left_list:
                        deg = len(right_list) - (right_nc.get(r.name, 0) if r.name else 0)
                        if deg > 0:
                            sym_info_cnt[r.sym_idx] += deg
                            code_deg["ADDR_BITFIELD_VIEW"] += deg
                            sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                            _fill_peers_from_pool(r, right_reps, False)
                    for r in right_list:
                        deg = len(left_list) - (left_nc.get(r.name, 0) if r.name else 0)
                        if deg > 0:
                            sym_info_cnt[r.sym_idx] += deg
                            code_deg["ADDR_BITFIELD_VIEW"] += deg
                            sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                            _fill_peers_from_pool(r, left_reps, False)
                    if len(info_findings) < MAX_OVERLAP_FINDINGS:
                        for rl in left_list:
                            if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                break
                            for rr in right_list:
                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                if rl.name and rl.name == rr.name:
                                    continue
                                _emit_finding(rl, rr)

            # --- A3: b_unmasked x b_unmasked (O(K) exact formula + sparse overrides) ---
            if len(b_unmasked) >= 2:
                cats: list[list[_SpanRec]] = [[], [], [], []]
                for r in b_unmasked:
                    cats[r.exact_cat].append(r)
                cat_counts = (len(cats[0]), len(cats[1]), len(cats[2]), len(cats[3]))

                local_warn: dict[int, int] = {}
                local_info: dict[int, int] = {}
                for r in b_unmasked:
                    w_c, i_c = _exact_unmasked_baseline(r.exact_cat, cat_counts)
                    local_warn[r.pos] = w_c
                    local_info[r.pos] = i_c

                # Override 1: same non-empty name -> subtract baseline completely (None).
                by_name: dict[str, list[_SpanRec]] = defaultdict(list)
                for r in b_unmasked:
                    if r.name:
                        by_name[r.name].append(r)
                for n_group in by_name.values():
                    if len(n_group) < 2:
                        continue
                    g_cnt = [0, 0, 0, 0]
                    for r in n_group:
                        g_cnt[r.exact_cat] += 1
                    g_tuple = (g_cnt[0], g_cnt[1], g_cnt[2], g_cnt[3])
                    for r in n_group:
                        sw, si = _exact_unmasked_baseline(r.exact_cat, g_tuple)
                        local_warn[r.pos] -= sw
                        local_info[r.pos] -= si

                # Override 2: shared non-empty (link, link_off) -> downgrade WARNING to INFO.
                by_link_off: dict[tuple[str, int], list[_SpanRec]] = defaultdict(list)
                for r in b_unmasked:
                    if r.link:
                        by_link_off[(r.link, r.link_off)].append(r)
                for l_group in by_link_off.values():
                    if len(l_group) < 2:
                        continue
                    l_cnt = [0, 0, 0, 0]
                    l_by_nm: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
                    for r in l_group:
                        l_cnt[r.exact_cat] += 1
                        if r.name:
                            l_by_nm[r.name][r.exact_cat] += 1
                    l_tuple = (l_cnt[0], l_cnt[1], l_cnt[2], l_cnt[3])
                    for r in l_group:
                        lw, _ = _exact_unmasked_baseline(r.exact_cat, l_tuple)
                        if r.name and sum(l_by_nm[r.name]) > 1:
                            nm_t = tuple(l_by_nm[r.name])
                            sn_w, _ = _exact_unmasked_baseline(
                                r.exact_cat, (nm_t[0], nm_t[1], nm_t[2], nm_t[3])
                            )
                            lw -= sn_w
                        if lw > 0:
                            local_warn[r.pos] -= lw
                            local_info[r.pos] += lw

                # Override 3: sparse axis_refs pairs -> downgrade WARNING to INFO (ADDR_SUBVIEW).
                seen_axis_exact: set[tuple[int, int]] = set()
                axis_exact_pairs: list[tuple[_SpanRec, _SpanRec]] = []
                axis_subview_cnt: dict[int, int] = defaultdict(int)
                for ra in b_unmasked:
                    if not ra.axis_refs:
                        continue
                    for ref_nm in ra.axis_refs:
                        targets = by_name.get(ref_nm)
                        if not targets:
                            continue
                        for rb in targets:
                            if rb.pos == ra.pos:
                                continue
                            pk = (ra.pos, rb.pos) if ra.pos < rb.pos else (rb.pos, ra.pos)
                            if pk in seen_axis_exact:
                                continue
                            seen_axis_exact.add(pk)
                            if ra.name and ra.name == rb.name:
                                continue
                            axis_exact_pairs.append((ra, rb))
                            if ra.link and ra.link == rb.link and ra.link_off == rb.link_off:
                                continue  # already downgraded by link override (ADDR_OVERLAP_ALIAS)
                            axis_subview_cnt[ra.pos] += 1
                            axis_subview_cnt[rb.pos] += 1
                            if _exact_unmasked_pair_is_warn(ra.exact_cat, rb.exact_cat):
                                local_warn[ra.pos] -= 1
                                local_warn[rb.pos] -= 1
                                local_info[ra.pos] += 1
                                local_info[rb.pos] += 1

                # Commit exact per-symbol counts & issue codes.
                for r in b_unmasked:
                    w_c = local_warn[r.pos]
                    i_c = local_info[r.pos]
                    if w_c > 0:
                        sym_warn_cnt[r.sym_idx] += w_c
                        code_deg["ADDR_OVERLAP_CAL_EXACT"] += w_c
                        sym_codes[r.sym_idx].add("ADDR_OVERLAP_CAL_EXACT")
                    if i_c > 0:
                        sym_info_cnt[r.sym_idx] += i_c
                        sv_c = min(i_c, axis_subview_cnt.get(r.pos, 0))
                        al_c = i_c - sv_c
                        if sv_c > 0:
                            code_deg["ADDR_SUBVIEW"] += sv_c
                            sym_info_codes[r.sym_idx].add("ADDR_SUBVIEW")
                        if al_c > 0:
                            code_deg["ADDR_OVERLAP_ALIAS"] += al_c
                            sym_info_codes[r.sym_idx].add("ADDR_OVERLAP_ALIAS")

                # Precompute compact representative pools per category (preserving cross-link diversity)
                # plus per-category link buckets for O(1) cross-link actionable peer filling.
                cat_reps: list[list[_SpanRec]] = []
                cat_unlinked: list[list[_SpanRec]] = [[], [], [], []]
                cat_unlinked_reps: list[list[_SpanRec]] = [[], [], [], []]
                cat_linked_buckets: list[list[tuple[tuple[str, int], list[_SpanRec], list[_SpanRec]]]] = [
                    [],
                    [],
                    [],
                    [],
                ]
                for c_idx in range(4):
                    seen_nm: set[str] = set()
                    link_seen_cnt: Counter[tuple[str, int]] = Counter()
                    reps_out: list[_SpanRec] = []
                    c_unl: list[_SpanRec] = []
                    c_lnk_map: dict[tuple[str, int], list[_SpanRec]] = defaultdict(list)
                    for r in cats[c_idx]:
                        if r.link:
                            c_lnk_map[(r.link, r.link_off)].append(r)
                        else:
                            c_unl.append(r)
                        if not r.name or r.name in seen_nm:
                            continue
                        lk_key = (r.link, r.link_off)
                        if r.link and link_seen_cnt[lk_key] >= 2:
                            continue
                        seen_nm.add(r.name)
                        if r.link:
                            link_seen_cnt[lk_key] += 1
                        reps_out.append(r)
                        if len(reps_out) >= (MAX_OVERLAP_PEERS * 2) + 4:
                            continue
                    cat_reps.append(reps_out)
                    cat_unlinked[c_idx] = c_unl
                    cat_unlinked_reps[c_idx] = _distinct_name_reps(c_unl)
                    cat_linked_buckets[c_idx] = [
                        (lk_k, c_lnk_map[lk_k], _distinct_name_reps(c_lnk_map[lk_k]))
                        for lk_k in sorted(c_lnk_map.keys())
                    ]

                link_reps_map: dict[tuple[str, int], list[_SpanRec]] = {
                    lk: _distinct_name_reps(lg)
                    for lk, lg in by_link_off.items()
                    if len(lg) >= 2
                }

                # Populate bounded peers for b_unmasked.
                for r in b_unmasked:
                    lw_r = local_warn[r.pos]
                    if lw_r > 0 and len(act_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS:
                        act_target = act_peers_by_sym[r.sym_idx]
                        before_act = len(act_target)
                        r_lk_key = (r.link, r.link_off) if r.link else None
                        for c_other in range(4):
                            if not _exact_unmasked_pair_is_warn(r.exact_cat, c_other):
                                continue
                            if cat_unlinked_reps[c_other]:
                                _fill_peers_from_pool(
                                    r,
                                    cat_unlinked_reps[c_other],
                                    True,
                                    skip_same_link=True,
                                    skip_axis=True,
                                )
                            if len(act_target) < MAX_OVERLAP_PEERS:
                                for lk_k, _grp, lk_reps in cat_linked_buckets[c_other]:
                                    if r_lk_key is not None and lk_k == r_lk_key:
                                        continue
                                    _fill_peers_from_pool(
                                        r,
                                        lk_reps,
                                        True,
                                        skip_same_link=True,
                                        skip_axis=True,
                                    )
                                    if len(act_target) >= MAX_OVERLAP_PEERS:
                                        break
                            if len(act_target) >= MAX_OVERLAP_PEERS:
                                break
                        # Fallback: if axis_refs or same-name duplicates exhausted the rep pools,
                        # scan full non-same-link category buckets so actionable peers are never dropped.
                        added_act = len(act_target) - before_act
                        need_act = min(lw_r, MAX_OVERLAP_PEERS)
                        if len(act_target) < MAX_OVERLAP_PEERS and added_act < need_act:
                            for c_other in range(4):
                                if not _exact_unmasked_pair_is_warn(r.exact_cat, c_other):
                                    continue
                                if len(cat_unlinked[c_other]) > len(cat_unlinked_reps[c_other]):
                                    _fill_peers_from_pool(
                                        r,
                                        cat_unlinked[c_other],
                                        True,
                                        skip_same_link=True,
                                        skip_axis=True,
                                    )
                                if len(act_target) < MAX_OVERLAP_PEERS:
                                    for lk_k, grp, lk_reps in cat_linked_buckets[c_other]:
                                        if r_lk_key is not None and lk_k == r_lk_key:
                                            continue
                                        if len(grp) > len(lk_reps):
                                            _fill_peers_from_pool(
                                                r,
                                                grp,
                                                True,
                                                skip_same_link=True,
                                                skip_axis=True,
                                            )
                                            if len(act_target) >= MAX_OVERLAP_PEERS:
                                                break
                                if len(act_target) >= MAX_OVERLAP_PEERS:
                                    break
                    if local_info[r.pos] > 0 and len(info_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS:
                        if r.link and (r.link, r.link_off) in link_reps_map:
                            _fill_peers_from_pool(
                                r,
                                link_reps_map[(r.link, r.link_off)],
                                False,
                                only_same_link=True,
                            )
                        if len(info_peers_by_sym[r.sym_idx]) < MAX_OVERLAP_PEERS:
                            for c_other in range(4):
                                if _exact_unmasked_pair_is_warn(r.exact_cat, c_other):
                                    continue
                                _fill_peers_from_pool(r, cat_reps[c_other], False)
                                if len(info_peers_by_sym[r.sym_idx]) >= MAX_OVERLAP_PEERS:
                                    break

                for ra, rb in axis_exact_pairs:
                    _record_peer_pair(ra, rb, False)

                # Emit bounded WARNING (ADDR_OVERLAP_CAL_EXACT) findings in O(1) bounded steps.
                if len(warn_findings) < MAX_OVERLAP_FINDINGS:
                    warn_eligible = [r for r in b_unmasked if local_warn[r.pos] > 0]
                    # Group by exact_cat and (link, link_off) to avoid scanning same-link cliques.
                    w_cats: list[list[_SpanRec]] = [[], [], [], []]
                    for r in warn_eligible:
                        w_cats[r.exact_cat].append(r)

                    def _emit_warn_same_cat(items: list[_SpanRec]) -> None:
                        if len(items) < 2 or len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                            return
                        # Group into link buckets (empty link items are each standalone).
                        unlinked = [x for x in items if not x.link]
                        linked_groups: dict[tuple[str, int], list[_SpanRec]] = defaultdict(list)
                        for x in items:
                            if x.link:
                                linked_groups[(x.link, x.link_off)].append(x)
                        # Unlinked x unlinked
                        for i in range(len(unlinked)):
                            if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                return
                            ri = unlinked[i]
                            for j in range(i + 1, len(unlinked)):
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    return
                                rj = unlinked[j]
                                if ri.name and ri.name == rj.name:
                                    continue
                                if (ri.pos, rj.pos) in seen_axis_exact or (rj.pos, ri.pos) in seen_axis_exact:
                                    continue
                                _emit_finding(ri, rj)
                        # Unlinked x linked
                        for ri in unlinked:
                            if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                return
                            for lg in linked_groups.values():
                                for rj in lg:
                                    if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                        return
                                    if ri.name and ri.name == rj.name:
                                        continue
                                    if (ri.pos, rj.pos) in seen_axis_exact or (rj.pos, ri.pos) in seen_axis_exact:
                                        continue
                                    _emit_finding(ri, rj)
                        # Distinct linked groups x linked groups
                        lg_keys = sorted(linked_groups.keys())
                        for gi in range(len(lg_keys)):
                            if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                return
                            g1 = linked_groups[lg_keys[gi]]
                            for gj in range(gi + 1, len(lg_keys)):
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    return
                                g2 = linked_groups[lg_keys[gj]]
                                for ri in g1:
                                    if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                        return
                                    for rj in g2:
                                        if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                            return
                                        if ri.name and ri.name == rj.name:
                                            continue
                                        if (ri.pos, rj.pos) in seen_axis_exact or (rj.pos, ri.pos) in seen_axis_exact:
                                            continue
                                        _emit_finding(ri, rj)

                    def _emit_warn_cross_cat(
                        items_a: list[_SpanRec], items_b: list[_SpanRec]
                    ) -> None:
                        if not items_a or not items_b or len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                            return
                        unlinked_a = [x for x in items_a if not x.link]
                        linked_a: dict[tuple[str, int], list[_SpanRec]] = defaultdict(list)
                        for x in items_a:
                            if x.link:
                                linked_a[(x.link, x.link_off)].append(x)

                        unlinked_b = [x for x in items_b if not x.link]
                        linked_b: dict[tuple[str, int], list[_SpanRec]] = defaultdict(list)
                        for x in items_b:
                            if x.link:
                                linked_b[(x.link, x.link_off)].append(x)

                        def _emit_pair_lists(
                            la: list[_SpanRec], lb: list[_SpanRec]
                        ) -> None:
                            for ri in la:
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    return
                                for rj in lb:
                                    if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                        return
                                    if ri.name and ri.name == rj.name:
                                        continue
                                    if (
                                        (ri.pos, rj.pos) in seen_axis_exact
                                        or (rj.pos, ri.pos) in seen_axis_exact
                                    ):
                                        continue
                                    _emit_finding(ri, rj)

                        if unlinked_a and unlinked_b:
                            _emit_pair_lists(unlinked_a, unlinked_b)
                        if unlinked_a and linked_b and len(warn_findings) < MAX_OVERLAP_FINDINGS:
                            for kb in sorted(linked_b.keys()):
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    return
                                _emit_pair_lists(unlinked_a, linked_b[kb])
                        if linked_a and unlinked_b and len(warn_findings) < MAX_OVERLAP_FINDINGS:
                            for ka in sorted(linked_a.keys()):
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    return
                                _emit_pair_lists(linked_a[ka], unlinked_b)
                        if linked_a and linked_b and len(warn_findings) < MAX_OVERLAP_FINDINGS:
                            keys_b = sorted(linked_b.keys())
                            for ka in sorted(linked_a.keys()):
                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                    return
                                ga = linked_a[ka]
                                for kb in keys_b:
                                    if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                        return
                                    if ka == kb:
                                        continue
                                    _emit_pair_lists(ga, linked_b[kb])

                    _emit_warn_same_cat(w_cats[0])
                    _emit_warn_cross_cat(w_cats[0], w_cats[1])
                    _emit_warn_cross_cat(w_cats[0], w_cats[2])
                    _emit_warn_cross_cat(w_cats[1], w_cats[2])
                    _emit_warn_same_cat(w_cats[2])
                    _emit_warn_cross_cat(w_cats[2], w_cats[3])

                # Emit bounded INFO (ADDR_OVERLAP_ALIAS / ADDR_SUBVIEW) findings.
                if len(info_findings) < MAX_OVERLAP_FINDINGS:
                    # 1) Same non-empty (link, link_off)
                    for lk_key in sorted(by_link_off.keys()):
                        if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                            break
                        lg = by_link_off[lk_key]
                        if len(lg) < 2:
                            continue
                        for i in range(len(lg)):
                            if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                break
                            for j in range(i + 1, len(lg)):
                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                if lg[i].name and lg[i].name == lg[j].name:
                                    continue
                                _emit_finding(lg[i], lg[j])
                    # 2) Exact-span axis_refs
                    for ra, rb in axis_exact_pairs:
                        if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                            break
                        if ra.link and ra.link == rb.link and ra.link_off == rb.link_off:
                            continue
                        _emit_finding(ra, rb)
                    # 3) Default INFO category pairs: (0,3), (1,1), (1,3), (3,3)
                    for c_a, c_b in ((0, 3), (1, 1), (1, 3), (3, 3)):
                        if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                            break
                        la, lb = cats[c_a], cats[c_b]
                        if c_a == c_b:
                            for i in range(len(la)):
                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                for j in range(i + 1, len(la)):
                                    if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    ra, rb = la[i], la[j]
                                    if ra.name and ra.name == rb.name:
                                        continue
                                    if ra.link and ra.link == rb.link and ra.link_off == rb.link_off:
                                        continue
                                    if (ra.pos, rb.pos) in seen_axis_exact or (rb.pos, ra.pos) in seen_axis_exact:
                                        continue
                                    _emit_finding(ra, rb)
                        else:
                            for ra in la:
                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                    break
                                for rb in lb:
                                    if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    if ra.name and ra.name == rb.name:
                                        continue
                                    if ra.link and ra.link == rb.link and ra.link_off == rb.link_off:
                                        continue
                                    if (ra.pos, rb.pos) in seen_axis_exact or (rb.pos, ra.pos) in seen_axis_exact:
                                        continue
                                    _emit_finding(ra, rb)

        # ===================================================================
        # CASE B1: Staggered U x U (O(N log N) endpoint binary search + sparse)
        # ===================================================================
        if len(u_recs) >= 2:
            u_mro = [r for r in u_recs if r.is_meas_ro]
            u_other = [r for r in u_recs if not r.is_meas_ro]

            stag_err: dict[int, int] = defaultdict(int)
            stag_warn: dict[int, int] = defaultdict(int)
            stag_info: dict[int, int] = defaultdict(int)

            # Baseline staggered counts via O(N log N) endpoint binary search.
            for p, c in _staggered_interval_overlaps(u_mro, u_mro).items():
                stag_warn[p] += c
            for p, c in _staggered_interval_overlaps(u_mro, u_other).items():
                stag_err[p] += c
            for p, c in _staggered_interval_overlaps(u_other, u_recs).items():
                stag_err[p] += c

            # Override 1: same non-empty name across different spans -> subtract baseline.
            u_by_name: dict[str, list[_SpanRec]] = defaultdict(list)
            for r in u_recs:
                if r.name:
                    u_by_name[r.name].append(r)
            for nm_group in u_by_name.values():
                if len(nm_group) < 2:
                    continue
                if len({(r.start, r.end) for r in nm_group}) < 2:
                    continue
                nm_mro = [r for r in nm_group if r.is_meas_ro]
                nm_other = [r for r in nm_group if not r.is_meas_ro]
                for p, c in _staggered_interval_overlaps(nm_mro, nm_mro).items():
                    stag_warn[p] -= c
                for p, c in _staggered_interval_overlaps(nm_mro, nm_other).items():
                    stag_err[p] -= c
                for p, c in _staggered_interval_overlaps(nm_other, nm_group).items():
                    stag_err[p] -= c

            # Override 2: strictly enclosed ADDR_SUBVIEW pairs (axis_refs + shared base symbol_link).
            u_by_link: dict[str, list[_SpanRec]] = defaultdict(list)
            for r in u_recs:
                if r.link:
                    u_by_link[r.link].append(r)

            large_same_links: set[str] = {
                lk for lk, grp in u_by_link.items() if len(grp) > 256
            }
            large_prefix_link_pairs: set[tuple[str, str]] = set()
            seen_u_subviews: set[tuple[int, int]] = set()
            u_subview_pairs: list[tuple[_SpanRec, _SpanRec]] = []

            def _apply_u_subview_pair(p_rec: _SpanRec, c_rec: _SpanRec) -> None:
                if p_rec.pos == c_rec.pos:
                    return
                if p_rec.name and p_rec.name == c_rec.name:
                    return
                if p_rec.start == c_rec.start and p_rec.end == c_rec.end:
                    return
                if not (p_rec.start <= c_rec.start and c_rec.end <= p_rec.end):
                    return
                pk = (p_rec.pos, c_rec.pos) if p_rec.pos < c_rec.pos else (c_rec.pos, p_rec.pos)
                if pk in seen_u_subviews:
                    return
                seen_u_subviews.add(pk)
                u_subview_pairs.append((p_rec, c_rec))
                if p_rec.is_meas_ro and c_rec.is_meas_ro:
                    stag_warn[p_rec.pos] -= 1
                    stag_warn[c_rec.pos] -= 1
                else:
                    stag_err[p_rec.pos] -= 1
                    stag_err[c_rec.pos] -= 1
                stag_info[p_rec.pos] += 1
                stag_info[c_rec.pos] += 1

            # 2a) Same exact symbol_link strict enclosures.
            for lk, grp in u_by_link.items():
                if len(grp) < 2 or len({(r.start, r.end) for r in grp}) < 2:
                    continue
                if lk in large_same_links:
                    # O(|grp| log |grp|) Fenwick exact enclosure counting.
                    enc_mro, enc_other = _count_strict_enclosures_same_set(grp)
                    # Subtract same-name strict enclosures within grp.
                    grp_by_nm: dict[str, list[_SpanRec]] = defaultdict(list)
                    for r in grp:
                        if r.name:
                            grp_by_nm[r.name].append(r)
                    for ng in grp_by_nm.values():
                        if len(ng) < 2:
                            continue
                        sn_mro, sn_other = _count_strict_enclosures_same_set(ng)
                        for p, c in sn_mro.items():
                            enc_mro[p] = enc_mro.get(p, 0) - c
                        for p, c in sn_other.items():
                            enc_other[p] = enc_other.get(p, 0) - c
                    for r in grp:
                        cm = max(0, enc_mro.get(r.pos, 0))
                        co = max(0, enc_other.get(r.pos, 0))
                        if r.is_meas_ro:
                            stag_warn[r.pos] -= cm
                            stag_err[r.pos] -= co
                        else:
                            stag_err[r.pos] -= cm + co
                        stag_info[r.pos] += cm + co
                    # Bounded witnesses (findings + peers) via sorted sweep.
                    grp_sorted = sorted(grp, key=lambda x: (x.start, -x.end, x.pos))
                    act_enc: list[_SpanRec] = []
                    for r in grp_sorted:
                        act_enc = [a for a in act_enc if a.end > r.start]
                        for a in act_enc:
                            if a.end < r.end or (a.start == r.start and a.end == r.end):
                                continue
                            if a.name and a.name == r.name:
                                continue
                            _record_peer_pair(a, r, False)
                            if len(info_findings) < MAX_OVERLAP_FINDINGS:
                                _emit_finding(a, r)
                            if (
                                len(info_findings) >= MAX_OVERLAP_FINDINGS
                                and len(info_peers_by_sym[r.sym_idx]) >= MAX_OVERLAP_PEERS
                            ):
                                break
                        act_enc.append(r)
                else:
                    grp_sorted = sorted(grp, key=lambda x: (x.start, -x.end, x.pos))
                    for i in range(len(grp_sorted)):
                        p_rec = grp_sorted[i]
                        for j in range(i + 1, len(grp_sorted)):
                            c_rec = grp_sorted[j]
                            if c_rec.start >= p_rec.end:
                                break
                            _apply_u_subview_pair(p_rec, c_rec)

            # 2b) Prefix symbol_link strict enclosures (c.link starts with p.link + '.' or '[').
            for c_lk, c_list in u_by_link.items():
                for p_lk in _parent_link_prefixes(c_lk):
                    p_list = u_by_link.get(p_lk)
                    if not p_list:
                        continue
                    if len(p_list) * len(c_list) <= 256:
                        for p_rec in p_list:
                            for c_rec in c_list:
                                _apply_u_subview_pair(p_rec, c_rec)
                    else:
                        large_prefix_link_pairs.add((p_lk, c_lk))
                        p_enc, c_enc = _count_p_encloses_c_mro(p_list, c_list)

                        # Subtract same-name strict enclosures between p_list and c_list.
                        p_nm_map: dict[str, list[_SpanRec]] = defaultdict(list)
                        for r in p_list:
                            if r.name:
                                p_nm_map[r.name].append(r)
                        c_nm_map: dict[str, list[_SpanRec]] = defaultdict(list)
                        for r in c_list:
                            if r.name:
                                c_nm_map[r.name].append(r)
                        for nm, c_ng in c_nm_map.items():
                            p_ng = p_nm_map.get(nm)
                            if not p_ng:
                                continue
                            sn_p, sn_c = _count_p_encloses_c_mro(p_ng, c_ng)
                            for pos_k, (cm_s, co_s) in sn_p.items():
                                cur_m, cur_o = p_enc.get(pos_k, (0, 0))
                                p_enc[pos_k] = (max(0, cur_m - cm_s), max(0, cur_o - co_s))
                            for pos_k, (pm_s, po_s) in sn_c.items():
                                cur_m, cur_o = c_enc.get(pos_k, (0, 0))
                                c_enc[pos_k] = (max(0, cur_m - pm_s), max(0, cur_o - po_s))

                        has_prefix_enc = False
                        for p_rec in p_list:
                            cm, co = p_enc.get(p_rec.pos, (0, 0))
                            if cm == 0 and co == 0:
                                continue
                            has_prefix_enc = True
                            if p_rec.is_meas_ro:
                                stag_warn[p_rec.pos] -= cm
                                stag_err[p_rec.pos] -= co
                            else:
                                stag_err[p_rec.pos] -= cm + co
                            stag_info[p_rec.pos] += cm + co
                        for c_rec in c_list:
                            pm, po = c_enc.get(c_rec.pos, (0, 0))
                            if pm == 0 and po == 0:
                                continue
                            has_prefix_enc = True
                            if c_rec.is_meas_ro:
                                stag_warn[c_rec.pos] -= pm
                                stag_err[c_rec.pos] -= po
                            else:
                                stag_err[c_rec.pos] -= pm + po
                            stag_info[c_rec.pos] += pm + po

                        # Bounded O((|P|+|C|) log N) bucketed sweep-line for INFO witnesses & peers.
                        if has_prefix_enc:
                            p_bmap: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
                            for r in p_list:
                                if p_enc.get(r.pos, (0, 0)) != (0, 0):
                                    p_bmap[(r.start, r.end)].append(r)
                            c_bmap: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
                            for r in c_list:
                                if c_enc.get(r.pos, (0, 0)) != (0, 0):
                                    c_bmap[(r.start, r.end)].append(r)

                            ev_pc: list[tuple[int, int, int, tuple[int, int]]] = []
                            for k in c_bmap:
                                ev_pc.append((k[0], -k[1], 0, k))
                            for k in p_bmap:
                                ev_pc.append((k[0], -k[1], 1, k))
                            ev_pc.sort()

                            act_p_exp: list[tuple[int, int]] = []
                            act_p_max_end: list[tuple[int, int]] = []
                            act_p_live: dict[int, tuple[list[_SpanRec], list[_SpanRec]]] = {}
                            p_need_heap: list[tuple[int, int, _SpanRec]] = []
                            p_need_live: set[int] = set()
                            p_need_stalls: dict[int, int] = defaultdict(int)
                            p_bid = 0

                            for s_val, _neg_e, kind, key in ev_pc:
                                while act_p_exp and act_p_exp[0][0] <= s_val:
                                    _, exp_id = heapq.heappop(act_p_exp)
                                    old_p = act_p_live.pop(exp_id, None)
                                    if old_p is not None:
                                        for rr in old_p[0]:
                                            p_need_live.discard(rr.pos)

                                if kind == 1:
                                    _pb_s, pb_e = key
                                    pb_recs = p_bmap[key]
                                    pb_reps = _distinct_name_reps(pb_recs)
                                    p_bid += 1
                                    act_p_live[p_bid] = (pb_recs, pb_reps)
                                    heapq.heappush(act_p_exp, (pb_e, p_bid))
                                    heapq.heappush(act_p_max_end, (-pb_e, p_bid))
                                    for rr in pb_recs:
                                        if len(info_peers_by_sym[rr.sym_idx]) < MAX_OVERLAP_PEERS:
                                            p_need_live.add(rr.pos)
                                            heapq.heappush(p_need_heap, (-pb_e, rr.pos, rr))
                                else:
                                    _cb_s, cb_e = key
                                    cb_recs = c_bmap[key]
                                    cb_reps = _distinct_name_reps(cb_recs)

                                    # Pop enclosing active P buckets (highest end first) until findings & reps satisfied.
                                    popped_p: list[tuple[int, int]] = []
                                    enc_p_reps: list[_SpanRec] = []
                                    enc_p_names: set[str] = set()
                                    rep_limit = MAX_OVERLAP_PEERS + 2
                                    while act_p_max_end and -act_p_max_end[0][0] >= cb_e:
                                        neg_pe, bid = heapq.heappop(act_p_max_end)
                                        p_entry = act_p_live.get(bid)
                                        if p_entry is None:
                                            continue
                                        popped_p.append((neg_pe, bid))
                                        pb_recs_live, pb_reps_live = p_entry
                                        if len(info_findings) < MAX_OVERLAP_FINDINGS:
                                            for rp in pb_recs_live:
                                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                                    break
                                                for rc in cb_recs:
                                                    if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                                        break
                                                    if rp.name and rp.name == rc.name:
                                                        continue
                                                    _emit_finding(rp, rc)
                                        if len(enc_p_reps) < rep_limit:
                                            for rp in pb_reps_live:
                                                if rp.name and rp.name not in enc_p_names:
                                                    enc_p_names.add(rp.name)
                                                    enc_p_reps.append(rp)
                                                    if len(enc_p_reps) >= rep_limit:
                                                        break
                                        if (
                                            len(info_findings) >= MAX_OVERLAP_FINDINGS
                                            and len(enc_p_reps) >= rep_limit
                                        ):
                                            break
                                    for item_p in popped_p:
                                        heapq.heappush(act_p_max_end, item_p)

                                    if enc_p_reps:
                                        for rc in cb_recs:
                                            _fill_peers_from_pool(rc, enc_p_reps, False)

                                    if cb_reps:
                                        repush_need: list[tuple[int, int, _SpanRec]] = []
                                        while p_need_heap and -p_need_heap[0][0] >= cb_e:
                                            neg_pe, r_pos, pr = heapq.heappop(p_need_heap)
                                            if r_pos not in p_need_live:
                                                continue
                                            if len(info_peers_by_sym[pr.sym_idx]) >= MAX_OVERLAP_PEERS:
                                                p_need_live.discard(r_pos)
                                                continue
                                            before_i = len(info_peers_by_sym[pr.sym_idx])
                                            _fill_peers_from_pool(pr, cb_reps, False)
                                            after_i = len(info_peers_by_sym[pr.sym_idx])
                                            if after_i >= MAX_OVERLAP_PEERS:
                                                p_need_live.discard(r_pos)
                                            else:
                                                if after_i == before_i:
                                                    p_need_stalls[r_pos] += 1
                                                if p_need_stalls[r_pos] < 64:
                                                    repush_need.append((neg_pe, r_pos, pr))
                                                else:
                                                    p_need_live.discard(r_pos)
                                        for item_n in repush_need:
                                            heapq.heappush(p_need_heap, item_n)

            # 2c) Referenced axis strict enclosures (c.name in p.axis_refs).
            for p_rec in u_recs:
                if not p_rec.axis_refs:
                    continue
                for ref_nm in p_rec.axis_refs:
                    targets = u_by_name.get(ref_nm)
                    if not targets:
                        continue
                    for c_rec in targets:
                        if p_rec.link and c_rec.link:
                            if p_rec.link == c_rec.link and p_rec.link in large_same_links:
                                continue  # already counted by Fenwick for large_same_links
                            if (p_rec.link, c_rec.link) in large_prefix_link_pairs:
                                continue  # already counted by Fenwick for large_prefix_link_pairs
                        _apply_u_subview_pair(p_rec, c_rec)

            # Commit exact U x U staggered counts and actionable codes.
            has_u_staggered_actionable = False
            for r in u_recs:
                ec = max(0, stag_err.get(r.pos, 0))
                wc = max(0, stag_warn.get(r.pos, 0))
                ic = max(0, stag_info.get(r.pos, 0))
                if ec > 0:
                    sym_err_cnt[r.sym_idx] += ec
                    code_deg["ADDR_OVERLAP_PARTIAL"] += ec
                    sym_codes[r.sym_idx].add("ADDR_OVERLAP_PARTIAL")
                    has_u_staggered_actionable = True
                if wc > 0:
                    sym_warn_cnt[r.sym_idx] += wc
                    code_deg["ADDR_OVERLAP_PARTIAL_MEAS"] += wc
                    sym_codes[r.sym_idx].add("ADDR_OVERLAP_PARTIAL_MEAS")
                    has_u_staggered_actionable = True
                if ic > 0:
                    sym_info_cnt[r.sym_idx] += ic
                    code_deg["ADDR_SUBVIEW"] += ic
                    sym_info_codes[r.sym_idx].add("ADDR_SUBVIEW")

            # Emit bounded INFO findings and peers for discovered sparse staggered subviews.
            for p_rec, c_rec in u_subview_pairs:
                _record_peer_pair(p_rec, c_rec, False)
                if len(info_findings) < MAX_OVERLAP_FINDINGS:
                    _emit_finding(p_rec, c_rec)

            # Bounded O(N log N) bucketed sweep-line for staggered U x U ERROR/WARNING findings & peers.
            if has_u_staggered_actionable:
                u_bucket_map: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
                for r in u_recs:
                    u_bucket_map[(r.start, r.end)].append(r)
                u_bucket_keys = sorted(u_bucket_map.keys())

                # Per-bucket precomputed slices:
                # (start, end, recs, diverse_reps, by_link, has_axis_or_trunc_links).
                expire_b: list[tuple[int, int]] = []  # (end, b_idx)
                active_other_b: dict[
                    int,
                    tuple[
                        int,
                        int,
                        list[_SpanRec],
                        list[_SpanRec],
                        dict[str, list[_SpanRec]],
                        bool,
                    ],
                ] = {}
                active_mro_b: dict[
                    int,
                    tuple[
                        int,
                        int,
                        list[_SpanRec],
                        list[_SpanRec],
                        dict[str, list[_SpanRec]],
                        bool,
                    ],
                ] = {}
                # Active symbols still needing actionable peers (each visited <= 16 times).
                active_needs_from_any: dict[int, _SpanRec] = {}
                active_needs_from_other: dict[int, _SpanRec] = {}
                active_needs_from_mro: dict[int, _SpanRec] = {}

                for b_idx, b_key in enumerate(u_bucket_keys):
                    b_start, b_end = b_key
                    b_recs = u_bucket_map[b_key]

                    while expire_b and expire_b[0][0] <= b_start:
                        _, exp_bi = heapq.heappop(expire_b)
                        old_other = active_other_b.pop(exp_bi, None)
                        if old_other is not None:
                            for rr in old_other[2]:
                                active_needs_from_any.pop(rr.pos, None)
                        old_mro = active_mro_b.pop(exp_bi, None)
                        if old_mro is not None:
                            for rr in old_mro[2]:
                                active_needs_from_other.pop(rr.pos, None)
                                active_needs_from_mro.pop(rr.pos, None)

                    cur_other = [r for r in b_recs if not r.is_meas_ro]
                    cur_mro = [r for r in b_recs if r.is_meas_ro]
                    cur_other_reps, cur_other_trunc = _diverse_link_reps(cur_other)
                    cur_mro_reps, cur_mro_trunc = _diverse_link_reps(cur_mro)
                    cur_other_by_link: dict[str, list[_SpanRec]] = defaultdict(list)
                    for r in cur_other:
                        cur_other_by_link[r.link].append(r)
                    cur_mro_by_link: dict[str, list[_SpanRec]] = defaultdict(list)
                    for r in cur_mro:
                        cur_mro_by_link[r.link].append(r)
                    cur_other_full_fallback = cur_other_trunc or any(
                        r.axis_refs for r in cur_other
                    )
                    cur_mro_full_fallback = cur_mro_trunc or any(
                        r.axis_refs for r in cur_mro
                    )

                    def _is_u_subview_or_dup(ra: _SpanRec, rb: _SpanRec) -> bool:
                        if ra.name and ra.name == rb.name:
                            return True
                        pk = (ra.pos, rb.pos) if ra.pos < rb.pos else (rb.pos, ra.pos)
                        if pk in seen_u_subviews:
                            return True
                        if ra.link and rb.link:
                            if ra.link == rb.link and ra.link in large_same_links:
                                if (ra.start <= rb.start and rb.end <= ra.end) or (
                                    rb.start <= ra.start and ra.end <= rb.end
                                ):
                                    return True
                            elif large_prefix_link_pairs:
                                if (
                                    (ra.link, rb.link) in large_prefix_link_pairs
                                    and ra.start <= rb.start
                                    and rb.end <= ra.end
                                ) or (
                                    (rb.link, ra.link) in large_prefix_link_pairs
                                    and rb.start <= ra.start
                                    and ra.end <= rb.end
                                ):
                                    return True
                        return False

                    def _emit_b1_bucket_findings(
                        cur_link_map: dict[str, list[_SpanRec]],
                        act_dict: dict[
                            int,
                            tuple[
                                int,
                                int,
                                list[_SpanRec],
                                list[_SpanRec],
                                dict[str, list[_SpanRec]],
                                bool,
                            ],
                        ],
                        finding_buf: list[AuditFinding],
                        eligible_cnt: dict[int, int],
                        *,
                        extra_edges: list[tuple[int, int]] | None = None,
                    ) -> None:
                        def _budget_full() -> bool:
                            if len(finding_buf) < MAX_OVERLAP_FINDINGS:
                                return False
                            return extra_edges is None or len(extra_edges) >= MAX_ERROR_CLUSTER_WITNESSES

                        if not cur_link_map or _budget_full():
                            return
                        for act_s, act_e, _ar, _areps, act_link_map, _ in act_dict.values():
                            if _budget_full():
                                return
                            act_enc_cur = act_s <= b_start and b_end <= act_e
                            cur_enc_act = b_start <= act_s and act_e <= b_end
                            for c_lk, c_grp in cur_link_map.items():
                                if _budget_full():
                                    return
                                for a_lk, a_grp in act_link_map.items():
                                    if _budget_full():
                                        return
                                    if c_lk and a_lk:
                                        if act_enc_cur and _is_struct_subview_link(a_lk, c_lk):
                                            continue
                                        if cur_enc_act and _is_struct_subview_link(c_lk, a_lk):
                                            continue
                                    for ra in c_grp:
                                        if _budget_full():
                                            return
                                        if eligible_cnt.get(ra.pos, 0) <= 0:
                                            continue
                                        for rb in a_grp:
                                            if _budget_full():
                                                return
                                            if _is_u_subview_or_dup(ra, rb):
                                                continue
                                            if len(finding_buf) < MAX_OVERLAP_FINDINGS:
                                                _emit_finding(ra, rb)
                                            elif extra_edges is not None and len(extra_edges) < MAX_ERROR_CLUSTER_WITNESSES:
                                                extra_edges.append((ra.sym_idx, rb.sym_idx))

                    # 1) Emit bounded ERROR findings (other x active_all, mro x active_other).
                    err_edges_arg = err_extra_edges if detail_out is not None else None
                    if len(err_findings) < MAX_OVERLAP_FINDINGS or (
                        err_edges_arg is not None and len(err_edges_arg) < MAX_ERROR_CLUSTER_WITNESSES
                    ):
                        if cur_other_by_link:
                            _emit_b1_bucket_findings(
                                cur_other_by_link,
                                active_other_b,
                                err_findings,
                                stag_err,
                                extra_edges=err_edges_arg,
                            )
                            _emit_b1_bucket_findings(
                                cur_other_by_link,
                                active_mro_b,
                                err_findings,
                                stag_err,
                                extra_edges=err_edges_arg,
                            )
                        if cur_mro_by_link and (
                            len(err_findings) < MAX_OVERLAP_FINDINGS
                            or (err_edges_arg is not None and len(err_edges_arg) < MAX_ERROR_CLUSTER_WITNESSES)
                        ):
                            _emit_b1_bucket_findings(
                                cur_mro_by_link,
                                active_other_b,
                                err_findings,
                                stag_err,
                                extra_edges=err_edges_arg,
                            )

                    # 2) Emit bounded WARNING findings (mro x active_mro).
                    if cur_mro_by_link and len(warn_findings) < MAX_OVERLAP_FINDINGS:
                        _emit_b1_bucket_findings(
                            cur_mro_by_link, active_mro_b, warn_findings, stag_warn
                        )

                    # 3) Feed current bucket reps to active symbols still needing actionable peers.
                    if cur_other_reps or cur_mro_reps:
                        all_cur_reps = [*cur_other_reps, *cur_mro_reps]
                        all_cur_fallback = cur_other_full_fallback or cur_mro_full_fallback
                        done_any: list[int] = []
                        for pos_k, act_r in active_needs_from_any.items():
                            before_a = len(act_peers_by_sym[act_r.sym_idx])
                            for cand in all_cur_reps:
                                if _is_u_subview_or_dup(act_r, cand):
                                    continue
                                _record_peer_pair(act_r, cand, True)
                                if len(act_peers_by_sym[act_r.sym_idx]) >= MAX_OVERLAP_PEERS:
                                    done_any.append(pos_k)
                                    break
                            if (
                                len(act_peers_by_sym[act_r.sym_idx]) < MAX_OVERLAP_PEERS
                                and len(act_peers_by_sym[act_r.sym_idx]) == before_a
                                and len(b_recs) > len(all_cur_reps)
                                and (all_cur_fallback or bool(act_r.axis_refs))
                            ):
                                for cand in b_recs:
                                    if _is_u_subview_or_dup(act_r, cand):
                                        continue
                                    _record_peer_pair(act_r, cand, True)
                                    if len(act_peers_by_sym[act_r.sym_idx]) >= MAX_OVERLAP_PEERS:
                                        done_any.append(pos_k)
                                        break
                        for pos_k in done_any:
                            active_needs_from_any.pop(pos_k, None)

                    if cur_other_reps:
                        done_mo: list[int] = []
                        for pos_k, act_r in active_needs_from_other.items():
                            before_o = len(act_peers_by_sym[act_r.sym_idx])
                            for cand in cur_other_reps:
                                if _is_u_subview_or_dup(act_r, cand):
                                    continue
                                _record_peer_pair(act_r, cand, True)
                                if len(act_peers_by_sym[act_r.sym_idx]) >= MAX_OVERLAP_PEERS:
                                    done_mo.append(pos_k)
                                    break
                            if (
                                len(act_peers_by_sym[act_r.sym_idx]) < MAX_OVERLAP_PEERS
                                and len(act_peers_by_sym[act_r.sym_idx]) == before_o
                                and len(cur_other) > len(cur_other_reps)
                                and (cur_other_full_fallback or bool(act_r.axis_refs))
                            ):
                                for cand in cur_other:
                                    if _is_u_subview_or_dup(act_r, cand):
                                        continue
                                    _record_peer_pair(act_r, cand, True)
                                    if len(act_peers_by_sym[act_r.sym_idx]) >= MAX_OVERLAP_PEERS:
                                        done_mo.append(pos_k)
                                        break
                        for pos_k in done_mo:
                            active_needs_from_other.pop(pos_k, None)
                            active_needs_from_mro.pop(pos_k, None)

                    if cur_mro_reps:
                        done_mm: list[int] = []
                        for pos_k, act_r in active_needs_from_mro.items():
                            before_m = len(act_peers_by_sym[act_r.sym_idx])
                            for cand in cur_mro_reps:
                                if _is_u_subview_or_dup(act_r, cand):
                                    continue
                                _record_peer_pair(act_r, cand, True)
                                if len(act_peers_by_sym[act_r.sym_idx]) >= MAX_OVERLAP_PEERS:
                                    done_mm.append(pos_k)
                                    break
                            if (
                                len(act_peers_by_sym[act_r.sym_idx]) < MAX_OVERLAP_PEERS
                                and len(act_peers_by_sym[act_r.sym_idx]) == before_m
                                and len(cur_mro) > len(cur_mro_reps)
                                and (cur_mro_full_fallback or bool(act_r.axis_refs))
                            ):
                                for cand in cur_mro:
                                    if _is_u_subview_or_dup(act_r, cand):
                                        continue
                                    _record_peer_pair(act_r, cand, True)
                                    if len(act_peers_by_sym[act_r.sym_idx]) >= MAX_OVERLAP_PEERS:
                                        done_mm.append(pos_k)
                                        break
                        for pos_k in done_mm:
                            active_needs_from_mro.pop(pos_k, None)
                            active_needs_from_other.pop(pos_k, None)

                    # 4) Top up current bucket symbols from active buckets without letting
                    # skipped subviews/duplicates exhaust the actionable check budget.
                    def _top_up_from_active(
                        ra: _SpanRec,
                        act_dicts: tuple[
                            dict[
                                int,
                                tuple[
                                    int,
                                    int,
                                    list[_SpanRec],
                                    list[_SpanRec],
                                    dict[str, list[_SpanRec]],
                                    bool,
                                ],
                            ],
                            ...,
                        ],
                    ) -> None:
                        checked_act = 0
                        for act_dict in act_dicts:
                            for _as, _ae, act_recs, act_reps, _al, has_fallback in act_dict.values():
                                before_b = len(act_peers_by_sym[ra.sym_idx])
                                for cand in act_reps:
                                    if _is_u_subview_or_dup(ra, cand):
                                        continue
                                    checked_act += 1
                                    _record_peer_pair(ra, cand, True)
                                    if (
                                        len(act_peers_by_sym[ra.sym_idx]) >= MAX_OVERLAP_PEERS
                                        or checked_act >= 32
                                    ):
                                        return
                                if (
                                    len(act_peers_by_sym[ra.sym_idx]) == before_b
                                    and len(act_recs) > len(act_reps)
                                    and (has_fallback or bool(ra.axis_refs))
                                ):
                                    for cand in act_recs:
                                        if _is_u_subview_or_dup(ra, cand):
                                            continue
                                        checked_act += 1
                                        _record_peer_pair(ra, cand, True)
                                        if (
                                            len(act_peers_by_sym[ra.sym_idx]) >= MAX_OVERLAP_PEERS
                                            or checked_act >= 32
                                        ):
                                            return

                    for ra in cur_other:
                        if stag_err.get(ra.pos, 0) <= 0:
                            continue
                        if len(act_peers_by_sym[ra.sym_idx]) >= MAX_OVERLAP_PEERS:
                            continue
                        _top_up_from_active(ra, (active_other_b, active_mro_b))

                    for ra in cur_mro:
                        has_e = stag_err.get(ra.pos, 0) > 0
                        has_w = stag_warn.get(ra.pos, 0) > 0
                        if not (has_e or has_w):
                            continue
                        if len(act_peers_by_sym[ra.sym_idx]) >= MAX_OVERLAP_PEERS:
                            continue
                        if has_e and has_w:
                            _top_up_from_active(ra, (active_other_b, active_mro_b))
                        elif has_e:
                            _top_up_from_active(ra, (active_other_b,))
                        else:
                            _top_up_from_active(ra, (active_mro_b,))

                    # 5) Register current bucket as active.
                    heapq.heappush(expire_b, (b_end, b_idx))
                    if cur_other:
                        active_other_b[b_idx] = (
                            b_start,
                            b_end,
                            cur_other,
                            cur_other_reps,
                            cur_other_by_link,
                            cur_other_full_fallback,
                        )
                        for ra in cur_other:
                            if (
                                stag_err.get(ra.pos, 0) > 0
                                and len(act_peers_by_sym[ra.sym_idx]) < MAX_OVERLAP_PEERS
                            ):
                                active_needs_from_any[ra.pos] = ra
                    if cur_mro:
                        active_mro_b[b_idx] = (
                            b_start,
                            b_end,
                            cur_mro,
                            cur_mro_reps,
                            cur_mro_by_link,
                            cur_mro_full_fallback,
                        )
                        for ra in cur_mro:
                            if len(act_peers_by_sym[ra.sym_idx]) >= MAX_OVERLAP_PEERS:
                                continue
                            if stag_err.get(ra.pos, 0) > 0:
                                active_needs_from_other[ra.pos] = ra
                            if stag_warn.get(ra.pos, 0) > 0:
                                active_needs_from_mro[ra.pos] = ra

        # ===================================================================
        # CASE B2: Staggered M x M (all m have length <= 8 -> 8-byte neighbor lookup)
        # ===================================================================
        if m_recs:
            m_equiv_map: dict[
                tuple[int, int, tuple[tuple[int, int], ...], bool, bool], list[_SpanRec]
            ] = defaultdict(list)
            for r in m_recs:
                assert r.bits_key is not None
                m_equiv_map[
                    (r.start, r.end, r.bits_key, r.writable, r.is_meas_ro)
                ].append(r)

            m_by_start: dict[
                int,
                list[
                    tuple[
                        int,
                        int,
                        dict[int, int],
                        bool,
                        bool,
                        list[_SpanRec],
                        Counter[str],
                        list[_SpanRec],
                    ]
                ],
            ] = defaultdict(list)
            for (ms, me, _bk, mrw, mmro), eq_recs in sorted(m_equiv_map.items()):
                bb = eq_recs[0].byte_bits
                assert bb is not None
                m_by_start[ms].append(
                    (
                        ms,
                        me,
                        bb,
                        mrw,
                        mmro,
                        eq_recs,
                        Counter(r.name for r in eq_recs if r.name),
                        _distinct_name_reps(eq_recs),
                    )
                )

            mm_checks = 0
            mm_hit_cap = False
            for s1 in sorted(m_by_start.keys()):
                if mm_hit_cap:
                    break
                list1 = m_by_start[s1]
                for s2 in range(s1, s1 + 8):
                    if mm_hit_cap:
                        break
                    list2 = m_by_start.get(s2)
                    if not list2:
                        continue
                    for idx1, c1 in enumerate(list1):
                        if mm_hit_cap:
                            break
                        ms1, me1, bb1, rw1, _mro1, recs1, nc1, reps1 = c1
                        start_j = idx1 + 1 if s2 == s1 else 0
                        for idx2 in range(start_j, len(list2)):
                            ms2, me2, bb2, rw2, _mro2, recs2, nc2, reps2 = list2[idx2]
                            if ms1 == ms2 and me1 == me2:
                                continue  # exact span already handled in Case A
                            if ms2 >= me1 or ms1 >= me2:
                                continue
                            mm_checks += 1
                            if mm_checks >= _MAX_PATHOLOGICAL_BITMASK_CHECKS:
                                mm_hit_cap = True
                                break
                            if not any(
                                (bb1[a] & bb2[a]) != 0 for a in bb1 if a in bb2
                            ):
                                continue
                            is_warn = rw1 and rw2
                            k1 = len(recs1)
                            k2 = len(recs2)
                            for r in recs1:
                                deg = k2 - (nc2.get(r.name, 0) if r.name else 0)
                                if deg > 0:
                                    if is_warn:
                                        sym_warn_cnt[r.sym_idx] += deg
                                        code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg
                                        sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                                    else:
                                        sym_info_cnt[r.sym_idx] += deg
                                        code_deg["ADDR_BITFIELD_VIEW"] += deg
                                        sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                                    _fill_peers_from_pool(r, reps2, is_warn)
                            for r in recs2:
                                deg = k1 - (nc1.get(r.name, 0) if r.name else 0)
                                if deg > 0:
                                    if is_warn:
                                        sym_warn_cnt[r.sym_idx] += deg
                                        code_deg["ADDR_OVERLAP_BITFIELD_RW"] += deg
                                        sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                                    else:
                                        sym_info_cnt[r.sym_idx] += deg
                                        code_deg["ADDR_BITFIELD_VIEW"] += deg
                                        sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                                    _fill_peers_from_pool(r, reps1, is_warn)
                            buf = warn_findings if is_warn else info_findings
                            if len(buf) < MAX_OVERLAP_FINDINGS:
                                for r1 in recs1:
                                    if len(buf) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    for r2 in recs2:
                                        if len(buf) >= MAX_OVERLAP_FINDINGS:
                                            break
                                        if r1.name and r1.name == r2.name:
                                            continue
                                        _emit_finding(r1, r2)

            # ===============================================================
            # CASE B3: Staggered U strictly encloses M (O((|U|+|M|) log N))
            # ===============================================================
            if u_recs:
                u_enc_cnt, m_enc_cnt = _count_u_encloses_m(u_recs, m_recs)

                # Same-name adjustment for U strictly encloses M.
                u_nm_map: dict[str, list[_SpanRec]] = defaultdict(list)
                for r in u_recs:
                    if r.name:
                        u_nm_map[r.name].append(r)
                m_nm_map: dict[str, list[_SpanRec]] = defaultdict(list)
                for r in m_recs:
                    if r.name:
                        m_nm_map[r.name].append(r)
                for nm, m_ng in m_nm_map.items():
                    u_ng = u_nm_map.get(nm)
                    if not u_ng:
                        continue
                    sn_u, sn_m = _count_u_encloses_m(u_ng, m_ng)
                    for pos_k, (rw_c, ro_c) in sn_u.items():
                        cur_rw, cur_ro = u_enc_cnt.get(pos_k, (0, 0))
                        u_enc_cnt[pos_k] = (max(0, cur_rw - rw_c), max(0, cur_ro - ro_c))
                    for pos_k, (rw_c, ro_c) in sn_m.items():
                        cur_rw, cur_ro = m_enc_cnt.get(pos_k, (0, 0))
                        m_enc_cnt[pos_k] = (max(0, cur_rw - rw_c), max(0, cur_ro - ro_c))

                has_u_enc_m = False
                for r in u_recs:
                    rw_c, ro_c = u_enc_cnt.get(r.pos, (0, 0))
                    if rw_c == 0 and ro_c == 0:
                        continue
                    has_u_enc_m = True
                    if r.writable:
                        if rw_c > 0:
                            sym_warn_cnt[r.sym_idx] += rw_c
                            code_deg["ADDR_OVERLAP_BITFIELD_RW"] += rw_c
                            sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                        if ro_c > 0:
                            sym_info_cnt[r.sym_idx] += ro_c
                            code_deg["ADDR_BITFIELD_VIEW"] += ro_c
                            sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                    else:
                        tot_i = rw_c + ro_c
                        sym_info_cnt[r.sym_idx] += tot_i
                        code_deg["ADDR_BITFIELD_VIEW"] += tot_i
                        sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")

                for r in m_recs:
                    rw_c, ro_c = m_enc_cnt.get(r.pos, (0, 0))
                    if rw_c == 0 and ro_c == 0:
                        continue
                    has_u_enc_m = True
                    if r.writable:
                        if rw_c > 0:
                            sym_warn_cnt[r.sym_idx] += rw_c
                            code_deg["ADDR_OVERLAP_BITFIELD_RW"] += rw_c
                            sym_codes[r.sym_idx].add("ADDR_OVERLAP_BITFIELD_RW")
                        if ro_c > 0:
                            sym_info_cnt[r.sym_idx] += ro_c
                            code_deg["ADDR_BITFIELD_VIEW"] += ro_c
                            sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")
                    else:
                        tot_i = rw_c + ro_c
                        sym_info_cnt[r.sym_idx] += tot_i
                        code_deg["ADDR_BITFIELD_VIEW"] += tot_i
                        sym_info_codes[r.sym_idx].add("ADDR_BITFIELD_VIEW")

                # Bounded sweep-line witnesses (findings + peers) for U strictly encloses M.
                if has_u_enc_m:
                    u_bmap: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
                    for r in u_recs:
                        if u_enc_cnt.get(r.pos, (0, 0)) != (0, 0):
                            u_bmap[(r.start, r.end)].append(r)
                    m_bmap: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
                    for r in m_recs:
                        if m_enc_cnt.get(r.pos, (0, 0)) != (0, 0):
                            m_bmap[(r.start, r.end)].append(r)

                    # Sweep in (start ASC, end DESC), M before U on exact-span tie.
                    ev_list: list[tuple[int, int, int, tuple[int, int]]] = []
                    for k in m_bmap:
                        ev_list.append((k[0], -k[1], 0, k))
                    for k in u_bmap:
                        ev_list.append((k[0], -k[1], 1, k))
                    ev_list.sort()

                    # Active enclosing U buckets keyed by bucket id, expired via min-heap on end.
                    act_u_exp: list[tuple[int, int]] = []
                    act_u_rw: dict[int, tuple[int, int, list[_SpanRec], list[_SpanRec]]] = {}
                    act_u_ro: dict[int, tuple[int, int, list[_SpanRec], list[_SpanRec]]] = {}
                    u_need_w: dict[int, tuple[int, int, _SpanRec]] = {}
                    u_need_i: dict[int, tuple[int, int, _SpanRec]] = {}
                    u_bid = 0

                    for s_val, _neg_e, kind, key in ev_list:
                        while act_u_exp and act_u_exp[0][0] <= s_val:
                            _, exp_id = heapq.heappop(act_u_exp)
                            old_rw = act_u_rw.pop(exp_id, None)
                            if old_rw is not None:
                                for rr in old_rw[2]:
                                    u_need_w.pop(rr.pos, None)
                                    u_need_i.pop(rr.pos, None)
                            old_ro = act_u_ro.pop(exp_id, None)
                            if old_ro is not None:
                                for rr in old_ro[2]:
                                    u_need_i.pop(rr.pos, None)

                        if kind == 1:
                            ub_s, ub_e = key
                            ub_recs = u_bmap[key]
                            rw_list = [r for r in ub_recs if r.writable]
                            ro_list = [r for r in ub_recs if not r.writable]
                            u_bid += 1
                            heapq.heappush(act_u_exp, (ub_e, u_bid))
                            if rw_list:
                                act_u_rw[u_bid] = (
                                    ub_s,
                                    ub_e,
                                    rw_list,
                                    _distinct_name_reps(rw_list),
                                )
                                for rr in rw_list:
                                    rw_c, ro_c = u_enc_cnt.get(rr.pos, (0, 0))
                                    if rw_c > 0 and len(act_peers_by_sym[rr.sym_idx]) < MAX_OVERLAP_PEERS:
                                        u_need_w[rr.pos] = (ub_s, ub_e, rr)
                                    if ro_c > 0 and len(info_peers_by_sym[rr.sym_idx]) < MAX_OVERLAP_PEERS:
                                        u_need_i[rr.pos] = (ub_s, ub_e, rr)
                            if ro_list:
                                act_u_ro[u_bid] = (
                                    ub_s,
                                    ub_e,
                                    ro_list,
                                    _distinct_name_reps(ro_list),
                                )
                                for rr in ro_list:
                                    if len(info_peers_by_sym[rr.sym_idx]) < MAX_OVERLAP_PEERS:
                                        u_need_i[rr.pos] = (ub_s, ub_e, rr)
                        else:
                            mb_s, mb_e = key
                            mb_recs = m_bmap[key]
                            m_rw_l = [r for r in mb_recs if r.writable]
                            m_ro_l = [r for r in mb_recs if not r.writable]
                            m_rw_r = _distinct_name_reps(m_rw_l)
                            m_ro_r = _distinct_name_reps(m_ro_l)

                            # Emit bounded WARNING findings (act_u_rw enclosing m_rw_l).
                            if m_rw_l and len(warn_findings) < MAX_OVERLAP_FINDINGS:
                                for ub_s, ub_e, ur_list, _ in act_u_rw.values():
                                    if ub_e < mb_e or (ub_s == mb_s and ub_e == mb_e):
                                        continue
                                    if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                        break
                                    for ru in ur_list:
                                        if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                            break
                                        for rm in m_rw_l:
                                            if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                                break
                                            if ru.name and ru.name == rm.name:
                                                continue
                                            _emit_finding(ru, rm)

                            # Emit bounded INFO findings.
                            if len(info_findings) < MAX_OVERLAP_FINDINGS:
                                for act_dict, m_sub in (
                                    (act_u_rw, m_ro_l),
                                    (act_u_ro, mb_recs),
                                ):
                                    if not m_sub or len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                        continue
                                    for ub_s, ub_e, ur_list, _ in act_dict.values():
                                        if ub_e < mb_e or (ub_s == mb_s and ub_e == mb_e):
                                            continue
                                        if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                            break
                                        for ru in ur_list:
                                            if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                                break
                                            for rm in m_sub:
                                                if len(info_findings) >= MAX_OVERLAP_FINDINGS:
                                                    break
                                                if ru.name and ru.name == rm.name:
                                                    continue
                                                _emit_finding(ru, rm)

                            # Feed M reps to active U symbols needing peers.
                            if m_rw_r:
                                done_uw: list[int] = []
                                for pk_u, (ub_s, ub_e, ur) in u_need_w.items():
                                    if ub_e < mb_e or (ub_s == mb_s and ub_e == mb_e):
                                        continue
                                    _fill_peers_from_pool(ur, m_rw_r, True)
                                    if len(act_peers_by_sym[ur.sym_idx]) >= MAX_OVERLAP_PEERS:
                                        done_uw.append(pk_u)
                                for pk_u in done_uw:
                                    u_need_w.pop(pk_u, None)

                            done_ui: list[int] = []
                            for pk_u, (ub_s, ub_e, ur) in u_need_i.items():
                                if ub_e < mb_e or (ub_s == mb_s and ub_e == mb_e):
                                    continue
                                pool = m_ro_r if ur.writable else [*m_rw_r, *m_ro_r]
                                if pool:
                                    _fill_peers_from_pool(ur, pool, False)
                                    if len(info_peers_by_sym[ur.sym_idx]) >= MAX_OVERLAP_PEERS:
                                        done_ui.append(pk_u)
                            for pk_u in done_ui:
                                u_need_i.pop(pk_u, None)

                            # Top up M symbols' peers from active enclosing U buckets.
                            for rm in m_rw_l:
                                if len(act_peers_by_sym[rm.sym_idx]) < MAX_OVERLAP_PEERS:
                                    for ub_s, ub_e, _, u_reps in act_u_rw.values():
                                        if ub_e < mb_e or (ub_s == mb_s and ub_e == mb_e):
                                            continue
                                        _fill_peers_from_pool(rm, u_reps, True)
                                        if len(act_peers_by_sym[rm.sym_idx]) >= MAX_OVERLAP_PEERS:
                                            break
                                if len(info_peers_by_sym[rm.sym_idx]) < MAX_OVERLAP_PEERS:
                                    for ub_s, ub_e, _, u_reps in act_u_ro.values():
                                        if ub_e < mb_e or (ub_s == mb_s and ub_e == mb_e):
                                            continue
                                        _fill_peers_from_pool(rm, u_reps, False)
                                        if len(info_peers_by_sym[rm.sym_idx]) >= MAX_OVERLAP_PEERS:
                                            break
                            for rm in m_ro_l:
                                if len(info_peers_by_sym[rm.sym_idx]) >= MAX_OVERLAP_PEERS:
                                    continue
                                for act_dict in (act_u_rw, act_u_ro):
                                    for ub_s, ub_e, _, u_reps in act_dict.values():
                                        if ub_e < mb_e or (ub_s == mb_s and ub_e == mb_e):
                                            continue
                                        _fill_peers_from_pool(rm, u_reps, False)
                                        if len(info_peers_by_sym[rm.sym_idx]) >= MAX_OVERLAP_PEERS:
                                            break
                                    if len(info_peers_by_sym[rm.sym_idx]) >= MAX_OVERLAP_PEERS:
                                        break

                # ===========================================================
                # CASE B4: Staggered M x U where U does NOT enclose M
                # Because every M has len <= 8, m.start MUST be in
                # [u.start - 7, u.start] U [u.end - 7, u.end - 1].
                # ===========================================================
                u_span_buckets: dict[tuple[int, int], list[_SpanRec]] = defaultdict(list)
                for r in u_recs:
                    u_span_buckets[(r.start, r.end)].append(r)

                mu_checks = 0
                mu_hit_cap = False
                for (us, ue), ub_recs in sorted(u_span_buckets.items()):
                    if mu_hit_cap:
                        break
                    candidate_m_starts: set[int] = set(range(us - 7, us + 1))
                    candidate_m_starts.update(range(ue - 7, ue))

                    ub_mro = [r for r in ub_recs if r.is_meas_ro]
                    ub_other = [r for r in ub_recs if not r.is_meas_ro]
                    ub_mro_nc = Counter(r.name for r in ub_mro if r.name)
                    ub_other_nc = Counter(r.name for r in ub_other if r.name)
                    ub_mro_reps = _distinct_name_reps(ub_mro)
                    ub_other_reps = _distinct_name_reps(ub_other)

                    for cand_ms in sorted(candidate_m_starts):
                        if mu_hit_cap:
                            break
                        m_list = m_by_start.get(cand_ms)
                        if not m_list:
                            continue
                        for ms, me, m_bb, _mrw, mmro, m_eq_recs, m_nc, m_reps in m_list:
                            # Skip non-overlapping, exact-span (Case A), or U-encloses-M (Case B3).
                            if ms >= ue or us >= me:
                                continue
                            if us <= ms and me <= ue:
                                continue
                            mu_checks += 1
                            if mu_checks >= _MAX_PATHOLOGICAL_BITMASK_CHECKS:
                                mu_hit_cap = True
                                break
                            # Disjoint bits against unmasked [us, ue) -> CLEAN!
                            if not any(us <= b_addr < ue for b_addr in m_bb):
                                continue

                            # Non-enclosed masked+unmasked sharing bits falls through to Step 4:
                            # If M strictly encloses U (ms <= us and ue <= me), check sparse subview;
                            # else both RO meas -> WARNING ADDR_OVERLAP_PARTIAL_MEAS;
                            # else -> ERROR ADDR_OVERLAP_PARTIAL.
                            m_encloses_u = ms <= us and ue <= me
                            if m_encloses_u:
                                # Check exact pairs for subviews when M encloses U (tiny len <= 8!).
                                m_has_subview_meta = any(
                                    r.axis_refs or r.link for r in m_eq_recs
                                )
                                u_has_link = any(r.link for r in ub_recs)
                            else:
                                m_has_subview_meta = False
                                u_has_link = False

                            if m_has_subview_meta and (u_has_link or any(r.axis_refs for r in m_eq_recs)):
                                # Exact sparse subview handling via _classify_overlap_pair.
                                subview_m_u: set[tuple[int, int]] = set()
                                ub_by_nm: dict[str, list[_SpanRec]] = defaultdict(list)
                                for ru in ub_recs:
                                    if ru.name:
                                        ub_by_nm[ru.name].append(ru)
                                for rm in m_eq_recs:
                                    for ref_nm in rm.axis_refs:
                                        for ru in ub_by_nm.get(ref_nm, ()):
                                            if rm.name and rm.name == ru.name:
                                                continue
                                            subview_m_u.add((rm.pos, ru.pos))
                                    if rm.link:
                                        for ru in ub_recs:
                                            if rm.name and rm.name == ru.name:
                                                continue
                                            if _is_struct_subview_link(rm.link, ru.link):
                                                subview_m_u.add((rm.pos, ru.pos))
                                sv_m_cnt: Counter[int] = Counter()
                                sv_u_cnt: Counter[int] = Counter()
                                sv_m_mro_cnt: Counter[int] = Counter()
                                sv_u_mro_cnt: Counter[int] = Counter()
                                for rm_p, ru_p in subview_m_u:
                                    sv_m_cnt[rm_p] += 1
                                    sv_u_cnt[ru_p] += 1
                                # Emit findings & peers for subviews
                                m_by_p = {r.pos: r for r in m_eq_recs}
                                u_by_p = {r.pos: r for r in ub_recs}
                                for rm_p, ru_p in subview_m_u:
                                    rm_obj = m_by_p[rm_p]
                                    ru_obj = u_by_p[ru_p]
                                    if ru_obj.is_meas_ro:
                                        sv_m_mro_cnt[rm_p] += 1
                                    if rm_obj.is_meas_ro:
                                        sv_u_mro_cnt[ru_p] += 1
                                    sym_info_cnt[rm_obj.sym_idx] += 1
                                    sym_info_cnt[ru_obj.sym_idx] += 1
                                    code_deg["ADDR_SUBVIEW"] += 2
                                    sym_info_codes[rm_obj.sym_idx].add("ADDR_SUBVIEW")
                                    sym_info_codes[ru_obj.sym_idx].add("ADDR_SUBVIEW")
                                    _record_peer_pair(rm_obj, ru_obj, False)
                                    if len(info_findings) < MAX_OVERLAP_FINDINGS:
                                        _emit_finding(rm_obj, ru_obj)
                            else:
                                subview_m_u = set()
                                sv_m_cnt = Counter()
                                sv_u_cnt = Counter()
                                sv_m_mro_cnt = Counter()
                                sv_u_mro_cnt = Counter()

                            k_m = len(m_eq_recs)

                            def _fill_b4_act_peers(
                                src: _SpanRec,
                                reps_pool: list[_SpanRec],
                                full_pool: list[_SpanRec],
                                *,
                                src_is_m: bool,
                                has_subview: bool,
                            ) -> None:
                                target = act_peers_by_sym[src.sym_idx]
                                if len(target) >= MAX_OVERLAP_PEERS:
                                    return
                                if not subview_m_u:
                                    _fill_peers_from_pool(src, reps_pool, True)
                                    return
                                pools = (
                                    (reps_pool, full_pool)
                                    if (has_subview and len(full_pool) > len(reps_pool))
                                    else (reps_pool,)
                                )
                                for pool in pools:
                                    for cand in pool:
                                        if cand.pos == src.pos:
                                            continue
                                        if src.name and src.name == cand.name:
                                            continue
                                        if not cand.name or cand.name in target:
                                            continue
                                        sv_key = (
                                            (src.pos, cand.pos)
                                            if src_is_m
                                            else (cand.pos, src.pos)
                                        )
                                        if sv_key in subview_m_u:
                                            continue
                                        target.add(cand.name)
                                        if len(target) >= MAX_OVERLAP_PEERS:
                                            return

                            # Remaining non-subview pairs:
                            # (m_eq_recs [mmro], ub_mro) -> WARNING ADDR_OVERLAP_PARTIAL_MEAS
                            # All other non-subview -> ERROR ADDR_OVERLAP_PARTIAL
                            if mmro:
                                if ub_mro:
                                    for rm in m_eq_recs:
                                        sv_m_mro = sv_m_mro_cnt.get(rm.pos, 0)
                                        deg = (
                                            len(ub_mro)
                                            - (ub_mro_nc.get(rm.name, 0) if rm.name else 0)
                                            - sv_m_mro
                                        )
                                        if deg > 0:
                                            sym_warn_cnt[rm.sym_idx] += deg
                                            code_deg["ADDR_OVERLAP_PARTIAL_MEAS"] += deg
                                            sym_codes[rm.sym_idx].add("ADDR_OVERLAP_PARTIAL_MEAS")
                                            _fill_b4_act_peers(
                                                rm,
                                                ub_mro_reps,
                                                ub_mro,
                                                src_is_m=True,
                                                has_subview=sv_m_mro > 0,
                                            )
                                    for ru in ub_mro:
                                        sv_u_mro = sv_u_mro_cnt.get(ru.pos, 0)
                                        deg = (
                                            k_m
                                            - (m_nc.get(ru.name, 0) if ru.name else 0)
                                            - sv_u_mro
                                        )
                                        if deg > 0:
                                            sym_warn_cnt[ru.sym_idx] += deg
                                            code_deg["ADDR_OVERLAP_PARTIAL_MEAS"] += deg
                                            sym_codes[ru.sym_idx].add("ADDR_OVERLAP_PARTIAL_MEAS")
                                            _fill_b4_act_peers(
                                                ru,
                                                m_reps,
                                                m_eq_recs,
                                                src_is_m=False,
                                                has_subview=sv_u_mro > 0,
                                            )
                                    if len(warn_findings) < MAX_OVERLAP_FINDINGS:
                                        for rm in m_eq_recs:
                                            if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                                break
                                            for ru in ub_mro:
                                                if len(warn_findings) >= MAX_OVERLAP_FINDINGS:
                                                    break
                                                if (rm.name and rm.name == ru.name) or (rm.pos, ru.pos) in subview_m_u:
                                                    continue
                                                _emit_finding(rm, ru)
                                if ub_other:
                                    for rm in m_eq_recs:
                                        sv_other = sv_m_cnt.get(rm.pos, 0) - sv_m_mro_cnt.get(rm.pos, 0)
                                        deg = (
                                            len(ub_other)
                                            - (ub_other_nc.get(rm.name, 0) if rm.name else 0)
                                            - sv_other
                                        )
                                        if deg > 0:
                                            sym_err_cnt[rm.sym_idx] += deg
                                            code_deg["ADDR_OVERLAP_PARTIAL"] += deg
                                            sym_codes[rm.sym_idx].add("ADDR_OVERLAP_PARTIAL")
                                            _fill_b4_act_peers(
                                                rm,
                                                ub_other_reps,
                                                ub_other,
                                                src_is_m=True,
                                                has_subview=sv_other > 0,
                                            )
                                    for ru in ub_other:
                                        sv_u = sv_u_cnt.get(ru.pos, 0)
                                        deg = (
                                            k_m
                                            - (m_nc.get(ru.name, 0) if ru.name else 0)
                                            - sv_u
                                        )
                                        if deg > 0:
                                            sym_err_cnt[ru.sym_idx] += deg
                                            code_deg["ADDR_OVERLAP_PARTIAL"] += deg
                                            sym_codes[ru.sym_idx].add("ADDR_OVERLAP_PARTIAL")
                                            _fill_b4_act_peers(
                                                ru,
                                                m_reps,
                                                m_eq_recs,
                                                src_is_m=False,
                                                has_subview=sv_u > 0,
                                            )
                                    if len(err_findings) < MAX_OVERLAP_FINDINGS or (
                                        detail_out is not None
                                        and len(err_extra_edges) < MAX_ERROR_CLUSTER_WITNESSES
                                    ):
                                        for rm in m_eq_recs:
                                            if len(err_findings) >= MAX_OVERLAP_FINDINGS and (
                                                detail_out is None
                                                or len(err_extra_edges) >= MAX_ERROR_CLUSTER_WITNESSES
                                            ):
                                                break
                                            for ru in ub_other:
                                                if len(err_findings) >= MAX_OVERLAP_FINDINGS and (
                                                    detail_out is None
                                                    or len(err_extra_edges) >= MAX_ERROR_CLUSTER_WITNESSES
                                                ):
                                                    break
                                                if (rm.name and rm.name == ru.name) or (rm.pos, ru.pos) in subview_m_u:
                                                    continue
                                                if len(err_findings) < MAX_OVERLAP_FINDINGS:
                                                    _emit_finding(rm, ru)
                                                elif detail_out is not None and len(err_extra_edges) < MAX_ERROR_CLUSTER_WITNESSES:
                                                    err_extra_edges.append((rm.sym_idx, ru.sym_idx))
                            else:
                                # M is non-MRO -> ALL non-subview pairs with ub_recs are ERROR!
                                ub_all_nc = ub_mro_nc + ub_other_nc
                                ub_all_reps = _distinct_name_reps(ub_recs)
                                for rm in m_eq_recs:
                                    sv_m = sv_m_cnt.get(rm.pos, 0)
                                    deg = (
                                        len(ub_recs)
                                        - (ub_all_nc.get(rm.name, 0) if rm.name else 0)
                                        - sv_m
                                    )
                                    if deg > 0:
                                        sym_err_cnt[rm.sym_idx] += deg
                                        code_deg["ADDR_OVERLAP_PARTIAL"] += deg
                                        sym_codes[rm.sym_idx].add("ADDR_OVERLAP_PARTIAL")
                                        _fill_b4_act_peers(
                                            rm,
                                            ub_all_reps,
                                            ub_recs,
                                            src_is_m=True,
                                            has_subview=sv_m > 0,
                                        )
                                for ru in ub_recs:
                                    sv_u = sv_u_cnt.get(ru.pos, 0)
                                    deg = (
                                        k_m
                                        - (m_nc.get(ru.name, 0) if ru.name else 0)
                                        - sv_u
                                    )
                                    if deg > 0:
                                        sym_err_cnt[ru.sym_idx] += deg
                                        code_deg["ADDR_OVERLAP_PARTIAL"] += deg
                                        sym_codes[ru.sym_idx].add("ADDR_OVERLAP_PARTIAL")
                                        _fill_b4_act_peers(
                                            ru,
                                            m_reps,
                                            m_eq_recs,
                                            src_is_m=False,
                                            has_subview=sv_u > 0,
                                        )
                                if len(err_findings) < MAX_OVERLAP_FINDINGS or (
                                    detail_out is not None
                                    and len(err_extra_edges) < MAX_ERROR_CLUSTER_WITNESSES
                                ):
                                    for rm in m_eq_recs:
                                        if len(err_findings) >= MAX_OVERLAP_FINDINGS and (
                                            detail_out is None
                                            or len(err_extra_edges) >= MAX_ERROR_CLUSTER_WITNESSES
                                        ):
                                            break
                                        for ru in ub_recs:
                                            if len(err_findings) >= MAX_OVERLAP_FINDINGS and (
                                                detail_out is None
                                                or len(err_extra_edges) >= MAX_ERROR_CLUSTER_WITNESSES
                                            ):
                                                break
                                            if (rm.name and rm.name == ru.name) or (rm.pos, ru.pos) in subview_m_u:
                                                continue
                                            if len(err_findings) < MAX_OVERLAP_FINDINGS:
                                                _emit_finding(rm, ru)
                                            elif detail_out is not None and len(err_extra_edges) < MAX_ERROR_CLUSTER_WITNESSES:
                                                err_extra_edges.append((rm.sym_idx, ru.sym_idx))

    # Aggregate final per-symbol counts, severities, priority-ordered peers, and exact totals.
    overlap_counts: dict[int, int] = {}
    overlap_severity: dict[int, str] = {}
    total_err_deg = 0
    total_warn_deg = 0
    total_info_deg = 0

    all_sym_idxs = set(sym_err_cnt) | set(sym_warn_cnt) | set(sym_info_cnt)
    for s_idx in all_sym_idxs:
        ec = sym_err_cnt.get(s_idx, 0)
        wc = sym_warn_cnt.get(s_idx, 0)
        ic = sym_info_cnt.get(s_idx, 0)
        act_c = ec + wc
        if act_c > 0:
            overlap_counts[s_idx] = act_c
            total_err_deg += ec
            total_warn_deg += wc
        if ic > 0:
            total_info_deg += ic
        if ec > 0:
            overlap_severity[s_idx] = "ERROR"
        elif wc > 0:
            overlap_severity[s_idx] = "WARNING"
        elif ic > 0:
            overlap_severity[s_idx] = "INFO"

    total_error_overlap_pairs = total_err_deg // 2
    total_warning_overlap_pairs = total_warn_deg // 2
    total_overlap_pairs = (total_err_deg + total_warn_deg) // 2
    total_alias_pairs = total_info_deg // 2
    actionable_overlap_symbols = sum(
        1 for sev in overlap_severity.values() if sev in ("ERROR", "WARNING")
    )
    alias_overlap_symbols = sum(
        1 for sev in overlap_severity.values() if sev == "INFO"
    )

    overlap_peers_sorted: dict[int, tuple[str, ...]] = {}
    all_peer_idxs = set(act_peers_by_sym) | set(info_peers_by_sym)
    for s_idx in all_peer_idxs:
        act_sorted = sorted(act_peers_by_sym.get(s_idx, ()))
        if len(act_sorted) >= MAX_OVERLAP_PEERS:
            overlap_peers_sorted[s_idx] = tuple(act_sorted[:MAX_OVERLAP_PEERS])
        else:
            act_set = set(act_sorted)
            rem = MAX_OVERLAP_PEERS - len(act_sorted)
            info_sorted = sorted(
                p for p in info_peers_by_sym.get(s_idx, ()) if p not in act_set
            )[:rem]
            combined = tuple((*act_sorted, *info_sorted))
            if combined:
                overlap_peers_sorted[s_idx] = combined

    # Merge findings prioritizing ERROR -> WARNING -> INFO up to MAX_OVERLAP_FINDINGS.
    merged_findings: list[AuditFinding] = []
    for bucket_f in (err_findings, warn_findings, info_findings):
        rem = MAX_OVERLAP_FINDINGS - len(merged_findings)
        if rem <= 0:
            break
        merged_findings.extend(bucket_f[:rem])

    total_all_pairs = total_overlap_pairs + total_alias_pairs
    if total_all_pairs > MAX_OVERLAP_FINDINGS:
        omitted = total_all_pairs - len(merged_findings)
        merged_findings.append(
            AuditFinding(
                severity="INFO",
                code="FINDINGS_TRUNCATED",
                symbol="",
                address=None,
                line=None,
                message=sanitize_text(
                    f"Overlap findings truncated at {len(merged_findings)} of "
                    f"{total_all_pairs} pairs ({total_overlap_pairs} actionable, "
                    f"{total_alias_pairs} informational; {omitted} omitted)."
                ),
            )
        )

    stats: dict[str, int] = {
        "total_overlap_pairs": total_overlap_pairs,
        "total_error_overlap_pairs": total_error_overlap_pairs,
        "total_warning_overlap_pairs": total_warning_overlap_pairs,
        "total_alias_pairs": total_alias_pairs,
        "actionable_overlap_symbols": actionable_overlap_symbols,
        "alias_overlap_symbols": alias_overlap_symbols,
    }
    if detail_out is not None:
        detail_out.update(
            {
                "code_pairs": {
                    code: deg // 2 for code, deg in code_deg.items() if deg > 0
                },
                "witnesses": witnesses,
                "err_extra_edges": err_extra_edges,
                "sym_err_cnt": dict(sym_err_cnt),
                "sym_warn_cnt": dict(sym_warn_cnt),
                "sym_info_cnt": dict(sym_info_cnt),
                "sym_codes": {k: set(v) for k, v in sym_codes.items()},
                "sym_info_codes": {k: set(v) for k, v in sym_info_codes.items()},
                "act_peers_by_sym": {k: set(v) for k, v in act_peers_by_sym.items()},
                "info_peers_by_sym": {k: set(v) for k, v in info_peers_by_sym.items()},
            }
        )
    return (
        overlap_counts,
        overlap_severity,
        overlap_peers_sorted,
        merged_findings,
        stats,
        sym_codes,
    )


def _detect_overlaps(
    spans: list[dict[str, Any]],
) -> tuple[
    dict[int, int],
    dict[int, str],
    dict[int, tuple[str, ...]],
    list[AuditFinding],
    dict[str, int],
]:
    """Detect and classify scoped address overlaps with exact uncapped counts."""
    counts, severity, peers, findings, stats, _codes = _detect_overlaps_impl(spans)
    return counts, severity, peers, findings, stats


# ---------------------------------------------------------------------------
# Node 4: audit_a2l_data
# ---------------------------------------------------------------------------


def audit_a2l_data(
    raw_symbols: list[dict[str, Any]],
    seg_defs: list[dict[str, Any]],
    groups: list[HierarchyNode],
    functions: list[HierarchyNode],
    sym_groups: dict[str, list[str]],
    sym_funcs: dict[str, list[str]],
    compu_methods_raw: dict[str, dict[str, Any]],
    record_layouts_raw: dict[str, dict[str, Any]],
    parse_errors: list[tuple[int | None, str]],
    *,
    compu_tabs_raw: dict[str, dict[str, Any]] | None = None,
    scoped_compu: dict[tuple[int, str], dict[str, Any]] | None = None,
    scoped_tabs: dict[tuple[int, str], dict[str, Any]] | None = None,
    scoped_layouts: dict[tuple[int, str], dict[str, Any]] | None = None,
    scoped_sym_groups: dict[tuple[int, str], list[str]] | None = None,
    scoped_sym_funcs: dict[tuple[int, str], list[str]] | None = None,
    modules_meta: list[dict[str, Any]] | None = None,
    protocol: ProtocolReport | None = None,
    includes: list[tuple[int, str]] | None = None,
    parser_diagnostics: list[ParserDiagnostic] | None = None,
    parse_error_total: int | None = None,
    audit_stats: dict[str, int] | None = None,
    summary_out: dict[str, Any] | None = None,
) -> tuple[
    list[MemorySegmentReport],
    list[dict[str, Any]],
    list[SymbolReport],
    list[CompuMethodReport],
    list[RecordLayoutReport],
    list[AuditFinding],
]:
    """Audit extracted A2L symbols, segments, hierarchies, conversions, layouts, and diagnostics."""
    findings: list[AuditFinding] = []
    num_syms = len(raw_symbols)

    # Per-module metadata: names, ECU_CALIBRATION_OFFSET, and MOD_COMMON alignments/S_REC_LAYOUT.
    mod_name_by_idx: dict[int, str] = {}
    mod_cal_offset: dict[int, int] = {}
    mod_alignments_by_idx: dict[int, dict[str, int]] = {}
    if modules_meta:
        for m_entry in modules_meta:
            m_idx = _get_mod_idx(m_entry)
            m_name = sanitize_text(m_entry.get("module_name", ""))
            if m_name and m_idx not in mod_name_by_idx:
                mod_name_by_idx[m_idx] = m_name
            raw_off = m_entry.get("ecu_calibration_offset", 0)
            if isinstance(raw_off, int) and not isinstance(raw_off, bool):
                mod_cal_offset[m_idx] = raw_off
            mc_raw = m_entry.get("mod_common")
            if isinstance(mc_raw, dict):
                parsed_al: dict[str, int] = {}
                for ak in _ALIGNMENT_DIRECTIVE_KEYS:
                    if ak in mc_raw:
                        aval = _parse_valid_alignment_int(mc_raw[ak])
                        if aval is not None:
                            parsed_al[ak] = aval
                if parsed_al:
                    mod_alignments_by_idx[m_idx] = parsed_al

    for item in (*seg_defs, *raw_symbols):
        m_idx = _get_mod_idx(item)
        m_name = sanitize_text(item.get("module_name", ""))
        if m_name and m_idx not in mod_name_by_idx:
            mod_name_by_idx[m_idx] = m_name

    # 1) Prepare sorted segments partitioned by (module_index, address_extension).
    ordered_segs = sorted(
        seg_defs,
        key=lambda s: (
            int(s["base"]),
            int(s.get("size", 0)),
            _get_mod_idx(s),
            _get_addr_ext(s),
            str(s.get("name", "")),
        ),
    )
    seg_count = len(ordered_segs)
    seg_bases: list[int] = []
    seg_sizes: list[int] = []
    seg_ends: list[int] = []
    seg_offsets: list[int | None] = []
    seg_names: list[str] = []
    seg_regions: list[str] = []
    seg_mod_idxs: list[int] = []
    seg_mod_names: list[str] = []
    seg_exts: list[int] = []
    seg_sources: list[str] = []
    seg_lines: list[int] = []

    segs_by_scope: dict[tuple[int, int], list[int]] = defaultdict(list)
    modules_with_segments: set[int] = set()

    for i, seg in enumerate(ordered_segs):
        base = int(seg["base"])
        size = int(seg["size"])
        end = int(seg.get("end", base + size))
        off_raw = seg.get("offset")
        offset = (
            None
            if (off_raw is None or isinstance(off_raw, bool))
            else int(off_raw)
        )
        m_idx = _get_mod_idx(seg)
        m_name = sanitize_text(seg.get("module_name", ""))
        ext = _get_addr_ext(seg)
        src = sanitize_text(seg.get("source", "MEMORY_SEGMENT")) or "MEMORY_SEGMENT"
        seg_kind = str(seg.get("kind", "")).strip().upper()

        seg_bases.append(base)
        seg_sizes.append(size)
        seg_ends.append(end)
        seg_offsets.append(offset)
        seg_names.append(sanitize_text(seg.get("name", "")))
        seg_regions.append(_SEG_KIND_TO_REGION.get(seg_kind, "unknown"))
        seg_mod_idxs.append(m_idx)
        seg_mod_names.append(m_name)
        seg_exts.append(ext)
        seg_sources.append(src)
        seg_lines.append(int(seg.get("line_start", 0)))

        segs_by_scope[(m_idx, ext)].append(i)
        modules_with_segments.add(m_idx)

    # Legacy compatibility: if a 9-arg caller mixes parser-extracted single-module
    # seg_defs (module_index >= 0) with legacy unscoped raw_symbols lacking any
    # "module_index" key, bind those legacy symbols to that sole segment module.
    legacy_sym_default_mod = (
        next(iter(modules_with_segments))
        if (
            modules_meta is None
            and scoped_compu is None
            and scoped_layouts is None
            and len(modules_with_segments) == 1
            and raw_symbols
            and all("module_index" not in s for s in raw_symbols)
        )
        else -1
    )
    legacy_hier_unscoped = (
        legacy_sym_default_mod != -1
        and all(n.module_index == -1 for n in (*groups, *functions))
    )

    def _sym_mod_idx(sym: dict[str, Any]) -> int:
        if "module_index" in sym:
            return _get_mod_idx(sym)
        return legacy_sym_default_mod

    def _node_mod_idx(node: HierarchyNode) -> int:
        if legacy_hier_unscoped and node.module_index == -1:
            return legacy_sym_default_mod
        return node.module_index

    # 2) Scoped SEGMENT_OVERLAP detection (exempt distinct non-None mirror offsets, capped at 200).
    seg_overlap_emitted = 0
    total_seg_overlap_pairs = 0
    scope_disjoint: dict[tuple[int, int], bool] = {}

    for scope_key, s_indices in sorted(segs_by_scope.items()):
        sc = len(s_indices)
        is_disjoint = all(
            seg_bases[s_indices[k]] < seg_ends[s_indices[k]] <= seg_bases[s_indices[k + 1]]
            for k in range(sc - 1)
        ) and (sc == 0 or seg_bases[s_indices[-1]] < seg_ends[s_indices[-1]])
        scope_disjoint[scope_key] = is_disjoint
        if is_disjoint or sc < 2:
            continue

        # Exclude zero/negative-length segments from SEGMENT_OVERLAP counting & emission.
        pos_indices = [i for i in s_indices if seg_bases[i] < seg_ends[i]]
        if len(pos_indices) < 2:
            continue

        # Exact non-mirror overlapping segment pairs in O(S log S).
        all_iv = [(seg_bases[i], seg_ends[i]) for i in pos_indices]
        total_ov = _count_overlapping_pairs(all_iv)
        non_none_iv: list[tuple[int, int]] = []
        by_off_iv: dict[int, list[tuple[int, int]]] = defaultdict(list)
        for i in pos_indices:
            off = seg_offsets[i]
            if off is not None:
                iv = (seg_bases[i], seg_ends[i])
                non_none_iv.append(iv)
                by_off_iv[off].append(iv)
        if len(by_off_iv) >= 2:
            exempt_ov = _count_overlapping_pairs(non_none_iv) - sum(
                _count_overlapping_pairs(g) for g in by_off_iv.values()
            )
            scope_ov = max(0, total_ov - exempt_ov)
        else:
            scope_ov = total_ov
        total_seg_overlap_pairs += scope_ov

        # Emit up to MAX_OVERLAP_FINDINGS WARNING SEGMENT_OVERLAP findings via
        # O(S log S) offset-partitioned sweep (zero skipped distinct-mirror checks).
        if scope_ov > 0 and seg_overlap_emitted < MAX_OVERLAP_FINDINGS:
            exp_heap: list[tuple[int, int]] = []
            active_none: dict[int, None] = {}
            active_by_off: dict[int, dict[int, None]] = {}

            def _emit_seg_ov(cur_i_arg: int, act_i_arg: int) -> None:
                nonlocal seg_overlap_emitted
                cur_b = seg_bases[cur_i_arg]
                cur_e = seg_ends[cur_i_arg]
                ov_bytes = min(cur_e, seg_ends[act_i_arg]) - max(cur_b, seg_bases[act_i_arg])
                findings.append(
                    AuditFinding(
                        severity="WARNING",
                        code="SEGMENT_OVERLAP",
                        symbol=seg_names[cur_i_arg],
                        address=cur_b,
                        line=seg_lines[cur_i_arg] or None,
                        message=sanitize_text(
                            f"Segment '{seg_names[cur_i_arg]}' {_fmt_span(cur_b, cur_e)} "
                            f"overlaps '{seg_names[act_i_arg]}' "
                            f"{_fmt_span(seg_bases[act_i_arg], seg_ends[act_i_arg])} "
                            f"by {ov_bytes} B without distinct mirror offsets."
                        ),
                    )
                )
                seg_overlap_emitted += 1

            for cur_i in pos_indices:
                if seg_overlap_emitted >= MAX_OVERLAP_FINDINGS:
                    break
                cur_base = seg_bases[cur_i]
                cur_end = seg_ends[cur_i]
                cur_off = seg_offsets[cur_i]
                while exp_heap and exp_heap[0][0] <= cur_base:
                    _, exp_i = heapq.heappop(exp_heap)
                    exp_off = seg_offsets[exp_i]
                    if exp_off is None:
                        active_none.pop(exp_i, None)
                    else:
                        off_bucket = active_by_off.get(exp_off)
                        if off_bucket is not None:
                            off_bucket.pop(exp_i, None)
                            if not off_bucket:
                                del active_by_off[exp_off]

                # Every entry checked here is a genuine non-mirror overlap (zero wasted iterations).
                for act_i in active_none:
                    _emit_seg_ov(cur_i, act_i)
                    if seg_overlap_emitted >= MAX_OVERLAP_FINDINGS:
                        break

                if seg_overlap_emitted < MAX_OVERLAP_FINDINGS:
                    if cur_off is None:
                        for off_bucket in active_by_off.values():
                            for act_i in off_bucket:
                                _emit_seg_ov(cur_i, act_i)
                                if seg_overlap_emitted >= MAX_OVERLAP_FINDINGS:
                                    break
                            if seg_overlap_emitted >= MAX_OVERLAP_FINDINGS:
                                break
                    else:
                        same_off_bucket = active_by_off.get(cur_off)
                        if same_off_bucket:
                            for act_i in same_off_bucket:
                                _emit_seg_ov(cur_i, act_i)
                                if seg_overlap_emitted >= MAX_OVERLAP_FINDINGS:
                                    break

                heapq.heappush(exp_heap, (cur_end, cur_i))
                if cur_off is None:
                    active_none[cur_i] = None
                else:
                    active_by_off.setdefault(cur_off, {})[cur_i] = None

    if total_seg_overlap_pairs > MAX_OVERLAP_FINDINGS:
        omitted_seg = total_seg_overlap_pairs - seg_overlap_emitted
        findings.append(
            AuditFinding(
                severity="INFO",
                code="FINDINGS_TRUNCATED",
                symbol="",
                address=None,
                line=None,
                message=sanitize_text(
                    f"Segment overlap findings truncated at {seg_overlap_emitted} "
                    f"of {total_seg_overlap_pairs} pairs ({omitted_seg} omitted)."
                ),
            )
        )

    # 3) Per-symbol accumulators & diagnostic surfacing / deduplication.
    seg_tag_counts: list[int] = [0] * seg_count
    seg_intervals: list[list[tuple[int, int]]] = [[] for _ in range(seg_count)]
    seg_overlap_syms: list[set[int]] = [set() for _ in range(seg_count)]

    sym_seg_idx: list[int | None] = [None] * num_syms
    sym_seg_name: list[str] = ["(no address)"] * num_syms
    sym_region: list[str] = ["unknown"] * num_syms
    sym_issues: list[set[str]] = [set() for _ in range(num_syms)]

    # Index raw_symbols by (mod_name, name, line_start or None) for diagnostic issue_code linking.
    sym_diag_index: dict[tuple[str, str, int | None], list[int]] = defaultdict(list)
    for idx, sym in enumerate(raw_symbols):
        s_mod = sanitize_text(sym.get("module_name", ""))
        s_name = sanitize_text(sym.get("name", ""))
        s_line = int(sym.get("line_start", 0)) or None
        sym_diag_index[(s_mod, s_name, s_line)].append(idx)

    seen_invalid_addr: set[tuple[str, str, int | None]] = set()
    seen_invalid_bit_mask: set[tuple[str, str, int | None]] = set()
    diag_parse_entries: list[tuple[int | None, str, str]] = []

    if parser_diagnostics:
        for diag in parser_diagnostics:
            d_code = str(diag.code).strip().upper()
            d_sym = sanitize_text(diag.symbol)
            d_mod = sanitize_text(diag.module_name)
            d_msg = sanitize_text(diag.message)
            d_line = diag.line

            if d_code in ("PARSE_ERROR", "MALFORMED_BLOCK"):
                diag_parse_entries.append((d_line, d_sym, d_msg))
            elif d_code == "DUPLICATE_DEFINITION":
                findings.append(
                    AuditFinding(
                        severity="WARNING",
                        code="DUPLICATE_DEFINITION",
                        symbol=d_sym,
                        address=None,
                        line=d_line,
                        message=d_msg,
                    )
                )
            elif d_code == "INVALID_ALIGNMENT":
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="INVALID_ALIGNMENT",
                        symbol=d_sym,
                        address=None,
                        line=d_line,
                        message=d_msg,
                    )
                )
            elif d_code == "INVALID_ADDR":
                dk = (d_mod, d_sym, d_line)
                if dk not in seen_invalid_addr:
                    seen_invalid_addr.add(dk)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="INVALID_ADDR",
                            symbol=d_sym,
                            address=None,
                            line=d_line,
                            message=d_msg,
                        )
                    )
                for s_idx in sym_diag_index.get(dk, ()):
                    sym_issues[s_idx].add("INVALID_ADDR")
            elif d_code == "INVALID_BIT_MASK":
                dk = (d_mod, d_sym, d_line)
                if dk not in seen_invalid_bit_mask:
                    seen_invalid_bit_mask.add(dk)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="INVALID_BIT_MASK",
                            symbol=d_sym,
                            address=None,
                            line=d_line,
                            message=d_msg,
                        )
                    )
                for s_idx in sym_diag_index.get(dk, ()):
                    sym_issues[s_idx].add("INVALID_BIT_MASK")

    # 4) Precompute validated declared & effective addresses (applying per-module ECU_CALIBRATION_OFFSET).
    sym_raw_addr: list[int | None] = [None] * num_syms
    sym_eff_addr: list[int | None] = [None] * num_syms
    sym_addr_bad: list[bool] = [False] * num_syms
    sym_cal_off_used: list[int] = [0] * num_syms
    sym_valid_bitmask: list[int | None] = [None] * num_syms

    non_disjoint_queries: dict[tuple[int, int], list[tuple[int, int]]] = defaultdict(list)

    for idx, sym in enumerate(raw_symbols):
        sym_name = sanitize_text(sym.get("name", ""))
        sec = str(sym.get("section", "")).strip().upper()
        mod_idx = _sym_mod_idx(sym)
        mod_name = sanitize_text(sym.get("module_name", ""))
        ext = _get_addr_ext(sym)
        line_start = int(sym.get("line_start", 0))
        is_virtual = bool(sym.get("virtual", False))
        dk = (mod_name, sym_name, line_start or None)

        # Validate BIT_MASK if provided directly (deduplicated against parser_diagnostics).
        raw_bm = sym.get("bit_mask")
        if raw_bm is not None:
            if (
                isinstance(raw_bm, int)
                and not isinstance(raw_bm, bool)
                and 0 < raw_bm < MAX_ADDRESS_SPACE
            ):
                sym_valid_bitmask[idx] = raw_bm
            else:
                sym_issues[idx].add("INVALID_BIT_MASK")
                if dk not in seen_invalid_bit_mask:
                    seen_invalid_bit_mask.add(dk)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="INVALID_BIT_MASK",
                            symbol=sym_name,
                            address=None,
                            line=line_start or None,
                            message=sanitize_text(
                                f"{sec or 'Symbol'} '{sym_name}' declares invalid BIT_MASK "
                                f"'{sanitize_text(raw_bm, max_len=64)}'; require positive integer < 2^64."
                            ),
                        )
                    )

        # Validate declared address (deduplicated against parser_diagnostics).
        addr_raw = sym.get("address")
        if bool(sym.get("address_invalid", False)):
            sym_addr_bad[idx] = True
            sym_issues[idx].add("INVALID_ADDR")
            if dk not in seen_invalid_addr:
                seen_invalid_addr.add(dk)
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="INVALID_ADDR",
                        symbol=sym_name,
                        address=None,
                        line=line_start or None,
                        message=sanitize_text(
                            f"{sec or 'Symbol'} '{sym_name}' declares an invalid ECU address; "
                            f"require integer in [0, 2^64 - 1]."
                        ),
                    )
                )
            continue

        if addr_raw is not None:
            if (
                isinstance(addr_raw, bool)
                or not isinstance(addr_raw, int)
                or addr_raw < 0
                or addr_raw >= MAX_ADDRESS_SPACE
            ):
                sym_addr_bad[idx] = True
                sym_issues[idx].add("INVALID_ADDR")
                if dk not in seen_invalid_addr:
                    seen_invalid_addr.add(dk)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="INVALID_ADDR",
                            symbol=sym_name,
                            address=None,
                            line=line_start or None,
                            message=sanitize_text(
                                f"{sec or 'Symbol'} '{sym_name}' declares out-of-range ECU address "
                                f"'{sanitize_text(addr_raw, max_len=64)}'; require integer in [0, 2^64 - 1]."
                            ),
                        )
                    )
                continue

            raw_int = int(addr_raw)
            sym_raw_addr[idx] = raw_int

            if is_virtual:
                continue

            cal_off = (
                mod_cal_offset.get(mod_idx, 0)
                if sec in ("CHARACTERISTIC", "AXIS_PTS")
                else 0
            )
            eff = raw_int + cal_off
            if eff < 0 or eff >= MAX_ADDRESS_SPACE:
                sym_addr_bad[idx] = True
                sym_issues[idx].add("INVALID_ADDR")
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="INVALID_ADDR",
                        symbol=sym_name,
                        address=raw_int,
                        line=line_start or None,
                        message=sanitize_text(
                            f"{sec} '{sym_name}' effective address {eff:#X} "
                            f"(declared {_fmt_addr(raw_int)} + ECU_CALIBRATION_OFFSET {cal_off:#X}) "
                            f"exceeds [0, 2^64 - 1]."
                        ),
                    )
                )
                continue

            sym_eff_addr[idx] = eff
            sym_cal_off_used[idx] = cal_off
            scope_k = (mod_idx, ext)
            if scope_k in segs_by_scope and not scope_disjoint.get(scope_k, True):
                non_disjoint_queries[scope_k].append((eff, idx))

    # Pre-assign enclosing lowest-base segment in O((S + N) log S) for scopes with overlapping segments.
    preassigned_seg: dict[int, int] = {}
    for scope_k, queries in non_disjoint_queries.items():
        s_indices = segs_by_scope[scope_k]
        sc = len(s_indices)
        queries.sort()
        active_by_end: list[tuple[int, int]] = []
        active_by_rank: list[int] = []
        expired_ranks: set[int] = set()
        seg_ptr = 0
        for addr_int, s_idx in queries:
            while seg_ptr < sc and seg_bases[s_indices[seg_ptr]] <= addr_int:
                si = s_indices[seg_ptr]
                heapq.heappush(active_by_end, (seg_ends[si], seg_ptr))
                heapq.heappush(active_by_rank, seg_ptr)
                seg_ptr += 1
            while active_by_end and active_by_end[0][0] <= addr_int:
                _, exp_rk = heapq.heappop(active_by_end)
                expired_ranks.add(exp_rk)
            while active_by_rank and active_by_rank[0] in expired_ranks:
                heapq.heappop(active_by_rank)
            if active_by_rank:
                preassigned_seg[s_idx] = s_indices[active_by_rank[0]]

    # Precompute base arrays for disjoint scopes.
    disjoint_scope_bases: dict[tuple[int, int], tuple[list[int], list[int]]] = {}
    for scope_k, s_indices in segs_by_scope.items():
        if scope_disjoint.get(scope_k, True):
            disjoint_scope_bases[scope_k] = (
                [seg_bases[i] for i in s_indices],
                s_indices,
            )

    def _find_segment(scope_k: tuple[int, int], eff_addr: int, sym_idx: int) -> int | None:
        if scope_k not in segs_by_scope:
            return None
        if scope_disjoint.get(scope_k, True):
            bases_list, idx_list = disjoint_scope_bases[scope_k]
            pos = bisect_right(bases_list, eff_addr) - 1
            if pos >= 0:
                cand_i = idx_list[pos]
                if eff_addr < seg_ends[cand_i]:
                    return cand_i
            return None
        return preassigned_seg.get(sym_idx)

    def _find_segment_direct(scope_k: tuple[int, int], eff_addr: int) -> int | None:
        if scope_k not in segs_by_scope:
            return None
        if scope_disjoint.get(scope_k, True):
            bases_list, idx_list = disjoint_scope_bases[scope_k]
            pos = bisect_right(bases_list, eff_addr) - 1
            if pos >= 0:
                cand_i = idx_list[pos]
                if eff_addr < seg_ends[cand_i]:
                    return cand_i
            return None
        best_i: int | None = None
        best_sz: int | None = None
        for cand_i in segs_by_scope[scope_k]:
            if seg_bases[cand_i] <= eff_addr < seg_ends[cand_i]:
                sz = seg_sizes[cand_i]
                if best_i is None or (best_sz is not None and sz < best_sz):
                    best_i = cand_i
                    best_sz = sz
        return best_i

    # 5) Build module-scoped lookup registries for references & orphans.
    use_strict_compu = scoped_compu is not None
    eff_compu: dict[tuple[int, str], dict[str, Any]] = (
        dict(scoped_compu)
        if scoped_compu is not None
        else {(_get_mod_idx(v), k): v for k, v in compu_methods_raw.items()}
    )
    use_strict_layouts = scoped_layouts is not None
    eff_layouts: dict[tuple[int, str], dict[str, Any]] = (
        dict(scoped_layouts)
        if scoped_layouts is not None
        else {(_get_mod_idx(v), k): v for k, v in record_layouts_raw.items()}
    )
    use_strict_tabs = scoped_tabs is not None
    if scoped_tabs is not None:
        eff_tabs: dict[tuple[int, str], dict[str, Any]] = dict(scoped_tabs)
    elif compu_tabs_raw is not None:
        eff_tabs = {(_get_mod_idx(v), k): v for k, v in compu_tabs_raw.items()}
    else:
        eff_tabs = {}

    def _resolve_key(
        registry: dict[tuple[int, str], dict[str, Any]],
        mod_idx: int,
        ref_name: str,
        strict: bool,
    ) -> tuple[int, str] | None:
        key = (mod_idx, ref_name)
        if key in registry:
            return key
        if not strict and mod_idx != -1 and (-1, ref_name) in registry:
            return (-1, ref_name)
        return None

    # Pre-index valid axis targets (AXIS_PTS union CURVE CHARACTERISTICs) and known members per module.
    valid_axis_targets_by_mod: dict[int, set[str]] = defaultdict(set)
    known_members_by_mod: dict[int, set[str]] = defaultdict(set)
    defined_typedefs_by_mod: dict[int, set[str]] = defaultdict(set)

    for sym in raw_symbols:
        s_name = sanitize_text(sym.get("name", ""))
        if not s_name:
            continue
        m_idx = _sym_mod_idx(sym)
        known_members_by_mod[m_idx].add(s_name)
        sec = str(sym.get("section", "")).strip().upper()
        kind = str(sym.get("kind", "")).strip().upper()
        if sec == "AXIS_PTS" or (sec == "CHARACTERISTIC" and kind == "CURVE"):
            valid_axis_targets_by_mod[m_idx].add(s_name)

    if protocol is not None:
        for item in protocol.advanced_items:
            it_kind = str(item.get("kind", "")).strip().upper()
            it_name = sanitize_text(item.get("name", ""))
            it_mod = _get_mod_idx(item)
            if not it_name:
                continue
            if it_kind.startswith("TYPEDEF_"):
                defined_typedefs_by_mod[it_mod].add(it_name)
            elif it_kind in ("INSTANCE", "BLOB"):
                known_members_by_mod[it_mod].add(it_name)

    # 6) Main per-symbol audit pass.
    unmapped_by_scope: dict[tuple[int, int], list[tuple[int, int, str]]] = defaultdict(list)
    zero_seg_sym_counts: Counter[int] = Counter()
    overlap_spans: list[dict[str, Any]] = []

    exact_dups_by_mod: dict[tuple[int, str], list[int]] = defaultdict(list)
    compu_ref_counts: Counter[tuple[int, str]] = Counter()
    layout_ref_counts: Counter[tuple[int, str]] = Counter()
    tab_ref_counts: Counter[tuple[int, str]] = Counter()

    for idx, sym in enumerate(raw_symbols):
        sym_name = sanitize_text(sym.get("name", ""))
        sec = str(sym.get("section", "")).strip().upper()
        mod_idx = _sym_mod_idx(sym)
        ext = _get_addr_ext(sym)
        line_start = int(sym.get("line_start", 0))
        is_virtual = bool(sym.get("virtual", False))
        raw_addr = sym_raw_addr[idx]
        eff_addr = sym_eff_addr[idx]
        span_len = _span_length(sym.get("length"))

        if sym_name:
            exact_dups_by_mod[(mod_idx, sym_name)].append(idx)

        # 6a) Address, virtual, segment mapping, overflow, unlinked-zero, unmapped, and overlap span.
        if is_virtual:
            sym_seg_name[idx] = "(virtual)"
            sym_region[idx] = "unknown"
        elif sym_addr_bad[idx]:
            sym_seg_name[idx] = "(no address)"
            sym_region[idx] = "unknown"
        elif eff_addr is None:
            sym_seg_name[idx] = "(no address)"
            sym_region[idx] = "unknown"
            sym_issues[idx].add("MISSING_ADDR")
            miss_sev = "WARNING" if sec == "MEASUREMENT" else "ERROR"
            findings.append(
                AuditFinding(
                    severity=miss_sev,
                    code="MISSING_ADDR",
                    symbol=sym_name,
                    address=None,
                    line=line_start or None,
                    message=sanitize_text(
                        f"{sec or 'Symbol'} '{sym_name}' defines no ECU address."
                    ),
                )
            )
        else:
            scope_k = (mod_idx, ext)
            matched_idx = _find_segment(scope_k, eff_addr, idx)
            if mod_idx not in modules_with_segments:
                zero_seg_sym_counts[mod_idx] += 1

            if matched_idx is not None:
                sym_seg_idx[idx] = matched_idx
                sym_seg_name[idx] = seg_names[matched_idx]
                sym_region[idx] = seg_regions[matched_idx]
                seg_tag_counts[matched_idx] += 1

                clipped_s = max(seg_bases[matched_idx], eff_addr)
                clipped_e = min(seg_ends[matched_idx], eff_addr + span_len)
                if clipped_e > clipped_s:
                    seg_intervals[matched_idx].append((clipped_s, clipped_e))

                # SEGMENT_OVERFLOW when symbol starts inside segment and exceeds seg.end.
                if (
                    not sym.get("size_unknown")
                    and sym.get("length") is not None
                    and eff_addr + span_len > seg_ends[matched_idx]
                ):
                    overflow_bytes = (eff_addr + span_len) - seg_ends[matched_idx]
                    sym_issues[idx].add("SEGMENT_OVERFLOW")
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="SEGMENT_OVERFLOW",
                            symbol=sym_name,
                            address=raw_addr,
                            line=line_start or None,
                            message=sanitize_text(
                                f"Symbol '{sym_name}' {_fmt_span(eff_addr, eff_addr + span_len)} "
                                f"exceeds segment '{seg_names[matched_idx]}' end "
                                f"{_fmt_addr(seg_ends[matched_idx])} by {overflow_bytes} B."
                            ),
                        )
                    )
            elif raw_addr == 0 and eff_addr == 0:
                sym_seg_name[idx] = "(unmapped)"
                sym_region[idx] = "unknown"
                sym_issues[idx].add("UNLINKED_ZERO_ADDR")
                findings.append(
                    AuditFinding(
                        severity="WARNING",
                        code="UNLINKED_ZERO_ADDR",
                        symbol=sym_name,
                        address=0,
                        line=line_start or None,
                        message=sanitize_text(
                            f"Symbol '{sym_name}' uses unlinked zero address "
                            f"0x00000000 outside declared memory segments."
                        ),
                    )
                )
            else:
                sym_seg_name[idx] = "(unmapped)"
                sym_region[idx] = "unknown"
                if mod_idx in modules_with_segments:
                    sym_issues[idx].add("UNMAPPED_ADDR")
                    unmapped_by_scope[scope_k].append(
                        (eff_addr, eff_addr + span_len, sym_name)
                    )
                    cal_off = sym_cal_off_used[idx]
                    if cal_off != 0 and raw_addr is not None:
                        unm_msg = (
                            f"Symbol '{sym_name}' at {_fmt_addr(eff_addr)} "
                            f"(declared {_fmt_addr(raw_addr)} + offset {cal_off:#X}) "
                            f"falls outside all declared memory segments."
                        )
                    else:
                        unm_msg = (
                            f"Symbol '{sym_name}' at {_fmt_addr(eff_addr)} "
                            f"falls outside all declared memory segments."
                        )
                    findings.append(
                        AuditFinding(
                            severity="WARNING",
                            code="UNMAPPED_ADDR",
                            symbol=sym_name,
                            address=raw_addr,
                            line=line_start or None,
                            message=sanitize_text(unm_msg),
                        )
                    )

            # Overlap participation: positive effective address OR segment-mapped (unlinked zero exempt).
            if eff_addr > 0 or matched_idx is not None:
                overlap_spans.append(
                    {
                        "start": eff_addr,
                        "end": eff_addr + span_len,
                        "length": sym.get("length"),
                        "size_unknown": bool(sym.get("size_unknown", False)),
                        "name": sym_name,
                        "section": sec,
                        "kind": str(sym.get("kind", "")),
                        "access": str(sym.get("access", "")),
                        "endian": str(sym.get("endian", "")),
                        "bit_mask": sym_valid_bitmask[idx],
                        "symbol_link": str(sym.get("symbol_link", "")),
                        "symbol_link_offset": sym.get("symbol_link_offset"),
                        "axis_refs": tuple(sym.get("axis_refs") or ()),
                        "module_index": mod_idx,
                        "address_extension": ext,
                        "sym_idx": idx,
                        "seg_idx": matched_idx,
                        "seg_name": sym_seg_name[idx],
                        "line_start": line_start,
                    }
                )

        # 6b) UNKNOWN_SIZE on non-virtual symbols.
        if not is_virtual and bool(sym.get("size_unknown", False)):
            sym_issues[idx].add("UNKNOWN_SIZE")
            reason = sanitize_text(sym.get("size_reason", ""))
            sz_msg = (
                f"Symbol '{sym_name}' byte length is unknown: {reason}"
                if reason
                else f"Symbol '{sym_name}' byte length cannot be computed."
            )
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="UNKNOWN_SIZE",
                    symbol=sym_name,
                    address=raw_addr,
                    line=line_start or None,
                    message=sanitize_text(sz_msg),
                )
            )

        # 6c) INVERTED_LIMITS (finite numeric lower_limit > upper_limit).
        lo_str = sanitize_text(sym.get("lower_limit", ""))
        hi_str = sanitize_text(sym.get("upper_limit", ""))
        lo_val = _parse_limit_float(lo_str)
        hi_val = _parse_limit_float(hi_str)
        if lo_val is not None and hi_val is not None and lo_val > hi_val:
            sym_issues[idx].add("INVERTED_LIMITS")
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="INVERTED_LIMITS",
                    symbol=sym_name,
                    address=raw_addr,
                    line=line_start or None,
                    message=sanitize_text(
                        f"Symbol '{sym_name}' defines inverted limits: "
                        f"lower {lo_str} exceeds upper {hi_str}."
                    ),
                )
            )

        # 6d) COMPU_METHOD references (symbol + axis_compu_refs).
        missing_cm_for_sym: set[str] = set()
        resolved_cm_data: dict[str, Any] | None = None
        cm_ref = str(sym.get("compu_method", "")).strip()
        if cm_ref not in _COMPU_SENTINELS:
            resolved_cm = _resolve_key(eff_compu, mod_idx, cm_ref, use_strict_compu)
            if resolved_cm is not None:
                compu_ref_counts[resolved_cm] += 1
                resolved_cm_data = eff_compu.get(resolved_cm)
            else:
                sym_issues[idx].add("MISSING_COMPU")
                missing_cm_for_sym.add(cm_ref)
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="MISSING_COMPU",
                        symbol=sym_name,
                        address=raw_addr,
                        line=line_start or None,
                        message=sanitize_text(
                            f"Symbol '{sym_name}' references undefined COMPU_METHOD '{cm_ref}'."
                        ),
                    )
                )

        for raw_axis_cm in sym.get("axis_compu_refs") or ():
            axis_cm = str(raw_axis_cm).strip()
            if axis_cm in _COMPU_SENTINELS:
                continue
            resolved_acm = _resolve_key(eff_compu, mod_idx, axis_cm, use_strict_compu)
            if resolved_acm is not None:
                compu_ref_counts[resolved_acm] += 1
            else:
                sym_issues[idx].add("MISSING_COMPU")
                if axis_cm not in missing_cm_for_sym:
                    missing_cm_for_sym.add(axis_cm)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="MISSING_COMPU",
                            symbol=sym_name,
                            address=raw_addr,
                            line=line_start or None,
                            message=sanitize_text(
                                f"Symbol '{sym_name}' axis references undefined "
                                f"COMPU_METHOD '{axis_cm}'."
                            ),
                        )
                    )

        # 6e) RECORD_LAYOUT reference.
        resolved_rl_data: dict[str, Any] | None = None
        rl_ref = str(sym.get("record_layout", "")).strip()
        if rl_ref:
            resolved_rl = _resolve_key(eff_layouts, mod_idx, rl_ref, use_strict_layouts)
            if resolved_rl is not None:
                layout_ref_counts[resolved_rl] += 1
                resolved_rl_data = eff_layouts.get(resolved_rl)
            else:
                sym_issues[idx].add("MISSING_LAYOUT")
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="MISSING_LAYOUT",
                        symbol=sym_name,
                        address=raw_addr,
                        line=line_start or None,
                        message=sanitize_text(
                            f"Symbol '{sym_name}' references undefined RECORD_LAYOUT '{rl_ref}'."
                        ),
                    )
                )

        # 6f) AXIS_PTS_REF / CURVE_AXIS_REF reference (AXIS_PTS U CURVE CHARACTERISTICs).
        seen_missing_ax: set[str] = set()
        for raw_ax_ref in sym.get("axis_refs") or ():
            ax_ref = str(raw_ax_ref).strip()
            if not ax_ref:
                continue
            if ax_ref not in valid_axis_targets_by_mod.get(mod_idx, ()):
                sym_issues[idx].add("MISSING_AXIS_REF")
                if ax_ref not in seen_missing_ax:
                    seen_missing_ax.add(ax_ref)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="MISSING_AXIS_REF",
                            symbol=sym_name,
                            address=raw_addr,
                            line=line_start or None,
                            message=sanitize_text(
                                f"Symbol '{sym_name}' references undefined axis target '{ax_ref}'."
                            ),
                        )
                    )

        # 6g) Semantic & layout verifiers (v1.3 Inc 2):
        #     AXIS_COUNT_MISMATCH, FIX_AXIS_WITH_NO_AXIS_PTS, LIMIT_EXCEEDS_DATATYPE, UNALIGNED_ADDRESS.
        if not is_virtual:
            sym_kind = str(sym.get("kind", "")).strip().upper()
            axes_seq = tuple(sym.get("axes") or ())

            # AXIS_COUNT_MISMATCH (ERROR): CURVE(1)/MAP(2)/CUBOID(3)/CUBE_4(4)/CUBE_5(5)
            if sec == "CHARACTERISTIC" and sym_kind in _EXPECTED_AXES_BY_KIND:
                need_axes = _EXPECTED_AXES_BY_KIND[sym_kind]
                actual_axes: int | None
                if "axis_descr_count" in sym and not isinstance(sym["axis_descr_count"], bool):
                    actual_axes = int(sym["axis_descr_count"])
                elif axes_seq:
                    actual_axes = len(axes_seq)
                else:
                    actual_axes = None
                if actual_axes is not None and actual_axes != need_axes:
                    sym_issues[idx].add("AXIS_COUNT_MISMATCH")
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="AXIS_COUNT_MISMATCH",
                            symbol=sym_name,
                            address=raw_addr,
                            line=line_start or None,
                            message=sanitize_text(
                                f"{sym_kind} '{sym_name}' declares {actual_axes} AXIS_DESCR "
                                f"block(s), expected {need_axes}."
                            ),
                        )
                    )

            # FIX_AXIS_WITH_NO_AXIS_PTS (INFO): FIX_AXIS combined with NO_AXIS_PTS_* layout header
            if sec == "CHARACTERISTIC" and axes_seq and _layout_has_no_axis_pts(resolved_rl_data):
                ax_attrs = [
                    str(ax).split()[0].upper() for ax in axes_seq if str(ax).strip()
                ]
                if ax_attrs and all(a == "FIX_AXIS" for a in ax_attrs):
                    findings.append(
                        AuditFinding(
                            severity="INFO",
                            code="FIX_AXIS_WITH_NO_AXIS_PTS",
                            symbol=sym_name,
                            address=raw_addr,
                            line=line_start or None,
                            message=sanitize_text(
                                f"Symbol '{sym_name}' uses FIX_AXIS with RECORD_LAYOUT "
                                f"'{rl_ref}' containing NO_AXIS_PTS_*; verify the C object "
                                f"physically stores inline axis counts."
                            ),
                        )
                    )

            # LIMIT_EXCEEDS_DATATYPE (WARNING): identity-mapped limits outside integer datatype range
            if (
                lo_val is not None
                and hi_val is not None
                and lo_val <= hi_val
                and sym_kind != "ASCII"
            ):
                is_identity_cm = cm_ref in _COMPU_SENTINELS or (
                    resolved_cm_data is not None
                    and str(resolved_cm_data.get("conversion_type", "")).strip().upper()
                    == "IDENTICAL"
                )
                sym_dt_upper = str(sym.get("datatype", "")).strip().upper()
                if is_identity_cm and sym_dt_upper in _INT_DATATYPE_LIMITS:
                    dt_lo, dt_hi = _INT_DATATYPE_LIMITS[sym_dt_upper]
                    if lo_val < dt_lo or hi_val > dt_hi:
                        sym_issues[idx].add("LIMIT_EXCEEDS_DATATYPE")
                        findings.append(
                            AuditFinding(
                                severity="WARNING",
                                code="LIMIT_EXCEEDS_DATATYPE",
                                symbol=sym_name,
                                address=raw_addr,
                                line=line_start or None,
                                message=sanitize_text(
                                    f"Symbol '{sym_name}' limits [{lo_str}..{hi_str}] exceed "
                                    f"{sym_dt_upper} range [{dt_lo:g}..{dt_hi:g}]."
                                ),
                            )
                        )

            # UNALIGNED_ADDRESS (WARNING): violates explicit RECORD_LAYOUT or MOD_COMMON ALIGNMENT_*
            addr_type_u = str(sym.get("address_type", "DIRECT") or "DIRECT").strip().upper()
            if (
                eff_addr is not None
                and eff_addr > 0
                and not sym_addr_bad[idx]
                and addr_type_u == "DIRECT"
                and sym_valid_bitmask[idx] is None
            ):
                req_align = _required_symbol_alignment(
                    sym,
                    resolved_rl_data,
                    mod_alignments_by_idx.get(mod_idx, {}),
                )
                if req_align > 1 and (eff_addr % req_align) != 0:
                    sym_issues[idx].add("UNALIGNED_ADDRESS")
                    findings.append(
                        AuditFinding(
                            severity="WARNING",
                            code="UNALIGNED_ADDRESS",
                            symbol=sym_name,
                            address=raw_addr,
                            line=line_start or None,
                            message=sanitize_text(
                                f"Symbol '{sym_name}' at {_fmt_addr(eff_addr)} is not "
                                f"{req_align}-byte aligned."
                            ),
                        )
                    )

    # 7) Emit single INFO NO_MEMORY_SEGMENTS per 0-segment module with >= 1 non-virtual addressed symbol.
    for m_idx in sorted(zero_seg_sym_counts.keys()):
        sym_cnt = zero_seg_sym_counts[m_idx]
        if sym_cnt <= 0:
            continue
        m_label = mod_name_by_idx.get(m_idx, "")
        msg_nm = (
            f"MODULE '{m_label}' declares no MEMORY_SEGMENT or MEMORY_LAYOUT "
            f"blocks for {sym_cnt} addressed symbols."
            if m_label
            else f"File declares no MEMORY_SEGMENT or MEMORY_LAYOUT blocks for "
            f"{sym_cnt} addressed symbols."
        )
        findings.append(
            AuditFinding(
                severity="INFO",
                code="NO_MEMORY_SEGMENTS",
                symbol=m_label,
                address=None,
                line=None,
                message=sanitize_text(msg_nm),
            )
        )

    # 8) Protocol (TYPEDEF_*, OVERWRITE, INSTANCE, BLOB) refs, spans & MOD_COMMON S_REC_LAYOUT.
    extra_span_symbols: dict[int, SymbolReport] = {}
    if protocol is not None:
        typedef_items_by_mod: dict[tuple[int, str], dict[str, Any]] = {}
        for item in protocol.advanced_items:
            it_kind = str(item.get("kind", "")).strip().upper()
            it_name = sanitize_text(item.get("name", ""))
            it_mod = _get_mod_idx(item)
            if it_kind.startswith("TYPEDEF_") and it_name:
                typedef_items_by_mod.setdefault((it_mod, it_name), item)

        for item in protocol.advanced_items:
            it_kind = str(item.get("kind", "")).strip().upper()
            it_name = sanitize_text(item.get("name", ""))
            it_mod = _get_mod_idx(item)
            it_line = int(item.get("line", 0)) or None
            it_addr = item.get("address")

            # COMPU_METHOD refs on TYPEDEF_* and OVERWRITE.
            for cm_ref_raw in item.get("compu_refs") or ():
                cm_ref = str(cm_ref_raw).strip()
                if cm_ref in _COMPU_SENTINELS:
                    continue
                resolved_cm = _resolve_key(eff_compu, it_mod, cm_ref, use_strict_compu)
                if resolved_cm is not None:
                    compu_ref_counts[resolved_cm] += 1
                else:
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="MISSING_COMPU",
                            symbol=it_name,
                            address=it_addr,
                            line=it_line,
                            message=sanitize_text(
                                f"{it_kind} '{it_name}' references undefined COMPU_METHOD '{cm_ref}'."
                            ),
                        )
                    )

            # RECORD_LAYOUT refs on TYPEDEF_* and OVERWRITE.
            for rl_ref_raw in item.get("layout_refs") or ():
                rl_ref = str(rl_ref_raw).strip()
                if not rl_ref:
                    continue
                resolved_rl = _resolve_key(eff_layouts, it_mod, rl_ref, use_strict_layouts)
                if resolved_rl is not None:
                    layout_ref_counts[resolved_rl] += 1
                else:
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="MISSING_LAYOUT",
                            symbol=it_name,
                            address=it_addr,
                            line=it_line,
                            message=sanitize_text(
                                f"{it_kind} '{it_name}' references undefined RECORD_LAYOUT '{rl_ref}'."
                            ),
                        )
                    )

            # TYPEDEF_* refs on INSTANCE and STRUCTURE_COMPONENT (TYPEDEF_STRUCTURE).
            td_refs = item.get("typedef_refs") or (
                (item["typedef_ref"],) if item.get("typedef_ref") else ()
            )
            seen_missing_td: set[str] = set()
            for td_ref_raw in td_refs:
                td_ref = str(td_ref_raw).strip()
                if not td_ref or td_ref in seen_missing_td:
                    continue
                if td_ref not in defined_typedefs_by_mod.get(it_mod, ()):
                    seen_missing_td.add(td_ref)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="MISSING_TYPEDEF",
                            symbol=it_name,
                            address=it_addr,
                            line=it_line,
                            message=sanitize_text(
                                f"{it_kind} '{it_name}' references undefined TYPEDEF '{td_ref}'."
                            ),
                        )
                    )

            # INSTANCE / BLOB address-span segment bounds and overlap participation.
            if (
                it_kind in ("INSTANCE", "BLOB")
                and isinstance(it_addr, int)
                and not isinstance(it_addr, bool)
                and 0 <= it_addr < MAX_ADDRESS_SPACE
            ):
                adv_size: int | None = None
                adv_rl_name = ""
                if it_kind == "BLOB":
                    raw_sz = item.get("size")
                    if isinstance(raw_sz, int) and not isinstance(raw_sz, bool) and raw_sz > 0:
                        adv_size = raw_sz
                else:
                    td_ref_nm = str(item.get("typedef_ref", "")).strip()
                    td_item = typedef_items_by_mod.get((it_mod, td_ref_nm)) if td_ref_nm else None
                    base_sz: int | None = None
                    if td_item is not None:
                        td_sz = td_item.get("size")
                        if isinstance(td_sz, int) and not isinstance(td_sz, bool) and td_sz > 0:
                            base_sz = td_sz
                        elif str(td_item.get("kind", "")).strip().upper() == "TYPEDEF_CHARACTERISTIC":
                            td_ck = str(td_item.get("char_kind", "")).strip().upper()
                            td_ec = td_item.get("elem_count")
                            td_cnt = (
                                td_ec
                                if isinstance(td_ec, int) and not isinstance(td_ec, bool) and td_ec > 0
                                else 1
                            )
                            if td_ck == "ASCII" and isinstance(td_ec, int) and td_ec > 0:
                                base_sz = td_ec
                            elif td_ck in ("VALUE", "VAL_BLK"):
                                td_rls = td_item.get("layout_refs") or ()
                                if td_rls:
                                    adv_rl_name = str(td_rls[0]).strip()
                                    res_rl_k = _resolve_key(
                                        eff_layouts, it_mod, adv_rl_name, use_strict_layouts
                                    )
                                    res_rl = eff_layouts.get(res_rl_k) if res_rl_k is not None else None
                                    esz = res_rl.get("elem_size") if res_rl else None
                                    if isinstance(esz, int) and not isinstance(esz, bool) and esz > 0:
                                        base_sz = esz * td_cnt
                    if base_sz is not None:
                        inst_ec = item.get("elem_count")
                        mult = (
                            inst_ec
                            if isinstance(inst_ec, int) and not isinstance(inst_ec, bool) and inst_ec > 0
                            else 1
                        )
                        cand_sz = base_sz * mult
                        if 0 < cand_sz <= MAX_ADDRESS_SPACE:
                            adv_size = cand_sz

                adv_ext = _get_addr_ext(item)
                adv_seg_idx = _find_segment_direct((it_mod, adv_ext), it_addr)
                adv_seg_name = seg_names[adv_seg_idx] if adv_seg_idx is not None else "(unmapped)"
                adv_mod_name = sanitize_text(item.get("module_name", "")) or mod_name_by_idx.get(
                    it_mod, ""
                )

                if adv_seg_idx is not None:
                    if adv_size is not None and it_addr + adv_size > seg_ends[adv_seg_idx]:
                        ovf = (it_addr + adv_size) - seg_ends[adv_seg_idx]
                        findings.append(
                            AuditFinding(
                                severity="ERROR",
                                code="SEGMENT_OVERFLOW",
                                symbol=it_name,
                                address=it_addr,
                                line=it_line,
                                message=sanitize_text(
                                    f"{it_kind} '{it_name}' {_fmt_span(it_addr, it_addr + adv_size)} "
                                    f"exceeds segment '{adv_seg_name}' end "
                                    f"{_fmt_addr(seg_ends[adv_seg_idx])} by {ovf} B."
                                ),
                            )
                        )
                elif it_addr == 0:
                    findings.append(
                        AuditFinding(
                            severity="WARNING",
                            code="UNLINKED_ZERO_ADDR",
                            symbol=it_name,
                            address=0,
                            line=it_line,
                            message=sanitize_text(
                                f"{it_kind} '{it_name}' uses unlinked zero address "
                                f"0x00000000 outside declared memory segments."
                            ),
                        )
                    )
                elif it_mod in modules_with_segments:
                    findings.append(
                        AuditFinding(
                            severity="WARNING",
                            code="UNMAPPED_ADDR",
                            symbol=it_name,
                            address=it_addr,
                            line=it_line,
                            message=sanitize_text(
                                f"{it_kind} '{it_name}' at {_fmt_addr(it_addr)} "
                                f"falls outside all declared memory segments."
                            ),
                        )
                    )

                if (it_addr > 0 or adv_seg_idx is not None) and adv_size is not None and adv_size > 0:
                    adv_sym_idx = num_syms + len(extra_span_symbols)
                    adv_access = "READ_ONLY" if bool(item.get("read_only", False)) else "READ_WRITE"
                    overlap_spans.append(
                        {
                            "start": it_addr,
                            "end": it_addr + adv_size,
                            "length": adv_size,
                            "size_unknown": False,
                            "name": it_name,
                            "section": it_kind,
                            "kind": it_kind,
                            "access": adv_access,
                            "endian": "",
                            "bit_mask": None,
                            "symbol_link": "",
                            "symbol_link_offset": None,
                            "axis_refs": (),
                            "module_index": it_mod,
                            "address_extension": adv_ext,
                            "sym_idx": adv_sym_idx,
                            "seg_idx": adv_seg_idx,
                            "seg_name": adv_seg_name,
                            "line_start": it_line or 0,
                        }
                    )
                    extra_span_symbols[adv_sym_idx] = SymbolReport(
                        name=it_name,
                        section=it_kind,
                        kind=it_kind,
                        address=it_addr,
                        length=adv_size,
                        datatype=it_kind,
                        unit="",
                        lower_limit="",
                        upper_limit="",
                        compu_method="",
                        record_layout=adv_rl_name,
                        memory_region=seg_regions[adv_seg_idx] if adv_seg_idx is not None else "unknown",
                        segment_name=adv_seg_name,
                        endian="",
                        access=adv_access,
                        virtual=False,
                        symbol_link="",
                        display_identifier="",
                        description=sanitize_text(item.get("description", "")),
                        axes=(),
                        axis_compu_refs=(),
                        groups=(),
                        functions=(),
                        overlap_count=0,
                        overlap_with=(),
                        issue_codes=(),
                        line_start=it_line or 0,
                        line_end=it_line or 0,
                        raw_snippet="",
                        module_name=adv_mod_name,
                        address_extension=adv_ext,
                    )

    if modules_meta:
        for m_entry in modules_meta:
            m_idx = _get_mod_idx(m_entry)
            m_name = sanitize_text(m_entry.get("module_name", ""))
            mc = m_entry.get("mod_common")
            if not isinstance(mc, dict):
                continue
            s_rl = str(mc.get("S_REC_LAYOUT", "")).strip()
            if not s_rl:
                continue
            resolved_srl = _resolve_key(eff_layouts, m_idx, s_rl, use_strict_layouts)
            if resolved_srl is not None:
                layout_ref_counts[resolved_srl] += 1
            else:
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="MISSING_LAYOUT",
                        symbol=m_name or "MOD_COMMON",
                        address=None,
                        line=None,
                        message=sanitize_text(
                            f"MOD_COMMON S_REC_LAYOUT references undefined RECORD_LAYOUT '{s_rl}'."
                        ),
                    )
                )

    # 9) Per-module case-sensitive DUPLICATE_SYMBOL (ERROR) and CASE_COLLISION_SYMBOL (WARNING).
    lower_variants_by_mod: dict[tuple[int, str], list[tuple[int, str, list[int]]]] = defaultdict(list)

    for (m_idx, exact_name), idxs in exact_dups_by_mod.items():
        ordered_idxs = sorted(idxs, key=lambda i: (int(raw_symbols[i].get("line_start", 0)), i))
        first_idx = ordered_idxs[0]
        first_line = int(raw_symbols[first_idx].get("line_start", 0))
        lower_variants_by_mod[(m_idx, exact_name.lower())].append(
            (first_line, exact_name, ordered_idxs)
        )
        if len(ordered_idxs) > 1:
            sym_issues[first_idx].add("DUPLICATE_SYMBOL")
            for dup_idx in ordered_idxs[1:]:
                sym_issues[dup_idx].add("DUPLICATE_SYMBOL")
                dup_line = int(raw_symbols[dup_idx].get("line_start", 0))
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="DUPLICATE_SYMBOL",
                        symbol=exact_name,
                        address=sym_raw_addr[dup_idx],
                        line=dup_line or None,
                        message=sanitize_text(
                            f"Duplicate symbol '{exact_name}' conflicts with identical "
                            f"definition at line {first_line}."
                        ),
                    )
                )

    for (_m_idx, _lower_name), variants in lower_variants_by_mod.items():
        if len(variants) <= 1:
            continue
        variants.sort(key=lambda v: (v[0], v[1]))
        first_line, first_name, first_idxs = variants[0]
        for i_f in first_idxs:
            sym_issues[i_f].add("CASE_COLLISION_SYMBOL")
        for var_line, var_name, var_idxs in variants[1:]:
            for i_v in var_idxs:
                sym_issues[i_v].add("CASE_COLLISION_SYMBOL")
            rep_idx = var_idxs[0]
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="CASE_COLLISION_SYMBOL",
                    symbol=var_name,
                    address=sym_raw_addr[rep_idx],
                    line=var_line or None,
                    message=sanitize_text(
                        f"Symbol '{var_name}' collides case-insensitively with "
                        f"'{first_name}' at line {first_line}."
                    ),
                )
            )

    # 10) Scoped address overlap detection & per-symbol/per-segment attribution.
    overlap_detail: dict[str, Any] | None = {} if summary_out is not None else None
    (
        overlap_counts,
        overlap_severity_map,
        overlap_peers,
        overlap_findings,
        overlap_stats,
        overlap_sym_codes,
    ) = _detect_overlaps_impl(overlap_spans, detail_out=overlap_detail)
    findings.extend(overlap_findings)
    for s_idx, count in overlap_counts.items():
        if count > 0 and 0 <= s_idx < num_syms:
            sym_issues[s_idx].update(overlap_sym_codes.get(s_idx, ()))
            seg_i = sym_seg_idx[s_idx]
            if seg_i is not None:
                seg_overlap_syms[seg_i].add(s_idx)

    # 11) Module-scoped GROUP / FUNCTION member & child (SUB_GROUP / SUB_FUNCTION) BROKEN_REF.
    known_groups_by_mod: dict[int, set[str]] = defaultdict(set)
    for g in groups:
        g_clean = sanitize_text(g.name)
        if g_clean:
            known_groups_by_mod[_node_mod_idx(g)].add(g_clean)
    known_funcs_by_mod: dict[int, set[str]] = defaultdict(set)
    for fn in functions:
        fn_clean = sanitize_text(fn.name)
        if fn_clean:
            known_funcs_by_mod[_node_mod_idx(fn)].add(fn_clean)

    for node in (*groups, *functions):
        node_mod = _node_mod_idx(node)
        valid_members = known_members_by_mod.get(node_mod, set())
        seen_broken: set[str] = set()
        for member in (
            *node.def_chars,
            *node.ref_chars,
            *node.in_meas,
            *node.out_meas,
            *node.ref_meas,
        ):
            member_clean = sanitize_text(member)
            if not member_clean or member_clean in valid_members or member_clean in seen_broken:
                continue
            seen_broken.add(member_clean)
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="BROKEN_REF",
                    symbol=member_clean,
                    address=None,
                    line=node.line_start or None,
                    message=sanitize_text(
                        f"{node.kind} '{node.name}' references undefined symbol '{member_clean}'."
                    ),
                )
            )

        valid_children = (
            known_groups_by_mod.get(node_mod, set())
            if node.kind == "GROUP"
            else known_funcs_by_mod.get(node_mod, set())
        )
        child_kw = "SUB_GROUP" if node.kind == "GROUP" else "SUB_FUNCTION"
        child_noun = "group" if node.kind == "GROUP" else "function"
        seen_broken_child: set[str] = set()
        for child_name in node.children:
            child_clean = sanitize_text(child_name)
            if not child_clean or child_clean in valid_children or child_clean in seen_broken_child:
                continue
            seen_broken_child.add(child_clean)
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="BROKEN_REF",
                    symbol=child_clean,
                    address=None,
                    line=node.line_start or None,
                    message=sanitize_text(
                        f"{node.kind} '{node.name}' {child_kw} references undefined "
                        f"{child_noun} '{child_clean}'."
                    ),
                )
            )

    # 12) UNRESOLVED_INCLUDE notices (zero FS I/O).
    if includes:
        for inc_line, inc_target in includes:
            target_clean = sanitize_text(inc_target, max_len=256)
            if not target_clean:
                continue
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="UNRESOLVED_INCLUDE",
                    symbol=target_clean,
                    address=None,
                    line=int(inc_line) if inc_line else None,
                    message=sanitize_text(
                        f"Directive /include '{target_clean}' at line {inc_line} "
                        f"is not resolved; analysis covers this file only."
                    ),
                )
            )

    # 13) Unified PARSE_ERROR pool (strip legacy synthetic tree truncation sentinel, cap 200 + INFO FINDINGS_TRUNCATED).
    parse_pool: list[tuple[int | None, str, str]] = []
    sentinel_omitted = 0
    for err_line, err_msg in parse_errors:
        msg_str = str(err_msg)
        if err_line is None and msg_str.startswith(_SYNTHETIC_TREE_TRUNC_PREFIX):
            m_sent = _SYNTHETIC_TREE_TRUNC_RE.match(msg_str)
            if m_sent:
                sentinel_omitted += int(m_sent.group(1))
            continue
        parse_pool.append((err_line, "", sanitize_text(msg_str)))
    parse_pool.extend(diag_parse_entries)

    computed_parse_total = len(parse_pool) + sentinel_omitted
    effective_parse_total = (
        max(computed_parse_total, int(parse_error_total))
        if parse_error_total is not None
        else computed_parse_total
    )

    emitted_parse = min(len(parse_pool), MAX_PARSE_ERRORS)
    for err_line, err_sym, err_msg in parse_pool[:MAX_PARSE_ERRORS]:
        findings.append(
            AuditFinding(
                severity="ERROR",
                code="PARSE_ERROR",
                symbol=err_sym,
                address=None,
                line=err_line,
                message=err_msg,
            )
        )
    if effective_parse_total > MAX_PARSE_ERRORS:
        omitted_parse = effective_parse_total - emitted_parse
        findings.append(
            AuditFinding(
                severity="INFO",
                code="FINDINGS_TRUNCATED",
                symbol="",
                address=None,
                line=None,
                message=sanitize_text(
                    f"Parse error findings truncated at {emitted_parse} of "
                    f"{effective_parse_total} errors ({omitted_parse} omitted)."
                ),
            )
        )

    # 14) Build MemorySegmentReport list with clamped interval-union occupancy.
    segments: list[MemorySegmentReport] = []
    for i, seg in enumerate(ordered_segs):
        size = seg_sizes[i]
        raw_occupied = _merge_interval_bytes(seg_intervals[i])
        occupied_bytes = max(0, min(size, raw_occupied)) if size > 0 else 0
        if size > 0:
            pct = round((occupied_bytes / size) * 100.0, 2)
            occupancy_pct = max(0.0, min(100.0, pct))
        else:
            occupancy_pct = 0.0

        segments.append(
            MemorySegmentReport(
                name=seg_names[i],
                usage=sanitize_text(seg.get("usage", "")),
                kind=sanitize_text(seg.get("kind", "")),
                base=seg_bases[i],
                size=size,
                end=seg_ends[i],
                offset=seg_offsets[i],
                tag_count=seg_tag_counts[i],
                occupied_bytes=occupied_bytes,
                occupancy_pct=occupancy_pct,
                overlap_count=len(seg_overlap_syms[i]),
                line_start=seg_lines[i],
                line_end=int(seg.get("line_end", 0)),
                module_name=seg_mod_names[i],
                address_extension=seg_exts[i],
                source=seg_sources[i],
            )
        )

    # 15) Per-scope unmapped address clusters sorted by ascending start.
    unmapped_ranges: list[dict[str, Any]] = []
    for (m_idx, ext), scope_spans in sorted(unmapped_by_scope.items()):
        unmapped_ranges.extend(
            _cluster_unmapped(
                scope_spans,
                module_name=mod_name_by_idx.get(m_idx, ""),
                address_extension=ext,
            )
        )
    unmapped_ranges.sort(
        key=lambda c: (
            int(c["start"]),
            int(c["end"]),
            str(c.get("module_name", "")),
            int(c.get("address_extension", 0)),
        )
    )

    # 16) Build SymbolReport list carrying all v1.2 fields.
    symbols: list[SymbolReport] = []
    for idx, sym in enumerate(raw_symbols):
        sym_name = sanitize_text(sym.get("name", ""))
        mod_idx = _sym_mod_idx(sym)
        length = sym.get("length")
        if scoped_sym_groups is not None:
            raw_grps = scoped_sym_groups.get((mod_idx, sym_name), ())
        else:
            raw_grps = sym_groups.get(sym_name, ())
        if scoped_sym_funcs is not None:
            raw_fns = scoped_sym_funcs.get((mod_idx, sym_name), ())
        else:
            raw_fns = sym_funcs.get(sym_name, ())
        grp_tuple = tuple(dict.fromkeys(raw_grps))
        fn_tuple = tuple(dict.fromkeys(raw_fns))
        raw_slo = sym.get("symbol_link_offset")
        slo = (
            None
            if (raw_slo is None or isinstance(raw_slo, bool))
            else int(raw_slo)
        )
        symbols.append(
            SymbolReport(
                name=sym_name,
                section=sanitize_text(sym.get("section", "")),
                kind=sanitize_text(sym.get("kind", "")),
                address=sym_raw_addr[idx],
                length=(
                    None
                    if (length is None or isinstance(length, bool))
                    else int(length)
                ),
                datatype=sanitize_text(sym.get("datatype", "")),
                unit=sanitize_text(sym.get("unit", "")),
                lower_limit=sanitize_text(sym.get("lower_limit", "")),
                upper_limit=sanitize_text(sym.get("upper_limit", "")),
                compu_method=sanitize_text(sym.get("compu_method", "")),
                record_layout=sanitize_text(sym.get("record_layout", "")),
                memory_region=sym_region[idx],
                segment_name=sym_seg_name[idx],
                endian=sanitize_text(sym.get("endian", "")),
                access=sanitize_text(sym.get("access", "")),
                virtual=bool(sym.get("virtual", False)),
                symbol_link=sanitize_text(sym.get("symbol_link", "")),
                display_identifier=sanitize_text(sym.get("display_identifier", "")),
                description=sanitize_text(sym.get("description", "")),
                axes=tuple(sym.get("axes") or ()),
                axis_compu_refs=tuple(sym.get("axis_compu_refs") or ()),
                groups=grp_tuple,
                functions=fn_tuple,
                overlap_count=overlap_counts.get(idx, 0),
                overlap_with=overlap_peers.get(idx, ()),
                issue_codes=tuple(sorted(sym_issues[idx])),
                line_start=int(sym.get("line_start", 0)),
                line_end=int(sym.get("line_end", 0)),
                raw_snippet=str(sym.get("raw_snippet", "")),
                module_name=sanitize_text(sym.get("module_name", "")),
                address_extension=_get_addr_ext(sym),
                bit_mask=sym_valid_bitmask[idx],
                bit_operation=sanitize_text(sym.get("bit_operation", "")),
                address_type=sanitize_text(sym.get("address_type", "DIRECT")) or "DIRECT",
                symbol_link_offset=slo,
                axis_refs=tuple(sym.get("axis_refs") or ()),
                overlap_severity=overlap_severity_map.get(idx, ""),
                size_unknown=bool(sym.get("size_unknown", False)),
                size_reason=sanitize_text(sym.get("size_reason", "")),
            )
        )

    # 17) Build CompuMethodReport list, check MISSING_COMPU_TAB, and emit ORPHAN_COMPU.
    compu_methods: list[CompuMethodReport] = []
    for (cm_mod_idx, cm_key), cm_data in eff_compu.items():
        cm_name = sanitize_text(cm_data.get("name", cm_key))
        ref_count = compu_ref_counts.get((cm_mod_idx, cm_key), 0)
        unused = ref_count == 0
        line_start = int(cm_data.get("line_start", 0))
        line_end = int(cm_data.get("line_end", 0))
        cm_mod_name = sanitize_text(cm_data.get("module_name", ""))

        # Validate COMPU_TAB_REF and STATUS_STRING_REF within same module.
        tab_refs_to_check: list[tuple[str, str]] = []
        ct_ref = str(cm_data.get("compu_tab_ref", "")).strip()
        ss_ref = str(cm_data.get("status_string_ref", "")).strip()
        if ct_ref:
            tab_refs_to_check.append(("COMPU_TAB_REF", ct_ref))
        if ss_ref and ss_ref != ct_ref:
            tab_refs_to_check.append(("STATUS_STRING_REF", ss_ref))
        if not tab_refs_to_check:
            legacy_tab = str(cm_data.get("tab_ref", "")).strip()
            if legacy_tab:
                tab_refs_to_check.append(("COMPU_TAB_REF", legacy_tab))

        for ref_kind, t_ref in tab_refs_to_check:
            resolved_tab = _resolve_key(eff_tabs, cm_mod_idx, t_ref, use_strict_tabs)
            if resolved_tab is not None:
                tab_ref_counts[resolved_tab] += 1
            else:
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="MISSING_COMPU_TAB",
                        symbol=cm_name,
                        address=None,
                        line=line_start or None,
                        message=sanitize_text(
                            f"COMPU_METHOD '{cm_name}' {ref_kind} references undefined "
                            f"conversion table '{t_ref}'."
                        ),
                    )
                )

        raw_coeffs = cm_data.get("coeffs")
        clean_coeffs: tuple[float, ...] = ()
        if raw_coeffs:
            parsed_coeffs: list[float] = []
            coeffs_valid = True
            for val in raw_coeffs:
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    coeffs_valid = False
                    break
                fval = float(val)
                if not math.isfinite(fval):
                    coeffs_valid = False
                    break
                parsed_coeffs.append(fval)
            if coeffs_valid:
                clean_coeffs = tuple(parsed_coeffs)
        cm_conv_type = sanitize_text(cm_data.get("conversion_type", ""))
        if (
            cm_conv_type.upper() == "RAT_FUNC"
            and len(clean_coeffs) == 6
            and clean_coeffs[3] == 0.0
            and clean_coeffs[4] == 0.0
            and clean_coeffs[5] == 0.0
        ):
            findings.append(
                AuditFinding(
                    severity="ERROR",
                    code="RAT_FUNC_ZERO_DENOM",
                    symbol=cm_name,
                    address=None,
                    line=line_start or None,
                    message=sanitize_text(
                        f"COMPU_METHOD '{cm_name}' RAT_FUNC defines degenerate zero "
                        f"denominator (d=e=f=0)."
                    ),
                )
            )
        compu_methods.append(
            CompuMethodReport(
                name=cm_name,
                conversion_type=cm_conv_type,
                format_str=sanitize_text(cm_data.get("format_str", "")),
                unit=sanitize_text(cm_data.get("unit", "")),
                formula_summary=sanitize_text(cm_data.get("formula_summary", "")),
                tab_ref=sanitize_text(cm_data.get("tab_ref", "")),
                tab_entries=tuple(cm_data.get("tab_entries") or ()),
                ref_count=ref_count,
                unused=unused,
                line_start=line_start,
                line_end=line_end,
                raw_snippet=str(cm_data.get("raw_snippet", "")),
                module_name=cm_mod_name,
                coeffs=clean_coeffs,
            )
        )
        if unused:
            findings.append(
                AuditFinding(
                    severity="INFO",
                    code="ORPHAN_COMPU",
                    symbol=cm_name,
                    address=None,
                    line=line_start or None,
                    message=sanitize_text(
                        f"COMPU_METHOD '{cm_name}' has zero references in its module."
                    ),
                )
            )

    # 18) Emit ORPHAN_COMPU_TAB for unreferenced conversion tables.
    for (t_mod_idx, t_key), t_data in eff_tabs.items():
        if tab_ref_counts.get((t_mod_idx, t_key), 0) == 0:
            t_name = sanitize_text(t_data.get("name", t_key))
            t_sec = sanitize_text(t_data.get("section", "COMPU_TAB")) or "COMPU_TAB"
            t_line = int(t_data.get("line_start", 0))
            findings.append(
                AuditFinding(
                    severity="INFO",
                    code="ORPHAN_COMPU_TAB",
                    symbol=t_name,
                    address=None,
                    line=t_line or None,
                    message=sanitize_text(
                        f"{t_sec} '{t_name}' is not referenced by any COMPU_METHOD."
                    ),
                )
            )

    # 19) Build RecordLayoutReport list and emit ORPHAN_LAYOUT.
    record_layouts: list[RecordLayoutReport] = []
    for (rl_mod_idx, rl_key), rl_data in eff_layouts.items():
        rl_name = sanitize_text(rl_data.get("name", rl_key))
        ref_count = layout_ref_counts.get((rl_mod_idx, rl_key), 0)
        unused = ref_count == 0
        line_start = int(rl_data.get("line_start", 0))
        line_end = int(rl_data.get("line_end", 0))
        rl_mod_name = sanitize_text(rl_data.get("module_name", ""))
        record_layouts.append(
            RecordLayoutReport(
                name=rl_name,
                deposit_summary=sanitize_text(rl_data.get("deposit_summary", "")),
                byte_order=sanitize_text(rl_data.get("byte_order", "")),
                fields=tuple(rl_data.get("fields") or ()),
                ref_count=ref_count,
                unused=unused,
                line_start=line_start,
                line_end=line_end,
                raw_snippet=str(rl_data.get("raw_snippet", "")),
                module_name=rl_mod_name,
            )
        )
        if unused:
            findings.append(
                AuditFinding(
                    severity="INFO",
                    code="ORPHAN_LAYOUT",
                    symbol=rl_name,
                    address=None,
                    line=line_start or None,
                    message=sanitize_text(
                        f"RECORD_LAYOUT '{rl_name}' has zero references in its module."
                    ),
                )
            )

    # 20) Populate uncapped audit statistics when requested.
    if audit_stats is not None:
        audit_stats["total_overlap_pairs"] = overlap_stats["total_overlap_pairs"]
        audit_stats["total_error_overlap_pairs"] = overlap_stats["total_error_overlap_pairs"]
        audit_stats["total_warning_overlap_pairs"] = overlap_stats["total_warning_overlap_pairs"]
        audit_stats["total_alias_pairs"] = overlap_stats["total_alias_pairs"]
        audit_stats["total_parse_errors"] = effective_parse_total
        audit_stats["actionable_overlap_symbols"] = overlap_stats["actionable_overlap_symbols"]
        audit_stats["alias_overlap_symbols"] = overlap_stats["alias_overlap_symbols"]

    # 21) Deterministic 5-tuple finding ordering.
    findings.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 9),
            f.code,
            f.symbol,
            f.line or 0,
            f.message,
        )
    )

    if summary_out is not None:
        summary_out["audit_summary"] = build_audit_summary_v2(
            findings,
            symbols,
            record_layouts,
            overlap_detail=overlap_detail,
            extra_symbols=extra_span_symbols or None,
            total_seg_overlap_pairs=total_seg_overlap_pairs,
            effective_parse_total=effective_parse_total,
        )

    return (
        segments,
        unmapped_ranges,
        symbols,
        compu_methods,
        record_layouts,
        findings,
    )


# ---------------------------------------------------------------------------
# Node 5: analyze_a2l
# ---------------------------------------------------------------------------


def analyze_a2l(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_A2L_BYTES,
    use_cache: bool = True,
) -> A2LReport:
    """Validate, parse, and audit an ASAP2 A2L file into an A2LReport."""
    t0 = time.perf_counter()

    resolved_path, _stat_size = validate_input_path(path, max_bytes=max_bytes)

    with resolved_path.open("rb") as fh:
        fd_st = os.fstat(fh.fileno())
        if not stat.S_ISREG(fd_st.st_mode):
            raise ValueError(
                f"A2L path is not a regular file: {sanitize_text(str(resolved_path))}"
            )
        raw_bytes = fh.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"A2L file exceeds size limit of {max_bytes} bytes")

    size_bytes = len(raw_bytes)
    content_hash: str | None = None
    if use_cache and not is_cache_disabled():
        content_hash = compute_content_hash(raw_bytes)
        cached = get_cached_report(
            content_hash,
            resolved_path=resolved_path,
            size_bytes=size_bytes,
        )
        if cached is not None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            cached.parse_ms = (
                round(elapsed_ms, 1)
                if math.isfinite(elapsed_ms) and elapsed_ms >= 0.0
                else 0.0
            )
            return cached

    raw_text, encoding_errors = detect_binary_or_utf16(raw_bytes)
    if raw_text.startswith("\ufeff"):
        raw_text = raw_text[1:]
    raw_text = raw_text.replace("\r\n", "\n").replace("\r", "\n")

    if not raw_text:
        file_lines: list[str] = []
    else:
        file_lines = raw_text.split("\n")
        if raw_text.endswith("\n"):
            file_lines.pop()
    line_count = len(file_lines)

    comment_stats: dict[str, int] = {}
    clean_text, comment_errors = strip_a2l_comments(
        raw_text, error_stats=comment_stats
    )
    includes = extract_includes(clean_text)

    tree_stats: dict[str, int] = {}
    sections, tree_errors, section_counts = build_section_tree(
        clean_text, error_stats=tree_stats
    )
    flat_sections = flatten_sections(sections)

    metadata = extract_metadata(clean_text, flat_sections, comments_stripped=True)
    mod_common: dict[str, str] = dict(metadata.get("mod_common") or {})
    mod_par: dict[str, Any] = dict(metadata.get("mod_par") or {})
    modules_meta: list[dict[str, Any]] = list(metadata.get("modules") or [])

    diagnostics: list[ParserDiagnostic] = []
    seg_defs = extract_memory_segments(flat_sections, diagnostics=diagnostics)

    scoped_defs: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    compu_methods_raw, compu_tabs_raw, record_layouts_raw = extract_compu_and_layouts(
        flat_sections,
        file_lines,
        diagnostics=diagnostics,
        scoped_out=scoped_defs,
    )
    raw_symbols = extract_symbols(
        flat_sections,
        file_lines,
        mod_common,
        compu_methods_raw,
        record_layouts_raw,
        diagnostics=diagnostics,
        modules_meta=modules_meta,
        scoped_compu=scoped_defs.get("compu_methods"),
        scoped_layouts=scoped_defs.get("record_layouts"),
    )

    scoped_hier: dict[str, dict[tuple[int, str], list[str]]] = {}
    groups, functions, sym_groups, sym_funcs = extract_hierarchy(
        flat_sections, scoped_maps_out=scoped_hier
    )
    protocol = extract_protocol(flat_sections, section_counts)

    parse_errors = [*encoding_errors, *tree_errors, *comment_errors]
    diag_parse_count = sum(
        1 for d in diagnostics if d.code in ("PARSE_ERROR", "MALFORMED_BLOCK")
    )
    parse_error_total = (
        len(encoding_errors)
        + tree_stats.get("total", len(tree_errors))
        + comment_stats.get("total", len(comment_errors))
        + diag_parse_count
    )

    stats_out: dict[str, int] = {}
    summary_out: dict[str, Any] = {}
    (
        segments,
        unmapped_ranges,
        symbols,
        compu_methods,
        record_layouts,
        findings,
    ) = audit_a2l_data(
        raw_symbols=raw_symbols,
        seg_defs=seg_defs,
        groups=groups,
        functions=functions,
        sym_groups=sym_groups,
        sym_funcs=sym_funcs,
        compu_methods_raw=compu_methods_raw,
        record_layouts_raw=record_layouts_raw,
        parse_errors=parse_errors,
        compu_tabs_raw=compu_tabs_raw,
        scoped_compu=scoped_defs.get("compu_methods"),
        scoped_tabs=scoped_defs.get("compu_tabs"),
        scoped_layouts=scoped_defs.get("record_layouts"),
        scoped_sym_groups=scoped_hier.get("sym_groups"),
        scoped_sym_funcs=scoped_hier.get("sym_funcs"),
        modules_meta=modules_meta,
        protocol=protocol,
        includes=includes,
        parser_diagnostics=diagnostics,
        parse_error_total=parse_error_total,
        audit_stats=stats_out,
        summary_out=summary_out,
    )

    kind_counter = Counter(sym.kind or sym.section for sym in symbols)
    kind_counts = dict(sorted(kind_counter.items(), key=lambda kv: (-kv[1], kv[0])))

    region_counter = Counter(sym.memory_region for sym in symbols)
    region_counts = dict(sorted(region_counter.items(), key=lambda kv: (-kv[1], kv[0])))

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    parse_ms = (
        round(elapsed_ms, 1)
        if math.isfinite(elapsed_ms) and elapsed_ms >= 0.0
        else 0.0
    )

    audit_summary_val: AuditSummaryV2 | None = summary_out.get("audit_summary")
    report = A2LReport(
        filename=sanitize_text(resolved_path.name),
        path=sanitize_text(str(resolved_path)),
        size_bytes=size_bytes,
        line_count=line_count,
        parse_ms=parse_ms,
        asap2_version=str(metadata.get("asap2_version", "")),
        project_name=str(metadata.get("project_name", "")),
        project_comment=str(metadata.get("project_comment", "")),
        header_comment=str(metadata.get("header_comment", "")),
        header_version=str(metadata.get("header_version", "")),
        project_no=str(metadata.get("project_no", "")),
        module_name=str(metadata.get("module_name", "")),
        mod_common=mod_common,
        mod_par=mod_par,
        section_counts=dict(section_counts),
        kind_counts=kind_counts,
        region_counts=region_counts,
        segments=segments,
        unmapped_ranges=unmapped_ranges,
        symbols=symbols,
        groups=groups,
        functions=functions,
        compu_methods=compu_methods,
        record_layouts=record_layouts,
        protocol=protocol,
        findings=findings,
        total_overlap_pairs=stats_out.get("total_overlap_pairs", 0),
        total_error_overlap_pairs=stats_out.get("total_error_overlap_pairs", 0),
        total_warning_overlap_pairs=stats_out.get("total_warning_overlap_pairs", 0),
        total_alias_pairs=stats_out.get("total_alias_pairs", 0),
        total_parse_errors=stats_out.get("total_parse_errors", 0),
        actionable_overlap_symbols=stats_out.get("actionable_overlap_symbols", 0),
        alias_overlap_symbols=stats_out.get("alias_overlap_symbols", 0),
        audit_summary=audit_summary_val,
    )
    if content_hash is not None:
        store_cached_report(content_hash, report)
    return report
