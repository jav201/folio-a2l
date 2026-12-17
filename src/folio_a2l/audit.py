"""Core audit engine and end-to-end A2L analysis pipeline for folio-a2l.

Pure Python 3.12 standard library only (zero third-party dependencies).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import heapq
import math
import os
import stat
import time
from typing import Any

from folio_a2l.model import (
    A2LReport,
    AuditFinding,
    CompuMethodReport,
    DEFAULT_MAX_A2L_BYTES,
    HierarchyNode,
    MAX_OVERLAP_FINDINGS,
    MAX_OVERLAP_PEERS,
    MAX_PARSE_ERRORS,
    MemorySegmentReport,
    RecordLayoutReport,
    SEVERITY_RANK,
    SymbolReport,
    UNMAPPED_CLUSTER_GAP,
    sanitize_text,
    validate_input_path,
)
from folio_a2l.parser import (
    build_section_tree,
    extract_compu_and_layouts,
    extract_hierarchy,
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

_PARSE_TRUNCATION_MARKERS: tuple[str, ...] = (
    "truncat",
    "omitted",
    "additional",
    "suppress",
    "capped",
    "more parse error",
)


def _span_length(length: int | None) -> int:
    """Return a positive byte span length (>= 1) for address geometry."""
    if length is None or length < 1:
        return 1
    return int(length)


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


def _cluster_unmapped(spans: list[tuple[int, int, str]]) -> list[dict[str, Any]]:
    """Merge unmapped address spans separated by at most UNMAPPED_CLUSTER_GAP."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda item: (item[0], item[1], item[2]))
    clusters: list[dict[str, Any]] = []
    cur_start, cur_end, first_name = ordered[0]
    cur_count = 1
    cur_sample: list[str] = [first_name]

    for s, e, name in ordered[1:]:
        if s <= cur_end + UNMAPPED_CLUSTER_GAP:
            if e > cur_end:
                cur_end = e
            cur_count += 1
            if len(cur_sample) < 4 and name not in cur_sample:
                cur_sample.append(name)
        else:
            clusters.append(
                {
                    "start": cur_start,
                    "end": cur_end,
                    "count": cur_count,
                    "sample": cur_sample,
                }
            )
            cur_start, cur_end = s, e
            cur_count = 1
            cur_sample = [name]

    clusters.append(
        {
            "start": cur_start,
            "end": cur_end,
            "count": cur_count,
            "sample": cur_sample,
        }
    )
    return clusters


def _detect_overlaps(
    spans: list[tuple[int, int, str, int, int | None, str, int]],
) -> tuple[dict[int, int], dict[int, tuple[str, ...]], list[AuditFinding]]:
    """Run O(N log N) sweep-line overlap detection on strictly positive spans.

    Each span tuple is:
        (start, end, name, sym_idx, seg_idx, seg_name, line_start)

    Returns:
        (overlap_counts_by_sym_idx, overlap_peers_by_sym_idx, overlap_findings)
    """
    m = len(spans)
    if m < 2:
        return {}, {}, []

    # Sort deterministically by (start, end, name, sym_idx).
    ordered = sorted(spans, key=lambda item: (item[0], item[1], item[2], item[3]))

    # Exact per-interval overlap count in O(M log M) via endpoint binary search:
    # intervals disjoint from [s_i, e_i) satisfy either e_j <= s_i or s_j >= e_i.
    sorted_starts = [item[0] for item in ordered]
    sorted_ends = sorted(item[1] for item in ordered)

    overlap_counts: dict[int, int] = {}
    total_overlap_degree = 0
    for s, e, _name, sym_idx, _seg_idx, _seg_name, _line in ordered:
        ended_before = bisect_right(sorted_ends, s)
        started_after = m - bisect_left(sorted_starts, e)
        count = (m - 1) - ended_before - started_after
        if count > 0:
            overlap_counts[sym_idx] = count
            total_overlap_degree += count

    total_overlap_pairs = total_overlap_degree // 2
    if total_overlap_pairs == 0:
        return {}, {}, []

    # Sweep-line peer collection (capped at MAX_OVERLAP_PEERS) and finding emission
    # (capped at MAX_OVERLAP_FINDINGS + 1 truncation notice) in strict O(M log M).
    expire_heap: list[tuple[int, int]] = []  # (end, sym_idx)
    active: dict[int, tuple[int, int, str, int]] = {}  # sym_idx -> (s, e, name, line)
    active_by_name: dict[str, int] = {}  # name -> active multiplicity
    needs_peers: dict[int, str] = {}  # sym_idx -> name (while peer_slots < cap)
    peer_slots: dict[int, int] = defaultdict(int)
    peers: dict[int, set[str]] = defaultdict(set)

    findings: list[AuditFinding] = []
    emitted_findings = 0

    for cur_s, cur_e, cur_name, cur_idx, _seg_idx, cur_seg_name, cur_line in ordered:
        # Expire intervals with end <= cur_s (adjacent spans do NOT overlap).
        while expire_heap and expire_heap[0][0] <= cur_s:
            _exp_e, exp_idx = heapq.heappop(expire_heap)
            exp_info = active.pop(exp_idx, None)
            if exp_info is not None:
                exp_name = exp_info[2]
                rem = active_by_name.get(exp_name, 0) - 1
                if rem <= 0:
                    active_by_name.pop(exp_name, None)
                else:
                    active_by_name[exp_name] = rem
            needs_peers.pop(exp_idx, None)

        if active:
            cur_peers = peers[cur_idx]

            # 1) Emit pair findings until MAX_OVERLAP_FINDINGS is reached.
            if emitted_findings < MAX_OVERLAP_FINDINGS:
                for act_s, act_e, act_name, _act_line in active.values():
                    if emitted_findings >= MAX_OVERLAP_FINDINGS:
                        break
                    findings.append(
                        AuditFinding(
                            severity="WARNING",
                            code="ADDR_OVERLAP",
                            symbol=cur_name,
                            address=cur_s,
                            line=cur_line or None,
                            message=sanitize_text(
                                f"Symbol '{cur_name}' [0x{cur_s:08X}..0x{cur_e:08X}) "
                                f"overlaps '{act_name}' [0x{act_s:08X}..0x{act_e:08X}) "
                                f"in {cur_seg_name}"
                            ),
                        )
                    )
                    emitted_findings += 1

            # 2) Feed cur_name to active symbols that still need peers.
            # Each symbol stays in needs_peers for at most MAX_OVERLAP_PEERS updates.
            done_active: list[int] = []
            for act_idx, act_name in needs_peers.items():
                act_peers = peers[act_idx]
                if len(act_peers) < MAX_OVERLAP_PEERS:
                    act_peers.add(cur_name)
                peer_slots[act_idx] += 1
                if (
                    len(act_peers) >= MAX_OVERLAP_PEERS
                    or peer_slots[act_idx] >= MAX_OVERLAP_PEERS
                ):
                    done_active.append(act_idx)
                if len(cur_peers) < MAX_OVERLAP_PEERS:
                    cur_peers.add(act_name)
            for act_idx in done_active:
                needs_peers.pop(act_idx, None)

            # 3) Top up cur_peers from active_by_name (at most O(MAX_OVERLAP_PEERS) steps).
            if len(cur_peers) < MAX_OVERLAP_PEERS:
                for pname in active_by_name:
                    if pname not in cur_peers:
                        cur_peers.add(pname)
                        if len(cur_peers) >= MAX_OVERLAP_PEERS:
                            break
                peer_slots[cur_idx] = len(cur_peers)
            else:
                peer_slots[cur_idx] = MAX_OVERLAP_PEERS

        # Insert current interval into active structures.
        heapq.heappush(expire_heap, (cur_e, cur_idx))
        active[cur_idx] = (cur_s, cur_e, cur_name, cur_line)
        active_by_name[cur_name] = active_by_name.get(cur_name, 0) + 1
        if (
            len(peers[cur_idx]) < MAX_OVERLAP_PEERS
            and peer_slots[cur_idx] < MAX_OVERLAP_PEERS
        ):
            needs_peers[cur_idx] = cur_name

    if total_overlap_pairs > MAX_OVERLAP_FINDINGS:
        omitted = total_overlap_pairs - MAX_OVERLAP_FINDINGS
        findings.append(
            AuditFinding(
                severity="WARNING",
                code="ADDR_OVERLAP",
                symbol="",
                address=None,
                line=None,
                message=sanitize_text(
                    f"Address overlap findings truncated after {MAX_OVERLAP_FINDINGS} "
                    f"warnings ({omitted} additional overlapping pairs omitted)"
                ),
            )
        )

    overlap_peers_sorted: dict[int, tuple[str, ...]] = {
        sym_idx: tuple(sorted(peer_set)[:MAX_OVERLAP_PEERS])
        for sym_idx, peer_set in peers.items()
        if peer_set
    }
    return overlap_counts, overlap_peers_sorted, findings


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
) -> tuple[
    list[MemorySegmentReport],
    list[dict[str, Any]],
    list[SymbolReport],
    list[CompuMethodReport],
    list[RecordLayoutReport],
    list[AuditFinding],
]:
    """Audit extracted A2L symbols, segments, hierarchies, conversions, and layouts."""
    findings: list[AuditFinding] = []

    # Prepare sorted segments and fast segment lookup structures.
    ordered_segs = sorted(seg_defs, key=lambda s: int(s["base"]))
    seg_count = len(ordered_segs)
    seg_bases: list[int] = []
    seg_sizes: list[int] = []
    seg_ends: list[int] = []
    seg_names: list[str] = []
    seg_regions: list[str] = []

    for seg in ordered_segs:
        base = int(seg["base"])
        size = int(seg["size"])
        end = int(seg.get("end", base + size))
        seg_bases.append(base)
        seg_sizes.append(size)
        seg_ends.append(end)
        seg_names.append(str(seg.get("name", "")))
        seg_kind = str(seg.get("kind", "")).strip().upper()
        seg_regions.append(_SEG_KIND_TO_REGION.get(seg_kind, "unknown"))

    segs_disjoint = all(
        seg_bases[i] < seg_ends[i] <= seg_bases[i + 1] for i in range(seg_count - 1)
    ) and (seg_count == 0 or seg_bases[-1] < seg_ends[-1])

    # Pre-assign enclosing lowest-base segment in O((S + N) log S) when segments overlap.
    preassigned_seg: list[int | None] | None = None
    if seg_count > 0 and not segs_disjoint:
        preassigned_seg = [None] * len(raw_symbols)
        addr_order: list[tuple[int, int]] = []
        for s_idx, sym in enumerate(raw_symbols):
            a_val = sym.get("address")
            if a_val is not None:
                addr_order.append((int(a_val), s_idx))
        addr_order.sort()
        active_by_end: list[tuple[int, int]] = []
        active_by_idx: list[int] = []
        expired_seg: set[int] = set()
        seg_ptr = 0
        for addr_int, s_idx in addr_order:
            while seg_ptr < seg_count and seg_bases[seg_ptr] <= addr_int:
                heapq.heappush(active_by_end, (seg_ends[seg_ptr], seg_ptr))
                heapq.heappush(active_by_idx, seg_ptr)
                seg_ptr += 1
            while active_by_end and active_by_end[0][0] <= addr_int:
                _, exp_i = heapq.heappop(active_by_end)
                expired_seg.add(exp_i)
            while active_by_idx and active_by_idx[0] in expired_seg:
                heapq.heappop(active_by_idx)
            if active_by_idx:
                preassigned_seg[s_idx] = active_by_idx[0]

    def _find_segment(addr: int, sym_idx: int) -> int | None:
        if seg_count == 0:
            return None
        if segs_disjoint:
            idx = bisect_right(seg_bases, addr) - 1
            if idx >= 0 and addr < seg_ends[idx]:
                return idx
            return None
        assert preassigned_seg is not None
        return preassigned_seg[sym_idx]

    # Per-segment accumulators.
    seg_tag_counts: list[int] = [0] * seg_count
    seg_intervals: list[list[tuple[int, int]]] = [[] for _ in range(seg_count)]
    seg_overlap_syms: list[set[int]] = [set() for _ in range(seg_count)]

    # Per-symbol audit accumulators.
    num_syms = len(raw_symbols)
    sym_seg_idx: list[int | None] = [None] * num_syms
    sym_seg_name: list[str] = ["(no address)"] * num_syms
    sym_region: list[str] = ["unknown"] * num_syms
    sym_issues: list[set[str]] = [set() for _ in range(num_syms)]

    unmapped_spans: list[tuple[int, int, str]] = []
    positive_overlap_spans: list[tuple[int, int, str, int, int | None, str, int]] = []

    # Reference counters & duplicate tracking.
    seen_lower: dict[str, list[int]] = defaultdict(list)
    compu_ref_counts: Counter[str] = Counter()
    layout_ref_counts: Counter[str] = Counter()
    known_symbol_names: set[str] = set()

    for idx, sym in enumerate(raw_symbols):
        sym_name = str(sym.get("name", ""))
        if sym_name:
            known_symbol_names.add(sym_name)
            seen_lower[sym_name.lower()].append(idx)

        addr = sym.get("address")
        line_start = int(sym.get("line_start", 0))
        span_len = _span_length(sym.get("length"))

        # 1) Segment mapping, occupancy interval clipping, and missing/unmapped checks.
        if addr is None:
            sym_seg_name[idx] = "(no address)"
            sym_region[idx] = "unknown"
            sym_issues[idx].add("MISSING_ADDR")
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="MISSING_ADDR",
                    symbol=sym_name,
                    address=None,
                    line=line_start or None,
                    message=sanitize_text(
                        f"Symbol '{sym_name}' has no ECU address defined"
                    ),
                )
            )
        else:
            addr_int = int(addr)
            matched_idx = _find_segment(addr_int, idx)
            if matched_idx is not None:
                sym_seg_idx[idx] = matched_idx
                sym_seg_name[idx] = seg_names[matched_idx]
                sym_region[idx] = seg_regions[matched_idx]
                seg_tag_counts[matched_idx] += 1

                clipped_s = max(seg_bases[matched_idx], addr_int)
                clipped_e = min(seg_ends[matched_idx], addr_int + span_len)
                if clipped_e > clipped_s:
                    seg_intervals[matched_idx].append((clipped_s, clipped_e))
            else:
                sym_seg_name[idx] = "(unmapped)"
                sym_region[idx] = "unknown"
                sym_issues[idx].add("UNMAPPED_ADDR")
                unmapped_spans.append((addr_int, addr_int + span_len, sym_name))
                findings.append(
                    AuditFinding(
                        severity="WARNING",
                        code="UNMAPPED_ADDR",
                        symbol=sym_name,
                        address=addr_int,
                        line=line_start or None,
                        message=sanitize_text(
                            f"Symbol '{sym_name}' at 0x{addr_int:08X} falls outside "
                            f"all declared memory segments"
                        ),
                    )
                )

            # Strictly positive addresses participate in overlap detection (addr == 0 exempt).
            if addr_int > 0:
                positive_overlap_spans.append(
                    (
                        addr_int,
                        addr_int + span_len,
                        sym_name,
                        idx,
                        matched_idx,
                        sym_seg_name[idx],
                        line_start,
                    )
                )

        # 2) COMPU_METHOD references (symbol + axis_compu_refs).
        missing_cm_for_sym: set[str] = set()
        cm_ref = str(sym.get("compu_method", "")).strip()
        if cm_ref not in _COMPU_SENTINELS:
            if cm_ref in compu_methods_raw:
                compu_ref_counts[cm_ref] += 1
            else:
                sym_issues[idx].add("MISSING_COMPU")
                missing_cm_for_sym.add(cm_ref)
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="MISSING_COMPU",
                        symbol=sym_name,
                        address=addr if addr is None else int(addr),
                        line=line_start or None,
                        message=sanitize_text(
                            f"Symbol '{sym_name}' references undefined COMPU_METHOD "
                            f"'{cm_ref}'"
                        ),
                    )
                )

        for raw_axis_cm in sym.get("axis_compu_refs") or ():
            axis_cm = str(raw_axis_cm).strip()
            if axis_cm in _COMPU_SENTINELS:
                continue
            if axis_cm in compu_methods_raw:
                compu_ref_counts[axis_cm] += 1
            else:
                sym_issues[idx].add("MISSING_COMPU")
                if axis_cm not in missing_cm_for_sym:
                    missing_cm_for_sym.add(axis_cm)
                    findings.append(
                        AuditFinding(
                            severity="ERROR",
                            code="MISSING_COMPU",
                            symbol=sym_name,
                            address=addr if addr is None else int(addr),
                            line=line_start or None,
                            message=sanitize_text(
                                f"Symbol '{sym_name}' axis references undefined "
                                f"COMPU_METHOD '{axis_cm}'"
                            ),
                        )
                    )

        # 3) RECORD_LAYOUT reference.
        rl_ref = str(sym.get("record_layout", "")).strip()
        if rl_ref:
            if rl_ref in record_layouts_raw:
                layout_ref_counts[rl_ref] += 1
            else:
                sym_issues[idx].add("MISSING_LAYOUT")
                findings.append(
                    AuditFinding(
                        severity="ERROR",
                        code="MISSING_LAYOUT",
                        symbol=sym_name,
                        address=addr if addr is None else int(addr),
                        line=line_start or None,
                        message=sanitize_text(
                            f"Symbol '{sym_name}' references undefined RECORD_LAYOUT "
                            f"'{rl_ref}'"
                        ),
                    )
                )

    # 4) Case-insensitive duplicate symbol detection.
    for indices in seen_lower.values():
        if len(indices) <= 1:
            continue
        first_idx = indices[0]
        first_sym = raw_symbols[first_idx]
        first_name = str(first_sym.get("name", ""))
        first_line = int(first_sym.get("line_start", 0))
        sym_issues[first_idx].add("DUPLICATE_SYMBOL")

        for dup_idx in indices[1:]:
            sym_issues[dup_idx].add("DUPLICATE_SYMBOL")
            dup_sym = raw_symbols[dup_idx]
            dup_name = str(dup_sym.get("name", ""))
            dup_addr = dup_sym.get("address")
            dup_line = int(dup_sym.get("line_start", 0))
            findings.append(
                AuditFinding(
                    severity="ERROR",
                    code="DUPLICATE_SYMBOL",
                    symbol=dup_name,
                    address=dup_addr if dup_addr is None else int(dup_addr),
                    line=dup_line or None,
                    message=sanitize_text(
                        f"Duplicate symbol '{dup_name}' conflicts with "
                        f"'{first_name}' (line {first_line})"
                    ),
                )
            )

    # 5) O(N log N) sweep-line overlap detection.
    overlap_counts, overlap_peers, overlap_findings = _detect_overlaps(
        positive_overlap_spans
    )
    findings.extend(overlap_findings)
    for sym_idx, count in overlap_counts.items():
        if count > 0:
            sym_issues[sym_idx].add("ADDR_OVERLAP")
            s_idx = sym_seg_idx[sym_idx]
            if s_idx is not None:
                seg_overlap_syms[s_idx].add(sym_idx)

    # 6) Broken GROUP / FUNCTION member references.
    for node in (*groups, *functions):
        seen_broken: set[str] = set()
        for member in (
            *node.def_chars,
            *node.ref_chars,
            *node.in_meas,
            *node.out_meas,
            *node.ref_meas,
        ):
            if not member or member in known_symbol_names or member in seen_broken:
                continue
            seen_broken.add(member)
            findings.append(
                AuditFinding(
                    severity="WARNING",
                    code="BROKEN_REF",
                    symbol=member,
                    address=None,
                    line=node.line_start or None,
                    message=sanitize_text(
                        f"{node.kind} '{node.name}' references undefined symbol "
                        f"'{member}'"
                    ),
                )
            )

    # 7) Parse errors (bounded at MAX_PARSE_ERRORS + 1 truncation notice).
    if len(parse_errors) <= MAX_PARSE_ERRORS:
        for err_line, err_msg in parse_errors:
            findings.append(
                AuditFinding(
                    severity="ERROR",
                    code="PARSE_ERROR",
                    symbol="",
                    address=None,
                    line=err_line,
                    message=sanitize_text(err_msg),
                )
            )
    elif (
        len(parse_errors) == MAX_PARSE_ERRORS + 1
        and parse_errors[-1][0] is None
        and any(
            marker in str(parse_errors[-1][1]).lower()
            for marker in _PARSE_TRUNCATION_MARKERS
        )
    ):
        for err_line, err_msg in parse_errors:
            findings.append(
                AuditFinding(
                    severity="ERROR",
                    code="PARSE_ERROR",
                    symbol="",
                    address=None,
                    line=err_line,
                    message=sanitize_text(err_msg),
                )
            )
    else:
        for err_line, err_msg in parse_errors[:MAX_PARSE_ERRORS]:
            findings.append(
                AuditFinding(
                    severity="ERROR",
                    code="PARSE_ERROR",
                    symbol="",
                    address=None,
                    line=err_line,
                    message=sanitize_text(err_msg),
                )
            )
        findings.append(
            AuditFinding(
                severity="ERROR",
                code="PARSE_ERROR",
                symbol="",
                address=None,
                line=None,
                message=sanitize_text(
                    f"Parse error findings truncated after {MAX_PARSE_ERRORS} errors"
                ),
            )
        )

    # 8) Build MemorySegmentReport list with clamped interval-union occupancy.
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

        offset_raw = seg.get("offset")
        segments.append(
            MemorySegmentReport(
                name=seg_names[i],
                usage=str(seg.get("usage", "")),
                kind=str(seg.get("kind", "")),
                base=seg_bases[i],
                size=size,
                end=seg_ends[i],
                offset=None if offset_raw is None else int(offset_raw),
                tag_count=seg_tag_counts[i],
                occupied_bytes=occupied_bytes,
                occupancy_pct=occupancy_pct,
                overlap_count=len(seg_overlap_syms[i]),
                line_start=int(seg.get("line_start", 0)),
                line_end=int(seg.get("line_end", 0)),
            )
        )

    # 9) Unmapped address clusters.
    unmapped_ranges = _cluster_unmapped(unmapped_spans)

    # 10) Build SymbolReport list.
    symbols: list[SymbolReport] = []
    for idx, sym in enumerate(raw_symbols):
        sym_name = str(sym.get("name", ""))
        addr = sym.get("address")
        length = sym.get("length")
        grp_tuple = tuple(dict.fromkeys(sym_groups.get(sym_name, ())))
        fn_tuple = tuple(dict.fromkeys(sym_funcs.get(sym_name, ())))
        symbols.append(
            SymbolReport(
                name=sym_name,
                section=str(sym.get("section", "")),
                kind=str(sym.get("kind", "")),
                address=None if addr is None else int(addr),
                length=None if length is None else int(length),
                datatype=str(sym.get("datatype", "")),
                unit=str(sym.get("unit", "")),
                lower_limit=str(sym.get("lower_limit", "")),
                upper_limit=str(sym.get("upper_limit", "")),
                compu_method=str(sym.get("compu_method", "")),
                record_layout=str(sym.get("record_layout", "")),
                memory_region=sym_region[idx],
                segment_name=sym_seg_name[idx],
                endian=str(sym.get("endian", "")),
                access=str(sym.get("access", "")),
                virtual=bool(sym.get("virtual", False)),
                symbol_link=str(sym.get("symbol_link", "")),
                display_identifier=str(sym.get("display_identifier", "")),
                description=str(sym.get("description", "")),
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
            )
        )

    # 11) Build CompuMethodReport list and emit ORPHAN_COMPU info findings.
    compu_methods: list[CompuMethodReport] = []
    for cm_key, cm_data in compu_methods_raw.items():
        cm_name = str(cm_data.get("name", cm_key))
        ref_count = compu_ref_counts.get(cm_key, 0)
        unused = ref_count == 0
        line_start = int(cm_data.get("line_start", 0))
        line_end = int(cm_data.get("line_end", 0))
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
        compu_methods.append(
            CompuMethodReport(
                name=cm_name,
                conversion_type=str(cm_data.get("conversion_type", "")),
                format_str=str(cm_data.get("format_str", "")),
                unit=str(cm_data.get("unit", "")),
                formula_summary=str(cm_data.get("formula_summary", "")),
                tab_ref=str(cm_data.get("tab_ref", "")),
                tab_entries=tuple(cm_data.get("tab_entries") or ()),
                ref_count=ref_count,
                unused=unused,
                line_start=line_start,
                line_end=line_end,
                raw_snippet=str(cm_data.get("raw_snippet", "")),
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
                        f"COMPU_METHOD '{cm_name}' is not referenced by any symbol or axis"
                    ),
                )
            )

    # 12) Build RecordLayoutReport list and emit ORPHAN_LAYOUT info findings.
    record_layouts: list[RecordLayoutReport] = []
    for rl_key, rl_data in record_layouts_raw.items():
        rl_name = str(rl_data.get("name", rl_key))
        ref_count = layout_ref_counts.get(rl_key, 0)
        unused = ref_count == 0
        line_start = int(rl_data.get("line_start", 0))
        line_end = int(rl_data.get("line_end", 0))
        record_layouts.append(
            RecordLayoutReport(
                name=rl_name,
                deposit_summary=str(rl_data.get("deposit_summary", "")),
                byte_order=str(rl_data.get("byte_order", "")),
                fields=tuple(rl_data.get("fields") or ()),
                ref_count=ref_count,
                unused=unused,
                line_start=line_start,
                line_end=line_end,
                raw_snippet=str(rl_data.get("raw_snippet", "")),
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
                        f"RECORD_LAYOUT '{rl_name}' is not referenced by any symbol"
                    ),
                )
            )

    # 13) Deterministic 5-tuple finding ordering.
    findings.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 9),
            f.code,
            f.symbol,
            f.line or 0,
            f.message,
        )
    )

    return (
        segments,
        unmapped_ranges,
        symbols,
        compu_methods,
        record_layouts,
        findings,
    )


def analyze_a2l(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_A2L_BYTES,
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
    raw_text = raw_bytes.decode("utf-8", errors="replace")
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

    clean_text, comment_errors = strip_a2l_comments(raw_text)
    sections, tree_errors, section_counts = build_section_tree(clean_text)
    flat_sections = flatten_sections(sections)

    metadata = extract_metadata(clean_text, flat_sections)
    mod_common: dict[str, str] = dict(metadata.get("mod_common") or {})
    mod_par: dict[str, Any] = dict(metadata.get("mod_par") or {})

    seg_defs = extract_memory_segments(flat_sections)
    compu_methods_raw, _compu_tabs_raw, record_layouts_raw = extract_compu_and_layouts(
        flat_sections, file_lines
    )
    raw_symbols = extract_symbols(
        flat_sections,
        file_lines,
        mod_common,
        compu_methods_raw,
        record_layouts_raw,
    )
    groups, functions, sym_groups, sym_funcs = extract_hierarchy(flat_sections)
    protocol = extract_protocol(flat_sections, section_counts)

    parse_errors = [*tree_errors, *comment_errors]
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

    return A2LReport(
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
    )
