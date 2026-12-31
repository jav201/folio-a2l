"""Deterministic untruncated audit accounting, root-cause clustering, and 5-domain gates.

Pure Python 3.12 standard library + ``folio_a2l.model`` only (zero imports of
``textual``, ``folio``, or ``s19_app``; zero file or terminal I/O).
"""

from __future__ import annotations

from collections import Counter, defaultdict
import re
from typing import Any

from folio_a2l.model import (
    AUDIT_DOMAIN_ORDER,
    MAX_ACTIONABLE_CLUSTERS,
    SEVERITY_RANK,
    ActionableCluster,
    AuditFinding,
    AuditSummaryV2,
    DomainGate,
    RecordLayoutReport,
    SymbolReport,
    sanitize_text,
)

__all__ = [
    "OVERLAP_CODE_SEVERITY",
    "build_audit_summary_v2",
    "classify_finding_domain",
    "merge_firmware_audit_into_summary",
]

OVERLAP_CODE_SEVERITY: dict[str, str] = {
    "ADDR_OVERLAP_PARTIAL": "ERROR",
    "ADDR_OVERLAP_BITFIELD_RW": "WARNING",
    "ADDR_OVERLAP_CAL_EXACT": "WARNING",
    "ADDR_OVERLAP_PARTIAL_MEAS": "WARNING",
    "ADDR_BITFIELD_VIEW": "INFO",
    "ADDR_OVERLAP_ALIAS": "INFO",
    "ADDR_SUBVIEW": "INFO",
}

_CAPPED_NON_OVERLAP_SEVERITY: dict[str, str] = {
    "SEGMENT_OVERLAP": "WARNING",
    "PARSE_ERROR": "ERROR",
}

_CAL_SANITY_CODES: frozenset[str] = frozenset(
    {
        "CROSS_S19_ALL_FF_ERASED",
        "CROSS_S19_FLOAT_NAN_INF",
        "CROSS_S19_INVALID_ENUM",
        "CROSS_S19_VALUE_OUT_OF_LIMITS",
        "CROSS_S19_AXIS_NOT_MONOTONIC",
    }
)

_DATATYPE_BYTES: dict[str, int] = {
    "UBYTE": 1,
    "SBYTE": 1,
    "UWORD": 2,
    "SWORD": 2,
    "ULONG": 4,
    "SLONG": 4,
    "A_UINT64": 8,
    "A_INT64": 8,
    "FLOAT16_IEEE": 2,
    "FLOAT32_IEEE": 4,
    "FLOAT64_IEEE": 8,
}

_NO_AXIS_RAW_RE = re.compile(
    r"^\s*NO_AXIS_PTS_([XYZ45])\s+(\d+)\s+([A-Z0-9_]+)", re.IGNORECASE
)
_NO_AXIS_SUM_RE = re.compile(
    r"\bNO_AXIS_PTS_([XYZ45])\s*:\s*([A-Z0-9_]+)", re.IGNORECASE
)
_QUOTED_SYMBOL_RE = re.compile(r"'([^']+)'")
_MAX_AFFECTED_SYMBOLS: int = 16
_MAX_SAMPLE_FINDINGS: int = 5
_MAX_FORENSIC_HINTS: int = 4


def classify_finding_domain(code: str) -> str:
    """Map any folio-a2l finding code deterministically to one of the 5 audit domains."""
    clean = (code or "").strip().upper()
    if clean in OVERLAP_CODE_SEVERITY or clean.startswith(
        ("ADDR_OVERLAP_", "A2L_OVERLAP_", "ADDR_SUBVIEW", "ADDR_BITFIELD_VIEW")
    ):
        return "A2L_OVERLAPS"
    if clean.startswith("FW_"):
        return "FIRMWARE"
    if clean in _CAL_SANITY_CODES:
        return "CAL_SANITY"
    if clean.startswith("CROSS_"):
        return "CROSS_FORENSICS"
    return "A2L_STRUCTURE"


def _layout_header_bytes(
    layout_name: str,
    module_name: str,
    layout_map: dict[tuple[str, str], RecordLayoutReport],
    layout_fallback: dict[str, RecordLayoutReport],
) -> int:
    """Return total byte width of NO_AXIS_PTS_* inline header fields for a layout."""
    if not layout_name:
        return 0
    rl = layout_map.get((module_name, layout_name)) or layout_fallback.get(layout_name)
    if rl is None:
        return 0
    total = 0
    found_raw = False
    for line in rl.fields:
        m_raw = _NO_AXIS_RAW_RE.match(line)
        if m_raw:
            found_raw = True
            total += _DATATYPE_BYTES.get(m_raw.group(3).upper(), 0)
    if not found_raw:
        for line in rl.fields:
            for m_sum in _NO_AXIS_SUM_RE.finditer(line):
                total += _DATATYPE_BYTES.get(m_sum.group(2).upper(), 0)
    return total


def _pair_linker_gap_forensics(
    a: SymbolReport,
    b: SymbolReport,
    layout_map: dict[tuple[str, str], RecordLayoutReport],
    layout_fallback: dict[str, RecordLayoutReport],
) -> tuple[str | None, int, tuple[str, ...]]:
    """Compute A2L-only linker-gap overrun forensics for a partial overlap pair.

    Returns ``(overrunning_symbol_name, overrun_bytes, hints)``.
    """
    if a.address is None or b.address is None or a.length is None or b.length is None:
        return (None, 0, ())
    if a.length <= 0 or b.length <= 0:
        return (None, 0, ())

    first, second = (a, b) if (a.address, -(a.length or 0), a.name) <= (
        b.address,
        -(b.length or 0),
        b.name,
    ) else (b, a)
    assert first.address is not None and second.address is not None
    assert first.length is not None and second.length is not None

    gap = second.address - first.address
    overrun = (first.address + first.length) - second.address
    if overrun <= 0:
        return (first.name, 0, ())

    hdr_bytes = _layout_header_bytes(
        first.record_layout, first.module_name, layout_map, layout_fallback
    )
    a2l_payload = max(0, first.length - hdr_bytes)
    actual_payload = gap - hdr_bytes
    hints: list[str] = []

    if gap == 0:
        hints.append(
            sanitize_text(
                f"Same start address (0 B gap) between '{first.name}' ({first.length} B) "
                f"and '{second.name}' ({second.length} B) — likely C union or stale layout."
            )
        )
    elif (
        actual_payload > 0
        and a2l_payload > 0
        and a2l_payload % actual_payload == 0
        and (a2l_payload // actual_payload) in (2, 4)
    ):
        ratio = a2l_payload // actual_payload
        hints.append(
            sanitize_text(
                f"EXACT {ratio}x payload mismatch on '{first.name}': gap={gap} B "
                f"({hdr_bytes} B hdr + {actual_payload} B payload) vs A2L {first.length} B "
                f"({hdr_bytes} B hdr + {a2l_payload} B payload) — suspect datatype width "
                f"({ratio}x) or axis dimension ({ratio}x)."
            )
        )
    elif hdr_bytes > 0 and overrun == hdr_bytes:
        hints.append(
            sanitize_text(
                f"Overrun ({overrun} B) on '{first.name}' equals NO_AXIS_PTS header "
                f"({hdr_bytes} B) — C object may lack inline count header."
            )
        )
    elif second.length > 0 and gap == second.length:
        hints.append(
            sanitize_text(
                f"Exact sibling-sized linker gap ({gap} B == '{second.name}' size) — "
                f"indicates '{first.name}' is {gap} B in ELF, not {first.length} B."
            )
        )

    return (first.name, overrun, tuple(hints))


def _extract_peer_from_finding(finding: AuditFinding) -> str:
    """Best-effort fallback to extract the peer symbol name from an overlap finding message."""
    quoted = _QUOTED_SYMBOL_RE.findall(finding.message)
    for token in quoted:
        if token and token != finding.symbol:
            return token
    return ""


def _sort_and_number_clusters(
    clusters: list[ActionableCluster],
    *,
    prefix: str,
) -> tuple[ActionableCluster, ...]:
    """Deterministically rank, cap, and assign sequential cluster IDs."""
    clusters.sort(
        key=lambda c: (
            SEVERITY_RANK.get(c.severity, 9),
            -c.raw_finding_count,
            c.addr_start if c.addr_start is not None else -1,
            c.code,
            c.primary_symbol,
            c.headline,
        )
    )
    capped = clusters[:MAX_ACTIONABLE_CLUSTERS]
    numbered: list[ActionableCluster] = []
    for idx, cl in enumerate(capped, 1):
        # Always normalize sequential IDs so ordering and IDs match deterministically.
        effective_prefix = "P" if cl.root_cause_tag.startswith("PATTERN:") else prefix
        cid = f"{effective_prefix}-{idx:03d}"
        numbered.append(
            ActionableCluster(
                cluster_id=cid,
                severity=cl.severity,
                domain=cl.domain,
                code=cl.code,
                root_cause_tag=cl.root_cause_tag,
                headline=cl.headline,
                primary_symbol=cl.primary_symbol,
                record_layout=cl.record_layout,
                addr_start=cl.addr_start,
                addr_end=cl.addr_end,
                raw_finding_count=cl.raw_finding_count,
                affected_symbols=cl.affected_symbols,
                forensics_summary=cl.forensics_summary,
                sample_findings=cl.sample_findings,
            )
        )
    return tuple(numbered)


def _build_overlap_clusters(
    *,
    mode: str,
    raw_counts_by_code: dict[str, int],
    symbols: list[SymbolReport],
    extra_symbols: dict[int, SymbolReport] | None,
    layout_map: dict[tuple[str, str], RecordLayoutReport],
    layout_fallback: dict[str, RecordLayoutReport],
    overlap_findings: list[AuditFinding],
    overlap_detail: dict[str, Any] | None,
) -> list[ActionableCluster]:
    """Build island or pattern clusters for all active overlap codes."""
    sym_lookup: dict[int, SymbolReport] = {idx: sym for idx, sym in enumerate(symbols)}
    if extra_symbols:
        sym_lookup.update(extra_symbols)

    # Index symbols (including INSTANCE/BLOB spans) by (module_name, address_extension, name).
    sym_idx_by_scope_name: dict[tuple[str, int, str], list[int]] = defaultdict(list)
    sym_idx_by_name: dict[str, list[int]] = defaultdict(list)
    for idx, sym in sorted(sym_lookup.items()):
        if sym.name:
            sym_idx_by_scope_name[(sym.module_name, sym.address_extension, sym.name)].append(idx)
            sym_idx_by_name[sym.name].append(idx)

    # Collect structured witnesses per (sev, code).
    witnesses_by_code: dict[str, list[tuple[int | None, int | None, AuditFinding]]] = defaultdict(list)
    err_extra_edges: list[tuple[int, int]] = []
    sym_err_cnt: dict[int, int] = {}
    sym_warn_cnt: dict[int, int] = {}
    sym_info_cnt: dict[int, int] = {}
    sym_act_codes: dict[int, set[str]] = {}
    sym_info_codes: dict[int, set[str]] = {}
    act_peers_by_sym: dict[int, set[str]] = {}
    info_peers_by_sym: dict[int, set[str]] = {}

    if overlap_detail is not None:
        for sev, code, a_idx, b_idx, finding in overlap_detail.get("witnesses", ()):
            if code in OVERLAP_CODE_SEVERITY:
                witnesses_by_code[code].append((a_idx, b_idx, finding))
        err_extra_edges = list(overlap_detail.get("err_extra_edges", ()))
        sym_err_cnt = overlap_detail.get("sym_err_cnt", {})
        sym_warn_cnt = overlap_detail.get("sym_warn_cnt", {})
        sym_info_cnt = overlap_detail.get("sym_info_cnt", {})
        sym_act_codes = overlap_detail.get("sym_codes", {})
        sym_info_codes = overlap_detail.get("sym_info_codes", {})
        act_peers_by_sym = overlap_detail.get("act_peers_by_sym", {})
        info_peers_by_sym = overlap_detail.get("info_peers_by_sym", {})
    else:
        # Fallback when invoked directly without internal _detect_overlaps_impl metadata.
        for f in overlap_findings:
            if f.code not in OVERLAP_CODE_SEVERITY:
                continue
            a_candidates = sym_idx_by_name.get(f.symbol, ())
            a_idx = a_candidates[0] if a_candidates else None
            peer_nm = _extract_peer_from_finding(f)
            b_candidates = sym_idx_by_name.get(peer_nm, ()) if peer_nm else ()
            b_idx = b_candidates[0] if b_candidates else None
            witnesses_by_code[f.code].append((a_idx, b_idx, f))

    clusters: list[ActionableCluster] = []
    ordered_codes = sorted(
        (c for c in OVERLAP_CODE_SEVERITY if raw_counts_by_code.get(c, 0) > 0),
        key=lambda c: (SEVERITY_RANK[OVERLAP_CODE_SEVERITY[c]], c),
    )

    for code in ordered_codes:
        sev = OVERLAP_CODE_SEVERITY[code]
        exact_code_total = raw_counts_by_code[code]
        code_witnesses = witnesses_by_code.get(code, [])

        # Determine participating symbol indices from metadata and witnesses.
        participating: set[int] = set()
        if overlap_detail is not None:
            if sev == "ERROR":
                for s_idx, cnt in sym_err_cnt.items():
                    if cnt > 0 and s_idx in sym_lookup:
                        participating.add(s_idx)
            elif sev == "WARNING":
                for s_idx, codes_set in sym_act_codes.items():
                    if code in codes_set and s_idx in sym_lookup:
                        participating.add(s_idx)
            else:
                for s_idx, codes_set in sym_info_codes.items():
                    if code in codes_set and s_idx in sym_lookup:
                        participating.add(s_idx)
        for a_idx, b_idx, _f in code_witnesses:
            if a_idx is not None and a_idx in sym_lookup:
                participating.add(a_idx)
            if b_idx is not None and b_idx in sym_lookup:
                participating.add(b_idx)
        if code == "ADDR_OVERLAP_PARTIAL":
            for a_idx, b_idx in err_extra_edges:
                if a_idx in sym_lookup:
                    participating.add(a_idx)
                if b_idx in sym_lookup:
                    participating.add(b_idx)

        # Pattern mode collapses WARNING / INFO overlap codes into one bucket per code;
        # ERROR overlaps ALWAYS stay split by connected-component island.
        if mode == "pattern" and sev != "ERROR":
            sym_names_all = sorted(
                {sym_lookup[i].name for i in participating if sym_lookup[i].name}
                | {
                    nm
                    for _a, _b, f in code_witnesses
                    for nm in (f.symbol, _extract_peer_from_finding(f))
                    if nm
                }
            )
            addrs = [sym_lookup[i].address for i in participating if sym_lookup[i].address is not None]
            ends = [
                sym_lookup[i].address + (sym_lookup[i].length or 0)
                for i in participating
                if sym_lookup[i].address is not None
            ]
            if not addrs:
                addrs = [f.address for _a, _b, f in code_witnesses if f.address is not None]
                ends = list(addrs)
            rl = next(
                (sym_lookup[i].record_layout for i in sorted(participating) if sym_lookup[i].record_layout),
                "",
            )
            sample_f = tuple(f for _a, _b, f in code_witnesses[:_MAX_SAMPLE_FINDINGS])
            clusters.append(
                ActionableCluster(
                    cluster_id="",
                    severity=sev,
                    domain="A2L_OVERLAPS",
                    code=code,
                    root_cause_tag=f"PATTERN:{code}",
                    headline=sanitize_text(
                        f"{exact_code_total} {code} pair(s) across {len(sym_names_all)} symbol(s)"
                    ),
                    primary_symbol=sym_names_all[0] if sym_names_all else code,
                    record_layout=rl,
                    addr_start=min(addrs) if addrs else None,
                    addr_end=max(ends) if ends else None,
                    raw_finding_count=exact_code_total,
                    affected_symbols=tuple(sym_names_all[:_MAX_AFFECTED_SYMBOLS]),
                    forensics_summary=(
                        sanitize_text(
                            f"Collapsed {exact_code_total} pairwise rows into 1 pattern review bucket."
                        ),
                    ),
                    sample_findings=sample_f,
                )
            )
            continue

        # Island clustering via Union-Find over symbol nodes (int sym_idx, or str fallback).
        parent: dict[int | str, int | str] = {}

        def _find(x: int | str) -> int | str:
            while parent.get(x, x) != x:
                p = parent[x]
                parent[x] = parent.get(p, p)
                x = parent[x]
            return x

        def _union(x: int | str, y: int | str) -> None:
            rx, ry = _find(x), _find(y)
            if rx == ry:
                return
            if (isinstance(rx, str), rx) < (isinstance(ry, str), ry):
                parent[ry] = rx
            else:
                parent[rx] = ry

        for s_idx in sorted(participating):
            parent.setdefault(s_idx, s_idx)

        # Edge deduplication for accurate witnessed counts per component.
        seen_edges: set[tuple[int | str, int | str]] = set()
        witness_edges: list[tuple[int | str, int | str, AuditFinding | None]] = []

        for a_idx, b_idx, finding in code_witnesses:
            na: int | str = a_idx if (a_idx is not None and a_idx in sym_lookup) else (finding.symbol or f"sym:{id(finding)}")
            peer_fallback = _extract_peer_from_finding(finding)
            nb: int | str = b_idx if (b_idx is not None and b_idx in sym_lookup) else (peer_fallback or na)
            parent.setdefault(na, na)
            parent.setdefault(nb, nb)
            if na != nb:
                _union(na, nb)
            ek = (na, nb) if (isinstance(na, str), na) <= (isinstance(nb, str), nb) else (nb, na)
            if ek not in seen_edges:
                seen_edges.add(ek)
                witness_edges.append((na, nb, finding))

        if code == "ADDR_OVERLAP_PARTIAL":
            for a_idx, b_idx in err_extra_edges:
                if a_idx not in sym_lookup or b_idx not in sym_lookup:
                    continue
                parent.setdefault(a_idx, a_idx)
                parent.setdefault(b_idx, b_idx)
                _union(a_idx, b_idx)
                ek = (a_idx, b_idx) if a_idx <= b_idx else (b_idx, a_idx)
                if ek not in seen_edges:
                    seen_edges.add(ek)
                    witness_edges.append((a_idx, b_idx, None))

        # Secondary peer-graph edges so islands beyond the 200-finding cap are still discovered.
        if overlap_detail is not None and participating:
            peers_source = act_peers_by_sym if sev in ("ERROR", "WARNING") else info_peers_by_sym
            for s_idx in sorted(participating):
                peer_names = peers_source.get(s_idx)
                if not peer_names:
                    continue
                s_sym = sym_lookup[s_idx]
                for p_nm in peer_names:
                    cands = sym_idx_by_scope_name.get(
                        (s_sym.module_name, s_sym.address_extension, p_nm), ()
                    )
                    for c_idx in cands:
                        if c_idx != s_idx and c_idx in participating:
                            _union(s_idx, c_idx)

        # Group nodes and witnessed edges by connected-component root.
        comp_nodes: dict[int | str, list[int | str]] = defaultdict(list)
        for node in parent:
            comp_nodes[_find(node)].append(node)

        comp_edges: dict[int | str, list[tuple[int | str, int | str, AuditFinding | None]]] = defaultdict(list)
        for na, nb, finding in witness_edges:
            comp_edges[_find(na)].append((na, nb, finding))

        total_witnessed_for_code = len(witness_edges)
        is_code_truncated = exact_code_total > total_witnessed_for_code

        for root in sorted(comp_nodes.keys(), key=lambda r: (isinstance(r, str), r)):
            nodes = comp_nodes[root]
            edges = comp_edges.get(root, [])
            sym_idxs = sorted(n for n in nodes if isinstance(n, int))

            # Exact pair count for this island.
            if not is_code_truncated and edges:
                comp_raw_cnt = len(edges)
            elif overlap_detail is not None and sym_idxs:
                if sev == "ERROR":
                    deg_sum = sum(sym_err_cnt.get(i, 0) for i in sym_idxs)
                    comp_raw_cnt = max(len(edges), deg_sum // 2, 1)
                elif sev == "WARNING":
                    pure_single = all(
                        len(
                            {
                                c
                                for c in sym_act_codes.get(i, ())
                                if OVERLAP_CODE_SEVERITY.get(c) == "WARNING"
                            }
                        )
                        == 1
                        for i in sym_idxs
                    )
                    if pure_single:
                        deg_sum = sum(sym_warn_cnt.get(i, 0) for i in sym_idxs)
                        comp_raw_cnt = max(len(edges), deg_sum // 2, 1)
                    else:
                        comp_raw_cnt = max(len(edges), 1)
                else:
                    pure_single_info = all(
                        len(sym_info_codes.get(i, ())) == 1 for i in sym_idxs
                    )
                    if pure_single_info:
                        deg_sum = sum(sym_info_cnt.get(i, 0) for i in sym_idxs)
                        comp_raw_cnt = max(len(edges), deg_sum // 2, 1)
                    else:
                        comp_raw_cnt = max(len(edges), 1)
            else:
                comp_raw_cnt = max(len(edges), 1)

            # Collect affected symbol names and address span.
            name_set: set[str] = {sym_lookup[i].name for i in sym_idxs if sym_lookup[i].name}
            for na, nb, f in edges:
                if isinstance(na, str) and na:
                    name_set.add(na)
                if isinstance(nb, str) and nb:
                    name_set.add(nb)
                if f is not None and f.symbol:
                    name_set.add(f.symbol)
            affected_sorted = sorted(name_set)

            addrs = [sym_lookup[i].address for i in sym_idxs if sym_lookup[i].address is not None]
            ends = [
                sym_lookup[i].address + (sym_lookup[i].length or 0)
                for i in sym_idxs
                if sym_lookup[i].address is not None
            ]
            if not addrs:
                addrs = [f.address for _, _, f in edges if f is not None and f.address is not None]
                ends = list(addrs)

            # Forensics + primary symbol selection.
            hints_seen: list[str] = []
            overrunner_votes: Counter[str] = Counter()
            max_overrun = 0
            if sev == "ERROR" and sym_idxs:
                pair_iter: list[tuple[SymbolReport, SymbolReport]] = []
                for na, nb, _f in edges[:64]:
                    if isinstance(na, int) and isinstance(nb, int) and na != nb:
                        pair_iter.append((sym_lookup[na], sym_lookup[nb]))
                if not pair_iter and len(sym_idxs) >= 2:
                    ordered_by_addr = sorted(
                        sym_idxs,
                        key=lambda i: (
                            sym_lookup[i].address if sym_lookup[i].address is not None else -1,
                            sym_lookup[i].name,
                        ),
                    )
                    pair_iter.append((sym_lookup[ordered_by_addr[0]], sym_lookup[ordered_by_addr[1]]))
                for sa, sb in pair_iter:
                    ov_name, ov_bytes, pair_hints = _pair_linker_gap_forensics(
                        sa, sb, layout_map, layout_fallback
                    )
                    if ov_name:
                        overrunner_votes[ov_name] += 1
                    if ov_bytes > max_overrun:
                        max_overrun = ov_bytes
                    for h in pair_hints:
                        if h not in hints_seen and len(hints_seen) < _MAX_FORENSIC_HINTS:
                            hints_seen.append(h)

            if overrunner_votes:
                primary = sorted(
                    overrunner_votes.items(), key=lambda kv: (-kv[1], kv[0])
                )[0][0]
            elif sym_idxs:
                # Highest degree in this island (e.g., container switch word), tie-broken by addr then name.
                deg_map = (
                    sym_err_cnt
                    if sev == "ERROR"
                    else (sym_warn_cnt if sev == "WARNING" else sym_info_cnt)
                )
                edge_deg: Counter[int] = Counter()
                for na, nb, _f in edges:
                    if isinstance(na, int):
                        edge_deg[na] += 1
                    if isinstance(nb, int):
                        edge_deg[nb] += 1
                best_idx = min(
                    sym_idxs,
                    key=lambda i: (
                        -(deg_map.get(i, 0) or edge_deg.get(i, 0)),
                        sym_lookup[i].address if sym_lookup[i].address is not None else (1 << 64),
                        sym_lookup[i].name,
                    ),
                )
                primary = sym_lookup[best_idx].name or (affected_sorted[0] if affected_sorted else code)
            else:
                primary = affected_sorted[0] if affected_sorted else code

            primary_sym_obj = next(
                (sym_lookup[i] for i in sym_idxs if sym_lookup[i].name == primary),
                sym_lookup[sym_idxs[0]] if sym_idxs else None,
            )
            rl = (
                primary_sym_obj.record_layout
                if (primary_sym_obj is not None and primary_sym_obj.record_layout)
                else next((sym_lookup[i].record_layout for i in sym_idxs if sym_lookup[i].record_layout), "")
            )

            peer_cnt = max(1, len(affected_sorted) - 1) if len(affected_sorted) > 1 else comp_raw_cnt
            if sev == "ERROR":
                if max_overrun > 0:
                    headline = sanitize_text(
                        f"{primary} collides with {peer_cnt} peer(s) ({max_overrun} B overrun)"
                    )
                else:
                    headline = sanitize_text(
                        f"{primary} collides with {peer_cnt} peer(s) ({comp_raw_cnt} {code} pair(s))"
                    )
            else:
                headline = sanitize_text(
                    f"{primary} island: {comp_raw_cnt} {code} pair(s) ({len(affected_sorted)} symbol(s))"
                )

            sample_f = tuple(
                f for _, _, f in edges if f is not None
            )[:_MAX_SAMPLE_FINDINGS]

            clusters.append(
                ActionableCluster(
                    cluster_id="",
                    severity=sev,
                    domain="A2L_OVERLAPS",
                    code=code,
                    root_cause_tag=code,
                    headline=headline,
                    primary_symbol=primary,
                    record_layout=rl,
                    addr_start=min(addrs) if addrs else None,
                    addr_end=max(ends) if ends else None,
                    raw_finding_count=comp_raw_cnt,
                    affected_symbols=tuple(affected_sorted[:_MAX_AFFECTED_SYMBOLS]),
                    forensics_summary=tuple(hints_seen[:_MAX_FORENSIC_HINTS]),
                    sample_findings=sample_f,
                )
            )

    return clusters


def _build_non_overlap_clusters(
    *,
    mode: str,
    non_overlap_findings: list[AuditFinding],
    raw_counts_by_code: dict[str, int],
    symbols: list[SymbolReport],
) -> list[ActionableCluster]:
    """Group non-overlap findings into island or pattern clusters."""
    sym_by_name: dict[str, SymbolReport] = {}
    for sym in symbols:
        if sym.name and sym.name not in sym_by_name:
            sym_by_name[sym.name] = sym

    buckets: dict[tuple[str, str, str, str], list[AuditFinding]] = defaultdict(list)
    for f in non_overlap_findings:
        dom = classify_finding_domain(f.code)
        sym_obj = sym_by_name.get(f.symbol) if f.symbol else None
        rl = sym_obj.record_layout if sym_obj is not None else ""
        if f.severity == "ERROR":
            tail = f.symbol if f.symbol else f.code
        elif mode == "pattern":
            tail = dom
        else:
            tail = rl or f.code
        buckets[(f.severity, dom, f.code, tail)].append(f)

    # Track emitted counts per capped non-overlap code so omitted rows are reconciled.
    emitted_non_ovl_by_code = Counter(f.code for f in non_overlap_findings)
    omitted_parse = max(
        0, raw_counts_by_code.get("PARSE_ERROR", 0) - emitted_non_ovl_by_code.get("PARSE_ERROR", 0)
    )
    omitted_seg = max(
        0,
        raw_counts_by_code.get("SEGMENT_OVERLAP", 0)
        - emitted_non_ovl_by_code.get("SEGMENT_OVERLAP", 0),
    )

    parse_reconciled = False
    seg_reconciled = False
    clusters: list[ActionableCluster] = []

    for (sev, dom, code, tail), grp in sorted(
        buckets.items(),
        key=lambda kv: (SEVERITY_RANK.get(kv[0][0], 9), kv[0][1], kv[0][2], kv[0][3]),
    ):
        raw_cnt = len(grp)
        if code == "PARSE_ERROR" and omitted_parse > 0 and not parse_reconciled and tail == "PARSE_ERROR":
            raw_cnt += omitted_parse
            parse_reconciled = True
        elif code == "SEGMENT_OVERLAP" and omitted_seg > 0 and not seg_reconciled:
            raw_cnt += omitted_seg
            seg_reconciled = True

        syms = sorted({f.symbol for f in grp if f.symbol})
        addrs = [f.address for f in grp if f.address is not None]
        rl = next(
            (
                sym_by_name[f.symbol].record_layout
                for f in grp
                if f.symbol and f.symbol in sym_by_name and sym_by_name[f.symbol].record_layout
            ),
            "",
        )
        is_pattern = mode == "pattern" and sev != "ERROR"
        tag = f"PATTERN:{code}" if is_pattern else code

        if raw_cnt == 1:
            headline = grp[0].message
        elif syms:
            headline = sanitize_text(
                f"{code}: {raw_cnt} finding(s) across {len(syms)} symbol(s) ({tail})"
            )
        else:
            headline = sanitize_text(f"{code}: {raw_cnt} finding(s)")

        clusters.append(
            ActionableCluster(
                cluster_id="",
                severity=sev,
                domain=dom,
                code=code,
                root_cause_tag=tag,
                headline=headline,
                primary_symbol=syms[0] if syms else tail,
                record_layout=rl,
                addr_start=min(addrs) if addrs else None,
                addr_end=max(addrs) if addrs else None,
                raw_finding_count=raw_cnt,
                affected_symbols=tuple(syms[:_MAX_AFFECTED_SYMBOLS]),
                forensics_summary=(grp[0].message,),
                sample_findings=tuple(grp[:_MAX_SAMPLE_FINDINGS]),
            )
        )

    # Reconcile any residual omitted PARSE_ERROR / SEGMENT_OVERLAP if no empty-symbol bucket existed.
    if omitted_parse > 0 and not parse_reconciled:
        clusters.append(
            ActionableCluster(
                cluster_id="",
                severity="ERROR",
                domain="A2L_STRUCTURE",
                code="PARSE_ERROR",
                root_cause_tag="PARSE_ERROR",
                headline=sanitize_text(
                    f"PARSE_ERROR: {omitted_parse} additional truncated parse error(s)"
                ),
                primary_symbol="PARSE_ERROR",
                record_layout="",
                addr_start=None,
                addr_end=None,
                raw_finding_count=omitted_parse,
                affected_symbols=(),
                forensics_summary=(
                    sanitize_text(
                        f"{omitted_parse} parse error(s) omitted past the 200-row detail cap."
                    ),
                ),
                sample_findings=(),
            )
        )
    if omitted_seg > 0 and not seg_reconciled:
        clusters.append(
            ActionableCluster(
                cluster_id="",
                severity="WARNING",
                domain="A2L_STRUCTURE",
                code="SEGMENT_OVERLAP",
                root_cause_tag="PATTERN:SEGMENT_OVERLAP" if mode == "pattern" else "SEGMENT_OVERLAP",
                headline=sanitize_text(
                    f"SEGMENT_OVERLAP: {omitted_seg} additional truncated segment overlap(s)"
                ),
                primary_symbol="SEGMENT_OVERLAP",
                record_layout="",
                addr_start=None,
                addr_end=None,
                raw_finding_count=omitted_seg,
                affected_symbols=(),
                forensics_summary=(
                    sanitize_text(
                        f"{omitted_seg} segment overlap(s) omitted past the 200-row detail cap."
                    ),
                ),
                sample_findings=(),
            )
        )

    return clusters


def build_audit_summary_v2(
    findings: list[AuditFinding],
    symbols: list[SymbolReport],
    record_layouts: list[RecordLayoutReport],
    *,
    overlap_detail: dict[str, Any] | None = None,
    extra_symbols: dict[int, SymbolReport] | None = None,
    total_seg_overlap_pairs: int = 0,
    effective_parse_total: int = 0,
) -> AuditSummaryV2:
    """Build exact untruncated accounting, island/pattern clusters, and 5-domain gates."""
    sentinel_count = 0
    non_sentinel: list[AuditFinding] = []
    for f in findings:
        if f.code == "FINDINGS_TRUNCATED":
            sentinel_count += 1
        else:
            non_sentinel.append(f)

    emitted_by_sev: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    emitted_by_code: Counter[str] = Counter()
    emitted_dom_sev: dict[str, dict[str, int]] = {
        dom: {"ERROR": 0, "WARNING": 0, "INFO": 0} for dom in AUDIT_DOMAIN_ORDER
    }

    overlap_findings: list[AuditFinding] = []
    non_overlap_findings: list[AuditFinding] = []

    for f in non_sentinel:
        sev = f.severity if f.severity in emitted_by_sev else "INFO"
        emitted_by_sev[sev] += 1
        emitted_by_code[f.code] += 1
        dom = classify_finding_domain(f.code)
        emitted_dom_sev[dom][sev] += 1
        if dom == "A2L_OVERLAPS":
            overlap_findings.append(f)
        else:
            non_overlap_findings.append(f)

    # Compute exact untruncated per-code counts.
    raw_code_map: dict[str, int] = dict(emitted_by_code)

    if overlap_detail is not None:
        code_pairs: dict[str, int] = overlap_detail.get("code_pairs", {})
        for ov_code in OVERLAP_CODE_SEVERITY:
            exact_cnt = max(emitted_by_code.get(ov_code, 0), int(code_pairs.get(ov_code, 0)))
            if exact_cnt > 0:
                raw_code_map[ov_code] = exact_cnt
            else:
                raw_code_map.pop(ov_code, None)

    if total_seg_overlap_pairs > 0:
        raw_code_map["SEGMENT_OVERLAP"] = max(
            emitted_by_code.get("SEGMENT_OVERLAP", 0), int(total_seg_overlap_pairs)
        )
    if effective_parse_total > 0:
        raw_code_map["PARSE_ERROR"] = max(
            emitted_by_code.get("PARSE_ERROR", 0), int(effective_parse_total)
        )

    raw_counts_by_code = dict(sorted(raw_code_map.items(), key=lambda kv: (-kv[1], kv[0])))

    # Compute exact per-code & per-severity truncation deltas and per-domain exact totals.
    truncated_code_raw: dict[str, int] = {}
    truncated_by_sev: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    dom_exact_sev: dict[str, dict[str, int]] = {
        dom: dict(emitted_dom_sev[dom]) for dom in AUDIT_DOMAIN_ORDER
    }
    dom_truncated: dict[str, int] = {dom: 0 for dom in AUDIT_DOMAIN_ORDER}

    capped_sev_lookup = {**OVERLAP_CODE_SEVERITY, **_CAPPED_NON_OVERLAP_SEVERITY}
    for code, raw_cnt in raw_counts_by_code.items():
        omitted = raw_cnt - emitted_by_code.get(code, 0)
        if omitted > 0:
            truncated_code_raw[code] = omitted
            sev = capped_sev_lookup.get(code, "INFO")
            truncated_by_sev[sev] += omitted
            dom = classify_finding_domain(code)
            dom_exact_sev[dom][sev] += omitted
            dom_truncated[dom] += omitted

    truncated_by_code = dict(
        sorted(truncated_code_raw.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    raw_counts_by_severity: dict[str, int] = {
        sev: emitted_by_sev[sev] + truncated_by_sev[sev]
        for sev in ("ERROR", "WARNING", "INFO")
    }

    # Pre-index record layouts for linker-gap forensics.
    layout_map: dict[tuple[str, str], RecordLayoutReport] = {}
    layout_fallback: dict[str, RecordLayoutReport] = {}
    for rl in record_layouts:
        if rl.name:
            layout_map[(rl.module_name, rl.name)] = rl
            layout_fallback.setdefault(rl.name, rl)

    island_raw = _build_overlap_clusters(
        mode="island",
        raw_counts_by_code=raw_counts_by_code,
        symbols=symbols,
        extra_symbols=extra_symbols,
        layout_map=layout_map,
        layout_fallback=layout_fallback,
        overlap_findings=overlap_findings,
        overlap_detail=overlap_detail,
    ) + _build_non_overlap_clusters(
        mode="island",
        non_overlap_findings=non_overlap_findings,
        raw_counts_by_code=raw_counts_by_code,
        symbols=symbols,
    )
    island_clusters = _sort_and_number_clusters(island_raw, prefix="C")

    pattern_raw = _build_overlap_clusters(
        mode="pattern",
        raw_counts_by_code=raw_counts_by_code,
        symbols=symbols,
        extra_symbols=extra_symbols,
        layout_map=layout_map,
        layout_fallback=layout_fallback,
        overlap_findings=overlap_findings,
        overlap_detail=overlap_detail,
    ) + _build_non_overlap_clusters(
        mode="pattern",
        non_overlap_findings=non_overlap_findings,
        raw_counts_by_code=raw_counts_by_code,
        symbols=symbols,
    )
    pattern_clusters = _sort_and_number_clusters(pattern_raw, prefix="C")

    # Build 5 domain verification gates.
    gates_list: list[DomainGate] = []
    for dom in AUDIT_DOMAIN_ORDER:
        e_cnt = dom_exact_sev[dom]["ERROR"]
        w_cnt = dom_exact_sev[dom]["WARNING"]
        i_cnt = dom_exact_sev[dom]["INFO"]
        act_cl = sum(
            1
            for cl in island_clusters
            if cl.domain == dom and cl.severity in ("ERROR", "WARNING")
        )
        status = "BLOCK" if e_cnt > 0 else ("WARN" if w_cnt > 0 else "PASS")
        gates_list.append(
            DomainGate(
                domain=dom,
                status=status,
                error_count=e_cnt,
                warning_count=w_cnt,
                info_count=i_cnt,
                actionable_clusters=act_cl,
                truncated_detail_rows=dom_truncated[dom],
            )
        )

    overall_verdict = (
        "BLOCK"
        if raw_counts_by_severity["ERROR"] > 0
        else ("WARN" if raw_counts_by_severity["WARNING"] > 0 else "PASS")
    )
    err_cl_cnt = sum(1 for cl in island_clusters if cl.severity == "ERROR")
    warn_cl_cnt = sum(1 for cl in island_clusters if cl.severity == "WARNING")
    info_cl_cnt = sum(1 for cl in island_clusters if cl.severity == "INFO")

    return AuditSummaryV2(
        overall_verdict=overall_verdict,
        raw_counts_by_severity=raw_counts_by_severity,
        raw_counts_by_code=raw_counts_by_code,
        truncated_by_severity=truncated_by_sev,
        truncated_by_code=truncated_by_code,
        gates=tuple(gates_list),
        island_clusters=island_clusters,
        pattern_clusters=pattern_clusters,
        actionable_cluster_count=err_cl_cnt + warn_cl_cnt,
        error_cluster_count=err_cl_cnt,
        warning_cluster_count=warn_cl_cnt,
        info_cluster_count=info_cl_cnt,
        truncated_sentinel_count=sentinel_count,
    )


_FW_DOMAINS: frozenset[str] = frozenset({"FIRMWARE", "CROSS_FORENSICS", "CAL_SANITY"})


def _enrich_overlap_cluster_with_s19_proof(
    cl: ActionableCluster,
    overlap_s19_proofs: dict[str, tuple[str, tuple[str, ...]]],
) -> ActionableCluster:
    """Attach live S19 forensic proof strings and verdict tag to an ADDR_OVERLAP_PARTIAL cluster."""
    if not overlap_s19_proofs or cl.code != "ADDR_OVERLAP_PARTIAL" or cl.severity != "ERROR":
        return cl
    matched: tuple[str, tuple[str, ...]] | None = overlap_s19_proofs.get(cl.primary_symbol)
    if matched is None:
        for sym_nm in cl.affected_symbols:
            if sym_nm in overlap_s19_proofs:
                matched = overlap_s19_proofs[sym_nm]
                break
    if matched is None:
        return cl
    verdict_tag, proof_hints = matched
    merged_hints: list[str] = []
    for h in (*proof_hints, *cl.forensics_summary):
        if h and h not in merged_hints and len(merged_hints) < _MAX_FORENSIC_HINTS:
            merged_hints.append(h)
    return ActionableCluster(
        cluster_id=cl.cluster_id,
        severity=cl.severity,
        domain=cl.domain,
        code=cl.code,
        root_cause_tag=verdict_tag or cl.root_cause_tag,
        headline=cl.headline,
        primary_symbol=cl.primary_symbol,
        record_layout=cl.record_layout,
        addr_start=cl.addr_start,
        addr_end=cl.addr_end,
        raw_finding_count=cl.raw_finding_count,
        affected_symbols=cl.affected_symbols,
        forensics_summary=tuple(merged_hints),
        sample_findings=cl.sample_findings,
    )


def merge_firmware_audit_into_summary(
    base_summary: AuditSummaryV2 | None,
    base_findings: list[AuditFinding],
    fw_findings: list[AuditFinding],
    symbols: list[SymbolReport],
    record_layouts: list[RecordLayoutReport],
    *,
    fw_exact_code_counts: dict[str, int] | None = None,
    fw_code_severity: dict[str, str] | None = None,
    overlap_s19_proofs: dict[str, tuple[str, tuple[str, ...]]] | None = None,
) -> AuditSummaryV2:
    """Return a new AuditSummaryV2 merging firmware/cross-forensic findings into base_summary.

    Preserves 100% of untruncated A2L_STRUCTURE and A2L_OVERLAPS counts, truncation
    deltas, and overlap islands from ``base_summary`` (even when loaded from cache v2),
    strips any prior firmware-domain entries so re-pairing is idempotent, and enriches
    ``ADDR_OVERLAP_PARTIAL`` clusters with live S19 header/trailer proofs.
    """
    clean_base_findings = [
        f
        for f in base_findings
        if f.code == "FINDINGS_TRUNCATED" or classify_finding_domain(f.code) not in _FW_DOMAINS
    ]
    if base_summary is None:
        base_summary = build_audit_summary_v2(clean_base_findings, symbols, record_layouts)

    # Separate firmware sentinels from real firmware findings.
    fw_sentinels = sum(1 for f in fw_findings if f.code == "FINDINGS_TRUNCATED")
    fw_non_sentinel = [f for f in fw_findings if f.code != "FINDINGS_TRUNCATED"]

    # Keep A2L-only per-code & truncation maps from base_summary (idempotent across re-pairing).
    a2l_raw_by_code: dict[str, int] = {
        c: cnt
        for c, cnt in base_summary.raw_counts_by_code.items()
        if classify_finding_domain(c) not in _FW_DOMAINS
    }
    a2l_trunc_by_code: dict[str, int] = {
        c: cnt
        for c, cnt in base_summary.truncated_by_code.items()
        if classify_finding_domain(c) not in _FW_DOMAINS
    }

    # Recover exact A2L-only per-domain severity totals from base_summary.gates.
    dom_exact_sev: dict[str, dict[str, int]] = {
        dom: {"ERROR": 0, "WARNING": 0, "INFO": 0} for dom in AUDIT_DOMAIN_ORDER
    }
    dom_truncated: dict[str, int] = {dom: 0 for dom in AUDIT_DOMAIN_ORDER}
    for gate in base_summary.gates:
        if gate.domain in dom_exact_sev and gate.domain not in _FW_DOMAINS:
            dom_exact_sev[gate.domain] = {
                "ERROR": gate.error_count,
                "WARNING": gate.warning_count,
                "INFO": gate.info_count,
            }
            dom_truncated[gate.domain] = gate.truncated_detail_rows

    # Count emitted and exact untruncated firmware findings.
    fw_emitted_by_code: Counter[str] = Counter()
    fw_sev_lookup: dict[str, str] = dict(fw_code_severity or {})
    for f in fw_non_sentinel:
        fw_emitted_by_code[f.code] += 1
        fw_sev_lookup.setdefault(f.code, f.severity if f.severity in SEVERITY_RANK else "INFO")

    fw_raw_by_code: dict[str, int] = dict(fw_emitted_by_code)
    if fw_exact_code_counts:
        for code, exact_cnt in fw_exact_code_counts.items():
            if exact_cnt > 0:
                fw_raw_by_code[code] = max(fw_emitted_by_code.get(code, 0), int(exact_cnt))

    merged_raw_code_map = dict(a2l_raw_by_code)
    merged_trunc_code_map = dict(a2l_trunc_by_code)

    for code, raw_cnt in fw_raw_by_code.items():
        if raw_cnt <= 0:
            continue
        merged_raw_code_map[code] = raw_cnt
        sev = fw_sev_lookup.get(code, "INFO")
        if sev not in SEVERITY_RANK:
            sev = "INFO"
        dom = classify_finding_domain(code)
        dom_exact_sev[dom][sev] += raw_cnt
        omitted = raw_cnt - fw_emitted_by_code.get(code, 0)
        if omitted > 0:
            merged_trunc_code_map[code] = omitted
            dom_truncated[dom] += omitted

    raw_counts_by_code = dict(
        sorted(merged_raw_code_map.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    truncated_by_code = dict(
        sorted(merged_trunc_code_map.items(), key=lambda kv: (-kv[1], kv[0]))
    )

    raw_counts_by_severity: dict[str, int] = {
        sev: sum(dom_exact_sev[dom][sev] for dom in AUDIT_DOMAIN_ORDER)
        for sev in ("ERROR", "WARNING", "INFO")
    }

    # Exact truncated_by_severity: exact raw totals minus emitted non-sentinel findings.
    a2l_emitted_by_sev: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for f in clean_base_findings:
        if f.code == "FINDINGS_TRUNCATED":
            continue
        sev = f.severity if f.severity in a2l_emitted_by_sev else "INFO"
        a2l_emitted_by_sev[sev] += 1
    fw_emitted_by_sev: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for f in fw_non_sentinel:
        sev = f.severity if f.severity in fw_emitted_by_sev else "INFO"
        fw_emitted_by_sev[sev] += 1

    truncated_by_severity: dict[str, int] = {
        sev: max(0, raw_counts_by_severity[sev] - (a2l_emitted_by_sev[sev] + fw_emitted_by_sev[sev]))
        for sev in ("ERROR", "WARNING", "INFO")
    }

    # Build firmware clusters (island + pattern), reconciling any capped CROSS_* counts.
    def _build_fw_clusters(mode: str) -> list[ActionableCluster]:
        raw_cl = _build_non_overlap_clusters(
            mode=mode,
            non_overlap_findings=fw_non_sentinel,
            raw_counts_by_code=raw_counts_by_code,
            symbols=symbols,
        )
        # Reconcile any capped firmware code whose exact raw count exceeds emitted count.
        out_cl: list[ActionableCluster] = []
        emitted_in_code: Counter[str] = Counter()
        for cl in raw_cl:
            emitted_in_code[cl.code] += cl.raw_finding_count
        omitted_rem: dict[str, int] = {
            c: max(0, fw_raw_by_code[c] - emitted_in_code.get(c, 0))
            for c in fw_raw_by_code
            if fw_raw_by_code[c] > emitted_in_code.get(c, 0)
        }
        reconciled: set[str] = set()
        for cl in raw_cl:
            extra = omitted_rem.get(cl.code, 0)
            if extra > 0 and cl.code not in reconciled and (
                cl.severity != "ERROR" or mode == "pattern"
            ):
                reconciled.add(cl.code)
                new_cnt = cl.raw_finding_count + extra
                headline = sanitize_text(
                    f"{cl.code}: {new_cnt} finding(s) ({extra} omitted past detail cap)"
                )
                out_cl.append(
                    ActionableCluster(
                        cluster_id=cl.cluster_id,
                        severity=cl.severity,
                        domain=cl.domain,
                        code=cl.code,
                        root_cause_tag=cl.root_cause_tag,
                        headline=headline,
                        primary_symbol=cl.primary_symbol,
                        record_layout=cl.record_layout,
                        addr_start=cl.addr_start,
                        addr_end=cl.addr_end,
                        raw_finding_count=new_cnt,
                        affected_symbols=cl.affected_symbols,
                        forensics_summary=cl.forensics_summary,
                        sample_findings=cl.sample_findings,
                    )
                )
            else:
                out_cl.append(cl)
        for code, extra in sorted(omitted_rem.items()):
            if extra > 0 and code not in reconciled:
                sev = fw_sev_lookup.get(code, "WARNING")
                dom = classify_finding_domain(code)
                out_cl.append(
                    ActionableCluster(
                        cluster_id="",
                        severity=sev,
                        domain=dom,
                        code=code,
                        root_cause_tag=f"PATTERN:{code}" if (mode == "pattern" and sev != "ERROR") else code,
                        headline=sanitize_text(
                            f"{code}: {extra} additional truncated finding(s)"
                        ),
                        primary_symbol=code,
                        record_layout="",
                        addr_start=None,
                        addr_end=None,
                        raw_finding_count=extra,
                        affected_symbols=(),
                        forensics_summary=(
                            sanitize_text(f"{extra} finding(s) omitted past detail cap."),
                        ),
                        sample_findings=(),
                    )
                )
        return out_cl

    proofs = overlap_s19_proofs or {}
    a2l_islands = [
        _enrich_overlap_cluster_with_s19_proof(cl, proofs)
        for cl in base_summary.island_clusters
        if cl.domain not in _FW_DOMAINS
    ]
    a2l_patterns = [
        _enrich_overlap_cluster_with_s19_proof(cl, proofs)
        for cl in base_summary.pattern_clusters
        if cl.domain not in _FW_DOMAINS
    ]

    island_clusters = _sort_and_number_clusters(
        a2l_islands + _build_fw_clusters("island"), prefix="C"
    )
    pattern_clusters = _sort_and_number_clusters(
        a2l_patterns + _build_fw_clusters("pattern"), prefix="C"
    )

    gates_list: list[DomainGate] = []
    for dom in AUDIT_DOMAIN_ORDER:
        e_cnt = dom_exact_sev[dom]["ERROR"]
        w_cnt = dom_exact_sev[dom]["WARNING"]
        i_cnt = dom_exact_sev[dom]["INFO"]
        act_cl = sum(
            1
            for cl in island_clusters
            if cl.domain == dom and cl.severity in ("ERROR", "WARNING")
        )
        status = "BLOCK" if e_cnt > 0 else ("WARN" if w_cnt > 0 else "PASS")
        gates_list.append(
            DomainGate(
                domain=dom,
                status=status,
                error_count=e_cnt,
                warning_count=w_cnt,
                info_count=i_cnt,
                actionable_clusters=act_cl,
                truncated_detail_rows=dom_truncated[dom],
            )
        )

    overall_verdict = (
        "BLOCK"
        if raw_counts_by_severity["ERROR"] > 0
        else ("WARN" if raw_counts_by_severity["WARNING"] > 0 else "PASS")
    )
    err_cl_cnt = sum(1 for cl in island_clusters if cl.severity == "ERROR")
    warn_cl_cnt = sum(1 for cl in island_clusters if cl.severity == "WARNING")
    info_cl_cnt = sum(1 for cl in island_clusters if cl.severity == "INFO")

    base_sentinels = sum(1 for f in clean_base_findings if f.code == "FINDINGS_TRUNCATED")
    return AuditSummaryV2(
        overall_verdict=overall_verdict,
        raw_counts_by_severity=raw_counts_by_severity,
        raw_counts_by_code=raw_counts_by_code,
        truncated_by_severity=truncated_by_severity,
        truncated_by_code=truncated_by_code,
        gates=tuple(gates_list),
        island_clusters=island_clusters,
        pattern_clusters=pattern_clusters,
        actionable_cluster_count=err_cl_cnt + warn_cl_cnt,
        error_cluster_count=err_cl_cnt,
        warning_cluster_count=warn_cl_cnt,
        info_cluster_count=info_cl_cnt,
        truncated_sentinel_count=base_sentinels + fw_sentinels,
    )
