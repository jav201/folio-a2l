"""Thread-safe content-hash cache (RAM LRU + compressed-JSON disk cache) for folio-a2l.

Pure Python 3.12 standard library only (zero imports of host, sibling packages,
or ``textual``). Never uses ``pickle``; disk entries store strict RFC 8259 JSON
compressed with ``zlib`` and verified against ``CACHE_SCHEMA_VERSION``.
"""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import math
import os
from pathlib import Path
import threading
from typing import Any
import zlib

from folio_a2l.model import (
    A2LReport,
    ActionableCluster,
    AuditFinding,
    AuditSummaryV2,
    CompuMethodReport,
    DomainGate,
    HierarchyNode,
    MemorySegmentReport,
    ProtocolReport,
    RecordLayoutReport,
    SymbolReport,
    sanitize_text,
)

__all__ = [
    "CACHE_SCHEMA_VERSION",
    "DEFAULT_MIN_DISK_CACHE_BYTES",
    "MAX_DISK_CACHE_BYTES",
    "MAX_DISK_CACHE_ENTRIES",
    "MAX_RAM_CACHE_ENTRIES",
    "cache_stats",
    "clear_disk_cache",
    "clear_memory_cache",
    "compute_content_hash",
    "get_cached_report",
    "is_cache_disabled",
    "resolve_cache_dir",
    "store_cached_report",
]

CACHE_SCHEMA_VERSION: int = 2
MAX_RAM_CACHE_ENTRIES: int = 16
MAX_DISK_CACHE_ENTRIES: int = 64
MAX_DISK_CACHE_BYTES: int = 128 * 1024 * 1024
DEFAULT_MIN_DISK_CACHE_BYTES: int = 16_384

_MAX_DISK_FILE_BYTES: int = 32 * 1024 * 1024
_MAX_DECOMPRESSED_BYTES: int = 128 * 1024 * 1024
_CACHE_SUFFIX: str = ".a2lcache"
_DISABLED_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})

_RAM_LOCK = threading.Lock()
_RAM_CACHE: OrderedDict[str, A2LReport] = OrderedDict()
_STATS: dict[str, int] = {
    "ram_hits": 0,
    "disk_hits": 0,
    "misses": 0,
}


def compute_content_hash(raw_bytes: bytes) -> str:
    """Compute a 256-bit BLAKE2b hex digest over the exact raw A2L file bytes."""
    return hashlib.blake2b(raw_bytes, digest_size=32).hexdigest()


def is_cache_disabled() -> bool:
    """Return True when caching is explicitly disabled via ``FOLIO_A2L_NO_CACHE``."""
    raw = os.environ.get("FOLIO_A2L_NO_CACHE", "").strip().lower()
    return raw in _DISABLED_ENV_VALUES


def resolve_cache_dir(cache_dir: Path | None = None) -> Path | None:
    """Resolve the persistent disk cache directory, or None if unavailable."""
    if cache_dir is not None:
        return cache_dir
    env_dir = os.environ.get("FOLIO_A2L_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            return Path(local_app_data) / "folio-a2l" / "cache"
        try:
            return Path.home() / "AppData" / "Local" / "folio-a2l" / "cache"
        except RuntimeError:
            return None
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(xdg) / "folio-a2l"
    try:
        return Path.home() / ".cache" / "folio-a2l"
    except RuntimeError:
        return None


def _effective_min_disk_bytes(cache_dir: Path | None) -> int:
    """Return minimum A2L byte size eligible for disk caching."""
    raw_min = os.environ.get("FOLIO_A2L_DISK_CACHE_MIN_BYTES", "").strip()
    if raw_min:
        try:
            parsed = int(raw_min)
            if parsed >= 0:
                return parsed
        except ValueError:
            pass
    if cache_dir is not None or os.environ.get("FOLIO_A2L_CACHE_DIR", "").strip():
        return 0
    return DEFAULT_MIN_DISK_CACHE_BYTES


def clear_memory_cache() -> None:
    """Clear the process-local RAM report cache and reset hit/miss counters."""
    with _RAM_LOCK:
        _RAM_CACHE.clear()
        _STATS["ram_hits"] = 0
        _STATS["disk_hits"] = 0
        _STATS["misses"] = 0


def clear_disk_cache(cache_dir: Path | None = None) -> int:
    """Remove all ``.a2lcache`` entries from the disk cache directory; return removed count."""
    target_dir = resolve_cache_dir(cache_dir)
    if target_dir is None or not target_dir.is_dir():
        return 0
    removed = 0
    try:
        entries = list(target_dir.iterdir())
    except OSError:
        return 0
    for entry in entries:
        if entry.name.endswith(_CACHE_SUFFIX) or entry.name.endswith(".tmp"):
            try:
                if entry.is_file() or entry.is_symlink():
                    entry.unlink()
                    if entry.name.endswith(_CACHE_SUFFIX):
                        removed += 1
            except OSError:
                continue
    return removed


def cache_stats() -> dict[str, int]:
    """Return a snapshot of RAM/disk cache hit/miss counters and current RAM size."""
    with _RAM_LOCK:
        return {
            "ram_hits": _STATS["ram_hits"],
            "disk_hits": _STATS["disk_hits"],
            "misses": _STATS["misses"],
            "ram_entries": len(_RAM_CACHE),
        }


def _clone_mod_par(mod_par: dict[str, Any]) -> dict[str, Any]:
    out = dict(mod_par)
    sys_consts = out.get("system_constants")
    if isinstance(sys_consts, list):
        out["system_constants"] = list(sys_consts)
    return out


def _clone_unmapped(unmapped: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cloned: list[dict[str, Any]] = []
    for entry in unmapped:
        copy_entry = dict(entry)
        sample = copy_entry.get("sample")
        if isinstance(sample, list):
            copy_entry["sample"] = list(sample)
        cloned.append(copy_entry)
    return cloned


def _clone_protocol(proto: ProtocolReport) -> ProtocolReport:
    return ProtocolReport(
        has_a2ml=proto.has_a2ml,
        if_data_count=proto.if_data_count,
        protocol_layer=proto.protocol_layer,
        xcp_can=dict(proto.xcp_can),
        daq_summary=proto.daq_summary,
        events=proto.events,
        typedef_count=proto.typedef_count,
        instance_count=proto.instance_count,
        blob_count=proto.blob_count,
        transformer_count=proto.transformer_count,
        advanced_items=tuple(dict(item) for item in proto.advanced_items),
    )


def _clone_audit_summary(summary: AuditSummaryV2 | None) -> AuditSummaryV2 | None:
    if summary is None:
        return None
    return AuditSummaryV2(
        overall_verdict=summary.overall_verdict,
        raw_counts_by_severity=dict(summary.raw_counts_by_severity),
        raw_counts_by_code=dict(summary.raw_counts_by_code),
        truncated_by_severity=dict(summary.truncated_by_severity),
        truncated_by_code=dict(summary.truncated_by_code),
        gates=summary.gates,
        island_clusters=summary.island_clusters,
        pattern_clusters=summary.pattern_clusters,
        actionable_cluster_count=summary.actionable_cluster_count,
        error_cluster_count=summary.error_cluster_count,
        warning_cluster_count=summary.warning_cluster_count,
        info_cluster_count=summary.info_cluster_count,
        truncated_sentinel_count=summary.truncated_sentinel_count,
    )


def _clone_report(
    report: A2LReport,
    *,
    filename: str | None = None,
    path: str | None = None,
    parse_ms: float | None = None,
) -> A2LReport:
    """Return a caller-isolated copy of ``report`` sharing immutable child dataclasses."""
    eff_ms = report.parse_ms if parse_ms is None else parse_ms
    if not (isinstance(eff_ms, (int, float)) and not isinstance(eff_ms, bool) and math.isfinite(eff_ms) and eff_ms >= 0.0):
        eff_ms = 0.0
    return A2LReport(
        filename=report.filename if filename is None else filename,
        path=report.path if path is None else path,
        size_bytes=report.size_bytes,
        line_count=report.line_count,
        parse_ms=float(eff_ms),
        asap2_version=report.asap2_version,
        project_name=report.project_name,
        project_comment=report.project_comment,
        header_comment=report.header_comment,
        header_version=report.header_version,
        project_no=report.project_no,
        module_name=report.module_name,
        mod_common=dict(report.mod_common),
        mod_par=_clone_mod_par(report.mod_par),
        section_counts=dict(report.section_counts),
        kind_counts=dict(report.kind_counts),
        region_counts=dict(report.region_counts),
        segments=list(report.segments),
        unmapped_ranges=_clone_unmapped(report.unmapped_ranges),
        symbols=list(report.symbols),
        groups=list(report.groups),
        functions=list(report.functions),
        compu_methods=list(report.compu_methods),
        record_layouts=list(report.record_layouts),
        protocol=_clone_protocol(report.protocol),
        findings=list(report.findings),
        total_overlap_pairs=report.total_overlap_pairs,
        total_error_overlap_pairs=report.total_error_overlap_pairs,
        total_warning_overlap_pairs=report.total_warning_overlap_pairs,
        total_alias_pairs=report.total_alias_pairs,
        total_parse_errors=report.total_parse_errors,
        actionable_overlap_symbols=report.actionable_overlap_symbols,
        alias_overlap_symbols=report.alias_overlap_symbols,
        firmware=None,
        audit_summary=_clone_audit_summary(report.audit_summary),
    )


# ---------------------------------------------------------------------------
# Compact positional JSON serialization (strict RFC 8259, zero pickle)
# ---------------------------------------------------------------------------


def _serialize_report(report: A2LReport, content_hash: str) -> bytes:
    """Encode ``report`` into zlib-compressed compact positional JSON bytes."""
    proto = report.protocol
    payload: dict[str, Any] = {
        "v": CACHE_SCHEMA_VERSION,
        "h": content_hash,
        "size_bytes": report.size_bytes,
        "line_count": report.line_count,
        "parse_ms": report.parse_ms if math.isfinite(report.parse_ms) else 0.0,
        "asap2_version": report.asap2_version,
        "project_name": report.project_name,
        "project_comment": report.project_comment,
        "header_comment": report.header_comment,
        "header_version": report.header_version,
        "project_no": report.project_no,
        "module_name": report.module_name,
        "mod_common": report.mod_common,
        "mod_par": report.mod_par,
        "section_counts": report.section_counts,
        "kind_counts": report.kind_counts,
        "region_counts": report.region_counts,
        "unmapped_ranges": report.unmapped_ranges,
        "segments": [
            [
                s.name,
                s.usage,
                s.kind,
                s.base,
                s.size,
                s.end,
                s.offset,
                s.tag_count,
                s.occupied_bytes,
                s.occupancy_pct if math.isfinite(s.occupancy_pct) else 0.0,
                s.overlap_count,
                s.line_start,
                s.line_end,
                s.module_name,
                s.address_extension,
                s.source,
            ]
            for s in report.segments
        ],
        "symbols": [
            [
                sym.name,
                sym.section,
                sym.kind,
                sym.address,
                sym.length,
                sym.datatype,
                sym.unit,
                sym.lower_limit,
                sym.upper_limit,
                sym.compu_method,
                sym.record_layout,
                sym.memory_region,
                sym.segment_name,
                sym.endian,
                sym.access,
                sym.virtual,
                sym.symbol_link,
                sym.display_identifier,
                sym.description,
                list(sym.axes),
                list(sym.axis_compu_refs),
                list(sym.groups),
                list(sym.functions),
                sym.overlap_count,
                list(sym.overlap_with),
                list(sym.issue_codes),
                sym.line_start,
                sym.line_end,
                sym.raw_snippet,
                sym.module_name,
                sym.address_extension,
                sym.bit_mask,
                sym.bit_operation,
                sym.address_type,
                sym.symbol_link_offset,
                list(sym.axis_refs),
                sym.overlap_severity,
                sym.size_unknown,
                sym.size_reason,
            ]
            for sym in report.symbols
        ],
        "groups": [
            [
                g.kind,
                g.name,
                g.description,
                g.is_root,
                list(g.children),
                list(g.def_chars),
                list(g.ref_chars),
                list(g.in_meas),
                list(g.out_meas),
                list(g.ref_meas),
                g.line_start,
                g.line_end,
                g.module_name,
                g.module_index,
            ]
            for g in report.groups
        ],
        "functions": [
            [
                fn.kind,
                fn.name,
                fn.description,
                fn.is_root,
                list(fn.children),
                list(fn.def_chars),
                list(fn.ref_chars),
                list(fn.in_meas),
                list(fn.out_meas),
                list(fn.ref_meas),
                fn.line_start,
                fn.line_end,
                fn.module_name,
                fn.module_index,
            ]
            for fn in report.functions
        ],
        "compu_methods": [
            [
                cm.name,
                cm.conversion_type,
                cm.format_str,
                cm.unit,
                cm.formula_summary,
                cm.tab_ref,
                list(cm.tab_entries),
                cm.ref_count,
                cm.unused,
                cm.line_start,
                cm.line_end,
                cm.raw_snippet,
                cm.module_name,
                list(cm.coeffs),
            ]
            for cm in report.compu_methods
        ],
        "record_layouts": [
            [
                rl.name,
                rl.deposit_summary,
                rl.byte_order,
                list(rl.fields),
                rl.ref_count,
                rl.unused,
                rl.line_start,
                rl.line_end,
                rl.raw_snippet,
                rl.module_name,
            ]
            for rl in report.record_layouts
        ],
        "protocol": [
            proto.has_a2ml,
            proto.if_data_count,
            proto.protocol_layer,
            proto.xcp_can,
            proto.daq_summary,
            list(proto.events),
            proto.typedef_count,
            proto.instance_count,
            proto.blob_count,
            proto.transformer_count,
            list(proto.advanced_items),
        ],
        "findings": [
            [f.severity, f.code, f.symbol, f.address, f.line, f.message]
            for f in report.findings
        ],
        "total_overlap_pairs": report.total_overlap_pairs,
        "total_error_overlap_pairs": report.total_error_overlap_pairs,
        "total_warning_overlap_pairs": report.total_warning_overlap_pairs,
        "total_alias_pairs": report.total_alias_pairs,
        "total_parse_errors": report.total_parse_errors,
        "actionable_overlap_symbols": report.actionable_overlap_symbols,
        "alias_overlap_symbols": report.alias_overlap_symbols,
        "audit_summary": _serialize_audit_summary(report.audit_summary),
    }
    raw_json = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return zlib.compress(raw_json, level=1)


def _serialize_cluster(cl: ActionableCluster) -> list[Any]:
    return [
        cl.cluster_id,
        cl.severity,
        cl.domain,
        cl.code,
        cl.root_cause_tag,
        cl.headline,
        cl.primary_symbol,
        cl.record_layout,
        cl.addr_start,
        cl.addr_end,
        cl.raw_finding_count,
        list(cl.affected_symbols),
        list(cl.forensics_summary),
        [
            [f.severity, f.code, f.symbol, f.address, f.line, f.message]
            for f in cl.sample_findings
        ],
    ]


def _serialize_audit_summary(summary: AuditSummaryV2 | None) -> list[Any] | None:
    if summary is None:
        return None
    return [
        summary.overall_verdict,
        summary.raw_counts_by_severity,
        summary.raw_counts_by_code,
        summary.truncated_by_severity,
        summary.truncated_by_code,
        [
            [
                g.domain,
                g.status,
                g.error_count,
                g.warning_count,
                g.info_count,
                g.actionable_clusters,
                g.truncated_detail_rows,
            ]
            for g in summary.gates
        ],
        [_serialize_cluster(cl) for cl in summary.island_clusters],
        [_serialize_cluster(cl) for cl in summary.pattern_clusters],
        summary.actionable_cluster_count,
        summary.error_cluster_count,
        summary.warning_cluster_count,
        summary.info_cluster_count,
        summary.truncated_sentinel_count,
    ]


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _load_int_dict(raw: Any) -> dict[str, int] | None:
    if not isinstance(raw, dict):
        return None
    out: dict[str, int] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not _is_strict_int(v):
            return None
        out[k] = v
    return out


def _load_clusters(rows: Any) -> tuple[ActionableCluster, ...] | None:
    if not isinstance(rows, list):
        return None
    out: list[ActionableCluster] = []
    for row in rows:
        if not isinstance(row, list) or len(row) != 14:
            return None
        addr_s = row[8]
        addr_e = row[9]
        if addr_s is not None and not _is_strict_int(addr_s):
            return None
        if addr_e is not None and not _is_strict_int(addr_e):
            return None
        if not _is_strict_int(row[10]):
            return None
        if (
            not isinstance(row[11], list)
            or not isinstance(row[12], list)
            or not isinstance(row[13], list)
        ):
            return None
        samples: list[AuditFinding] = []
        for frow in row[13]:
            if not isinstance(frow, list) or len(frow) != 6:
                return None
            if frow[3] is not None and not _is_strict_int(frow[3]):
                return None
            if frow[4] is not None and not _is_strict_int(frow[4]):
                return None
            samples.append(
                AuditFinding(
                    severity=str(frow[0]),
                    code=str(frow[1]),
                    symbol=str(frow[2]),
                    address=frow[3],
                    line=frow[4],
                    message=str(frow[5]),
                )
            )
        out.append(
            ActionableCluster(
                cluster_id=str(row[0]),
                severity=str(row[1]),
                domain=str(row[2]),
                code=str(row[3]),
                root_cause_tag=str(row[4]),
                headline=str(row[5]),
                primary_symbol=str(row[6]),
                record_layout=str(row[7]),
                addr_start=addr_s,
                addr_end=addr_e,
                raw_finding_count=row[10],
                affected_symbols=tuple(str(s) for s in row[11]),
                forensics_summary=tuple(str(s) for s in row[12]),
                sample_findings=tuple(samples),
            )
        )
    return tuple(out)


def _deserialize_audit_summary(raw: Any) -> tuple[bool, AuditSummaryV2 | None]:
    """Return ``(ok, summary_or_none)``; ``ok=False`` indicates corrupt payload."""
    if raw is None:
        return (True, None)
    if not isinstance(raw, list) or len(raw) != 13:
        return (False, None)
    if not isinstance(raw[0], str):
        return (False, None)
    raw_sev = _load_int_dict(raw[1])
    raw_code = _load_int_dict(raw[2])
    trunc_sev = _load_int_dict(raw[3])
    trunc_code = _load_int_dict(raw[4])
    if raw_sev is None or raw_code is None or trunc_sev is None or trunc_code is None:
        return (False, None)
    if not isinstance(raw[5], list):
        return (False, None)
    gates: list[DomainGate] = []
    for grow in raw[5]:
        if not isinstance(grow, list) or len(grow) != 7:
            return (False, None)
        if not all(_is_strict_int(grow[i]) for i in (2, 3, 4, 5, 6)):
            return (False, None)
        gates.append(
            DomainGate(
                domain=str(grow[0]),
                status=str(grow[1]),
                error_count=grow[2],
                warning_count=grow[3],
                info_count=grow[4],
                actionable_clusters=grow[5],
                truncated_detail_rows=grow[6],
            )
        )
    islands = _load_clusters(raw[6])
    patterns = _load_clusters(raw[7])
    if islands is None or patterns is None:
        return (False, None)
    if not all(_is_strict_int(raw[i]) for i in (8, 9, 10, 11, 12)):
        return (False, None)
    return (
        True,
        AuditSummaryV2(
            overall_verdict=raw[0],
            raw_counts_by_severity=raw_sev,
            raw_counts_by_code=raw_code,
            truncated_by_severity=trunc_sev,
            truncated_by_code=trunc_code,
            gates=tuple(gates),
            island_clusters=islands,
            pattern_clusters=patterns,
            actionable_cluster_count=raw[8],
            error_cluster_count=raw[9],
            warning_cluster_count=raw[10],
            info_cluster_count=raw[11],
            truncated_sentinel_count=raw[12],
        ),
    )


def _deserialize_report(raw_compressed: bytes, expected_hash: str) -> A2LReport | None:
    """Decode and validate a compressed cache payload; return None if corrupt or stale."""
    try:
        decomp = zlib.decompressobj()
        raw_json = decomp.decompress(raw_compressed, _MAX_DECOMPRESSED_BYTES + 1)
        if len(raw_json) > _MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
            return None
        tail = decomp.flush(_MAX_DECOMPRESSED_BYTES - len(raw_json) + 1)
        if len(raw_json) + len(tail) > _MAX_DECOMPRESSED_BYTES:
            return None
        data = json.loads((raw_json + tail).decode("utf-8"))
    except (zlib.error, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None

    if not isinstance(data, dict):
        return None
    if data.get("v") != CACHE_SCHEMA_VERSION or data.get("h") != expected_hash:
        return None

    try:
        segments = [
            MemorySegmentReport(
                name=row[0],
                usage=row[1],
                kind=row[2],
                base=row[3],
                size=row[4],
                end=row[5],
                offset=row[6],
                tag_count=row[7],
                occupied_bytes=row[8],
                occupancy_pct=float(row[9]),
                overlap_count=row[10],
                line_start=row[11],
                line_end=row[12],
                module_name=row[13],
                address_extension=row[14],
                source=row[15],
            )
            for row in data["segments"]
            if len(row) == 16
        ]
        if len(segments) != len(data["segments"]):
            return None

        symbols = [
            SymbolReport(
                name=row[0],
                section=row[1],
                kind=row[2],
                address=row[3],
                length=row[4],
                datatype=row[5],
                unit=row[6],
                lower_limit=row[7],
                upper_limit=row[8],
                compu_method=row[9],
                record_layout=row[10],
                memory_region=row[11],
                segment_name=row[12],
                endian=row[13],
                access=row[14],
                virtual=bool(row[15]),
                symbol_link=row[16],
                display_identifier=row[17],
                description=row[18],
                axes=tuple(row[19]),
                axis_compu_refs=tuple(row[20]),
                groups=tuple(row[21]),
                functions=tuple(row[22]),
                overlap_count=row[23],
                overlap_with=tuple(row[24]),
                issue_codes=tuple(row[25]),
                line_start=row[26],
                line_end=row[27],
                raw_snippet=row[28],
                module_name=row[29],
                address_extension=row[30],
                bit_mask=row[31],
                bit_operation=row[32],
                address_type=row[33],
                symbol_link_offset=row[34],
                axis_refs=tuple(row[35]),
                overlap_severity=row[36],
                size_unknown=bool(row[37]),
                size_reason=row[38],
            )
            for row in data["symbols"]
            if len(row) == 39
        ]
        if len(symbols) != len(data["symbols"]):
            return None

        def _load_hier(rows: Any) -> list[HierarchyNode] | None:
            if not isinstance(rows, list):
                return None
            out: list[HierarchyNode] = []
            for row in rows:
                if not isinstance(row, list) or len(row) != 14:
                    return None
                out.append(
                    HierarchyNode(
                        kind=row[0],
                        name=row[1],
                        description=row[2],
                        is_root=bool(row[3]),
                        children=tuple(row[4]),
                        def_chars=tuple(row[5]),
                        ref_chars=tuple(row[6]),
                        in_meas=tuple(row[7]),
                        out_meas=tuple(row[8]),
                        ref_meas=tuple(row[9]),
                        line_start=row[10],
                        line_end=row[11],
                        module_name=row[12],
                        module_index=row[13],
                    )
                )
            return out

        groups = _load_hier(data["groups"])
        functions = _load_hier(data["functions"])
        if groups is None or functions is None:
            return None

        compu_methods = [
            CompuMethodReport(
                name=row[0],
                conversion_type=row[1],
                format_str=row[2],
                unit=row[3],
                formula_summary=row[4],
                tab_ref=row[5],
                tab_entries=tuple(row[6]),
                ref_count=row[7],
                unused=bool(row[8]),
                line_start=row[9],
                line_end=row[10],
                raw_snippet=row[11],
                module_name=row[12],
                coeffs=tuple(float(c) for c in row[13]),
            )
            for row in data["compu_methods"]
            if len(row) == 14
        ]
        if len(compu_methods) != len(data["compu_methods"]):
            return None

        record_layouts = [
            RecordLayoutReport(
                name=row[0],
                deposit_summary=row[1],
                byte_order=row[2],
                fields=tuple(row[3]),
                ref_count=row[4],
                unused=bool(row[5]),
                line_start=row[6],
                line_end=row[7],
                raw_snippet=row[8],
                module_name=row[9],
            )
            for row in data["record_layouts"]
            if len(row) == 10
        ]
        if len(record_layouts) != len(data["record_layouts"]):
            return None

        p_row = data["protocol"]
        if not isinstance(p_row, list) or len(p_row) != 11:
            return None
        protocol = ProtocolReport(
            has_a2ml=bool(p_row[0]),
            if_data_count=p_row[1],
            protocol_layer=p_row[2],
            xcp_can=dict(p_row[3]),
            daq_summary=p_row[4],
            events=tuple(p_row[5]),
            typedef_count=p_row[6],
            instance_count=p_row[7],
            blob_count=p_row[8],
            transformer_count=p_row[9],
            advanced_items=tuple(dict(item) for item in p_row[10]),
        )

        findings = [
            AuditFinding(
                severity=row[0],
                code=row[1],
                symbol=row[2],
                address=row[3],
                line=row[4],
                message=row[5],
            )
            for row in data["findings"]
            if len(row) == 6
        ]
        if len(findings) != len(data["findings"]):
            return None

        raw_err_ov = data["total_error_overlap_pairs"]
        raw_warn_ov = data["total_warning_overlap_pairs"]
        if not (_is_strict_int(raw_err_ov) and _is_strict_int(raw_warn_ov)):
            return None
        summary_ok, audit_summary = _deserialize_audit_summary(data.get("audit_summary"))
        if not summary_ok:
            return None

        return A2LReport(
            filename="",
            path="",
            size_bytes=int(data["size_bytes"]),
            line_count=int(data["line_count"]),
            parse_ms=float(data["parse_ms"]),
            asap2_version=str(data["asap2_version"]),
            project_name=str(data["project_name"]),
            project_comment=str(data["project_comment"]),
            header_comment=str(data["header_comment"]),
            header_version=str(data["header_version"]),
            project_no=str(data["project_no"]),
            module_name=str(data["module_name"]),
            mod_common=dict(data["mod_common"]),
            mod_par=_clone_mod_par(data["mod_par"]),
            section_counts=dict(data["section_counts"]),
            kind_counts=dict(data["kind_counts"]),
            region_counts=dict(data["region_counts"]),
            segments=segments,
            unmapped_ranges=_clone_unmapped(data["unmapped_ranges"]),
            symbols=symbols,
            groups=groups,
            functions=functions,
            compu_methods=compu_methods,
            record_layouts=record_layouts,
            protocol=protocol,
            findings=findings,
            total_overlap_pairs=int(data["total_overlap_pairs"]),
            total_error_overlap_pairs=raw_err_ov,
            total_warning_overlap_pairs=raw_warn_ov,
            total_alias_pairs=int(data["total_alias_pairs"]),
            total_parse_errors=int(data["total_parse_errors"]),
            actionable_overlap_symbols=int(data["actionable_overlap_symbols"]),
            alias_overlap_symbols=int(data["alias_overlap_symbols"]),
            firmware=None,
            audit_summary=audit_summary,
        )
    except (KeyError, IndexError, TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Disk cache I/O helpers (atomic writes, bounded LRU pruning, fail-soft)
# ---------------------------------------------------------------------------


def _disk_cache_path(target_dir: Path, content_hash: str) -> Path:
    return target_dir / f"v{CACHE_SCHEMA_VERSION}_{content_hash}{_CACHE_SUFFIX}"


def _read_disk_entry(target_dir: Path, content_hash: str) -> A2LReport | None:
    entry_path = _disk_cache_path(target_dir, content_hash)
    try:
        if entry_path.is_symlink() or not entry_path.is_file():
            return None
        st = entry_path.stat()
        if st.st_size <= 0 or st.st_size > _MAX_DISK_FILE_BYTES:
            return None
        with entry_path.open("rb") as fh:
            raw = fh.read(_MAX_DISK_FILE_BYTES + 1)
        if len(raw) > _MAX_DISK_FILE_BYTES:
            return None
    except OSError:
        return None

    report = _deserialize_report(raw, content_hash)
    if report is None:
        try:
            entry_path.unlink(missing_ok=True)
        except OSError:
            pass
        return None

    try:
        os.utime(entry_path, None)
    except OSError:
        pass
    return report


def _prune_disk_cache(target_dir: Path) -> None:
    """Enforce bounded entry count and byte ceiling via oldest-mtime eviction."""
    try:
        items: list[tuple[float, int, Path]] = []
        total_bytes = 0
        for entry in target_dir.iterdir():
            if not entry.name.endswith(_CACHE_SUFFIX):
                continue
            try:
                if entry.is_symlink() or not entry.is_file():
                    continue
                st = entry.stat()
            except OSError:
                continue
            items.append((st.st_mtime, st.st_size, entry))
            total_bytes += st.st_size

        if len(items) <= MAX_DISK_CACHE_ENTRIES and total_bytes <= MAX_DISK_CACHE_BYTES:
            return

        items.sort(key=lambda row: row[0])
        remaining = len(items)
        for _mtime, fsize, fpath in items:
            if remaining <= MAX_DISK_CACHE_ENTRIES and total_bytes <= MAX_DISK_CACHE_BYTES:
                break
            try:
                fpath.unlink(missing_ok=True)
                remaining -= 1
                total_bytes -= fsize
            except OSError:
                continue
    except OSError:
        pass


def _write_disk_entry(target_dir: Path, content_hash: str, report: A2LReport) -> None:
    """Atomically write compressed cache payload and prune oldest entries if over budget."""
    try:
        encoded = _serialize_report(report, content_hash)
        if len(encoded) > _MAX_DISK_FILE_BYTES:
            return
        target_dir.mkdir(parents=True, exist_ok=True)
        final_path = _disk_cache_path(target_dir, content_hash)
        tmp_name = (
            f".{content_hash[:16]}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        tmp_path = target_dir / tmp_name
        try:
            with tmp_path.open("wb") as fh:
                fh.write(encoded)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, final_path)
        except OSError:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return
        _prune_disk_cache(target_dir)
    except (OSError, ValueError, TypeError, zlib.error):
        return


# ---------------------------------------------------------------------------
# Public two-tier lookup & store API
# ---------------------------------------------------------------------------


def _ram_put(content_hash: str, report: A2LReport) -> None:
    stored = _clone_report(report, filename="", path="")
    with _RAM_LOCK:
        _RAM_CACHE.pop(content_hash, None)
        _RAM_CACHE[content_hash] = stored
        while len(_RAM_CACHE) > MAX_RAM_CACHE_ENTRIES:
            _RAM_CACHE.popitem(last=False)


def get_cached_report(
    content_hash: str,
    *,
    resolved_path: Path,
    size_bytes: int,
    cache_dir: Path | None = None,
) -> A2LReport | None:
    """Look up an ``A2LReport`` in RAM LRU then disk cache by ``content_hash``."""
    clean_name = sanitize_text(resolved_path.name)
    clean_path = sanitize_text(str(resolved_path))

    with _RAM_LOCK:
        hit = _RAM_CACHE.get(content_hash)
        if hit is not None:
            _RAM_CACHE.move_to_end(content_hash)
            _STATS["ram_hits"] += 1
            return _clone_report(
                hit,
                filename=clean_name,
                path=clean_path,
            )

    min_disk_bytes = _effective_min_disk_bytes(cache_dir)
    if size_bytes >= min_disk_bytes:
        target_dir = resolve_cache_dir(cache_dir)
        if target_dir is not None:
            disk_hit = _read_disk_entry(target_dir, content_hash)
            if disk_hit is not None:
                _ram_put(content_hash, disk_hit)
                with _RAM_LOCK:
                    _STATS["disk_hits"] += 1
                return _clone_report(
                    disk_hit,
                    filename=clean_name,
                    path=clean_path,
                )

    with _RAM_LOCK:
        _STATS["misses"] += 1
    return None


def store_cached_report(
    content_hash: str,
    report: A2LReport,
    *,
    cache_dir: Path | None = None,
) -> None:
    """Store ``report`` in RAM LRU and (when above threshold) persistent disk cache."""
    _ram_put(content_hash, report)
    min_disk_bytes = _effective_min_disk_bytes(cache_dir)
    if report.size_bytes >= min_disk_bytes:
        target_dir = resolve_cache_dir(cache_dir)
        if target_dir is not None:
            _write_disk_entry(target_dir, content_hash, report)
