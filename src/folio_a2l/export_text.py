"""Atomic text, Markdown, CSV, and JSON exporters and export dispatcher for folio-a2l."""

from __future__ import annotations

from collections.abc import Mapping
import csv
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any

from .model import (
    A2LReport,
    AuditFinding,
    CompuMethodReport,
    HierarchyNode,
    MemorySegmentReport,
    RecordLayoutReport,
    SymbolReport,
    sanitize_text,
)

__all__ = [
    "CSV_HEADERS",
    "CSV_PAIRED_HEADERS",
    "FORMULA_TRIGGER_PREFIXES",
    "SUPPORTED_EXPORT_FORMATS",
    "atomic_write_text",
    "export_csv_symbols",
    "export_json_report",
    "export_markdown_report",
    "export_report",
    "render_csv_symbols",
    "render_json_report",
    "render_markdown_report",
    "validate_output_path",
]

SUPPORTED_EXPORT_FORMATS: tuple[str, ...] = ("html", "md", "csv", "json")
CSV_HEADERS: tuple[str, ...] = (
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
)
CSV_PAIRED_HEADERS: tuple[str, ...] = CSV_HEADERS + ("fw_status", "raw_hex", "physical_value")
FORMULA_TRIGGER_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r", "\n")

_FORMULA_AFTER_WS_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@")
_NUMERIC_LIMIT_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", re.ASCII)
_CTRL_PATH_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PATH_SPLIT_RE = re.compile(r"[\\/]")
_MAX_TEMP_PREFIX_BYTES: int = 180


def validate_output_path(out_path: object) -> Path:
    """Validate an export destination path and return the resolved target ``Path``.

    Rejects non-string/bytes/``PathLike[bytes]`` objects, empty or whitespace-only
    paths, embedded NUL/C0/C1/DEL control characters, trailing path separators or
    ``.``/``..`` tail segments, missing parents (``FileNotFoundError``),
    non-directory parents (``ValueError``), and existing directories, symbolic
    links, or non-regular files inspected via ``os.lstat`` on the resolved-parent
    plus leaf target without modifying the filesystem.
    """
    if isinstance(out_path, (bytes, bytearray, memoryview)):
        raise ValueError("Output path must be a str or str PathLike, not bytes")

    if isinstance(out_path, os.PathLike):
        raw = os.fspath(out_path)
        if not isinstance(raw, str):
            raise ValueError("Output path must be a str or str PathLike, not bytes")
    elif isinstance(out_path, str):
        raw = out_path
    else:
        raise ValueError(
            "Output path must be a str or str PathLike, got "
            f"{sanitize_text(type(out_path).__name__, max_len=64)}"
        )

    if not raw or not raw.strip():
        raise ValueError("Output path must not be empty")

    if _CTRL_PATH_RE.search(raw):
        raise ValueError(
            "Output path contains illegal control characters: "
            f"{sanitize_text(raw, max_len=128)}"
        )

    if raw.endswith(("/", "\\")):
        raise ValueError(
            "Output path must not end with a directory separator: "
            f"{sanitize_text(raw, max_len=256)}"
        )

    tail_segment = _PATH_SPLIT_RE.split(raw)[-1]
    if tail_segment in ("", ".", ".."):
        raise ValueError(
            "Output path must refer to a file, not a dot segment: "
            f"{sanitize_text(raw, max_len=256)}"
        )

    raw_path = Path(raw)
    leaf = raw_path.name
    if not leaf or leaf in (".", ".."):
        raise ValueError(
            f"Output path must include a valid filename: {sanitize_text(raw, max_len=256)}"
        )

    parent_raw = raw_path.parent
    try:
        parent_resolved = parent_raw.resolve(strict=True)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Output parent directory does not exist: {sanitize_text(parent_raw, max_len=256)}"
        ) from None
    except NotADirectoryError:
        raise ValueError(
            f"Output parent path is not a directory: {sanitize_text(parent_raw, max_len=256)}"
        ) from None
    except OSError as exc:
        raise ValueError(
            f"Cannot resolve output parent directory '{sanitize_text(parent_raw, max_len=256)}': "
            f"{sanitize_text(exc.strerror or str(exc), max_len=256)}"
        ) from None

    if not parent_resolved.is_dir():
        raise ValueError(
            f"Output parent path is not a directory: {sanitize_text(parent_resolved, max_len=256)}"
        )

    target = parent_resolved / leaf
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return target
    except NotADirectoryError:
        raise ValueError(
            f"Output parent path is not a directory: {sanitize_text(parent_resolved, max_len=256)}"
        ) from None
    except OSError as exc:
        raise ValueError(
            f"Cannot inspect output path '{sanitize_text(target, max_len=256)}': "
            f"{sanitize_text(exc.strerror or str(exc), max_len=256)}"
        ) from None

    if stat.S_ISLNK(st.st_mode):
        raise ValueError(
            f"Output path must not be a symbolic link: {sanitize_text(target, max_len=256)}"
        )
    if stat.S_ISDIR(st.st_mode):
        raise ValueError(
            f"Output path must not be a directory: {sanitize_text(target, max_len=256)}"
        )
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(
            f"Output path must be a regular file: {sanitize_text(target, max_len=256)}"
        )

    return target


def _bounded_temp_prefix(filename: str) -> str:
    """Build a bounded hidden temp-file prefix safe against ENAMETOOLONG."""
    stem = filename[:64]
    while len(stem.encode("utf-8")) > _MAX_TEMP_PREFIX_BYTES:
        stem = stem[:-1]
    return f".{stem}."


def atomic_write_text(out_path: object, content: str) -> tuple[Path, int]:
    """Atomically write UTF-8 text to ``out_path`` via a sibling temporary file.

    Validates ``out_path`` and encodes ``content`` as UTF-8 before touching the
    filesystem, closes the temporary file handle prior to ``os.replace`` or
    error cleanup (Windows ``WinError 32`` safe), and returns ``(target, byte_count)``.
    """
    target = validate_output_path(out_path)

    if not isinstance(content, str):
        raise ValueError(
            "Report content must be a str, got "
            f"{sanitize_text(type(content).__name__, max_len=64)}"
        )

    data = content.encode("utf-8")
    prefix = _bounded_temp_prefix(target.name)
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=prefix,
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_name = handle.name
            handle.write(data)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        # Handle is closed before os.replace (and before error unlink below).
        os.replace(tmp_name, target)
        tmp_name = None
    except BaseException:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise

    return (target, len(data))


def _md_inline(raw: object, *, max_len: int | None = None) -> str:
    """Sanitize arbitrary text into a single line safe for Markdown prose."""
    if raw is None:
        text = ""
    elif isinstance(raw, str):
        text = raw
    else:
        text = str(raw)
    text = (
        text.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\u2028", " ")
        .replace("\u2029", " ")
    )
    return sanitize_text(text, max_len=max_len, multiline=False)


def _md_cell(raw: object, *, max_len: int | None = None) -> str:
    """Sanitize and escape arbitrary text for placement in a GFM table cell."""
    text = _md_inline(raw, max_len=max_len)
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _fw_get(obj: Any, key: str, default: Any = None) -> Any:
    """Read a field from a firmware dataclass/object or Mapping without mutating it."""
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _fw_str(obj: Any, key: str) -> str:
    """Extract a string field from a firmware object or Mapping, mapping None to ''."""
    if obj is None:
        return ""
    val = _fw_get(obj, key, None)
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    return str(val)


def _safe_nonneg_int(val: Any) -> int:
    """Coerce a non-negative integer (or finite non-negative float), else 0."""
    if isinstance(val, bool):
        return 0
    if isinstance(val, int):
        return val if val >= 0 else 0
    if isinstance(val, float):
        if math.isfinite(val) and val >= 0.0:
            return int(val)
        return 0
    return 0


def _safe_hex(val: Any) -> str:
    """Format a non-negative integer address as 8-digit uppercase hex, or '-' otherwise."""
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return f"0x{val:08X}"
    return "-"


def _safe_pct(val: Any) -> float:
    """Coerce a finite percentage value clamped to [0.0, 100.0], defaulting to 0.0."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0.0
    try:
        fval = float(val)
    except OverflowError:
        return 0.0
    if not math.isfinite(fval):
        return 0.0
    if fval <= 0.0:
        return 0.0
    if fval >= 100.0:
        return 100.0
    return fval


def _fw_fmt_label(fmt: Any) -> str:
    """Normalize firmware format token to S19, HEX, or a short uppercase label."""
    if not isinstance(fmt, str):
        return "FW"
    cleaned = _md_inline(fmt).strip()
    if not cleaned:
        return "FW"
    lowered = cleaned.lower()
    if lowered == "srec":
        return "S19"
    if lowered == "ihex":
        return "HEX"
    short = cleaned.upper()[:16].strip()
    return short or "FW"


def _lookup_fw_value(fw: Any, idx: int, name: str) -> Any | None:
    """Resolve the paired firmware value entry for symbol ``(idx, name)`` safely."""
    if fw is None:
        return None
    value_for = getattr(fw, "value_for", None)
    if callable(value_for):
        try:
            return value_for(idx, name)
        except (TypeError, ValueError):
            pass
    dup_map = _fw_get(fw, "duplicate_symbol_values", None)
    if isinstance(dup_map, Mapping):
        dup = dup_map.get(str(idx))
        if dup is not None and _fw_get(dup, "name", None) == name:
            return dup
    sym_map = _fw_get(fw, "symbol_values", None)
    if isinstance(sym_map, Mapping):
        return sym_map.get(name)
    return None


def _fmt_hex(value: int | None, *, empty: str = "-") -> str:
    if value is None or isinstance(value, bool):
        return empty
    return f"0x{value:08X}"


def _fmt_int(value: int | None, *, empty: str = "-") -> str:
    if value is None or isinstance(value, bool):
        return empty
    return str(value)


def _fmt_float(value: float, *, digits: int = 2) -> str:
    safe = value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else 0.0
    return f"{safe:.{digits}f}"


def _fmt_lines(start: int, end: int) -> str:
    if start <= 0 and end <= 0:
        return "-"
    if end <= 0 or end == start:
        return str(start)
    return f"{start}-{end}"


def _md_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _format_system_constant(item: Any) -> tuple[str, str]:
    if isinstance(item, (list, tuple)) and len(item) >= 2:
        return (_md_cell(item[0]), _md_cell(item[1]))
    if isinstance(item, dict):
        name = item.get("name", item.get("key", ""))
        val = item.get("value", "")
        return (_md_cell(name), _md_cell(val))
    return (_md_cell(item), "")


def _append_ecu_identity(lines: list[str], report: A2LReport) -> None:
    title_name = _md_inline(report.filename) or "(unnamed)"
    lines.append(f"# A2L Analysis Report: {title_name}")
    lines.append("")
    lines.append("## ECU Identity")
    lines.append("")
    identity_rows: list[tuple[str, str]] = [
        ("Filename", _md_cell(report.filename or "-")),
        ("Path", _md_cell(report.path or "-")),
        ("Size (bytes)", str(report.size_bytes)),
        ("Line Count", str(report.line_count)),
        ("Parse Time (ms)", _fmt_float(report.parse_ms, digits=2)),
        ("ASAP2 Version", _md_cell(report.asap2_version or "-")),
        ("Project Name", _md_cell(report.project_name or "-")),
        ("Project Comment", _md_cell(report.project_comment or "-")),
        ("Header Version", _md_cell(report.header_version or "-")),
        ("Header Comment", _md_cell(report.header_comment or "-")),
        ("Project No", _md_cell(report.project_no or "-")),
        ("Module Name", _md_cell(report.module_name or "-")),
        ("Memory Segments", str(len(report.segments))),
        ("Unmapped Clusters", str(len(report.unmapped_ranges))),
        ("Symbols", str(len(report.symbols))),
        ("Groups", str(len(report.groups))),
        ("Functions", str(len(report.functions))),
        ("COMPU_METHODs", str(len(report.compu_methods))),
        ("RECORD_LAYOUTs", str(len(report.record_layouts))),
        ("Audit Findings", str(len(report.findings))),
    ]
    lines.extend(_md_table(("Field", "Value"), identity_rows))
    lines.append("")


def _append_firmware_summary(lines: list[str], fw: Any) -> None:
    lines.append("## Paired Firmware Summary")
    lines.append("")

    fw_filename = _md_cell(_fw_str(fw, "firmware_filename")) or "-"
    fw_format = _md_cell(_fw_fmt_label(_fw_get(fw, "firmware_format", "")))
    size_bytes = _safe_nonneg_int(_fw_get(fw, "size_bytes", 0))
    total_data_bytes = _safe_nonneg_int(_fw_get(fw, "total_data_bytes", 0))
    segment_count = _safe_nonneg_int(_fw_get(fw, "segment_count", 0))

    min_hex = _safe_hex(_fw_get(fw, "min_address", None))
    max_hex = _safe_hex(_fw_get(fw, "max_address", None))
    addr_range = f"{min_hex} .. {max_hex}" if (min_hex != "-" and max_hex != "-") else "-"
    start_addr = _safe_hex(_fw_get(fw, "start_address", None))

    header_cell = _md_cell(_fw_str(fw, "header"))

    mapped = _safe_nonneg_int(_fw_get(fw, "mapped_symbols", 0))
    partial = _safe_nonneg_int(_fw_get(fw, "partial_symbols", 0))
    missing = _safe_nonneg_int(_fw_get(fw, "missing_symbols", 0))
    no_addr = _safe_nonneg_int(_fw_get(fw, "no_addr_symbols", 0))
    addr = mapped + partial + missing
    cov = _safe_pct(_fw_get(fw, "coverage_pct", 0.0))

    erased = _safe_nonneg_int(_fw_get(fw, "erased_ff_symbols", 0))
    decoded = _safe_nonneg_int(_fw_get(fw, "decoded_symbols", 0))
    overlaps = _safe_nonneg_int(_fw_get(fw, "overlap_count", 0))
    cs_errs = _safe_nonneg_int(_fw_get(fw, "checksum_errors", 0))
    warnings_raw = _fw_get(fw, "warnings", ())
    warn_count = len(warnings_raw) if isinstance(warnings_raw, (list, tuple)) else 0

    fw_rows: list[tuple[str, str]] = [
        ("Firmware File", fw_filename),
        ("Format", fw_format),
        ("File Size", f"{size_bytes:,} bytes"),
        ("Data Bytes", f"{total_data_bytes:,} bytes"),
        ("Segments", str(segment_count)),
        ("Address Range", addr_range),
        ("Start Address", start_addr),
    ]
    if header_cell.strip():
        fw_rows.append(("S0 Header", header_cell))
    fw_rows.extend(
        [
            (
                "Symbol Coverage",
                f"{mapped}/{addr} mapped ({cov:.1f}%), {partial} partial, {missing} missing, {no_addr} no-addr",
            ),
            ("Erased (0xFF)", str(erased)),
            ("Decoded Values", str(decoded)),
            ("Overlaps", str(overlaps)),
            ("Checksum Errors", str(cs_errs)),
            ("Warnings", str(warn_count)),
        ]
    )
    lines.extend(_md_table(("Property", "Value"), fw_rows))
    lines.append("")


def _append_mod_common_and_par(lines: list[str], report: A2LReport) -> None:
    lines.append("## MOD_COMMON & MOD_PAR")
    lines.append("")

    has_any = False
    if report.mod_common:
        has_any = True
        lines.append("### MOD_COMMON")
        lines.append("")
        rows = [(_md_cell(k), _md_cell(v)) for k, v in sorted(report.mod_common.items(), key=lambda kv: str(kv[0]))]
        lines.extend(_md_table(("Parameter", "Value"), rows))
        lines.append("")

    par_scalars = [
        (_md_cell(k), _md_cell(v))
        for k, v in sorted(report.mod_par.items(), key=lambda kv: str(kv[0]))
        if k != "system_constants"
    ]
    sys_consts_raw = report.mod_par.get("system_constants")
    sys_consts = list(sys_consts_raw) if isinstance(sys_consts_raw, (list, tuple)) else []

    if par_scalars or sys_consts:
        has_any = True
        lines.append("### MOD_PAR")
        lines.append("")
        if par_scalars:
            lines.extend(_md_table(("Parameter", "Value"), par_scalars))
            lines.append("")
        if sys_consts:
            lines.append("#### SYSTEM_CONSTANT")
            lines.append("")
            const_rows = [_format_system_constant(item) for item in sys_consts]
            lines.extend(_md_table(("Constant", "Value"), const_rows))
            lines.append("")

    if not has_any:
        lines.append("No MOD_COMMON or MOD_PAR metadata declared.")
        lines.append("")


def _append_memory_segments(lines: list[str], report: A2LReport) -> None:
    lines.append("## Memory Segments & Unmapped Clusters")
    lines.append("")

    if report.segments:
        seg_rows: list[tuple[str, ...]] = []
        seg: MemorySegmentReport
        for seg in report.segments:
            seg_rows.append(
                (
                    _md_cell(seg.name),
                    _md_cell(seg.usage),
                    _md_cell(seg.kind),
                    _fmt_hex(seg.base),
                    _fmt_hex(seg.size),
                    _fmt_hex(seg.end),
                    _fmt_hex(seg.offset),
                    str(seg.tag_count),
                    str(seg.occupied_bytes),
                    f"{_fmt_float(seg.occupancy_pct, digits=1)}%",
                    str(seg.overlap_count),
                    _fmt_lines(seg.line_start, seg.line_end),
                )
            )
        lines.extend(
            _md_table(
                (
                    "Segment",
                    "Usage",
                    "Kind",
                    "Base",
                    "Size",
                    "End",
                    "Offset",
                    "Symbols",
                    "Occupied (B)",
                    "Occupancy",
                    "Overlaps",
                    "Lines",
                ),
                seg_rows,
            )
        )
        lines.append("")
    else:
        lines.append("No MEMORY_SEGMENT blocks declared.")
        lines.append("")

    if report.unmapped_ranges:
        lines.append("### Unmapped Address Clusters")
        lines.append("")
        cluster_rows: list[tuple[str, ...]] = []
        for cluster in report.unmapped_ranges:
            start = cluster.get("start")
            end = cluster.get("end")
            count = cluster.get("count", 0)
            sample_raw = cluster.get("sample")
            if isinstance(sample_raw, (list, tuple)):
                sample_str = ", ".join(str(s) for s in sample_raw)
            else:
                sample_str = "" if sample_raw is None else str(sample_raw)
            cluster_rows.append(
                (
                    _fmt_hex(start) if isinstance(start, int) and not isinstance(start, bool) else _md_cell(start),
                    _fmt_hex(end) if isinstance(end, int) and not isinstance(end, bool) else _md_cell(end),
                    _md_cell(count),
                    _md_cell(sample_str),
                )
            )
        lines.extend(_md_table(("Start", "End", "Symbols", "Sample"), cluster_rows))
        lines.append("")


def _append_symbol_breakdown(lines: list[str], report: A2LReport) -> None:
    lines.append("## Symbol Kind Breakdown")
    lines.append("")

    has_any = False
    if report.section_counts:
        has_any = True
        lines.append("### By Section")
        lines.append("")
        sec_rows = [
            (_md_cell(k), str(v))
            for k, v in sorted(report.section_counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
        ]
        lines.extend(_md_table(("Section", "Count"), sec_rows))
        lines.append("")

    if report.kind_counts:
        has_any = True
        lines.append("### By Kind")
        lines.append("")
        kind_rows = [
            (_md_cell(k), str(v))
            for k, v in sorted(report.kind_counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
        ]
        lines.extend(_md_table(("Kind", "Count"), kind_rows))
        lines.append("")

    if report.region_counts:
        has_any = True
        lines.append("### By Memory Region")
        lines.append("")
        reg_rows = [
            (_md_cell(k), str(v))
            for k, v in sorted(report.region_counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
        ]
        lines.extend(_md_table(("Memory Region", "Count"), reg_rows))
        lines.append("")

    if not has_any:
        lines.append("No symbol breakdown counts recorded.")
        lines.append("")


def _append_symbols_table(lines: list[str], report: A2LReport) -> None:
    lines.append("## Symbols Table")
    lines.append("")

    if not report.symbols:
        lines.append("No symbols found.")
        lines.append("")
        return

    fw = getattr(report, "firmware", None)
    sym_rows: list[tuple[str, ...]] = []
    sym: SymbolReport
    for idx, sym in enumerate(report.symbols):
        if sym.lower_limit or sym.upper_limit:
            limits = f"[{sym.lower_limit}, {sym.upper_limit}]"
        else:
            limits = "-"
        row: tuple[str, ...] = (
            _md_cell(sym.name),
            _md_cell(sym.section),
            _md_cell(sym.kind),
            _fmt_hex(sym.address),
            _fmt_int(sym.length),
            _md_cell(sym.datatype),
            _md_cell(sym.segment_name or "-"),
            _md_cell(sym.memory_region or "-"),
            _md_cell(sym.compu_method or "-"),
            _md_cell(sym.record_layout or "-"),
            _md_cell(sym.unit or "-"),
            _md_cell(limits),
            _md_cell(", ".join(sym.groups) or "-"),
            _md_cell(", ".join(sym.functions) or "-"),
            _md_cell(", ".join(sym.issue_codes) or "-"),
            _md_cell(sym.description or "-"),
        )
        if fw is not None:
            sv = _lookup_fw_value(fw, idx, sym.name)
            status = _fw_str(sv, "status")
            display_val = _fw_str(sv, "display_value")
            raw_hex = _fw_str(sv, "raw_hex")
            row = row + (
                _md_cell(status) or "-",
                _md_cell(display_val) or "-",
                _md_cell(raw_hex) or "-",
            )
        sym_rows.append(row)

    headers: tuple[str, ...] = (
        "Name",
        "Section",
        "Kind",
        "Address",
        "Length",
        "Datatype",
        "Segment",
        "Region",
        "Compu Method",
        "Record Layout",
        "Unit",
        "Limits",
        "Groups",
        "Functions",
        "Issues",
        "Description",
    )
    if fw is not None:
        headers = headers + ("FW Status", "Value", "Raw Hex")

    lines.extend(_md_table(headers, sym_rows))
    lines.append("")


def _append_hierarchy(lines: list[str], report: A2LReport) -> None:
    lines.append("## Groups & Functions Summary")
    lines.append("")

    lines.append("### Groups")
    lines.append("")
    if report.groups:
        grp_rows: list[tuple[str, ...]] = []
        node: HierarchyNode
        for node in report.groups:
            grp_rows.append(
                (
                    _md_cell(node.name),
                    "yes" if node.is_root else "no",
                    str(len(node.children)),
                    str(len(node.ref_chars)),
                    str(len(node.ref_meas)),
                    _md_cell(node.description or "-"),
                    _fmt_lines(node.line_start, node.line_end),
                )
            )
        lines.extend(
            _md_table(
                ("Group", "Root", "Sub-Groups", "Ref Chars", "Ref Meas", "Description", "Lines"),
                grp_rows,
            )
        )
        lines.append("")
    else:
        lines.append("No GROUP blocks declared.")
        lines.append("")

    lines.append("### Functions")
    lines.append("")
    if report.functions:
        fn_rows: list[tuple[str, ...]] = []
        for node in report.functions:
            fn_rows.append(
                (
                    _md_cell(node.name),
                    str(len(node.children)),
                    str(len(node.def_chars)),
                    str(len(node.ref_chars)),
                    str(len(node.in_meas)),
                    str(len(node.out_meas)),
                    _md_cell(node.description or "-"),
                    _fmt_lines(node.line_start, node.line_end),
                )
            )
        lines.extend(
            _md_table(
                ("Function", "Sub-Functions", "Def Chars", "Ref Chars", "In Meas", "Out Meas", "Description", "Lines"),
                fn_rows,
            )
        )
        lines.append("")
    else:
        lines.append("No FUNCTION blocks declared.")
        lines.append("")


def _append_compu_and_layouts(lines: list[str], report: A2LReport) -> None:
    lines.append("## COMPU_METHOD & RECORD_LAYOUT Summary")
    lines.append("")

    lines.append("### COMPU_METHOD")
    lines.append("")
    if report.compu_methods:
        orphan_cm = sum(1 for cm in report.compu_methods if cm.unused)
        lines.append(f"Total: {len(report.compu_methods)} ({orphan_cm} orphan)")
        lines.append("")
        cm_rows: list[tuple[str, ...]] = []
        cm: CompuMethodReport
        for cm in report.compu_methods:
            cm_rows.append(
                (
                    _md_cell(cm.name),
                    _md_cell(cm.conversion_type),
                    _md_cell(cm.format_str or "-"),
                    _md_cell(cm.unit or "-"),
                    _md_cell(cm.formula_summary or "-"),
                    _md_cell(cm.tab_ref or "-"),
                    str(cm.ref_count),
                    "ORPHAN" if cm.unused else "Used",
                    _fmt_lines(cm.line_start, cm.line_end),
                )
            )
        lines.extend(
            _md_table(
                ("Name", "Type", "Format", "Unit", "Formula / Summary", "Table Ref", "Refs", "Status", "Lines"),
                cm_rows,
            )
        )
        lines.append("")
    else:
        lines.append("No COMPU_METHOD definitions found.")
        lines.append("")

    lines.append("### RECORD_LAYOUT")
    lines.append("")
    if report.record_layouts:
        orphan_rl = sum(1 for rl in report.record_layouts if rl.unused)
        lines.append(f"Total: {len(report.record_layouts)} ({orphan_rl} orphan)")
        lines.append("")
        rl_rows: list[tuple[str, ...]] = []
        rl: RecordLayoutReport
        for rl in report.record_layouts:
            rl_rows.append(
                (
                    _md_cell(rl.name),
                    _md_cell(rl.deposit_summary or "-"),
                    _md_cell(rl.byte_order or "-"),
                    _md_cell(", ".join(rl.fields) or "-"),
                    str(rl.ref_count),
                    "ORPHAN" if rl.unused else "Used",
                    _fmt_lines(rl.line_start, rl.line_end),
                )
            )
        lines.extend(
            _md_table(
                ("Name", "Deposit", "Byte Order", "Fields", "Refs", "Status", "Lines"),
                rl_rows,
            )
        )
        lines.append("")
    else:
        lines.append("No RECORD_LAYOUT definitions found.")
        lines.append("")


def _append_protocol(lines: list[str], report: A2LReport) -> None:
    lines.append("## XCP / IF_DATA & ASAP2 1.7 Summary")
    lines.append("")

    proto = report.protocol
    proto_rows: list[tuple[str, str]] = [
        ("A2ML Present", "yes" if proto.has_a2ml else "no"),
        ("IF_DATA Blocks", str(proto.if_data_count)),
        ("Protocol Layer", _md_cell(proto.protocol_layer or "-")),
        ("DAQ Summary", _md_cell(proto.daq_summary or "-")),
        ("Events", _md_cell(", ".join(proto.events) or "-")),
        ("TYPEDEF_* Count", str(proto.typedef_count)),
        ("INSTANCE Count", str(proto.instance_count)),
        ("BLOB Count", str(proto.blob_count)),
        ("TRANSFORMER Count", str(proto.transformer_count)),
    ]
    lines.extend(_md_table(("Property", "Value"), proto_rows))
    lines.append("")

    if proto.xcp_can:
        lines.append("### XCP-on-CAN Parameters")
        lines.append("")
        can_rows = [
            (_md_cell(k), _md_cell(v))
            for k, v in sorted(proto.xcp_can.items(), key=lambda kv: str(kv[0]))
        ]
        lines.extend(_md_table(("Parameter", "Value"), can_rows))
        lines.append("")

    if proto.advanced_items:
        lines.append("### ASAP2 1.7 Advanced Items")
        lines.append("")
        adv_rows: list[tuple[str, ...]] = []
        for item in proto.advanced_items:
            line_val = item.get("line")
            adv_rows.append(
                (
                    _md_cell(item.get("kind", "")),
                    _md_cell(item.get("name", "")),
                    _md_cell(item.get("description", "") or "-"),
                    _fmt_int(line_val) if isinstance(line_val, int) and not isinstance(line_val, bool) else _md_cell(line_val or "-"),
                )
            )
        lines.extend(_md_table(("Kind", "Name", "Description", "Line"), adv_rows))
        lines.append("")


def _append_audit_findings(lines: list[str], report: A2LReport) -> None:
    lines.append("## Integrity Audit Findings")
    lines.append("")

    if not report.findings:
        lines.append("No integrity audit findings.")
        lines.append("")
        return

    err_count = sum(1 for f in report.findings if f.severity == "ERROR")
    warn_count = sum(1 for f in report.findings if f.severity == "WARNING")
    info_count = sum(1 for f in report.findings if f.severity == "INFO")
    lines.append(f"Summary: {err_count} ERROR, {warn_count} WARNING, {info_count} INFO")
    lines.append("")

    finding_rows: list[tuple[str, ...]] = []
    finding: AuditFinding
    for finding in report.findings:
        finding_rows.append(
            (
                _md_cell(finding.severity),
                _md_cell(finding.code),
                _md_cell(finding.symbol or "-"),
                _fmt_hex(finding.address),
                _fmt_int(finding.line),
                _md_cell(finding.message),
            )
        )
    lines.extend(_md_table(("Severity", "Code", "Symbol", "Address", "Line", "Message"), finding_rows))
    lines.append("")


def render_markdown_report(report: A2LReport) -> str:
    """Render an ``A2LReport`` into a structured UTF-8 Markdown document.

    Treats ``report`` as strictly read-only and escapes backslashes, pipes,
    and Unicode line separators in all table cells so no A2L- or firmware-sourced
    text can break GFM tables.
    """
    lines: list[str] = []
    _append_ecu_identity(lines, report)
    fw = getattr(report, "firmware", None)
    if fw is not None:
        _append_firmware_summary(lines, fw)
    _append_mod_common_and_par(lines, report)
    _append_memory_segments(lines, report)
    _append_symbol_breakdown(lines, report)
    _append_symbols_table(lines, report)
    _append_hierarchy(lines, report)
    _append_compu_and_layouts(lines, report)
    _append_protocol(lines, report)
    _append_audit_findings(lines, report)
    return "\n".join(lines).rstrip("\n") + "\n"


def _is_finite_numeric_limit(value: str) -> bool:
    if not _NUMERIC_LIMIT_RE.fullmatch(value):
        return False
    try:
        return math.isfinite(float(value))
    except (ValueError, OverflowError):
        return False


def _neutralize_csv_cell(raw: object, *, allow_numeric_limit: bool = False) -> str:
    """Neutralize spreadsheet formula triggers by prepending a single quote."""
    if raw is None:
        text = ""
    elif isinstance(raw, str):
        text = raw
    else:
        text = str(raw)
    if not text:
        return ""
    if allow_numeric_limit and _is_finite_numeric_limit(text):
        return text
    if text.startswith(FORMULA_TRIGGER_PREFIXES):
        return "'" + text
    if text.lstrip(" \t\r\n").startswith(_FORMULA_AFTER_WS_PREFIXES):
        return "'" + text
    return text


def render_csv_symbols(report: A2LReport) -> str:
    """Render symbols from ``report`` into RFC 4180 CRLF-terminated UTF-8 CSV.

    Emits the exact 16-column ``CSV_HEADERS`` row when unpaired and the
    19-column ``CSV_PAIRED_HEADERS`` row when ``report.firmware`` is set,
    neutralizing spreadsheet formula triggers across all cells while preserving
    finite signed numeric strings in ``lower_limit``, ``upper_limit``, and
    paired ``physical_value``.
    """
    fw = getattr(report, "firmware", None)
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, dialect="excel", lineterminator="\r\n")
    writer.writerow(CSV_PAIRED_HEADERS if fw is not None else CSV_HEADERS)

    for idx, sym in enumerate(report.symbols):
        address_str = f"0x{sym.address:08X}" if sym.address is not None else ""
        length_str = str(sym.length) if sym.length is not None else ""
        groups_str = ";".join(sym.groups)
        functions_str = ";".join(sym.functions)
        issues_str = ";".join(sym.issue_codes)

        row: tuple[str, ...] = (
            _neutralize_csv_cell(sym.name),
            _neutralize_csv_cell(sym.section),
            _neutralize_csv_cell(sym.kind),
            _neutralize_csv_cell(address_str),
            _neutralize_csv_cell(length_str),
            _neutralize_csv_cell(sym.datatype),
            _neutralize_csv_cell(sym.segment_name),
            _neutralize_csv_cell(sym.memory_region),
            _neutralize_csv_cell(sym.compu_method),
            _neutralize_csv_cell(sym.record_layout),
            _neutralize_csv_cell(sym.unit),
            _neutralize_csv_cell(sym.lower_limit, allow_numeric_limit=True),
            _neutralize_csv_cell(sym.upper_limit, allow_numeric_limit=True),
            _neutralize_csv_cell(groups_str),
            _neutralize_csv_cell(functions_str),
            _neutralize_csv_cell(issues_str),
        )
        if fw is not None:
            sv = _lookup_fw_value(fw, idx, sym.name)
            sv_status = _fw_str(sv, "status")
            sv_raw_hex = _fw_str(sv, "raw_hex")
            sv_display_value = _fw_str(sv, "display_value")
            row = row + (
                _neutralize_csv_cell(sv_status),
                _neutralize_csv_cell(sv_raw_hex),
                _neutralize_csv_cell(sv_display_value, allow_numeric_limit=True),
            )

        writer.writerow(row)

    return buf.getvalue()


def render_json_report(report: A2LReport) -> str:
    """Serialize ``report`` into strict RFC 8259 indented UTF-8 JSON."""
    payload = report.to_dict()
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def export_markdown_report(report: A2LReport, out_path: object) -> tuple[Path, int]:
    """Validate ``out_path`` fail-fast and atomically write a Markdown report."""
    target = validate_output_path(out_path)
    return atomic_write_text(target, render_markdown_report(report))


def export_csv_symbols(report: A2LReport, out_path: object) -> tuple[Path, int]:
    """Validate ``out_path`` fail-fast and atomically write a CSV symbol table."""
    target = validate_output_path(out_path)
    return atomic_write_text(target, render_csv_symbols(report))


def export_json_report(report: A2LReport, out_path: object) -> tuple[Path, int]:
    """Validate ``out_path`` fail-fast and atomically write a JSON report."""
    target = validate_output_path(out_path)
    return atomic_write_text(target, render_json_report(report))


def export_report(report: A2LReport, fmt: object, out_path: object) -> tuple[Path, int]:
    """Dispatch a report export by format name (``html``, ``md``, ``markdown``, ``csv``, ``json``).

    Validates ``fmt`` and ``out_path`` fail-fast before rendering, lazily imports
    ``export_html_report`` for ``html`` to avoid circular imports, and returns
    ``(resolved_path, byte_count)``.
    """
    expected = ", ".join(SUPPORTED_EXPORT_FORMATS)
    if not isinstance(fmt, str):
        raise ValueError(
            f"Unsupported export format {sanitize_text(fmt, max_len=64)!r}; expected one of: {expected}"
        )

    normalized = fmt.strip().lower()
    if normalized not in ("html", "md", "markdown", "csv", "json"):
        raise ValueError(
            f"Unsupported export format {sanitize_text(fmt, max_len=64)!r}; expected one of: {expected}"
        )

    validate_output_path(out_path)

    if normalized == "html":
        from .export_html import export_html_report

        return export_html_report(report, out_path)
    if normalized in ("md", "markdown"):
        return export_markdown_report(report, out_path)
    if normalized == "csv":
        return export_csv_symbols(report, out_path)
    return export_json_report(report, out_path)
