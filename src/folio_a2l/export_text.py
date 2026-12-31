"""Atomic text, Markdown, CSV, and JSON exporters and export dispatcher for folio-a2l."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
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
from .rule_catalog import (
    build_rule_coverage,
    resolve_rule,
    rule_catalog_dicts,
)

__all__ = [
    "ACTIONABLE_OVERLAP_CODES",
    "ALIAS_OVERLAP_CODES",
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
    "summarize_audit_metrics",
    "validate_output_path",
]

ACTIONABLE_OVERLAP_CODES: frozenset[str] = frozenset(
    {
        "ADDR_OVERLAP_PARTIAL",
        "ADDR_OVERLAP_BITFIELD_RW",
        "ADDR_OVERLAP_CAL_EXACT",
        "ADDR_OVERLAP_PARTIAL_MEAS",
        "ADDR_OVERLAP",
    }
)
ALIAS_OVERLAP_CODES: frozenset[str] = frozenset(
    {
        "ADDR_OVERLAP_ALIAS",
        "ADDR_BITFIELD_VIEW",
        "ADDR_SUBVIEW",
    }
)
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
_LINE_SEP_RE = re.compile(r"[\r\n\u2028\u2029]")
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


def _is_valid_finding(item: object) -> bool:
    """Return True iff ``item`` is a non-None finding-like object with severity or code."""
    return item is not None and (hasattr(item, "severity") or hasattr(item, "code"))


def _clean_metric_key(raw: object) -> str:
    """Sanitize a metric key into a single-line token free of control, bidi, and line separators."""
    return _LINE_SEP_RE.sub("", sanitize_text(raw, multiline=False)).strip()


def _summarize_with_valid_findings(
    report: A2LReport,
    valid_findings: list[Any],
) -> dict[str, Any]:
    """Compute classified audit metrics from a pre-materialized valid finding list."""
    symbols = _safe_seq(getattr(report, "symbols", None))
    unmapped_ranges = _safe_seq(getattr(report, "unmapped_ranges", None))
    compu_methods = _safe_seq(getattr(report, "compu_methods", None))
    record_layouts = _safe_seq(getattr(report, "record_layouts", None))

    severity_counts: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    code_counter: Counter[str] = Counter()

    for item in valid_findings:
        raw_sev = _clean_metric_key(getattr(item, "severity", ""))
        upper_sev = raw_sev.upper()
        if upper_sev in ("ERROR", "WARNING", "INFO"):
            sev_key = upper_sev
        elif raw_sev:
            sev_key = raw_sev
        else:
            sev_key = "INFO"
        severity_counts[sev_key] = severity_counts.get(sev_key, 0) + 1

        code_key = _clean_metric_key(getattr(item, "code", ""))
        if code_key:
            code_counter[code_key] += 1

    code_counts = dict(sorted(code_counter.items()))
    finding_count = sum(severity_counts.values())

    emitted_overlap_findings = sum(
        code_counts.get(code, 0) for code in ACTIONABLE_OVERLAP_CODES
    )
    emitted_alias_findings = sum(
        code_counts.get(code, 0) for code in ALIAS_OVERLAP_CODES
    )
    emitted_parse_errors = code_counts.get("PARSE_ERROR", 0)

    total_overlap_pairs = max(
        _safe_nonneg_int(getattr(report, "total_overlap_pairs", 0)),
        emitted_overlap_findings,
    )
    total_alias_pairs = max(
        _safe_nonneg_int(getattr(report, "total_alias_pairs", 0)),
        emitted_alias_findings,
    )
    total_parse_errors = max(
        _safe_nonneg_int(getattr(report, "total_parse_errors", 0)),
        emitted_parse_errors,
    )

    sym_actionable = 0
    sym_alias = 0
    for sym in symbols:
        if sym is None:
            continue
        sym_ovl_cnt = _safe_nonneg_int(getattr(sym, "overlap_count", 0))
        sym_sev = _clean_metric_key(getattr(sym, "overlap_severity", "")).upper()
        sym_codes = _safe_seq(getattr(sym, "issue_codes", None))
        has_actionable_code = any(
            _clean_metric_key(code) in ACTIONABLE_OVERLAP_CODES for code in sym_codes
        )
        is_actionable = (
            sym_ovl_cnt > 0
            or sym_sev in ("ERROR", "WARNING")
            or has_actionable_code
        )
        if is_actionable:
            sym_actionable += 1
        elif sym_sev == "INFO":
            sym_alias += 1

    actionable_overlap_symbols = max(
        _safe_nonneg_int(getattr(report, "actionable_overlap_symbols", 0)),
        sym_actionable,
    )
    alias_overlap_symbols = max(
        _safe_nonneg_int(getattr(report, "alias_overlap_symbols", 0)),
        sym_alias,
    )

    unmapped_count = code_counts.get("UNMAPPED_ADDR", 0)
    if unmapped_count == 0:
        unmapped_count = sum(
            _safe_nonneg_int(entry.get("count", 0))
            for entry in unmapped_ranges
            if isinstance(entry, Mapping)
        )

    orphan_count = (
        code_counts.get("ORPHAN_COMPU", 0)
        + code_counts.get("ORPHAN_LAYOUT", 0)
        + code_counts.get("ORPHAN_COMPU_TAB", 0)
    )
    if orphan_count == 0:
        orphan_count = sum(
            1
            for cm in compu_methods
            if cm is not None and bool(getattr(cm, "unused", False))
        ) + sum(
            1
            for rl in record_layouts
            if rl is not None and bool(getattr(rl, "unused", False))
        )

    has_truncation = (
        "FINDINGS_TRUNCATED" in code_counts
        or total_overlap_pairs > emitted_overlap_findings
        or total_alias_pairs > emitted_alias_findings
        or total_parse_errors > emitted_parse_errors
    )

    return {
        "severity_counts": severity_counts,
        "code_counts": code_counts,
        "finding_count": finding_count,
        "emitted_overlap_findings": emitted_overlap_findings,
        "emitted_alias_findings": emitted_alias_findings,
        "emitted_parse_errors": emitted_parse_errors,
        "total_overlap_pairs": total_overlap_pairs,
        "total_alias_pairs": total_alias_pairs,
        "total_parse_errors": total_parse_errors,
        "actionable_overlap_symbols": actionable_overlap_symbols,
        "alias_overlap_symbols": alias_overlap_symbols,
        "unmapped_count": unmapped_count,
        "orphan_count": orphan_count,
        "has_truncation": has_truncation,
    }


def summarize_audit_metrics(report: A2LReport) -> dict[str, Any]:
    """Compute classified read-only audit metrics and uncapped totals for ``report``.

    Guards against malformed collections, non-finding items, and boolean or
    negative attributes; strips ANSI, control, bidi, and Unicode line-separator
    characters from metric keys; and computes exact uncapped overlap, alias,
    parse-error, disjoint overlap-symbol, unmapped, orphan, and truncation
    metrics without mutating ``report`` or importing ``audit`` or ``textual``.
    """
    if report is None:
        raise ValueError("A2L report must not be None")

    valid_findings = [
        item for item in _safe_seq(getattr(report, "findings", None)) if _is_valid_finding(item)
    ]
    return _summarize_with_valid_findings(report, valid_findings)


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
    """Coerce a non-negative integer (rejecting bool, non-int, and negative), else 0."""
    if isinstance(val, bool):
        return 0
    if isinstance(val, int):
        return val if val >= 0 else 0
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
        except (TypeError, ValueError, AttributeError):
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
    if isinstance(value, bool) or not isinstance(value, int):
        return empty
    return f"0x{value:08X}"


def _fmt_int(value: int | None, *, empty: str = "-") -> str:
    if isinstance(value, bool) or not isinstance(value, int):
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


def _append_ecu_identity(
    lines: list[str],
    report: A2LReport,
    *,
    finding_count: int | None = None,
) -> None:
    title_name = _md_inline(getattr(report, "filename", "")) or "(unnamed)"
    lines.append(f"# A2L Analysis Report: {title_name}")
    lines.append("")
    lines.append("## ECU Identity")
    lines.append("")
    f_count = (
        finding_count
        if finding_count is not None
        else summarize_audit_metrics(report)["finding_count"]
    )
    identity_rows: list[tuple[str, str]] = [
        ("Filename", _md_cell(getattr(report, "filename", "") or "-")),
        ("Path", _md_cell(getattr(report, "path", "") or "-")),
        ("Size (bytes)", str(_safe_nonneg_int(getattr(report, "size_bytes", 0)))),
        ("Line Count", str(_safe_nonneg_int(getattr(report, "line_count", 0)))),
        ("Parse Time (ms)", _fmt_float(getattr(report, "parse_ms", 0.0), digits=2)),
        ("ASAP2 Version", _md_cell(getattr(report, "asap2_version", "") or "-")),
        ("Project Name", _md_cell(getattr(report, "project_name", "") or "-")),
        ("Project Comment", _md_cell(getattr(report, "project_comment", "") or "-")),
        ("Header Version", _md_cell(getattr(report, "header_version", "") or "-")),
        ("Header Comment", _md_cell(getattr(report, "header_comment", "") or "-")),
        ("Project No", _md_cell(getattr(report, "project_no", "") or "-")),
        ("Module Name", _md_cell(getattr(report, "module_name", "") or "-")),
        ("Memory Segments", str(len(_safe_seq(getattr(report, "segments", None))))),
        ("Unmapped Clusters", str(len(_safe_seq(getattr(report, "unmapped_ranges", None))))),
        ("Symbols", str(len(_safe_seq(getattr(report, "symbols", None))))),
        ("Groups", str(len(_safe_seq(getattr(report, "groups", None))))),
        ("Functions", str(len(_safe_seq(getattr(report, "functions", None))))),
        ("COMPU_METHODs", str(len(_safe_seq(getattr(report, "compu_methods", None))))),
        ("RECORD_LAYOUTs", str(len(_safe_seq(getattr(report, "record_layouts", None))))),
        ("Audit Findings", str(f_count)),
    ]
    lines.extend(_md_table(("Field", "Value"), identity_rows))
    lines.append("")


def _append_firmware_summary(lines: list[str], fw: Any) -> None:
    lines.append("## Paired Firmware Summary")
    lines.append("")

    fw_filename = _md_cell(_fw_str(fw, "firmware_filename")).strip() or "-"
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
    mod_common = getattr(report, "mod_common", None)
    if isinstance(mod_common, Mapping) and mod_common:
        has_any = True
        lines.append("### MOD_COMMON")
        lines.append("")
        rows = [(_md_cell(k), _md_cell(v)) for k, v in sorted(mod_common.items(), key=lambda kv: str(kv[0]))]
        lines.extend(_md_table(("Parameter", "Value"), rows))
        lines.append("")

    mod_par = getattr(report, "mod_par", None)
    if isinstance(mod_par, Mapping):
        par_scalars = [
            (_md_cell(k), _md_cell(v))
            for k, v in sorted(mod_par.items(), key=lambda kv: str(kv[0]))
            if k != "system_constants"
        ]
        sys_consts_raw = mod_par.get("system_constants")
        sys_consts = list(sys_consts_raw) if isinstance(sys_consts_raw, (list, tuple)) else []
    else:
        par_scalars = []
        sys_consts = []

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

    segments = [s for s in _safe_seq(getattr(report, "segments", None)) if s is not None]
    if segments:
        seg_rows: list[tuple[str, ...]] = []
        seg: MemorySegmentReport
        for seg in segments:
            seg_rows.append(
                (
                    _md_cell(getattr(seg, "name", "")),
                    _md_cell(getattr(seg, "usage", "")),
                    _md_cell(getattr(seg, "kind", "")),
                    _fmt_hex(getattr(seg, "base", None)),
                    _fmt_hex(getattr(seg, "size", None)),
                    _fmt_hex(getattr(seg, "end", None)),
                    _fmt_hex(getattr(seg, "offset", None)),
                    str(_safe_nonneg_int(getattr(seg, "tag_count", 0))),
                    str(_safe_nonneg_int(getattr(seg, "occupied_bytes", 0))),
                    f"{_fmt_float(getattr(seg, 'occupancy_pct', 0.0), digits=1)}%",
                    str(_safe_nonneg_int(getattr(seg, "overlap_count", 0))),
                    _fmt_lines(
                        _safe_nonneg_int(getattr(seg, "line_start", 0)),
                        _safe_nonneg_int(getattr(seg, "line_end", 0)),
                    ),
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

    unmapped = [
        c for c in _safe_seq(getattr(report, "unmapped_ranges", None)) if isinstance(c, Mapping)
    ]
    if unmapped:
        lines.append("### Unmapped Address Clusters")
        lines.append("")
        cluster_rows: list[tuple[str, ...]] = []
        for cluster in unmapped:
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
    section_counts = getattr(report, "section_counts", None)
    if isinstance(section_counts, Mapping) and section_counts:
        has_any = True
        lines.append("### By Section")
        lines.append("")
        sec_rows = [
            (_md_cell(k), str(_safe_nonneg_int(v)))
            for k, v in sorted(section_counts.items(), key=lambda kv: (-_safe_nonneg_int(kv[1]), str(kv[0])))
        ]
        lines.extend(_md_table(("Section", "Count"), sec_rows))
        lines.append("")

    kind_counts = getattr(report, "kind_counts", None)
    if isinstance(kind_counts, Mapping) and kind_counts:
        has_any = True
        lines.append("### By Kind")
        lines.append("")
        kind_rows = [
            (_md_cell(k), str(_safe_nonneg_int(v)))
            for k, v in sorted(kind_counts.items(), key=lambda kv: (-_safe_nonneg_int(kv[1]), str(kv[0])))
        ]
        lines.extend(_md_table(("Kind", "Count"), kind_rows))
        lines.append("")

    region_counts = getattr(report, "region_counts", None)
    if isinstance(region_counts, Mapping) and region_counts:
        has_any = True
        lines.append("### By Memory Region")
        lines.append("")
        reg_rows = [
            (_md_cell(k), str(_safe_nonneg_int(v)))
            for k, v in sorted(region_counts.items(), key=lambda kv: (-_safe_nonneg_int(kv[1]), str(kv[0])))
        ]
        lines.extend(_md_table(("Memory Region", "Count"), reg_rows))
        lines.append("")

    if not has_any:
        lines.append("No symbol breakdown counts recorded.")
        lines.append("")


def _append_symbols_table(lines: list[str], report: A2LReport) -> None:
    lines.append("## Symbols Table")
    lines.append("")

    symbols = [s for s in _safe_seq(getattr(report, "symbols", None)) if s is not None]
    if not symbols:
        lines.append("No symbols found.")
        lines.append("")
        return

    fw = getattr(report, "firmware", None)
    sym_rows: list[tuple[str, ...]] = []
    sym: SymbolReport
    for idx, sym in enumerate(_safe_seq(getattr(report, "symbols", None))):
        if sym is None:
            continue
        lo_lim = getattr(sym, "lower_limit", "")
        hi_lim = getattr(sym, "upper_limit", "")
        if lo_lim or hi_lim:
            limits = f"[{lo_lim}, {hi_lim}]"
        else:
            limits = "-"
        sym_groups = ", ".join(str(g) for g in _safe_seq(getattr(sym, "groups", None)))
        sym_funcs = ", ".join(str(fn) for fn in _safe_seq(getattr(sym, "functions", None)))
        sym_issues = ", ".join(str(c) for c in _safe_seq(getattr(sym, "issue_codes", None)))
        row: tuple[str, ...] = (
            _md_cell(getattr(sym, "name", "")),
            _md_cell(getattr(sym, "section", "")),
            _md_cell(getattr(sym, "kind", "")),
            _fmt_hex(getattr(sym, "address", None)),
            _fmt_int(getattr(sym, "length", None)),
            _md_cell(getattr(sym, "datatype", "")),
            _md_cell(getattr(sym, "segment_name", "") or "-"),
            _md_cell(getattr(sym, "memory_region", "") or "-"),
            _md_cell(getattr(sym, "compu_method", "") or "-"),
            _md_cell(getattr(sym, "record_layout", "") or "-"),
            _md_cell(getattr(sym, "unit", "") or "-"),
            _md_cell(limits),
            _md_cell(sym_groups or "-"),
            _md_cell(sym_funcs or "-"),
            _md_cell(sym_issues or "-"),
            _md_cell(getattr(sym, "description", "") or "-"),
        )
        if fw is not None:
            sv = _lookup_fw_value(fw, idx, getattr(sym, "name", ""))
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
    groups = [g for g in _safe_seq(getattr(report, "groups", None)) if g is not None]
    if groups:
        grp_rows: list[tuple[str, ...]] = []
        node: HierarchyNode
        for node in groups:
            grp_rows.append(
                (
                    _md_cell(getattr(node, "name", "")),
                    "yes" if getattr(node, "is_root", False) else "no",
                    str(len(_safe_seq(getattr(node, "children", None)))),
                    str(len(_safe_seq(getattr(node, "ref_chars", None)))),
                    str(len(_safe_seq(getattr(node, "ref_meas", None)))),
                    _md_cell(getattr(node, "description", "") or "-"),
                    _fmt_lines(
                        _safe_nonneg_int(getattr(node, "line_start", 0)),
                        _safe_nonneg_int(getattr(node, "line_end", 0)),
                    ),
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
    functions = [fn for fn in _safe_seq(getattr(report, "functions", None)) if fn is not None]
    if functions:
        fn_rows: list[tuple[str, ...]] = []
        for node in functions:
            fn_rows.append(
                (
                    _md_cell(getattr(node, "name", "")),
                    str(len(_safe_seq(getattr(node, "children", None)))),
                    str(len(_safe_seq(getattr(node, "def_chars", None)))),
                    str(len(_safe_seq(getattr(node, "ref_chars", None)))),
                    str(len(_safe_seq(getattr(node, "in_meas", None)))),
                    str(len(_safe_seq(getattr(node, "out_meas", None)))),
                    _md_cell(getattr(node, "description", "") or "-"),
                    _fmt_lines(
                        _safe_nonneg_int(getattr(node, "line_start", 0)),
                        _safe_nonneg_int(getattr(node, "line_end", 0)),
                    ),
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
    compu_methods = [cm for cm in _safe_seq(getattr(report, "compu_methods", None)) if cm is not None]
    if compu_methods:
        orphan_cm = sum(1 for cm in compu_methods if getattr(cm, "unused", False))
        lines.append(f"Total: {len(compu_methods)} ({orphan_cm} orphan)")
        lines.append("")
        cm_rows: list[tuple[str, ...]] = []
        cm: CompuMethodReport
        for cm in compu_methods:
            cm_rows.append(
                (
                    _md_cell(getattr(cm, "name", "")),
                    _md_cell(getattr(cm, "conversion_type", "")),
                    _md_cell(getattr(cm, "format_str", "") or "-"),
                    _md_cell(getattr(cm, "unit", "") or "-"),
                    _md_cell(getattr(cm, "formula_summary", "") or "-"),
                    _md_cell(getattr(cm, "tab_ref", "") or "-"),
                    str(_safe_nonneg_int(getattr(cm, "ref_count", 0))),
                    "ORPHAN" if getattr(cm, "unused", False) else "Used",
                    _fmt_lines(
                        _safe_nonneg_int(getattr(cm, "line_start", 0)),
                        _safe_nonneg_int(getattr(cm, "line_end", 0)),
                    ),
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
    record_layouts = [rl for rl in _safe_seq(getattr(report, "record_layouts", None)) if rl is not None]
    if record_layouts:
        orphan_rl = sum(1 for rl in record_layouts if getattr(rl, "unused", False))
        lines.append(f"Total: {len(record_layouts)} ({orphan_rl} orphan)")
        lines.append("")
        rl_rows: list[tuple[str, ...]] = []
        rl: RecordLayoutReport
        for rl in record_layouts:
            rl_fields = ", ".join(str(fld) for fld in _safe_seq(getattr(rl, "fields", None)))
            rl_rows.append(
                (
                    _md_cell(getattr(rl, "name", "")),
                    _md_cell(getattr(rl, "deposit_summary", "") or "-"),
                    _md_cell(getattr(rl, "byte_order", "") or "-"),
                    _md_cell(rl_fields or "-"),
                    str(_safe_nonneg_int(getattr(rl, "ref_count", 0))),
                    "ORPHAN" if getattr(rl, "unused", False) else "Used",
                    _fmt_lines(
                        _safe_nonneg_int(getattr(rl, "line_start", 0)),
                        _safe_nonneg_int(getattr(rl, "line_end", 0)),
                    ),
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

    proto = getattr(report, "protocol", None)
    if proto is None:
        proto_rows: list[tuple[str, str]] = [
            ("A2ML Present", "no"),
            ("IF_DATA Blocks", "0"),
            ("Protocol Layer", "-"),
            ("DAQ Summary", "-"),
            ("Events", "-"),
            ("TYPEDEF_* Count", "0"),
            ("INSTANCE Count", "0"),
            ("BLOB Count", "0"),
            ("TRANSFORMER Count", "0"),
        ]
        lines.extend(_md_table(("Property", "Value"), proto_rows))
        lines.append("")
        return

    events_str = ", ".join(str(ev) for ev in _safe_seq(getattr(proto, "events", None)))
    proto_rows = [
        ("A2ML Present", "yes" if getattr(proto, "has_a2ml", False) else "no"),
        ("IF_DATA Blocks", str(_safe_nonneg_int(getattr(proto, "if_data_count", 0)))),
        ("Protocol Layer", _md_cell(getattr(proto, "protocol_layer", "") or "-")),
        ("DAQ Summary", _md_cell(getattr(proto, "daq_summary", "") or "-")),
        ("Events", _md_cell(events_str or "-")),
        ("TYPEDEF_* Count", str(_safe_nonneg_int(getattr(proto, "typedef_count", 0)))),
        ("INSTANCE Count", str(_safe_nonneg_int(getattr(proto, "instance_count", 0)))),
        ("BLOB Count", str(_safe_nonneg_int(getattr(proto, "blob_count", 0)))),
        ("TRANSFORMER Count", str(_safe_nonneg_int(getattr(proto, "transformer_count", 0)))),
    ]
    lines.extend(_md_table(("Property", "Value"), proto_rows))
    lines.append("")

    xcp_can = getattr(proto, "xcp_can", None)
    if isinstance(xcp_can, Mapping) and xcp_can:
        lines.append("### XCP-on-CAN Parameters")
        lines.append("")
        can_rows = [
            (_md_cell(k), _md_cell(v))
            for k, v in sorted(xcp_can.items(), key=lambda kv: str(kv[0]))
        ]
        lines.extend(_md_table(("Parameter", "Value"), can_rows))
        lines.append("")

    adv_items = [
        item for item in _safe_seq(getattr(proto, "advanced_items", None)) if isinstance(item, Mapping)
    ]
    if adv_items:
        lines.append("### ASAP2 1.7 Advanced Items")
        lines.append("")
        adv_rows: list[tuple[str, ...]] = []
        for item in adv_items:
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


def _append_audit_findings_from_data(
    lines: list[str],
    metrics: dict[str, Any],
    valid_findings: list[Any],
) -> None:
    lines.append("## Integrity Audit Findings")
    lines.append("")

    if (
        not valid_findings
        and metrics["total_overlap_pairs"] == 0
        and metrics["total_alias_pairs"] == 0
        and metrics["total_parse_errors"] == 0
        and metrics["actionable_overlap_symbols"] == 0
        and metrics["alias_overlap_symbols"] == 0
    ):
        lines.append("No integrity audit findings.")
        lines.append("")
        return

    sev = metrics["severity_counts"]
    lines.append(
        f"Summary: {sev['ERROR']} ERROR, {sev['WARNING']} WARNING, {sev['INFO']} INFO"
    )
    lines.append(
        f"Totals: {metrics['total_overlap_pairs']} actionable overlap pair(s) "
        f"({metrics['actionable_overlap_symbols']} symbol(s)) | "
        f"{metrics['total_alias_pairs']} informational alias pair(s) "
        f"({metrics['alias_overlap_symbols']} symbol(s)) | "
        f"{metrics['total_parse_errors']} parse error(s)"
    )

    if metrics["has_truncation"]:
        cap_details: list[str] = []
        if metrics["total_overlap_pairs"] > metrics["emitted_overlap_findings"]:
            cap_details.append(
                f"overlaps {metrics['emitted_overlap_findings']}/{metrics['total_overlap_pairs']}"
            )
        if metrics["total_alias_pairs"] > metrics["emitted_alias_findings"]:
            cap_details.append(
                f"aliases {metrics['emitted_alias_findings']}/{metrics['total_alias_pairs']}"
            )
        if metrics["total_parse_errors"] > metrics["emitted_parse_errors"]:
            cap_details.append(
                f"parse errors {metrics['emitted_parse_errors']}/{metrics['total_parse_errors']}"
            )
        if cap_details:
            detail_str = "; ".join(cap_details)
            lines.append(
                f"Note: Finding rows were capped at display limits ({detail_str}). "
                f"Uncapped totals: {metrics['total_overlap_pairs']} overlap pair(s), "
                f"{metrics['total_alias_pairs']} alias pair(s), "
                f"{metrics['total_parse_errors']} parse error(s)."
            )
        else:
            lines.append(
                "Note: Finding rows were capped at display limits. "
                f"Uncapped totals: {metrics['total_overlap_pairs']} overlap pair(s), "
                f"{metrics['total_alias_pairs']} alias pair(s), "
                f"{metrics['total_parse_errors']} parse error(s)."
            )

    lines.append("")

    if not valid_findings:
        lines.append("No individual audit finding rows recorded.")
        lines.append("")
        return

    finding_rows: list[tuple[str, ...]] = []
    finding: AuditFinding
    for finding in valid_findings:
        finding_rows.append(
            (
                _md_cell(getattr(finding, "severity", "")),
                _md_cell(getattr(finding, "code", "")),
                _md_cell(getattr(finding, "symbol", "") or "-"),
                _fmt_hex(getattr(finding, "address", None)),
                _fmt_int(getattr(finding, "line", None)),
                _md_cell(getattr(finding, "message", "")),
            )
        )
    lines.extend(_md_table(("Severity", "Code", "Symbol", "Address", "Line", "Message"), finding_rows))
    lines.append("")


def _append_audit_findings(lines: list[str], report: A2LReport) -> None:
    if report is None:
        raise ValueError("A2L report must not be None")
    valid_findings = [
        f for f in _safe_seq(getattr(report, "findings", None)) if _is_valid_finding(f)
    ]
    metrics = _summarize_with_valid_findings(report, valid_findings)
    _append_audit_findings_from_data(lines, metrics, valid_findings)


def _append_audit_v2_summary(lines: list[str], report: A2LReport) -> None:
    """Append Audit v2 5-domain gates, untruncated code ledger, and actionable clusters."""
    summary = getattr(report, "audit_summary", None)
    if summary is None:
        return
    verdict = str(getattr(summary, "overall_verdict", "PASS") or "PASS").upper()
    raw_by_code = getattr(summary, "raw_counts_by_code", None)
    if not isinstance(raw_by_code, Mapping):
        raw_by_code = {}
    if verdict == "PASS" and not raw_by_code:
        return

    trunc_by_code = getattr(summary, "truncated_by_code", None)
    if not isinstance(trunc_by_code, Mapping):
        trunc_by_code = {}

    lines.append("### Verification Gates (5 Domains)")
    lines.append("")
    lines.append(f"Overall Verdict: **{verdict}**")
    lines.append("")
    gate_rows: list[tuple[str, ...]] = []
    for g in _safe_seq(getattr(summary, "gates", None)):
        gate_rows.append(
            (
                _md_cell(getattr(g, "domain", "")),
                _md_cell(getattr(g, "status", "PASS")),
                str(_safe_nonneg_int(getattr(g, "error_count", 0))),
                str(_safe_nonneg_int(getattr(g, "warning_count", 0))),
                str(_safe_nonneg_int(getattr(g, "info_count", 0))),
                str(_safe_nonneg_int(getattr(g, "actionable_clusters", 0))),
                str(_safe_nonneg_int(getattr(g, "truncated_detail_rows", 0))),
            )
        )
    if gate_rows:
        lines.extend(
            _md_table(
                ("Domain", "Status", "Errors", "Warnings", "Info", "Actionable Clusters", "Capped Rows"),
                gate_rows,
            )
        )
        lines.append("")

    if raw_by_code:
        cov = build_rule_coverage(raw_by_code, trunc_by_code)
        tier_counts = cov["criticality_counts"]
        lines.append("### Criticality Summary (P0–P3)")
        lines.append("")
        lines.append(
            f"Checked **{cov['total_rules']} rules**: "
            f"**{cov['passed_rules']} passed**, **{cov['triggered_rules']} triggered** "
            f"(P0 Blocker: {tier_counts['P0']}, P1 High: {tier_counts['P1']}, "
            f"P2 Medium: {tier_counts['P2']}, P3 Info: {tier_counts['P3']})."
        )
        lines.append("")
        lines.append("### Untruncated Code Accounting")
        lines.append("")
        code_rows: list[tuple[str, ...]] = []
        for code, raw_cnt in raw_by_code.items():
            rule = resolve_rule(str(code))
            code_rows.append(
                (
                    _md_cell(rule.criticality),
                    _md_cell(rule.rule_id),
                    _md_cell(code),
                    str(_safe_nonneg_int(raw_cnt)),
                    str(_safe_nonneg_int(trunc_by_code.get(code, 0))),
                )
            )
        lines.extend(_md_table(("Tier", "Rule ID", "Code", "Exact Total", "Capped Rows"), code_rows))
        lines.append("")

    islands = list(_safe_seq(getattr(summary, "island_clusters", None)))
    if islands:
        lines.append("### Actionable Root-Cause Clusters")
        lines.append("")
        max_md_clusters = 50
        cl_rows: list[tuple[str, ...]] = []
        for cl in islands[:max_md_clusters]:
            addr_s = getattr(cl, "addr_start", None)
            addr_e = getattr(cl, "addr_end", None)
            if isinstance(addr_s, int) and not isinstance(addr_s, bool):
                if isinstance(addr_e, int) and not isinstance(addr_e, bool) and addr_e > addr_s:
                    span_txt = f"0x{addr_s:08X}..0x{addr_e:08X}"
                else:
                    span_txt = f"0x{addr_s:08X}"
            else:
                span_txt = "(global)"
            hints = [str(h) for h in _safe_seq(getattr(cl, "forensics_summary", None)) if h]
            hl = str(getattr(cl, "headline", "") or "")
            detail = f"{hl} — {hints[0]}" if (hints and hints[0] not in hl) else hl
            rule = resolve_rule(str(getattr(cl, "code", "")), str(getattr(cl, "severity", "")))
            cl_rows.append(
                (
                    _md_cell(getattr(cl, "cluster_id", "")),
                    _md_cell(f"{rule.criticality} · {rule.rule_id}"),
                    _md_cell(getattr(cl, "severity", "")),
                    _md_cell(getattr(cl, "domain", "")),
                    _md_cell(getattr(cl, "code", "")),
                    _md_cell(getattr(cl, "root_cause_tag", "")),
                    str(_safe_nonneg_int(getattr(cl, "raw_finding_count", 0))),
                    _md_cell(getattr(cl, "primary_symbol", "") or "-"),
                    _md_cell(span_txt),
                    _md_cell(detail),
                )
            )
        lines.extend(
            _md_table(
                (
                    "Cluster",
                    "Rule",
                    "Severity",
                    "Domain",
                    "Code",
                    "Tag",
                    "Raw Rows",
                    "Primary Symbol",
                    "Address Span",
                    "Headline / Forensics",
                ),
                cl_rows,
            )
        )
        if len(islands) > max_md_clusters:
            lines.append("")
            lines.append(
                f"Showing top {max_md_clusters} of {len(islands)} cluster(s); export JSON or HTML for the full set."
            )
        lines.append("")


def render_markdown_report(report: A2LReport) -> str:
    """Render an ``A2LReport`` into a structured UTF-8 Markdown document.

    Treats ``report`` as strictly read-only and escapes backslashes, pipes,
    and Unicode line separators in all table cells so no A2L- or firmware-sourced
    text can break GFM tables.
    """
    if report is None:
        raise ValueError("A2L report must not be None")
    valid_findings = [
        f for f in _safe_seq(getattr(report, "findings", None)) if _is_valid_finding(f)
    ]
    metrics = _summarize_with_valid_findings(report, valid_findings)
    lines: list[str] = []
    _append_ecu_identity(lines, report, finding_count=metrics["finding_count"])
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
    _append_audit_findings_from_data(lines, metrics, valid_findings)
    _append_audit_v2_summary(lines, report)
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

    for idx, sym in enumerate(_safe_seq(getattr(report, "symbols", None))):
        if sym is None:
            continue
        raw_addr = getattr(sym, "address", None)
        address_str = (
            f"0x{raw_addr:08X}"
            if isinstance(raw_addr, int) and not isinstance(raw_addr, bool)
            else ""
        )
        raw_len = getattr(sym, "length", None)
        length_str = (
            str(raw_len)
            if isinstance(raw_len, int) and not isinstance(raw_len, bool)
            else ""
        )
        groups_str = ";".join(str(g) for g in _safe_seq(getattr(sym, "groups", None)))
        functions_str = ";".join(str(f) for f in _safe_seq(getattr(sym, "functions", None)))
        actionable_issues = [
            str(code)
            for code in _safe_seq(getattr(sym, "issue_codes", None))
            if _clean_metric_key(code) not in ALIAS_OVERLAP_CODES
        ]
        issues_str = ";".join(actionable_issues)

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
    if report is None:
        raise ValueError("A2L report must not be None")
    payload = report.to_dict()
    av2 = payload.get("audit_summary")
    if isinstance(av2, dict):
        cov = build_rule_coverage(
            av2.get("raw_counts_by_code"),
            av2.get("truncated_by_code"),
        )
        av2["criticality_counts"] = cov["criticality_counts"]
        av2["rule_counts"] = cov["rule_counts"]
        av2["rule_coverage"] = {
            "total_rules": cov["total_rules"],
            "triggered_rules": cov["triggered_rules"],
            "passed_rules": cov["passed_rules"],
        }
        for key in ("island_clusters", "pattern_clusters"):
            items = av2.get(key)
            if isinstance(items, list):
                for cl in items:
                    if isinstance(cl, dict):
                        rule = resolve_rule(str(cl.get("code", "")), str(cl.get("severity", "")))
                        cl["rule_id"] = rule.rule_id
                        cl["criticality"] = rule.criticality
        av2["rule_catalog"] = rule_catalog_dicts()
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
