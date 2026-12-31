"""Core data models, constants, text sanitization, and path validation for folio-a2l."""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
import math
import os
from pathlib import Path
import re
import stat
from typing import Any

# Public constants (pinned by interfaces.md)
DEFAULT_MAX_A2L_BYTES: int = 67_108_864
MAX_SECTION_DEPTH: int = 32
MAX_SNIPPET_LINES: int = 24
MAX_SNIPPET_CHARS: int = 4096
MAX_OVERLAP_FINDINGS: int = 200
MAX_OVERLAP_PEERS: int = 16
MAX_PARSE_ERRORS: int = 200
MAX_ERROR_CLUSTER_WITNESSES: int = 5000
MAX_ACTIONABLE_CLUSTERS: int = 500
UNMAPPED_CLUSTER_GAP: int = 0x1000
MAX_ADDRESS_SPACE: int = 1 << 64
MAX_ALIGNMENT_BYTES: int = 64
SEVERITY_RANK: dict[str, int] = {"ERROR": 0, "WARNING": 1, "INFO": 2}
AUDIT_DOMAIN_ORDER: tuple[str, ...] = (
    "FIRMWARE",
    "A2L_STRUCTURE",
    "A2L_OVERLAPS",
    "CROSS_FORENSICS",
    "CAL_SANITY",
)

# Linear, non-backtracking regexes for terminal/control/bidi sanitization.
# Note: Inner negated classes exclude \x1b and \x80-\x9f (C1 controls) so repeated
# unterminated introducers never cause quadratic scanning while still permitting
# printable ASCII and non-ASCII Unicode (>= U+00A0).
_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x80-\x9f]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x80-\x9f]*(?:\x1b\\|\x9c)"
    r"|\x1b[ -/]*[0-~]"
)
_CTRL_SINGLELINE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_MULTILINE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_BIDI_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def sanitize_text(
    raw: object,
    *,
    max_len: int | None = None,
    multiline: bool = False,
) -> str:
    """Sanitize arbitrary text for safe terminal, HTML, and JSON display.

    - Converts ``raw`` to ``str`` (``None`` -> ``""``).
    - Strips 7-bit and 8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/ESC sequences.
    - When ``multiline=True``, normalizes ``\\r\\n``/``\\r`` to ``\\n`` and
      expands ``\\t`` to four spaces; otherwise expands ``\\t`` to one space.
    - Strips C0/C1/DEL control characters (preserving ``\\n`` only when
      ``multiline=True``) and Unicode bidirectional override marks.
    - Optionally clamps the result to ``max_len`` characters.
    """
    if raw is None:
        return ""
    if type(raw) is str:
        if raw.isascii() and raw.isprintable():
            if max_len is None:
                return raw
            if max_len <= 0:
                return ""
            return raw[:max_len] if len(raw) > max_len else raw
        text = raw
    elif isinstance(raw, str):
        text = str.__str__(raw)
    else:
        text = str(raw)

    is_ascii = text.isascii()
    if not is_ascii or "\x1b" in text:
        text = _ANSI_ESCAPE_RE.sub("", text)

    if multiline:
        if "\r" in text:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
        if "\t" in text:
            text = text.replace("\t", "    ")
        text = _CTRL_MULTILINE_RE.sub("", text)
    else:
        if "\t" in text:
            text = text.replace("\t", " ")
        text = _CTRL_SINGLELINE_RE.sub("", text)

    if not is_ascii:
        text = _BIDI_RE.sub("", text)

    if max_len is not None:
        if max_len <= 0:
            return ""
        if len(text) > max_len:
            text = text[:max_len]

    return text


def validate_input_path(
    path: object,
    *,
    max_bytes: int = DEFAULT_MAX_A2L_BYTES,
) -> tuple[Path, int]:
    """Validate an A2L input path and return ``(resolved_path, size_bytes)``.

    Rejects boolean or non-positive ``max_bytes``, ``bytes`` or ``PathLike[bytes]``,
    non-path-like objects, embedded NUL/C0/C1/DEL control characters, missing paths
    (``FileNotFoundError``), non-regular files (``ValueError``), and files larger
    than ``max_bytes`` (``ValueError``).
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError(
            f"max_bytes must be a positive integer, got {sanitize_text(max_bytes, max_len=64)}"
        )

    if isinstance(path, (bytes, bytearray, memoryview)):
        raise ValueError("A2L path must be a str or str PathLike, not bytes")

    if isinstance(path, os.PathLike):
        raw_path = os.fspath(path)
        if not isinstance(raw_path, str):
            raise ValueError("A2L path must be a str or str PathLike, not bytes")
    elif isinstance(path, str):
        raw_path = path
    else:
        raise ValueError(
            "A2L path must be a str or str PathLike, got "
            f"{sanitize_text(type(path).__name__, max_len=64)}"
        )

    if not raw_path:
        raise ValueError("A2L path must not be empty")

    if _CTRL_SINGLELINE_RE.search(raw_path):
        raise ValueError(
            "A2L path contains illegal control characters: "
            f"{sanitize_text(raw_path, max_len=128)}"
        )

    p = Path(raw_path)
    try:
        st = p.stat()
    except FileNotFoundError:
        raise FileNotFoundError(
            f"A2L file not found: {sanitize_text(raw_path, max_len=256)}"
        ) from None
    except OSError as exc:
        raise ValueError(
            f"Cannot access A2L file '{sanitize_text(raw_path, max_len=256)}': "
            f"{sanitize_text(exc.strerror or str(exc), max_len=256)}"
        ) from None

    if not stat.S_ISREG(st.st_mode):
        raise ValueError(
            f"A2L path is not a regular file: {sanitize_text(raw_path, max_len=256)}"
        )

    if st.st_size > max_bytes:
        raise ValueError(f"A2L file exceeds size limit of {max_bytes} bytes")

    try:
        resolved = p.resolve()
    except OSError:
        resolved = p

    return (resolved, int(st.st_size))


@dataclass(frozen=True, slots=True)
class ParserDiagnostic:
    """Typed parser diagnostic record emitted during A2L extraction."""

    code: str
    line: int | None
    symbol: str
    module_name: str
    message: str


@dataclass(frozen=True, slots=True)
class MemorySegmentReport:
    """Audited summary of a declared ASAP2 MEMORY_SEGMENT or MEMORY_LAYOUT."""

    name: str
    usage: str
    kind: str
    base: int
    size: int
    end: int
    offset: int | None
    tag_count: int
    occupied_bytes: int
    occupancy_pct: float
    overlap_count: int
    line_start: int
    line_end: int
    module_name: str = ""
    address_extension: int = 0
    source: str = "MEMORY_SEGMENT"


@dataclass(frozen=True, slots=True)
class SymbolReport:
    """Audited summary of a CHARACTERISTIC, MEASUREMENT, or AXIS_PTS symbol."""

    name: str
    section: str
    kind: str
    address: int | None
    length: int | None
    datatype: str
    unit: str
    lower_limit: str
    upper_limit: str
    compu_method: str
    record_layout: str
    memory_region: str
    segment_name: str
    endian: str
    access: str
    virtual: bool
    symbol_link: str
    display_identifier: str
    description: str
    axes: tuple[str, ...]
    axis_compu_refs: tuple[str, ...]
    groups: tuple[str, ...]
    functions: tuple[str, ...]
    overlap_count: int
    overlap_with: tuple[str, ...]
    issue_codes: tuple[str, ...]
    line_start: int
    line_end: int
    raw_snippet: str
    module_name: str = ""
    address_extension: int = 0
    bit_mask: int | None = None
    bit_operation: str = ""
    address_type: str = "DIRECT"
    symbol_link_offset: int | None = None
    axis_refs: tuple[str, ...] = ()
    overlap_severity: str = ""
    size_unknown: bool = False
    size_reason: str = ""


@dataclass(frozen=True, slots=True)
class HierarchyNode:
    """Extracted ASAP2 GROUP or FUNCTION hierarchy node."""

    kind: str
    name: str
    description: str
    is_root: bool
    children: tuple[str, ...]
    def_chars: tuple[str, ...]
    ref_chars: tuple[str, ...]
    in_meas: tuple[str, ...]
    out_meas: tuple[str, ...]
    ref_meas: tuple[str, ...]
    line_start: int
    line_end: int
    module_name: str = ""
    module_index: int = -1


@dataclass(frozen=True, slots=True)
class CompuMethodReport:
    """Audited summary of an ASAP2 COMPU_METHOD definition."""

    name: str
    conversion_type: str
    format_str: str
    unit: str
    formula_summary: str
    tab_ref: str
    tab_entries: tuple[str, ...]
    ref_count: int
    unused: bool
    line_start: int
    line_end: int
    raw_snippet: str
    module_name: str = ""
    coeffs: tuple[float, ...] = ()


@dataclass(frozen=True, slots=True)
class RecordLayoutReport:
    """Audited summary of an ASAP2 RECORD_LAYOUT definition."""

    name: str
    deposit_summary: str
    byte_order: str
    fields: tuple[str, ...]
    ref_count: int
    unused: bool
    line_start: int
    line_end: int
    raw_snippet: str
    module_name: str = ""


@dataclass(frozen=True, slots=True)
class ProtocolReport:
    """Extracted IF_DATA, XCP-on-CAN, DAQ, EVENT, and ASAP2 1.7 protocol inventory."""

    has_a2ml: bool = False
    if_data_count: int = 0
    protocol_layer: str = ""
    xcp_can: dict[str, str] = field(default_factory=dict)
    daq_summary: str = ""
    events: tuple[str, ...] = ()
    typedef_count: int = 0
    instance_count: int = 0
    blob_count: int = 0
    transformer_count: int = 0
    advanced_items: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class AuditFinding:
    """Single deterministic integrity or parse audit finding."""

    severity: str
    code: str
    symbol: str
    address: int | None
    line: int | None
    message: str


@dataclass(frozen=True, slots=True)
class ActionableCluster:
    """Deterministic root-cause cluster aggregating one or more raw findings."""

    cluster_id: str
    severity: str
    domain: str
    code: str
    root_cause_tag: str
    headline: str
    primary_symbol: str
    record_layout: str
    addr_start: int | None
    addr_end: int | None
    raw_finding_count: int
    affected_symbols: tuple[str, ...]
    forensics_summary: tuple[str, ...]
    sample_findings: tuple[AuditFinding, ...]


@dataclass(frozen=True, slots=True)
class DomainGate:
    """Per-domain verification gate summary with exact untruncated counts."""

    domain: str
    status: str
    error_count: int
    warning_count: int
    info_count: int
    actionable_clusters: int
    truncated_detail_rows: int


@dataclass(frozen=True, slots=True)
class AuditSummaryV2:
    """Untruncated per-severity/per-code accounting, clustering, and 5-domain gates."""

    overall_verdict: str
    raw_counts_by_severity: dict[str, int]
    raw_counts_by_code: dict[str, int]
    truncated_by_severity: dict[str, int]
    truncated_by_code: dict[str, int]
    gates: tuple[DomainGate, ...]
    island_clusters: tuple[ActionableCluster, ...]
    pattern_clusters: tuple[ActionableCluster, ...]
    actionable_cluster_count: int
    error_cluster_count: int
    warning_cluster_count: int
    info_cluster_count: int
    truncated_sentinel_count: int = 0


def _to_json_safe(value: Any) -> Any:
    """Recursively convert values into strict RFC 8259 JSON-compatible Python data."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else 0.0
    if isinstance(value, Path):
        return sanitize_text(str(value))
    if isinstance(value, os.PathLike):
        raw = os.fspath(value)
        if isinstance(raw, bytes):
            return sanitize_text(raw.decode("utf-8", errors="replace"))
        return sanitize_text(raw)
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: _to_json_safe(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, dict):
        return {sanitize_text(str(k)): _to_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_to_json_safe(item) for item in value]
        return sorted(items, key=str)
    return sanitize_text(str(value))


@dataclass(slots=True)
class A2LReport:
    """Complete structured analysis and integrity audit report for an ASAP2 A2L file."""

    filename: str = ""
    path: str = ""
    size_bytes: int = 0
    line_count: int = 0
    parse_ms: float = 0.0
    asap2_version: str = ""
    project_name: str = ""
    project_comment: str = ""
    header_comment: str = ""
    header_version: str = ""
    project_no: str = ""
    module_name: str = ""
    mod_common: dict[str, str] = field(default_factory=dict)
    mod_par: dict[str, Any] = field(default_factory=lambda: {"system_constants": []})
    section_counts: dict[str, int] = field(default_factory=dict)
    kind_counts: dict[str, int] = field(default_factory=dict)
    region_counts: dict[str, int] = field(default_factory=dict)
    segments: list[MemorySegmentReport] = field(default_factory=list)
    unmapped_ranges: list[dict[str, Any]] = field(default_factory=list)
    symbols: list[SymbolReport] = field(default_factory=list)
    groups: list[HierarchyNode] = field(default_factory=list)
    functions: list[HierarchyNode] = field(default_factory=list)
    compu_methods: list[CompuMethodReport] = field(default_factory=list)
    record_layouts: list[RecordLayoutReport] = field(default_factory=list)
    protocol: ProtocolReport = field(default_factory=ProtocolReport)
    findings: list[AuditFinding] = field(default_factory=list)
    total_overlap_pairs: int = 0
    total_error_overlap_pairs: int = 0
    total_warning_overlap_pairs: int = 0
    total_alias_pairs: int = 0
    total_parse_errors: int = 0
    actionable_overlap_symbols: int = 0
    alias_overlap_symbols: int = 0
    firmware: Any | None = None
    audit_summary: AuditSummaryV2 | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into strict RFC 8259 JSON-compatible dicts and lists."""
        return _to_json_safe(self)
