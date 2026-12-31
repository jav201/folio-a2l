"""Canonical 33-Rule Criticality Map (P0-P3) and Error Reference Catalog for folio-a2l.

Pure Python 3.12 standard library only (zero imports of ``textual``, ``folio``,
or ``s19_app``; zero file or terminal I/O). Assigns every audit finding code a
stable, greppable Rule ID (``FW-*``, ``STR-*``, ``OVL-*``, ``SEM-*``, ``XRF-*``,
``CAL-*``), criticality tier (``P0``..``P3``), plain-English summary, ECU risk,
and concrete remediation guidance.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "CRITICALITY_META",
    "CRITICALITY_ORDER",
    "RULE_BY_ID",
    "RULE_CATALOG",
    "RuleDef",
    "build_rule_coverage",
    "resolve_rule",
    "rule_catalog_dicts",
]

CRITICALITY_ORDER: tuple[str, ...] = ("P0", "P1", "P2", "P3")

CRITICALITY_META: dict[str, dict[str, str]] = {
    "P0": {
        "label": "P0 · Blocker",
        "short": "Fix before flash — corrupts memory or ECU math.",
    },
    "P1": {
        "label": "P1 · High",
        "short": "Verify / waive — live flash anomaly or unmapped symbol.",
    },
    "P2": {
        "label": "P2 · Medium",
        "short": "Hygiene — alignment, limit bounds, or A2L cleanup.",
    },
    "P3": {
        "label": "P3 · Info",
        "short": "Benign patterns (RAM aliases, subviews) — rolled up.",
    },
}


@dataclass(frozen=True, slots=True)
class RuleDef:
    """Immutable metadata entry for one audit rule in the 33-rule catalog."""

    rule_id: str
    codes: tuple[str, ...]
    domain: str
    criticality: str  # "P0" | "P1" | "P2" | "P3"
    title: str
    quick: str
    meaning: str
    risk: str
    action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "codes": list(self.codes),
            "domain": self.domain,
            "criticality": self.criticality,
            "title": self.title,
            "quick": self.quick,
            "meaning": self.meaning,
            "risk": self.risk,
            "action": self.action,
        }


RULE_CATALOG: tuple[RuleDef, ...] = (
    # FIRMWARE (FW-001 .. FW-004)
    RuleDef(
        rule_id="FW-001",
        codes=("FW_CHECKSUM_MISMATCH", "FW_CHECKSUM_ERROR", "S19_CHECKSUM_ERROR", "HEX_CHECKSUM_ERROR"),
        domain="FIRMWARE",
        criticality="P0",
        title="Firmware Record Checksum Mismatch",
        quick="Corrupt S-record/HEX checksum byte.",
        meaning="One or more S-record or Intel HEX lines failed byte checksum verification.",
        risk="Flashing a corrupted image can brick the ECU or silently program wrong calibration values.",
        action="Re-export or re-download the S19/HEX from the build server and verify SHA-256.",
    ),
    RuleDef(
        rule_id="FW-002",
        codes=("FW_PARSE_ERROR", "FW_SYNTAX_ERROR", "FW_INVALID_RECORD", "S19_PARSE_ERROR", "HEX_PARSE_ERROR"),
        domain="FIRMWARE",
        criticality="P0",
        title="Malformed Firmware Record Syntax",
        quick="Broken record framing or invalid hex.",
        meaning="A line in the S19/HEX file violates record framing, byte-count, or hex encoding rules.",
        risk="Flash tools may abort mid-programming or skip affected memory blocks.",
        action="Inspect the flagged line and regenerate the firmware image from the linker.",
    ),
    RuleDef(
        rule_id="FW-003",
        codes=("FW_ADDRESS_OVERLAP", "FW_OVERLAP_CONFLICT", "FW_DUPLICATE_ADDR_CONFLICT"),
        domain="FIRMWARE",
        criticality="P0",
        title="Conflicting Duplicate Address in Firmware",
        quick="Same flash byte written with two values.",
        meaning="Two records in the same S19/HEX write different byte values to the same flash address.",
        risk="Flash programming becomes order-dependent, causing silent data corruption.",
        action="Fix linker script placement or merge script so each flash address has one unique byte.",
    ),
    RuleDef(
        rule_id="FW-004",
        codes=("FW_MISSING_TERMINATION", "FW_OUT_OF_ORDER", "FW_EMPTY_FILE", "FW_DUPLICATE_ADDR_IDENTICAL"),
        domain="FIRMWARE",
        criticality="P2",
        title="Firmware Framing Hygiene Notice",
        quick="Missing EOF/S7-S9 or unsorted addresses.",
        meaning="Missing termination record, identical duplicate write, or non-monotonic record addresses.",
        risk="Some legacy flash loaders reject unsorted or unterminated images.",
        action="Normalize/sort with srec_cat or s19_app export before release.",
    ),
    # A2L STRUCTURE (STR-001 .. STR-009)
    RuleDef(
        rule_id="STR-001",
        codes=("PARSE_ERROR", "A2L_STRUCTURE_ERROR", "SYNTAX_ERROR"),
        domain="A2L_STRUCTURE",
        criticality="P0",
        title="A2L Block / Syntax Parse Error",
        quick="Unclosed /begin../end or broken syntax.",
        meaning="Unclosed /begin../end block or malformed ASAM MCD-2 MC syntax in the A2L file.",
        risk="Calibration tools (INCA, CANape) may fail to load or silently drop symbols.",
        action="Fix the syntax error at the reported line in the A2L generator template.",
    ),
    RuleDef(
        rule_id="STR-002",
        codes=("DUPLICATE_SYMBOL", "A2L_DUPLICATE_SYMBOL"),
        domain="A2L_STRUCTURE",
        criticality="P0",
        title="Duplicate Symbol in Module",
        quick="Same symbol name defined twice.",
        meaning="Two CHARACTERISTIC, MEASUREMENT, or AXIS_PTS entries share the exact same name in one MODULE.",
        risk="Calibration tools resolve the name ambiguously and may patch the wrong address.",
        action="Deduplicate symbol generation in the A2L linker/updater step.",
    ),
    RuleDef(
        rule_id="STR-003",
        codes=("INVALID_ADDRESS", "A2L_INVALID_ADDRESS", "MISSING_ADDRESS"),
        domain="A2L_STRUCTURE",
        criticality="P0",
        title="Invalid or Missing ECU Address",
        quick="Non-virtual symbol lacks valid hex addr.",
        meaning="A non-virtual symbol declares a missing, negative, or non-hex ECU_ADDRESS.",
        risk="Tooling cannot locate the parameter in ECU memory.",
        action="Re-run ELF/DWARF address update (ASAP2Updater) and verify linker map.",
    ),
    RuleDef(
        rule_id="STR-004",
        codes=("SEGMENT_OVERFLOW", "A2L_SEGMENT_OVERFLOW"),
        domain="A2L_STRUCTURE",
        criticality="P0",
        title="Symbol Exceeds MEMORY_SEGMENT",
        quick="Symbol tail spills past segment end.",
        meaning="Symbol starts inside a MEMORY_SEGMENT but its declared byte span extends past segment end.",
        risk="Writing the tail can overwrite adjacent flash sectors or CRC/checksum areas.",
        action="Verify RECORD_LAYOUT byte size against linker map and MOD_PAR segment bounds.",
    ),
    RuleDef(
        rule_id="STR-005",
        codes=("UNKNOWN_SIZE", "A2L_UNKNOWN_SIZE"),
        domain="A2L_STRUCTURE",
        criticality="P1",
        title="Unknown Symbol Byte Size",
        quick="Layout/datatype unmodeled; size unknown.",
        meaning="RECORD_LAYOUT or datatype is missing/unmodeled, preventing exact span verification.",
        risk="Overlap and flash bounds checks cannot protect this symbol.",
        action="Define the referenced RECORD_LAYOUT and verify MATRIX_DIM / FNC_VALUES.",
    ),
    RuleDef(
        rule_id="STR-006",
        codes=("UNMAPPED_ADDR", "A2L_UNMAPPED_ADDR", "NO_MEMORY_SEGMENTS", "A2L_NO_MEMORY_SEGMENTS"),
        domain="A2L_STRUCTURE",
        criticality="P1",
        title="Address Outside MEMORY_SEGMENTs",
        quick="Symbol falls outside all MOD_PAR regions.",
        meaning="Addressed symbol does not fall within any declared MOD_PAR MEMORY_SEGMENT range.",
        risk="XCP/CCP tools may refuse access or misclassify flash vs RAM.",
        action="Declare the missing MEMORY_SEGMENT in MOD_PAR or verify linked address.",
    ),
    RuleDef(
        rule_id="STR-007",
        codes=(
            "UNRESOLVED_INCLUDE",
            "A2L_UNRESOLVED_INCLUDE",
            "BROKEN_REF",
            "BROKEN_COMPU_REF",
            "BROKEN_LAYOUT_REF",
            "BROKEN_AXIS_REF",
            "DUPLICATE_DEFINITION",
            "A2L_DUPLICATE_DEFINITION",
            "ORPHAN_COMPU",
            "ORPHAN_LAYOUT",
            "ORPHAN_COMPU_TAB",
            "UNRECOGNIZED_BLOCK",
        ),
        domain="A2L_STRUCTURE",
        criticality="P2",
        title="Broken Ref, Dup Def, Orphan, or Missing /include",
        quick="Stale GROUP/FUNC ref, orphan def, or missing include.",
        meaning="A reference points to an unknown target, a definition repeats/is unused, or /include is missing.",
        risk="Calibration tree is incomplete or resolves an unexpected conversion/layout.",
        action="Include all A2L fragments and clean stale or orphaned definitions.",
    ),
    RuleDef(
        rule_id="STR-008",
        codes=("UNALIGNED_ADDRESS", "A2L_UNALIGNED_ADDRESS"),
        domain="A2L_STRUCTURE",
        criticality="P2",
        title="Unaligned ECU Address",
        quick="Address not a multiple of datatype width.",
        meaning="Symbol address is not naturally aligned to its datatype width (e.g., UWORD at odd address).",
        risk="Strict-alignment MCUs (TriCore, PowerPC, Cortex-R) can trap or indicates a shifted address.",
        action="Confirm __packed__ struct or fix off-by-one address update.",
    ),
    RuleDef(
        rule_id="STR-009",
        codes=("ZERO_ADDRESS", "A2L_ZERO_ADDRESS"),
        domain="A2L_STRUCTURE",
        criticality="P3",
        title="0x00000000 Placeholder Address",
        quick="Unlinked / stripped debug symbol at 0x0.",
        meaning="Symbol still holds placeholder ECU address 0x00000000 (commonly stripped debug variables).",
        risk="Benign if unused; cannot be calibrated in flash.",
        action="Exclude dead symbols during ASAP2Updater or ignore if intentionally stripped.",
    ),
    # A2L OVERLAPS (OVL-001 .. OVL-006)
    RuleDef(
        rule_id="OVL-001",
        codes=("ADDR_OVERLAP_PARTIAL", "A2L_OVERLAP_CONFLICT"),
        domain="A2L_OVERLAPS",
        criticality="P0",
        title="Writable Flash/Cal Partial Overlap",
        quick="Two writable blocks collide in memory.",
        meaning="Two writable symbols partially overlap in address space.",
        risk="Tuning one map/table overwrites neighboring calibration bytes in flash (phantom headers, wrong datatype width, or oversized dims).",
        action="Inspect the VS card & S19 Forensic Proof tag, then fix the oversized RECORD_LAYOUT or linker address.",
    ),
    RuleDef(
        rule_id="OVL-002",
        codes=("ADDR_OVERLAP_CAL_EXACT", "ADDR_OVERLAP_BITFIELD_RW", "A2L_OVERLAP_CAL_EXACT"),
        domain="A2L_OVERLAPS",
        criticality="P1",
        title="Exact-Span Calibration Collision",
        quick="Two writable cals share exact start+size.",
        meaning="Two distinct writable calibration symbols map to the exact same start address and byte length.",
        risk="Editing either symbol overwrites the other; could be an intentional variant union or collision.",
        action="Confirm intentional aliasing or separate linker addresses.",
    ),
    RuleDef(
        rule_id="OVL-003",
        codes=("ADDR_OVERLAP_PARTIAL_MEAS", "A2L_OVERLAP_PARTIAL_MEAS"),
        domain="A2L_OVERLAPS",
        criticality="P2",
        title="Read-Only Measurement Partial Overlap",
        quick="RO signals partially overlap w/o mask.",
        meaning="Two read-only MEASUREMENTs share a partial span without SYMBOL_LINK or disjoint BIT_MASK.",
        risk="Cannot corrupt flash, but may indicate wrong measurement datatype width or missing BIT_MASK.",
        action="Add BIT_MASK or SYMBOL_LINK if viewing struct/bitfield sub-members.",
    ),
    RuleDef(
        rule_id="OVL-004",
        codes=("SEGMENT_OVERLAP", "A2L_SEGMENT_OVERLAP"),
        domain="A2L_OVERLAPS",
        criticality="P2",
        title="Overlapping MEMORY_SEGMENTs",
        quick="Two MOD_PAR segments overlap in range.",
        meaning="Two MEMORY_SEGMENT declarations in the same module/extension overlap in address range.",
        risk="Ambiguous flash/RAM classification and XCP page switching.",
        action="Reconcile MOD_PAR MEMORY_SEGMENT bounds with the linker script.",
    ),
    RuleDef(
        rule_id="OVL-005",
        codes=("ADDR_OVERLAP_ALIAS", "ADDR_BITFIELD_VIEW", "A2L_OVERLAP_ALIAS"),
        domain="A2L_OVERLAPS",
        criticality="P3",
        title="Benign Read-Only Alias / Mirror",
        quick="RO signal mirrors same addr+size (safe).",
        meaning="Two read-only signals share exact address and span, or a MEASUREMENT mirrors a CHARACTERISTIC.",
        risk="Expected automotive pattern (diagnostic mirrors, Simulink aliases). Zero corruption risk.",
        action="No action needed — rolled up automatically.",
    ),
    RuleDef(
        rule_id="OVL-006",
        codes=("ADDR_SUBVIEW", "A2L_SUBVIEW"),
        domain="A2L_OVERLAPS",
        criticality="P3",
        title="Declared Struct / Axis Subview",
        quick="Child symbol linked inside parent struct.",
        meaning="Child symbol lies wholly inside a parent struct/table linked via SYMBOL_LINK or AXIS_PTS_REF.",
        risk="Expected structured access pattern. Zero corruption risk.",
        action="No action needed.",
    ),
    # A2L SEMANTICS (SEM-001 .. SEM-005)
    RuleDef(
        rule_id="SEM-001",
        codes=("FIX_AXIS_WITH_NO_AXIS_PTS", "A2L_FIX_AXIS_WITH_NO_AXIS_PTS"),
        domain="A2L_STRUCTURE",
        criticality="P0",
        title="FIX_AXIS + Inline NO_AXIS_PTS Header",
        quick="Layout adds phantom header bytes to FIX_AXIS.",
        meaning="CHARACTERISTIC uses FIX_AXIS (no axis counts in flash), yet RECORD_LAYOUT declares inline NO_AXIS_PTS_*.",
        risk="Tools shift every read/write by the phantom header size (+4/+8 B), corrupting the table and overflowing into neighbors.",
        action="Assign a FNC_VALUES-only RECORD_LAYOUT (no NO_AXIS_PTS_*) for FIX_AXIS tables.",
    ),
    RuleDef(
        rule_id="SEM-002",
        codes=("AXIS_COUNT_MISMATCH", "A2L_AXIS_COUNT_MISMATCH"),
        domain="A2L_STRUCTURE",
        criticality="P0",
        title="CHARACTERISTIC Axis Count Mismatch",
        quick="AXIS_DESCR count != CURVE(1)/MAP(2)/CUBE.",
        meaning="Number of AXIS_DESCR blocks does not match the CHARACTERISTIC dimensionality.",
        risk="Calibration editors compute wrong total byte size and table indexing.",
        action="Add missing AXIS_DESCR or fix CHARACTERISTIC kind keyword.",
    ),
    RuleDef(
        rule_id="SEM-003",
        codes=("RAT_FUNC_ZERO_DENOM", "A2L_RAT_FUNC_ZERO_DENOM"),
        domain="CAL_SANITY",
        criticality="P0",
        title="RAT_FUNC Zero Denominator",
        quick="COMPU_METHOD COEFFS divide by zero.",
        meaning="RAT_FUNC conversion formula denominator coefficients (d, e, f) evaluate to 0.",
        risk="Physical-to-raw conversion divides by zero, crashing tools or yielding non-finite floats.",
        action="Correct the 6 COEFFS values in COMPU_METHOD.",
    ),
    RuleDef(
        rule_id="SEM-004",
        codes=("LIMIT_EXCEEDS_DATATYPE", "A2L_LIMIT_EXCEEDS_DATATYPE"),
        domain="CAL_SANITY",
        criticality="P2",
        title="Limits Exceed Datatype Range",
        quick="[min, max] wider than raw datatype fits.",
        meaning="Declared [lower_limit, upper_limit] exceeds min/max representable by raw datatype + COMPU_METHOD.",
        risk="Values entered inside A2L limits can silently wrap or saturate in flash.",
        action="Tighten lower/upper limits to match representable datatype range.",
    ),
    RuleDef(
        rule_id="SEM-005",
        codes=("INVERTED_LIMITS", "A2L_INVERTED_LIMITS"),
        domain="CAL_SANITY",
        criticality="P2",
        title="Inverted Limits (Lower > Upper)",
        quick="Declared lower_limit > upper_limit.",
        meaning="Declared lower_limit is strictly greater than upper_limit.",
        risk="Calibration tools reject edits or invert limit gauges.",
        action="Swap or correct lower_limit and upper_limit.",
    ),
    # CROSS-ARTIFACT FORENSICS (XRF-001 .. XRF-004)
    RuleDef(
        rule_id="XRF-001",
        codes=("CROSS_S19_PARTIAL_OUT_OF_RANGE",),
        domain="CROSS_FORENSICS",
        criticality="P0",
        title="Flash Symbol Partially Outside Image",
        quick="Starts inside S19, tail spills past EOF.",
        meaning="Symbol starts inside mapped S19/HEX bytes, but its tail extends past programmed range.",
        risk="Strongly indicates an oversized A2L RECORD_LAYOUT or truncated firmware image.",
        action="Compare A2L span against linker map and S19/HEX segment end.",
    ),
    RuleDef(
        rule_id="XRF-002",
        codes=("CROSS_S19_AXIS_COUNT_MISMATCH",),
        domain="CROSS_FORENSICS",
        criticality="P0",
        title="Live Inline NO_AXIS_PTS Invalid",
        quick="Flash header count is 0, 0xFFFF, or > max.",
        meaning="Live axis count read from S19/HEX is 0, erased, or exceeds A2L max_axis_points.",
        risk="ECU interpolation reads past bounds or A2L byte order/header layout is wrong.",
        action="Check BYTE_ORDER and verify whether the table actually has an inline header.",
    ),
    RuleDef(
        rule_id="XRF-003",
        codes=("TRIPLE_NAME_ADDRESS_MISMATCH",),
        domain="CROSS_FORENSICS",
        criticality="P0",
        title="A2L vs MAC Address Disagreement",
        quick="Same symbol has different A2L & MAC addrs.",
        meaning="Same symbol name resolves to different addresses in A2L vs MAC.",
        risk="A2L and MAC come from mismatched builds; patching targets wrong memory.",
        action="Regenerate A2L and MAC from the exact same ELF/linker output.",
    ),
    RuleDef(
        rule_id="XRF-004",
        codes=("CROSS_S19_OUT_OF_RANGE", "CROSS_A2L_S19_OUT_OF_RANGE", "CROSS_S19_UNMAPPED_SEGMENT"),
        domain="CROSS_FORENSICS",
        criticality="P1",
        title="Flash Symbol Absent From Image",
        quick="Entire flash span missing in paired S19.",
        meaning="Flash symbol address range is completely absent from paired S19/HEX.",
        risk="May belong to a separate flash bank (CAL vs CODE file) or mismatched build.",
        action="Confirm if segment lives in a sibling dataset file.",
    ),
    # CALIBRATION SANITY (CAL-001 .. CAL-005)
    RuleDef(
        rule_id="CAL-001",
        codes=("CROSS_S19_FLOAT_NAN_INF",),
        domain="CAL_SANITY",
        criticality="P0",
        title="Live Non-Finite IEEE-754 Float (Not-a-Number / Inf)",
        quick="Flash float bytes decode as non-finite IEEE-754.",
        meaning="Firmware bytes for FLOAT32_IEEE / FLOAT64_IEEE decode as non-finite IEEE-754 (not-a-number or ±Inf).",
        risk="Propagates non-finite values through ECU control loops, causing limp-home or undefined outputs.",
        action="Inspect raw flash bytes, check endianness, and re-flash a finite value.",
    ),
    RuleDef(
        rule_id="CAL-002",
        codes=("CROSS_S19_AXIS_NOT_MONOTONIC",),
        domain="CAL_SANITY",
        criticality="P0",
        title="Non-Monotonic Axis in Flash",
        quick="Live AXIS_PTS reverses or duplicates.",
        meaning="Live AXIS_PTS breakpoints in S19/HEX are not strictly monotonic.",
        risk="Binary-search ECU interpolation returns corrupt lookup results.",
        action="Restore strictly monotonic axis breakpoints in the calibration image.",
    ),
    RuleDef(
        rule_id="CAL-003",
        codes=("CROSS_S19_ALL_FF_ERASED",),
        domain="CAL_SANITY",
        criticality="P1",
        title="All-0xFF Erased Flash Calibration",
        quick="Multi-byte cal is 100% 0xFF (unflashed).",
        meaning="All bytes of a multi-byte flash CHARACTERISTIC in S19/HEX are 0xFF.",
        risk="Indicates an uninitialized calibration parameter or missing patch.",
        action="Confirm sentinel intent or flash the intended default value.",
    ),
    RuleDef(
        rule_id="CAL-004",
        codes=("CROSS_S19_INVALID_ENUM",),
        domain="CAL_SANITY",
        criticality="P1",
        title="Undefined Live Enum Value",
        quick="Flash integer missing from COMPU_VTAB.",
        meaning="Decoded raw integer from S19/HEX is not listed in referenced COMPU_VTAB.",
        risk="ECU state machine enters default/fault path or A2L enum table is stale.",
        action="Update COMPU_VTAB or correct the flashed mode integer.",
    ),
    RuleDef(
        rule_id="CAL-005",
        codes=("CROSS_S19_VALUE_OUT_OF_LIMITS",),
        domain="CAL_SANITY",
        criticality="P1",
        title="Live Value Outside A2L Limits",
        quick="Flashed physical value violates [min..max].",
        meaning="Decoded physical calibration value in S19/HEX lies outside [lower_limit, upper_limit].",
        risk="Out-of-spec value flashed into ECU or stale A2L limits.",
        action="Verify against calibration spec and reconcile flash value or A2L limits.",
    ),
)

RULE_BY_ID: dict[str, RuleDef] = {r.rule_id: r for r in RULE_CATALOG}

_CODE_TO_RULE: dict[str, RuleDef] = {
    code.upper(): rule for rule in RULE_CATALOG for code in rule.codes
}


def resolve_rule(code: str, severity: str | None = None) -> RuleDef:
    """Resolve any folio-a2l finding code to its canonical :class:`RuleDef`."""
    norm = (code or "").strip().upper()
    hit = _CODE_TO_RULE.get(norm)
    if hit is not None:
        return hit
    if norm.startswith("FW_"):
        return RULE_BY_ID["FW-002"] if (severity or "").upper() == "ERROR" else RULE_BY_ID["FW-004"]
    if "OVERLAP" in norm:
        sev = (severity or "").upper()
        if sev == "ERROR":
            return RULE_BY_ID["OVL-001"]
        if sev == "INFO":
            return RULE_BY_ID["OVL-005"]
        return RULE_BY_ID["OVL-003"]
    if norm.startswith("CROSS_"):
        return RULE_BY_ID["XRF-001"] if (severity or "").upper() == "ERROR" else RULE_BY_ID["XRF-004"]
    sev = (severity or "").upper()
    if sev == "ERROR":
        return RULE_BY_ID["STR-001"]
    if sev == "INFO":
        return RULE_BY_ID["STR-009"]
    return RULE_BY_ID["STR-007"]


def build_rule_coverage(
    raw_counts_by_code: Mapping[str, int] | None,
    truncated_by_code: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Roll up exact raw & truncated finding counts onto the 33-rule catalog and P0-P3 tiers."""
    raw_map = raw_counts_by_code if isinstance(raw_counts_by_code, Mapping) else {}
    trunc_map = truncated_by_code if isinstance(truncated_by_code, Mapping) else {}

    per_rule: dict[str, dict[str, int]] = {
        r.rule_id: {"raw": 0, "emitted": 0, "truncated": 0} for r in RULE_CATALOG
    }
    by_tier: dict[str, int] = {t: 0 for t in CRITICALITY_ORDER}

    for code, raw_val in raw_map.items():
        if isinstance(raw_val, bool) or not isinstance(raw_val, int) or raw_val <= 0:
            continue
        rule = resolve_rule(str(code))
        trunc_val = trunc_map.get(code, 0)
        if isinstance(trunc_val, bool) or not isinstance(trunc_val, int) or trunc_val < 0:
            trunc_val = 0
        emitted_val = max(0, raw_val - trunc_val)
        slot = per_rule[rule.rule_id]
        slot["raw"] += raw_val
        slot["emitted"] += emitted_val
        slot["truncated"] += trunc_val
        by_tier[rule.criticality] += raw_val

    triggered = sum(1 for v in per_rule.values() if v["raw"] > 0)
    return {
        "total_rules": len(RULE_CATALOG),
        "triggered_rules": triggered,
        "passed_rules": len(RULE_CATALOG) - triggered,
        "criticality_counts": by_tier,
        "rule_counts": per_rule,
    }


def rule_catalog_dicts() -> list[dict[str, Any]]:
    """Return all 33 rule definitions as strict RFC 8259 JSON-ready dicts."""
    return [r.to_dict() for r in RULE_CATALOG]
