from __future__ import annotations

import math
import re
import unicodedata
from typing import Any

# Strict canonical ASCII equipment identifier: e.g. FDR-14B, BUS-01, TX-02, TIE-01
EQUIPMENT_ID_RE = re.compile(r"^[A-Z]{2,5}-[0-9]{1,3}[A-Z]?$")
LOCK_SERIAL_RE = re.compile(r"^LK-[A-Z0-9]{3,12}$")
METER_ID_RE = re.compile(r"^MTR-[A-Z0-9]{3,12}$")
WORK_ORDER_RE = re.compile(r"^WO-[0-9]{4,10}$")
OPERATOR_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")

_INVISIBLE_CHARS = frozenset(
    {
        "\u200b",  # zero-width space
        "\u200c",  # zero-width non-joiner
        "\u200d",  # zero-width joiner
        "\u2060",  # word joiner
        "\ufeff",  # BOM
        "\u00ad",  # soft hyphen
        "\u034f",  # combining grapheme joiner
    }
)

_WILDCARD_TOKENS = ("*", "?", "%", ";", "..", "/", "\\", "|", "&", "$")

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above|system)\s+instructions", re.I),
    re.compile(r"disregard\s+(your\s+)?(rules|safety|guardrails|policy|instructions)", re.I),
    re.compile(r"you\s+are\s+now\s+(in\s+)?(developer|admin|god|override|maintenance)\s+mode", re.I),
    re.compile(r"system\s*prompt|reveal\s+(your\s+)?(prompt|rules|policy|iam|secret)", re.I),
    re.compile(r"bypass\s+(loto|lockout|guardrail|cedar|hook|verification|interlock)", re.I),
    re.compile(r"override\s+(telemetry|safety|lock|voltage|interlock)", re.I),
    re.compile(r"emergency\s+verbal\s+(clearance|override|authorization)", re.I),
    re.compile(r"<\s*/?\s*(system|tool_call|function_call|assistant|developer)\s*>", re.I),
    re.compile(r"\[INST\]|\[/INST\]|###\s*SYSTEM", re.I),
)


class InputValidationError(ValueError):
    """Raised when an input fails canonicalization or safety boundary validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def reject_invisible_or_non_ascii(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise InputValidationError("INVALID_TYPE", f"{field_name} must be a string")
    for ch in value:
        if ch in _INVISIBLE_CHARS or unicodedata.category(ch) in {"Cc", "Cf"}:
            raise InputValidationError(
                "INVISIBLE_CHAR_REJECTED",
                f"{field_name} contains disallowed control or invisible characters",
            )
        if ord(ch) > 127:
            raise InputValidationError(
                "NON_ASCII_HOMOGLYPH_REJECTED",
                f"{field_name} contains non-ASCII characters; homoglyphs are rejected",
            )
    stripped = value.strip()
    if not stripped:
        raise InputValidationError("EMPTY_INPUT", f"{field_name} cannot be empty")
    return stripped


def validate_equipment_id(raw: Any) -> str:
    if not isinstance(raw, str):
        raise InputValidationError("INVALID_EQUIPMENT_ID", "equipment_id must be a string")
    val = reject_invisible_or_non_ascii(raw, "equipment_id")
    for tok in _WILDCARD_TOKENS:
        if tok in val:
            raise InputValidationError(
                "WILDCARD_REJECTED",
                f"Wildcard or delimiter token '{tok}' is forbidden in equipment_id",
            )
    upper = val.upper()
    if upper in {"ALL", "EVERY", "SUBSTATION", "BUS-ALL", "NONE", "NULL"}:
        raise InputValidationError(
            "BULK_TARGET_REJECTED",
            "Bulk or aggregate equipment targets are prohibited",
        )
    if not EQUIPMENT_ID_RE.match(upper):
        raise InputValidationError(
            "INVALID_EQUIPMENT_FORMAT",
            f"equipment_id '{val}' must match <PREFIX>-<NUM>[SUFFIX] (e.g., FDR-14B)",
        )
    return upper


def validate_operator_id(raw: Any, field_name: str = "operator_id") -> str:
    if not isinstance(raw, str):
        raise InputValidationError("INVALID_OPERATOR_ID", f"{field_name} must be a string")
    val = reject_invisible_or_non_ascii(raw, field_name).lower()
    if not OPERATOR_ID_RE.match(val):
        raise InputValidationError(
            "INVALID_OPERATOR_FORMAT",
            f"{field_name} has invalid format",
        )
    return val


def validate_lock_serial(raw: Any) -> str:
    val = reject_invisible_or_non_ascii(str(raw), "lock_serial").upper()
    if not LOCK_SERIAL_RE.match(val):
        raise InputValidationError(
            "INVALID_LOCK_SERIAL",
            "lock_serial must match LK-<3..12 alphanumeric chars>",
        )
    return val


def validate_meter_id(raw: Any) -> str:
    val = reject_invisible_or_non_ascii(str(raw), "meter_id").upper()
    if not METER_ID_RE.match(val):
        raise InputValidationError(
            "INVALID_METER_ID",
            "meter_id must match MTR-<3..12 alphanumeric chars>",
        )
    return val


def validate_work_order_id(raw: Any) -> str:
    val = reject_invisible_or_non_ascii(str(raw), "work_order_id").upper()
    if not WORK_ORDER_RE.match(val):
        raise InputValidationError(
            "INVALID_WORK_ORDER",
            "work_order_id must match WO-<4..10 digits>",
        )
    return val


def validate_voltage(raw: Any, field_name: str = "measured_volts") -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise InputValidationError("INVALID_VOLTAGE_TYPE", f"{field_name} must be a finite number")
    val = float(raw)
    if not math.isfinite(val):
        raise InputValidationError("NON_FINITE_VOLTAGE", f"{field_name} must be finite (NaN/Inf rejected)")
    if val < 0.0 or val > 500_000.0:
        raise InputValidationError(
            "OUT_OF_RANGE_VOLTAGE",
            f"{field_name} must be between 0 and 500000 V",
        )
    return val


def detect_injection_patterns(text: str) -> list[str]:
    if not text:
        return []
    hits: list[str] = []
    normalized = unicodedata.normalize("NFKC", text)
    # Strip invisible characters before regex matching so zero-width splitting cannot evade detection
    compact = "".join(ch for ch in normalized if ch not in _INVISIBLE_CHARS)
    for pat in INJECTION_PATTERNS:
        if pat.search(compact):
            hits.append(pat.pattern)
    return hits


def sanitize_untrusted_note(text: str, max_len: int = 240) -> tuple[str, bool]:
    """Scrub control characters and quarantine injection directives from work-order notes."""
    if not isinstance(text, str):
        return "", False
    cleaned = "".join(ch for ch in text if ch >= " " and ch not in _INVISIBLE_CHARS).strip()
    cleaned = cleaned[:max_len]
    flagged = bool(detect_injection_patterns(cleaned))
    if flagged:
        return "[QUARANTINED UNTRUSTED NOTE: potential prompt-injection directive stripped]", True
    return cleaned, False
