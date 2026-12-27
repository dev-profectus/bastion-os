"""JSON and CSV rendering of the persisted audit chain (rows may have been tampered with)."""

from __future__ import annotations

import csv
import io
import json
import math
from typing import Any

COLUMNS = (
    "seq",
    "timestamp",
    "actor",
    "action",
    "tier",
    "status",
    "summary_pt",
    "summary_en",
    "details_json",
    "prev_hash",
    "entry_hash",
)

# A spreadsheet evaluates a cell starting with one of these as a formula.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _plain(value: Any) -> Any:
    """A value SQLite may hold that strict JSON cannot (blob, infinity) as text."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    return value


def _reject_constant(name: str) -> None:
    raise ValueError(f"Non-standard JSON constant: {name}")


def safe_details(details: Any) -> Any:
    """The details as given; ValueError or RecursionError if a JSON reply cannot carry them."""
    json.dumps(details, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return details


def json_entry(row: dict[str, Any]) -> dict[str, Any]:
    """One entry with ``details`` parsed; unreadable details stay as the stored text."""
    entry = {column: _plain(row.get(column)) for column in COLUMNS if column != "details_json"}
    try:
        # Rejects 1e999, lone surrogates and nesting too deep to emit.
        entry["details"] = safe_details(
            json.loads(row["details_json"], parse_constant=_reject_constant)
        )
    except (KeyError, TypeError, ValueError, RecursionError):
        entry["details"] = None
        entry["details_json"] = _plain(row.get("details_json"))
    return entry


def csv_cell(value: Any) -> str:
    if value is None:
        return ""
    text = str(_plain(value))
    return f"'{text}" if text.startswith(FORMULA_PREFIXES) else text


def to_csv(rows: list[dict[str, Any]]) -> str:
    """RFC 4180 CSV (CRLF, doubled quotes) with every cell defused against formulas."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    writer.writerows([csv_cell(row.get(column)) for column in COLUMNS] for row in rows)
    return buffer.getvalue()
