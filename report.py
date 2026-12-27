"""The CSV report: fixed columns, a status on every row, and cell protection.

Rules this module keeps:
  * the column order is fixed in REPORT_FIELDS and never changes per run
  * missing data is written as N/A, never as an empty cell
  * a cell that starts with = + - or @ is neutralised with a leading apostrophe
    so a spreadsheet cannot treat it as a formula (CSV injection)
  * IOCs are written defanged; the undefanged value stays in the row under
    ioc_raw for the recommendation step and is never written to disk
"""
from __future__ import annotations

import csv

from config import NA

REPORT_FIELDS = (
    "ioc",
    "ioc_type",
    "status",
    "source",
    "score",
    "report_count",
    "country",
    "usage_type",
    "checked_at_utc",
    "ssh_failed_logins",
    "signin_failed_logins",
    "distinct_users",
    "pattern",
    "success_after",
    "allowlisted",
    "first_seen",
    "note",
)

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralise(value):
    """Stop a spreadsheet from running a cell as a formula."""
    text = str(value)
    if text[:1] in FORMULA_PREFIXES:
        return "'" + text
    return text


def safe_cell(value):
    """Return a printable, protected cell: N/A when there is nothing to show."""
    if value is None:
        return NA
    text = str(value)
    if text.strip() == "":
        return NA
    return neutralise(text.replace("\r", " ").replace("\n", " "))


def write_report(path, rows, fields=REPORT_FIELDS):
    """Write the report and return the number of data rows written."""
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), extrasaction="ignore",
                                 lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: safe_cell(row.get(field)) for field in fields})
    return len(rows)


def read_report(path):
    """Read a report back as a list of dictionaries (used by tests)."""
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))
