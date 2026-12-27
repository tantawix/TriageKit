"""Readers for the input formats TriageKit understands.

Every reader returns plain lists of dictionaries and opens files with an
explicit encoding. A single bad record never stops the run: the record comes
back with an "error" note so the caller can show it in the report. Problems
that make a whole file unusable (missing file, invalid JSON) raise ToolkitError
with a message that says what to check.
"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

ENCODING = "utf-8"
ERRORS = "replace"

# "Failed password for root from 1.2.3.4 port 22 ssh2"
# "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
FAILED_PASSWORD_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port"
)
ACCEPTED_PASSWORD_RE = re.compile(
    r"Accepted password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port"
)
SSH_PREFIX_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


class ToolkitError(Exception):
    """A problem that stops the whole run (missing file, unreadable JSON)."""


def _open_text(path):
    """Open a text file for reading, or raise ToolkitError with a clear message."""
    p = Path(path)
    if not p.exists():
        raise ToolkitError(
            f"Input file not found: {p} - check the path you passed to --input"
        )
    if p.is_dir():
        raise ToolkitError(
            f"Expected a file but got a folder: {p} - pass a file path or use --input with a folder"
        )
    return p.open("r", encoding=ENCODING, errors=ERRORS)


def read_text_file(path):
    """Return the whole file as text (used for IOC extraction)."""
    with _open_text(path) as fh:
        return fh.read()


# --- SSH plain-text log ----------------------------------------------------
def parse_ssh_line(line, lineno=0):
    """Return one event dict, or None when the line is not an auth event.

    Both failed-password formats are accepted, with and without "invalid user".
    The port and process id are kept so a reader can trace the line back.
    """
    match = FAILED_PASSWORD_RE.search(line)
    event_kind = "failed"
    if not match:
        match = ACCEPTED_PASSWORD_RE.search(line)
        event_kind = "accepted"
    if not match:
        return None
    prefix = SSH_PREFIX_RE.search(line)
    return {
        "event": event_kind,
        "user": match.group("user"),
        "ip": match.group("ip"),
        "ts_raw": prefix.group("ts") if prefix else "",
        "line": lineno,
        "raw": line.rstrip("\n"),
    }


def read_ssh_log(path):
    """Read an SSH authentication log line by line and return its events."""
    events = []
    with _open_text(path) as fh:
        for lineno, line in enumerate(fh, 1):
            parsed = parse_ssh_line(line, lineno)
            if parsed:
                events.append(parsed)
    return events


# --- CSV sign-in export ----------------------------------------------------
REQUIRED_SIGNIN_FIELDS = ("timestamp", "user", "src_ip", "result")
VALID_RESULTS = ("success", "failure")


def _to_number(value):
    """Convert a numeric string to int or float; return None when it is not one.

    Numbers read from files arrive as text. They are converted once, here,
    before anything compares or adds them (functional requirement 3).
    """
    if value is None:
        return None
    text = str(value).strip()
    if text == "":
        return None
    try:
        return int(text)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return None


def parse_signin_row(row, order=0):
    """Turn one CSV row into a record, or a record with an "error" note."""
    record = {"order": order}
    for field in REQUIRED_SIGNIN_FIELDS:
        record[field] = (row.get(field) or "").strip()
    record["reported_failed_count"] = _to_number(row.get("failed_count"))
    record["raw"] = dict(row)

    missing = [f for f in REQUIRED_SIGNIN_FIELDS if not record[f]]
    if missing:
        record["error"] = "missing required field(s): " + ", ".join(missing)
        return record
    if record["result"].lower() not in VALID_RESULTS:
        record["error"] = f"unknown result value: {record['result']!r}"
        return record
    record["result_normalised"] = record["result"].lower()
    return record


def read_signins_csv(path):
    """Read a CSV sign-in export into dictionaries.

    Returns (records, bad_records). Bad records are kept, not dropped, so the
    caller can count and show them.
    """
    records, bad = [], []
    with _open_text(path) as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise ToolkitError(f"CSV file has no header row: {path}")
        for index, row in enumerate(reader):
            parsed = parse_signin_row(row, order=index)
            if "error" in parsed:
                bad.append(parsed)
            else:
                records.append(parsed)
    return records, bad


# --- JSON alerts -----------------------------------------------------------
def normalise_alert(raw, source="", order=0):
    """Flatten one alert. Missing fields become N/A instead of crashing."""
    from config import NA

    entities = raw.get("entities") or {}
    if not isinstance(entities, dict):
        entities = {}
    return {
        "order": order,
        "alert_id": str(raw.get("alert_id") or NA),
        "title": str(raw.get("title") or NA),
        "severity": str(raw.get("severity") or NA),
        "ip": str(entities.get("ip") or NA),
        "user": str(entities.get("user") or NA),
        "host": str(entities.get("host") or NA),
        "source_file": source,
        "raw": raw,
    }


def read_alerts_json(path):
    """Read a JSON array of alerts. Invalid JSON raises ToolkitError."""
    with _open_text(path) as fh:
        text = fh.read()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolkitError(
            f"Invalid JSON in {path} at line {exc.lineno} column {exc.colno}: {exc.msg}"
            " - the file must contain a JSON array of alert objects"
        ) from exc
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ToolkitError(
            f"{path} must contain a JSON array of alerts, got {type(data).__name__}"
        )
    alerts, bad = [], []
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            bad.append({"order": index, "error": "alert is not a JSON object", "raw": item})
            continue
        alerts.append(normalise_alert(item, source=Path(path).name, order=index))
    return alerts, bad


def read_alerts_jsonl(path):
    """Read a JSON Lines alert file: one JSON object per non-blank line."""
    alerts, bad = [], []
    with _open_text(path) as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                bad.append({"order": lineno, "error": f"invalid JSON on line {lineno}: {exc.msg}"})
                continue
            if not isinstance(item, dict):
                bad.append({"order": lineno, "error": f"line {lineno} is not a JSON object"})
                continue
            alerts.append(normalise_alert(item, source=Path(path).name, order=lineno))
    return alerts, bad


# --- Folder discovery ------------------------------------------------------
def discover_inputs(folder):
    """Group the files in a folder by role, using documented naming rules.

    .log            -> SSH authentication log (also scanned for IOCs)
    .csv            -> sign-in export
    .jsonl          -> JSON Lines alerts
    alerts*.json    -> JSON array of alerts
    .txt            -> free text scanned for IOCs
    anything else   -> skipped, and listed in the audit log
    """
    root = Path(folder)
    if not root.exists():
        raise ToolkitError(f"Input folder not found: {root}")
    if root.is_file():
        return _discover_single(root)
    groups = {"ssh_logs": [], "signin_csvs": [], "alert_json": [], "alert_jsonl": [],
              "texts": [], "skipped": []}
    for path in sorted(p for p in root.iterdir() if p.is_file()):
        name = path.name.lower()
        if name.endswith(".log"):
            groups["ssh_logs"].append(path)
            groups["texts"].append(path)
        elif name.endswith(".csv"):
            groups["signin_csvs"].append(path)
        elif name.endswith(".jsonl"):
            groups["alert_jsonl"].append(path)
        elif name.endswith(".json") and name.startswith("alerts"):
            groups["alert_json"].append(path)
        elif name.endswith(".txt"):
            groups["texts"].append(path)
        else:
            groups["skipped"].append(path)
    return groups


def _discover_single(path):
    name = path.name.lower()
    groups = {"ssh_logs": [], "signin_csvs": [], "alert_json": [], "alert_jsonl": [],
              "texts": [], "skipped": []}
    if name.endswith(".log"):
        groups["ssh_logs"].append(path)
        groups["texts"].append(path)
    elif name.endswith(".csv"):
        groups["signin_csvs"].append(path)
    elif name.endswith(".jsonl"):
        groups["alert_jsonl"].append(path)
    elif name.endswith(".json"):
        groups["alert_json"].append(path)
    elif name.endswith(".txt"):
        groups["texts"].append(path)
    else:
        groups["skipped"].append(path)
    return groups
