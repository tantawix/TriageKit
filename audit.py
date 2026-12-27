"""Append-only audit log.

Every line starts with an ISO-8601 UTC timestamp, then the event name, then
key=value fields sorted by key so two runs can be compared with diff.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path


def utc_stamp(moment=None):
    """Return an ISO-8601 UTC timestamp such as 2026-03-12T10:00:00Z."""
    moment = moment or datetime.now(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class AuditLog:
    """Writes one audit line per step. Values are flattened to one line each."""

    def __init__(self, path, clock=None):
        self.path = Path(path)
        if self.path.parent and str(self.path.parent) not in ("", "."):
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._fh = self.path.open("w", encoding="utf-8")

    def write(self, event, **fields):
        parts = [utc_stamp(self._clock()), event]
        for key in sorted(fields):
            value = fields[key]
            if value is None:
                continue
            text = str(value).replace("\r", " ").replace("\n", " ").strip()
            if " " in text:
                text = '"' + text + '"'
            parts.append(f"{key}={text}")
        line = " ".join(parts)
        self._fh.write(line + "\n")
        self._fh.flush()
        return line

    def close(self):
        if not self._fh.closed:
            self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()
        return False
