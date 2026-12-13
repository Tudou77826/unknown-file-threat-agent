"""Reversible source-qualified references for legacy local data partitions.

The partition is provenance, not an access-control boundary. An ID is only
qualified on read; existing stored records are not rewritten or merged.
"""
from __future__ import annotations

import base64
import json

from ..ports.evidence_query import DataAccessError

PREFIX = "source-ref:"


def qualify(partition: str, source: str, value: str) -> str:
    raw = json.dumps([partition, source, value], ensure_ascii=False, separators=(",", ":"))
    encoded = base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")
    return PREFIX + encoded


def split_reference(value: str) -> tuple[str, str, str] | None:
    if not value.startswith(PREFIX):
        return None
    try:
        token = value[len(PREFIX):]
        raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        parts = json.loads(raw.decode("utf-8"))
        if not isinstance(parts, list) or len(parts) != 3 or not all(isinstance(p, str) and p for p in parts):
            raise ValueError("invalid parts")
        return parts[0], parts[1], parts[2]
    except (ValueError, UnicodeError) as error:
        raise DataAccessError("Invalid source-qualified reference") from error
