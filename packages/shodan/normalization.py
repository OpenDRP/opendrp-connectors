"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

import re
from datetime import UTC, datetime


def _text(raw: object, limit: int) -> str:
    if not isinstance(raw, str):
        return ""
    return re.sub(r"[\x00\r\n]", "", raw).strip()[:limit]


def _shodan_when(value: object) -> str | None:
    """Shodan's certificate timestamps (``20260918200229Z``) as an ISO instant."""
    if not isinstance(value, str) or len(value) != 15 or not value.endswith("Z"):
        return None
    try:
        moment = datetime.strptime(value, "%Y%m%d%H%M%SZ")
    except ValueError:
        return None
    return moment.replace(tzinfo=UTC).isoformat()


def _shodan_dn(value: object) -> str | None:
    """Shodan's ``{C: US, CN: ...}`` name as the single string the core stores."""
    if not isinstance(value, dict):
        return None
    rendered = [
        f"{key}={_text(item, 200)}"
        for key, item in sorted(value.items())
        if isinstance(key, str) and isinstance(item, str) and _text(item, 200)
    ]
    return ", ".join(rendered)[:1000] or None


def _shodan_asn(value: object) -> int | None:
    """``AS15169``, ``15169`` or an integer as the number, or nothing at all."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        digits = value.strip().upper().removeprefix("AS")
        if not digits.isdecimal():
            return None
        number = int(digits)
    else:
        return None
    return number if 0 <= number <= 4_294_967_295 else None
