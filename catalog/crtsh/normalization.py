"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

import re
from typing import Any

_MAX_PER_KEYWORD = 100

_MIN_KEYWORD_LEN = 4

_FQDN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _is_owned(domain: str, owned_domains: set[str]) -> bool:
    for owned in owned_domains:
        if domain == owned or domain.endswith("." + owned):
            return True
    return False


def extract_combosquat_findings(
    records: list[dict[str, Any]],
    *,
    keyword: str,
    owned_domains: set[str],
    limit: int = _MAX_PER_KEYWORD,
) -> list[dict[str, Any]]:
    """Extract normalized, deduplicated phishing findings from crt.sh JSON rows."""
    kw_lower = keyword.strip().lower()
    if len(kw_lower) < _MIN_KEYWORD_LEN:
        return []

    by_domain: dict[str, dict[str, Any]] = {}
    for row in records:
        if not isinstance(row, dict):
            continue
        raw_names = str(row.get("name_value") or row.get("common_name") or "")
        issuer = str(row.get("issuer_name") or "").strip()[:255] or None
        not_before = str(row.get("not_before") or "").strip()[:64] or None
        cert_id = row.get("id")

        for line in raw_names.splitlines():
            candidate = line.strip().lower().rstrip(".")
            candidate = candidate.removeprefix("*.")
            if not candidate or len(candidate) > 253:
                continue
            if not _FQDN_RE.match(candidate):
                continue
            if kw_lower not in candidate:
                continue
            if _is_owned(candidate, owned_domains):
                continue
            if candidate in by_domain:
                continue
            by_domain[candidate] = {
                "phishing_domain": candidate,
                "matched_asset": keyword.strip()[:512],
                "detection_source": "ctlogs",
                "metadata": {
                    "ct_source": "crt.sh",
                    "issuer": issuer,
                    "not_before": not_before,
                    "crtsh_id": str(cert_id) if cert_id is not None else None,
                },
            }
            if len(by_domain) >= limit:
                return list(by_domain.values())

    return list(by_domain.values())
