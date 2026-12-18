"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

import re
from datetime import UTC, datetime


def _text(raw: object, limit: int) -> str:
    if not isinstance(raw, str):
        return ""
    return re.sub(r"[\x00\r\n]", "", raw).strip()[:limit]


def _vt_reputation(attributes: dict) -> dict:
    """The reputation facts VirusTotal reports for a domain or a discovered host.

    These were read for the discovery passes only as far as the certificate's expiry,
    so a subdomain the provider *itself* scores malicious was stored as an ordinary
    discovery row (F-09 in the DNS & TLS audit). Statistics, reputation, vendor
    categories and the served certificate's fingerprint all belong in the evidence,
    and a row the provider flags carries `suspicious` so a reader of the row does not
    have to re-query the provider to notice.
    """
    metadata: dict = {}
    stats = attributes.get("last_analysis_stats")
    if isinstance(stats, dict):
        for key in ("malicious", "suspicious", "harmless", "undetected", "timeout"):
            value = stats.get(key)
            if (
                isinstance(value, int)
                and not isinstance(value, bool)
                and 0 <= value <= 10_000_000
            ):
                metadata[f"analysis_{key}"] = value
    reputation = attributes.get("reputation")
    if (
        isinstance(reputation, int)
        and not isinstance(reputation, bool)
        and -10_000_000 <= reputation <= 10_000_000
    ):
        metadata["reputation"] = reputation
    categories = attributes.get("categories")
    if isinstance(categories, dict):
        flattened = sorted(
            f"{_text(vendor, 32)}: {_text(category, 64)}"
            for vendor, category in list(categories.items())[:50]
            if isinstance(vendor, str) and isinstance(category, str)
        )
        if flattened:
            metadata["categories"] = [item for item in flattened if item != ": "][:50]
    certificate = attributes.get("last_https_certificate")
    if isinstance(certificate, dict):
        fingerprint = certificate.get("fingerprint")
        if isinstance(fingerprint, dict) and _text(fingerprint.get("sha256"), 128):
            metadata["certificate_fingerprint_sha256"] = _text(
                fingerprint["sha256"], 128
            ).lower()
        validity = certificate.get("validity")
        if isinstance(validity, dict):
            if _date(validity.get("not_before")):
                metadata["certificate_not_before"] = _date(validity["not_before"])
            if _date(validity.get("not_after")):
                metadata["certificate_not_after"] = _date(validity["not_after"])
    if metadata.get("analysis_malicious") or metadata.get("analysis_suspicious"):
        metadata["suspicious"] = True
    return metadata


def _date(raw: object) -> str | None:
    if not isinstance(raw, str) or len(raw) > 64:
        return None
    try:
        value = datetime.fromisoformat(raw)
        return (
            value.replace(tzinfo=UTC) if value.tzinfo is None else value
        ).isoformat()
    except ValueError:
        return None
