"""Bounded processing of one organization-provided export."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from opendrp_connector import ConnectorBase
from opendrp_connector.contract import Permissions, preflight

_MIN_KEYWORD_LEN = 4
_MIN_BRAND_LEN = 3
MAX_BYTES = 4 * 1024 * 1024


def _host_matches_domain(host: str, domain: str) -> bool:
    h = host.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    if not h or not d:
        return False
    return h == d or h.endswith("." + d)


def _extract_host(raw_url: str) -> str:
    try:
        parsed = urlsplit(raw_url.strip())
        return (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""


def match_openphish_lines(
    raw_text: str,
    *,
    domains: list[str],
    keywords: list[str],
    brand_names: list[str],
) -> list[dict[str, Any]]:
    """Match OpenPhish active URLs against owned domains, keywords, and brands."""
    norm_domains = [d.strip().lower().rstrip(".") for d in domains if d and d.strip()]
    search_terms: list[tuple[str, str]] = []
    for kw in keywords:
        cleaned = kw.strip().lower()
        if len(cleaned) >= _MIN_KEYWORD_LEN:
            search_terms.append((cleaned, kw.strip()))
    for brand in brand_names:
        cleaned = brand.strip().lower()
        if len(cleaned) >= _MIN_KEYWORD_LEN:
            search_terms.append((cleaned, brand.strip()))

    if not norm_domains and not search_terms:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        host = _extract_host(url)
        if not host:
            continue
        url_lower = url.lower()

        matched_asset: str | None = None
        for dom in norm_domains:
            if _host_matches_domain(host, dom) or dom in url_lower:
                matched_asset = dom
                break
        if not matched_asset:
            for term_lower, original_term in search_terms:
                if term_lower in host or term_lower in url_lower:
                    matched_asset = original_term
                    break
        if not matched_asset:
            continue

        indicator = url[:512]
        if indicator in seen:
            continue
        seen.add(indicator)
        findings.append(
            {
                "matched_asset": matched_asset,
                "feed": "openphish",
                "indicator": indicator,
                "category": "phishing_url",
                "reference_url": "https://openphish.com/"[:512],
                "summary": f"Active OpenPhish URL matched {matched_asset} (host={host}).",
            }
        )
    return findings


def match(raw, assets):
    if not raw.strip():
        raise ValueError("Empty snapshot")
    domains = assets.get("domains", [])
    brands = assets.get("brand_names", [])
    if not any(
        line.strip().startswith(("http://", "https://")) and _extract_host(line.strip())
        for line in raw.splitlines()
    ):
        raise ValueError("Invalid export")
    return match_openphish_lines(
        raw,
        domains=domains,
        brand_names=brands,
        keywords=[
            x["value"]
            for x in assets.get("keyword_domains", [])
            if isinstance(x, dict) and x.get("value")
        ],
    )


def approved():
    m = json.loads(Path(__file__).with_name("connector.yaml").read_text("utf8"))
    grant = json.loads(Path("/run/opendrp/approval.json").read_text("utf8"))
    record = {
        **m["functions"][0],
        **{k: m[k] for k in ("package", "protocol", "sdk", "version", "schema")},
        "image_digest": grant["image_digest"],
    }
    preflight(
        record,
        platform=grant["platform"],
        approved_digest=grant["approved_digest"],
        permissions=Permissions(
            consent=grant["consent"], entitlement=grant["entitlement"]
        ),
    )
    return grant["snapshot_sha256"]


def read_snapshot():
    with Path("/run/opendrp/snapshot").open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


class Feed(ConnectorBase):
    def credentials_configured(self):
        return True

    def readiness_capabilities(self):
        return ["snapshot"]

    async def run_scan(self, work):
        checksum = approved()
        params = work.get("params") or work.get("assets") or {}
        data = await asyncio.to_thread(read_snapshot)
        if (
            len(data) > MAX_BYTES
            or not data.strip()
            or hashlib.sha256(data).hexdigest() != checksum
        ):
            return [], {"status": "error", "error_code": "invalid_snapshot"}
        if not any(
            params.get(k) for k in ["domains", "keyword_domains", "brand_names"]
        ):
            return [], {"status": "skipped", "reason": "no_assets"}
        try:
            hits = match(data.decode("utf8"), params)
        except (ValueError, TypeError, AttributeError):
            return [], {"status": "error", "error_code": "invalid_snapshot"}
        return hits, {"status": "success", "findings": len(hits)}


if __name__ == "__main__":
    approved()
    os.environ.update(
        CONNECTOR_NAME="threat-feed-openphish",
        CONNECTOR_TYPE="threat_feeds",
        CONNECTOR_JOB_TYPE="threat_feeds.openphish",
        CONNECTOR_FINDING_KIND="threat_feed_match",
        CONNECTOR_ASSET_TYPES="domain,keyword_domain,brand_name",
    )
    Feed().main()
