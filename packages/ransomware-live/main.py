"""Bounded processing of one organization-provided export."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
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


def _compile_word_pattern(term: str) -> re.Pattern[str]:
    return re.compile(rf"(?i)(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])")


def match_ransomware_victims(
    victims: list[dict[str, Any]],
    *,
    brand_names: list[str],
    domains: list[str],
) -> list[dict[str, Any]]:
    """Match ransomware.live recent victim entries against brands and domains."""
    brand_patterns = [
        (b.strip(), _compile_word_pattern(b.strip()))
        for b in brand_names
        if b and len(b.strip()) >= _MIN_BRAND_LEN
    ]
    norm_domains = [d.strip().lower().rstrip(".") for d in domains if d and d.strip()]
    if not brand_patterns and not norm_domains:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in victims:
        if not isinstance(entry, dict):
            continue
        victim_name = str(entry.get("victim") or entry.get("post_title") or "").strip()
        group_name = str(
            entry.get("group") or entry.get("group_name") or "unknown"
        ).strip()
        website = str(entry.get("website") or "").strip().lower()
        description = str(entry.get("description") or "").strip()
        post_url = str(entry.get("post_url") or entry.get("permalink") or "").strip()
        discovered = str(
            entry.get("discovered") or entry.get("published") or ""
        ).strip()

        haystack = f"{victim_name} {website} {description}"
        matched_asset: str | None = None
        for dom in norm_domains:
            if dom in website or _compile_word_pattern(dom).search(haystack):
                matched_asset = dom
                break
        if not matched_asset:
            for brand_orig, pattern in brand_patterns:
                if pattern.search(haystack):
                    matched_asset = brand_orig
                    break
        if not matched_asset:
            continue

        indicator = f"{group_name}:{victim_name or matched_asset}"[:512]
        if indicator in seen:
            continue
        seen.add(indicator)
        summary_parts = [
            f"Ransomware group '{group_name}' listed '{victim_name or matched_asset}'"
        ]
        if discovered:
            summary_parts.append(f"discovered {discovered}")
        if website:
            summary_parts.append(f"website={website}")
        findings.append(
            {
                "matched_asset": matched_asset,
                "feed": "ransomware_live",
                "indicator": indicator,
                "category": "ransomware_victim",
                "reference_url": (post_url or "https://www.ransomware.live/")[:512],
                "summary": "; ".join(summary_parts)[:1800],
            }
        )
    return findings


def match(raw, assets):
    if not raw.strip():
        raise ValueError("Empty snapshot")
    domains = assets.get("domains", [])
    brands = assets.get("brand_names", [])
    rows = json.loads(raw)
    if (
        not isinstance(rows, list)
        or not rows
        or not all(
            isinstance(r, dict)
            and (r.get("victim") or r.get("post_title") or r.get("website"))
            for r in rows
        )
    ):
        raise ValueError("Invalid export")
    return match_ransomware_victims(rows, brand_names=brands, domains=domains)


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
        if not any(params.get(k) for k in ["domains", "brand_names"]):
            return [], {"status": "skipped", "reason": "no_assets"}
        try:
            hits = match(data.decode("utf8"), params)
        except (ValueError, TypeError, AttributeError):
            return [], {"status": "error", "error_code": "invalid_snapshot"}
        return hits, {"status": "success", "findings": len(hits)}


if __name__ == "__main__":
    approved()
    os.environ.update(
        CONNECTOR_NAME="threat-feed-ransomware-live",
        CONNECTOR_TYPE="threat_feeds",
        CONNECTOR_JOB_TYPE="threat_feeds.ransomware_live",
        CONNECTOR_FINDING_KIND="threat_feed_match",
        CONNECTOR_ASSET_TYPES="domain,brand_name",
    )
    Feed().main()
