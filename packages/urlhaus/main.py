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


def match_urlhaus_lines(
    raw_text: str,
    *,
    domains: list[str],
    ips: list[str],
) -> list[dict[str, Any]]:
    """Match URLhaus online URLs against owned domains and IP addresses."""
    norm_domains = [d.strip().lower().rstrip(".") for d in domains if d and d.strip()]
    norm_ips = {ip.strip().lower() for ip in ips if ip and ip.strip()}
    if not norm_domains and not norm_ips:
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

        matched_asset: str | None = None
        if host in norm_ips:
            matched_asset = host
        else:
            for dom in norm_domains:
                if _host_matches_domain(host, dom):
                    matched_asset = dom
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
                "feed": "urlhaus",
                "indicator": indicator,
                "category": "malware_url",
                "reference_url": f"https://urlhaus.abuse.ch/browse.php?search={host}"[
                    :512
                ],
                "summary": f"Active URLhaus entry observed on monitored asset {matched_asset} (host={host}).",
            }
        )
    return findings


def match(raw, assets):
    if not raw.strip():
        raise ValueError("Empty snapshot")
    domains = assets.get("domains", [])
    if not any(
        line.strip().startswith(("http://", "https://")) and _extract_host(line.strip())
        for line in raw.splitlines()
    ):
        raise ValueError("Invalid export")
    return match_urlhaus_lines(raw, domains=domains, ips=assets.get("ips", []))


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
        if not any(params.get(k) for k in ["domains", "ips"]):
            return [], {"status": "skipped", "reason": "no_assets"}
        try:
            hits = match(data.decode("utf8"), params)
        except (ValueError, TypeError, AttributeError):
            return [], {"status": "error", "error_code": "invalid_snapshot"}
        return hits, {"status": "success", "findings": len(hits)}


if __name__ == "__main__":
    approved()
    os.environ.update(
        CONNECTOR_NAME="threat-feed-urlhaus",
        CONNECTOR_TYPE="threat_feeds",
        CONNECTOR_JOB_TYPE="threat_feeds.urlhaus",
        CONNECTOR_FINDING_KIND="threat_feed_match",
        CONNECTOR_ASSET_TYPES="domain,ip_address",
    )
    Feed().main()
