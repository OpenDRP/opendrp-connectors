"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit


def extract_handle_or_app_id(platform: str, url: str) -> str:
    """Extract a canonical handle or app package ID from a platform URL."""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return url.strip()[:255]

    if platform == "google_play":
        app_id = (parse_qs(parsed.query).get("id") or [""])[0].strip()
        if app_id:
            return app_id[:255]

    parts = [p for p in parsed.path.split("/") if p]
    if platform == "tiktok" and parts:
        return parts[0].lstrip("@")[:255]
    if platform in ("instagram", "facebook") and parts:
        first = parts[0].lstrip("@")
        if first.lower() not in {
            "p",
            "reel",
            "reels",
            "stories",
            "watch",
            "share",
            "groups",
        }:
            return first[:255]
        if len(parts) > 1:
            return parts[1].lstrip("@")[:255]
    if platform == "samsung_store" and parts:
        return parts[-1][:255]

    return (parsed.path.strip("/") or parsed.netloc or url.strip())[:255]


def normalize_search_results(
    results: list[dict[str, str]],
    *,
    platform: str,
    report_url: str,
    matched_asset: str,
) -> list[dict[str, Any]]:
    """Normalize generic (title, url, snippet) search hits into brand_abuse findings."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for hit in results:
        url = str(hit.get("url") or "").strip()
        title = str(hit.get("title") or "").strip()
        snippet = str(hit.get("snippet") or "").strip()
        if not url or not url.lower().startswith(("http://", "https://")):
            continue
        handle = extract_handle_or_app_id(platform, url)
        external_id = f"{platform}:{handle.lower()}"[:255]
        if external_id in seen:
            continue
        seen.add(external_id)
        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": platform,
                "external_id": external_id,
                "handle_or_app_id": handle[:255],
                "display_name": (title or handle)[:255],
                "publisher_or_owner": handle[:255],
                "url": url[:512],
                "report_url": report_url,
                "summary": (
                    snippet or f"Search hit on {platform} for '{matched_asset}'"
                )[:1000],
            }
        )
    return findings
