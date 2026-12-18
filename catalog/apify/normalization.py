"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

import re
from typing import Any

_ACTOR_ID_RE = re.compile(r"^[A-Za-z0-9._~-]{3,128}$")

_ALLOWED_PLATFORMS = frozenset(
    {"instagram", "facebook", "meta_ads", "tiktok", "google_play"}
)


def parse_actor_map(raw: str | None) -> list[tuple[str, str]]:
    """Parse ``platform=actorId,platform2=actorId2`` into validated pairs."""
    if not raw:
        return []
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for part in raw.split(","):
        item = part.strip()
        if not item or "=" not in item:
            continue
        platform, _, actor_id = item.partition("=")
        plat = platform.strip().lower()
        aid = actor_id.strip()
        if plat not in _ALLOWED_PLATFORMS or not _ACTOR_ID_RE.fullmatch(aid):
            continue
        pair = (plat, aid)
        if pair not in seen:
            seen.add(pair)
            pairs.append(pair)
    return pairs


def normalize_apify_items(
    items: list[dict[str, Any]],
    *,
    platform: str,
    matched_asset: str,
) -> list[dict[str, Any]]:
    """Normalize heterogeneous Apify dataset items into brand_abuse findings."""
    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    report_url = _REPORT_URLS.get(platform, "")

    for row in items:
        if not isinstance(row, dict):
            continue
        raw_id = (
            row.get("adArchiveID")
            or row.get("id")
            or row.get("appId")
            or row.get("username")
            or row.get("pageId")
            or row.get("url")
        )
        url = str(
            row.get("url")
            or row.get("adSnapshotUrl")
            or row.get("profileUrl")
            or row.get("link")
            or ""
        ).strip()
        handle = str(
            row.get("username")
            or row.get("appId")
            or row.get("pageName")
            or row.get("authorMeta", {}).get("name")
            if isinstance(row.get("authorMeta"), dict)
            else row.get("username")
            or row.get("appId")
            or row.get("pageName")
            or raw_id
            or ""
        ).strip()
        display_name = str(
            row.get("fullName")
            or row.get("title")
            or row.get("pageName")
            or row.get("name")
            or handle
        ).strip()
        publisher = str(
            row.get("developer")
            or row.get("pageName")
            or row.get("ownerUsername")
            or handle
            or "unknown"
        ).strip()
        summary_text = (
            str(
                row.get("biography")
                or row.get("summary")
                or row.get("adCreativeBody")
                or row.get("text")
                or row.get("description")
                or f"Apify {platform} match for '{matched_asset}'"
            )
            .strip()
            .replace("\n", " ")
        )

        if not raw_id or not display_name:
            continue
        if not url:
            if platform == "instagram" and handle:
                url = f"https://www.instagram.com/{handle.lstrip('@')}/"
            elif platform == "tiktok" and handle:
                url = f"https://www.tiktok.com/@{handle.lstrip('@')}"
            elif platform == "google_play" and handle:
                url = f"https://play.google.com/store/apps/details?id={handle}"
            elif platform in ("facebook", "meta_ads"):
                url = f"https://www.facebook.com/ads/library/?id={raw_id}"
            else:
                continue

        external_id = f"{platform}:{str(raw_id).strip()}"[:255]
        if external_id in seen_ids:
            continue
        seen_ids.add(external_id)

        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": platform,
                "external_id": external_id,
                "handle_or_app_id": (handle or str(raw_id))[:255],
                "display_name": display_name[:255],
                "publisher_or_owner": publisher[:255],
                "url": url[:512],
                "report_url": report_url,
                "summary": summary_text[:1000],
            }
        )
    return findings


import re

_REPORT_URLS: dict[str, str] = {
    "instagram": "https://www.facebook.com/help/contact/1409697672616547",
    "facebook": "https://www.facebook.com/help/contact/1409697672616547",
    "meta_ads": "https://www.facebook.com/help/contact/1409697672616547",
    "tiktok": "https://www.tiktok.com/legal/report/Trademark",
    "google_play": "https://support.google.com/legal/troubleshooter/1114905",
}
