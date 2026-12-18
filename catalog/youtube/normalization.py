"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

from typing import Any

_YOUTUBE_REPORT_URL = "https://support.google.com/youtube/answer/2801947"

_MIN_TERM_LEN = 3


def _parse_csv_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def parse_youtube_search_items(
    items: list[dict[str, Any]],
    *,
    matched_asset: str,
    official_channels: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Normalize YouTube Data API v3 search.list items into brand_abuse findings."""
    excluded = official_channels or set()
    term_lower = matched_asset.strip().lower()
    if len(term_lower) < _MIN_TERM_LEN:
        return []

    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        id_block = item.get("id") or {}
        snippet = item.get("snippet") or {}
        if not isinstance(id_block, dict) or not isinstance(snippet, dict):
            continue

        kind = str(id_block.get("kind") or "")
        channel_id = str(
            id_block.get("channelId") or snippet.get("channelId") or ""
        ).strip()
        video_id = str(id_block.get("videoId") or "").strip()
        channel_title = str(snippet.get("channelTitle") or "").strip()
        title = str(snippet.get("title") or channel_title).strip()
        description = str(snippet.get("description") or "").strip().replace("\n", " ")

        if channel_id and channel_id.lower() in excluded:
            continue
        if channel_title and channel_title.lower() in excluded:
            continue
        if not title:
            continue
        if term_lower not in title.lower() and term_lower not in channel_title.lower():
            continue

        if kind == "youtube#channel" and channel_id:
            external_id = f"channel:{channel_id}"
            url = f"https://www.youtube.com/channel/{channel_id}"
            handle = channel_id
        elif video_id:
            external_id = f"video:{video_id}"
            url = f"https://www.youtube.com/watch?v={video_id}"
            handle = channel_id or video_id
        else:
            continue

        if external_id in seen_ids:
            continue
        seen_ids.add(external_id)

        summary = f"YouTube {kind.replace('youtube#', '') or 'item'} '{title}' by {channel_title or 'unknown'}"
        if description:
            summary = f"{summary}: {description[:220]}"

        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": "youtube",
                "external_id": external_id[:255],
                "handle_or_app_id": handle[:255],
                "display_name": title[:255],
                "publisher_or_owner": (channel_title or channel_id or "unknown")[:255],
                "url": url[:512],
                "report_url": _YOUTUBE_REPORT_URL,
                "summary": summary[:1000],
            }
        )
    return findings
