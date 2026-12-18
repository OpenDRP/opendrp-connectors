"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

from typing import Any

_APPLE_REPORT_URL = (
    "https://www.apple.com/legal/internet-services/itunes/appstorenotices/"
)

_MIN_TERM_LEN = 3


def _parse_csv_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def parse_itunes_results(
    results: list[dict[str, Any]],
    *,
    matched_asset: str,
    official_bundles: set[str] | None = None,
    official_sellers: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Normalize Apple iTunes Search API software items into brand_abuse findings."""
    bundles = official_bundles or set()
    sellers = official_sellers or set()
    term_lower = matched_asset.strip().lower()
    if len(term_lower) < _MIN_TERM_LEN:
        return []

    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for row in results:
        if not isinstance(row, dict):
            continue
        track_id = row.get("trackId")
        bundle_id = str(row.get("bundleId") or "").strip()
        track_name = str(row.get("trackName") or "").strip()
        seller = str(row.get("sellerName") or row.get("artistName") or "").strip()
        track_url = str(row.get("trackViewUrl") or "").strip()

        if not track_name or not (track_id or bundle_id):
            continue
        if bundle_id and bundle_id.lower() in bundles:
            continue
        if seller and seller.lower() in sellers:
            continue

        # Require the monitored brand term to appear in the app title or bundle ID.
        if term_lower not in track_name.lower() and term_lower not in bundle_id.lower():
            continue

        external_id = str(track_id or bundle_id)[:255]
        if external_id in seen_ids:
            continue
        seen_ids.add(external_id)

        handle_or_app_id = (bundle_id or external_id)[:255]
        url = track_url or f"https://apps.apple.com/app/id{external_id}"
        desc = str(row.get("description") or "").strip().replace("\n", " ")[:240]
        summary = f"iOS/macOS app '{track_name}' ({handle_or_app_id}) by {seller or 'unknown publisher'}"
        if desc:
            summary = f"{summary}: {desc}"

        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": "apple_appstore",
                "external_id": external_id,
                "handle_or_app_id": handle_or_app_id,
                "display_name": track_name[:255],
                "publisher_or_owner": (seller or "unknown")[:255],
                "url": url[:512],
                "report_url": _APPLE_REPORT_URL,
                "summary": summary[:1000],
            }
        )
    return findings
