"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit


def normalize_opencti_base_url(raw: str | None) -> str | None:
    """Validate and normalize an operator-configured OpenCTI base URL."""
    if not raw or not isinstance(raw, str):
        return None
    candidate = raw.strip().rstrip("/")
    if not candidate:
        return None
    parsed = urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return candidate


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def parse_stix_edges(
    edges: list[dict[str, Any]],
    *,
    matched_asset: str,
    base_url: str,
    category_override: str | None = None,
) -> list[dict[str, Any]]:
    """Convert OpenCTI GraphQL edges into normalized threat_feed_match rows."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        node = edge.get("node")
        if not isinstance(node, dict):
            continue
        entity_id = str(node.get("id") or "").strip()
        entity_type = str(node.get("entity_type") or "StixObject").strip()
        label = str(
            node.get("name")
            or node.get("observable_value")
            or node.get("pattern")
            or ""
        ).strip()
        if not entity_id or not label:
            continue
        indicator = f"{entity_type}:{label}"[:512]
        if indicator in seen:
            continue
        seen.add(indicator)
        score = node.get("x_opencti_score")
        desc = str(node.get("description") or "").strip()
        summary_parts = [f"OpenCTI {entity_type} matched '{matched_asset}': {label}"]
        if isinstance(score, int):
            summary_parts.append(f"score={score}")
        if desc:
            summary_parts.append(desc[:400])
        findings.append(
            {
                "matched_asset": matched_asset[:512],
                "feed": "opencti",
                "indicator": indicator,
                "category": (
                    category_override or entity_type.lower().replace("-", "_")
                )[:100],
                "reference_url": f"{base_url}/dashboard/id/{entity_id}"[:512],
                "summary": "; ".join(summary_parts)[:1800],
            }
        )
    return findings
