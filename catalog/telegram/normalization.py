"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import structlog

log = structlog.get_logger()

_MAX_EXCERPT_LEN = 500

_MIN_KEYWORD_LEN = 4

_MIN_BRAND_LEN = 3


def parse_channel_allowlist(raw: str | None) -> list[str | int]:
    """Parse comma-separated channel usernames or numeric IDs."""
    if not raw:
        return []
    out: list[str | int] = []
    seen: set[str] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        key = token.lower()
        if key in seen:
            continue
        seen.add(key)
        if token.lstrip("-").isdigit():
            out.append(int(token))
        else:
            out.append(token.lstrip("@"))
    return out


def is_allowed_channel_entity(entity: Any) -> bool:
    """Allow only Channel / Supergroup / Group Chat entities; hard-reject DMs/Users."""
    if entity is None:
        return False
    cls_name = type(entity).__name__
    if (
        cls_name == "User"
        or getattr(entity, "bot", None) is not None
        or getattr(entity, "phone", None) is not None
    ):
        return False
    if cls_name in ("Channel", "Chat"):
        return True
    return bool(getattr(entity, "broadcast", False)) or bool(
        getattr(entity, "megagroup", False)
    )


def extract_document_filename(message: Any) -> str | None:
    """Read attached document filename metadata without ever downloading media."""
    doc = getattr(message, "document", None)
    if doc is None:
        return None
    for attr in getattr(doc, "attributes", None) or []:
        fname = getattr(attr, "file_name", None)
        if isinstance(fname, str) and fname.strip():
            return fname.strip()[:255]
    return None


def _word_boundary_match(term: str, haystack: str) -> bool:
    pattern = re.compile(rf"(?i)(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])")
    return bool(pattern.search(haystack))


def match_telegram_message(
    *,
    channel_label: str,
    channel_username: str | None,
    message_id: int,
    text: str | None,
    filename: str | None,
    domains: list[str],
    emails: list[str],
    brand_names: list[str],
    keywords: list[str],
) -> dict[str, Any] | None:
    """Evaluate one Telegram message's text + attachment filename against assets."""
    body = (text or "").strip()
    fname = (filename or "").strip()
    haystack = f"{body}\n{fname}".strip()
    if not haystack:
        return None

    matched_asset: str | None = None
    matched_kind = "mention"

    for email in emails:
        val = email.strip()
        if val and _word_boundary_match(val, haystack):
            matched_asset = val
            matched_kind = "telegram_email_mention"
            break

    if not matched_asset:
        for dom in domains:
            val = dom.strip().lower()
            if val and _word_boundary_match(val, haystack):
                matched_asset = val
                matched_kind = "telegram_domain_mention"
                break

    if not matched_asset:
        for brand in brand_names:
            val = brand.strip()
            if len(val) >= _MIN_BRAND_LEN and _word_boundary_match(val, haystack):
                matched_asset = val
                matched_kind = "telegram_brand_mention"
                break

    if not matched_asset:
        for kw in keywords:
            val = kw.strip()
            if len(val) >= _MIN_KEYWORD_LEN and _word_boundary_match(val, haystack):
                matched_asset = val
                matched_kind = "telegram_keyword_mention"
                break

    if not matched_asset:
        return None

    excerpt_parts: list[str] = []
    if fname:
        excerpt_parts.append(f"[attachment: {fname}]")
    if body:
        excerpt_parts.append(body)
    excerpt = " ".join(excerpt_parts)[:_MAX_EXCERPT_LEN]

    html_url = (
        f"https://t.me/{channel_username}/{message_id}"
        if channel_username
        else f"https://t.me/c/{str(channel_label).removeprefix('-100')}/{message_id}"
    )

    return {
        "matched_asset": matched_asset[:512],
        "repo_full_name": f"telegram:{channel_label}"[:512],
        "file_path": f"msg/{message_id}"[:512],
        "html_url": html_url[:512],
        "secret_pattern": matched_kind[:128],
        "snippet_redacted": excerpt,
    }


def load_checkpoints(path: Path) -> dict[str, int]:
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): int(v) for k, v in data.items() if isinstance(v, int)}
    except (OSError, ValueError):
        pass
    return {}


def save_checkpoints(checkpoints: dict[str, int], path: Path) -> None:
    try:
        path.write_text(json.dumps(checkpoints, sort_keys=True), encoding="utf-8")
    except OSError as exc:
        log.warning("telegram_intel_checkpoint_write_failed", err=type(exc).__name__)
