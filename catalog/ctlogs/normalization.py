"""Offline transformations, isolated from provider clients."""

from __future__ import annotations


def _ct_history_window(payload: dict) -> tuple[int | None, bool]:
    """What the certificate provider says about the history it searched.

    ``api.ctlogs.dev`` reports the window it covers and whether that window is
    the domain's whole history. Without both facts an empty result cannot be told
    apart from "this domain has no certificate", which is how a truncated window
    became a clean result an operator would trust (F-03 in the audit).
    """
    days = payload.get("history_window_days")
    if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 36_500:
        days = None
    return days, payload.get("history_truncated") is True


def _in_domain(host: str | None, domain: str) -> bool:
    return host is not None and (host == domain or host.endswith("." + domain))
