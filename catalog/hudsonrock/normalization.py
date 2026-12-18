"""Offline transformations, isolated from provider clients."""

from __future__ import annotations

from typing import Any


def parse_hudsonrock_domain_response(
    domain: str, payload: dict[str, Any]
) -> dict[str, Any] | None:
    """Convert a Hudson Rock Cavalier domain summary into a BreachFinding row."""
    if not isinstance(payload, dict):
        return None
    employees = int(payload.get("employees") or 0)
    users = int(payload.get("users") or 0)
    third_parties = int(payload.get("third_parties") or 0)
    total = employees + users
    if total <= 0:
        return None

    data_classes = ["Infostealer credentials"]
    if employees > 0:
        data_classes.append(f"Corporate employees ({employees})")
    if users > 0:
        data_classes.append(f"End users ({users})")

    return {
        "matched_domain": domain[:255],
        "breach_name": f"hudsonrock-infostealer-{domain}"[:255],
        "title": f"Hudson Rock Infostealer Exposure: {domain}"[:255],
        "domain": domain[:255],
        "exposure_kind": "stealer_log",
        "pwn_count": total,
        "data_classes": data_classes,
        "description": (
            f"Hudson Rock Cavalier reported {employees} compromised employee(s), "
            f"{users} compromised user(s), and {third_parties} third-party exposure(s) for {domain}."
        ),
        "attributes": {
            "source": "hudsonrock",
            "metadata_incomplete": True,
            "employees": employees,
            "users": users,
            "third_parties": third_parties,
        },
    }
