"""Offline transformations, isolated from provider clients."""


def owned(subject, target):
    """Exact IP or domain suffix only; shared IPs do not prove ownership."""
    return subject == target or subject.endswith("." + target)
