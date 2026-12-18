"""Offline contract for a single provider. No remote client or credentials."""

import json
from pathlib import Path


class Selection:
    """One account owns a schedule and budget shared by its enabled functions."""

    def __init__(self, limit):
        if type(limit) is not int or limit < 0:
            raise ValueError("Invalid account quota")
        manifest = json.loads(
            Path(__file__).with_name("connector.yaml").read_text("utf8")
        )
        self.package = manifest["package"]
        self.available = tuple(row["function"] for row in manifest["functions"])
        self.active = ()
        self.remaining = limit
        self.last_tick = None

    def select(self, functions):
        selected = tuple(functions)
        if len(set(selected)) != len(selected) or set(selected) - set(self.available):
            raise ValueError("Unknown or duplicate function")
        self.active = tuple(name for name in self.available if name in selected)

    def tick(self, tick, fixtures):
        if type(tick) is not int or tick < 0:
            raise ValueError("Invalid schedule tick")
        if self.last_tick is not None and tick <= self.last_tick:
            return {}
        self.last_tick = tick
        results = {}
        for name in self.active:
            if self.remaining == 0:
                results[name] = "budget_exhausted"
                continue
            self.remaining -= 1
            results[name] = fixtures.get(name, "unavailable")
        return results


if __name__ == "__main__":
    raise SystemExit("Offline contract only. Provider access is blocked.")
