"""Offline example with a synthetic result."""

from opendrp_connector import ConnectorBase


class Example(ConnectorBase):
    async def run_scan(self, work):
        return [], {"status": "success", "synthetic": True}


if __name__ == "__main__":
    Example().main()
