import asyncio
from .main import Example


def test_offline():
    worker = Example(
        env={
            "CORE_URL": "https://example.invalid",
            "CONNECTOR_TYPE": "dns",
            "CONNECTOR_NAME": "example-fixture",
            "CONNECTOR_TOKEN": "fixture",
            "CONNECTOR_JOB_TYPE": "dns.fixture",
            "CONNECTOR_ASSET_TYPES": "domain",
        }
    )
    assert asyncio.run(worker.run_scan({})) == (
        [],
        {"status": "success", "synthetic": True},
    )
