"""Block network transports even when a test forgets a fixture."""
import httpx
import pytest


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    async def unavailable(self, request):
        raise httpx.ConnectError("offline test", request=request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", unavailable)
