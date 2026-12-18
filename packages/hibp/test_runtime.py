"""Unit tests for first-party connector runtime behavior.

The core connector protocol is covered separately. These tests exercise the
code that runs inside connector containers without contacting real providers,
DNS servers, subprocesses, or target hosts.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import httpx
import pytest

from . import main as _hibpmodule
from .main import HibpConnector


@pytest.fixture()
def connector_env(monkeypatch: pytest.MonkeyPatch):
    values = {
        "CORE_URL": "http://core:8000",
        "CONNECTOR_TOKEN": "test-token",
        "CONNECTOR_NAME": "test-connector",
        "CONNECTOR_TYPE": "phishing",
        "CONNECTOR_JOB_TYPE": "phishing.test-connector",
        "HIBP_API_KEY": "hibp-test-key",
        "POLL_INTERVAL_SEC": "0.01",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return values


class TestHibpConnector:
    def test_normalization_masks_password_and_parses_metadata(self, connector_env):
        connector = HibpConnector()
        finding = connector._normalize_breach(
            {
                "Name": "Acme",
                "Title": "Acme breach",
                "Domain": "acme.example",
                "BreachDate": "2024-01-02T12:00:00Z",
                "PwnCount": "12",
                "Password": "super-secret",
                "DataClasses": ["Passwords"],
                "IsVerified": True,
                "AddedDate": "2024-01-03T10:20:30Z",
            }
        )
        assert finding["breach_name"] == "Acme"
        assert finding["breach_date"] == "2024-01-02"
        assert finding["pwn_count"] == 12
        assert finding["data_classes"] == ["Passwords"]
        # Source-specific knowledge travels in the declared payload, not in core
        # columns: the core has no field for this vendor's classification.
        assert set(finding["attributes"]) >= {"is_verified", "masked_password", "added_date"}
        assert finding["attributes"]["masked_password"] == "su********et"
        assert finding["attributes"]["is_verified"] is True
        assert finding["attributes"]["added_date"].startswith("2024-01-03T10:20:30")

    def test_malformed_provider_counter_is_safe(self, connector_env):
        connector = HibpConnector()
        finding = connector._normalize_breach(
            {"Name": "Malformed", "PwnCount": "not-a-number"}
        )
        assert finding["pwn_count"] == 0

    def test_negative_provider_counter_is_clamped(self, connector_env):
        connector = HibpConnector()
        finding = connector._normalize_breach(
            {"Name": "Negative", "PwnCount": -10}
        )
        assert finding["pwn_count"] == 0

    @pytest.mark.asyncio
    async def test_email_lookup_handles_404_and_malformed_json(self, connector_env):
        connector = HibpConnector()
        responses = [httpx.Response(404), httpx.Response(200, content=b"not-json")]

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.headers["hibp-api-key"] == "hibp-test-key"
            return responses.pop(0)

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            assert await connector.search_email_breaches(client, "user@example.com") == []
            assert await connector.search_email_breaches(client, "user@example.com") == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [429, 500, 401, 403])
    async def test_email_lookup_classifies_provider_http_failures(self, connector_env, status):
        connector = HibpConnector()
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(status))
        ) as client:
            assert await connector.search_email_breaches(client, "user@example.com") == []
        assert connector._provider_errors == [f"http_{status}"]

    @pytest.mark.asyncio
    async def test_email_lookup_classifies_connection_reset(self, connector_env):
        connector = HibpConnector()

        def handler(request):
            raise httpx.ConnectError("connection reset")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            assert await connector.search_email_breaches(client, "user@example.com") == []
        assert connector._provider_errors == ["network_error"]

    @pytest.mark.asyncio
    async def test_a_rate_limit_is_answered_once_because_the_provider_bills_it(
        self, connector_env
    ):
        """A retry the vendor did not ask for is a second charge for one answer.

        The shared client retries three times by default; this provider's rule is one
        attempt, and the connector has to state that rather than inherit it.
        """
        connector = HibpConnector()
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request.url.path)
            return httpx.Response(429, headers={"Retry-After": "30"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            assert await connector.search_email_breaches(client, "user@example.com") == []

        assert len(calls) == 1
        assert connector._provider_errors == ["http_429"]

    @pytest.mark.asyncio
    async def test_an_oversized_answer_is_refused_before_it_is_decoded(self, connector_env):
        """A stranger's body is bounded, and the bound is checked while reading."""
        connector = HibpConnector()
        body = b"[" + b" " * 2_000_001 + b"]"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=body)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            assert await connector.search_email_breaches(client, "user@example.com") == []

        assert connector._provider_errors == ["response_too_large"]

    @pytest.mark.asyncio
    async def test_domain_lookup_filters_malformed_alias_entries(self, connector_env):
        connector = HibpConnector()
        payload = {
            "alice": ["BreachA", {"Name": "BreachB"}, {"Name": ""}],
            " ": ["Ignored"],
            "bob": "not-a-list",
        }

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
        ) as client:
            result = await connector.search_domain_breaches(client, "example.com")

        assert result == {"alice": ["BreachA", "BreachB"]}

    @pytest.mark.asyncio
    async def test_scan_expands_domain_aliases_and_submits_normalized_findings(
        self, connector_env, monkeypatch
    ):
        connector = HibpConnector()
        connector.search_email_breaches = AsyncMock(
            return_value=[{"Name": "EmailBreach", "Title": "Email breach"}]
        )
        connector.search_domain_breaches = AsyncMock(
            return_value={"alice": ["DomainBreach"]}
        )
        connector.get_breach_metadata = AsyncMock(
            return_value={"Name": "DomainBreach", "Title": "Domain breach"}
        )
        connector.submit_findings = AsyncMock(return_value={"accepted": 1})
        monkeypatch.setattr(_hibpmodule.asyncio, "sleep", AsyncMock())

        findings, summary = await connector.run_scan(
            {
                "job_id": "job-1",
                "params": {
                    "emails": ["user@example.com"],
                    "domains": ["example.com"],
                },
            }
        )

        assert findings == []
        # ``emails_scanned`` counts monitored *email assets* only. Domain
        # aliases are a distinct unit of work and used to be folded into this
        # counter, which made a single mailbox look like fifteen scanned
        # addresses.
        assert summary["emails_scanned"] == 1
        assert summary["domains_scanned"] == 1
        assert summary["domain_aliases_found"] == 1
        assert summary["new_breach_rows"] == 2
        submitted = [call.args[1] for call in connector.submit_findings.await_args_list]
        assert submitted[0][0]["matched_email"] == "user@example.com"
        assert submitted[1][0]["matched_email"] == "alice@example.com"
        assert submitted[1][0]["matched_domain"] == "example.com"

    @pytest.mark.asyncio
    async def test_scan_keeps_repeated_breach_names_for_distinct_domain_aliases(
        self, connector_env, monkeypatch
    ):
        """A domain scan must preserve the affected-account dimension."""
        connector = HibpConnector()
        connector.search_email_breaches = AsyncMock(return_value=[])
        connector.search_domain_breaches = AsyncMock(
            return_value={
                "account-exists": ["Adobe"],
                "multiple-breaches": ["Adobe", "Gawker"],
            }
        )
        connector.get_breach_metadata = AsyncMock(
            side_effect=lambda client, name: {"Name": name, "Title": name}
        )
        async def accept_batch(job_id, batch):
            return {"accepted": len(batch)}

        connector.submit_findings = AsyncMock(side_effect=accept_batch)
        monkeypatch.setattr(_hibpmodule.asyncio, "sleep", AsyncMock())

        findings, summary = await connector.run_scan(
            {
                "job_id": "job-1",
                "params": {
                    "emails": [],
                    "domains": ["hibp-integration-tests.com"],
                },
            }
        )

        assert findings == []
        assert summary["domain_aliases_found"] == 2
        assert summary["new_breach_rows"] == 3
        submitted = [
            item
            for call in connector.submit_findings.await_args_list
            for item in call.args[1]
        ]
        assert [(item["breach_name"], item["matched_email"]) for item in submitted] == [
            ("Adobe", "account-exists@hibp-integration-tests.com"),
            ("Adobe", "multiple-breaches@hibp-integration-tests.com"),
            ("Gawker", "multiple-breaches@hibp-integration-tests.com"),
        ]

    @pytest.mark.asyncio
    async def test_scan_without_api_key_is_explicitly_skipped(self, connector_env):
        connector = HibpConnector()
        connector.api_key = ""
        findings, summary = await connector.run_scan({"job_id": "job-1", "params": {}})
        assert findings == []
        assert summary["skipped"] == "HIBP_API_KEY not configured"
