import json
from datetime import date
from pathlib import Path

import pytest
from opendrp_connector import ConnectorBase, contract

from tools.package import read, records

from .main import PROVIDER_LIMITS, InstalledHibp, activation


@pytest.fixture
def approved(tmp_path, monkeypatch):
    class ReviewDate(date):
        @classmethod
        def today(cls):
            return cls(2026, 12, 18)

    monkeypatch.setattr(contract, "date", ReviewDate)
    manifest = read(Path(__file__).with_name("connector.yaml"))
    image = "sha256:" + "5" * 64
    record = records(manifest, image)["breaches-hibp"]
    digest = contract.fingerprint(record)
    monkeypatch.setenv("HIBP_API_KEY", "synthetic")
    return tmp_path / "approval.json", {
        "platform": "0.12.0",
        "image_digest": image,
        "approved_digest": digest,
        "entitlement": digest,
        "consent": digest,
        "account_ready": True,
    }


def test_activation_and_retry(approved):
    path, grants = approved
    with pytest.raises(ValueError):
        activation(path)
    path.write_text(json.dumps(grants))
    activation(path)
    activation(path)


@pytest.mark.parametrize(
    "key", ["entitlement", "consent", "account_ready", "approved_digest"]
)
def test_no_implicit_rights(approved, key):
    path, grants = approved
    del grants[key]
    path.write_text(json.dumps(grants))
    with pytest.raises(ValueError, match="required|approved"):
        activation(path)


def test_missing_key(approved, monkeypatch):
    path, grants = approved
    path.write_text(json.dumps(grants))
    monkeypatch.delenv("HIBP_API_KEY")
    with pytest.raises(ValueError, match="credentials"):
        activation(path)


def test_provider_contract():
    assert InstalledHibp.report_readiness is ConnectorBase.report_readiness
    assert InstalledHibp.OPERATIONS == ("lookup", "search")
    assert InstalledHibp.CREDENTIAL_ENV == ("HIBP_API_KEY",)
    assert PROVIDER_LIMITS.max_attempts == 1
    assert PROVIDER_LIMITS.max_response_bytes == 2_000_000
    assert PROVIDER_LIMITS.max_retry_delay == 30.0
    assert PROVIDER_LIMITS.backoff_factor == 1.0
    assert PROVIDER_LIMITS.abort_when_retry_after_exceeds is None


@pytest.mark.parametrize(
    "error,expected",
    [
        ("http_429", "rate_limited"),
        ("http_503", "network_or_invalid_response"),
        ("http_403", "access_denied"),
        ("network_timeout", "network_or_invalid_response"),
    ],
)
def test_unavailable_and_recovery(monkeypatch, error, expected):
    for name, value in {
        "CORE_URL": "https://core.invalid",
        "CONNECTOR_TOKEN": "fixture",
        "CONNECTOR_TYPE": "breaches",
        "CONNECTOR_NAME": "breaches-hibp",
        "CONNECTOR_JOB_TYPE": "breaches.hibp",
    }.items():
        monkeypatch.setenv(name, value)
    worker = InstalledHibp()
    worker._provider_errors = [error]
    assert worker.readiness_payload()["provider_error"] == expected
    worker._provider_errors = []
    worker._credential_status(200)
    assert worker.readiness_payload()["provider_error"] is None


def test_core_credential_accepts_only_a_configured_non_empty_string():
    from .main import _core_credential

    assert _core_credential({"configured": True, "api_key": "k-1"}) == "k-1"
    assert _core_credential({"configured": False}) is None
    assert _core_credential({"configured": True, "api_key": ""}) is None
    assert _core_credential({"configured": True, "api_key": 7}) is None
    assert _core_credential({"configured": "yes", "api_key": "k-1"}) is None
    assert _core_credential(None) is None
    assert _core_credential(["configured"]) is None
