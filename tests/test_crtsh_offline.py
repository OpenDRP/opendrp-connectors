import importlib.util

from tools.package import ROOT

spec = importlib.util.spec_from_file_location(
    "offline", ROOT / "catalog" / "crtsh" / "normalization.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_extract_combosquat_findings_filters_owned_wildcards_and_deduplicates():
    records = [
        {
            "id": 1001,
            "name_value": "*.acme-login.com\nportal.acme.com\nnot a domain",
            "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
            "not_before": "2026-12-07T00:00:00",
        },
        {
            "id": 1002,
            "name_value": "acme-login.com\npay-acme.xyz",
            "issuer_name": "C=US, O=ZeroSSL",
            "not_before": "2026-12-07T01:00:00",
        },
        {
            "id": 1003,
            "name_value": "unrelated.example.org",
            "issuer_name": "C=US, O=Let's Encrypt",
        },
    ]
    findings = mod.extract_combosquat_findings(
        records,
        keyword="acme",
        owned_domains={"acme.com"},
    )
    domains = [f["phishing_domain"] for f in findings]
    assert domains == ["acme-login.com", "pay-acme.xyz"]
    assert findings[0]["detection_source"] == "ctlogs"
    assert findings[0]["metadata"]["ct_source"] == "crt.sh"
    assert findings[0]["metadata"]["issuer"] == "C=US, O=Let's Encrypt, CN=R3"
