import importlib.util

from tools.package import ROOT

spec = importlib.util.spec_from_file_location(
    "offline", ROOT / "catalog" / "opencti" / "normalization.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_normalize_opencti_base_url():
    assert (
        mod.normalize_opencti_base_url("https://opencti.example.com/")
        == "https://opencti.example.com"
    )
    assert (
        mod.normalize_opencti_base_url("http://opencti:8080/prefix/")
        == "http://opencti:8080/prefix"
    )
    assert mod.normalize_opencti_base_url("ftp://opencti.example.com") is None
    assert mod.normalize_opencti_base_url("not-a-url") is None
    assert mod.normalize_opencti_base_url("") is None


def test_parse_stix_edges_deduplicates_and_formats_links():
    edges = [
        {
            "node": {
                "id": "ind-1",
                "entity_type": "Indicator",
                "name": "acme-login.xyz",
                "x_opencti_score": 90,
            }
        },
        {
            "node": {
                "id": "ind-1-dup",
                "entity_type": "Indicator",
                "name": "acme-login.xyz",
            }
        },
        {
            "node": {
                "id": "inc-2",
                "entity_type": "Incident",
                "name": "Acme Credential Phishing Wave",
                "description": "Active campaign targeting Acme employees.",
            }
        },
    ]
    findings = mod.parse_stix_edges(
        edges,
        matched_asset="acme.com",
        base_url="https://opencti.example.com",
    )
    assert len(findings) == 2
    assert findings[0]["feed"] == "opencti"
    assert (
        findings[0]["reference_url"] == "https://opencti.example.com/dashboard/id/ind-1"
    )
    assert "score=90" in findings[0]["summary"]
    assert findings[1]["category"] == "incident"
    assert (
        findings[1]["reference_url"] == "https://opencti.example.com/dashboard/id/inc-2"
    )
