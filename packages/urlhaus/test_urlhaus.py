import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "worker", Path(__file__).with_name("main.py")
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_match_urlhaus_lines_matches_domains_subdomains_and_ips():
    feed_text = "# URLhaus online feed\nhttps://portal.acme.com/dropper.exe\nhttp://198.51.100.42:8080/payload.bin\nhttps://unrelated.example.org/malware.zip\nhttps://portal.acme.com/dropper.exe"
    hits = mod.match_urlhaus_lines(
        feed_text,
        domains=["acme.com"],
        ips=["198.51.100.42"],
    )
    assert len(hits) == 2
    by_asset = {h["matched_asset"]: h for h in hits}
    assert by_asset["acme.com"]["feed"] == "urlhaus"
    assert by_asset["acme.com"]["category"] == "malware_url"
    assert (
        by_asset["198.51.100.42"]["indicator"]
        == "http://198.51.100.42:8080/payload.bin"
    )


@pytest.mark.parametrize("raw", ["", "bad input", "[]"])
def test_invalid_export_is_not_a_clean_result(raw):
    with pytest.raises(ValueError):
        mod.match(raw, {"domains": ["example.org"]})
