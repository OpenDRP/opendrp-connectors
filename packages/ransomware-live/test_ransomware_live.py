import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "worker", Path(__file__).with_name("main.py")
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_match_ransomware_victims_uses_word_boundaries():
    victims = [
        {
            "victim": "Acme Financial Group",
            "group": "lockbit3",
            "website": "acme-fin.example",
            "discovered": "2026-12-07",
            "post_url": "https://www.ransomware.live/id/123",
        },
        {
            "victim": "Subacme Industries",
            "group": "blackcat",
            "website": "subacme.example",
            "discovered": "2026-12-07",
        },
        {
            "victim": "Unrelated Corp",
            "group": "cl0p",
            "website": "https://portal.target-corp.test",
            "discovered": "2026-12-07",
        },
    ]
    hits = mod.match_ransomware_victims(
        victims,
        brand_names=["Acme"],
        domains=["target-corp.test"],
    )
    assert len(hits) == 2
    by_asset = {h["matched_asset"]: h for h in hits}
    assert "Acme" in by_asset
    assert by_asset["Acme"]["indicator"] == "lockbit3:Acme Financial Group"
    assert by_asset["target-corp.test"]["feed"] == "ransomware_live"
    assert by_asset["target-corp.test"]["category"] == "ransomware_victim"


@pytest.mark.parametrize("raw", ["", "bad input", "[]"])
def test_invalid_export_is_not_a_clean_result(raw):
    with pytest.raises(ValueError):
        mod.match(raw, {"domains": ["example.org"]})
