import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "worker", Path(__file__).with_name("main.py")
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_match_openphish_lines_respects_min_length_and_matches_brand():
    feed_text = "https://login-acme-billing.xyz/verify\nhttps://evil.example.net/ok/login\nhttps://mybrand-support.top/signin"
    hits = mod.match_openphish_lines(
        feed_text,
        domains=[],
        keywords=["ok", "mybrand"],  # "ok" (<4 chars) must be ignored
        brand_names=["Acme"],
    )
    assert len(hits) == 2
    matched_assets = {h["matched_asset"] for h in hits}
    assert matched_assets == {"Acme", "mybrand"}
    assert all(h["feed"] == "openphish" for h in hits)


@pytest.mark.parametrize("raw", ["", "bad input", "[]"])
def test_invalid_export_is_not_a_clean_result(raw):
    with pytest.raises(ValueError):
        mod.match(raw, {"domains": ["example.org"]})
