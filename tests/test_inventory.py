from tools.catalog import inventory


def test_inventory():
    catalog = inventory()
    assert len(catalog) == 17
    assert sum(len(m["functions"]) for m in catalog.values()) == 22
    assert catalog["telegram"]["state"] == "installation-local"
    assert catalog["crtsh"]["functions"][0]["function"] == "phishing-ctlogs"
    assert catalog["ctlogs"]["functions"][0]["function"] == "dns-ctlogs"
    assert len(catalog["hudsonrock"]["plans"]) == 2
    assert len(catalog["search"]["plans"]) == 3
    assert (
        len(
            [
                m
                for m in catalog.values()
                if m["functions"][0]["commercial"] == "licensed"
            ]
        )
        == 4
    )


def test_offline_transformations_import():
    import importlib.util

    from tools.package import ROOT

    for folder in ("packages", "catalog"):
        for path in (ROOT / folder).glob("*/normalization.py"):
            spec = importlib.util.spec_from_file_location("offline", path)
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
