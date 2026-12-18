import importlib.util
from pathlib import Path

import pytest


def test_all_subsets_and_shared_quota():
    spec = importlib.util.spec_from_file_location(
        "worker", Path(__file__).with_name("main.py")
    )
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    package = worker.Selection(4)
    names = package.available
    assert len(names) == 4
    assert not package.tick(0, {})
    package.select(names[:1])
    assert package.tick(1, {names[0]: "ok"}) == {names[0]: "ok"}
    assert package.tick(1, {}) == {}
    package.select(names)
    result = package.tick(2, dict.fromkeys(names, "ok"))
    assert list(result) == list(names)
    assert list(result.values()).count("ok") == 3
    assert package.remaining == 0
    package.select(names[1:])
    assert set(package.tick(3, {}).values()) == {"budget_exhausted"}
    with pytest.raises(ValueError):
        package.select(["dns-virustotal"])
    with pytest.raises(ValueError):
        package.select([names[0]] * 2)
    assert package.active == names[1:]
