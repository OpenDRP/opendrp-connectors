import json
import zipfile

import pytest

from tools.package import ROOT, prepare, read, records, validate


def manifest():
    return read(ROOT / "template/connector.yaml")


@pytest.mark.parametrize(
    "change",
    [
        {"command": "not-allowed"},
        {"schema": 2},
        {"sdk": "0.10.0"},
        {"image": "example.invalid/untrusted"},
        {"settings": ["DOCKER_HOST"]},
        {"image_digest": "sha256:" + "1" * 64},
    ],
)
def test_reject_package(change):
    with pytest.raises(ValueError):
        records(manifest() | change, "sha256:" + "1" * 64)


def test_missing_terms_and_duplicate_function():
    m = manifest()
    del m["functions"][0]["terms"]
    with pytest.raises(ValueError):
        records(m, "sha256:" + "1" * 64)
    m = manifest()
    m["functions"] *= 2
    with pytest.raises(ValueError):
        records(m, "sha256:" + "1" * 64)


def test_collision_between_packages(tmp_path):
    for name in ["one", "two"]:
        folder = tmp_path / name
        folder.mkdir()
        m = manifest()
        m["package"] = name
        m["image"] = m["image"].replace("example", name)
        (folder / "connector.yaml").write_text(json.dumps(m))
    with pytest.raises(ValueError, match="Duplicate"):
        validate([tmp_path / "one", tmp_path / "two"])


def test_context_and_archive(tmp_path):
    import os
    from pathlib import Path

    kit = Path(os.environ["SDK_KIT"])
    out = tmp_path / "result"
    prepare(ROOT / "template", kit, out)
    expected = {
        "LICENSE",
        "NOTICE",
        "connector.yaml",
        "Dockerfile",
        "main.py",
        "requirements.txt",
    }
    with zipfile.ZipFile(out / "source.zip") as archive:
        assert archive.namelist() == [*sorted(expected), "README.md", "CHANGELOG.md"]
    assert {p.name for p in (out / "context").iterdir()} == expected | {
        next(kit.glob("*.whl")).name
    }


def test_repeat_build_and_untrusted_kit(tmp_path):
    import hashlib
    import os
    import shutil
    from pathlib import Path

    kit = shutil.copytree(Path(os.environ["SDK_KIT"]), tmp_path / "kit")
    for dest in ("a", "b"):
        prepare(ROOT / "template", kit, tmp_path / dest)
    assert (tmp_path / "a/source.zip").read_bytes() == (
        tmp_path / "b/source.zip"
    ).read_bytes()
    (kit / "test_contract.py").write_bytes(b"")
    (kit / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in sorted(kit.iterdir())
            if p.name != "SHA256SUMS"
        )
    )
    with pytest.raises(ValueError, match="Unexpected SDK release"):
        prepare(ROOT / "template", kit, tmp_path / "c")


def test_provider_must_declare_its_required_setting():
    m = read(ROOT / "packages/hibp/connector.yaml")
    with pytest.raises(ValueError, match="provider settings"):
        records(m | {"settings": []}, "sha256:" + "1" * 64)
