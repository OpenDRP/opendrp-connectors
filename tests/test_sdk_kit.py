"""Exercise the SDK boundary on temporary copies, including a rehashed wheel."""

import hashlib
import os
import shutil
import zipfile
from pathlib import Path

import pytest

from tools import sdk
from tools.package import ROOT, prepare, read, records
from tools.proof import checksum


@pytest.fixture
def kit(tmp_path, monkeypatch):
    folder = shutil.copytree(Path(os.environ["SDK_KIT"]), tmp_path / "sdk")
    for name in ("LICENSE", "sdk.lock"):
        shutil.copyfile(ROOT / name, tmp_path / name)
    monkeypatch.setattr(sdk, "ROOT", tmp_path)
    return folder


@pytest.mark.parametrize("name", [*sdk.FILES, "SHA256SUMS"])
def test_missing_payload(kit, name):
    (kit / name).unlink()
    with pytest.raises(ValueError, match="Unexpected SDK files"):
        sdk.verify_kit(kit, sdk.SDK)


def test_extra_file_and_wrong_version(kit):
    with pytest.raises(ValueError, match="version"):
        sdk.verify_kit(kit, "0.11.1")
    (kit / "extra").touch()
    with pytest.raises(ValueError, match="Unexpected SDK files"):
        sdk.verify_kit(kit, sdk.SDK)


def test_linked_payload(kit):
    (kit / "LICENSE").unlink()
    (kit / "LICENSE").symlink_to(kit.parent / "LICENSE")
    with pytest.raises(ValueError, match="release file"):
        sdk.verify_kit(kit, sdk.SDK)


def test_wrong_lock(kit):
    (kit.parent / "sdk.lock").write_bytes(b"bad lock\n")
    with pytest.raises(ValueError, match="Unexpected SDK release"):
        sdk.verify_kit(kit, sdk.SDK)


def test_unsafe_checksum_name(kit):
    sums = kit / "SHA256SUMS"
    sums.write_bytes(sums.read_bytes().replace(b"  LICENSE", b"  ../LICENSE"))
    with pytest.raises(ValueError, match="checksum"):
        sdk.verify_kit(kit, sdk.SDK)


@pytest.mark.parametrize(
    "change, error",
    [
        ("opendrp_connector/extra.py", "wheel files"),
        ("../extra", "wheel files"),
        ("nested/data.txt", "wheel files"),
        ("METADATA", "Version"),
        ("licenses/LICENSE", "license mismatch"),
        ("RECORD", "RECORD"),
    ],
)
def test_wheel_contents_even_with_updated_lock(kit, change, error):
    wheel = kit / sdk.WHEEL
    with zipfile.ZipFile(wheel) as original:
        entries = {name: original.read(name) for name in original.namelist()}
    key = next((n for n in entries if n.endswith("/" + change)), change)
    if change == "METADATA":
        entries[key] = entries[key].replace(b"Version: 0.12.0", b"Version: 0.11.1")
    else:
        entries[key] = b"unexpected"
    with zipfile.ZipFile(wheel, "w") as altered:
        for name, data in entries.items():
            altered.writestr(name, data)
    sums = "".join(
        f"{hashlib.sha256((kit / name).read_bytes()).hexdigest()}  {name}\n"
        for name in sorted(sdk.FILES)
    ).encode()
    (kit / "SHA256SUMS").write_bytes(sums)
    (kit.parent / "sdk.lock").write_bytes(sums)
    with pytest.raises(ValueError, match=error):
        sdk.verify_kit(kit, sdk.SDK)


@pytest.mark.parametrize("name", ["hibp", "urlhaus", "openphish", "ransomware-live"])
def test_package_kit(tmp_path, kit, name):
    folder = ROOT / "packages" / name
    manifest = read(folder / "connector.yaml")
    assert manifest["version"] == "0.2.0"
    assert (manifest["platform"], manifest["sdk"]) == ("0.12.0", "0.12.0")
    result = tmp_path / name
    prepare(folder, kit, result)
    archive = result / "source.zip"
    context = result / "context"
    assert checksum(archive) == hashlib.sha256(archive.read_bytes()).hexdigest()
    with zipfile.ZipFile(archive) as bundle:
        assert {p.name for p in context.iterdir()} == (
            set(bundle.namelist()) - {"README.md", "CHANGELOG.md"}
        ) | {sdk.WHEEL}
        for item in bundle.namelist():
            source = ROOT if item in {"LICENSE", "NOTICE"} else folder
            assert bundle.read(item) == (source / item).read_bytes()
            if (context / item).exists():
                assert bundle.read(item) == (context / item).read_bytes()
    assert (context / sdk.WHEEL).read_bytes() == (kit / sdk.WHEEL).read_bytes()


@pytest.mark.parametrize(
    "change",
    [{"platform": "0.11.0"}, {"sdk": "0.11.1"}, {"schema": True}, {"protocol": 3}],
)
def test_wrong_contract(change):
    manifest = read(ROOT / "packages/hibp/connector.yaml")
    with pytest.raises(ValueError):
        records(manifest | change, "sha256:" + "1" * 64)
