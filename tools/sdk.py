"""Verify the closed SDK kit before installing or executing any of it."""

import base64
import csv
import hashlib
import io
import stat
import sys
import zipfile
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK = "0.12.0"
WHEEL = f"opendrp_connector_sdk-{SDK}-py3-none-any.whl"
FILES = ("LICENSE", WHEEL, "requirements.txt", "test_contract.py")


def verify_wheel(path, license_bytes):
    info = f"opendrp_connector_sdk-{SDK}.dist-info"
    modules = ("__init__", "base", "contract", "network", "provider")
    expected = {f"opendrp_connector/{name}.py" for name in modules} | {
        f"{info}/{name}"
        for name in ("METADATA", "RECORD", "WHEEL", "top_level.txt", "licenses/LICENSE")
    }
    with zipfile.ZipFile(path) as wheel:
        if sorted(wheel.namelist()) != sorted(expected) or any(
            stat.S_ISLNK(item.external_attr >> 16) for item in wheel.infolist()
        ):
            raise ValueError("Unexpected SDK wheel files")
        metadata = BytesParser().parsebytes(wheel.read(f"{info}/METADATA"))
        fields = {
            "Name": "opendrp-connector-sdk",
            "Version": SDK,
            "Metadata-Version": "2.4",
            "License-Expression": "Elastic-2.0",
            "License-File": "LICENSE",
        }
        for key, value in fields.items():
            if metadata.get_all(key) != [value]:
                raise ValueError(f"Unexpected SDK {key}")
        if "License" in metadata or wheel.read(f"{info}/licenses/LICENSE") != license_bytes:
            raise ValueError("SDK wheel license mismatch")
        record = f"{info}/RECORD"
        rows = list(csv.reader(io.StringIO(wheel.read(record).decode("utf8"))))
        wanted = [[record, "", ""]]
        for name in expected - {record}:
            data = wheel.read(name)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
            wanted.append([name, "sha256=" + digest.decode().rstrip("="), str(len(data))])
        if sorted(rows) != sorted(wanted):
            raise ValueError("Invalid SDK RECORD")


def verify_kit(kit, sdk):
    if sdk != SDK:
        raise ValueError("Unsupported SDK version")
    if kit.is_symlink() or not kit.is_dir():
        raise ValueError("Expected an SDK directory")
    if {p.name for p in kit.iterdir()} != {*FILES, "SHA256SUMS"}:
        raise ValueError("Unexpected SDK files")
    lock = ROOT / "sdk.lock"
    license_path = ROOT / "LICENSE"
    for path in (*kit.iterdir(), lock, license_path):
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Unexpected SDK release file: {path.name}")
    # Never resolve paths supplied by the checksum file.
    expected = "".join(
        f"{hashlib.sha256((kit / name).read_bytes()).hexdigest()}  {name}\n"
        for name in sorted(FILES)
    ).encode("ascii")
    if lock.read_bytes() != expected:
        raise ValueError("Unexpected SDK release")
    if (kit / "SHA256SUMS").read_bytes() != expected:
        raise ValueError("SDK checksum mismatch")
    license_bytes = license_path.read_bytes()
    if (kit / "LICENSE").read_bytes() != license_bytes:
        raise ValueError("SDK license mismatch")
    verify_wheel(kit / WHEEL, license_bytes)
    return WHEEL


if __name__ == "__main__":
    print(verify_kit(Path(sys.argv[1]), SDK))
