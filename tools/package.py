"""Validate source manifests and construct a closed Docker context."""

import argparse
import hashlib
import json
import re
import shutil
import zipfile
from pathlib import Path

from opendrp_connector.contract import validate_record

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "ghcr.io/opendrp/opendrp-connectors/"
FIELDS = {"package", "platform", "sdk", "schema", "protocol", "version"}
RESERVED = {"phishing-dnstwist", "dns-resolver", "dns-tlsprobe", "dns-rdap"}
COMMON = ("Dockerfile", "main.py", "connector.yaml", "requirements.txt")
NAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")


def unique(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ValueError(f"Duplicate field {name}")
        result[name] = value
    return result


def read(path):
    return json.loads(path.read_text("utf8"), object_pairs_hook=unique)


def records(manifest, digest):
    if type(manifest) is not dict or manifest.keys() != FIELDS | {
        "functions",
        "image",
        "settings",
        "state",
    }:
        raise ValueError("Unknown or missing package fields")
    m = manifest
    name = m["package"]
    if (
        not isinstance(name, str)
        or not NAME.fullmatch(name)
        or m["image"] != REGISTRY + name
    ):
        raise ValueError("Invalid package or registry")
    if m["state"] != "stateless" or m["platform"] != "0.11.0":
        raise ValueError("Unsupported state or platform")
    expected = {
        "hibp": ["HIBP_API_KEY"],
        "shodan": ["SHODAN_API_KEY"],
        "netlas": ["NETLAS_API_TOKEN"],
    }
    if m["settings"] != expected.get(name, []):
        raise ValueError("Unsupported provider settings")
    if type(m["functions"]) is not list or not m["functions"]:
        raise ValueError("Missing functions")
    shared = {key: m[key] for key in FIELDS - {"platform"}}
    result = {}
    for entry in m["functions"]:
        if not isinstance(entry, dict) or entry.keys() & (
            shared.keys() | {"image_digest"}
        ):
            raise ValueError("Unexpected function fields")
        record = dict(entry, **shared, image_digest=digest)
        validate_record(record, platform=m["platform"])
        key = record["function"]
        if (
            not NAME.fullmatch(key)
            or key in result
            or key in RESERVED
            or record["access"] == "built-in"
        ):
            raise ValueError("Invalid or duplicate function")
        if record["key"] != bool(m["settings"]):
            raise ValueError("Inconsistent key declaration")
        result[key] = record
    return result


def validate(paths):
    seen = set()
    packages = {}
    for path in paths:
        if path.is_symlink():
            raise ValueError("Linked package")
        if path.name == "__pycache__" and path.is_dir():
            continue
        m = read(path / "connector.yaml")
        ids = records(m, "sha256:" + "0" * 64).keys()
        if m["package"] in packages or seen.intersection(ids):
            raise ValueError("Duplicate package or function")
        if path.name != m["package"] and not (
            path.name == "template" and m["package"] == "example"
        ):
            raise ValueError("Package and directory disagree")
        seen.update(ids)
        packages[m["package"]] = path
    return packages


def verify_kit(kit, sdk):
    wheel = f"opendrp_connector_sdk-{sdk}-py3-none-any.whl"
    files = sorted((wheel, "requirements.txt", "test_contract.py"))
    if sorted(p.name for p in kit.iterdir()) != sorted([*files, "SHA256SUMS"]):
        raise ValueError("Unexpected SDK files")
    expected = "".join(
        f"{hashlib.sha256((kit / name).read_bytes()).hexdigest()}  {name}\n"
        for name in files
    )
    if any(path.is_symlink() for path in kit.iterdir()):
        raise ValueError("Linked SDK file")
    if (ROOT / "sdk.lock").read_text("ascii") != expected:
        raise ValueError("Unexpected SDK release")
    if (kit / "SHA256SUMS").read_text("ascii") != expected:
        raise ValueError("SDK checksum mismatch")
    return wheel


def prepare(source, kit, output):
    validate([source])
    m = read(source / "connector.yaml")
    wheel = verify_kit(kit, m["sdk"])
    if (source / "requirements.txt").read_text("utf8") != (
        kit / "requirements.txt"
    ).read_text("utf8"):
        raise ValueError("SDK lock drift")
    if (source / "Dockerfile").read_bytes() != (
        ROOT / "template/Dockerfile"
    ).read_bytes():
        raise ValueError("Unapproved Dockerfile")
    output.mkdir(parents=True, exist_ok=False)
    context = output / "context"
    context.mkdir()
    for file in [
        *(source / f for f in COMMON),
        ROOT / "LICENSE",
        ROOT / "NOTICE",
        kit / wheel,
    ]:
        if file.is_symlink() or not file.is_file():
            raise ValueError("Expected regular package files")
        shutil.copyfile(file, context / file.name)
    docs = [source / "README.md", source / "CHANGELOG.md"]
    if any(f.is_symlink() for f in docs):
        raise ValueError("Linked documentation")
    with zipfile.ZipFile(output / "source.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for file in [*sorted(context.iterdir(), key=lambda item: item.name), *docs]:
            if file.name != wheel:
                info = zipfile.ZipInfo(file.name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(
                    info, file.read_bytes(), compress_type=zipfile.ZIP_DEFLATED
                )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("kit", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    paths = validate([ROOT / "template", *sorted((ROOT / "packages").glob("*/"))])
    prepare(paths[args.package], args.kit, args.output)
