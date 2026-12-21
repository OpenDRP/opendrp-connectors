"""Assemble the public, offline materials for a single provider build."""

import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import urllib.request
import zipfile

from .package import ROOT, prepare, read
from .sdk import SDK, WHEEL, verify_kit

LICENSES = ROOT / "licenses"
PREFIX = "usr/share/doc/opendrp/"
REVIEW = "a47bbd5551660d2e616af13d8451eba9564846033dabcd9e9f9536d9316eb8a6"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size,
            f"Missing or unsafe file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inputs():
    runtime = LICENSES / "runtime.json"
    require(digest(runtime) == REVIEW, "Unreviewed inventory")
    index = read(runtime)
    sources = LICENSES / "sources.json"
    require(digest(sources) == index["sources"], "Source inventory changed")
    files = {}
    for group, items in read(sources).items():
        require(items, f"Empty group: {group}")
        for name, url, checksum in items:
            require(Path(name).name == name and name not in ("", ".", "..")
                    and "\\" not in name and ":" not in name and url.startswith("https://")
                    and files.setdefault(name, (url, checksum)) == (url, checksum),
                    f"Unsafe or conflicting source: {name}")
    for name, checksum in index["texts"].items():
        base = LICENSES if name.startswith(("python/", "terms/")) else ROOT
        require(digest(base / name) == checksum, f"Changed notice: {name}")
    return index, files


def sources(dest, cache=None):
    _, files = inputs()

    def fetch(name):
        url, checksum = files[name]
        path = cache / name
        if download:
            for attempt in range(3):
                try:
                    with urllib.request.urlopen(url, timeout=120) as src, path.open("wb") as f:
                        shutil.copyfileobj(src, f)
                    break
                except OSError:
                    if attempt == 2:
                        raise
                    time.sleep(2 ** attempt)
        require(digest(path) == checksum, f"Wrong source: {name}")

    download = cache is None
    with tempfile.TemporaryDirectory() as tmp:
        cache = cache or Path(tmp)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(fetch, files))
        with zipfile.ZipFile(dest, "x") as archive:
            for name in sorted(files):
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, (cache / name).read_bytes())
    with zipfile.ZipFile(dest) as archive:
        require(sorted(archive.namelist()) == sorted(files), "Wrong source set")
        for name, (_, checksum) in files.items():
            with archive.open(name) as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == checksum,
                        f"Corrupt source: {name}")


def reviewed_package(name, kit, out):
    """Recreate the archive and exact context independently of the build directory."""
    folder = ROOT / "packages" / name
    require(folder.parent == ROOT / "packages" and folder.is_dir(), "Unknown package")
    verify_kit(kit, SDK)
    with tempfile.TemporaryDirectory() as tmp:
        clean = Path(tmp) / "package"
        prepare(folder, kit, clean)
        expected = {p.name: digest(p) for p in (clean / "context").iterdir()}
        require(digest(out / "source.zip") == digest(clean / "source.zip"),
                "Source archive differs from checked-out package")
        context = out / "context"
        require(not context.is_symlink()
                and {p.name: digest(p) for p in context.iterdir()} == expected,
                "Unreviewed Docker context")
    return expected


def notices(name, kit, out, dest):
    index, _ = inputs()
    reviewed_package(name, kit, out)
    dest.mkdir()
    for key in index["texts"]:
        base = LICENSES if key.startswith(("python/", "terms/")) else ROOT
        target = dest / key
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base / key, target)
    for key in ("runtime.json", "sources.json", "SOURCES.md"):
        shutil.copyfile(LICENSES / key, dest / key)
    shutil.copyfile(out / "source.zip", dest / "source.zip")
    with zipfile.ZipFile(kit / WHEEL) as wheel:
        for member in wheel.namelist():
            if member.endswith(".py"):
                wheel.extract(member, dest / "sdk")
    for key in ("LICENSE", "requirements.txt", "test_contract.py"):
        shutil.copyfile(kit / key, dest / "sdk" / key)
    checks = [f"{digest(p)}  {p.relative_to(dest).as_posix()}\n"
              for p in sorted(dest.rglob("*"), key=lambda p: p.as_posix()) if p.is_file()]
    (dest / "SHA256SUMS").write_bytes("".join(checks).encode("ascii"))


def stage(name, kit, out, cache=None):
    notices(name, kit, out, out / "notices")
    source = out / "corresponding"
    source.mkdir()
    sources(source / "sources.zip", cache)
    original = (out / "context/Dockerfile").read_bytes()
    (out / "Dockerfile.delivery").write_bytes(original + (
        "COPY --link --from=notices / /usr/share/doc/opendrp/\n"
        "COPY --link --from=corresponding /sources.zip /usr/share/doc/opendrp/sources.zip\n"
    ).encode())


if __name__ == "__main__":
    package, output, *offline = sys.argv[1:]
    stage(package, Path(os.environ["SDK_KIT"]), Path(output),
          Path(offline[0]) if offline else None)
