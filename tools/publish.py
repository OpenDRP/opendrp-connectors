"""Publish a fixed set of assets. Never overwrite an existing version."""

import os
import sys
import tempfile
from pathlib import Path

from .materials import digest as checksum_bytes
from .proof import checksum
from .package import prepare
from .release import ROOT, catalog_entry, read, run
from .transfer import authorize, read_back


def publish(name, digest, out):
    folder = Path(out)
    proof = read(folder / "checks.json")
    files = {
        "catalog.json",
        "source.zip",
        "checks.json",
        "index.json",
        "attestations.json",
    }
    if {p.name for p in folder.iterdir()} != files or any(
        p.is_symlink() for p in folder.iterdir()
    ):
        raise ValueError("Unexpected release assets")
    if checksum(folder / "source.zip") != proof["archive"]:
        raise ValueError("Source archive changed")
    tag = os.environ["GITHUB_REF_NAME"]
    manifest = read(ROOT / "packages" / name / "connector.yaml")
    ref = manifest["image"] + "@" + digest
    commit = run("git", "rev-parse", "HEAD")
    kit = Path(os.environ["SDK_KIT"])
    if authorize(name, commit) != proof["run"]:
        raise ValueError("Tag or CI changed")
    if read(folder / "catalog.json") != catalog_entry(manifest, commit, digest, proof):
        raise ValueError("Catalog and proof differ")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "package"
        prepare(ROOT / "packages" / name, kit, out)
        checked = read_back(manifest["image"], digest, commit, name, kit, out)
    if (proof["archive"] != checked["archive"]
            or "sha256:" + checksum_bytes(folder / "index.json") != digest
            or "sha256:" + checksum_bytes(folder / "attestations.json") != checked["attestations"]):
        raise ValueError("Unverified release assets")
    # The catalog refers to the locked digest. No floating registry alias.
    releases = run(
        "gh",
        "api",
        "--paginate",
        "repos/{owner}/{repo}/releases",
        "--jq",
        ".[].tag_name",
    ).splitlines()
    if tag in releases:
        with tempfile.TemporaryDirectory() as previous:
            run("gh", "release", "download", tag, "--dir", previous)
            if any(
                (Path(previous) / f).read_bytes() != (folder / f).read_bytes()
                for f in files
            ):
                raise ValueError("A different release exists for this version")
            if (
                run(
                    "gh",
                    "release",
                    "view",
                    tag,
                    "--json",
                    "isDraft",
                    "--jq",
                    ".isDraft",
                )
                == "true"
            ):
                run("gh", "release", "edit", tag, "--draft=false", "--latest=false")
        return
    run(
        "gh",
        "release",
        "create",
        tag,
        "--verify-tag",
        "--latest=false",
        "--title",
        tag,
        "--notes",
        f"{ref}\nSource {proof['commit']}\n"
        "Original OpenDRP code uses Elastic License 2.0. Earlier AGPL rights remain. "
        "See LICENSE and NOTICE in source.zip. Offline notices, dependency sources "
        "and verification instructions are in /usr/share/doc/opendrp/ in this image.",
        *[str(folder / f) for f in sorted(files)],
    )


if __name__ == "__main__":
    publish(*sys.argv[1:])
