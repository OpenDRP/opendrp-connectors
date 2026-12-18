"""Publish a fixed set of assets. Never overwrite an existing version."""

import os
import sys
import tempfile
from pathlib import Path

from .proof import checksum
from .release import ROOT, api, exact_ci, read, run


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
    if read(folder / "catalog.json")["image"] != ref:
        raise ValueError("Catalog and image differ")
    if (
        api(f"commits/{tag}")["sha"] != proof["commit"]
        or exact_ci(proof["commit"]) != proof["run"]
    ):
        raise ValueError("Tag or CI changed")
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
        f"{ref}\nSource {proof['commit']}",
        *[str(folder / f) for f in sorted(files)],
    )


if __name__ == "__main__":
    publish(*sys.argv[1:])
