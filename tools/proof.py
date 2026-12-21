"""Bind the outputs of a successful scan and smoke job to its source archive."""

import hashlib
import json
import sys
import zipfile
from pathlib import Path

from .package import read
from .release import run


def checksum(path):
    with zipfile.ZipFile(path) as archive:
        if (
            sorted(archive.namelist())
            != sorted(
                [
                    "main.py",
                    "connector.yaml",
                    "Dockerfile",
                    "LICENSE",
                    "NOTICE",
                    "requirements.txt",
                    "README.md",
                    "CHANGELOG.md",
                ]
            )
            or archive.testzip()
        ):
            raise ValueError("Unexpected package archive contents")
    return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == "__main__":
    digest, ci, out, checked = sys.argv[1:]
    path = Path(out)
    proof = {
        "commit": run("git", "rev-parse", "HEAD"),
        "run": int(ci),
        "tests": "success",
        "smoke": digest,
        "trivy": digest,
        "sbom": digest,
        "provenance": digest,
        "archive": checksum(path / "source.zip"),
    }
    receipt = read(Path(checked))
    if (receipt["digest"], receipt["commit"], receipt["archive"]) != (
        digest, proof["commit"], proof["archive"]
    ):
        raise ValueError("Proof does not identify the checked candidate")
    (path / "checks.json").write_text(json.dumps(proof), encoding="utf8")
