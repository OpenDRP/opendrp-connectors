"""Import only the verified runtime from an OCI layout into the CI daemon."""

import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

from .proof import checksum


def export(out, stream, image):
    proof = out / "evidence"
    result = json.loads((proof / "verified.json").read_bytes())
    data = (proof / "runtime.json").read_bytes()
    if "sha256:" + hashlib.sha256(data).hexdigest() != result["runtime"]:
        raise ValueError("Runtime mismatch")
    manifest = json.loads(data)
    if manifest["config"]["digest"] != result["config"]:
        raise ValueError("Config mismatch")

    def name(item):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", item["digest"]):
            raise ValueError("Invalid descriptor")
        return "blobs/sha256/" + item["digest"][7:]

    record = {
        "Config": name(manifest["config"]),
        "RepoTags": [image],
        "Layers": [name(layer) for layer in manifest["layers"]],
    }
    with tarfile.open(fileobj=stream, mode="w|") as tar:
        for item in [manifest["config"], *manifest["layers"]]:
            path = out / "layout" / name(item)
            with path.open("rb") as file:
                if hashlib.file_digest(file, "sha256").hexdigest() != item["digest"][7:]:
                    raise ValueError("Layer mismatch")
                file.seek(0)
                info = tarfile.TarInfo(name(item))
                info.size = item["size"]
                tar.addfile(info, file)
        raw = json.dumps([record]).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(raw)
        tar.addfile(info, io.BytesIO(raw))


def main(out, package):
    if not re.fullmatch("[a-z0-9-]+", package):
        raise ValueError("Unexpected package name")
    verified = json.loads((out / "evidence/verified.json").read_bytes())
    digest = checksum(out / "source.zip")
    if (verified["archive"] != digest or verified["package"] != package
            or verified["digest"] != json.loads((out / "meta.json").read_bytes())["containerimage.digest"]):
        raise ValueError("Build evidence changed")
    runtime = out / "layout/blobs/sha256" / verified["runtime"][7:]
    (out / "evidence/runtime.json").write_bytes(runtime.read_bytes())
    (out / "evidence/source.sha256").write_text(digest + "  source.zip\n")
    archive = out / "runtime.tar"
    with archive.open("wb") as f:
        export(out, f, f"local/{package}:ci")
    subprocess.run(["docker", "load", "--input", str(archive)], check=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
