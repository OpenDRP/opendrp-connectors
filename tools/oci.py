"""Check a connector's complete local OCI graph, including superseded layers.

Adapted from OpenDRP/opendrp .github/verify_oci.py for provider images.
"""

import gzip
import hashlib
import json
import re
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

from .materials import PREFIX, digest as file_hash, inputs, notices, require, sha

SOURCES = "6eaf9f13567ad3a642de6f5b38e27f73df335966db18dbe0e4bffbe548e46962"
# Sorted path -> content digest maps. Any change needs a fresh runtime review.
REVIEWED = {
    4: "113434355c106aa14c888d6e46c20c18e9d3742e9d67ab1b7966fa0aa8833a4a",
    6: "55358593fe1bc11518e8d5884833c50ef545aac1a840c6fa29ce0d08d36a73ad",
    7: "864eb76eea4834106fe28139ec4f4fa68628a952722c26c2ac2723d36e53b9ed",
    8: "272134fa9b6e1be116d60ff87cde7a16aacf56385e32228f012954faeba2cb12",
}


def verify_sbom(sbom):
    index, _ = inputs()
    def key(name):
        return re.sub(r"[-_.]+", "-", name.lower())

    approved = {(key(row["name"].split(" / ")[-1]), row["version"])
                for row in index["packages"]}
    approved |= {("python", "3.12.16"), ("opendrp-connector-sdk", "0.12.0"),
                 ("simple launcher", "1.1.0.14")}
    approved |= {(name + suffix, "UNKNOWN") for name in ("cli", "gui")
                 for suffix in ("", "-32", "-64", "-arm64")}
    found = {(key(p["name"]), p.get("versionInfo")) for p in sbom["packages"]
             if p["name"] != "sbom"}
    require(not found - approved, f"Unreviewed SBOM entries: {found - approved}")
    for item in [("python", "3.12.16"), ("opendrp-connector-sdk", "0.12.0")]:
        require(item in found, "SBOM missing runtime")


def check_layers(paths, config, name, kit, out):
    index, _ = inputs()
    require((config["os"], config["architecture"]) == ("linux", "amd64"), "Platform")
    require(config["config"]["User"] == "10001:10001", "Unexpected user")
    require(config["config"]["Cmd"] == ["python", "main.py"], "Unexpected command")
    diff = config["rootfs"]["diff_ids"]
    require(len(paths) == len(diff) == 12, "Unexpected layer count")
    require(diff[:4] == index["baseDiffIDs"], "Unreviewed Python base")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "docs"
        notices(name, kit, out, root)
        docs = {PREFIX + p.relative_to(root).as_posix(): file_hash(p)
                for p in root.rglob("*") if p.is_file()}
    app = {"app/" + n: file_hash(out / "context" / n)
           for n in ("LICENSE", "NOTICE", "connector.yaml", "main.py")}
    status = []
    actual = {}
    for i, path in enumerate(paths):
        with gzip.open(path, "rb") as stream:
            require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
                    == diff[i], f"Layer {i} differs from config")
        items = {}
        with tarfile.open(path, mode="r|gz") as archive:
            for entry in archive:
                key = str(PurePosixPath(entry.name))
                parts = PurePosixPath(key.lower()).parts
                require(not key.startswith("/") and not set(parts) & {
                    "..", ".git", ".env", ".opendrp-addons", "handoff.md",
                    "execplan.md", "pilot.md", "stand.md",
                } and not re.search(r"(^|/)docs/(internal|exec-plans)(/|$)", key.lower()),
                        "Unsafe or private path")
                if entry.isdir():
                    require(i < 9 or entry.mode & 1, f"Inaccessible directory: {key}")
                    continue
                if i < 4 and key not in index["files"]:
                    continue  # Entire base layer verified against the reviewed diff ID.
                require(entry.isfile() and key not in items, f"Unexpected entry: {key}")
                if i >= 9:
                    require(entry.mode & 4, f"Unreadable file: {key}")
                value = hashlib.file_digest(archive.extractfile(entry), "sha256").hexdigest()
                items[key] = value
                if key == "var/lib/dpkg/status":
                    status.append(value)
                if key in index["files"]:
                    actual[key] = value
        if i in REVIEWED:
            fingerprint = sha(json.dumps(items, sort_keys=True, separators=(",", ":")).encode())
            require(fingerprint == REVIEWED[i], f"Unreviewed layer {i}: {fingerprint}")
        elif i == 5:
            require(not items, "Unexpected workdir content")
        elif i == 9:
            require(items == app, "Adapter or NOTICE mismatch")
        elif i == 10:
            require(items == docs, "Incomplete notice or package source layer")
        elif i == 11:
            require(items == {PREFIX + "sources.zip": SOURCES}, "Wrong source layer")
    require(status == index["status"], "Debian layer history changed")
    require(actual == index["files"], "Changed installed files or dependency notices")
    return dict(package=name, sources=SOURCES, archive=docs[PREFIX + "source.zip"],
                notices=docs[PREFIX + "SHA256SUMS"], sdk=file_hash(kit / "SHA256SUMS"))


def verify(layout, digest, revision, output, name, kit, out, *, received=False):
    require(re.fullmatch("[a-f0-9]{40}", revision), "Expected a Git commit")

    def blob(desc):
        key = desc["digest"]
        require(re.fullmatch("sha256:[0-9a-f]{64}", key), "Invalid digest")
        path = layout / "blobs" / "sha256" / key[7:]
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(path.stat().st_size == desc["size"] and actual == key[7:], "Blob mismatch")
        return path

    def document(desc):
        return json.loads(blob(desc).read_bytes())

    roots = json.loads((layout / "index.json").read_bytes())["manifests"]
    if received:
        # regctl can also index individual children of the copied graph.
        top, = [r for r in roots if r["digest"] == digest]
    else:
        top, = roots
    require(top["digest"] == digest, "Build digest differs from OCI index")
    require(top.get("mediaType") == "application/vnd.oci.image.index.v1+json", "Wrong index type")
    index = document(top)
    require(len(index["manifests"]) == 2, "Expected one image and one attestation manifest")
    runtime, = [m for m in index["manifests"] if m["platform"]["os"] == "linux"]
    require(runtime["platform"]["architecture"] == "amd64", "Unexpected architecture")
    ref, = [m for m in index["manifests"] if m != runtime]
    require(ref["annotations"]["vnd.docker.reference.type"] == "attestation-manifest", "Missing attestation")
    require(ref["annotations"]["vnd.docker.reference.digest"] == runtime["digest"],
            "Attestations do not reference this runtime")
    att = document(ref)
    descriptor = ("mediaType", "digest", "size")
    if "subject" in att:
        require(att["subject"] == {k: runtime[k] for k in descriptor},
                "Wrong attestation manifest subject")
    # OCI 1.1 referrers fallback generated by regctl on readback. It may
    # reference only the attestation in this very index, never another image.
    if len(roots) != 1:
        extra, = [entry for entry in roots if entry is not top]
        require(extra["annotations"]["org.opencontainers.image.ref.name"]
                == runtime["digest"].replace(":", "-"), "Unrelated referrer index")
        require(document(extra) == {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{**{k: ref[k] for k in descriptor},
                           "artifactType": att["artifactType"]}],
        }, "Unrelated registry manifest")
    manifest = document(runtime)
    config = document(manifest["config"])
    require(config["config"]["Labels"]["org.opencontainers.image.revision"] == revision,
            "Wrong source revision")
    delivery = check_layers([blob(d) for d in manifest["layers"]], config, name, kit, out)
    blob(att["config"])
    evidence = {}
    for layer in att["layers"]:
        statement = document(layer)
        subject, = statement["subject"]
        require("sha256:" + subject["digest"]["sha256"] == runtime["digest"],
                "Wrong attestation subject")
        kind = statement["predicateType"]
        require(kind == layer["annotations"]["in-toto.io/predicate-type"], "Predicate mismatch")
        predicate = statement["predicate"]
        if kind == "https://spdx.dev/Document":
            require(predicate.get("spdxVersion") and predicate.get("packages"), "Empty SBOM")
            verify_sbom(predicate)
            name = "sbom"
        elif kind in {"https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"}:
            build = predicate.get("buildDefinition", predicate)
            require("buildkit" in build["buildType"] and
                    (build.get("resolvedDependencies") or predicate.get("materials")),
                    "Empty build provenance")
            name = "provenance"
        else:
            raise ValueError("Unexpected predicate")
        require(name not in evidence, "Duplicate predicate")
        evidence[name] = layer
    require(set(evidence) == {"sbom", "provenance"}, "Incomplete evidence")
    output.mkdir(parents=True, exist_ok=True)
    # Retain only digests in the CI report. Full attestations stay in the OCI graph.
    result = dict(**delivery, commit=revision, digest=digest, runtime=runtime["digest"],
                  config=manifest["config"]["digest"], attestations=ref["digest"],
                  **{k: v["digest"] for k, v in evidence.items()})
    (output / "verified.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    return result


if __name__ == "__main__":
    import os
    import sys

    folder, package, commit = sys.argv[1:]
    root = Path(folder)
    target = json.loads((root / "meta.json").read_bytes())["containerimage.digest"]
    print(json.dumps(verify(root / "layout", target, commit, root / "evidence",
                            package, Path(os.environ["SDK_KIT"]), root)))
