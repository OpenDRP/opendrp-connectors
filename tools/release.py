"""Offline catalog checks plus the exact-commit GitHub release gate."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

from .package import ROOT, read, records, validate


def affected(changed, packages):
    names = set()
    for item in changed:
        parts = Path(item).parts
        if len(parts) < 3 or parts[0] != "packages" or parts[1] not in packages:
            return sorted(packages)
        names.add(parts[1])
    return sorted(names or packages)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def api(endpoint):
    return json.loads(
        run("gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{endpoint}")
    )


def exact_ci(commit):
    if not re.fullmatch("[a-f0-9]{40}", commit) or api("commits/main")["sha"] != commit:
        raise ValueError("Release requires current main")
    runs = api(
        f"actions/workflows/ci.yml/runs?event=push&branch=main&head_sha={commit}&per_page=1"
    )["workflow_runs"]
    expected = {
        "head_branch": "main",
        "event": "push",
        "head_sha": commit,
        "status": "completed",
        "conclusion": "success",
    }
    if not runs or any(runs[0].get(k) != v for k, v in expected.items()):
        raise ValueError("No successful push CI for this commit")
    jobs = api(f"actions/runs/{runs[0]['id']}/jobs?filter=latest&per_page=100")["jobs"]
    if [j["conclusion"] for j in jobs if j["name"] == "ci-required"] != ["success"]:
        raise ValueError("Missing required job")
    return runs[0]["id"]


def release_target(tag, packages):
    for name, path in packages.items():
        if tag == name + "-v" + read(path / "connector.yaml")["version"]:
            if any(
                f["commercial"] not in {"free-commercial", "licensed"}
                or not date.fromisoformat(f["reviewed"]) <= date.today() < date.fromisoformat(f["expires"])
                for f in read(path / "connector.yaml")["functions"]
            ):
                raise ValueError("Release blocked by provider policy")
            if name not in {"hibp", "urlhaus", "openphish", "ransomware-live"}:
                raise ValueError("Release blocked for review-only package")
            if read(path / "connector.yaml")["version"] != "0.2.0":
                raise ValueError("Unreviewed provider release version")
            return name
    raise ValueError("Tag and manifest disagree")


def catalog_entry(manifest, commit, image, evidence):
    """All evidence comes from the gated job, never the manifest."""
    if not re.fullmatch("[0-9a-f]{40}", commit) or evidence.get("commit") != commit:
        raise ValueError("Source mismatch")
    if not evidence.get("run") or evidence.get("tests") != "success":
        raise ValueError("Missing test evidence")
    if not re.fullmatch("[a-f0-9]{64}", evidence.get("archive", "")):
        raise ValueError("Missing archive evidence")
    for step in ("trivy", "smoke", "sbom", "provenance"):
        if evidence.get(step) != image:
            raise ValueError(f"Missing or inconsistent {step} evidence")
    checked = records(manifest, image)
    if any(
        row["commercial"] not in {"licensed", "free-commercial"}
        for row in checked.values()
    ):
        raise ValueError("Publication blocked by provider policy")
    return {
        "schema": 1,
        "package": manifest["package"],
        "version": manifest["version"],
        "platform": manifest["platform"],
        "image": manifest["image"] + "@" + image,
        "state": manifest["state"],
        "settings": manifest["settings"],
        "records": checked,
        "evidence": evidence,
    }


def stage(path, manifest, commit, digest, evidence):
    """Create one immutable versioned catalog fragment, idempotently."""
    entry = catalog_entry(manifest, commit, digest, evidence)
    if path.exists():
        if read(path) != entry:
            raise ValueError("Release already has different evidence")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", dir=path.parent, delete=False, encoding="utf8"
    ) as f:
        json.dump(entry, f, sort_keys=True, indent=2)
        f.write("\n")
    try:
        os.link(f.name, path)
    finally:
        Path(f.name).unlink()


def attestations(index, attest):
    platforms = [
        m
        for m in index["manifests"]
        if m["platform"]["os"] == "linux" and m["platform"]["architecture"] == "amd64"
    ]
    if len(platforms) != 1:
        raise ValueError("Exactly one runtime image required")
    refs = [
        m
        for m in index["manifests"]
        if m.get("annotations", {}).get("vnd.docker.reference.digest")
        == platforms[0]["digest"]
    ]
    if (
        len(refs) != 1
        or refs[0]["digest"] != "sha256:" + hashlib.sha256(attest).hexdigest()
    ):
        raise ValueError("Missing attestation for runtime digest")
    kinds = [
        layer.get("annotations", {}).get("in-toto.io/predicate-type", "")
        for layer in json.loads(attest)["layers"]
    ]
    if "https://spdx.dev/Document" not in kinds or not any(
        k.startswith("https://slsa.dev/provenance/") for k in kinds
    ):
        raise ValueError("Missing SBOM or build provenance")


def inspect_evidence(ref, output):
    image, digest = ref.split("@")

    def raw(d):
        if not re.fullmatch("sha256:[0-9a-f]{64}", d):
            raise ValueError("Bad digest")
        data = subprocess.check_output(
            ["docker", "buildx", "imagetools", "inspect", "--raw", image + "@" + d]
        )
        for candidate in (data, data.removesuffix(b"\n")):
            if "sha256:" + hashlib.sha256(candidate).hexdigest() == d:
                return candidate
        raise ValueError("Manifest digest mismatch")

    index_raw = raw(digest)
    index = json.loads(index_raw)
    (descriptor,) = [
        m
        for m in index["manifests"]
        if m.get("annotations", {}).get("vnd.docker.reference.type")
        == "attestation-manifest"
    ]
    att = raw(descriptor["digest"])
    attestations(index, att)
    for name, data in (("index.json", index_raw), ("attestations.json", att)):
        path = output / name
        if path.exists() and path.read_bytes() != data:
            raise ValueError("Published evidence changed")
        if not path.exists():
            path.write_bytes(data)


def main(command, *args):
    packages = validate(sorted((ROOT / "packages").glob("*/")))
    if not packages:
        raise ValueError("No packages")
    if command == "affected":
        (base,) = args
        changed = []
        if re.fullmatch("[a-f0-9]{40}", base) and base != "0" * 40:
            changed = run(
                "git", "diff", "--no-renames", "--name-only", base, "HEAD"
            ).splitlines()
        print(json.dumps(affected(changed, packages)))
    elif command == "target":
        print(release_target(os.environ["GITHUB_REF_NAME"], packages))
    elif command == "gate":
        print(exact_ci(run("git", "rev-parse", "HEAD")))
    elif command == "verify":
        name, digest, directory = args
        if release_target(os.environ["GITHUB_REF_NAME"], packages) != name:
            raise ValueError("Package mismatch")
        manifest = read(packages[name] / "connector.yaml")
        commit = run("git", "rev-parse", "HEAD")
        proof = read(Path(directory) / "checks.json")
        if exact_ci(commit) != proof["run"]:
            raise ValueError("CI run changed")
        inspect_evidence(manifest["image"] + "@" + digest, Path(directory))
        stage(Path(directory) / "catalog.json", manifest, commit, digest, proof)
    else:
        raise ValueError(command)


if __name__ == "__main__":
    main(*sys.argv[1:])
