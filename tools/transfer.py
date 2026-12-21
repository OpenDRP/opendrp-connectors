"""Copy one checked graph by digest and check the registry's copy."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from .materials import require
from .oci import verify
from .package import ROOT, read, validate
from .release import api, exact_ci, release_target, run


def authorize(name, revision):
    tag = os.environ["GITHUB_REF_NAME"]
    require(os.environ["GITHUB_EVENT_NAME"] == "push"
            and os.environ["GITHUB_REF"] == "refs/tags/" + tag,
            "Expected a tag push")
    packages = validate(sorted((ROOT / "packages").glob("*/")))
    require(release_target(tag, packages) == name, "Wrong release target")
    require(api(f"commits/{tag}")["sha"] == revision, "Tag moved")
    return exact_ci(revision)


def copy(source, dest):
    subprocess.run(["regctl", "image", "copy", "--force-recursive", source, dest],
                   check=True)


def read_back(repository, digest, revision, name, kit, out):
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", digest), "Invalid digest")
    with tempfile.TemporaryDirectory() as tmp:
        layout = Path(tmp) / "layout"
        copy(repository + "@" + digest, f"ocidir://{layout}:check")
        return verify(layout, digest, revision, Path(tmp) / "proof", name, kit, out, received=True)


def transfer(out, name, kit, revision, ci):
    evidence = read(out / "evidence/verified.json")
    digest = read(out / "meta.json")["containerimage.digest"]
    layout = out / "layout"
    with tempfile.TemporaryDirectory() as tmp:
        checked = verify(layout, digest, revision, Path(tmp), name, kit, out)
    require(checked == evidence, "Local delivery changed")
    repository = read(ROOT / "packages" / name / "connector.yaml")["image"]
    candidate = f"candidate-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"
    require(re.fullmatch(r"candidate-[0-9]+-[0-9]+", candidate), "Bad candidate")
    require(authorize(name, revision) == ci, "CI changed")
    dest = repository + ":" + candidate
    copy(f"ocidir://{layout}@{digest}", dest)
    require(run("regctl", "image", "digest", dest) == digest, "Registry digest mismatch")
    require(read_back(repository, digest, revision, name, kit, out) == checked,
            "Published content changed")
    return digest


if __name__ == "__main__":
    folder, package, ci_run = sys.argv[1:]
    result = transfer(Path(folder), package, Path(os.environ["SDK_KIT"]),
                      run("git", "rev-parse", "HEAD"), int(ci_run))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as output:
        print("digest=" + result, file=output)
