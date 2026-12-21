"""Local failure injection. No credentials, uploads or provider requests."""

import json
import os
import shutil
from pathlib import Path

import pytest

from tools import materials, publish, release, transfer
from tools.package import ROOT, prepare, read
from tools.proof import checksum


SHA = "a" * 40
DIGEST = "sha256:" + "3" * 64


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    kit = tmp_path / "kit"
    shutil.copytree(os.environ["SDK_KIT"], kit)
    out = tmp_path / "out"
    prepare(ROOT / "packages/hibp", kit, out)
    (out / "evidence").mkdir()
    (out / "evidence/verified.json").write_text(json.dumps({"digest": DIGEST}))
    (out / "meta.json").write_text(json.dumps({"containerimage.digest": DIGEST}))
    calls = []
    monkeypatch.setattr(transfer, "copy", lambda *args: calls.append(args))
    monkeypatch.setenv("GITHUB_RUN_ID", "27")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REF_NAME", "hibp-v0.2.0")
    monkeypatch.setenv("GITHUB_REF", "refs/tags/hibp-v0.2.0")
    return out, kit, calls


@pytest.mark.parametrize("case", ["NOTICE", "sdk", "archive", "digest", "sources"])
def test_invalid_delivery_never_copied(candidate, case, monkeypatch):
    out, kit, calls = candidate
    if case == "NOTICE":
        (out / "context/NOTICE").unlink()
    elif case == "sdk":
        (kit / "SHA256SUMS").write_text("bad")
    elif case == "archive":
        with (out / "source.zip").open("ab") as stream:
            stream.write(b"changed")
    elif case == "digest":
        (out / "layout").mkdir()
        (out / "layout/index.json").write_text(
            json.dumps({"manifests": [{"digest": "sha256:" + "4" * 64}]})
        )
    else:
        monkeypatch.setattr(materials, "REVIEW", "0" * 64)

    if case != "digest":
        def checked(*args):
            materials.inputs()
            materials.reviewed_package("hibp", kit, out)
            pytest.fail("Accepted a broken package")
        monkeypatch.setattr(transfer, "verify", checked)
    with pytest.raises(ValueError):
        transfer.transfer(out, "hibp", kit, SHA, 11)
    assert not calls


@pytest.mark.parametrize("case", ["tag", "pull_request", "ci", "moved", "receipt"])
def test_authority_before_copy(candidate, monkeypatch, case):
    out, kit, calls = candidate
    result = {"digest": DIGEST} if case != "receipt" else {}
    monkeypatch.setattr(transfer, "verify", lambda *args: result)
    monkeypatch.setattr(transfer, "api", lambda _: {"sha": "b" * 40 if case == "moved" else SHA})
    monkeypatch.setattr(transfer, "exact_ci", lambda _: 12 if case == "ci" else 11)
    if case == "tag":
        monkeypatch.setenv("GITHUB_REF_NAME", "hibp-v0.1.1")
        monkeypatch.setenv("GITHUB_REF", "refs/tags/hibp-v0.1.1")
    if case == "pull_request":
        monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    with pytest.raises(ValueError):
        transfer.transfer(out, "hibp", kit, SHA, 11)
    assert not calls


def test_proof_cannot_promote_unchecked_graph(candidate, monkeypatch):
    out, kit, calls = candidate
    proof = out / "proof"
    proof.mkdir()
    shutil.copyfile(out / "source.zip", proof / "source.zip")
    evidence = dict(commit=SHA, run=11, tests="success", archive=checksum(proof / "source.zip"),
                    trivy=DIGEST, sbom=DIGEST, smoke=DIGEST, provenance=DIGEST)
    (proof / "checks.json").write_text(json.dumps(evidence))
    release.stage(proof / "catalog.json", read(out / "context/connector.yaml"), SHA, DIGEST, evidence)
    for name in ("index", "attestations"):
        (proof / (name + ".json")).write_text("{}")

    def invoke(*args):
        if args == ("git", "rev-parse", "HEAD"):
            return SHA
        calls.append(args)
        pytest.fail("Unexpected publish operation")

    def rejected(*args):
        raise ValueError("Unverified graph")

    monkeypatch.setattr(publish, "authorize", lambda *a: 11)
    monkeypatch.setattr(publish, "run", invoke)
    monkeypatch.setattr(publish, "read_back", rejected)
    with pytest.raises(ValueError, match="Unverified graph"):
        publish.publish("hibp", DIGEST, proof)
    with pytest.raises(ValueError, match="evidence"):
        publish.publish("hibp", "sha256:" + "5" * 64, proof)
    assert not calls


def test_candidate_order_and_read_only_ci():
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    for forbidden in ("packages: write", "contents: write", "tools.transfer", "tools.publish"):
        assert forbidden not in ci
    assert "needs: [select, package]" in ci
    assert 'test "$SELECT" = success && test "$PACKAGE" = success' in ci
    script = (ROOT / "tools/candidate.sh").read_text()
    assert "type=oci," in script
    assert "--push" not in script and "type=registry" not in script
    workflow = (ROOT / ".github/workflows/release.yml").read_text()
    assert "push: true" not in workflow and "docker push" not in workflow
    assert workflow.index("tools/candidate.sh") < workflow.index(
        "tools.transfer"
    ) < workflow.index("Scan exact candidate") < workflow.index("tools.publish")
