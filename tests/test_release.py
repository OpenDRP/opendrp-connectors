import pytest

from tools import release as r
from tools.package import ROOT, read, validate

SHA = "f" * 40
DIGEST = "sha256:" + "1" * 64


def proof():
    return {
        "commit": SHA,
        "run": 1,
        "tests": "success",
        "smoke": DIGEST,
        "trivy": DIGEST,
        "sbom": DIGEST,
        "provenance": DIGEST,
        "archive": "3" * 64,
    }


def test_select():
    packages = {"hibp", "another"}
    assert r.affected(["packages/hibp/main.py"], packages) == ["hibp"]
    for path in [
        "sdk.lock",
        "tools/package.py",
        "template/main.py",
        "packages/removed/main.py",
    ]:
        assert r.affected([path], packages) == ["another", "hibp"]


def test_tag():
    packages = validate([ROOT / "packages/hibp"])
    assert r.release_target("hibp-v0.1.1", packages) == "hibp"
    with pytest.raises(ValueError):
        r.release_target("hibp-v0.1.0", packages)


@pytest.mark.parametrize(
    "change",
    [
        {"tests": "failure"},
        {"commit": "a" * 40},
        {"run": None},
        {"sbom": None},
        {"trivy": "failure"},
        {"provenance": None},
        {"smoke": "sha256:" + "2" * 64},
    ],
)
def test_failure_preserves_catalog(tmp_path, change):
    m = read(ROOT / "packages/hibp/connector.yaml")
    path = tmp_path / "catalog.json"
    path.write_text("previous")
    with pytest.raises(ValueError, match="Source|evidence"):
        r.stage(path, m, SHA, DIGEST, proof() | change)
    assert path.read_text() == "previous"


def test_incompatible_and_retry(tmp_path):
    m = read(ROOT / "packages/hibp/connector.yaml")
    path = tmp_path / "catalog.json"
    with pytest.raises(ValueError):
        r.stage(path, m | {"sdk": "0.10.0"}, SHA, DIGEST, proof())
    assert not path.exists()
    r.stage(path, m, SHA, DIGEST, proof())
    r.stage(path, m, SHA, DIGEST, proof())
    with pytest.raises(ValueError, match="different"):
        r.stage(path, m, SHA, DIGEST, proof() | {"run": 2})
    assert read(path)["evidence"]["run"] == 1


@pytest.mark.parametrize("state", ["success", "failure", "skipped", "moved", "missing"])
def test_ci_requires_successful_push_and_required_job(monkeypatch, state):
    def api(path):
        if path == "commits/main":
            return {"sha": SHA}
        if "runs?" in path:
            return {
                "workflow_runs": [
                    {
                        "id": 1,
                        "event": "push",
                        "head_branch": "main",
                        "head_sha": SHA if state != "moved" else "e" * 40,
                        "status": "completed",
                        "conclusion": "success",
                    }
                ]
            }
        return {
            "jobs": []
            if state == "missing"
            else [{"name": "ci-required", "conclusion": state}]
        }

    monkeypatch.setattr(r, "api", api)
    if state == "success":
        assert r.exact_ci(SHA) == 1
    else:
        with pytest.raises(ValueError):
            r.exact_ci(SHA)


@pytest.mark.parametrize("slug", ["shodan", "netlas"])
def test_review_only_package_cannot_publish(slug):
    packages = validate(sorted((ROOT / "packages").glob("*/")))
    with pytest.raises(ValueError, match="blocked"):
        r.release_target(slug + "-v0.1.0", packages)
    with pytest.raises(ValueError, match="blocked"):
        r.catalog_entry(read(packages[slug] / "connector.yaml"), SHA, DIGEST, proof())


def test_independent_selection():
    packages = validate(sorted((ROOT / "packages").glob("*/")))
    assert {"shodan", "netlas", "hibp"} <= packages.keys()
    assert r.affected(["packages/shodan/main.py"], packages) == ["shodan"]
    assert "virustotal" not in packages
