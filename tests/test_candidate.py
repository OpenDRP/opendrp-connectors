import hashlib
import io
import json
import tarfile

import pytest

from tools.candidate import export


def test_verified_runtime_only(tmp_path):
    proof = tmp_path / "evidence"
    proof.mkdir()
    content = tmp_path / "layout/blobs/sha256"
    content.mkdir(parents=True)

    def put(data):
        key = hashlib.sha256(data).hexdigest()
        (content / key).write_bytes(data)
        return {"size": len(data), "digest": "sha256:" + key}

    config, layer = put(b"config"), put(b"runtime")
    raw = json.dumps({"config": config, "layers": [layer]}).encode()
    (proof / "runtime.json").write_bytes(raw)
    (proof / "verified.json").write_text(json.dumps({
        "runtime": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "config": config["digest"],
    }))
    stream = io.BytesIO()
    export(tmp_path, stream, "local/fixture:ci")
    stream.seek(0)
    with tarfile.open(fileobj=stream) as archive:
        assert len(archive.getnames()) == 3
        record, = json.load(archive.extractfile("manifest.json"))
        assert record["RepoTags"] == ["local/fixture:ci"]
        assert archive.extractfile(record["Config"]).read() == b"config"
        assert archive.extractfile(record["Layers"][0]).read() == b"runtime"
    (content / layer["digest"][7:]).write_bytes(b"altered")
    with pytest.raises(ValueError, match="Layer mismatch"):
        export(tmp_path, io.BytesIO(), "local/fixture:ci")
    (proof / "runtime.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="Runtime mismatch"):
        export(tmp_path, io.BytesIO(), "local/fixture:ci")
