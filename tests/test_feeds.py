import hashlib
import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest
from opendrp_connector import contract
from opendrp_connector.contract import (
    Permissions,
    PreflightError,
    fingerprint,
    preflight,
)

from tools.package import ROOT, read


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["urlhaus", "openphish", "ransomware-live"])
async def test_separate_snapshot(name, tmp_path, monkeypatch):
    folder = ROOT / "packages" / name
    spec = importlib.util.spec_from_file_location("feed", folder / "main.py")
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    raw = (
        json.dumps([{"victim": "Example Corp", "group": "test"}])
        if name == "ransomware-live"
        else "https://example.org/path"
    )
    hits = worker.match(
        raw, {"domains": ["example.org"], "brand_names": ["Example Corp"]}
    )
    assert len(hits) == 1 and hits[0]["feed"] == name.replace("-", "_")
    manifest = read(folder / "connector.yaml")
    record = {
        **manifest["functions"][0],
        **{k: manifest[k] for k in ("package", "schema", "protocol", "sdk", "version")},
        "image_digest": "sha256:" + "1" * 64,
    }
    fp = fingerprint(record)
    args = {"platform": "0.12.0", "approved_digest": fp, "today": date(2026, 12, 18)}
    with pytest.raises(PreflightError):
        preflight(record, permissions=Permissions(consent=fp), **args)
    preflight(record, permissions=Permissions(consent=fp, entitlement=fp), **args)

    class ReviewDate(date):
        @classmethod
        def today(cls):
            return cls(2026, 12, 18)

    monkeypatch.setattr(contract, "date", ReviewDate)
    monkeypatch.setattr(
        worker,
        "Path",
        lambda path: (
            tmp_path / Path(path).name
            if str(path).startswith("/run/opendrp/")
            else Path(path)
        ),
    )
    approval = {
        "platform": "0.12.0",
        "approved_digest": fp,
        "consent": fp,
        "entitlement": fp,
        "image_digest": record["image_digest"],
        "snapshot_sha256": hashlib.sha256(raw.encode()).hexdigest(),
    }
    (tmp_path / "approval.json").write_text(json.dumps(approval))
    snapshot = tmp_path / "snapshot"
    snapshot.write_bytes(raw.encode())
    work = {"params": {"domains": ["example.org"], "brand_names": ["Example Corp"]}}
    rows, summary = await worker.Feed.run_scan(None, work)
    assert rows == hits and summary == {"status": "success", "findings": 1}
    snapshot.write_bytes(raw.encode() + b" ")
    rows, summary = await worker.Feed.run_scan(None, work)
    assert not rows and summary["status"] == "error"
