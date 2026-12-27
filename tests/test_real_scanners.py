"""Runs the real scanners against the test site. Slow, so it needs S4NT3T_REAL=1."""

import os
from pathlib import Path

import pytest

from s4nt3t import tools
from s4nt3t.pipeline import Scan

pytestmark = pytest.mark.skipif(not os.environ.get("S4NT3T_REAL"), reason="set S4NT3T_REAL=1")


def test_every_request_goes_through_the_gateway(db, target, make_program, monkeypatch, data_home):
    real = Path(os.environ["S4NT3T_REAL_BIN"])
    (data_home / "bin").symlink_to(real)
    assert all(row["ok"] for row in tools.doctor())
    program, _ = make_program(
        [f"127.0.0.1:{target.port}"], ["/files"], headers=["X-Through-Gateway: yes"]
    )
    scan_id = db.create_scan(program["id"])
    assert Scan(db, scan_id).run() == "finished", db.scan(scan_id)["error"]
    assert len(target.seen) > 500
    for method, path, headers in target.seen:
        assert headers.get("X-Through-Gateway") == "yes", (method, path)
        assert method in ("GET", "HEAD", "OPTIONS")
        assert not path.startswith("/files")
    # OSError replies aside, the gateway's log and the target agree.
    assert db.request_counts(scan_id)["sent"] >= len(target.seen)
    assert "exposed-git" in {f["kind"] for f in db.findings(status="confirmed")}
