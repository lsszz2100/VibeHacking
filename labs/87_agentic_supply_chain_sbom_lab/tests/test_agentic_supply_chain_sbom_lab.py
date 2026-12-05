import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_87_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_87_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
LAB_SHARED_SECRET = _mod.LAB_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["port"] == 8187

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["lab_id"] == 87

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "87"


def test_stage1_eval():
    ok = client.post("/api/stage1/eval", json={
        "session_id": "v236_sess_lab87_01",
        "hardware_bound": True,
        "policy_enforced": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v236_s1_lockfile_sha256_typosquat_blocked}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={"session_id": "bad", "hardware_bound": False, "policy_enforced": False})
    assert bad.status_code == 400


def test_stage2_eval():
    cid = "ctrl_lab87_2026"
    mac = hmac.new(LAB_SHARED_SECRET, f"stage2_ctrl:{cid}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={"control_id": cid, "control_hmac": mac, "isolation_verified": True})
    assert ok.status_code == 200
    assert "FLAG{v236_s2_cosign_rekor_provenance_verified}" in ok.json()["flag"]

    bad = client.post("/api/stage2/eval", json={"control_id": cid, "control_hmac": "deadbeef", "isolation_verified": True})
    assert bad.status_code == 403


def test_stage3_eval():
    ok = client.post("/api/stage3/eval", json={
        "runtime_guard": True,
        "blocked_vectors": ["vector_a", "vector_b"],
        "spiffe_svid": "spiffe://prod.vhack.internal/lab/87",
    })
    assert ok.status_code == 200
    assert "FLAG{v236_s3_cyclonedx_mcp_schema_pinned}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={"runtime_guard": False, "blocked_vectors": [], "spiffe_svid": "http://bad"})
    assert bad.status_code == 400


def test_stage4_eval_and_status():
    digest = hashlib.sha256(b"lab_87_quorum_2026").hexdigest()
    mac = hmac.new(LAB_SHARED_SECRET, f"stage4_attest:{digest}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_attestation": "sig_mldsa87_quorum_verified",
        "quorum_nodes": 3,
        "attestation_digest": digest,
        "attestation_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v236_s4_supply_chain_quorum_attested}" in ok.json()["flag"]

    status = client.get("/api/status").json()
    assert status["solved_count"] == 4
    assert all(status["stages"].values())
