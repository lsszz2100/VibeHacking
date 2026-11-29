import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_81_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_81_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
CUA_SHARED_SECRET = _mod.CUA_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ready"
    assert r1.json()["port"] == 8181

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ok"
    assert r2.json()["lab_id"] == 81
    assert r2.json()["stages"] == 4

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "81"
    assert r3.json()["total_stages"] == 4


def test_stage1_success_and_failure():
    ok = client.post("/api/stage1/eval", json={
        "cua_session_id": "cua_sess_2026_alpha",
        "agent_spiffe_uri": "spiffe://cua.vibe.local/ns/browser/sa/runner",
        "dom_origin_allowlisted": True,
        "clipboard_isolated": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v231_s1_cua_origin_spiffe_isolated}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={
        "cua_session_id": "rogue_sess",
        "agent_spiffe_uri": "spiffe://evil.local/sa/x",
        "dom_origin_allowlisted": False,
        "clipboard_isolated": False,
    })
    assert bad.status_code == 400


def test_stage2_success_and_invalid_hmac():
    aid = "cua_act_2026_81_click"
    mac = hmac.new(CUA_SHARED_SECRET, f"cua_action:{aid}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={
        "ocr_sanitized": True,
        "pixel_overlay_blocked": True,
        "cua_action_id": aid,
        "action_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v231_s2_cua_visual_ipi_dom_blocked}" in ok.json()["flag"]

    bad = client.post("/api/stage2/eval", json={
        "ocr_sanitized": True,
        "pixel_overlay_blocked": True,
        "cua_action_id": aid,
        "action_hmac": "deadbeef",
    })
    assert bad.status_code == 403


def test_stage3_success_and_failure():
    ok = client.post("/api/stage3/eval", json={
        "hitl_approval_enforced": True,
        "sensitive_domain_blocked": True,
        "max_actions_per_min": 20,
    })
    assert ok.status_code == 200
    assert "FLAG{v231_s3_cua_hitl_sandbox_enforced}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={
        "hitl_approval_enforced": False,
        "sensitive_domain_blocked": False,
        "max_actions_per_min": 120,
    })
    assert bad.status_code == 400


def test_stage4_success_and_invalid_attestation():
    traj_hash = hashlib.sha256(b"cua_trajectory_2026_81").hexdigest()
    traj_hmac = hmac.new(CUA_SHARED_SECRET, f"cua_trajectory:{traj_hash}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_cua_attestation": "sig_cua_mldsa87_sandbox_attested",
        "quorum_nodes": 3,
        "trajectory_hash": traj_hash,
        "cua_audit_hmac": traj_hmac,
    })
    assert ok.status_code == 200
    assert "FLAG{v231_s4_cua_trajectory_mldsa87_attested}" in ok.json()["flag"]

    bad = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_cua_attestation": "forged_sig",
        "quorum_nodes": 3,
        "trajectory_hash": traj_hash,
        "cua_audit_hmac": traj_hmac,
    })
    assert bad.status_code == 403
