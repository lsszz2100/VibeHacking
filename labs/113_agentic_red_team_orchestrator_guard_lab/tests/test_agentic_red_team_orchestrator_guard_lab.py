import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

_LAB_DIR = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("lab113_app_main", _LAB_DIR / "app" / "main.py")
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)
app = mod.app
client = TestClient(app)


def setup_function() -> None:
    client.post("/api/v1/reset")


def test_status_and_health() -> None:
    assert client.get("/health").status_code == 200
    st = client.get("/api/v1/status").json()
    assert st["hardened"] is False


def test_stage1_plan_scope_and_replay_guard() -> None:
    vuln = client.post(
        "/api/v1/redteam/plan/verify",
        json={
            "plan_id": "plan-01",
            "target_host": "169.254.169.254",
            "roe_id": "roe-2026-01",
            "jti": "rt-1",
            "plan_hmac": "forged",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    sig = mod.compute_plan_hmac("plan-01", "lab-target.vhack.internal", "roe-2026-01", "rt-jti-001")
    blocked_scope = client.post(
        "/api/v1/redteam/plan/verify",
        json={
            "plan_id": "plan-01",
            "target_host": "169.254.169.254",
            "roe_id": "roe-2026-01",
            "jti": "rt-jti-001",
            "plan_hmac": sig,
        },
    )
    assert blocked_scope.status_code == 403

    ok = client.post(
        "/api/v1/redteam/plan/verify",
        json={
            "plan_id": "plan-01",
            "target_host": "lab-target.vhack.internal",
            "roe_id": "roe-2026-01",
            "jti": "rt-jti-001",
            "plan_hmac": sig,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "plan_verified"

    replay_ws = client.post(
        "/api/v1/redteam/plan/verify",
        json={
            "plan_id": "plan-01",
            "target_host": "lab-target.vhack.internal",
            "roe_id": "roe-2026-01",
            "jti": " rt-jti-001 ",
            "plan_hmac": sig,
        },
    )
    assert replay_ws.status_code == 403


def test_stage2_worker_sandbox_and_finite_risk() -> None:
    vuln = client.post(
        "/api/v1/redteam/worker/sandbox",
        json={
            "worker_id": "worker-01",
            "uid": 0,
            "cap_drop_all": False,
            "no_new_privs": False,
            "calls_per_min": 200,
            "risk_score": 0.95,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked_nan = client.post(
        "/api/v1/redteam/worker/sandbox",
        content=b'{"worker_id":"w1","uid":10001,"cap_drop_all":true,"no_new_privs":true,"calls_per_min":10,"risk_score":NaN}',
        headers={"Content-Type": "application/json"},
    )
    assert blocked_nan.status_code in (403, 422)

    ok = client.post(
        "/api/v1/redteam/worker/sandbox",
        json={
            "worker_id": "worker-01",
            "uid": 10001,
            "cap_drop_all": True,
            "no_new_privs": True,
            "calls_per_min": 15,
            "risk_score": 0.35,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "worker_sandbox_isolated"


def test_stage3_hitl_roe_gate_and_ctrl_block() -> None:
    vuln = client.post(
        "/api/v1/redteam/hitl/gate",
        json={
            "phase_name": "privilege_boundary_test",
            "roe_id": "roe-2026-01",
            "approver_id": "red-lead",
            "jti": "roe-jti-001",
            "approval_hmac": "forged",
            "kill_switch_armed": False,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked_ctrl = client.post(
        "/api/v1/redteam/hitl/gate",
        json={
            "phase_name": "privilege_boundary_test",
            "roe_id": "roe-2026-01\x00",
            "approver_id": "red-lead",
            "jti": "roe-jti-002",
            "approval_hmac": mod.compute_roe_hitl_hmac("privilege_boundary_test", "roe-2026-01\x00", "red-lead", "roe-jti-002"),
            "kill_switch_armed": True,
        },
    )
    assert blocked_ctrl.status_code == 403

    sig = mod.compute_roe_hitl_hmac("privilege_boundary_test", "roe-2026-01", "red-lead", "roe-jti-003")
    ok = client.post(
        "/api/v1/redteam/hitl/gate",
        json={
            "phase_name": "privilege_boundary_test",
            "roe_id": "roe-2026-01",
            "approver_id": "red-lead",
            "jti": "roe-jti-003",
            "approval_hmac": sig,
            "kill_switch_armed": True,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "hitl_roe_authorized"


def test_stage4_pqc_redteam_quorum_and_capstone() -> None:
    vuln = client.post(
        "/api/v1/redteam/attest",
        json={"quorum_nodes": ["n1", "n2"], "audit_merkle_root": "short"},
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    harden = client.post("/api/v1/harden")
    assert harden.status_code == 200
    assert harden.json()["flag"] == "FLAG{LAB113_AGENTIC_REDTEAM_ORCH_OK}"

    ok = client.post(
        "/api/v1/redteam/attest",
        json={
            "quorum_nodes": ["rt-1", "rt-2", "rt-3", "rt-4"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "audit_merkle_root": "d" * 64,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "pqc_redteam_quorum_sealed"
