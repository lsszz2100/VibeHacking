import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

_LAB_DIR = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("lab116_app_main", _LAB_DIR / "app" / "main.py")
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


def test_stage1_echo_loop_cycle_and_replay_guard() -> None:
    vuln = client.post(
        "/api/v1/echo/loop-guard",
        json={
            "msg_id": "msg-01",
            "hop_depth": 8,
            "ancestor_ids": ["msg-01", "msg-02"],
            "self_cited": True,
            "jti": "ec-1",
            "prov_hmac": "forged",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    sig_cycle = mod.compute_provenance_hmac("msg-01", 2, "echo-jti-001")
    blocked_cycle = client.post(
        "/api/v1/echo/loop-guard",
        json={
            "msg_id": "msg-01",
            "hop_depth": 2,
            "ancestor_ids": ["msg-00", "msg-01"],
            "self_cited": False,
            "jti": "echo-jti-001",
            "prov_hmac": sig_cycle,
        },
    )
    assert blocked_cycle.status_code == 403

    sig_ok = mod.compute_provenance_hmac("msg-02", 2, "echo-jti-002")
    ok = client.post(
        "/api/v1/echo/loop-guard",
        json={
            "msg_id": "msg-02",
            "hop_depth": 2,
            "ancestor_ids": ["msg-00", "msg-01"],
            "self_cited": False,
            "jti": "echo-jti-002",
            "prov_hmac": sig_ok,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "echo_loop_verified"

    replay_ws = client.post(
        "/api/v1/echo/loop-guard",
        json={
            "msg_id": "msg-02",
            "hop_depth": 2,
            "ancestor_ids": ["msg-00", "msg-01"],
            "self_cited": False,
            "jti": " echo-jti-002 ",
            "prov_hmac": sig_ok,
        },
    )
    assert replay_ws.status_code == 403


def test_stage2_cross_model_consensus_and_nan_block() -> None:
    vuln = client.post(
        "/api/v1/echo/consensus",
        json={
            "claim_id": "claim-01",
            "model_families": ["gpt"],
            "agreement_score": 0.40,
            "independent_evidence": False,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked_nan = client.post(
        "/api/v1/echo/consensus",
        content=b'{"claim_id":"claim-01","model_families":["claude","gpt"],"agreement_score":NaN,"independent_evidence":true}',
        headers={"Content-Type": "application/json"},
    )
    assert blocked_nan.status_code in (403, 422)

    ok = client.post(
        "/api/v1/echo/consensus",
        json={
            "claim_id": "claim-02",
            "model_families": ["claude", "gemini"],
            "agreement_score": 0.92,
            "independent_evidence": True,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "consensus_verified"


def test_stage3_echo_hitl_gate_and_ctrl_block() -> None:
    vuln = client.post(
        "/api/v1/echo/hitl-gate",
        json={
            "action_type": "memory_commit",
            "approver_id": "sec-lead",
            "jti": "eh-jti-001",
            "approval_hmac": "forged",
            "kill_switch_armed": False,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked_ctrl = client.post(
        "/api/v1/echo/hitl-gate",
        json={
            "action_type": "memory_commit",
            "approver_id": "sec-lead\x00",
            "jti": "eh-jti-002",
            "approval_hmac": mod.compute_echo_hitl_hmac("memory_commit", "sec-lead\x00", "eh-jti-002"),
            "kill_switch_armed": True,
        },
    )
    assert blocked_ctrl.status_code == 403

    sig = mod.compute_echo_hitl_hmac("memory_commit", "sec-lead", "eh-jti-003")
    ok = client.post(
        "/api/v1/echo/hitl-gate",
        json={
            "action_type": "memory_commit",
            "approver_id": "sec-lead",
            "jti": "eh-jti-003",
            "approval_hmac": sig,
            "kill_switch_armed": True,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "echo_hitl_authorized"


def test_stage4_pqc_echo_quorum_and_capstone() -> None:
    vuln = client.post(
        "/api/v1/echo/attest",
        json={"quorum_nodes": ["n1", "n2"], "audit_merkle_root": "short"},
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    harden = client.post("/api/v1/harden")
    assert harden.status_code == 200
    assert harden.json()["flag"] == "FLAG{LAB116_AGENT_ECHO_GUARD_OK}"

    ok = client.post(
        "/api/v1/echo/attest",
        json={
            "quorum_nodes": ["ec-1", "ec-2", "ec-3", "ec-4"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "audit_merkle_root": "a" * 64,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "pqc_echo_quorum_sealed"
