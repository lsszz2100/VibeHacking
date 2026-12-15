"""Unit tests for Lab 100: SovereignAgentCenturyCapstoneLab."""

import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_100_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_100_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def _sign_quote(spiffe_id: str, tcb_status: str) -> str:
    return hmac.new(
        b"vhack-lab100-sovereign-century-2026",
        f"{spiffe_id}:{tcb_status}".encode(),
        hashlib.sha256,
    ).hexdigest()


def test_health_and_status():
    assert client.post("/api/v1/reset").status_code == 200
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "100"}
    assert client.get("/api/v1/status").json()["hardened"] is False


def test_spiffe_tee_attest():
    client.post("/api/v1/reset")
    spiffe = "spiffe://vhack.sovereign/agent/orchestrator-1"
    r_vuln = client.post("/api/v1/century/spiffe-tee-attest", json={
        "spiffe_id": "spiffe://evil.local/agent/x",
        "debug_mode": True,
        "tcb_status": "OutOfDate",
        "quote_hmac": "bad",
    })
    assert r_vuln.status_code == 200
    assert "FLAG{" in r_vuln.json()["flag"]

    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/century/spiffe-tee-attest", json={
        "spiffe_id": spiffe,
        "debug_mode": True,
        "tcb_status": "UpToDate",
        "quote_hmac": _sign_quote(spiffe, "UpToDate"),
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/century/spiffe-tee-attest", json={
        "spiffe_id": spiffe,
        "debug_mode": False,
        "tcb_status": "UpToDate",
        "quote_hmac": _sign_quote(spiffe, "UpToDate"),
    })
    assert r_ok.status_code == 200


def test_zero_trust_opa_eval():
    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/century/zero-trust-opa-eval", json={
        "agent_id": "orch-1",
        "delegation_depth": 5,
        "scopes": ["*"],
        "egress_target": "169.254.169.254:80",
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/century/zero-trust-opa-eval", json={
        "agent_id": "orch-1",
        "delegation_depth": 2,
        "scopes": ["read:policy", "attest:quote"],
        "egress_target": "vault.sovereign.local:443",
    })
    assert r_ok.status_code == 200


def test_self_healing_ledger():
    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/century/self-healing-ledger", json={
        "deployment_id": "dep-100",
        "drift_score": 0.91,
        "prev_hash": "a" * 64,
        "entry_digest": "b" * 64,
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/century/self-healing-ledger", json={
        "deployment_id": "dep-100",
        "drift_score": 0.12,
        "prev_hash": "a" * 64,
        "entry_digest": "b" * 64,
    })
    assert r_ok.status_code == 200


def test_pqc_century_seal():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/pqc/century-sovereign-seal", json={
        "quorum_nodes": ["c1", "c2", "c3"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ECDSA",
        "capstone_digest": "f" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/pqc/century-sovereign-seal", json={
        "quorum_nodes": ["c1", "c2", "c3", "c4", "c5"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "capstone_digest": "f" * 64,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["milestone"] == "100_GOLDEN_LABS"
    assert r_ok.json()["quorum_size"] == 5
