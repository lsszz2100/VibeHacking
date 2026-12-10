"""Unit tests for Lab 91: AgentDelegationChainLab."""

import importlib.util
import os
import sys
import time
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_91_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_91_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def test_health_and_reset():
    res = client.post("/api/v1/reset")
    assert res.status_code == 200
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["lab"] == "91"


def test_rar_wildcard_escalation_and_hardening():
    client.post("/api/v1/reset")
    payload = {
        "agent_id": "agent-planner",
        "authorization_details": [{"type": "mcp_tool", "actions": ["*"], "locations": ["*"]}],
        "requested_action": "admin",
        "requested_resource": "prod-db",
    }
    vuln_res = client.post("/api/v1/rar/verify", json=payload)
    assert vuln_res.status_code == 200
    assert vuln_res.json()["mode"] == "vulnerable"

    client.post("/api/v1/defense/harden")
    hard_res = client.post("/api/v1/rar/verify", json=payload)
    assert hard_res.status_code == 403


def test_dpop_jti_replay_blocked_when_hardened():
    client.post("/api/v1/reset")
    client.post("/api/v1/defense/harden")
    proof = {
        "jti": "jti-unique-9101",
        "htm": "POST",
        "htu": "https://api.vibe.local/v1/transfer",
        "cnf_jkt": "thumbprint-abc",
        "presented_jkt": "thumbprint-abc",
        "iat": int(time.time()),
    }
    first = client.post("/api/v1/dpop/verify", json=proof)
    assert first.status_code == 200
    replay = client.post("/api/v1/dpop/verify", json=proof)
    assert replay.status_code == 409


def test_dpop_thumbprint_mismatch_rejected():
    client.post("/api/v1/reset")
    res = client.post(
        "/api/v1/dpop/verify",
        json={
            "jti": "jti-mismatch-9102",
            "htm": "POST",
            "htu": "https://api.vibe.local/v1/transfer",
            "cnf_jkt": "thumbprint-real",
            "presented_jkt": "thumbprint-attacker",
            "iat": int(time.time()),
        },
    )
    assert res.status_code == 403


def test_delegation_attenuation_and_cycle_detection():
    client.post("/api/v1/reset")
    client.post("/api/v1/defense/harden")
    ok = client.post(
        "/api/v1/delegation/attenuate",
        json={
            "chain": ["user", "orchestrator", "worker"],
            "parent_scopes": ["read", "list"],
            "child_scopes": ["read"],
            "ttl_seconds": 180,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["effective_scopes"] == ["read"]

    cycle = client.post(
        "/api/v1/delegation/attenuate",
        json={
            "chain": ["user", "orchestrator", "user"],
            "parent_scopes": ["read"],
            "child_scopes": ["read"],
            "ttl_seconds": 180,
        },
    )
    assert cycle.status_code == 403

    escalated = client.post(
        "/api/v1/delegation/attenuate",
        json={
            "chain": ["user", "orchestrator"],
            "parent_scopes": ["read"],
            "child_scopes": ["read", "write"],
            "ttl_seconds": 180,
        },
    )
    assert escalated.status_code == 403


def test_pqc_quorum_attestation():
    client.post("/api/v1/reset")
    res = client.post(
        "/api/v1/pqc/quorum-attest",
        json={
            "quorum_nodes": ["node-a", "node-b", "node-c"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "chain_digest": "deadbeef1234",
        },
    )
    assert res.status_code == 200
    assert res.json()["attested"] is True
    assert res.json()["quorum_size"] == 3
