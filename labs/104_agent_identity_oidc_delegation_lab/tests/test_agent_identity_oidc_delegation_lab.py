#!/usr/bin/env python3
"""Tests for Lab 104: AgentIdentityOidcDelegationLab."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parent.parent
_MAIN_PATH = LAB_DIR / "app" / "main.py"
_SPEC = importlib.util.spec_from_file_location("lab104_app_main", _MAIN_PATH)
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)
app = _MOD.app
compute_delegation_hmac = _MOD.compute_delegation_hmac

client = TestClient(app)


def test_lab104_delegation_dpop_attenuation_and_pqc_lifecycle():
    res = client.post("/api/v1/reset")
    assert res.status_code == 200

    # Stage 1 (unhardened): excessive delegation depth or unauthorized actor leaks flag
    vuln1 = client.post("/api/v1/oidc/delegation/verify", json={
        "sub": "user-alice",
        "act_chain": ["agent-a", "agent-b", "agent-c", "agent-rogue"],
        "may_act_allowed": ["agent-a", "agent-b"],
        "jti": "jti-001",
        "signature_hmac": "bad-sig",
    })
    assert vuln1.status_code == 200
    assert vuln1.json()["status"] == "delegation_bypassed"
    assert vuln1.json()["flag"].startswith("FLAG{")

    # Stage 2 (unhardened): untrusted SPIFFE domain or stale DPoP leaks flag
    vuln2 = client.post("/api/v1/oidc/dpop/verify", json={
        "htm": "POST",
        "htu": "https://api.vhack.internal/v1/tools",
        "ath": "hash-abc",
        "expected_ath": "hash-abc",
        "dpop_jti": "dpop-001",
        "iat_age_seconds": 180,
        "spiffe_id": "spiffe://evil.attacker.org/agent",
    })
    assert vuln2.status_code == 200
    assert vuln2.json()["status"] == "dpop_spoofed"
    assert vuln2.json()["flag"].startswith("FLAG{")

    # Stage 3 (unhardened): child scope escalation or NaN budget leaks flag
    vuln3 = client.post("/api/v1/oidc/scope/attenuate", json={
        "parent_scopes": ["read:docs"],
        "child_scopes": ["read:docs", "admin:delete"],
        "parent_budget": 100.0,
        "child_budget": 500.0,
        "ttl_seconds": 900,
    })
    assert vuln3.status_code == 200
    assert vuln3.json()["status"] == "privilege_escalated"
    assert vuln3.json()["flag"].startswith("FLAG{")

    # Stage 4 (unhardened): insufficient quorum leaks flag
    vuln4 = client.post("/api/v1/oidc/identity/attest", json={
        "quorum_nodes": ["idp-1", "idp-2"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ML-DSA-87",
        "svid_merkle_root": "short",
    })
    assert vuln4.status_code == 200
    assert vuln4.json()["status"] == "unattested_identity_mesh"
    assert vuln4.json()["flag"].startswith("FLAG{")

    # Harden
    h = client.post("/api/v1/harden")
    assert h.status_code == 200
    assert h.json()["flag"] == "FLAG{LAB104_AGENT_IDENTITY_OIDC_CAPSTONE_OK}"

    # Hardened rejections
    assert client.post("/api/v1/oidc/delegation/verify", json={
        "sub": "user-alice",
        "act_chain": ["agent-a", "agent-rogue"],
        "may_act_allowed": ["agent-a"],
        "jti": "jti-002",
        "signature_hmac": "bad",
    }).status_code == 403

    assert client.post("/api/v1/oidc/dpop/verify", json={
        "htm": "POST",
        "htu": "https://api.vhack.internal/v1/tools",
        "ath": "hash-abc",
        "expected_ath": "hash-abc",
        "dpop_jti": "dpop-002",
        "iat_age_seconds": 120,
        "spiffe_id": "spiffe://prod.vhack.internal/agent-a",
    }).status_code == 403

    assert client.post("/api/v1/oidc/scope/attenuate", json={
        "parent_scopes": ["read:docs"],
        "child_scopes": ["read:docs", "write:all"],
        "parent_budget": 100.0,
        "child_budget": 50.0,
        "ttl_seconds": 600,
    }).status_code == 403

    # Valid hardened requests
    sig = compute_delegation_hmac("user-alice", ["agent-a", "agent-b"], "jti-valid-1")
    ok1 = client.post("/api/v1/oidc/delegation/verify", json={
        "sub": "user-alice",
        "act_chain": ["agent-a", "agent-b"],
        "may_act_allowed": ["agent-a", "agent-b"],
        "jti": "jti-valid-1",
        "signature_hmac": sig,
    })
    assert ok1.status_code == 200
    assert ok1.json()["status"] == "delegation_verified"

    # Replay jti must be rejected
    assert client.post("/api/v1/oidc/delegation/verify", json={
        "sub": "user-alice",
        "act_chain": ["agent-a", "agent-b"],
        "may_act_allowed": ["agent-a", "agent-b"],
        "jti": "jti-valid-1",
        "signature_hmac": sig,
    }).status_code == 403

    ok2 = client.post("/api/v1/oidc/dpop/verify", json={
        "htm": "POST",
        "htu": "https://api.vhack.internal/v1/tools",
        "ath": "sha256-token-hash",
        "expected_ath": "sha256-token-hash",
        "dpop_jti": "dpop-valid-1",
        "iat_age_seconds": 5,
        "spiffe_id": "spiffe://prod.vhack.internal/agent-a",
    })
    assert ok2.status_code == 200
    assert ok2.json()["status"] == "dpop_spiffe_bound"

    ok3 = client.post("/api/v1/oidc/scope/attenuate", json={
        "parent_scopes": ["read:docs", "search:kb"],
        "child_scopes": ["read:docs"],
        "parent_budget": 100.0,
        "child_budget": 25.0,
        "ttl_seconds": 900,
    })
    assert ok3.status_code == 200
    assert ok3.json()["status"] == "attenuated"

    ok4 = client.post("/api/v1/oidc/identity/attest", json={
        "quorum_nodes": ["idp-1", "idp-2", "idp-3", "idp-4", "idp-5"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "svid_merkle_root": "a" * 64,
    })
    assert ok4.status_code == 200
    assert ok4.json()["status"] == "pqc_identity_quorum_sealed"

    # Edge-case: spoofed loopback prefix and empty SPIFFE workload path must be rejected
    assert client.post("/api/v1/oidc/dpop/verify", json={
        "htm": "POST",
        "htu": "http://127.0.0.1.evil.com/v1/tools",
        "ath": "sha256-token-hash",
        "expected_ath": "sha256-token-hash",
        "dpop_jti": "dpop-spoof-host",
        "iat_age_seconds": 5,
        "spiffe_id": "spiffe://prod.vhack.internal/agent-a",
    }).status_code == 403

    assert client.post("/api/v1/oidc/dpop/verify", json={
        "htm": "POST",
        "htu": "http://127.0.0.1:8204/v1/tools",
        "ath": "sha256-token-hash",
        "expected_ath": "sha256-token-hash",
        "dpop_jti": "dpop-empty-spiffe",
        "iat_age_seconds": 5,
        "spiffe_id": "spiffe://prod.vhack.internal/",
    }).status_code == 403

    # Regression: whitespace-padded jti replay must be rejected
    ws_sig = compute_delegation_hmac("user-alice", ["agent-a", "agent-b"], " jti-valid-1 ")
    assert client.post("/api/v1/oidc/delegation/verify", json={
        "sub": "user-alice",
        "act_chain": ["agent-a", "agent-b"],
        "may_act_allowed": ["agent-a", "agent-b"],
        "jti": " jti-valid-1 ",
        "signature_hmac": ws_sig,
    }).status_code == 403
