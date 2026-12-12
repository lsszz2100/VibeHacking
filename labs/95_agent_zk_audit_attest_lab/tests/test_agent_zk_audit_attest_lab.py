"""Unit tests for Lab 95: AgentZkAuditAttestLab."""

import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_95_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_95_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def _zk_commit(policy_id: str, salt: str, secret_hash: str) -> str:
    return hmac.new(
        b"vhack-lab95-zk-audit-verifier-2026",
        f"{policy_id}:{salt}:{secret_hash}".encode(),
        hashlib.sha256,
    ).hexdigest()


def test_health_and_status():
    assert client.post("/api/v1/reset").status_code == 200
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "95"}
    assert client.get("/api/v1/status").json()["hardened"] is False


def test_zk_proof_and_prompt_non_exposure():
    client.post("/api/v1/reset")
    r_vuln = client.post("/api/v1/zk/verify-proof", json={
        "policy_id": "isms-p-ai-01",
        "salt": "s1",
        "secret_hash": "b" * 64,
        "commitment": "bad",
        "raw_prompt": "CONFIDENTIAL_PROMPT",
    })
    assert r_vuln.status_code == 200
    assert "FLAG{" in r_vuln.json()["flag"]

    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/zk/verify-proof", json={
        "policy_id": "isms-p-ai-01",
        "salt": "s1",
        "secret_hash": "b" * 64,
        "commitment": _zk_commit("isms-p-ai-01", "s1", "b" * 64),
        "raw_prompt": "CONFIDENTIAL_PROMPT",
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/zk/verify-proof", json={
        "policy_id": "isms-p-ai-01",
        "salt": "s1",
        "secret_hash": "b" * 64,
        "commitment": _zk_commit("isms-p-ai-01", "s1", "b" * 64),
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["zero_knowledge"] is True


def test_tee_enclave_attestation():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/tee/attest", json={
        "enclave_type": "intel-tdx",
        "mr_enclave": "a" * 64,
        "debug_enabled": True,
        "quote_nonce": "nonce-1234567890",
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/tee/attest", json={
        "enclave_type": "amd-sev-snp",
        "mr_enclave": "a" * 64,
        "debug_enabled": False,
        "quote_nonce": "nonce-1234567890",
    })
    assert r_ok.status_code == 200


def test_privacy_gate_non_leakage():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/privacy/redact-check", json={
        "audit_summary": "leaked key sk-1234567890abcdef1234",
        "prompt_sha256": "c" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/privacy/redact-check", json={
        "audit_summary": "policy=isms-p-ai-01 status=compliant",
        "prompt_sha256": "c" * 64,
    })
    assert r_ok.status_code == 200


def test_pqc_zk_seal():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/pqc/zk-seal", json={
        "quorum_nodes": ["n1", "n2"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ECDSA",
        "zk_root_digest": "d" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/pqc/zk-seal", json={
        "quorum_nodes": ["zk-n1", "zk-n2", "zk-n3", "zk-n4"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "zk_root_digest": "d" * 64,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["quorum_size"] == 4
