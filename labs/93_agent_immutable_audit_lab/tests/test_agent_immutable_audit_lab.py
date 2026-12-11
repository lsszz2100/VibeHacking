"""Unit tests for Lab 93: AgentImmutableAuditLab."""

import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_93_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_93_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def test_health_and_status():
    r_reset = client.post("/api/v1/reset")
    assert r_reset.status_code == 200
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "93"}

    s = client.get("/api/v1/status")
    assert s.status_code == 200
    assert s.json()["hardened"] is False


def test_merkle_audit_chain_exploit_and_defense():
    # Vulnerable mode: broken prev_hash leaks flag
    r = client.post("/api/v1/audit/append", json={
        "entry_id": "e1",
        "tool_name": "read_file",
        "prev_hash": "deadbeef" * 8,
        "payload_digest": "a" * 64,
    })
    assert r.status_code == 200
    assert "FLAG{" in r.json()["flag"]

    # Harden and verify tamper is blocked
    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/audit/append", json={
        "entry_id": "e2",
        "tool_name": "read_file",
        "prev_hash": "deadbeef" * 8,
        "payload_digest": "a" * 64,
    })
    assert r_blk.status_code == 403

    # Valid genesis chain append succeeds
    r_ok = client.post("/api/v1/audit/append", json={
        "entry_id": "e3",
        "tool_name": "read_file",
        "prev_hash": "0" * 64,
        "payload_digest": "b" * 64,
    })
    assert r_ok.status_code == 200
    assert len(r_ok.json()["merkle_hash"]) == 64


def test_reasoning_trace_hmac_and_monotonic_clock():
    client.post("/api/v1/harden")
    # Invalid HMAC blocked
    r_bad = client.post("/api/v1/trace/verify", json={
        "trace_id": "tr-1",
        "timestamp_ns": 1000,
        "reasoning_digest": "c" * 64,
        "hmac_sig": "bad",
    })
    assert r_bad.status_code == 403

    # Valid HMAC & monotonic timestamp succeeds
    sig = hmac.new(
        b"vhack-lab93-immutable-audit-trace-2026",
        f"tr-1:1000:{'c' * 64}".encode(),
        hashlib.sha256,
    ).hexdigest()
    r_ok = client.post("/api/v1/trace/verify", json={
        "trace_id": "tr-1",
        "timestamp_ns": 1000,
        "reasoning_digest": "c" * 64,
        "hmac_sig": sig,
    })
    assert r_ok.status_code == 200


def test_worm_forensic_triage_and_pii_masking():
    client.post("/api/v1/harden")
    r1 = client.post("/api/v1/forensics/triage", json={
        "artifact_id": "art-1",
        "content": "user=alice@example.com token=sk-1234567890abcdef1234",
        "overwrite": False,
    })
    assert r1.status_code == 200
    assert r1.json()["pii_masked"] is True
    assert "[REDACTED_PII]" in r1.json()["content"]

    r2 = client.post("/api/v1/forensics/triage", json={
        "artifact_id": "art-1",
        "content": "tampered",
        "overwrite": True,
    })
    assert r2.status_code == 403


def test_pqc_audit_quorum():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/pqc/quorum", json={
        "quorum_nodes": ["n1"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ECDSA",
        "merkle_root": "d" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/pqc/quorum", json={
        "quorum_nodes": ["audit-n1", "audit-n2", "audit-n3"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "merkle_root": "d" * 64,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["attested"] is True
