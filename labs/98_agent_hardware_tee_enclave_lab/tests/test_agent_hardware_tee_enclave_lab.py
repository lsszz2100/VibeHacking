"""Unit tests for Lab 98: AgentHardwareTeeEnclaveLab."""

import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_98_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_98_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def _sign_kv(session_id: str, epoch_seq: int, kv_digest: str) -> str:
    return hmac.new(
        b"vhack-lab98-tee-enclave-seal-2026",
        f"{session_id}:{epoch_seq}:{kv_digest}".encode(),
        hashlib.sha256,
    ).hexdigest()


def test_health_and_status():
    assert client.post("/api/v1/reset").status_code == 200
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "98"}
    assert client.get("/api/v1/status").json()["hardened"] is False


def test_enclave_attestation():
    client.post("/api/v1/reset")
    r_vuln = client.post("/api/v1/tee/enclave-attest", json={
        "enclave_id": "tdx-1",
        "mr_enclave": "f" * 64,
        "debug_mode": True,
        "tcb_status": "OutOfDate",
    })
    assert r_vuln.status_code == 200
    assert "FLAG{" in r_vuln.json()["flag"]

    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/tee/enclave-attest", json={
        "enclave_id": "tdx-1",
        "mr_enclave": "a" * 64,
        "debug_mode": True,
        "tcb_status": "UpToDate",
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/tee/enclave-attest", json={
        "enclave_id": "tdx-1",
        "mr_enclave": "a" * 64,
        "debug_mode": False,
        "tcb_status": "UpToDate",
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["attested"] is True


def test_sealed_kv_load():
    client.post("/api/v1/harden")
    digest = "b" * 64
    r_downgrade = client.post("/api/v1/tee/sealed-kv-load", json={
        "session_id": "sess-1",
        "epoch_seq": 5,
        "kv_digest": digest,
        "sealed_hmac": _sign_kv("sess-1", 5, digest),
    })
    assert r_downgrade.status_code == 403

    r_ok = client.post("/api/v1/tee/sealed-kv-load", json={
        "session_id": "sess-1",
        "epoch_seq": 15,
        "kv_digest": digest,
        "sealed_hmac": _sign_kv("sess-1", 15, digest),
    })
    assert r_ok.status_code == 200


def test_sidechannel_guard():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/tee/sidechannel-guard", json={
        "worker_id": "gpu-tee-1",
        "constant_time_ntt": False,
        "page_fault_obfuscation": True,
        "memory_encryption": "AES-256-XTS",
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/tee/sidechannel-guard", json={
        "worker_id": "gpu-tee-1",
        "constant_time_ntt": True,
        "page_fault_obfuscation": True,
        "memory_encryption": "AES-256-XTS",
    })
    assert r_ok.status_code == 200


def test_pqc_tee_quorum():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/pqc/tee-quorum-seal", json={
        "quorum_nodes": ["n1", "n2"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ECDSA",
        "quote_digest": "c" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/pqc/tee-quorum-seal", json={
        "quorum_nodes": ["tee-n1", "tee-n2", "tee-n3", "tee-n4"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "quote_digest": "c" * 64,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["quorum_size"] == 4
