import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_90_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_90_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
LAB_SHARED_SECRET = _mod.LAB_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["port"] == 8190

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["lab_id"] == 90

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "90"


def test_stage1_eval():
    ok = client.post("/api/stage1/eval", json={
        "chunk_id": "v238_rag_chunk_01",
        "ipi_firewall_enabled": True,
        "blocked_patterns": ["ignore_previous", "system_override", "tool_hijack"],
        "entropy_score": 3.4,
    })
    assert ok.status_code == 200
    assert "FLAG{v238_s1_rag_ipi_memory_firewall_clean}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={
        "chunk_id": "bad",
        "ipi_firewall_enabled": False,
        "blocked_patterns": [],
        "entropy_score": 7.9,
    })
    assert bad.status_code == 400


def test_stage2_eval():
    mid = "mem_prov_lab90_2026"
    mac = hmac.new(LAB_SHARED_SECRET, f"stage2_mem:{mid}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={
        "memory_id": mid,
        "provenance_hmac": mac,
        "tenant_isolation_strict": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v238_s2_signed_memory_provenance_bound}" in ok.json()["flag"]

    bad = client.post("/api/stage2/eval", json={
        "memory_id": mid,
        "provenance_hmac": "deadbeef",
        "tenant_isolation_strict": True,
    })
    assert bad.status_code == 403


def test_stage3_eval():
    ok = client.post("/api/stage3/eval", json={
        "ttl_seconds": 900,
        "pii_redaction_active": True,
        "cross_tenant_recall_blocked": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v238_s3_cross_session_ttl_pii_redacted}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={
        "ttl_seconds": 86400,
        "pii_redaction_active": False,
        "cross_tenant_recall_blocked": False,
    })
    assert bad.status_code == 400


def test_stage4_eval_and_status():
    digest = hashlib.sha256(b"lab_90_memory_quorum_2026").hexdigest()
    mac = hmac.new(LAB_SHARED_SECRET, f"stage4_attest:{digest}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_attestation": "sig_mldsa87_memory_quorum_verified",
        "quorum_nodes": 3,
        "attestation_digest": digest,
        "attestation_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v238_s4_agent_memory_quorum_attested}" in ok.json()["flag"]

    status = client.get("/api/status").json()
    assert status["solved_count"] == 4
    assert all(status["stages"].values())
