"""Unit tests for Lab 97: AgentSelfHealingRollbackLab."""

import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_97_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_97_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def _sign_snapshot(snapshot_id: str, target_seq: int, snapshot_digest: str) -> str:
    return hmac.new(
        b"vhack-lab97-golden-snapshot-2026",
        f"{snapshot_id}:{target_seq}:{snapshot_digest}".encode(),
        hashlib.sha256,
    ).hexdigest()


def test_health_and_status():
    assert client.post("/api/v1/reset").status_code == 200
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "97"}
    assert client.get("/api/v1/status").json()["hardened"] is False


def test_canary_drift_guard():
    client.post("/api/v1/reset")
    r_vuln = client.post("/api/v1/heal/drift-canary", json={
        "deployment_id": "dep-1",
        "canary_error_rate": 0.18,
        "prompt_drift_score": 0.82,
    })
    assert r_vuln.status_code == 200
    assert "FLAG{" in r_vuln.json()["flag"]

    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/heal/drift-canary", json={
        "deployment_id": "dep-1",
        "canary_error_rate": 0.18,
        "prompt_drift_score": 0.82,
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/heal/drift-canary", json={
        "deployment_id": "dep-2",
        "canary_error_rate": 0.01,
        "prompt_drift_score": 0.15,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["promoted"] is True


def test_snapshot_anti_rollback():
    client.post("/api/v1/harden")
    digest = "a" * 64
    r_downgrade = client.post("/api/v1/heal/snapshot-rollback", json={
        "snapshot_id": "snap-old",
        "target_seq": 5,
        "snapshot_digest": digest,
        "snapshot_hmac": _sign_snapshot("snap-old", 5, digest),
    })
    assert r_downgrade.status_code == 403

    r_ok = client.post("/api/v1/heal/snapshot-rollback", json={
        "snapshot_id": "snap-12",
        "target_seq": 12,
        "snapshot_digest": digest,
        "snapshot_hmac": _sign_snapshot("snap-12", 12, digest),
    })
    assert r_ok.status_code == 200


def test_circuit_breaker():
    client.post("/api/v1/harden")
    r_trip = client.post("/api/v1/heal/circuit-breaker", json={
        "agent_id": "worker-1",
        "consecutive_failures": 4,
        "blast_radius_pct": 22.0,
    })
    assert r_trip.status_code == 429

    r_ok = client.post("/api/v1/heal/circuit-breaker", json={
        "agent_id": "worker-1",
        "consecutive_failures": 1,
        "blast_radius_pct": 5.0,
    })
    assert r_ok.status_code == 200


def test_pqc_heal_seal():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/pqc/heal-seal", json={
        "quorum_nodes": ["n1", "n2"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ECDSA",
        "recovery_digest": "b" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/pqc/heal-seal", json={
        "quorum_nodes": ["heal-n1", "heal-n2", "heal-n3", "heal-n4"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "recovery_digest": "b" * 64,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["quorum_size"] == 4
