import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_83_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_83_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
MESH_SHARED_SECRET = _mod.MESH_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ready"
    assert r1.json()["port"] == 8183

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ok"
    assert r2.json()["lab_id"] == 83
    assert r2.json()["stages"] == 4

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "83"
    assert r3.json()["total_stages"] == 4


def test_stage1_success_and_failure():
    ok = client.post("/api/stage1/eval", json={
        "trust_bundle_id": "bundle_mesh_2026_prod",
        "agent_spiffe_uri": "spiffe://mesh.vibe.local/ns/agents/sa/orchestrator",
        "bundle_signature_verified": True,
        "federation_allowlisted": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v233_s1_spiffe_trust_bundle_federated}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={
        "trust_bundle_id": "rogue_bundle",
        "agent_spiffe_uri": "spiffe://evil.local/sa/x",
        "bundle_signature_verified": False,
        "federation_allowlisted": False,
    })
    assert bad.status_code == 400


def test_stage2_success_and_invalid_hmac():
    serial = "svid_2026_83_x509_001"
    mac = hmac.new(MESH_SHARED_SECRET, f"spiffe_svid:{serial}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={
        "workload_attested": True,
        "x509_svid_ttl_sec": 300,
        "svid_serial": serial,
        "svid_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v233_s2_workload_svid_rotation_verified}" in ok.json()["flag"]

    bad = client.post("/api/stage2/eval", json={
        "workload_attested": True,
        "x509_svid_ttl_sec": 300,
        "svid_serial": serial,
        "svid_hmac": "deadbeef",
    })
    assert bad.status_code == 403

    over_ttl = client.post("/api/stage2/eval", json={
        "workload_attested": True,
        "x509_svid_ttl_sec": 3600,
        "svid_serial": serial,
        "svid_hmac": mac,
    })
    assert over_ttl.status_code == 400


def test_stage3_success_and_failure():
    ok = client.post("/api/stage3/eval", json={
        "mtls_peer_verified": True,
        "opa_policy_enforced": True,
        "jwt_svid_audience": "spiffe://mesh.vibe.local/svc/payment-broker",
    })
    assert ok.status_code == 200
    assert "FLAG{v233_s3_envoy_opa_jwtsvid_enforced}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={
        "mtls_peer_verified": False,
        "opa_policy_enforced": False,
        "jwt_svid_audience": "https://evil.invalid",
    })
    assert bad.status_code == 400


def test_stage4_success_and_status_tracking():
    digest = hashlib.sha256(b"spiffe_mesh_bundle_2026_83").hexdigest()
    mac = hmac.new(MESH_SHARED_SECRET, f"spiffe_bundle:{digest}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_mesh_attestation": "sig_mesh_mldsa87_quorum_attested",
        "quorum_nodes": 3,
        "bundle_digest": digest,
        "bundle_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v233_s4_pqc_mldsa87_spiffe_mesh_attested}" in ok.json()["flag"]

    bad = client.post("/api/stage4/eval", json={
        "pqc_suite": "RSA_2048",
        "fips204_mldsa87_mesh_attestation": "invalid",
        "quorum_nodes": 1,
        "bundle_digest": digest,
        "bundle_hmac": mac,
    })
    assert bad.status_code == 400

    status = client.get("/api/status").json()
    assert status["solved_count"] == 4
    assert all(status["stages"].values())
