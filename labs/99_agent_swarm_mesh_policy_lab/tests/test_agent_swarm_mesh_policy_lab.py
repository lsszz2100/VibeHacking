"""Unit tests for Lab 99: AgentSwarmMeshPolicyLab."""

import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_99_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_99_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def _sign_bundle(bundle_id: str, policy_revision: int, rego_digest: str) -> str:
    return hmac.new(
        b"vhack-lab99-opa-policy-bundle-2026",
        f"{bundle_id}:{policy_revision}:{rego_digest}".encode(),
        hashlib.sha256,
    ).hexdigest()


def test_health_and_status():
    assert client.post("/api/v1/reset").status_code == 200
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "99"}
    assert client.get("/api/v1/status").json()["hardened"] is False


def test_opa_bundle_verify():
    client.post("/api/v1/reset")
    digest = "d" * 64
    r_vuln = client.post("/api/v1/policy/opa-bundle-verify", json={
        "bundle_id": "opa-v1",
        "policy_revision": 5,
        "rego_digest": digest,
        "bundle_hmac": "bad",
    })
    assert r_vuln.status_code == 200
    assert "FLAG{" in r_vuln.json()["flag"]

    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/policy/opa-bundle-verify", json={
        "bundle_id": "opa-old",
        "policy_revision": 10,
        "rego_digest": digest,
        "bundle_hmac": _sign_bundle("opa-old", 10, digest),
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/policy/opa-bundle-verify", json={
        "bundle_id": "opa-24",
        "policy_revision": 24,
        "rego_digest": digest,
        "bundle_hmac": _sign_bundle("opa-24", 24, digest),
    })
    assert r_ok.status_code == 200


def test_swarm_rbac_eval():
    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/policy/swarm-rbac-eval", json={
        "agent_id": "swarm-w1",
        "role": "worker",
        "requested_scopes": ["read:docs", "*"],
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/policy/swarm-rbac-eval", json={
        "agent_id": "swarm-w1",
        "role": "worker",
        "requested_scopes": ["read:docs", "tool:search"],
    })
    assert r_ok.status_code == 200


def test_ebpf_egress_guard():
    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/policy/ebpf-egress-guard", json={
        "agent_id": "swarm-w1",
        "dest_host": "169.254.169.254",
        "dest_port": 80,
    })
    assert r_blk.status_code == 403

    r_ok = client.post("/api/v1/policy/ebpf-egress-guard", json={
        "agent_id": "swarm-w1",
        "dest_host": "api.internal.local",
        "dest_port": 443,
    })
    assert r_ok.status_code == 200


def test_pqc_policy_quorum():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/pqc/policy-quorum-seal", json={
        "quorum_nodes": ["n1", "n2"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ECDSA",
        "policy_digest": "e" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/pqc/policy-quorum-seal", json={
        "quorum_nodes": ["pol-n1", "pol-n2", "pol-n3", "pol-n4"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "policy_digest": "e" * 64,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["quorum_size"] == 4
