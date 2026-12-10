"""Unit tests for Lab 92: AgentRuntimeSbomLab."""

import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_92_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_92_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
_expected_cosign = _mod._expected_cosign
client = TestClient(app)


def test_health_and_reset():
    res = client.post("/api/v1/reset")
    assert res.status_code == 200
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["lab"] == "92"


def test_cosign_tool_manifest_verification():
    client.post("/api/v1/reset")
    bad_payload = {
        "tool_name": "read_audit",
        "schema_digest": "abc123",
        "cosign_sig": "forged_sig",
        "slsa_level": 3,
    }
    vuln = client.post("/api/v1/tool/verify", json=bad_payload)
    assert vuln.status_code == 200
    assert vuln.json()["mode"] == "vulnerable"

    client.post("/api/v1/defense/harden")
    blocked = client.post("/api/v1/tool/verify", json=bad_payload)
    assert blocked.status_code == 403

    valid_sig = _expected_cosign("read_audit", "abc123")
    ok = client.post(
        "/api/v1/tool/verify",
        json={"tool_name": "read_audit", "schema_digest": "abc123", "cosign_sig": valid_sig, "slsa_level": 3},
    )
    assert ok.status_code == 200
    assert ok.json()["registered"] is True


def test_sbom_typosquat_and_cvss_gate():
    client.post("/api/v1/reset")
    client.post("/api/v1/defense/harden")

    bad_pkg = client.post(
        "/api/v1/sbom/audit",
        json={"package_name": "mcp-shad0w", "registry": "ghcr.io/vibehacking", "max_cvss": 2.0},
    )
    assert bad_pkg.status_code == 403

    high_cve = client.post(
        "/api/v1/sbom/audit",
        json={"package_name": "safe-tool", "registry": "ghcr.io/vibehacking", "max_cvss": 8.8},
    )
    assert high_cve.status_code == 403

    ok = client.post(
        "/api/v1/sbom/audit",
        json={"package_name": "safe-tool", "registry": "ghcr.io/vibehacking", "max_cvss": 3.1},
    )
    assert ok.status_code == 200
    assert ok.json()["approved"] is True


def test_plugin_sha256_pinning_and_exec_guard():
    client.post("/api/v1/reset")
    client.post("/api/v1/defense/harden")

    mismatch = client.post(
        "/api/v1/plugin/pin",
        json={"plugin_id": "mcp-plug", "expected_sha256": "aaaa", "actual_sha256": "bbbb", "uses_dynamic_exec": False},
    )
    assert mismatch.status_code == 403

    dyn_exec = client.post(
        "/api/v1/plugin/pin",
        json={"plugin_id": "mcp-plug", "expected_sha256": "aaaa", "actual_sha256": "aaaa", "uses_dynamic_exec": True},
    )
    assert dyn_exec.status_code == 403

    ok = client.post(
        "/api/v1/plugin/pin",
        json={"plugin_id": "mcp-plug", "expected_sha256": "aaaa", "actual_sha256": "aaaa", "uses_dynamic_exec": False},
    )
    assert ok.status_code == 200
    assert ok.json()["sha256_verified"] is True


def test_pqc_sbom_quorum_attestation():
    client.post("/api/v1/reset")
    res = client.post(
        "/api/v1/pqc/quorum-attest",
        json={
            "quorum_nodes": ["sbom-n1", "sbom-n2", "sbom-n3"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "sbom_digest": "cafebabe9200",
        },
    )
    assert res.status_code == 200
    assert res.json()["attested"] is True
    assert res.json()["quorum_size"] == 3
