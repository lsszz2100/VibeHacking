"""Unit tests for Lab 110: AgentCodeInterpreterSandboxEscapeLab."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

LAB_DIR = Path(__file__).resolve().parent.parent
_MAIN_PATH = LAB_DIR / "app" / "main.py"
_SPEC = importlib.util.spec_from_file_location("lab110_app_main", _MAIN_PATH)
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)
app = mod.app
client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset():
    client.post("/api/v1/reset")
    yield
    client.post("/api/v1/reset")


def test_health_and_index():
    assert client.get("/health").json() == {"status": "ok", "lab": "110"}
    assert client.get("/").json()["port"] == 8210


def test_stage1_ast_mro_escape_and_jti_replay():
    r_vuln = client.post(
        "/api/v1/sandbox/ast/inspect",
        json={
            "session_id": "sess-110",
            "code": "().__class__.__bases__[0].__subclasses__()",
            "jti": "j1",
            "code_hmac": "bad",
        },
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    assert client.post(
        "/api/v1/sandbox/ast/inspect",
        json={
            "session_id": "sess-110",
            "code": "import subprocess; subprocess.run(['id'])",
            "jti": "jti-110-bad",
            "code_hmac": mod.compute_code_hmac("sess-110", "import subprocess; subprocess.run(['id'])", "jti-110-bad"),
        },
    ).status_code == 403

    safe_code = "result = sum(range(1, 11))"
    sig = mod.compute_code_hmac("sess-110", safe_code, "jti-110-01")
    r_ok = client.post(
        "/api/v1/sandbox/ast/inspect",
        json={"session_id": "sess-110", "code": safe_code, "jti": "jti-110-01", "code_hmac": sig},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "ast_sandbox_verified"

    # Whitespace-padded JTI replay must be blocked
    assert client.post(
        "/api/v1/sandbox/ast/inspect",
        json={"session_id": "sess-110", "code": safe_code, "jti": " jti-110-01 ", "code_hmac": sig},
    ).status_code == 403


def test_stage2_seccomp_and_landlock_isolation():
    r_vuln = client.post(
        "/api/v1/sandbox/syscall/seccomp",
        json={"syscall": "ptrace", "uid": 0, "cap_drop_all": False, "no_new_privs": False, "landlock_abi": 1},
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    assert client.post(
        "/api/v1/sandbox/syscall/seccomp",
        json={"syscall": "ptrace", "uid": 10001, "cap_drop_all": True, "no_new_privs": True, "landlock_abi": 4},
    ).status_code == 403

    r_ok = client.post(
        "/api/v1/sandbox/syscall/seccomp",
        json={"syscall": "read", "uid": 10001, "cap_drop_all": True, "no_new_privs": True, "landlock_abi": 4},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "seccomp_landlock_isolated"


def test_stage3_cgroup_limits_and_nan_edge():
    r_vuln = client.post(
        "/api/v1/sandbox/cgroup/limits",
        json={"memory_mb": 8192, "pids_max": 4096, "cpu_quota_pct": 100.0, "network_mode": "host"},
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    assert client.post(
        "/api/v1/sandbox/cgroup/limits",
        content='{"memory_mb": 256, "pids_max": 16, "cpu_quota_pct": NaN, "network_mode": "none"}',
        headers={"Content-Type": "application/json"},
    ).status_code in (403, 422)

    assert client.post(
        "/api/v1/sandbox/cgroup/limits",
        json={"memory_mb": 256, "pids_max": 16, "cpu_quota_pct": 25.0, "network_mode": "bridge"},
    ).status_code == 403

    r_ok = client.post(
        "/api/v1/sandbox/cgroup/limits",
        json={"memory_mb": 256, "pids_max": 16, "cpu_quota_pct": 25.0, "network_mode": "none"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "cgroup_v2_enforced"


def test_stage4_pqc_sandbox_quorum():
    r_vuln = client.post(
        "/api/v1/sandbox/pqc/quorum",
        json={"quorum_nodes": ["sbx-rot-1"], "kem_alg": "RSA-2048", "sig_alg": "ECDSA", "policy_merkle_root": "bad"},
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    assert client.post(
        "/api/v1/sandbox/pqc/quorum",
        json={
            "quorum_nodes": ["sbx-rot-1", "sbx-rot-2", "sbx-rot-3"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "policy_merkle_root": "b" * 64,
        },
    ).status_code == 403

    r_ok = client.post(
        "/api/v1/sandbox/pqc/quorum",
        json={
            "quorum_nodes": ["sbx-rot-1", "sbx-rot-2", "sbx-rot-3", "sbx-rot-4"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "policy_merkle_root": "b" * 64,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "pqc_sandbox_quorum_attested"
