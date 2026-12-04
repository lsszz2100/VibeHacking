import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_84_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_84_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
SANDBOX_SHARED_SECRET = _mod.SANDBOX_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ready"
    assert r1.json()["port"] == 8184

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ok"
    assert r2.json()["lab_id"] == 84
    assert r2.json()["stages"] == 4

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "84"
    assert r3.json()["total_stages"] == 4


def test_stage1_success_and_failure():
    ok = client.post("/api/stage1/eval", json={
        "sandbox_session_id": "wasm_sess_2026_agent_01",
        "wasi_caps_minimized": True,
        "landlock_enforced": True,
        "no_host_network": True,
        "memory_limit_mb": 256,
    })
    assert ok.status_code == 200
    assert "FLAG{v234_s1_wasi_landlock_sandbox_locked}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={
        "sandbox_session_id": "raw_shell",
        "wasi_caps_minimized": False,
        "landlock_enforced": False,
        "no_host_network": False,
        "memory_limit_mb": 4096,
    })
    assert bad.status_code == 400


def test_stage2_success_and_invalid_hmac():
    policy_id = "ebpf_seccomp_policy_2026_84"
    mac = hmac.new(SANDBOX_SHARED_SECRET, f"ebpf_policy:{policy_id}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={
        "seccomp_strict_mode": True,
        "blocked_syscalls": ["ptrace", "bpf", "mount"],
        "policy_id": policy_id,
        "policy_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v234_s2_seccomp_ebpf_syscall_enforced}" in ok.json()["flag"]

    bad_hmac = client.post("/api/stage2/eval", json={
        "seccomp_strict_mode": True,
        "blocked_syscalls": ["ptrace", "bpf"],
        "policy_id": policy_id,
        "policy_hmac": "deadbeef",
    })
    assert bad_hmac.status_code == 403

    missing_ptrace = client.post("/api/stage2/eval", json={
        "seccomp_strict_mode": True,
        "blocked_syscalls": ["mount"],
        "policy_id": policy_id,
        "policy_hmac": mac,
    })
    assert missing_ptrace.status_code == 400


def test_stage3_success_and_failure():
    ok = client.post("/api/stage3/eval", json={
        "fuel_limit_ok": True,
        "bounds_check_enforced": True,
        "stack_canary_token": "canary_wasm_guard_2026",
    })
    assert ok.status_code == 200
    assert "FLAG{v234_s3_wasm_fuel_memory_guarded}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={
        "fuel_limit_ok": False,
        "bounds_check_enforced": False,
        "stack_canary_token": "none",
    })
    assert bad.status_code == 400


def test_stage4_success_and_status_tracking():
    digest = hashlib.sha256(b"agent_ebpf_wasm_sandbox_2026_84").hexdigest()
    mac = hmac.new(SANDBOX_SHARED_SECRET, f"sandbox_attest:{digest}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_sandbox_attestation": "sig_sbox_mldsa87_quorum_attested",
        "quorum_nodes": 3,
        "attestation_digest": digest,
        "attestation_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v234_s4_pqc_mldsa87_sandbox_attested}" in ok.json()["flag"]

    bad = client.post("/api/stage4/eval", json={
        "pqc_suite": "RSA_2048",
        "fips204_mldsa87_sandbox_attestation": "invalid",
        "quorum_nodes": 1,
        "attestation_digest": digest,
        "attestation_hmac": mac,
    })
    assert bad.status_code == 400

    status = client.get("/api/status").json()
    assert status["solved_count"] == 4
    assert all(status["stages"].values())
