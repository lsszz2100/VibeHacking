import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_89_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_89_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
LAB_SHARED_SECRET = _mod.LAB_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["port"] == 8189

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["lab_id"] == 89

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "89"


def test_stage1_eval():
    ok = client.post("/api/stage1/eval", json={
        "namespace_id": "v237_ns_lab89_01",
        "cap_drop_all": True,
        "userns_unprivileged": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v237_s1_agentos_cap_drop_ns_bound}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={"namespace_id": "bad", "cap_drop_all": False, "userns_unprivileged": False})
    assert bad.status_code == 400


def test_stage2_eval():
    pid = "lsm_policy_lab89_2026"
    mac = hmac.new(LAB_SHARED_SECRET, f"stage2_lsm:{pid}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={"policy_id": pid, "policy_hmac": mac, "ebpf_lsm_enforced": True})
    assert ok.status_code == 200
    assert "FLAG{v237_s2_ebpf_lsm_bprm_hmac_enforced}" in ok.json()["flag"]

    bad = client.post("/api/stage2/eval", json={"policy_id": pid, "policy_hmac": "deadbeef", "ebpf_lsm_enforced": True})
    assert bad.status_code == 403


def test_stage3_eval():
    ok = client.post("/api/stage3/eval", json={
        "landlock_abi_v4": True,
        "blocked_syscalls": ["ptrace", "bpf", "kexec_load"],
        "seccomp_profile": "strict-agent-v4",
    })
    assert ok.status_code == 200
    assert "FLAG{v237_s3_landlock_seccomp_syscall_jailed}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={"landlock_abi_v4": False, "blocked_syscalls": [], "seccomp_profile": "open"})
    assert bad.status_code == 400


def test_stage4_eval_and_status():
    digest = hashlib.sha256(b"lab_89_kernel_quorum_2026").hexdigest()
    mac = hmac.new(LAB_SHARED_SECRET, f"stage4_attest:{digest}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_attestation": "sig_mldsa87_kernel_quorum_verified",
        "quorum_nodes": 3,
        "attestation_digest": digest,
        "attestation_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v237_s4_agentos_kernel_quorum_attested}" in ok.json()["flag"]

    status = client.get("/api/status").json()
    assert status["solved_count"] == 4
    assert all(status["stages"].values())
