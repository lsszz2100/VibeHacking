import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

_LAB_DIR = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("lab118_app_main", _LAB_DIR / "app" / "main.py")
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)
app = mod.app
client = TestClient(app)


def setup_function() -> None:
    client.post("/api/v1/reset")


def test_status_and_health() -> None:
    assert client.get("/health").status_code == 200
    st = client.get("/api/v1/status").json()
    assert st["hardened"] is False


def test_stage1_loopback_bind_and_replay_guard() -> None:
    vuln = client.post(
        "/api/v1/llmrt/bind-guard",
        json={
            "runtime_name": "ollama",
            "bind_host": "0.0.0.0",
            "port": 11434,
            "auth_token_required": False,
            "jti": "rt-1",
            "bind_hmac": "forged",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    sig_bad = mod.compute_bind_hmac("ollama", "0.0.0.0", "llmrt-jti-001")
    blocked_0000 = client.post(
        "/api/v1/llmrt/bind-guard",
        json={
            "runtime_name": "ollama",
            "bind_host": "0.0.0.0",
            "port": 11434,
            "auth_token_required": True,
            "jti": "llmrt-jti-001",
            "bind_hmac": sig_bad,
        },
    )
    assert blocked_0000.status_code == 403

    sig_ok = mod.compute_bind_hmac("ollama", "127.0.0.1", "llmrt-jti-002")
    ok = client.post(
        "/api/v1/llmrt/bind-guard",
        json={
            "runtime_name": "ollama",
            "bind_host": "127.0.0.1",
            "port": 11434,
            "auth_token_required": True,
            "jti": "llmrt-jti-002",
            "bind_hmac": sig_ok,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "bind_verified"

    replay_ws = client.post(
        "/api/v1/llmrt/bind-guard",
        json={
            "runtime_name": "ollama",
            "bind_host": "127.0.0.1",
            "port": 11434,
            "auth_token_required": True,
            "jti": " llmrt-jti-002 ",
            "bind_hmac": sig_ok,
        },
    )
    assert replay_ws.status_code == 403


def test_stage2_model_integrity_pickle_and_sha256() -> None:
    vuln = client.post(
        "/api/v1/llmrt/model-integrity",
        json={
            "model_id": "evil-agent-7b",
            "model_format": "pickle",
            "registry_host": "evil.example",
            "sha256_digest": "short",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked_pickle = client.post(
        "/api/v1/llmrt/model-integrity",
        json={
            "model_id": "evil-agent-7b",
            "model_format": "pickle",
            "registry_host": "huggingface.co",
            "sha256_digest": "a" * 64,
        },
    )
    assert blocked_pickle.status_code == 403

    ok = client.post(
        "/api/v1/llmrt/model-integrity",
        json={
            "model_id": "gpt-oss-120b",
            "model_format": "gguf",
            "registry_host": "ollama.com",
            "sha256_digest": "b" * 64,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "model_verified"


def test_stage3_hitl_gate_and_ctrl_block() -> None:
    vuln = client.post(
        "/api/v1/llmrt/hitl-gate",
        json={
            "action_type": "pull_remote_model",
            "approver_id": "secops",
            "jti": "h-1",
            "approval_hmac": "bad",
            "kill_switch_armed": False,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    sig_ctrl = mod.compute_llmrt_hitl_hmac("bind_tool_schema", "secops", "rt-hitl-001")
    blocked_ctrl = client.post(
        "/api/v1/llmrt/hitl-gate",
        json={
            "action_type": "bind_tool_schema",
            "approver_id": "secops\nadmin",
            "jti": "rt-hitl-001",
            "approval_hmac": sig_ctrl,
            "kill_switch_armed": True,
        },
    )
    assert blocked_ctrl.status_code == 403

    sig_ok = mod.compute_llmrt_hitl_hmac("pull_remote_model", "secops", "rt-hitl-002")
    ok = client.post(
        "/api/v1/llmrt/hitl-gate",
        json={
            "action_type": "pull_remote_model",
            "approver_id": "secops",
            "jti": "rt-hitl-002",
            "approval_hmac": sig_ok,
            "kill_switch_armed": True,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "llmrt_hitl_authorized"


def test_stage4_pqc_quorum_and_harden() -> None:
    vuln = client.post(
        "/api/v1/llmrt/attest",
        json={
            "quorum_nodes": ["n1"],
            "kem_alg": "RSA-2048",
            "sig_alg": "ECDSA",
            "audit_merkle_root": "short",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    h = client.post("/api/v1/harden").json()
    assert h["flag"] == "FLAG{LAB118_AGENT_LLMRT_GUARD_OK}"

    ok = client.post(
        "/api/v1/llmrt/attest",
        json={
            "quorum_nodes": ["n1", "n2", "n3", "n4"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "audit_merkle_root": "c" * 64,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "pqc_llmrt_quorum_sealed"
