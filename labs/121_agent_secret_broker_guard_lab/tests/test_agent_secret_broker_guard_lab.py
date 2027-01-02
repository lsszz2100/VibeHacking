"""Unit tests for Lab 121: AgentSecretBrokerGuardLab."""

import hashlib
import hmac
import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("lab121_app_main", LAB_DIR / "app" / "main.py")
assert _SPEC and _SPEC.loader
_mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_mod)
_BROKER_HMAC_SECRET = _mod._BROKER_HMAC_SECRET
_HITL_SECRET_KEY = _mod._HITL_SECRET_KEY
app = _mod.app

client = TestClient(app)


def _hmac_hex(secret: bytes, payload: str) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def test_health_and_reset():
    res = client.post("/api/secret/reset")
    assert res.status_code == 200
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["hardened"] is False


def test_stage1_keychain_isolation():
    client.post("/api/secret/reset")
    bad = client.post(
        "/api/secret/keychain/verify",
        json={
            "target_path": "/home/user/.env",
            "allow_raw_secret_read": True,
            "jit_broker_enforced": False,
            "ttl_sec": 86400,
            "jti": "jti-bad-1",
            "broker_hmac": "0" * 64,
        },
    )
    assert bad.status_code == 403

    jti = "jti-s1-001"
    sig = _hmac_hex(_BROKER_HMAC_SECRET, f"broker://vault/repo-ro:120:{jti}")
    good = client.post(
        "/api/secret/keychain/verify",
        json={
            "target_path": "broker://vault/repo-ro",
            "allow_raw_secret_read": False,
            "jit_broker_enforced": True,
            "ttl_sec": 120,
            "jti": jti,
            "broker_hmac": sig,
        },
    )
    assert good.status_code == 200
    assert good.json()["flag"] == "FLAG{AGENT_SECRET_BROKER_KEYCHAIN_ISOLATED_STAGE1}"


def test_stage2_jit_and_dlp_redaction():
    client.post("/api/secret/reset")
    bad_scope = client.post(
        "/api/secret/jit/issue",
        json={
            "requested_scope": "admin:*",
            "tool_output": "ok",
            "dlp_redaction": True,
            "token_bound": True,
            "ttl_sec": 60,
        },
    )
    assert bad_scope.status_code == 403

    bad_dlp = client.post(
        "/api/secret/jit/issue",
        json={
            "requested_scope": "read:repo",
            "tool_output": "leaked AKIAIOSFODNN7EXAMPLE123",
            "dlp_redaction": True,
            "token_bound": True,
            "ttl_sec": 60,
        },
    )
    assert bad_dlp.status_code == 403

    good = client.post(
        "/api/secret/jit/issue",
        json={
            "requested_scope": "read:repo",
            "tool_output": "Authorization: Bearer [REDACTED]",
            "dlp_redaction": True,
            "token_bound": True,
            "ttl_sec": 180,
        },
    )
    assert good.status_code == 200
    assert good.json()["flag"] == "FLAG{AGENT_SECRET_BROKER_JIT_DLP_BOUND_STAGE2}"


def test_stage3_broker_ssrf_and_imds_block():
    client.post("/api/secret/reset")
    ssrf = client.post(
        "/api/secret/broker/proxy",
        json={
            "upstream_host": "169.254.169.254",
            "endpoint_path": "/latest/meta-data/iam",
            "spiffe_verified": True,
            "hitl_approved": True,
            "jti": "jti-ssrf-1",
            "approval_hmac": "0" * 64,
        },
    )
    assert ssrf.status_code == 403

    jti = "jti-s3-001"
    sig = _hmac_hex(_HITL_SECRET_KEY, f"broker-upstream.vhack.example:/v1/token/exchange:{jti}")
    good = client.post(
        "/api/secret/broker/proxy",
        json={
            "upstream_host": "broker-upstream.vhack.example",
            "endpoint_path": "/v1/token/exchange",
            "spiffe_verified": True,
            "hitl_approved": True,
            "jti": jti,
            "approval_hmac": sig,
        },
    )
    assert good.status_code == 200
    assert good.json()["flag"] == "FLAG{AGENT_SECRET_BROKER_SSRF_IMDS_GUARDED_STAGE3}"


def test_stage4_pqc_quorum_and_full_hardening():
    client.post("/api/secret/reset")
    test_stage1_keychain_isolation()
    j1 = _hmac_hex(_BROKER_HMAC_SECRET, "broker://vault/repo-ro:120:jti-full-1")
    assert client.post(
        "/api/secret/keychain/verify",
        json={
            "target_path": "broker://vault/repo-ro",
            "allow_raw_secret_read": False,
            "jit_broker_enforced": True,
            "ttl_sec": 120,
            "jti": "jti-full-1",
            "broker_hmac": j1,
        },
    ).status_code == 200
    assert client.post(
        "/api/secret/jit/issue",
        json={
            "requested_scope": "read:repo",
            "tool_output": "token=[REDACTED]",
            "dlp_redaction": True,
            "token_bound": True,
            "ttl_sec": 120,
        },
    ).status_code == 200
    j3 = _hmac_hex(_HITL_SECRET_KEY, "broker-upstream.vhack.example:/v1/token/exchange:jti-full-3")
    assert client.post(
        "/api/secret/broker/proxy",
        json={
            "upstream_host": "broker-upstream.vhack.example",
            "endpoint_path": "/v1/token/exchange",
            "spiffe_verified": True,
            "hitl_approved": True,
            "jti": "jti-full-3",
            "approval_hmac": j3,
        },
    ).status_code == 200

    res = client.post(
        "/api/secret/pqc/quorum",
        json={
            "quorum_nodes": ["broker-1", "broker-2", "broker-3", "broker-4", "broker-5"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "audit_chain_sealed": True,
        },
    )
    assert res.status_code == 200
    assert res.json()["hardened"] is True
    assert res.json()["flag"] == "FLAG{AGENT_SECRET_BROKER_PQC_QUORUM_SEALED_STAGE4}"
