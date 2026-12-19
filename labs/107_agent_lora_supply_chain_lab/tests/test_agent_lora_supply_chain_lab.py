"""Unit tests for Lab 107: AgentLoraAdapterSupplyChainLab."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

LAB_DIR = Path(__file__).resolve().parent.parent
_MAIN_PATH = LAB_DIR / "app" / "main.py"
_SPEC = importlib.util.spec_from_file_location("lab107_app_main", _MAIN_PATH)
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
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "107"}
    idx = client.get("/")
    assert idx.status_code == 200
    assert idx.json()["port"] == 8207


def test_stage1_adapter_verify_and_harden():
    base_sha = "a" * 64
    r_vuln = client.post(
        "/api/v1/lora/adapter/verify",
        json={
            "adapter_id": "sales-lora-v1",
            "artifact_format": "pkl",
            "base_model_sha256": base_sha,
            "pinned_base_sha256": base_sha,
            "signature_hmac": "bad",
        },
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    r_block = client.post(
        "/api/v1/lora/adapter/verify",
        json={
            "adapter_id": "sales-lora-v1",
            "artifact_format": "pkl",
            "base_model_sha256": base_sha,
            "pinned_base_sha256": base_sha,
            "signature_hmac": "bad",
        },
    )
    assert r_block.status_code == 403

    good_sig = mod.compute_adapter_hmac("sales-lora-v1", "safetensors", base_sha)
    r_ok = client.post(
        "/api/v1/lora/adapter/verify",
        json={
            "adapter_id": "sales-lora-v1",
            "artifact_format": "safetensors",
            "base_model_sha256": base_sha,
            "pinned_base_sha256": base_sha,
            "signature_hmac": good_sig,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "lora_adapter_verified"


def test_stage2_merge_guard_and_nan_edge():
    r_vuln = client.post(
        "/api/v1/lora/merge/guard",
        json={"adapter_rank": 128, "alpha_scale": 4.0, "l2_norm_delta": 9.9, "backdoor_trigger_score": 0.9},
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    r_block = client.post(
        "/api/v1/lora/merge/guard",
        json={"adapter_rank": 128, "alpha_scale": 1.0, "l2_norm_delta": 1.0, "backdoor_trigger_score": 0.0},
    )
    assert r_block.status_code == 403

    r_nan = client.post(
        "/api/v1/lora/merge/guard",
        content='{"adapter_rank": 16, "alpha_scale": NaN, "l2_norm_delta": 1.0, "backdoor_trigger_score": 0.0}',
        headers={"Content-Type": "application/json"},
    )
    assert r_nan.status_code in (403, 422)

    r_ok = client.post(
        "/api/v1/lora/merge/guard",
        json={"adapter_rank": 16, "alpha_scale": 1.5, "l2_norm_delta": 2.1, "backdoor_trigger_score": 0.08},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "lora_merge_safe"


def test_stage3_tenant_isolate_and_whitespace_edge():
    r_vuln = client.post(
        "/api/v1/lora/tenant/isolate",
        json={
            "prev_tenant": "acme",
            "next_tenant": "globex",
            "adapter_namespace": "global-lora",
            "shared_across_tenants": True,
            "slot_zeroized": False,
            "eviction_latency_us": 500,
        },
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    r_ws = client.post(
        "/api/v1/lora/tenant/isolate",
        json={
            "prev_tenant": "acme",
            "next_tenant": " acme ",
            "adapter_namespace": "lora-acme",
            "shared_across_tenants": False,
            "slot_zeroized": True,
            "eviction_latency_us": 40,
        },
    )
    assert r_ws.status_code == 403

    r_ok = client.post(
        "/api/v1/lora/tenant/isolate",
        json={
            "prev_tenant": "acme",
            "next_tenant": "globex",
            "adapter_namespace": "lora-globex",
            "shared_across_tenants": False,
            "slot_zeroized": True,
            "eviction_latency_us": 40,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "lora_tenant_isolated"


def test_stage4_pqc_quorum_attest():
    r_vuln = client.post(
        "/api/v1/lora/attest",
        json={"quorum_nodes": ["n1", "n2"], "kem_alg": "X25519", "sig_alg": "RSA", "adapter_merkle_root": "short"},
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    r_block = client.post(
        "/api/v1/lora/attest",
        json={"quorum_nodes": ["n1", "n2", "n3"], "adapter_merkle_root": "f" * 64},
    )
    assert r_block.status_code == 403

    r_ok = client.post(
        "/api/v1/lora/attest",
        json={
            "quorum_nodes": ["n1", "n2", "n3", "n4"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "adapter_merkle_root": "f" * 64,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "pqc_lora_quorum_sealed"
