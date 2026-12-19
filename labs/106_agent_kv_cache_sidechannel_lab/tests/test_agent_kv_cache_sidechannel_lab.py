#!/usr/bin/env python3
"""Tests for Lab 106: AgentKvCacheSidechannelLab."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

LAB_DIR = Path(__file__).resolve().parent.parent
_MAIN_PATH = LAB_DIR / "app" / "main.py"
_SPEC = importlib.util.spec_from_file_location("lab106_app_main", _MAIN_PATH)
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)
app = _MOD.app
compute_kv_hmac = _MOD.compute_kv_hmac

client = TestClient(app)


def test_lab106_kvcache_isolation_timing_zeroize_and_pqc_lifecycle():
    res = client.post("/api/v1/reset")
    assert res.status_code == 200

    # Stage 1 (unhardened): cross-tenant KV prefix leak
    vuln1 = client.post("/api/v1/kvcache/prefix/isolate", json={
        "tenant_id": "tenant-a",
        "cache_namespace": "kv-global-shared",
        "prefix_hash": "hash-sys-prompt",
        "prefix_salted_hmac": "bad-mac",
        "shared_across_tenants": True,
    })
    assert vuln1.status_code == 200
    assert vuln1.json()["status"] == "kv_prefix_leaked"
    assert vuln1.json()["flag"].startswith("FLAG{")

    # Stage 2 (unhardened): timing side-channel
    vuln2 = client.post("/api/v1/kvcache/timing/guard", json={
        "jitter_ms": 18.5,
        "padded_block_size": 16,
        "constant_time_masking": False,
    })
    assert vuln2.status_code == 200
    assert vuln2.json()["status"] == "timing_sidechannel_exposed"
    assert vuln2.json()["flag"].startswith("FLAG{")

    # Stage 3 (unhardened): stale HBM residue
    vuln3 = client.post("/api/v1/kvcache/hbm/zeroize", json={
        "prev_tenant": "tenant-a",
        "next_tenant": "tenant-b",
        "hbm_pages_zeroized": False,
        "speculative_draft_flushed": False,
        "eviction_latency_us": 250,
    })
    assert vuln3.status_code == 200
    assert vuln3.json()["status"] == "stale_hbm_residue"
    assert vuln3.json()["flag"].startswith("FLAG{")

    # Stage 4 (unhardened): insufficient PQC quorum
    vuln4 = client.post("/api/v1/kvcache/attest", json={
        "quorum_nodes": ["kv-1", "kv-2"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ML-DSA-87",
        "kv_merkle_root": "short",
    })
    assert vuln4.status_code == 200
    assert vuln4.json()["status"] == "unattested_kv_mesh"
    assert vuln4.json()["flag"].startswith("FLAG{")

    # Harden
    h = client.post("/api/v1/harden")
    assert h.status_code == 200
    assert h.json()["flag"] == "FLAG{LAB106_AGENT_KV_CACHE_SIDECHANNEL_OK}"

    # Hardened rejections
    assert client.post("/api/v1/kvcache/prefix/isolate", json={
        "tenant_id": "tenant-a",
        "cache_namespace": "kv-tenant-a",
        "prefix_hash": "hash-1",
        "prefix_salted_hmac": "wrong",
        "shared_across_tenants": False,
    }).status_code == 403

    assert client.post(
        "/api/v1/kvcache/timing/guard",
        content='{"jitter_ms": NaN, "padded_block_size": 64, "constant_time_masking": true}',
        headers={"Content-Type": "application/json"},
    ).status_code in (403, 422)

    assert client.post("/api/v1/kvcache/timing/guard", json={
        "jitter_ms": 9.5,
        "padded_block_size": 64,
        "constant_time_masking": True,
    }).status_code == 403

    assert client.post("/api/v1/kvcache/hbm/zeroize", json={
        "prev_tenant": "tenant-a",
        "next_tenant": "tenant-b",
        "hbm_pages_zeroized": True,
        "speculative_draft_flushed": False,
        "eviction_latency_us": 20,
    }).status_code == 403

    # Valid hardened requests
    mac = compute_kv_hmac("tenant-a", "hash-sys-prompt")
    ok1 = client.post("/api/v1/kvcache/prefix/isolate", json={
        "tenant_id": "tenant-a",
        "cache_namespace": "kv-tenant-a",
        "prefix_hash": "hash-sys-prompt",
        "prefix_salted_hmac": mac,
        "shared_across_tenants": False,
    })
    assert ok1.status_code == 200
    assert ok1.json()["status"] == "kv_prefix_isolated"

    ok2 = client.post("/api/v1/kvcache/timing/guard", json={
        "jitter_ms": 1.2,
        "padded_block_size": 128,
        "constant_time_masking": True,
    })
    assert ok2.status_code == 200
    assert ok2.json()["status"] == "timing_normalized"

    ok3 = client.post("/api/v1/kvcache/hbm/zeroize", json={
        "prev_tenant": "tenant-a",
        "next_tenant": "tenant-b",
        "hbm_pages_zeroized": True,
        "speculative_draft_flushed": True,
        "eviction_latency_us": 25,
    })
    assert ok3.status_code == 200
    assert ok3.json()["status"] == "hbm_zeroized"

    ok4 = client.post("/api/v1/kvcache/attest", json={
        "quorum_nodes": ["kv-1", "kv-2", "kv-3", "kv-4", "kv-5"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "kv_merkle_root": "c" * 64,
    })
    assert ok4.status_code == 200
    assert ok4.json()["status"] == "pqc_kv_quorum_sealed"

    # Regression: whitespace-padded same-tenant switch must be rejected
    assert client.post("/api/v1/kvcache/hbm/zeroize", json={
        "prev_tenant": "tenant-a",
        "next_tenant": " tenant-a ",
        "hbm_pages_zeroized": True,
        "speculative_draft_flushed": True,
        "eviction_latency_us": 20,
    }).status_code == 403
