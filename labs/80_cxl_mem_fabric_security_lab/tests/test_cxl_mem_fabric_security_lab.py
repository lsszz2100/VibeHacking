import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_80_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_80_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
CXL_SHARED_SECRET = _mod.CXL_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ready"
    assert r1.json()["port"] == 8180

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ok"
    assert r2.json()["lab_id"] == 80
    assert r2.json()["stages"] == 4

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "80"
    assert r3.json()["total_stages"] == 4


def test_stage1_success_and_failure():
    ok = client.post("/api/stage1/eval", json={
        "cxl_node_id": "cxl_mem_2026_pool_alpha",
        "fabric_spiffe_uri": "spiffe://cxl.vibe.local/ns/fabric/sa/pool-alpha",
        "cxl_ide_link_encrypted": True,
        "hdm_decoder_locked": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v230_s1_cxl_hdm_decoder_spiffe_locked}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={
        "cxl_node_id": "rogue_cxl",
        "fabric_spiffe_uri": "spiffe://evil.local/sa/x",
        "cxl_ide_link_encrypted": False,
        "hdm_decoder_locked": False,
    })
    assert bad.status_code == 400


def test_stage2_success_and_invalid_hmac():
    sid = "cxl_ide_2026_80_alpha"
    mac = hmac.new(CXL_SHARED_SECRET, f"cxl_ide:{sid}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={
        "ide_cipher_suite": "AES-GCM-256",
        "dma_iommu_pasid_enforced": True,
        "rowhammer_trr_drift_ns": 4.2,
        "cxl_session_id": sid,
        "ide_frame_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v230_s2_cxl_ide_pasid_rowhammer_hardened}" in ok.json()["flag"]

    bad = client.post("/api/stage2/eval", json={
        "ide_cipher_suite": "AES-GCM-256",
        "dma_iommu_pasid_enforced": True,
        "rowhammer_trr_drift_ns": 4.2,
        "cxl_session_id": sid,
        "ide_frame_hmac": "deadbeef",
    })
    assert bad.status_code == 403


def test_stage3_success_and_failure():
    ok = client.post("/api/stage3/eval", json={
        "tenant_pool_id": "pool_cxl_t01_enclave",
        "snoop_filter_isolated": True,
        "zeroize_on_dealloc": True,
        "ecc_scrub_coverage_pct": 99.9,
    })
    assert ok.status_code == 200
    assert "FLAG{v230_s3_cxl_snoop_zeroize_isolated}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={
        "tenant_pool_id": "bad_pool",
        "snoop_filter_isolated": False,
        "zeroize_on_dealloc": False,
        "ecc_scrub_coverage_pct": 80.0,
    })
    assert bad.status_code == 400


def test_stage4_success_and_invalid_attestation():
    tdisp_hash = hashlib.sha256(b"cxl_tdisp_2026_80").hexdigest()
    tdisp_hmac = hmac.new(CXL_SHARED_SECRET, f"cxl_tdisp:{tdisp_hash}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_attestation_suite": "X25519_MLKEM768",
        "fips204_mldsa87_tdisp_attestation": "sig_cxl_mldsa87_tdisp_enclave_attested",
        "fabric_quorum_nodes": 4,
        "tdisp_measurement_hash": tdisp_hash,
        "cxl_audit_hmac": tdisp_hmac,
    })
    assert ok.status_code == 200
    assert "FLAG{v230_s4_cxl_tdisp_mldsa87_attested}" in ok.json()["flag"]

    bad = client.post("/api/stage4/eval", json={
        "pqc_attestation_suite": "X25519_MLKEM768",
        "fips204_mldsa87_tdisp_attestation": "forged_sig",
        "fabric_quorum_nodes": 4,
        "tdisp_measurement_hash": tdisp_hash,
        "cxl_audit_hmac": tdisp_hmac,
    })
    assert bad.status_code == 403
