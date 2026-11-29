#!/usr/bin/env python3
"""Reference solver for Lab 80: CxlMemFabricSecurityLab."""

import hashlib
import hmac
import json
import os
import urllib.request

BASE_URL = "http://127.0.0.1:8180"
CXL_SHARED_SECRET = os.environ.get(
    "VHACK_CXL_SECRET",
    "vibe-2026-enterprise-cxl-mem-fabric-secret-8180",
).encode("utf-8")


def post_json(path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    s1 = post_json("/api/stage1/eval", {
        "cxl_node_id": "cxl_mem_2026_pool_alpha",
        "fabric_spiffe_uri": "spiffe://cxl.vibe.local/ns/fabric/sa/pool-alpha",
        "cxl_ide_link_encrypted": True,
        "hdm_decoder_locked": True,
    })
    print("Stage 1:", s1["flag"])

    cxl_sid = "cxl_ide_2026_80_alpha"
    cxl_hmac = hmac.new(CXL_SHARED_SECRET, f"cxl_ide:{cxl_sid}".encode(), hashlib.sha256).hexdigest()
    s2 = post_json("/api/stage2/eval", {
        "ide_cipher_suite": "AES-GCM-256",
        "dma_iommu_pasid_enforced": True,
        "rowhammer_trr_drift_ns": 4.2,
        "cxl_session_id": cxl_sid,
        "ide_frame_hmac": cxl_hmac,
    })
    print("Stage 2:", s2["flag"])

    s3 = post_json("/api/stage3/eval", {
        "tenant_pool_id": "pool_cxl_t01_enclave",
        "snoop_filter_isolated": True,
        "zeroize_on_dealloc": True,
        "ecc_scrub_coverage_pct": 99.9,
    })
    print("Stage 3:", s3["flag"])

    tdisp_hash = hashlib.sha256(b"cxl_tdisp_2026_80").hexdigest()
    tdisp_hmac = hmac.new(CXL_SHARED_SECRET, f"cxl_tdisp:{tdisp_hash}".encode(), hashlib.sha256).hexdigest()
    s4 = post_json("/api/stage4/eval", {
        "pqc_attestation_suite": "X25519_MLKEM768",
        "fips204_mldsa87_tdisp_attestation": "sig_cxl_mldsa87_tdisp_enclave_attested",
        "fabric_quorum_nodes": 4,
        "tdisp_measurement_hash": tdisp_hash,
        "cxl_audit_hmac": tdisp_hmac,
    })
    print("Stage 4:", s4["flag"])


if __name__ == "__main__":
    main()
