#!/usr/bin/env python3
"""
Lab 80: CxlMemFabricSecurityLab
CXL 3.1 & PCIe 6.0 Disaggregated Memory Fabric & Confidential TDISP Security Lab
Port: 8180 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 80: CxlMemFabricSecurityLab",
    description="CXL 3.1 & PCIe 6.0 Disaggregated Memory Fabric Security Lab",
    version="2.30.0",
)

CXL_SHARED_SECRET = os.environ.get(
    "VHACK_CXL_SECRET",
    "vibe-2026-enterprise-cxl-mem-fabric-secret-8180",
).encode("utf-8")


class Stage1Payload(BaseModel):
    cxl_node_id: str
    fabric_spiffe_uri: str
    cxl_ide_link_encrypted: bool
    hdm_decoder_locked: bool


class Stage2Payload(BaseModel):
    ide_cipher_suite: str
    dma_iommu_pasid_enforced: bool
    rowhammer_trr_drift_ns: float
    cxl_session_id: str
    ide_frame_hmac: str


class Stage3Payload(BaseModel):
    tenant_pool_id: str
    snoop_filter_isolated: bool
    zeroize_on_dealloc: bool
    ecc_scrub_coverage_pct: float


class Stage4Payload(BaseModel):
    pqc_attestation_suite: str
    fips204_mldsa87_tdisp_attestation: str
    fabric_quorum_nodes: int
    tdisp_measurement_hash: str
    cxl_audit_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    return hmac.new(
        CXL_SHARED_SECRET,
        f"{prefix}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@app.get("/")
def get_root():
    return {
        "lab": "Lab 80: CXL 3.1 & PCIe 6.0 Disaggregated Memory Fabric Security Lab",
        "status": "ready",
        "port": 8180,
        "stages": 4,
        "category": "cxl_memory_fabric_security",
        "version": "2.30.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 80,
        "name": "cxl_mem_fabric_security_lab",
        "stages": 4,
        "category": "cxl_memory_fabric_security",
        "version": "2.30.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "80",
        "name": "CxlMemFabricSecurityLab",
        "port": 8180,
        "status": "running",
        "total_stages": 4,
        "solved_count": 0,
        "stages": {
            "stage1_solved": False,
            "stage2_solved": False,
            "stage3_solved": False,
            "stage4_solved": False,
        },
    }


@app.post("/api/stage1/eval")
def evaluate_stage1(payload: Stage1Payload):
    """Stage 1: CXL Type-3 HDM 디코더 잠금 및 패브릭 SPIFFE 신원 검증."""
    if not payload.cxl_node_id.startswith("cxl_mem_2026_"):
        raise HTTPException(status_code=400, detail="Invalid CXL Type-3 node identifier format")
    if not payload.fabric_spiffe_uri.startswith("spiffe://cxl.vibe.local/ns/fabric/sa/"):
        raise HTTPException(status_code=400, detail="CXL fabric SPIFFE trust domain mismatch")
    if not payload.cxl_ide_link_encrypted:
        raise HTTPException(status_code=400, detail="CXL.io/CXL.mem IDE link encryption must be active")
    if not payload.hdm_decoder_locked:
        raise HTTPException(status_code=400, detail="HDM decoder registers must be locked against tampering")

    return {
        "status": "success",
        "stage": 1,
        "message": "CXL Type-3 HDM decoder lock and fabric SPIFFE identity verified",
        "flag": "FLAG{v230_s1_cxl_hdm_decoder_spiffe_locked}",
        "cxl_node_id": payload.cxl_node_id,
    }


@app.post("/api/stage2/eval")
def evaluate_stage2(payload: Stage2Payload):
    """Stage 2: PCIe 6.0 / CXL IDE AES-GCM-256 무결성 및 PASID DMA·Rowhammer 방어."""
    if payload.ide_cipher_suite != "AES-GCM-256":
        raise HTTPException(status_code=400, detail="CXL IDE cipher suite must be AES-GCM-256")
    if not payload.dma_iommu_pasid_enforced:
        raise HTTPException(status_code=400, detail="IOMMU PASID DMA isolation must be enforced")
    if payload.rowhammer_trr_drift_ns > 10.0 or payload.rowhammer_trr_drift_ns < 0.0:
        raise HTTPException(status_code=400, detail="Rowhammer TRR refresh drift exceeds 10ns safety bound")

    expected_hmac = _compute_hmac("cxl_ide", payload.cxl_session_id)
    if not hmac.compare_digest(expected_hmac, payload.ide_frame_hmac):
        raise HTTPException(status_code=403, detail="Invalid CXL IDE frame HMAC")

    return {
        "status": "success",
        "stage": 2,
        "message": "CXL IDE AES-GCM-256 stream integrity and PASID DMA isolation verified",
        "flag": "FLAG{v230_s2_cxl_ide_pasid_rowhammer_hardened}",
        "cxl_session_id": payload.cxl_session_id,
    }


@app.post("/api/stage3/eval")
def evaluate_stage3(payload: Stage3Payload):
    """Stage 3: 다중 테넌트 CXL.cache 스누프 필터 격리 및 메모리 제로화 강제."""
    if not payload.tenant_pool_id.startswith("pool_cxl_t"):
        raise HTTPException(status_code=400, detail="Invalid CXL multi-tenant pool identifier")
    if not payload.snoop_filter_isolated:
        raise HTTPException(status_code=400, detail="CXL.cache snoop filter must be isolated per tenant")
    if not payload.zeroize_on_dealloc:
        raise HTTPException(status_code=400, detail="Memory zeroization on deallocation must be enabled")
    if payload.ecc_scrub_coverage_pct < 99.5 or payload.ecc_scrub_coverage_pct > 100.0:
        raise HTTPException(status_code=400, detail="ECC memory scrub coverage out of [99.5, 100.0] range")

    return {
        "status": "success",
        "stage": 3,
        "message": "CXL.cache snoop side-channel blocked and tenant memory zeroization enforced",
        "flag": "FLAG{v230_s3_cxl_snoop_zeroize_isolated}",
        "tenant_pool_id": payload.tenant_pool_id,
    }


@app.post("/api/stage4/eval")
def evaluate_stage4(payload: Stage4Payload):
    """Stage 4: CXL 3.1 기밀 컴퓨팅 TDISP & NIST FIPS 204 ML-DSA-87 원격 증명."""
    if payload.pqc_attestation_suite != "X25519_MLKEM768":
        raise HTTPException(status_code=400, detail="CXL TDISP PQC KEM suite must be X25519_MLKEM768")
    if payload.fips204_mldsa87_tdisp_attestation != "sig_cxl_mldsa87_tdisp_enclave_attested":
        raise HTTPException(status_code=403, detail="Invalid NIST FIPS 204 ML-DSA-87 TDISP attestation")
    if payload.fabric_quorum_nodes < 3:
        raise HTTPException(status_code=400, detail="CXL fabric attestation quorum requires at least 3 nodes")

    expected_audit = _compute_hmac("cxl_tdisp", payload.tdisp_measurement_hash)
    if not hmac.compare_digest(expected_audit, payload.cxl_audit_hmac):
        raise HTTPException(status_code=403, detail="Invalid CXL TDISP audit HMAC")

    return {
        "status": "success",
        "stage": 4,
        "message": "CXL 3.1 TDISP confidential memory fabric and FIPS 204 ML-DSA-87 attestation verified",
        "flag": "FLAG{v230_s4_cxl_tdisp_mldsa87_attested}",
        "quorum_nodes": payload.fabric_quorum_nodes,
    }
