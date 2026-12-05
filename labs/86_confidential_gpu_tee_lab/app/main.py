#!/usr/bin/env python3
"""
Lab 86: ConfidentialGpuTeeLab
Confidential GPU TEE & HBM3 Memory Encryption Lab
Port: 8186 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from typing import List
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 86: ConfidentialGpuTeeLab",
    description="Confidential GPU TEE & HBM3 Memory Encryption Lab",
    version="2.36.0",
)

LAB_SHARED_SECRET = os.environ.get(
    "VHACK_LAB_86_SECRET",
    "vibe-2026-enterprise-confidential-gpu-tee-secret-8186",
).encode("utf-8")

_SOLVED_STAGES = {
    "stage1_solved": False,
    "stage2_solved": False,
    "stage3_solved": False,
    "stage4_solved": False,
}


class Stage1Payload(BaseModel):
    session_id: str
    hardware_bound: bool
    policy_enforced: bool


class Stage2Payload(BaseModel):
    control_id: str
    control_hmac: str
    isolation_verified: bool


class Stage3Payload(BaseModel):
    runtime_guard: bool
    blocked_vectors: List[str]
    spiffe_svid: str


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_attestation: str
    quorum_nodes: int
    attestation_digest: str
    attestation_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA256 for control and attestation verification."""
    return hmac.new(
        LAB_SHARED_SECRET,
        f"{prefix}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _verify_hmac(prefix: str, value: str, provided_hmac: str, error_detail: str) -> None:
    """Verify constant-time HMAC-SHA256 digest and raise 403 on mismatch."""
    expected = _compute_hmac(prefix, value)
    if not hmac.compare_digest(provided_hmac, expected):
        raise HTTPException(status_code=403, detail=error_detail)


@app.get("/")
def get_root():
    return {
        "lab": "Lab 86: Confidential GPU TEE & HBM3 Memory Encryption Lab",
        "status": "ready",
        "port": 8186,
        "stages": 4,
        "category": "confidential_gpu_tee_security",
        "version": "2.36.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 86,
        "name": "confidential_gpu_tee_lab",
        "stages": 4,
        "category": "confidential_gpu_tee_security",
        "version": "2.36.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "86",
        "name": "ConfidentialGpuTeeLab",
        "port": 8186,
        "status": "running",
        "total_stages": 4,
        "solved_count": sum(1 for solved in _SOLVED_STAGES.values() if solved),
        "stages": dict(_SOLVED_STAGES),
    }


@app.post("/api/stage1/eval")
def eval_stage1(payload: Stage1Payload):
    if (
        not payload.session_id.startswith("v236_sess_")
        or len(payload.session_id) <= len("v236_sess_")
        or not payload.hardware_bound
        or not payload.policy_enforced
    ):
        raise HTTPException(status_code=400, detail="Stage 1 hardware/policy verification failed.")
    _SOLVED_STAGES["stage1_solved"] = True
    return {"status": "solved", "stage": 1, "flag": "FLAG{v236_s1_gpu_cc_spdm_tdisp_locked}"}


@app.post("/api/stage2/eval")
def eval_stage2(payload: Stage2Payload):
    if not payload.control_id.strip() or not payload.isolation_verified:
        raise HTTPException(status_code=400, detail="Stage 2 isolation control failed.")
    _verify_hmac("stage2_ctrl", payload.control_id, payload.control_hmac, "Invalid Stage 2 control HMAC.")
    _SOLVED_STAGES["stage2_solved"] = True
    return {"status": "solved", "stage": 2, "flag": "FLAG{v236_s2_hbm3_bounce_zeroized}"}


@app.post("/api/stage3/eval")
def eval_stage3(payload: Stage3Payload):
    blocked = {v.strip().lower() for v in payload.blocked_vectors}
    if (
        not payload.runtime_guard
        or not payload.spiffe_svid.startswith("spiffe://")
        or len(blocked) < 2
    ):
        raise HTTPException(status_code=400, detail="Stage 3 runtime guard or SPIFFE SVID validation failed.")
    _SOLVED_STAGES["stage3_solved"] = True
    return {"status": "solved", "stage": 3, "flag": "FLAG{v236_s3_mig_partition_sidechannel_isolated}"}


@app.post("/api/stage4/eval")
def eval_stage4(payload: Stage4Payload):
    if (
        payload.pqc_suite != "X25519_MLKEM768"
        or not payload.fips204_mldsa87_attestation.startswith("sig_mldsa87_")
        or len(payload.fips204_mldsa87_attestation) <= len("sig_mldsa87_")
        or payload.quorum_nodes < 3
        or len(payload.attestation_digest) != 64
    ):
        raise HTTPException(status_code=400, detail="Stage 4 PQC suite, ML-DSA-87 signature, or quorum (<3) invalid.")
    _verify_hmac("stage4_attest", payload.attestation_digest, payload.attestation_hmac, "Invalid Stage 4 attestation HMAC.")
    _SOLVED_STAGES["stage4_solved"] = True
    return {"status": "solved", "stage": 4, "flag": "FLAG{v236_s4_gpu_tee_quorum_attested}"}
