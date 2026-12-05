#!/usr/bin/env python3
"""
Lab 85: PqcFirmwareRotLab
Post-Quantum Firmware Signing & Hardware Root-of-Trust (RoT) Security Lab
Port: 8185 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from typing import List
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 85: PqcFirmwareRotLab",
    description="Post-Quantum Firmware Signing & Hardware Root-of-Trust Security Lab",
    version="2.35.0",
)

ROT_SHARED_SECRET = os.environ.get(
    "VHACK_ROT_SECRET",
    "vibe-2026-enterprise-pqc-firmware-rot-secret-8185",
).encode("utf-8")

_SOLVED_STAGES = {
    "stage1_solved": False,
    "stage2_solved": False,
    "stage3_solved": False,
    "stage4_solved": False,
}


class Stage1Payload(BaseModel):
    boot_session_id: str
    dice_udi_verified: bool
    mldsa87_boot_sig: str
    spi_flash_write_protected: bool


class Stage2Payload(BaseModel):
    monotonic_counter: int
    min_required_svn: int
    pcr_quote_id: str
    pcr_quote_hmac: str


class Stage3Payload(BaseModel):
    jtag_locked: bool
    redfish_mtls_enforced: bool
    spiffe_bmc_svid: str
    blocked_debug_ports: List[str]


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_rot_attestation: str
    quorum_nodes: int
    attestation_digest: str
    attestation_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA256 for hardware RoT quotes and attestations."""
    return hmac.new(
        ROT_SHARED_SECRET,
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
        "lab": "Lab 85: Post-Quantum Firmware & Hardware Root-of-Trust Lab",
        "status": "ready",
        "port": 8185,
        "stages": 4,
        "category": "pqc_firmware_rot_security",
        "version": "2.35.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 85,
        "name": "post_quantum_firmware_rot_lab",
        "stages": 4,
        "category": "pqc_firmware_rot_security",
        "version": "2.35.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "85",
        "name": "PqcFirmwareRotLab",
        "port": 8185,
        "status": "running",
        "total_stages": 4,
        "solved_count": sum(1 for solved in _SOLVED_STAGES.values() if solved),
        "stages": dict(_SOLVED_STAGES),
    }


@app.post("/api/stage1/eval")
def eval_stage1(payload: Stage1Payload):
    if (
        not payload.boot_session_id.startswith("rot_boot_")
        or len(payload.boot_session_id) <= len("rot_boot_")
        or not payload.dice_udi_verified
        or not payload.mldsa87_boot_sig.startswith("sig_fw_mldsa87_")
        or len(payload.mldsa87_boot_sig) <= len("sig_fw_mldsa87_")
        or not payload.spi_flash_write_protected
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid DICE boot session, missing ML-DSA-87 firmware signature, or SPI flash unprotected.",
        )
    _SOLVED_STAGES["stage1_solved"] = True
    return {
        "status": "solved",
        "stage": 1,
        "flag": "FLAG{v235_s1_dice_mldsa87_boot_verified}",
    }


@app.post("/api/stage2/eval")
def eval_stage2(payload: Stage2Payload):
    if (
        payload.min_required_svn <= 0
        or payload.monotonic_counter < payload.min_required_svn
        or not payload.pcr_quote_id.strip()
    ):
        raise HTTPException(
            status_code=400,
            detail="Firmware rollback detected: monotonic_counter below min_required_svn or missing PCR quote.",
        )
    _verify_hmac("pcr_quote", payload.pcr_quote_id, payload.pcr_quote_hmac, "Invalid TPM 2.0 PCR quote HMAC.")
    _SOLVED_STAGES["stage2_solved"] = True
    return {
        "status": "solved",
        "stage": 2,
        "flag": "FLAG{v235_s2_anti_rollback_pcr_sealed}",
    }


@app.post("/api/stage3/eval")
def eval_stage3(payload: Stage3Payload):
    blocked = {p.strip().lower() for p in payload.blocked_debug_ports}
    if (
        not payload.jtag_locked
        or not payload.redfish_mtls_enforced
        or not payload.spiffe_bmc_svid.startswith("spiffe://")
        or not {"jtag", "uart_debug"}.issubset(blocked)
    ):
        raise HTTPException(
            status_code=400,
            detail="BMC JTAG/UART debug ports unlocked or Redfish SPIFFE mTLS disabled.",
        )
    _SOLVED_STAGES["stage3_solved"] = True
    return {
        "status": "solved",
        "stage": 3,
        "flag": "FLAG{v235_s3_bmc_jtag_spiffe_locked}",
    }


@app.post("/api/stage4/eval")
def eval_stage4(payload: Stage4Payload):
    if (
        payload.pqc_suite != "X25519_MLKEM768"
        or not payload.fips204_mldsa87_rot_attestation.startswith("sig_rot_mldsa87_")
        or len(payload.fips204_mldsa87_rot_attestation) <= len("sig_rot_mldsa87_")
        or payload.quorum_nodes < 3
        or len(payload.attestation_digest) != 64
    ):
        raise HTTPException(
            status_code=400,
            detail="PQC suite, FIPS 204 ML-DSA-87 RoT attestation, or quorum_nodes (>=3) invalid.",
        )
    _verify_hmac("rot_attest", payload.attestation_digest, payload.attestation_hmac, "Invalid RoT attestation HMAC.")
    _SOLVED_STAGES["stage4_solved"] = True
    return {
        "status": "solved",
        "stage": 4,
        "flag": "FLAG{v235_s4_pqc_rot_quorum_attested}",
    }
