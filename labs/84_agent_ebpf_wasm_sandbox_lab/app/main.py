#!/usr/bin/env python3
"""
Lab 84: AgentEbpfWasmSandboxLab
AI Agent Code Execution Sandbox, eBPF LSM & Wasmtime WASI Isolation Lab
Port: 8184 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from typing import List
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 84: AgentEbpfWasmSandboxLab",
    description="AI Agent Code Execution Sandbox & eBPF/Wasm Isolation Security Lab",
    version="2.34.0",
)

SANDBOX_SHARED_SECRET = os.environ.get(
    "VHACK_SANDBOX_SECRET",
    "vibe-2026-enterprise-agent-ebpf-wasm-sandbox-secret-8184",
).encode("utf-8")

_SOLVED_STAGES = {
    "stage1_solved": False,
    "stage2_solved": False,
    "stage3_solved": False,
    "stage4_solved": False,
}


class Stage1Payload(BaseModel):
    sandbox_session_id: str
    wasi_caps_minimized: bool
    landlock_enforced: bool
    no_host_network: bool
    memory_limit_mb: int


class Stage2Payload(BaseModel):
    seccomp_strict_mode: bool
    blocked_syscalls: List[str]
    policy_id: str
    policy_hmac: str


class Stage3Payload(BaseModel):
    fuel_limit_ok: bool
    bounds_check_enforced: bool
    stack_canary_token: str


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_sandbox_attestation: str
    quorum_nodes: int
    attestation_digest: str
    attestation_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA256 for eBPF/Wasm sandbox policies and attestations."""
    return hmac.new(
        SANDBOX_SHARED_SECRET,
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
        "lab": "Lab 84: AI Agent Code Execution Sandbox & eBPF/Wasm Isolation Lab",
        "status": "ready",
        "port": 8184,
        "stages": 4,
        "category": "ai_sandbox_ebpf_wasm_security",
        "version": "2.34.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 84,
        "name": "agent_ebpf_wasm_sandbox_lab",
        "stages": 4,
        "category": "ai_sandbox_ebpf_wasm_security",
        "version": "2.34.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "84",
        "name": "AgentEbpfWasmSandboxLab",
        "port": 8184,
        "status": "running",
        "total_stages": 4,
        "solved_count": sum(1 for solved in _SOLVED_STAGES.values() if solved),
        "stages": dict(_SOLVED_STAGES),
    }


@app.post("/api/stage1/eval")
def eval_stage1(payload: Stage1Payload):
    if (
        not payload.sandbox_session_id.startswith("wasm_sess_")
        or len(payload.sandbox_session_id) <= len("wasm_sess_")
        or not payload.wasi_caps_minimized
        or not payload.landlock_enforced
        or not payload.no_host_network
        or payload.memory_limit_mb <= 0
        or payload.memory_limit_mb > 512
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid Wasmtime session, excessive memory limit (>512MB), or Landlock/WASI isolation disabled.",
        )
    _SOLVED_STAGES["stage1_solved"] = True
    return {
        "status": "solved",
        "stage": 1,
        "flag": "FLAG{v234_s1_wasi_landlock_sandbox_locked}",
    }


@app.post("/api/stage2/eval")
def eval_stage2(payload: Stage2Payload):
    blocked = {s.strip().lower() for s in payload.blocked_syscalls}
    if (
        not payload.seccomp_strict_mode
        or not {"ptrace", "bpf"}.issubset(blocked)
        or not payload.policy_id.strip()
    ):
        raise HTTPException(
            status_code=400,
            detail="Seccomp strict mode or mandatory ptrace/bpf syscall blocks missing.",
        )
    _verify_hmac("ebpf_policy", payload.policy_id, payload.policy_hmac, "Invalid eBPF LSM policy HMAC signature.")
    _SOLVED_STAGES["stage2_solved"] = True
    return {
        "status": "solved",
        "stage": 2,
        "flag": "FLAG{v234_s2_seccomp_ebpf_syscall_enforced}",
    }


@app.post("/api/stage3/eval")
def eval_stage3(payload: Stage3Payload):
    if (
        not payload.fuel_limit_ok
        or not payload.bounds_check_enforced
        or not payload.stack_canary_token.startswith("canary_")
        or len(payload.stack_canary_token) <= len("canary_")
    ):
        raise HTTPException(
            status_code=400,
            detail="Wasm fuel metering, linear memory bounds check, or stack canary validation failed.",
        )
    _SOLVED_STAGES["stage3_solved"] = True
    return {
        "status": "solved",
        "stage": 3,
        "flag": "FLAG{v234_s3_wasm_fuel_memory_guarded}",
    }


@app.post("/api/stage4/eval")
def eval_stage4(payload: Stage4Payload):
    if (
        payload.pqc_suite != "X25519_MLKEM768"
        or not payload.fips204_mldsa87_sandbox_attestation.startswith("sig_sbox_mldsa87_")
        or len(payload.fips204_mldsa87_sandbox_attestation) <= len("sig_sbox_mldsa87_")
        or payload.quorum_nodes < 3
        or len(payload.attestation_digest) != 64
    ):
        raise HTTPException(
            status_code=400,
            detail="PQC suite, FIPS 204 ML-DSA-87 sandbox attestation, or quorum_nodes (>=3) invalid.",
        )
    _verify_hmac("sandbox_attest", payload.attestation_digest, payload.attestation_hmac, "Invalid sandbox attestation HMAC.")
    _SOLVED_STAGES["stage4_solved"] = True
    return {
        "status": "solved",
        "stage": 4,
        "flag": "FLAG{v234_s4_pqc_mldsa87_sandbox_attested}",
    }
