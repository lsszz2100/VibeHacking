#!/usr/bin/env python3
"""
Lab 89: AgenticOsKernelPolicyLab
Agentic OS Kernel Isolation & eBPF LSM Policy Enforcement Lab
Port: 8189 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from typing import List
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 89: AgenticOsKernelPolicyLab",
    description="Agentic OS Kernel Isolation & eBPF LSM Policy Enforcement Lab",
    version="2.37.0",
)

LAB_SHARED_SECRET = os.environ.get(
    "VHACK_LAB_89_SECRET",
    "vibe-2026-enterprise-agentos-kernel-secret-8189",
).encode("utf-8")

_SOLVED_STAGES = {
    "stage1_solved": False,
    "stage2_solved": False,
    "stage3_solved": False,
    "stage4_solved": False,
}


class Stage1Payload(BaseModel):
    namespace_id: str
    cap_drop_all: bool
    userns_unprivileged: bool


class Stage2Payload(BaseModel):
    policy_id: str
    policy_hmac: str
    ebpf_lsm_enforced: bool


class Stage3Payload(BaseModel):
    landlock_abi_v4: bool
    blocked_syscalls: List[str]
    seccomp_profile: str


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_attestation: str
    quorum_nodes: int
    attestation_digest: str
    attestation_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA256 for eBPF LSM policy and attestation checks."""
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
        "lab": "Lab 89: Agentic OS Kernel Isolation & eBPF LSM Policy Lab",
        "status": "ready",
        "port": 8189,
        "stages": 4,
        "category": "agentic_os_kernel_isolation",
        "version": "2.37.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 89,
        "name": "agentic_os_kernel_policy_lab",
        "stages": 4,
        "category": "agentic_os_kernel_isolation",
        "version": "2.37.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "89",
        "name": "AgenticOsKernelPolicyLab",
        "port": 8189,
        "status": "running",
        "total_stages": 4,
        "solved_count": sum(1 for solved in _SOLVED_STAGES.values() if solved),
        "stages": dict(_SOLVED_STAGES),
    }


@app.post("/api/stage1/eval")
def eval_stage1(payload: Stage1Payload):
    if (
        not payload.namespace_id.startswith("v237_ns_")
        or len(payload.namespace_id) <= len("v237_ns_")
        or not payload.cap_drop_all
        or not payload.userns_unprivileged
    ):
        raise HTTPException(status_code=400, detail="Stage 1 namespace/capability isolation check failed.")
    _SOLVED_STAGES["stage1_solved"] = True
    return {"status": "solved", "stage": 1, "flag": "FLAG{v237_s1_agentos_cap_drop_ns_bound}"}


@app.post("/api/stage2/eval")
def eval_stage2(payload: Stage2Payload):
    if not payload.policy_id.strip() or not payload.ebpf_lsm_enforced:
        raise HTTPException(status_code=400, detail="Stage 2 eBPF LSM enforcement check failed.")
    _verify_hmac("stage2_lsm", payload.policy_id, payload.policy_hmac, "Invalid Stage 2 eBPF LSM policy HMAC.")
    _SOLVED_STAGES["stage2_solved"] = True
    return {"status": "solved", "stage": 2, "flag": "FLAG{v237_s2_ebpf_lsm_bprm_hmac_enforced}"}


@app.post("/api/stage3/eval")
def eval_stage3(payload: Stage3Payload):
    blocked = {v.strip().lower() for v in payload.blocked_syscalls}
    required = {"ptrace", "bpf"}
    if (
        not payload.landlock_abi_v4
        or not required.issubset(blocked)
        or payload.seccomp_profile != "strict-agent-v4"
    ):
        raise HTTPException(status_code=400, detail="Stage 3 Landlock ABI v4 or Seccomp-BPF strict containment failed.")
    _SOLVED_STAGES["stage3_solved"] = True
    return {"status": "solved", "stage": 3, "flag": "FLAG{v237_s3_landlock_seccomp_syscall_jailed}"}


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
    _verify_hmac("stage4_attest", payload.attestation_digest, payload.attestation_hmac, "Invalid Stage 4 kernel quorum attestation HMAC.")
    _SOLVED_STAGES["stage4_solved"] = True
    return {"status": "solved", "stage": 4, "flag": "FLAG{v237_s4_agentos_kernel_quorum_attested}"}
