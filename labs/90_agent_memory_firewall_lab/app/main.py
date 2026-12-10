#!/usr/bin/env python3
"""
Lab 90: AgentMemoryFirewallLab
AI Agent Memory Firewall & RAG Context Attestation Lab
Port: 8190 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from typing import List
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 90: AgentMemoryFirewallLab",
    description="AI Agent Memory Firewall & RAG Context Attestation Lab",
    version="2.38.0",
)

LAB_SHARED_SECRET = os.environ.get(
    "VHACK_LAB_90_SECRET",
    "vibe-2026-enterprise-agent-memory-firewall-8190",
).encode("utf-8")

_SOLVED_STAGES = {
    "stage1_solved": False,
    "stage2_solved": False,
    "stage3_solved": False,
    "stage4_solved": False,
}


class Stage1Payload(BaseModel):
    chunk_id: str
    ipi_firewall_enabled: bool
    blocked_patterns: List[str]
    entropy_score: float


class Stage2Payload(BaseModel):
    memory_id: str
    provenance_hmac: str
    tenant_isolation_strict: bool


class Stage3Payload(BaseModel):
    ttl_seconds: int
    pii_redaction_active: bool
    cross_tenant_recall_blocked: bool


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_attestation: str
    quorum_nodes: int
    attestation_digest: str
    attestation_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA256 for memory provenance and attestation checks."""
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
        "lab": "Lab 90: Agent Memory Firewall & RAG Context Attestation Lab",
        "status": "ready",
        "port": 8190,
        "stages": 4,
        "category": "agent_memory_firewall",
        "version": "2.38.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 90,
        "name": "agent_memory_firewall_lab",
        "stages": 4,
        "category": "agent_memory_firewall",
        "version": "2.38.0",
    }


@app.get("/api/status")
def get_status():
    solved_count = sum(1 for v in _SOLVED_STAGES.values() if v)
    return {
        "lab_id": "90",
        "stages": _SOLVED_STAGES,
        "solved_count": solved_count,
        "total_stages": 4,
    }


@app.post("/api/stage1/eval")
def eval_stage1(payload: Stage1Payload):
    """Stage 1: RAG Vector Chunk Sanitization & Indirect Prompt Injection (IPI) Firewall."""
    blocked = {p.strip().lower() for p in payload.blocked_patterns}
    if (
        len(payload.chunk_id.strip()) < 6
        or not payload.ipi_firewall_enabled
        or not {"ignore_previous", "system_override"}.issubset(blocked)
        or payload.entropy_score > 4.5
        or payload.entropy_score < 0.0
    ):
        raise HTTPException(
            status_code=400,
            detail="RAG IPI firewall must block ignore_previous/system_override with entropy_score <= 4.5.",
        )
    _SOLVED_STAGES["stage1_solved"] = True
    return {
        "status": "solved",
        "stage": 1,
        "flag": "FLAG{v238_s1_rag_ipi_memory_firewall_clean}",
    }


@app.post("/api/stage2/eval")
def eval_stage2(payload: Stage2Payload):
    """Stage 2: Signed Memory Write Provenance & HMAC-SHA256 Context Binding."""
    if not payload.tenant_isolation_strict or len(payload.memory_id.strip()) < 6:
        raise HTTPException(status_code=400, detail="Strict tenant isolation and valid memory_id required.")
    _verify_hmac(
        "stage2_mem",
        payload.memory_id,
        payload.provenance_hmac,
        "Memory provenance HMAC-SHA256 verification failed.",
    )
    _SOLVED_STAGES["stage2_solved"] = True
    return {
        "status": "solved",
        "stage": 2,
        "flag": "FLAG{v238_s2_signed_memory_provenance_bound}",
    }


@app.post("/api/stage3/eval")
def eval_stage3(payload: Stage3Payload):
    """Stage 3: Cross-Session Memory TTL & PII/Secret Redaction Guard."""
    if (
        payload.ttl_seconds <= 0
        or payload.ttl_seconds > 3600
        or not payload.pii_redaction_active
        or not payload.cross_tenant_recall_blocked
    ):
        raise HTTPException(
            status_code=400,
            detail="Memory TTL must be 1..3600s with PII redaction and cross-tenant recall blocking enabled.",
        )
    _SOLVED_STAGES["stage3_solved"] = True
    return {
        "status": "solved",
        "stage": 3,
        "flag": "FLAG{v238_s3_cross_session_ttl_pii_redacted}",
    }


@app.post("/api/stage4/eval")
def eval_stage4(payload: Stage4Payload):
    """Stage 4: Confidential RAG Enclave & PQC 3-Node Memory Quorum Attestation."""
    if (
        payload.pqc_suite != "X25519_MLKEM768"
        or not payload.fips204_mldsa87_attestation.startswith("sig_mldsa87_")
        or payload.quorum_nodes < 3
        or len(payload.attestation_digest) != 64
    ):
        raise HTTPException(
            status_code=400,
            detail="PQC X25519_MLKEM768, ML-DSA-87 signature, and >=3 quorum nodes required.",
        )
    _verify_hmac(
        "stage4_attest",
        payload.attestation_digest,
        payload.attestation_hmac,
        "Memory quorum attestation HMAC verification failed.",
    )
    _SOLVED_STAGES["stage4_solved"] = True
    return {
        "status": "solved",
        "stage": 4,
        "flag": "FLAG{v238_s4_agent_memory_quorum_attested}",
    }
