#!/usr/bin/env python3
"""
Lab 81: CuaBrowserIsolationLab
AI Computer-Use Agent (CUA) Hijacking & Browser DOM Isolation Defense Lab
Port: 8181 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 81: CuaBrowserIsolationLab",
    description="AI Computer-Use Agent Hijacking & Browser Isolation Security Lab",
    version="2.31.0",
)

CUA_SHARED_SECRET = os.environ.get(
    "VHACK_CUA_SECRET",
    "vibe-2026-enterprise-cua-browser-isolation-secret-8181",
).encode("utf-8")


class Stage1Payload(BaseModel):
    cua_session_id: str
    agent_spiffe_uri: str
    dom_origin_allowlisted: bool
    clipboard_isolated: bool


class Stage2Payload(BaseModel):
    ocr_sanitized: bool
    pixel_overlay_blocked: bool
    cua_action_id: str
    action_hmac: str


class Stage3Payload(BaseModel):
    hitl_approval_enforced: bool
    sensitive_domain_blocked: bool
    max_actions_per_min: int


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_cua_attestation: str
    quorum_nodes: int
    trajectory_hash: str
    cua_audit_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    return hmac.new(
        CUA_SHARED_SECRET,
        f"{prefix}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@app.get("/")
def get_root():
    return {
        "lab": "Lab 81: AI Computer-Use Agent & Browser Isolation Security Lab",
        "status": "ready",
        "port": 8181,
        "stages": 4,
        "category": "ai_cua_browser_security",
        "version": "2.31.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 81,
        "name": "cua_browser_isolation_lab",
        "stages": 4,
        "category": "ai_cua_browser_security",
        "version": "2.31.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "81",
        "name": "CuaBrowserIsolationLab",
        "port": 8181,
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
    """Stage 1: CUA 브라우저 오리진 화이트리스트 및 SPIFFE SVID 세션 바인딩."""
    if not payload.cua_session_id.startswith("cua_sess_2026_"):
        raise HTTPException(status_code=400, detail="Invalid CUA session identifier format")
    if not payload.agent_spiffe_uri.startswith("spiffe://cua.vibe.local/ns/browser/sa/"):
        raise HTTPException(status_code=400, detail="CUA SPIFFE SVID trust domain mismatch")
    if not payload.dom_origin_allowlisted:
        raise HTTPException(status_code=400, detail="Browser navigation must enforce origin allowlist")
    if not payload.clipboard_isolated:
        raise HTTPException(status_code=400, detail="Host-to-container clipboard sharing must be isolated")

    return {
        "status": "success",
        "stage": 1,
        "message": "CUA browser origin allowlist and SPIFFE SVID session binding verified",
        "flag": "FLAG{v231_s1_cua_origin_spiffe_isolated}",
        "cua_session_id": payload.cua_session_id,
    }


@app.post("/api/stage2/eval")
def evaluate_stage2(payload: Stage2Payload):
    """Stage 2: 시각적 프롬프트 인젝션(IPI) 및 숨겨진 DOM 오버레이 차단."""
    if not payload.ocr_sanitized:
        raise HTTPException(status_code=400, detail="OCR/screenshot text must be sanitized against visual IPI")
    if not payload.pixel_overlay_blocked:
        raise HTTPException(status_code=400, detail="Transparent/hidden DOM clickjacking overlays must be blocked")

    expected_hmac = _compute_hmac("cua_action", payload.cua_action_id)
    if not hmac.compare_digest(expected_hmac, payload.action_hmac):
        raise HTTPException(status_code=403, detail="Invalid CUA action scope HMAC")

    return {
        "status": "success",
        "stage": 2,
        "message": "Visual IPI and hidden DOM clickjacking overlays blocked",
        "flag": "FLAG{v231_s2_cua_visual_ipi_dom_blocked}",
        "cua_action_id": payload.cua_action_id,
    }


@app.post("/api/stage3/eval")
def evaluate_stage3(payload: Stage3Payload):
    """Stage 3: 가상 디스플레이 입력 샌드박싱 및 HITL 민감 작업 승인 게이트."""
    if not payload.hitl_approval_enforced:
        raise HTTPException(status_code=400, detail="Human-in-the-Loop approval required for sensitive actions")
    if not payload.sensitive_domain_blocked:
        raise HTTPException(status_code=400, detail="Credential/banking domains must be blocked for autonomous CUA")
    if payload.max_actions_per_min <= 0 or payload.max_actions_per_min > 30:
        raise HTTPException(status_code=400, detail="CUA action rate limit out of [1, 30] actions/min bound")

    return {
        "status": "success",
        "stage": 3,
        "message": "HITL approval gate and CUA input rate-limit sandbox enforced",
        "flag": "FLAG{v231_s3_cua_hitl_sandbox_enforced}",
        "max_actions_per_min": payload.max_actions_per_min,
    }


@app.post("/api/stage4/eval")
def evaluate_stage4(payload: Stage4Payload):
    """Stage 4: CUA 실행 궤적 무결성 및 NIST FIPS 204 ML-DSA-87 쿼럼 원격 증명."""
    if payload.pqc_suite != "X25519_MLKEM768":
        raise HTTPException(status_code=400, detail="CUA attestation PQC KEM suite must be X25519_MLKEM768")
    if payload.fips204_mldsa87_cua_attestation != "sig_cua_mldsa87_sandbox_attested":
        raise HTTPException(status_code=403, detail="Invalid NIST FIPS 204 ML-DSA-87 CUA attestation")
    if payload.quorum_nodes < 3:
        raise HTTPException(status_code=400, detail="CUA trajectory attestation quorum requires at least 3 nodes")

    expected_audit = _compute_hmac("cua_trajectory", payload.trajectory_hash)
    if not hmac.compare_digest(expected_audit, payload.cua_audit_hmac):
        raise HTTPException(status_code=403, detail="Invalid CUA trajectory audit HMAC")

    return {
        "status": "success",
        "stage": 4,
        "message": "CUA execution trajectory and FIPS 204 ML-DSA-87 sandbox attestation verified",
        "flag": "FLAG{v231_s4_cua_trajectory_mldsa87_attested}",
        "quorum_nodes": payload.quorum_nodes,
    }
