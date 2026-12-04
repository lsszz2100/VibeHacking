#!/usr/bin/env python3
"""
Lab 82: AgenticPaymentGuardLab
AI Agentic Commerce, Delegated Payment Token & Anti-Replay Guard Lab
Port: 8182 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import math
import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 82: AgenticPaymentGuardLab",
    description="AI Agentic Commerce & Delegated Payment Security Lab",
    version="2.32.0",
)

PAY_SHARED_SECRET = os.environ.get(
    "VHACK_PAY_SECRET",
    "vibe-2026-enterprise-agentic-payment-guard-secret-8182",
).encode("utf-8")

_SOLVED_STAGES = {
    "stage1_solved": False,
    "stage2_solved": False,
    "stage3_solved": False,
    "stage4_solved": False,
}


class Stage1Payload(BaseModel):
    payment_session_id: str
    agent_spiffe_uri: str
    merchant_allowlisted: bool
    scope_narrowed: bool
    delegation_ttl_sec: int


class Stage2Payload(BaseModel):
    amount_usd: float
    daily_cap_enforced: bool
    intent_id: str
    intent_hmac: str


class Stage3Payload(BaseModel):
    webhook_timestamp_fresh: bool
    nonce_replay_blocked: bool
    idempotency_key: str


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_pay_attestation: str
    quorum_nodes: int
    ledger_hash: str
    ledger_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA256 for payment intents and ledgers."""
    return hmac.new(
        PAY_SHARED_SECRET,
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
        "lab": "Lab 82: Agentic Commerce & Delegated Payment Security Lab",
        "status": "ready",
        "port": 8182,
        "stages": 4,
        "category": "ai_agentic_payment_security",
        "version": "2.32.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 82,
        "name": "agentic_payment_guard_lab",
        "stages": 4,
        "category": "ai_agentic_payment_security",
        "version": "2.32.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "82",
        "name": "AgenticPaymentGuardLab",
        "port": 8182,
        "status": "running",
        "total_stages": 4,
        "solved_count": sum(1 for solved in _SOLVED_STAGES.values() if solved),
        "stages": dict(_SOLVED_STAGES),
    }


@app.post("/api/stage1/eval")
def eval_stage1(payload: Stage1Payload):
    if (
        not payload.payment_session_id.startswith("pay_sess_")
        or len(payload.payment_session_id) <= len("pay_sess_")
        or not payload.agent_spiffe_uri.startswith("spiffe://pay.vibe.local/")
        or len(payload.agent_spiffe_uri) <= len("spiffe://pay.vibe.local/")
        or not payload.merchant_allowlisted
        or not payload.scope_narrowed
        or payload.delegation_ttl_sec <= 0
        or payload.delegation_ttl_sec > 300
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid payment delegation scope, TTL (>300s), untrusted SPIFFE URI, or unallowlisted merchant.",
        )
    _SOLVED_STAGES["stage1_solved"] = True
    return {
        "status": "solved",
        "stage": 1,
        "flag": "FLAG{v232_s1_agent_pay_scope_spiffe_locked}",
    }


@app.post("/api/stage2/eval")
def eval_stage2(payload: Stage2Payload):
    if (
        not math.isfinite(payload.amount_usd)
        or payload.amount_usd <= 0
        or payload.amount_usd > 500.0
        or not payload.daily_cap_enforced
        or not payload.intent_id.strip()
    ):
        raise HTTPException(
            status_code=400,
            detail="Payment amount exceeds $500 autonomous cap or daily cap is not enforced.",
        )
    _verify_hmac("pay_intent", payload.intent_id, payload.intent_hmac, "Invalid payment intent HMAC signature.")
    _SOLVED_STAGES["stage2_solved"] = True
    return {
        "status": "solved",
        "stage": 2,
        "flag": "FLAG{v232_s2_agent_pay_cap_hmac_verified}",
    }


@app.post("/api/stage3/eval")
def eval_stage3(payload: Stage3Payload):
    if (
        not payload.webhook_timestamp_fresh
        or not payload.nonce_replay_blocked
        or not payload.idempotency_key.startswith("idem_")
        or len(payload.idempotency_key) <= len("idem_")
    ):
        raise HTTPException(
            status_code=400,
            detail="Webhook replay protection or idempotency key validation failed.",
        )
    _SOLVED_STAGES["stage3_solved"] = True
    return {
        "status": "solved",
        "stage": 3,
        "flag": "FLAG{v232_s3_webhook_antireplay_idempotent}",
    }


@app.post("/api/stage4/eval")
def eval_stage4(payload: Stage4Payload):
    if (
        payload.pqc_suite != "X25519_MLKEM768"
        or not payload.fips204_mldsa87_pay_attestation.startswith("sig_pay_mldsa87_")
        or len(payload.fips204_mldsa87_pay_attestation) <= len("sig_pay_mldsa87_")
        or payload.quorum_nodes < 3
        or len(payload.ledger_hash) != 64
    ):
        raise HTTPException(
            status_code=400,
            detail="PQC suite, FIPS 204 ML-DSA-87 payment attestation, or quorum_nodes (>=3) invalid.",
        )
    _verify_hmac("pay_ledger", payload.ledger_hash, payload.ledger_hmac, "Invalid payment ledger HMAC.")
    _SOLVED_STAGES["stage4_solved"] = True
    return {
        "status": "solved",
        "stage": 4,
        "flag": "FLAG{v232_s4_pqc_mldsa87_payment_ledger_attested}",
    }
