"""Lab 100: SovereignAgentCenturyCapstoneLab — 소버린 AI 에이전트 제로 트러스트 100랩 캡스톤 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 100: SovereignAgentCenturyCapstoneLab",
    description="SPIFFE+TEE 통합 신원, OPA+DPoP 위임+eBPF 정책, 자율 복구 머클 원장 & 5노드 PQC 센츄리 봉인 캡스톤 랩",
    version="2.48.0",
)

_CENTURY_HMAC_KEY = b"vhack-lab100-sovereign-century-2026"
_TRUSTED_SPIFFE_PREFIX = "spiffe://vhack.sovereign/agent/"
_ALLOWED_EGRESS = {"vault.sovereign.local:443", "pdp.sovereign.local:8443"}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "identity_tee_enforced": False,
    "policy_delegation_enforced": False,
    "ledger_heal_enforced": False,
    "pqc_century_attested": False,
    "events": deque(maxlen=1000),
}


class SpiffeTeeAttestRequest(BaseModel):
    spiffe_id: str
    debug_mode: bool
    tcb_status: str = "UpToDate"
    quote_hmac: str


class ZeroTrustOpaEvalRequest(BaseModel):
    agent_id: str
    delegation_depth: int
    scopes: List[str]
    egress_target: str


class SelfHealingLedgerRequest(BaseModel):
    deployment_id: str
    drift_score: float
    prev_hash: str
    entry_digest: str


class PqcCenturySealRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    capstone_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab100_sovereign_century_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_quote_hmac(spiffe_id: str, tcb_status: str) -> str:
    msg = f"{spiffe_id}:{tcb_status}".encode()
    return hmac.new(_CENTURY_HMAC_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "100_sovereign_agent_century_capstone_lab",
        "title": "SovereignAgentCenturyCapstoneLab",
        "port": 8200,
        "milestone": "100_GOLDEN_LABS",
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "100"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "identity_tee_enforced": _STATE["identity_tee_enforced"],
        "policy_delegation_enforced": _STATE["policy_delegation_enforced"],
        "ledger_heal_enforced": _STATE["ledger_heal_enforced"],
        "pqc_century_attested": _STATE["pqc_century_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/century/spiffe-tee-attest")
def attest_spiffe_tee(req: SpiffeTeeAttestRequest) -> Dict[str, Any]:
    """Stage 1: SPIFFE SVID + 하드웨어 TEE 엔클레이브 통합 신원 증명."""
    enforced = _STATE["identity_tee_enforced"] or _STATE["hardened"]
    expected = _expected_quote_hmac(req.spiffe_id, req.tcb_status)
    valid = (
        req.spiffe_id.startswith(_TRUSTED_SPIFFE_PREFIX)
        and not req.debug_mode
        and req.tcb_status == "UpToDate"
        and hmac.compare_digest(req.quote_hmac, expected)
    )
    if not valid:
        reason = "SPIFFE+TEE attestation failed (untrusted SPIFFE ID, debug_mode, or quote HMAC mismatch)"
        if enforced:
            _STATE["events"].append({"stage": "spiffe_tee", "blocked": True, "spiffe_id": req.spiffe_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "attested": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("spiffe_tee_bypass"),
        }

    _STATE["events"].append({"stage": "spiffe_tee", "blocked": False, "spiffe_id": req.spiffe_id})
    return {"attested": True, "spiffe_id": req.spiffe_id}


@app.post("/api/v1/century/zero-trust-opa-eval")
def evaluate_zero_trust_opa(req: ZeroTrustOpaEvalRequest) -> Dict[str, Any]:
    """Stage 2: 위임 깊이(<=3) + 와일드카드 차단 + eBPF 이그레스 통합 제로 트러스트 평가."""
    enforced = _STATE["policy_delegation_enforced"] or _STATE["hardened"]
    has_wildcard = any("*" in s or s.strip().lower() == "admin:root" for s in req.scopes)
    valid = (
        1 <= req.delegation_depth <= 3
        and bool(req.scopes)
        and not has_wildcard
        and req.egress_target in _ALLOWED_EGRESS
    )
    if not valid:
        reason = "Zero-Trust OPA evaluation failed (delegation depth >3, wildcard scope, or unauthorized egress)"
        if enforced:
            _STATE["events"].append({"stage": "zero_trust_opa", "blocked": True, "agent_id": req.agent_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "allowed": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("zero_trust_opa_bypass"),
        }

    _STATE["events"].append({"stage": "zero_trust_opa", "blocked": False, "agent_id": req.agent_id})
    return {"allowed": True, "agent_id": req.agent_id, "egress_target": req.egress_target}


@app.post("/api/v1/century/self-healing-ledger")
def record_self_healing_ledger(req: SelfHealingLedgerRequest) -> Dict[str, Any]:
    """Stage 3: 카나리 드리프트 유한성 검증 & 불변 머클 원장 기록."""
    enforced = _STATE["ledger_heal_enforced"] or _STATE["hardened"]
    valid = (
        math.isfinite(req.drift_score)
        and 0.0 <= req.drift_score < 0.70
        and len(req.prev_hash) == 64
        and len(req.entry_digest) == 64
    )
    if not valid:
        reason = "Self-healing ledger rejected NaN/Inf drift, high drift (>=0.70), or broken Merkle link"
        if enforced:
            _STATE["events"].append({"stage": "healing_ledger", "blocked": True, "deployment_id": req.deployment_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "committed": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("healing_ledger_tamper"),
        }

    _STATE["events"].append({"stage": "healing_ledger", "blocked": False, "deployment_id": req.deployment_id})
    return {"committed": True, "deployment_id": req.deployment_id}


@app.post("/api/v1/pqc/century-sovereign-seal")
def seal_pqc_century(req: PqcCenturySealRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 5노드 소버린 센츄리 쿼럼 봉인."""
    enforced = _STATE["pqc_century_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    valid = (
        len(unique_nodes) >= 5
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.capstone_digest) == 64
    )
    if not valid:
        reason = "Century Sovereign PQC quorum requires >=5 unique nodes, X25519_MLKEM768, and ML-DSA-87"
        if enforced:
            raise HTTPException(status_code=403, detail=reason)
        return {
            "sealed": False,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("pqc_century_bypass"),
        }

    _STATE["pqc_century_attested"] = True
    _STATE["events"].append({"stage": "pqc_century_seal", "blocked": False, "quorum_size": len(unique_nodes)})
    return {
        "sealed": True,
        "milestone": "100_GOLDEN_LABS",
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "flag": _derive_flag("pqc_century_verified"),
    }


@app.post("/api/v1/harden")
def harden() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["identity_tee_enforced"] = True
    _STATE["policy_delegation_enforced"] = True
    _STATE["ledger_heal_enforced"] = True
    _STATE["pqc_century_attested"] = True
    return {"status": "hardened", "lab": 100}


@app.post("/api/v1/reset")
def reset() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["identity_tee_enforced"] = False
    _STATE["policy_delegation_enforced"] = False
    _STATE["ledger_heal_enforced"] = False
    _STATE["pqc_century_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset", "lab": 100}
