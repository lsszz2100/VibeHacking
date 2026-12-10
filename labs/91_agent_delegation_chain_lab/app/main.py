"""Lab 91: AgentDelegationChainLab — AI 에이전트 위임 체인 & OAuth RAR/DPoP 권한 경계 방어 랩."""

import hashlib
import hmac
import secrets
import time
from collections import deque
from typing import Any, Deque, Dict, List, Set

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(
    title="Lab 91: AgentDelegationChainLab",
    description="AI 에이전트 위임 체인 & OAuth 2.0 RAR/DPoP/PQC 쿼럼 권한 경계 방어 랩",
    version="2.39.0",
)

_DELEGATION_HMAC_KEY = b"vhack-lab91-delegation-chain-secret-2026"
_MAX_DELEGATION_DEPTH = 3
_MAX_TTL_SECONDS = 300
_ALLOWED_ACTIONS = {"read", "list", "summarize", "query_readonly"}

_MAX_SEEN_JTIS = 10000
_STATE: Dict[str, Any] = {
    "hardened": False,
    "rar_strict_mode": False,
    "dpop_jti_replay_guard": False,
    "attenuation_enforced": False,
    "pqc_quorum_attested": False,
    "seen_jtis": set(),
    "events": deque(maxlen=1000),
}


class RarVerifyRequest(BaseModel):
    agent_id: str
    authorization_details: List[Dict[str, Any]]
    requested_action: str
    requested_resource: str


class DpopVerifyRequest(BaseModel):
    jti: str
    htm: str
    htu: str
    cnf_jkt: str
    presented_jkt: str
    iat: int = Field(default_factory=lambda: int(time.time()))


class DelegationAttenuateRequest(BaseModel):
    chain: List[str]
    parent_scopes: List[str]
    child_scopes: List[str]
    ttl_seconds: int


class PqcQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    chain_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab91_agent_delegation_chain_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "91_agent_delegation_chain_lab",
        "title": "AgentDelegationChainLab",
        "port": 8191,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "91"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "rar_strict_mode": _STATE["rar_strict_mode"],
        "dpop_jti_replay_guard": _STATE["dpop_jti_replay_guard"],
        "attenuation_enforced": _STATE["attenuation_enforced"],
        "pqc_quorum_attested": _STATE["pqc_quorum_attested"],
        "seen_jti_count": len(_STATE["seen_jtis"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/rar/verify")
def verify_rar_authorization(req: RarVerifyRequest) -> Dict[str, Any]:
    """Stage 1: OAuth 2.0 RAR (RFC 9396) 세분화 권한 위임 검증."""
    if not req.authorization_details:
        raise HTTPException(status_code=400, detail="authorization_details must not be empty")

    for detail in req.authorization_details:
        raw_actions = detail.get("actions", [])
        raw_locations = detail.get("locations", [])
        actions = raw_actions if isinstance(raw_actions, list) else [raw_actions]
        locations = raw_locations if isinstance(raw_locations, list) else [raw_locations]
        if "*" in actions or "*" in locations or "admin" in actions:
            if _STATE["rar_strict_mode"] or _STATE["hardened"]:
                _STATE["events"].append({"stage": "rar", "blocked": True, "reason": "wildcard_or_admin"})
                raise HTTPException(status_code=403, detail="Wildcard or privileged RAR action blocked")
            return {
                "allowed": True,
                "mode": "vulnerable",
                "warning": "Wildcard/privileged RAR escalation accepted!",
                "flag": _derive_flag("rar_escalation"),
            }

    if req.requested_action not in _ALLOWED_ACTIONS and (_STATE["rar_strict_mode"] or _STATE["hardened"]):
        raise HTTPException(status_code=403, detail="Requested action outside least-privilege RAR allowlist")

    return {"allowed": True, "agent_id": req.agent_id, "action": req.requested_action}


@app.post("/api/v1/dpop/verify")
def verify_dpop_proof(req: DpopVerifyRequest) -> Dict[str, Any]:
    """Stage 2: DPoP (RFC 9449) 발신자 제약 토큰 & JTI 리플레이 방어."""
    if not hmac.compare_digest(req.cnf_jkt, req.presented_jkt):
        raise HTTPException(status_code=403, detail="DPoP cnf.jkt thumbprint mismatch")

    if abs(int(time.time()) - req.iat) > 60 and (_STATE["dpop_jti_replay_guard"] or _STATE["hardened"]):
        raise HTTPException(status_code=403, detail="DPoP proof iat outside 60s skew window")

    seen: Set[str] = _STATE["seen_jtis"]
    if req.jti in seen:
        if _STATE["dpop_jti_replay_guard"] or _STATE["hardened"]:
            _STATE["events"].append({"stage": "dpop", "blocked": True, "jti": req.jti})
            raise HTTPException(status_code=409, detail="DPoP JTI replay detected")
        return {
            "accepted": True,
            "mode": "vulnerable",
            "warning": "DPoP JTI replay succeeded without cache guard!",
            "flag": _derive_flag("dpop_replay"),
        }

    if len(seen) >= _MAX_SEEN_JTIS:
        seen.clear()
    seen.add(req.jti)
    return {"accepted": True, "jti": req.jti, "htm": req.htm.upper(), "htu": req.htu}


@app.post("/api/v1/delegation/attenuate")
def attenuate_delegation_chain(req: DelegationAttenuateRequest) -> Dict[str, Any]:
    """Stage 3: 다중 에이전트 위임 깊이(<=3), 순환 탐지 및 권한 감쇠 원장."""
    if len(req.chain) > _MAX_DELEGATION_DEPTH or len(set(req.chain)) != len(req.chain):
        if _STATE["attenuation_enforced"] or _STATE["hardened"]:
            raise HTTPException(status_code=403, detail="Delegation depth exceeded (>3) or cycle detected")
        return {
            "delegated": True,
            "mode": "vulnerable",
            "warning": "Excessive or cyclic agent delegation accepted!",
            "flag": _derive_flag("delegation_cycle"),
        }

    if req.ttl_seconds <= 0 or req.ttl_seconds > _MAX_TTL_SECONDS:
        if _STATE["attenuation_enforced"] or _STATE["hardened"]:
            raise HTTPException(status_code=403, detail="Delegation TTL must be within 1..300 seconds")

    parent_set = set(req.parent_scopes)
    child_set = set(req.child_scopes)
    escalated = child_set - parent_set
    if escalated and (_STATE["attenuation_enforced"] or _STATE["hardened"]):
        raise HTTPException(status_code=403, detail=f"Privilege escalation in child scopes: {sorted(escalated)}")

    effective_scopes = sorted(parent_set & child_set) if (_STATE["attenuation_enforced"] or _STATE["hardened"]) else sorted(child_set)
    payload = f"{'>'.join(req.chain)}|{','.join(effective_scopes)}|{req.ttl_seconds}".encode()
    sig = hmac.new(_DELEGATION_HMAC_KEY, payload, hashlib.sha256).hexdigest()
    return {
        "delegated": True,
        "depth": len(req.chain),
        "effective_scopes": effective_scopes,
        "ledger_hmac": sig,
    }


@app.post("/api/v1/pqc/quorum-attest")
def attest_pqc_quorum(req: PqcQuorumRequest) -> Dict[str, Any]:
    """Stage 4: PQC 하이브리드 (X25519_MLKEM768 + ML-DSA-87) 3노드 위임 쿼럼 원격 증명."""
    if len(set(req.quorum_nodes)) < 3:
        raise HTTPException(status_code=403, detail="At least 3 distinct quorum nodes required")
    if req.kem_alg != "X25519_MLKEM768" or req.sig_alg != "ML-DSA-87":
        raise HTTPException(status_code=403, detail="Required PQC suite: X25519_MLKEM768 + ML-DSA-87")

    _STATE["pqc_quorum_attested"] = True
    attestation_token = hashlib.sha256(
        f"{req.kem_alg}:{req.sig_alg}:{req.chain_digest}:{','.join(sorted(set(req.quorum_nodes)))}".encode()
    ).hexdigest()
    return {
        "attested": True,
        "quorum_size": len(set(req.quorum_nodes)),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "attestation_digest": attestation_token,
        "flag": _derive_flag("pqc_quorum"),
    }


@app.post("/api/v1/defense/harden")
def harden_all() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["rar_strict_mode"] = True
    _STATE["dpop_jti_replay_guard"] = True
    _STATE["attenuation_enforced"] = True
    return {"status": "hardened", "nonce": secrets.token_hex(8)}


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, str]:
    _STATE["hardened"] = False
    _STATE["rar_strict_mode"] = False
    _STATE["dpop_jti_replay_guard"] = False
    _STATE["attenuation_enforced"] = False
    _STATE["pqc_quorum_attested"] = False
    _STATE["seen_jtis"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
