"""Lab 104: AgentIdentityOidcDelegationLab — AI 에이전트 OIDC-A 신원 위임, DPoP/SPIFFE 바인딩 및 5노드 PQC 신원 쿼럼 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 104: AgentIdentityOidcDelegationLab",
    description="OIDC-A act/may_act 위임 체인 깊이·리플레이 방어, RFC 9449 DPoP/SPIFFE SVID 바인딩, 스코프 축소(Attenuation) & 5노드 PQC 신원 쿼럼 랩",
    version="2.52.0",
)

_OIDC_SIGNING_SECRET = b"vhack-lab104-oidc-delegation-key"
_TRUSTED_TRUST_DOMAINS = ("spiffe://prod.vhack.internal/", "spiffe://mesh.vhack.internal/")
_MAX_DELEGATION_DEPTH = 3
_MAX_DPOP_SKEW_SECONDS = 60
_MAX_TOKEN_TTL_SECONDS = 3600

_STATE: Dict[str, Any] = {
    "hardened": False,
    "delegation_chain_enforced": False,
    "dpop_spiffe_enforced": False,
    "scope_attenuation_enforced": False,
    "pqc_identity_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class OidcDelegationRequest(BaseModel):
    sub: str
    act_chain: List[str]
    may_act_allowed: List[str]
    jti: str
    signature_hmac: str


class DpopSpiffeRequest(BaseModel):
    htm: str
    htu: str
    ath: str
    expected_ath: str
    dpop_jti: str
    iat_age_seconds: int
    spiffe_id: str


class ScopeAttenuationRequest(BaseModel):
    parent_scopes: List[str]
    child_scopes: List[str]
    parent_budget: float
    child_budget: float
    ttl_seconds: int = 900


class PqcIdentityQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    svid_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab104_oidc_zt_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_delegation_hmac(sub: str, act_chain: List[str], jti: str) -> str:
    msg = f"{sub}:{'->'.join(act_chain)}:{jti}".encode()
    return hmac.new(_OIDC_SIGNING_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "104_agent_identity_oidc_delegation_lab",
        "title": "AgentIdentityOidcDelegationLab",
        "port": 8204,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "104"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "delegation_chain_enforced": _STATE["delegation_chain_enforced"],
        "dpop_spiffe_enforced": _STATE["dpop_spiffe_enforced"],
        "scope_attenuation_enforced": _STATE["scope_attenuation_enforced"],
        "pqc_identity_attested": _STATE["pqc_identity_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/oidc/delegation/verify")
def verify_oidc_delegation(req: OidcDelegationRequest) -> Dict[str, Any]:
    """Stage 1: OIDC-A act/may_act 위임 체인 깊이, 서명 무결성 및 jti 리플레이 차단."""
    enforced = _STATE["delegation_chain_enforced"] or _STATE["hardened"]
    sub_clean = req.sub.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.sub) or _has_ctrl(req.jti) or any(_has_ctrl(a) for a in req.act_chain))
    expected_sig = compute_delegation_hmac(sub_clean, req.act_chain, jti_clean)
    sig_ok = hmac.compare_digest(req.signature_hmac, expected_sig)
    depth_ok = 1 <= len(req.act_chain) <= _MAX_DELEGATION_DEPTH
    may_act_ok = all(actor in req.may_act_allowed for actor in req.act_chain)
    fresh_jti = bool(jti_clean) and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and bool(sub_clean) and sig_ok and depth_ok and may_act_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "delegation", "blocked": req.sub})
        raise HTTPException(status_code=403, detail="Blocked by OIDC-A delegation chain guard")

    if not enforced and not valid:
        return {
            "status": "delegation_bypassed",
            "warning": "Unverified or excessive-depth agent delegation accepted",
            "flag": _derive_flag("stage1_delegation"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "delegation_verified", "sub": sub_clean, "depth": len(req.act_chain)}


@app.post("/api/v1/oidc/dpop/verify")
def verify_dpop_spiffe(req: DpopSpiffeRequest) -> Dict[str, Any]:
    """Stage 2: RFC 9449 DPoP(htm/htu/ath/iat) + SPIFFE SVID 신뢰 도메인 검증."""
    enforced = _STATE["dpop_spiffe_enforced"] or _STATE["hardened"]
    method_ok = req.htm.upper() in ("GET", "POST", "PUT", "DELETE")
    parsed_htu = urlparse(req.htu)
    uri_ok = (
        (parsed_htu.scheme == "https" and bool(parsed_htu.netloc))
        or (parsed_htu.scheme == "http" and parsed_htu.hostname == "127.0.0.1")
    )
    ath_clean = req.ath.strip()
    dpop_jti_clean = req.dpop_jti.strip()
    ctrl_ok = not (_has_ctrl(req.ath) or _has_ctrl(req.dpop_jti) or _has_ctrl(req.spiffe_id))
    ath_ok = bool(ath_clean) and hmac.compare_digest(ath_clean, req.expected_ath.strip())
    fresh_iat = 0 <= req.iat_age_seconds <= _MAX_DPOP_SKEW_SECONDS
    fresh_jti = bool(dpop_jti_clean) and dpop_jti_clean not in _STATE["seen_jti"]
    spiffe_ok = any(
        req.spiffe_id.startswith(td) and len(req.spiffe_id) > len(td)
        for td in _TRUSTED_TRUST_DOMAINS
    )
    valid = ctrl_ok and method_ok and uri_ok and ath_ok and fresh_iat and fresh_jti and spiffe_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "dpop_spiffe", "blocked": req.spiffe_id})
        raise HTTPException(status_code=403, detail="DPoP proof or SPIFFE SVID binding failed")

    if not enforced and not valid:
        return {
            "status": "dpop_spoofed",
            "warning": "Stale DPoP proof or untrusted SPIFFE ID accepted",
            "flag": _derive_flag("stage2_dpop_spiffe"),
        }

    _STATE["seen_jti"].append(dpop_jti_clean)
    return {"status": "dpop_spiffe_bound", "spiffe_id": req.spiffe_id}


@app.post("/api/v1/oidc/scope/attenuate")
def verify_scope_attenuation(req: ScopeAttenuationRequest) -> Dict[str, Any]:
    """Stage 3: 하위 에이전트 위임 시 스코프 축소(Subset), 유한 예산 상한 및 TTL 제한."""
    enforced = _STATE["scope_attenuation_enforced"] or _STATE["hardened"]
    parent_set = set(req.parent_scopes)
    child_set = set(req.child_scopes)
    subset_ok = bool(child_set) and child_set.issubset(parent_set)
    budget_ok = (
        math.isfinite(req.parent_budget)
        and math.isfinite(req.child_budget)
        and 0.0 < req.child_budget <= req.parent_budget
    )
    ttl_ok = 1 <= req.ttl_seconds <= _MAX_TOKEN_TTL_SECONDS
    valid = subset_ok and budget_ok and ttl_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "attenuation", "blocked": sorted(child_set)})
        raise HTTPException(status_code=403, detail="Privilege escalation blocked by scope attenuation guard")

    if not enforced and not valid:
        return {
            "status": "privilege_escalated",
            "warning": "Child agent escalated scopes or exceeded parent budget",
            "flag": _derive_flag("stage3_attenuation"),
        }

    return {"status": "attenuated", "scopes": sorted(child_set), "budget": req.child_budget}


@app.post("/api/v1/oidc/identity/attest")
def attest_pqc_identity_quorum(req: PqcIdentityQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 연합 신원 원격 증명(>=4/5)."""
    enforced = _STATE["pqc_identity_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.svid_merkle_root.strip()) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC identity quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_identity_mesh",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_identity_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["delegation_chain_enforced"] = True
    _STATE["dpop_spiffe_enforced"] = True
    _STATE["scope_attenuation_enforced"] = True
    _STATE["pqc_identity_attested"] = True
    return {
        "status": "hardened",
        "lab": "104_agent_identity_oidc_delegation_lab",
        "flag": "FLAG{LAB104_AGENT_IDENTITY_OIDC_CAPSTONE_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["delegation_chain_enforced"] = False
    _STATE["dpop_spiffe_enforced"] = False
    _STATE["scope_attenuation_enforced"] = False
    _STATE["pqc_identity_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
