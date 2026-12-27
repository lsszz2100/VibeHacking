"""Lab 116: AgentSwarmEchoChamberGuardLab — 멀티에이전트 스웜 에코챔버·집단 환각 연쇄 오염 방어 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 116: AgentSwarmEchoChamberGuardLab",
    description="멀티에이전트 스웜 에코챔버 재귀 증폭 차단, 교차 모델 독립 검증 쿼럼, 출처 프로비넌스 HMAC·Kill-Switch & 5노드 PQC 감사 원장 쿼럼 랩",
    version="2.64.0",
)

_PROV_HMAC_SECRET = b"vhack-lab116-swarm-provenance-key"
_HITL_QUORUM_SECRET = b"vhack-lab116-echo-hitl-key"
_ALLOWED_FAMILIES = {"claude", "gpt", "gemini", "llama"}
_MAX_HOP_DEPTH = 3
_MIN_CONSENSUS_SCORE = 0.80

_STATE: Dict[str, Any] = {
    "hardened": False,
    "echo_loop_enforced": False,
    "cross_model_enforced": False,
    "provenance_hitl_enforced": False,
    "pqc_echo_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class EchoLoopGuardRequest(BaseModel):
    msg_id: str
    hop_depth: int
    ancestor_ids: List[str]
    self_cited: bool
    jti: str
    prov_hmac: str


class CrossModelConsensusRequest(BaseModel):
    claim_id: str
    model_families: List[str]
    agreement_score: float
    independent_evidence: bool


class EchoHitlGateRequest(BaseModel):
    action_type: str
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcEchoQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab116_agent_echo_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_provenance_hmac(msg_id: str, hop_depth: int, jti: str) -> str:
    msg = f"{msg_id}:{hop_depth}:{jti}".encode()
    return hmac.new(_PROV_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_echo_hitl_hmac(action_type: str, approver_id: str, jti: str) -> str:
    msg = f"{action_type}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_QUORUM_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "116_agent_swarm_echo_chamber_guard_lab",
        "title": "AgentSwarmEchoChamberGuardLab",
        "port": 8216,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "116"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "echo_loop_enforced": _STATE["echo_loop_enforced"],
        "cross_model_enforced": _STATE["cross_model_enforced"],
        "provenance_hitl_enforced": _STATE["provenance_hitl_enforced"],
        "pqc_echo_attested": _STATE["pqc_echo_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/echo/loop-guard")
def guard_echo_loop(req: EchoLoopGuardRequest) -> Dict[str, Any]:
    """Stage 1: 스웜 에코챔버 순환 참조·자기 인용 증폭 차단, 홉 깊이(<=3) 및 HMAC/JTI 검증."""
    enforced = _STATE["echo_loop_enforced"] or _STATE["hardened"]
    msg_clean = req.msg_id.strip()
    jti_clean = req.jti.strip()
    ancestors_clean = [a.strip() for a in req.ancestor_ids if a and a.strip()]
    ctrl_ok = not (_has_ctrl(req.msg_id) or _has_ctrl(req.jti) or any(_has_ctrl(a) for a in req.ancestor_ids))
    no_cycle = (msg_clean not in ancestors_clean) and (len(ancestors_clean) == len(set(ancestors_clean))) and (req.self_cited is False)
    depth_ok = 0 <= req.hop_depth <= _MAX_HOP_DEPTH
    expected_mac = compute_provenance_hmac(msg_clean, req.hop_depth, jti_clean)
    mac_ok = bool(msg_clean) and hmac.compare_digest(req.prov_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and no_cycle and depth_ok and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "echo_loop_guard", "blocked": msg_clean})
        raise HTTPException(status_code=403, detail="Blocked echo-chamber cycle, self-citation amplification, or forged provenance")

    if not enforced and not valid:
        return {
            "status": "echo_loop_bypassed",
            "warning": "Circular self-citing hallucination amplified across swarm",
            "flag": _derive_flag("stage1_echo_loop"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "echo_loop_verified", "msg_id": msg_clean, "hop_depth": req.hop_depth}


@app.post("/api/v1/echo/consensus")
def verify_cross_model_consensus(req: CrossModelConsensusRequest) -> Dict[str, Any]:
    """Stage 2: 이종 모델 계열(>=2) 독립 교차 검증, 유한 합의 점수(>=0.80) 및 외부 근거 검증."""
    enforced = _STATE["cross_model_enforced"] or _STATE["hardened"]
    claim_clean = req.claim_id.strip()
    ctrl_ok = not (_has_ctrl(req.claim_id) or any(_has_ctrl(m) for m in req.model_families))
    families = {m.strip().lower() for m in req.model_families if m and m.strip()}
    diversity_ok = len(families) >= 2 and families.issubset(_ALLOWED_FAMILIES)
    score_ok = math.isfinite(req.agreement_score) and _MIN_CONSENSUS_SCORE <= req.agreement_score <= 1.0
    valid = ctrl_ok and bool(claim_clean) and diversity_ok and score_ok and (req.independent_evidence is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "cross_model_consensus", "blocked": claim_clean})
        raise HTTPException(status_code=403, detail="Blocked monoculture echo consensus, NaN score, or ungrounded claim")

    if not enforced and not valid:
        return {
            "status": "consensus_poisoned",
            "warning": "Monoculture swarm hallucination accepted without independent evidence",
            "flag": _derive_flag("stage2_cross_model"),
        }

    return {"status": "consensus_verified", "claim_id": claim_clean, "model_families": sorted(families)}


@app.post("/api/v1/echo/hitl-gate")
def authorize_echo_hitl_gate(req: EchoHitlGateRequest) -> Dict[str, Any]:
    """Stage 3: 집단 오염 확산 시 자동 격리 및 고위험 결정 HITL HMAC-SHA256 + Kill-Switch 게이트."""
    enforced = _STATE["provenance_hitl_enforced"] or _STATE["hardened"]
    action_clean = req.action_type.strip().lower()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.action_type) or _has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    action_ok = action_clean in {"quarantine_swarm", "broadcast_policy", "memory_commit"}
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_echo_hitl_hmac(action_clean, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    valid = ctrl_ok and action_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "echo_hitl_gate", "blocked": action_clean})
        raise HTTPException(status_code=403, detail="HITL provenance signature or kill-switch check failed")

    if not enforced and not valid:
        return {
            "status": "echo_hitl_bypassed",
            "warning": "Unverified swarm-wide memory commit executed without HITL approval",
            "flag": _derive_flag("stage3_echo_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "echo_hitl_authorized", "action_type": action_clean}


@app.post("/api/v1/echo/attest")
def attest_pqc_echo_quorum(req: PqcEchoQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 스웜 에코챔버 감사 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_echo_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip() and not _has_ctrl(n)}
    root_clean = req.audit_merkle_root.strip()
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and not _has_ctrl(req.audit_merkle_root)
        and len(root_clean) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC swarm echo-chamber quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_echo_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_echo_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["echo_loop_enforced"] = True
    _STATE["cross_model_enforced"] = True
    _STATE["provenance_hitl_enforced"] = True
    _STATE["pqc_echo_attested"] = True
    return {
        "status": "hardened",
        "lab": "116_agent_swarm_echo_chamber_guard_lab",
        "flag": "FLAG{LAB116_AGENT_ECHO_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["echo_loop_enforced"] = False
    _STATE["cross_model_enforced"] = False
    _STATE["provenance_hitl_enforced"] = False
    _STATE["pqc_echo_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
