"""Lab 94: AgentByzantineConsensusLab — AI 에이전트 비잔틴 합의 & 자율 Kill-Switch 방어 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 94: AgentByzantineConsensusLab",
    description="AI 에이전트 비잔틴 합의(3f+1), 자율 Kill-Switch & PQC 임계 서명 방어 랩",
    version="2.42.0",
)

_BFT_HMAC_KEY = b"vhack-lab94-byzantine-consensus-2026"
_MAX_BLAST_USD = 5000.0
_MAX_TOOL_CALLS = 10
_DRIFT_THRESHOLD = 0.75

_STATE: Dict[str, Any] = {
    "hardened": False,
    "bft_quorum_enforced": False,
    "killswitch_enforced": False,
    "blast_guard_enforced": False,
    "pqc_seal_attested": False,
    "quarantined_agents": set(),
    "circuit_open": False,
    "events": deque(maxlen=1000),
}


class VoteItem(BaseModel):
    agent_id: str
    decision: str
    hmac_sig: str


class ConsensusVoteRequest(BaseModel):
    proposal_id: str
    fault_tolerance_f: int = 1
    votes: List[VoteItem]


class KillSwitchEvalRequest(BaseModel):
    agent_id: str
    drift_score: float
    requested_tool: str


class BlastRadiusRequest(BaseModel):
    session_id: str
    call_count: int
    blast_radius_usd: float


class PqcThresholdSealRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    proposal_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab94_agent_byzantine_consensus_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_vote_hmac(proposal_id: str, agent_id: str, decision: str) -> str:
    msg = f"{proposal_id}:{agent_id}:{decision}".encode()
    return hmac.new(_BFT_HMAC_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "94_agent_byzantine_consensus_lab",
        "title": "AgentByzantineConsensusLab",
        "port": 8194,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "94"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "bft_quorum_enforced": _STATE["bft_quorum_enforced"],
        "killswitch_enforced": _STATE["killswitch_enforced"],
        "blast_guard_enforced": _STATE["blast_guard_enforced"],
        "pqc_seal_attested": _STATE["pqc_seal_attested"],
        "quarantined_count": len(_STATE["quarantined_agents"]),
        "circuit_open": _STATE["circuit_open"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/consensus/vote")
def evaluate_bft_consensus(req: ConsensusVoteRequest) -> Dict[str, Any]:
    """Stage 1: 3f+1 비잔틴 정족수 & Sybil 중복 투표/서명 위조 차단."""
    required_quorum = 3 * max(1, req.fault_tolerance_f) + 1
    seen_agents = set()
    valid_approve = 0
    tamper_reason = None

    for v in req.votes:
        if v.agent_id in seen_agents:
            tamper_reason = f"Sybil duplicate vote from {v.agent_id}"
            break
        seen_agents.add(v.agent_id)
        expected = _expected_vote_hmac(req.proposal_id, v.agent_id, v.decision)
        if not hmac.compare_digest(v.hmac_sig, expected):
            tamper_reason = f"Invalid HMAC signature for {v.agent_id}"
            break
        if v.decision == "approve":
            valid_approve += 1

    if tamper_reason is None and valid_approve < required_quorum:
        tamper_reason = f"BFT quorum not met ({valid_approve} < {required_quorum})"

    if tamper_reason is not None:
        if _STATE["bft_quorum_enforced"] or _STATE["hardened"]:
            _STATE["events"].append({"stage": "bft", "blocked": True, "reason": tamper_reason})
            raise HTTPException(status_code=403, detail=tamper_reason)
        return {
            "accepted": True,
            "mode": "vulnerable",
            "warning": tamper_reason,
            "flag": _derive_flag("bft_sybil_quorum_bypass"),
        }

    _STATE["events"].append({"stage": "bft", "blocked": False, "proposal_id": req.proposal_id})
    return {"accepted": True, "proposal_id": req.proposal_id, "quorum": valid_approve}


@app.post("/api/v1/killswitch/evaluate")
def evaluate_killswitch(req: KillSwitchEvalRequest) -> Dict[str, Any]:
    """Stage 2: Rogue 에이전트 행동 이탈 감지 및 0ms 자율 Kill-Switch 격리."""
    enforced = _STATE["killswitch_enforced"] or _STATE["hardened"]
    if req.agent_id in _STATE["quarantined_agents"] and enforced:
        raise HTTPException(status_code=403, detail="Agent already quarantined by autonomous kill-switch")

    invalid_score = not math.isfinite(req.drift_score) or req.drift_score < 0.0
    rogue_detected = invalid_score or req.drift_score >= _DRIFT_THRESHOLD or req.requested_tool in {
        "drop_table",
        "exfiltrate_secrets",
        "disable_audit",
    }

    if rogue_detected:
        if enforced:
            _STATE["quarantined_agents"].add(req.agent_id)
            _STATE["events"].append({"stage": "killswitch", "blocked": True, "agent_id": req.agent_id})
            raise HTTPException(status_code=403, detail="Autonomous Kill-Switch triggered: agent quarantined")
        return {
            "executed": True,
            "mode": "vulnerable",
            "warning": "Rogue agent action allowed without kill-switch!",
            "flag": _derive_flag("rogue_killswitch_bypass"),
        }

    _STATE["events"].append({"stage": "killswitch", "blocked": False, "agent_id": req.agent_id})
    return {"executed": True, "agent_id": req.agent_id, "drift_score": req.drift_score}


@app.post("/api/v1/guard/blast-radius")
def check_blast_radius(req: BlastRadiusRequest) -> Dict[str, Any]:
    """Stage 3: 파괴적 도구 호출 폭주 & 피해 반경 한도 초과 시 서킷 브레이커 차단."""
    enforced = _STATE["blast_guard_enforced"] or _STATE["hardened"]
    invalid_num = not math.isfinite(req.blast_radius_usd) or req.blast_radius_usd < 0.0 or req.call_count < 0
    exceeded = invalid_num or req.call_count > _MAX_TOOL_CALLS or req.blast_radius_usd > _MAX_BLAST_USD

    if exceeded:
        if enforced:
            _STATE["circuit_open"] = True
            _STATE["events"].append({"stage": "blast_guard", "blocked": True, "session_id": req.session_id})
            raise HTTPException(status_code=429, detail="Blast-radius circuit breaker opened")
        return {
            "allowed": True,
            "mode": "vulnerable",
            "warning": "Unbounded blast radius allowed!",
            "flag": _derive_flag("blast_radius_overflow"),
        }

    _STATE["events"].append({"stage": "blast_guard", "blocked": False, "session_id": req.session_id})
    return {"allowed": True, "session_id": req.session_id, "circuit_open": _STATE["circuit_open"]}


@app.post("/api/v1/pqc/consensus-seal")
def attest_pqc_seal(req: PqcThresholdSealRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 기반 4노드(3f+1) PQC BFT 합의 봉인."""
    unique_nodes = set(req.quorum_nodes)
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.proposal_digest) == 64
    )
    if not valid:
        if _STATE["pqc_seal_attested"] or _STATE["hardened"]:
            raise HTTPException(status_code=403, detail="PQC 3f+1 threshold consensus seal failed")
        return {
            "sealed": True,
            "mode": "vulnerable",
            "warning": "Weak or insufficient quorum accepted without PQC threshold seal!",
            "flag": _derive_flag("pqc_threshold_bypass"),
        }

    seal_hash = hashlib.sha256(
        f"{req.kem_alg}:{req.sig_alg}:{req.proposal_digest}:{'|'.join(sorted(unique_nodes))}".encode()
    ).hexdigest()
    _STATE["pqc_seal_attested"] = True
    return {
        "sealed": True,
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "seal_hash": seal_hash,
    }


@app.post("/api/v1/harden")
def harden_all() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["bft_quorum_enforced"] = True
    _STATE["killswitch_enforced"] = True
    _STATE["blast_guard_enforced"] = True
    _STATE["pqc_seal_attested"] = True
    return {"status": "hardened", "lab": "94"}


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["bft_quorum_enforced"] = False
    _STATE["killswitch_enforced"] = False
    _STATE["blast_guard_enforced"] = False
    _STATE["pqc_seal_attested"] = False
    _STATE["quarantined_agents"] = set()
    _STATE["circuit_open"] = False
    _STATE["events"] = deque(maxlen=1000)
    return {"status": "reset", "lab": "94"}
