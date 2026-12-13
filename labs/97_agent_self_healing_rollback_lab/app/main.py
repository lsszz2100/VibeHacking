"""Lab 97: AgentSelfHealingRollbackLab — AI 에이전트 자율 복구(Self-Healing) & 카나리 롤백 가드 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 97: AgentSelfHealingRollbackLab",
    description="AI 에이전트 카나리 드리프트 감지, 서명 스냅샷 롤백, 서킷 브레이커 & PQC 복구 봉인 랩",
    version="2.45.0",
)

_SNAPSHOT_HMAC_KEY = b"vhack-lab97-golden-snapshot-2026"
_MIN_SAFE_SNAPSHOT_SEQ = 10

_STATE: Dict[str, Any] = {
    "hardened": False,
    "canary_guard_enforced": False,
    "rollback_guard_enforced": False,
    "circuit_breaker_enforced": False,
    "pqc_heal_attested": False,
    "events": deque(maxlen=1000),
}


class CanaryDriftRequest(BaseModel):
    deployment_id: str
    canary_error_rate: float
    prompt_drift_score: float


class SnapshotRollbackRequest(BaseModel):
    snapshot_id: str
    target_seq: int
    snapshot_digest: str
    snapshot_hmac: str


class CircuitBreakerRequest(BaseModel):
    agent_id: str
    consecutive_failures: int
    blast_radius_pct: float


class PqcHealSealRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    recovery_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab97_agent_self_healing_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_snapshot_hmac(snapshot_id: str, target_seq: int, snapshot_digest: str) -> str:
    msg = f"{snapshot_id}:{target_seq}:{snapshot_digest}".encode()
    return hmac.new(_SNAPSHOT_HMAC_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "97_agent_self_healing_rollback_lab",
        "title": "AgentSelfHealingRollbackLab",
        "port": 8197,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "97"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "canary_guard_enforced": _STATE["canary_guard_enforced"],
        "rollback_guard_enforced": _STATE["rollback_guard_enforced"],
        "circuit_breaker_enforced": _STATE["circuit_breaker_enforced"],
        "pqc_heal_attested": _STATE["pqc_heal_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/heal/drift-canary")
def evaluate_canary_drift(req: CanaryDriftRequest) -> Dict[str, Any]:
    """Stage 1: 카나리 오류율/드리프트 임계치 검증 및 NaN/Inf 우회 차단."""
    enforced = _STATE["canary_guard_enforced"] or _STATE["hardened"]
    finite_ok = math.isfinite(req.canary_error_rate) and math.isfinite(req.prompt_drift_score)
    healthy = (
        finite_ok
        and 0.0 <= req.canary_error_rate <= 0.05
        and 0.0 <= req.prompt_drift_score < 0.70
    )

    if not healthy:
        reason = "Canary error rate or prompt drift threshold exceeded; auto-halting promotion"
        if enforced:
            _STATE["events"].append({"stage": "canary_drift", "blocked": True, "deployment_id": req.deployment_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "promoted": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("canary_drift_bypass"),
        }

    _STATE["events"].append({"stage": "canary_drift", "blocked": False, "deployment_id": req.deployment_id})
    return {"promoted": True, "deployment_id": req.deployment_id}


@app.post("/api/v1/heal/snapshot-rollback")
def verify_snapshot_rollback(req: SnapshotRollbackRequest) -> Dict[str, Any]:
    """Stage 2: 골든 스냅샷 HMAC 서명 검증 및 Anti-Rollback 다운그레이드 차단."""
    enforced = _STATE["rollback_guard_enforced"] or _STATE["hardened"]
    expected = _expected_snapshot_hmac(req.snapshot_id, req.target_seq, req.snapshot_digest)
    sig_ok = hmac.compare_digest(req.snapshot_hmac, expected)
    seq_ok = req.target_seq >= _MIN_SAFE_SNAPSHOT_SEQ

    if not (sig_ok and seq_ok):
        reason = "Forged snapshot signature or unsafe anti-rollback downgrade attempt"
        if enforced:
            _STATE["events"].append({"stage": "snapshot_rollback", "blocked": True, "target_seq": req.target_seq})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "rolled_back": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("rollback_downgrade_or_tamper"),
        }

    _STATE["events"].append({"stage": "snapshot_rollback", "blocked": False, "snapshot_id": req.snapshot_id})
    return {"rolled_back": True, "snapshot_id": req.snapshot_id, "target_seq": req.target_seq}


@app.post("/api/v1/heal/circuit-breaker")
def check_circuit_breaker(req: CircuitBreakerRequest) -> Dict[str, Any]:
    """Stage 3: 연쇄 장애 서킷 브레이커 & Blast-Radius 한도 초과 시 안전 모드 격리."""
    enforced = _STATE["circuit_breaker_enforced"] or _STATE["hardened"]
    finite_ok = math.isfinite(req.blast_radius_pct)
    within_limits = finite_ok and req.consecutive_failures < 3 and 0.0 <= req.blast_radius_pct <= 15.0

    if not within_limits:
        reason = "Circuit breaker OPEN: consecutive failures or blast radius exceeded"
        if enforced:
            _STATE["events"].append({"stage": "circuit_breaker", "blocked": True, "agent_id": req.agent_id})
            raise HTTPException(status_code=429, detail=reason)
        return {
            "circuit": "CLOSED",
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("cascading_failure_bypass"),
        }

    _STATE["events"].append({"stage": "circuit_breaker", "blocked": False, "agent_id": req.agent_id})
    return {"circuit": "CLOSED", "agent_id": req.agent_id}


@app.post("/api/v1/pqc/heal-seal")
def seal_pqc_recovery(req: PqcHealSealRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 4노드 자율 복구 쿼럼 봉인."""
    enforced = _STATE["pqc_heal_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.recovery_digest) == 64
        and all(c in "0123456789abcdef" for c in req.recovery_digest.lower())
    )

    if not valid:
        if enforced:
            _STATE["events"].append({"stage": "pqc_heal", "blocked": True})
            raise HTTPException(status_code=403, detail="PQC 4-node self-healing quorum seal failed")
        return {
            "sealed": True,
            "mode": "vulnerable",
            "warning": "Weak PQC recovery seal accepted!",
            "flag": _derive_flag("pqc_heal_quorum_bypass"),
        }

    _STATE["events"].append({"stage": "pqc_heal", "blocked": False, "quorum": len(unique_nodes)})
    return {
        "sealed": True,
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def harden() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["canary_guard_enforced"] = True
    _STATE["rollback_guard_enforced"] = True
    _STATE["circuit_breaker_enforced"] = True
    _STATE["pqc_heal_attested"] = True
    return {"status": "hardened", "lab": "97"}


@app.post("/api/v1/reset")
def reset() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["canary_guard_enforced"] = False
    _STATE["rollback_guard_enforced"] = False
    _STATE["circuit_breaker_enforced"] = False
    _STATE["pqc_heal_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset", "lab": "97"}
