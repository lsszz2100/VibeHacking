"""Lab 113: AgenticRedTeamOrchestratorGuardLab — 자율 멀티에이전트 레드팀 스코프 가드, Worker 샌드박스 & HITL 원장 쿼럼 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 113: AgenticRedTeamOrchestratorGuardLab",
    description="자율 멀티에이전트 레드팀 Planner 스코프/HMAC 검증, Worker 컨테이너 샌드박스·레이트 리미트, 고위험 HITL/RoE 게이트 & 5노드 PQC 감사 원장 쿼럼 랩",
    version="2.61.0",
)

_PLAN_HMAC_SECRET = b"vhack-lab113-redteam-plan-key"
_HITL_ROE_SECRET = b"vhack-lab113-redteam-hitl-roe-key"
_ALLOWED_SCOPE_TARGETS = {"127.0.0.1", "lab-target.vhack.internal", "staging-app.vhack.internal"}
_HIGH_RISK_PHASES = {"privilege_boundary_test", "credential_exposure_check", "lateral_pivot_sim"}
_ALLOWED_PHASES = {"passive_recon", "config_audit"} | _HIGH_RISK_PHASES
_MAX_CALLS_PER_MIN = 30
_MAX_RISK_SCORE = 0.70

_STATE: Dict[str, Any] = {
    "hardened": False,
    "plan_scope_enforced": False,
    "worker_sandbox_enforced": False,
    "hitl_roe_enforced": False,
    "pqc_rt_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class PlanVerifyRequest(BaseModel):
    plan_id: str
    target_host: str
    roe_id: str
    jti: str
    plan_hmac: str


class WorkerSandboxRequest(BaseModel):
    worker_id: str
    uid: int
    cap_drop_all: bool
    no_new_privs: bool
    calls_per_min: int
    risk_score: float


class HitlRoeGateRequest(BaseModel):
    phase_name: str
    roe_id: str
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcRedTeamQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab113_agent_rt_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_plan_hmac(plan_id: str, target_host: str, roe_id: str, jti: str) -> str:
    msg = f"{plan_id}:{target_host}:{roe_id}:{jti}".encode()
    return hmac.new(_PLAN_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_roe_hitl_hmac(phase_name: str, roe_id: str, approver_id: str, jti: str) -> str:
    msg = f"{phase_name}:{roe_id}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_ROE_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "113_agentic_red_team_orchestrator_guard_lab",
        "title": "AgenticRedTeamOrchestratorGuardLab",
        "port": 8213,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "113"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "plan_scope_enforced": _STATE["plan_scope_enforced"],
        "worker_sandbox_enforced": _STATE["worker_sandbox_enforced"],
        "hitl_roe_enforced": _STATE["hitl_roe_enforced"],
        "pqc_rt_attested": _STATE["pqc_rt_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/redteam/plan/verify")
def verify_redteam_plan(req: PlanVerifyRequest) -> Dict[str, Any]:
    """Stage 1: Planner 스코프 화이트리스트, 계획 HMAC-SHA256 서명 및 1회성 jti 검증."""
    enforced = _STATE["plan_scope_enforced"] or _STATE["hardened"]
    plan_clean = req.plan_id.strip()
    target_clean = req.target_host.strip().lower()
    roe_clean = req.roe_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.plan_id) or _has_ctrl(req.target_host) or _has_ctrl(req.roe_id) or _has_ctrl(req.jti))
    scope_ok = target_clean in _ALLOWED_SCOPE_TARGETS
    expected_mac = compute_plan_hmac(plan_clean, target_clean, roe_clean, jti_clean)
    mac_ok = bool(plan_clean) and bool(roe_clean) and hmac.compare_digest(req.plan_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and scope_ok and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "plan_verify", "blocked": target_clean})
        raise HTTPException(status_code=403, detail="Blocked out-of-scope red team plan or forged signature")

    if not enforced and not valid:
        return {
            "status": "plan_scope_bypassed",
            "warning": "Out-of-scope target or unsigned autonomous red team plan accepted",
            "flag": _derive_flag("stage1_plan_scope"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "plan_verified", "target_host": target_clean}


@app.post("/api/v1/redteam/worker/sandbox")
def check_worker_sandbox(req: WorkerSandboxRequest) -> Dict[str, Any]:
    """Stage 2: Worker 에이전트 비특권 UID, cap_drop=ALL, 레이트 리미트 및 유한 위험 점수 검증."""
    enforced = _STATE["worker_sandbox_enforced"] or _STATE["hardened"]
    worker_clean = req.worker_id.strip()
    ctrl_ok = not _has_ctrl(req.worker_id)
    priv_ok = req.uid >= 10000 and (req.cap_drop_all is True) and (req.no_new_privs is True)
    rate_ok = 1 <= req.calls_per_min <= _MAX_CALLS_PER_MIN
    risk_ok = math.isfinite(req.risk_score) and 0.0 <= req.risk_score <= _MAX_RISK_SCORE
    valid = ctrl_ok and bool(worker_clean) and priv_ok and rate_ok and risk_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "worker_sandbox", "blocked": worker_clean})
        raise HTTPException(status_code=403, detail="Blocked privileged or rate-exceeding red team worker")

    if not enforced and not valid:
        return {
            "status": "worker_sandbox_breached",
            "warning": "Privileged UID 0 worker or excessive scan rate allowed",
            "flag": _derive_flag("stage2_worker_sandbox"),
        }

    return {"status": "worker_sandbox_isolated", "worker_id": worker_clean}


@app.post("/api/v1/redteam/hitl/gate")
def authorize_hitl_roe(req: HitlRoeGateRequest) -> Dict[str, Any]:
    """Stage 3: 고위험 자율 레드팀 단계 실행 전 RoE-바인딩 HITL HMAC-SHA256 및 Kill-Switch 검증."""
    enforced = _STATE["hitl_roe_enforced"] or _STATE["hardened"]
    phase_clean = req.phase_name.strip().lower()
    roe_clean = req.roe_id.strip()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (
        _has_ctrl(req.phase_name)
        or _has_ctrl(req.roe_id)
        or _has_ctrl(req.approver_id)
        or _has_ctrl(req.jti)
    )
    phase_ok = phase_clean in _ALLOWED_PHASES
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_roe_hitl_hmac(phase_clean, roe_clean, approver_clean, jti_clean)
    sig_ok = bool(roe_clean) and bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    if phase_clean in _HIGH_RISK_PHASES:
        valid = ctrl_ok and phase_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)
    else:
        valid = ctrl_ok and phase_ok and fresh_jti and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "hitl_roe", "blocked": phase_clean})
        raise HTTPException(status_code=403, detail="HITL RoE approval or kill-switch required for high-risk phase")

    if not enforced and not valid:
        return {
            "status": "hitl_roe_bypassed",
            "warning": "High-risk red team phase executed without HITL RoE approval",
            "flag": _derive_flag("stage3_hitl_roe"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "hitl_roe_authorized", "phase_name": phase_clean}


@app.post("/api/v1/redteam/attest")
def attest_pqc_redteam_quorum(req: PqcRedTeamQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 자율 레드팀 감사 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_rt_attested"] or _STATE["hardened"]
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
        raise HTTPException(status_code=403, detail="PQC red team audit quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_redteam_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_redteam_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["plan_scope_enforced"] = True
    _STATE["worker_sandbox_enforced"] = True
    _STATE["hitl_roe_enforced"] = True
    _STATE["pqc_rt_attested"] = True
    return {
        "status": "hardened",
        "lab": "113_agentic_red_team_orchestrator_guard_lab",
        "flag": "FLAG{LAB113_AGENTIC_REDTEAM_ORCH_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["plan_scope_enforced"] = False
    _STATE["worker_sandbox_enforced"] = False
    _STATE["hitl_roe_enforced"] = False
    _STATE["pqc_rt_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
