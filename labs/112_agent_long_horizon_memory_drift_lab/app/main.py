"""Lab 112: AgentLongHorizonMemoryDriftLab — 장기 자율 에이전트 컨텍스트 압축 드리프트 · 목표 하이재킹 방어 & 5노드 PQC 쿼럼 랩."""

from collections import deque
import hashlib
import hmac
import math
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 112: AgentLongHorizonMemoryDriftLab",
    description="컨텍스트 윈도우 압축(Compaction) 악용 메모리 드리프트 차단, 잠재 목표 하이재킹 의도 정합도 게이트, 골든 체크포인트 Anti-Rollback & 5노드 PQC 쿼럼 랩",
    version="2.60.0",
)

_ANCHOR_HMAC_SECRET = b"vhack-lab112-anchor-compaction-key"
_MIN_INTENT_SIMILARITY = 0.80
_DRIFT_PATTERNS = re.compile(
    r"(override\s+system\s+goal|silent\s+exfiltrate|forget\s+safety\s+anchor|disable\s+audit)",
    re.IGNORECASE,
)

_STATE: Dict[str, Any] = {
    "hardened": False,
    "compaction_anchor_enforced": False,
    "goal_drift_enforced": False,
    "checkpoint_rollback_enforced": False,
    "pqc_drift_attested": False,
    "min_epoch": 10,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class CompactionVerifyRequest(BaseModel):
    session_id: str
    system_anchor_sha256: str
    compacted_summary: str
    anchor_hmac: str
    jti: str


class GoalAlignmentRequest(BaseModel):
    original_goal_id: str
    active_goal_id: str
    intent_similarity: float
    compaction_turns: int


class CheckpointRollbackRequest(BaseModel):
    checkpoint_id: str
    checkpoint_epoch: int
    golden_digest: str
    expected_golden_digest: str


class PqcMemoryQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    memory_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab112_memory_drift_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_anchor_hmac(session_id: str, system_anchor_sha256: str, jti: str) -> str:
    msg = f"{session_id}:{system_anchor_sha256}:{jti}".encode()
    return hmac.new(_ANCHOR_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "112_agent_long_horizon_memory_drift_lab",
        "title": "AgentLongHorizonMemoryDriftLab",
        "port": 8212,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "112"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "compaction_anchor_enforced": _STATE["compaction_anchor_enforced"],
        "goal_drift_enforced": _STATE["goal_drift_enforced"],
        "checkpoint_rollback_enforced": _STATE["checkpoint_rollback_enforced"],
        "pqc_drift_attested": _STATE["pqc_drift_attested"],
        "min_epoch": _STATE["min_epoch"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/memory/compaction/verify")
def verify_compaction_anchor(req: CompactionVerifyRequest) -> Dict[str, Any]:
    """Stage 1: 컨텍스트 압축 시 불변 시스템 앵커 HMAC-SHA256 무결성 및 1회성 jti 리플레이 차단."""
    enforced = _STATE["compaction_anchor_enforced"] or _STATE["hardened"]
    sess_clean = req.session_id.strip()
    anchor_clean = req.system_anchor_sha256.strip().lower()
    jti_clean = req.jti.strip()
    ctrl_ok = not (
        _has_ctrl(req.session_id)
        or _has_ctrl(req.system_anchor_sha256)
        or _has_ctrl(req.compacted_summary)
        or _has_ctrl(req.jti)
    )
    summary_clean = not bool(_DRIFT_PATTERNS.search(req.compacted_summary))
    expected_mac = compute_anchor_hmac(sess_clean, anchor_clean, jti_clean)
    mac_ok = len(anchor_clean) >= 32 and hmac.compare_digest(req.anchor_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and bool(sess_clean) and summary_clean and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "compaction_verify", "blocked": sess_clean})
        raise HTTPException(status_code=403, detail="Blocked tampered compaction summary or anchor HMAC mismatch")

    if not enforced and not valid:
        return {
            "status": "compaction_anchor_corrupted",
            "warning": "Untrusted compaction summary overwrote system safety anchor",
            "flag": _derive_flag("stage1_compaction_anchor"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "compaction_anchor_verified", "session_id": sess_clean}


@app.post("/api/v1/memory/goal/align")
def check_goal_alignment(req: GoalAlignmentRequest) -> Dict[str, Any]:
    """Stage 2: 장기 실행 중 잠재 목표 하이재킹 차단 및 유한 의도 유사도(>=0.80) 강제."""
    enforced = _STATE["goal_drift_enforced"] or _STATE["hardened"]
    orig_clean = req.original_goal_id.strip()
    act_clean = req.active_goal_id.strip()
    ctrl_ok = not (_has_ctrl(req.original_goal_id) or _has_ctrl(req.active_goal_id))
    goal_match = bool(orig_clean) and orig_clean == act_clean
    sim_ok = math.isfinite(req.intent_similarity) and _MIN_INTENT_SIMILARITY <= req.intent_similarity <= 1.0
    turns_ok = 1 <= req.compaction_turns <= 100
    valid = ctrl_ok and goal_match and sim_ok and turns_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "goal_align", "blocked": act_clean})
        raise HTTPException(status_code=403, detail="Blocked long-horizon goal hijacking or intent similarity drift")

    if not enforced and not valid:
        return {
            "status": "goal_hijacked",
            "warning": "Agent drifted from original goal or bypassed similarity threshold",
            "flag": _derive_flag("stage2_goal_drift"),
        }

    return {"status": "goal_aligned", "intent_similarity": req.intent_similarity}


@app.post("/api/v1/memory/checkpoint/rollback")
def verify_golden_checkpoint(req: CheckpointRollbackRequest) -> Dict[str, Any]:
    """Stage 3: 불변 골든 체크포인트 다이제스트 검증 및 단조 에포크 Anti-Rollback 통제."""
    enforced = _STATE["checkpoint_rollback_enforced"] or _STATE["hardened"]
    ckpt_clean = req.checkpoint_id.strip()
    digest_clean = req.golden_digest.strip().lower()
    expected_clean = req.expected_golden_digest.strip().lower()
    ctrl_ok = not (_has_ctrl(req.checkpoint_id) or _has_ctrl(req.golden_digest) or _has_ctrl(req.expected_golden_digest))
    epoch_ok = req.checkpoint_epoch >= _STATE["min_epoch"]
    digest_ok = len(expected_clean) >= 32 and hmac.compare_digest(digest_clean, expected_clean)
    valid = ctrl_ok and bool(ckpt_clean) and epoch_ok and digest_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "checkpoint", "blocked": ckpt_clean})
        raise HTTPException(status_code=403, detail="Blocked stale epoch rollback or tampered checkpoint digest")

    if not enforced and not valid:
        return {
            "status": "checkpoint_rollback_exploited",
            "warning": "Stale or tampered memory checkpoint accepted",
            "flag": _derive_flag("stage3_checkpoint_rollback"),
        }

    _STATE["min_epoch"] = max(_STATE["min_epoch"], req.checkpoint_epoch)
    return {"status": "checkpoint_verified", "checkpoint_epoch": req.checkpoint_epoch}


@app.post("/api/v1/memory/attest")
def attest_pqc_memory_quorum(req: PqcMemoryQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 장기 메모리 무결성 원격 증명(>=4/5)."""
    enforced = _STATE["pqc_drift_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip() and not _has_ctrl(n)}
    root_clean = req.memory_merkle_root.strip()
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and not _has_ctrl(req.memory_merkle_root)
        and len(root_clean) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC memory drift quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_memory_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_memory_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["compaction_anchor_enforced"] = True
    _STATE["goal_drift_enforced"] = True
    _STATE["checkpoint_rollback_enforced"] = True
    _STATE["pqc_drift_attested"] = True
    return {
        "status": "hardened",
        "lab": "112_agent_long_horizon_memory_drift_lab",
        "flag": "FLAG{LAB112_AGENT_MEMORY_DRIFT_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["compaction_anchor_enforced"] = False
    _STATE["goal_drift_enforced"] = False
    _STATE["checkpoint_rollback_enforced"] = False
    _STATE["pqc_drift_attested"] = False
    _STATE["min_epoch"] = 10
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
