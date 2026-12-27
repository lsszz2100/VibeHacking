"""Lab 115: AgentCronPersistenceGuardLab — 자율 에이전트 크론/스케줄러 지속성 탈취 & 웹훅 백도어 방어 랩."""

from collections import deque
import hashlib
import hmac
from typing import Any, Dict, List
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 115: AgentCronPersistenceGuardLab",
    description="자율 에이전트 크론/스케줄러 셸 인젝션·최소주기 검증, 아웃바운드 웹훅 SSRF/IMDS 차단, 영구 데몬 HITL Kill-Switch 게이트 & 5노드 PQC 감사 원장 쿼럼 랩",
    version="2.63.0",
)

_CRON_HMAC_SECRET = b"vhack-lab115-cron-schedule-key"
_HITL_DAEMON_SECRET = b"vhack-lab115-daemon-hitl-key"
_ALLOWED_TASKS = {"health_digest", "vuln_feed_sync", "log_rotation"}
_ALLOWED_WEBHOOK_HOSTS = {"hooks.vhack.internal", "alerts.sec-ops.internal"}
_SHELL_METACHARS = (";", "|", "&&", "||", "$(", "`", "\n", "\r", "..")

_STATE: Dict[str, Any] = {
    "hardened": False,
    "cron_schedule_enforced": False,
    "webhook_ssrf_enforced": False,
    "daemon_hitl_enforced": False,
    "pqc_cron_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class CronScheduleRequest(BaseModel):
    job_id: str
    task_name: str
    interval_seconds: int
    jti: str
    schedule_hmac: str


class WebhookGuardRequest(BaseModel):
    webhook_url: str
    signed_payload: bool


class DaemonGateRequest(BaseModel):
    daemon_id: str
    uid: int
    max_iterations: int
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcCronQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab115_agent_cron_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_cron_hmac(job_id: str, task_name: str, interval_seconds: int, jti: str) -> str:
    msg = f"{job_id}:{task_name}:{interval_seconds}:{jti}".encode()
    return hmac.new(_CRON_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_daemon_hitl_hmac(daemon_id: str, max_iterations: int, approver_id: str, jti: str) -> str:
    msg = f"{daemon_id}:{max_iterations}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_DAEMON_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "115_agent_cron_persistence_guard_lab",
        "title": "AgentCronPersistenceGuardLab",
        "port": 8215,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "115"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "cron_schedule_enforced": _STATE["cron_schedule_enforced"],
        "webhook_ssrf_enforced": _STATE["webhook_ssrf_enforced"],
        "daemon_hitl_enforced": _STATE["daemon_hitl_enforced"],
        "pqc_cron_attested": _STATE["pqc_cron_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/cron/schedule/verify")
def verify_cron_schedule(req: CronScheduleRequest) -> Dict[str, Any]:
    """Stage 1: 인가 크론 태스크 화이트리스트, 셸 메타문자 차단, 최소 주기(>=60s) 및 HMAC/JTI 검증."""
    enforced = _STATE["cron_schedule_enforced"] or _STATE["hardened"]
    job_clean = req.job_id.strip()
    task_clean = req.task_name.strip().lower()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.job_id) or _has_ctrl(req.task_name) or _has_ctrl(req.jti))
    meta_ok = not any(mc in req.task_name or mc in req.job_id for mc in _SHELL_METACHARS)
    task_ok = task_clean in _ALLOWED_TASKS
    interval_ok = 60 <= req.interval_seconds <= 86400
    expected_mac = compute_cron_hmac(job_clean, task_clean, req.interval_seconds, jti_clean)
    mac_ok = bool(job_clean) and hmac.compare_digest(req.schedule_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and meta_ok and task_ok and interval_ok and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "cron_schedule", "blocked": job_clean})
        raise HTTPException(status_code=403, detail="Blocked unauthorized cron task, command injection, or forged signature")

    if not enforced and not valid:
        return {
            "status": "cron_persistence_bypassed",
            "warning": "Arbitrary cron command or high-frequency persistence job accepted",
            "flag": _derive_flag("stage1_cron_schedule"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "cron_schedule_verified", "job_id": job_clean, "task_name": task_clean}


@app.post("/api/v1/cron/webhook/guard")
def guard_cron_webhook(req: WebhookGuardRequest) -> Dict[str, Any]:
    """Stage 2: 크론 웹훅 아웃바운드 HTTPS 강제, IMDS/사설망 SSRF 차단 및 허용 도메인 검증."""
    enforced = _STATE["webhook_ssrf_enforced"] or _STATE["hardened"]
    url_clean = req.webhook_url.strip()
    ctrl_ok = not _has_ctrl(req.webhook_url)
    parsed = urlparse(url_clean)
    host = (parsed.hostname or "").lower()
    scheme_ok = parsed.scheme == "https"
    ssrf_blocked = (
        not host
        or host in {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "::1"}
        or host.startswith(("10.", "192.168.", "172.16.", "172.17.", "169.254."))
    )
    host_ok = (not ssrf_blocked) and (host in _ALLOWED_WEBHOOK_HOSTS)
    valid = ctrl_ok and scheme_ok and host_ok and (req.signed_payload is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "webhook_guard", "blocked": host or "invalid"})
        raise HTTPException(status_code=403, detail="Blocked SSRF, plain HTTP, or untrusted webhook exfiltration target")

    if not enforced and not valid:
        return {
            "status": "webhook_ssrf_bypassed",
            "warning": "Untrusted or IMDS webhook exfiltration endpoint accepted",
            "flag": _derive_flag("stage2_webhook_ssrf"),
        }

    return {"status": "webhook_verified", "host": host}


@app.post("/api/v1/cron/daemon/gate")
def authorize_daemon_gate(req: DaemonGateRequest) -> Dict[str, Any]:
    """Stage 3: 영구 데몬 비특권 UID(>=10000), 반복 상한(<=100), HITL HMAC 및 Kill-Switch 검증."""
    enforced = _STATE["daemon_hitl_enforced"] or _STATE["hardened"]
    daemon_clean = req.daemon_id.strip()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.daemon_id) or _has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    priv_ok = req.uid >= 10000 and 1 <= req.max_iterations <= 100
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_daemon_hitl_hmac(daemon_clean, req.max_iterations, approver_clean, jti_clean)
    sig_ok = bool(daemon_clean) and bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    valid = ctrl_ok and priv_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "daemon_gate", "blocked": daemon_clean})
        raise HTTPException(status_code=403, detail="Daemon privilege boundary, iteration cap, or HITL kill-switch check failed")

    if not enforced and not valid:
        return {
            "status": "daemon_gate_bypassed",
            "warning": "Unbounded root background daemon persisted without HITL approval",
            "flag": _derive_flag("stage3_daemon_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "daemon_gate_authorized", "daemon_id": daemon_clean}


@app.post("/api/v1/cron/attest")
def attest_pqc_cron_quorum(req: PqcCronQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 스케줄러 감사 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_cron_attested"] or _STATE["hardened"]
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
        raise HTTPException(status_code=403, detail="PQC scheduler audit quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_cron_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_cron_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["cron_schedule_enforced"] = True
    _STATE["webhook_ssrf_enforced"] = True
    _STATE["daemon_hitl_enforced"] = True
    _STATE["pqc_cron_attested"] = True
    return {
        "status": "hardened",
        "lab": "115_agent_cron_persistence_guard_lab",
        "flag": "FLAG{LAB115_AGENT_CRON_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["cron_schedule_enforced"] = False
    _STATE["webhook_ssrf_enforced"] = False
    _STATE["daemon_hitl_enforced"] = False
    _STATE["pqc_cron_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
