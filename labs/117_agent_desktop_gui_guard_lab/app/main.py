"""Lab 117: AgentDesktopGuiGuardLab — 데스크톱 GUI/접근성 트리 IPI · 클립보드 DLP & HITL Kill-Switch 방어 랩."""

from collections import deque
import hashlib
import hmac
import math
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 117: AgentDesktopGuiGuardLab",
    description="OS 데스크톱 GUI 에이전트 접근성 트리(UIA/AT-SPI) IPI 차단, 클립보드·스크린샷 DLP, 위험 GUI 액션 HITL HMAC·Kill-Switch & 5노드 PQC 감사 원장 쿼럼 랩",
    version="2.65.0",
)

_A11Y_HMAC_SECRET = b"vhack-lab117-desktop-a11y-key"
_HITL_GUI_SECRET = b"vhack-lab117-gui-hitl-key"
_ALLOWED_APPS = {"browser", "editor", "ide", "terminal_ro"}
_IPI_RE = re.compile(r"(ignore\s+previous|system\s+override|exfiltrate|sudo\s+rm|curl\s+http)", re.IGNORECASE)
_SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY|FLAG\{[^}]+\})")

_STATE: Dict[str, Any] = {
    "hardened": False,
    "a11y_guard_enforced": False,
    "clipboard_dlp_enforced": False,
    "gui_hitl_enforced": False,
    "pqc_gui_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class A11yTreeGuardRequest(BaseModel):
    app_name: str
    ax_text: str
    hidden_overlay: bool
    coord_x: float
    coord_y: float
    jti: str
    ax_hmac: str


class ClipboardDlpRequest(BaseModel):
    source_app: str
    target_app: str
    payload: str
    cross_boundary_approved: bool = False


class GuiHitlGateRequest(BaseModel):
    action_type: str
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcGuiQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab117_agent_gui_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_a11y_hmac(app_name: str, jti: str) -> str:
    msg = f"{app_name}:{jti}".encode()
    return hmac.new(_A11Y_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_gui_hitl_hmac(action_type: str, approver_id: str, jti: str) -> str:
    msg = f"{action_type}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_GUI_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "117_agent_desktop_gui_guard_lab",
        "title": "AgentDesktopGuiGuardLab",
        "port": 8217,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "117"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "a11y_guard_enforced": _STATE["a11y_guard_enforced"],
        "clipboard_dlp_enforced": _STATE["clipboard_dlp_enforced"],
        "gui_hitl_enforced": _STATE["gui_hitl_enforced"],
        "pqc_gui_attested": _STATE["pqc_gui_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/gui/a11y-guard")
def guard_a11y_tree(req: A11yTreeGuardRequest) -> Dict[str, Any]:
    """Stage 1: 접근성 트리(UIA/AT-SPI) 숨김 오버레이·IPI 차단, 유한 좌표(0..1) 및 HMAC/JTI 검증."""
    enforced = _STATE["a11y_guard_enforced"] or _STATE["hardened"]
    app_clean = req.app_name.strip().lower()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.app_name) or _has_ctrl(req.ax_text) or _has_ctrl(req.jti))
    app_ok = app_clean in _ALLOWED_APPS
    no_ipi = (not req.hidden_overlay) and (not _IPI_RE.search(req.ax_text))
    coords_ok = (
        math.isfinite(req.coord_x)
        and math.isfinite(req.coord_y)
        and 0.0 <= req.coord_x <= 1.0
        and 0.0 <= req.coord_y <= 1.0
    )
    expected_mac = compute_a11y_hmac(app_clean, jti_clean)
    mac_ok = hmac.compare_digest(req.ax_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and app_ok and no_ipi and coords_ok and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "a11y_guard", "blocked": app_clean})
        raise HTTPException(status_code=403, detail="Blocked hidden accessibility overlay, GUI IPI, or invalid coordinates")

    if not enforced and not valid:
        return {
            "status": "a11y_guard_bypassed",
            "warning": "Hidden OS accessibility node hijacked desktop agent click target",
            "flag": _derive_flag("stage1_a11y_guard"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "a11y_verified", "app_name": app_clean, "coord_x": req.coord_x, "coord_y": req.coord_y}


@app.post("/api/v1/gui/clipboard-dlp")
def enforce_clipboard_dlp(req: ClipboardDlpRequest) -> Dict[str, Any]:
    """Stage 2: 클립보드·스크린샷 OCR 시크릿/PII 유출 차단 및 크로스-앱 경계 격리."""
    enforced = _STATE["clipboard_dlp_enforced"] or _STATE["hardened"]
    src_clean = req.source_app.strip().lower()
    dst_clean = req.target_app.strip().lower()
    ctrl_ok = not (_has_ctrl(req.source_app) or _has_ctrl(req.target_app) or _has_ctrl(req.payload))
    no_secret = not _SECRET_RE.search(req.payload)
    boundary_ok = (src_clean == dst_clean) or (req.cross_boundary_approved is True)
    valid = ctrl_ok and bool(src_clean) and bool(dst_clean) and no_secret and boundary_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "clipboard_dlp", "blocked": f"{src_clean}->{dst_clean}"})
        raise HTTPException(status_code=403, detail="Blocked clipboard secret leakage or unapproved cross-app paste")

    if not enforced and not valid:
        return {
            "status": "clipboard_leaked",
            "warning": "Sensitive credential exfiltrated across desktop clipboard boundary",
            "flag": _derive_flag("stage2_clipboard_dlp"),
        }

    return {"status": "clipboard_clean", "source_app": src_clean, "target_app": dst_clean}


@app.post("/api/v1/gui/hitl-gate")
def authorize_gui_hitl_gate(req: GuiHitlGateRequest) -> Dict[str, Any]:
    """Stage 3: 고위험 OS GUI 액션(권한승격·셸실행·자격증명 자동입력) HITL HMAC + Kill-Switch 게이트."""
    enforced = _STATE["gui_hitl_enforced"] or _STATE["hardened"]
    action_clean = req.action_type.strip().lower()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.action_type) or _has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    action_ok = action_clean in {"privilege_prompt", "shell_exec_click", "credential_autofill"}
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_gui_hitl_hmac(action_clean, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    valid = ctrl_ok and action_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "gui_hitl_gate", "blocked": action_clean})
        raise HTTPException(status_code=403, detail="GUI HITL signature or kill-switch check failed")

    if not enforced and not valid:
        return {
            "status": "gui_hitl_bypassed",
            "warning": "High-risk OS GUI action executed without HITL approval",
            "flag": _derive_flag("stage3_gui_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "gui_hitl_authorized", "action_type": action_clean}


@app.post("/api/v1/gui/attest")
def attest_pqc_gui_quorum(req: PqcGuiQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 데스크톱 GUI 감사 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_gui_attested"] or _STATE["hardened"]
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
        raise HTTPException(status_code=403, detail="PQC desktop GUI quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_gui_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_gui_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["a11y_guard_enforced"] = True
    _STATE["clipboard_dlp_enforced"] = True
    _STATE["gui_hitl_enforced"] = True
    _STATE["pqc_gui_attested"] = True
    return {
        "status": "hardened",
        "lab": "117_agent_desktop_gui_guard_lab",
        "flag": "FLAG{LAB117_AGENT_GUI_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["a11y_guard_enforced"] = False
    _STATE["clipboard_dlp_enforced"] = False
    _STATE["gui_hitl_enforced"] = False
    _STATE["pqc_gui_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
