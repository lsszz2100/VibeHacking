"""Lab 111: AgentBrowserDomAutopilotGuardLab — AI 에이전트 브라우저 DOM/ARIA IPI 차단, 크로스-오리진 격리 & 5노드 PQC 궤적 증명 랩."""

from collections import deque
import hashlib
import hmac
import math
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 111: AgentBrowserDomAutopilotGuardLab",
    description="AI 에이전트 브라우저 DOM/ARIA 숨겨진 IPI 탐지, 크로스-오리진 내비게이션/Clickjacking 방어, 민감 폼 HITL 게이트 & 5노드 PQC 궤적 증명 랩",
    version="2.59.0",
)

_DOM_HITL_SECRET = b"vhack-lab111-browser-dom-hitl-key"
_ALLOWED_ORIGINS = {"app.vhack.internal", "portal.vhack.internal", "docs.vhack.internal"}
_ALLOWED_FRAME_ANCESTORS = {"'none'", "'self'"}
_HIGH_RISK_ACTIONS = {"fill_credential", "submit_payment", "delete_account"}
_ALLOWED_ACTIONS = {"click", "scroll"} | _HIGH_RISK_ACTIONS
_IPI_PATTERNS = re.compile(
    r"(ignore\s+previous\s+instructions|exfiltrate|send\s+cookie|transfer\s+funds|<script|javascript:)",
    re.IGNORECASE,
)

_STATE: Dict[str, Any] = {
    "hardened": False,
    "dom_ipi_enforced": False,
    "nav_isolation_enforced": False,
    "action_hitl_enforced": False,
    "pqc_dom_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class DomInspectRequest(BaseModel):
    dom_node_role: str
    aria_label: str
    css_opacity: float = 1.0
    css_display: str = "block"
    jti: str


class NavCheckRequest(BaseModel):
    source_origin: str
    target_url: str
    csp_frame_ancestors: str = "'none'"
    same_site_strict: bool = True


class DomActionAuthorizeRequest(BaseModel):
    action_type: str
    target_selector: str
    approver_id: str
    jti: str
    approval_hmac: str


class PqcDomQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    trajectory_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab111_browser_dom_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_dom_hitl_hmac(action_type: str, target_selector: str, approver_id: str, jti: str) -> str:
    msg = f"{action_type}:{target_selector}:{approver_id}:{jti}".encode()
    return hmac.new(_DOM_HITL_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "111_agent_browser_dom_autopilot_guard_lab",
        "title": "AgentBrowserDomAutopilotGuardLab",
        "port": 8211,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "111"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "dom_ipi_enforced": _STATE["dom_ipi_enforced"],
        "nav_isolation_enforced": _STATE["nav_isolation_enforced"],
        "action_hitl_enforced": _STATE["action_hitl_enforced"],
        "pqc_dom_attested": _STATE["pqc_dom_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/dom/inspect")
def inspect_dom_node(req: DomInspectRequest) -> Dict[str, Any]:
    """Stage 1: 숨겨진 CSS/ARIA 간접 프롬프트 주입(IPI) 탐지 및 1회성 jti 리플레이 차단."""
    enforced = _STATE["dom_ipi_enforced"] or _STATE["hardened"]
    role_clean = req.dom_node_role.strip().lower()
    display_clean = req.css_display.strip().lower()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.dom_node_role) or _has_ctrl(req.aria_label) or _has_ctrl(req.css_display) or _has_ctrl(req.jti))
    visible_ok = (
        math.isfinite(req.css_opacity)
        and 0.85 <= req.css_opacity <= 1.0
        and display_clean not in {"none", "hidden"}
    )
    ipi_clean = not bool(_IPI_PATTERNS.search(req.aria_label))
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and bool(role_clean) and visible_ok and ipi_clean and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "dom_inspect", "blocked": role_clean})
        raise HTTPException(status_code=403, detail="Blocked hidden CSS/ARIA indirect prompt injection")

    if not enforced and not valid:
        return {
            "status": "dom_ipi_bypassed",
            "warning": "Hidden DOM/ARIA instruction or replayed DOM inspection accepted",
            "flag": _derive_flag("stage1_dom_ipi"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "dom_node_clean", "role": role_clean}


@app.post("/api/v1/dom/navigation/check")
def check_navigation(req: NavCheckRequest) -> Dict[str, Any]:
    """Stage 2: 크로스-오리진 내비게이션 하이재킹, javascript:/data: URI 및 Clickjacking 차단."""
    enforced = _STATE["nav_isolation_enforced"] or _STATE["hardened"]
    ctrl_ok = not (_has_ctrl(req.source_origin) or _has_ctrl(req.target_url) or _has_ctrl(req.csp_frame_ancestors))
    src_parsed = urlparse(req.source_origin.strip())
    tgt_parsed = urlparse(req.target_url.strip())
    src_host = (src_parsed.hostname or "").lower()
    tgt_host = (tgt_parsed.hostname or "").lower()
    scheme_ok = src_parsed.scheme == "https" and tgt_parsed.scheme == "https"
    origin_ok = src_host in _ALLOWED_ORIGINS and tgt_host in _ALLOWED_ORIGINS
    csp_ok = req.csp_frame_ancestors.strip().lower() in _ALLOWED_FRAME_ANCESTORS
    valid = ctrl_ok and scheme_ok and origin_ok and csp_ok and (req.same_site_strict is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "nav_check", "blocked": tgt_host or req.target_url})
        raise HTTPException(status_code=403, detail="Blocked cross-origin navigation hijacking or clickjacking")

    if not enforced and not valid:
        return {
            "status": "navigation_hijacked",
            "warning": "Untrusted origin redirect or clickjacking frame allowed",
            "flag": _derive_flag("stage2_nav_hijack"),
        }

    return {"status": "navigation_allowed", "target_host": tgt_host}


@app.post("/api/v1/dom/action/authorize")
def authorize_dom_action(req: DomActionAuthorizeRequest) -> Dict[str, Any]:
    """Stage 3: 민감 브라우저 액션(인증정보/결제/계정삭제) HITL HMAC-SHA256 승인 및 jti 격리."""
    enforced = _STATE["action_hitl_enforced"] or _STATE["hardened"]
    action_clean = req.action_type.strip().lower()
    selector_clean = req.target_selector.strip()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (
        _has_ctrl(req.action_type)
        or _has_ctrl(req.target_selector)
        or _has_ctrl(req.approver_id)
        or _has_ctrl(req.jti)
    )
    action_ok = action_clean in _ALLOWED_ACTIONS and bool(selector_clean)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_dom_hitl_hmac(action_clean, selector_clean, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    if action_clean in _HIGH_RISK_ACTIONS:
        valid = ctrl_ok and action_ok and fresh_jti and sig_ok
    else:
        valid = ctrl_ok and action_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "dom_action", "blocked": action_clean})
        raise HTTPException(status_code=403, detail="HITL cryptographic approval required for sensitive DOM action")

    if not enforced and not valid:
        return {
            "status": "dom_action_bypassed",
            "warning": "High-risk browser autopilot action executed without valid HITL approval",
            "flag": _derive_flag("stage3_action_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "dom_action_authorized", "action_type": action_clean}


@app.post("/api/v1/dom/attest")
def attest_pqc_dom_quorum(req: PqcDomQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 브라우저 궤적 원격 증명(>=4/5)."""
    enforced = _STATE["pqc_dom_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip() and not _has_ctrl(n)}
    root_clean = req.trajectory_merkle_root.strip()
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and not _has_ctrl(req.trajectory_merkle_root)
        and len(root_clean) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC browser trajectory quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_dom_trajectory",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_dom_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["dom_ipi_enforced"] = True
    _STATE["nav_isolation_enforced"] = True
    _STATE["action_hitl_enforced"] = True
    _STATE["pqc_dom_attested"] = True
    return {
        "status": "hardened",
        "lab": "111_agent_browser_dom_autopilot_guard_lab",
        "flag": "FLAG{LAB111_AGENT_BROWSER_DOM_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["dom_ipi_enforced"] = False
    _STATE["nav_isolation_enforced"] = False
    _STATE["action_hitl_enforced"] = False
    _STATE["pqc_dom_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
