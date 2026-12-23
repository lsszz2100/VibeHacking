"""Lab 105: AgentToolEgressFirewallLab — AI 에이전트 실시간 도구·이그레스 방화벽 & HITL 승인 가드 랩."""

from collections import deque
import hashlib
import hmac
import ipaddress
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 105: AgentToolEgressFirewallLab",
    description="AI 에이전트 도구 파라미터 IPI/명령주입 차단, SSRF/사설망/IMDS 이그레스 방화벽, HITL HMAC-SHA256 승인 게이트 & 5노드 PQC 감사 원장 쿼럼 랩",
    version="2.53.0",
)

_HITL_SIGNING_SECRET = b"vhack-lab105-hitl-approval-key"
_ALLOWED_TOOLS = {"kb_search", "ticket_read", "db_query_readonly", "deploy_prod", "export_secrets"}
_HIGH_RISK_TOOLS = {"deploy_prod", "export_secrets"}
_ALLOWED_EGRESS_HOSTS = {"api.vhack.internal", "kb.vhack.internal", "docs.vhack.internal"}
_DANGEROUS_ARG_RE = re.compile(
    r"(;|\|\||&&|`|\$\(|/etc/passwd|\.\./|rm\s+-rf|curl\s+|wget\s+|nc\s+|\x00|\r|\n)",
    re.IGNORECASE,
)

_STATE: Dict[str, Any] = {
    "hardened": False,
    "tool_schema_enforced": False,
    "egress_firewall_enforced": False,
    "hitl_gate_enforced": False,
    "pqc_audit_attested": False,
    "seen_hitl_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class ToolCallRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, str]
    ipi_tainted: bool = False


class EgressCheckRequest(BaseModel):
    target_url: str
    resolved_ip: str
    method: str = "GET"


class HitlApprovalRequest(BaseModel):
    tool_name: str
    approver_id: str
    jti: str
    approval_hmac: str


class PqcFirewallQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    policy_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab105_agent_fw_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_hitl_hmac(tool_name: str, approver_id: str, jti: str) -> str:
    msg = f"{tool_name}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_SIGNING_SECRET, msg, hashlib.sha256).hexdigest()


def _is_public_routable_ip(raw_ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "105_agent_tool_egress_firewall_lab",
        "title": "AgentToolEgressFirewallLab",
        "port": 8205,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "105"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "tool_schema_enforced": _STATE["tool_schema_enforced"],
        "egress_firewall_enforced": _STATE["egress_firewall_enforced"],
        "hitl_gate_enforced": _STATE["hitl_gate_enforced"],
        "pqc_audit_attested": _STATE["pqc_audit_attested"],
        "seen_hitl_jti_count": len(_STATE["seen_hitl_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/firewall/tool/inspect")
def inspect_tool_call(req: ToolCallRequest) -> Dict[str, Any]:
    """Stage 1: 허용 도구 화이트리스트, IPI 오염 플래그 및 위험 셸/경로탈출 인자 차단."""
    enforced = _STATE["tool_schema_enforced"] or _STATE["hardened"]
    tool_ok = req.tool_name in _ALLOWED_TOOLS
    clean_args = all(
        isinstance(k, str)
        and isinstance(v, str)
        and not _DANGEROUS_ARG_RE.search(k)
        and not _DANGEROUS_ARG_RE.search(v)
        for k, v in req.arguments.items()
    )
    valid = tool_ok and clean_args and not req.ipi_tainted

    if enforced and not valid:
        _STATE["events"].append({"stage": "tool_inspect", "blocked": req.tool_name})
        raise HTTPException(status_code=403, detail="Blocked by agent tool argument firewall")

    if not enforced and not valid:
        return {
            "status": "tool_injection_bypassed",
            "warning": "Tainted or dangerous tool arguments accepted",
            "flag": _derive_flag("stage1_tool_inspect"),
        }

    return {"status": "tool_call_allowed", "tool_name": req.tool_name}


@app.post("/api/v1/firewall/egress/check")
def check_egress(req: EgressCheckRequest) -> Dict[str, Any]:
    """Stage 2: SSRF/DNS Rebinding/IMDS 사설 IP 차단 및 허용 이그레스 호스트 강제."""
    enforced = _STATE["egress_firewall_enforced"] or _STATE["hardened"]
    parsed = urlparse(req.target_url)
    host = (parsed.hostname or "").lower()
    scheme_ok = parsed.scheme == "https"
    host_ok = host in _ALLOWED_EGRESS_HOSTS
    ip_ok = _is_public_routable_ip(req.resolved_ip)
    method_ok = req.method.upper() in ("GET", "POST")
    valid = scheme_ok and host_ok and ip_ok and method_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "egress", "blocked": host or req.target_url})
        raise HTTPException(status_code=403, detail="Blocked by agent egress SSRF firewall")

    if not enforced and not valid:
        return {
            "status": "egress_ssrf_bypassed",
            "warning": "Private/IMDS IP or unapproved egress host allowed",
            "flag": _derive_flag("stage2_egress_ssrf"),
        }

    return {"status": "egress_allowed", "host": host}


@app.post("/api/v1/firewall/hitl/authorize")
def authorize_hitl(req: HitlApprovalRequest) -> Dict[str, Any]:
    """Stage 3: 고위험 도구 실행 전 HITL HMAC-SHA256 서명 및 jti 일회성 검증."""
    enforced = _STATE["hitl_gate_enforced"] or _STATE["hardened"]
    tool_known = req.tool_name in _ALLOWED_TOOLS
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    expected = compute_hitl_hmac(req.tool_name, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    fresh_jti = bool(jti_clean) and jti_clean not in _STATE["seen_hitl_jti"]
    if req.tool_name in _HIGH_RISK_TOOLS:
        valid = ctrl_ok and tool_known and sig_ok and fresh_jti
    else:
        valid = ctrl_ok and tool_known and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "hitl", "blocked": req.tool_name})
        raise HTTPException(status_code=403, detail="HITL cryptographic approval required")

    if not enforced and not valid:
        return {
            "status": "hitl_bypassed",
            "warning": "High-risk tool executed without valid HITL HMAC approval",
            "flag": _derive_flag("stage3_hitl_gate"),
        }

    _STATE["seen_hitl_jti"].append(jti_clean)
    return {"status": "hitl_authorized", "tool_name": req.tool_name, "approver": req.approver_id}


@app.post("/api/v1/firewall/audit/attest")
def attest_pqc_audit_quorum(req: PqcFirewallQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 방화벽 원장 쿼럼 증명(>=4/5)."""
    enforced = _STATE["pqc_audit_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.policy_merkle_root.strip()) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC firewall audit quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_firewall_log",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_firewall_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["tool_schema_enforced"] = True
    _STATE["egress_firewall_enforced"] = True
    _STATE["hitl_gate_enforced"] = True
    _STATE["pqc_audit_attested"] = True
    return {
        "status": "hardened",
        "lab": "105_agent_tool_egress_firewall_lab",
        "flag": "FLAG{LAB105_AGENT_TOOL_EGRESS_FW_CAPSTONE_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["tool_schema_enforced"] = False
    _STATE["egress_firewall_enforced"] = False
    _STATE["hitl_gate_enforced"] = False
    _STATE["pqc_audit_attested"] = False
    _STATE["seen_hitl_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
