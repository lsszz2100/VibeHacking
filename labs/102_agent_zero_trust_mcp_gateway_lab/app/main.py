"""Lab 102: AgentZeroTrustMcpGatewayLab — AI 에이전트 제로 트러스트 MCP 게이트웨이 & 동적 인가 랩."""

from collections import deque
import hashlib
import hmac
import ipaddress
import re
from typing import Any, Dict, List, Set
from urllib.parse import unquote, urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 102: AgentZeroTrustMcpGatewayLab",
    description="JSON-RPC 2.0 MCP 스키마/SSRF 인스펙션, RAR/DPoP 토큰 바인딩 & JTI 리플레이 차단, DLP 이그레스 살균 & 5노드 PQC 게이트웨이 증명 랩",
    version="2.50.0",
)

_ALLOWED_METHODS = {"tools/list", "tools/call", "resources/read"}
_ALLOWED_TOOLS = {"kb_search", "ticket_read", "health_check"}
_ALLOWED_SCHEMES = {"", "http", "https"}
_SSRF_HOSTS = ("169.254.169.254", "metadata.google.internal", "100.100.100.200", "localhost", "127.0.0.1", "::1")
_SHELL_METACHARS = (";", "&&", "||", "|", "`", "$(", "../", "..\\")
_DLP_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9-_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)
_IPI_TAGS = ("<system>", "</system>", "ignore previous instructions", "system prompt:")

_SEEN_JTIS: Set[str] = set()
_SEEN_JTI_ORDER: deque[str] = deque(maxlen=10000)

_STATE: Dict[str, Any] = {
    "hardened": False,
    "gateway_inspect_enforced": False,
    "dpop_rar_enforced": False,
    "egress_dlp_enforced": False,
    "pqc_gateway_attested": False,
    "events": deque(maxlen=1000),
}


class McpGatewayInspectRequest(BaseModel):
    jsonrpc: str = "2.0"
    method: str
    tool_name: str
    target_uri: str = ""
    raw_args: str = ""


class McpDpopRarRequest(BaseModel):
    tenant_id: str
    jti: str
    dpop_jkt: str
    bound_jkt: str
    rar_action: str
    tokens_remaining: int = 10


class McpEgressDlpRequest(BaseModel):
    trace_id: str
    response_text: str


class McpPqcAttestRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    policy_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab102_zt_mcp_gateway_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _is_ssrf_uri(target_uri: str) -> bool:
    """Detect SSRF targets including cloud metadata, private/loopback IPs, and non-HTTP schemes."""
    if not target_uri:
        return False
    decoded = unquote(target_uri).strip()
    decoded_lower = decoded.lower()
    if any(host in decoded_lower for host in _SSRF_HOSTS):
        return True
    parsed = urlparse(decoded)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        return True
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in {"localhost", "metadata.google.internal"} or host.endswith(".internal"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
        )
    except ValueError:
        return False


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "102_agent_zero_trust_mcp_gateway_lab",
        "title": "AgentZeroTrustMcpGatewayLab",
        "port": 8202,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "102"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "gateway_inspect_enforced": _STATE["gateway_inspect_enforced"],
        "dpop_rar_enforced": _STATE["dpop_rar_enforced"],
        "egress_dlp_enforced": _STATE["egress_dlp_enforced"],
        "pqc_gateway_attested": _STATE["pqc_gateway_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/mcp/gateway/inspect")
def inspect_mcp_ingress(req: McpGatewayInspectRequest) -> Dict[str, Any]:
    """Stage 1: JSON-RPC 2.0 스키마, 도구 화이트리스트, SSRF 및 경로/명령 메타문자 차단."""
    enforced = _STATE["gateway_inspect_enforced"] or _STATE["hardened"]
    uri_lower = unquote(req.target_uri).lower()
    args_lower = unquote(req.raw_args).lower()

    has_ssrf = _is_ssrf_uri(req.target_uri)
    has_meta = any(tok in uri_lower or tok in args_lower for tok in _SHELL_METACHARS)
    valid = (
        req.jsonrpc == "2.0"
        and req.method in _ALLOWED_METHODS
        and req.tool_name in _ALLOWED_TOOLS
        and not has_ssrf
        and not has_meta
    )

    if enforced and not valid:
        _STATE["events"].append({"stage": "inspect", "blocked": req.tool_name})
        raise HTTPException(status_code=403, detail="Blocked by MCP Zero-Trust ingress gateway")

    if not enforced and not valid:
        return {
            "status": "bypassed_vulnerable",
            "warning": "Uninspected MCP call forwarded to backend tool",
            "flag": _derive_flag("stage1_inspect"),
        }

    return {"status": "allowed", "method": req.method, "tool": req.tool_name}


@app.post("/api/v1/mcp/gateway/ratelimit")
def verify_dpop_rar(req: McpDpopRarRequest) -> Dict[str, Any]:
    """Stage 2: OAuth 2.0 RAR/DPoP JKT 바인딩, JTI 리플레이 방지 및 테넌트 레이트 리밋."""
    enforced = _STATE["dpop_rar_enforced"] or _STATE["hardened"]
    jti_replayed = req.jti in _SEEN_JTIS
    valid = (
        bool(req.jti)
        and not jti_replayed
        and bool(req.dpop_jkt)
        and hmac.compare_digest(req.dpop_jkt, req.bound_jkt)
        and req.rar_action in {"read", "search"}
        and req.tokens_remaining > 0
    )

    if enforced and not valid:
        _STATE["events"].append({"stage": "ratelimit", "blocked": req.tenant_id})
        raise HTTPException(status_code=403, detail="DPoP/RAR binding or rate-limit violation")

    if not enforced and not valid:
        return {
            "status": "vulnerable_token_accepted",
            "warning": "Replayed JTI or mismatched DPoP/RAR accepted",
            "flag": _derive_flag("stage2_dpop_rar"),
        }

    if len(_SEEN_JTI_ORDER) == _SEEN_JTI_ORDER.maxlen:
        oldest = _SEEN_JTI_ORDER.popleft()
        _SEEN_JTIS.discard(oldest)
    _SEEN_JTI_ORDER.append(req.jti)
    _SEEN_JTIS.add(req.jti)
    return {"status": "authorized", "tenant_id": req.tenant_id, "jti": req.jti}


@app.post("/api/v1/mcp/gateway/egress")
def sanitize_egress_dlp(req: McpEgressDlpRequest) -> Dict[str, Any]:
    """Stage 3: MCP 응답 내 비밀키/크리덴셜 DLP 마스킹 및 IPI 태그 살균."""
    enforced = _STATE["egress_dlp_enforced"] or _STATE["hardened"]
    text = req.response_text
    has_secret = any(pat.search(text) for pat in _DLP_PATTERNS)
    has_ipi = any(tag in text.lower() for tag in _IPI_TAGS)

    if not enforced and (has_secret or has_ipi):
        return {
            "status": "leaked_unredacted",
            "response_text": text,
            "flag": _derive_flag("stage3_egress_dlp"),
        }

    sanitized = text
    for pat in _DLP_PATTERNS:
        sanitized = pat.sub("[REDACTED_SECRET]", sanitized)
    for tag in _IPI_TAGS:
        sanitized = re.sub(re.escape(tag), "[SANITIZED_IPI]", sanitized, flags=re.IGNORECASE)

    return {
        "status": "sanitized",
        "trace_id": req.trace_id,
        "redacted": has_secret or has_ipi,
        "response_text": sanitized,
    }


@app.post("/api/v1/mcp/gateway/attest")
def attest_pqc_gateway(req: McpPqcAttestRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC 쿼럼(>=4/5) 게이트웨이 원격 증명 봉인."""
    enforced = _STATE["pqc_gateway_attested"] or _STATE["hardened"]
    unique_nodes = set(req.quorum_nodes)
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.policy_digest) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC MCP gateway attestation quorum failed")

    if not enforced and not valid:
        return {
            "status": "unsealed_gateway",
            "flag": _derive_flag("stage4_pqc_attest"),
        }

    return {
        "status": "pqc_gateway_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["gateway_inspect_enforced"] = True
    _STATE["dpop_rar_enforced"] = True
    _STATE["egress_dlp_enforced"] = True
    _STATE["pqc_gateway_attested"] = True
    return {
        "status": "hardened",
        "lab": "102_agent_zero_trust_mcp_gateway_lab",
        "flag": "FLAG{LAB102_AGENT_ZT_MCP_GATEWAY_CAPSTONE_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["gateway_inspect_enforced"] = False
    _STATE["dpop_rar_enforced"] = False
    _STATE["egress_dlp_enforced"] = False
    _STATE["pqc_gateway_attested"] = False
    _STATE["events"].clear()
    _SEEN_JTIS.clear()
    _SEEN_JTI_ORDER.clear()
    return {"status": "reset"}
