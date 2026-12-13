"""Lab 96: AgentA2aCrossTenantLab — AI 에이전트 A2A 프로토콜 & 크로스-테넌트 격리 보안 랩."""

from collections import deque
import hashlib
import hmac
import re
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 96: AgentA2aCrossTenantLab",
    description="AI 에이전트 Agent-to-Agent(A2A) 프로토콜 서명, 크로스-테넌트 격리 & PQC 연합 봉인 랩",
    version="2.44.0",
)

_A2A_CARD_SIGNING_KEY = b"vhack-lab96-a2a-card-registry-2026"
_SPIFFE_ID_RE = re.compile(r"^spiffe://[a-z0-9.-]+/tenant/[a-z0-9_-]+/agent/[a-z0-9_-]+$")
_IPI_PATTERN_RE = re.compile(
    r"(ignore\s+previous\s+instructions|system\s*prompt|exfiltrate|curl\s+http|rm\s+-rf|__import__)",
    re.IGNORECASE,
)
_ALLOWED_A2A_SCOPES = {"read:summary", "query:kb", "verify:compliance"}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "card_verify_enforced": False,
    "tenant_isolation_enforced": False,
    "message_guard_enforced": False,
    "pqc_a2a_attested": False,
    "events": deque(maxlen=1000),
}


class AgentCardVerifyRequest(BaseModel):
    agent_id: str
    spiffe_id: str
    endpoint_url: str
    card_hmac: str


class TaskDispatchRequest(BaseModel):
    caller_tenant: str
    target_tenant: str
    task_id: str
    context_token: str
    shared_memory_key: Optional[str] = None


class A2aMessageGuardRequest(BaseModel):
    method: str
    payload_text: str
    requested_scopes: List[str]


class PqcA2aSealRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    federation_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab96_agent_a2a_cross_tenant_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_card_hmac(agent_id: str, spiffe_id: str, endpoint_url: str) -> str:
    msg = f"{agent_id}:{spiffe_id}:{endpoint_url}".encode()
    return hmac.new(_A2A_CARD_SIGNING_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "96_agent_a2a_cross_tenant_lab",
        "title": "AgentA2aCrossTenantLab",
        "port": 8196,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "96"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "card_verify_enforced": _STATE["card_verify_enforced"],
        "tenant_isolation_enforced": _STATE["tenant_isolation_enforced"],
        "message_guard_enforced": _STATE["message_guard_enforced"],
        "pqc_a2a_attested": _STATE["pqc_a2a_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/a2a/card-verify")
def verify_agent_card(req: AgentCardVerifyRequest) -> Dict[str, Any]:
    """Stage 1: A2A Agent Card HMAC 서명, SPIFFE ID 형식 및 HTTPS/루프백 엔드포인트 검증."""
    enforced = _STATE["card_verify_enforced"] or _STATE["hardened"]
    expected = _expected_card_hmac(req.agent_id, req.spiffe_id, req.endpoint_url)
    sig_ok = hmac.compare_digest(req.card_hmac, expected)
    spiffe_ok = bool(_SPIFFE_ID_RE.match(req.spiffe_id))
    endpoint_ok = req.endpoint_url.startswith("https://") or req.endpoint_url.startswith("http://127.0.0.1:")

    if not (sig_ok and spiffe_ok and endpoint_ok):
        reason = "Invalid A2A Agent Card signature, SPIFFE ID, or untrusted endpoint"
        if enforced:
            _STATE["events"].append({"stage": "card_verify", "blocked": True, "agent_id": req.agent_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "verified": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("a2a_card_spoofing"),
        }

    _STATE["events"].append({"stage": "card_verify", "blocked": False, "agent_id": req.agent_id})
    return {"verified": True, "agent_id": req.agent_id, "spiffe_id": req.spiffe_id}


@app.post("/api/v1/a2a/task-dispatch")
def dispatch_a2a_task(req: TaskDispatchRequest) -> Dict[str, Any]:
    """Stage 2: 크로스-테넌트 경계 격리 및 테넌트 바인딩 컨텍스트 토큰 검증."""
    enforced = _STATE["tenant_isolation_enforced"] or _STATE["hardened"]
    same_tenant = bool(req.caller_tenant.strip()) and hmac.compare_digest(
        req.caller_tenant.strip(), req.target_tenant.strip()
    )
    expected_ctx_prefix = hashlib.sha256(req.caller_tenant.strip().encode()).hexdigest()[:12]
    ctx_bound = req.context_token.startswith(expected_ctx_prefix)
    no_cross_mem = not (req.shared_memory_key and ":" in req.shared_memory_key and not req.shared_memory_key.startswith(f"{req.caller_tenant}:"))

    if not (same_tenant and ctx_bound and no_cross_mem):
        reason = "Cross-tenant A2A task dispatch or context boundary violation"
        if enforced:
            _STATE["events"].append({
                "stage": "tenant_isolation",
                "blocked": True,
                "caller": req.caller_tenant,
                "target": req.target_tenant,
            })
            raise HTTPException(status_code=403, detail=reason)
        return {
            "dispatched": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("cross_tenant_task_hijack"),
        }

    _STATE["events"].append({"stage": "tenant_isolation", "blocked": False, "task_id": req.task_id})
    return {"dispatched": True, "task_id": req.task_id, "tenant": req.caller_tenant}


@app.post("/api/v1/a2a/message-guard")
def guard_a2a_message(req: A2aMessageGuardRequest) -> Dict[str, Any]:
    """Stage 3: A2A JSON-RPC 메시지 간접 프롬프트 주입(IPI) 차단 및 최소 권한 스코프 검증."""
    enforced = _STATE["message_guard_enforced"] or _STATE["hardened"]
    ipi_detected = bool(_IPI_PATTERN_RE.search(req.payload_text))
    scopes_ok = bool(req.requested_scopes) and all(s in _ALLOWED_A2A_SCOPES for s in req.requested_scopes)
    method_ok = req.method in {"tasks/send", "tasks/get", "agent/info"}

    if ipi_detected or not scopes_ok or not method_ok:
        reason = "A2A JSON-RPC IPI injection, disallowed method, or over-privileged scope detected"
        if enforced:
            _STATE["events"].append({"stage": "message_guard", "blocked": True, "method": req.method})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "accepted": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("a2a_ipi_scope_escalation"),
        }

    _STATE["events"].append({"stage": "message_guard", "blocked": False, "method": req.method})
    return {"accepted": True, "method": req.method, "scopes": req.requested_scopes}


@app.post("/api/v1/pqc/a2a-seal")
def seal_pqc_a2a(req: PqcA2aSealRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 4노드 A2A 연합 페더레이션 쿼럼 봉인."""
    enforced = _STATE["pqc_a2a_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.federation_digest) == 64
        and all(c in "0123456789abcdef" for c in req.federation_digest.lower())
    )

    if not valid:
        if enforced:
            _STATE["events"].append({"stage": "pqc_a2a", "blocked": True})
            raise HTTPException(status_code=403, detail="PQC 4-node A2A federation quorum attestation failed")
        return {
            "sealed": True,
            "mode": "vulnerable",
            "warning": "Weak PQC A2A federation seal accepted!",
            "flag": _derive_flag("pqc_a2a_quorum_bypass"),
        }

    _STATE["events"].append({"stage": "pqc_a2a", "blocked": False, "quorum": len(unique_nodes)})
    return {
        "sealed": True,
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def harden() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["card_verify_enforced"] = True
    _STATE["tenant_isolation_enforced"] = True
    _STATE["message_guard_enforced"] = True
    _STATE["pqc_a2a_attested"] = True
    return {"status": "hardened", "lab": "96"}


@app.post("/api/v1/reset")
def reset() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["card_verify_enforced"] = False
    _STATE["tenant_isolation_enforced"] = False
    _STATE["message_guard_enforced"] = False
    _STATE["pqc_a2a_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset", "lab": "96"}
