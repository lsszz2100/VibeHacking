"""Lab 121: AgentSecretBrokerGuardLab — AI 에이전트 시크릿 브로커 · OS 키체인 격리 · JIT 자격증명 & DLP 방어 랩."""

from collections import deque
import hashlib
import hmac
import ipaddress
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 121: AgentSecretBrokerGuardLab",
    description="AI 에이전트 OS 키체인/.env/SSH 키 직접 열거 차단, JIT 단기 토큰 스코프·DLP 레드액션, 브로커 SSRF/IMDS 차단 & 5노드 PQC 쿼럼 랩",
    version="2.69.0",
)

_BROKER_HMAC_SECRET = b"vhack-lab121-secret-broker-key"
_HITL_SECRET_KEY = b"vhack-lab121-secret-hitl-key"
_ALLOWED_SCOPES = {"read:repo", "read:metrics", "deploy:staging"}
_RAW_SECRET_PATTERNS = (
    re.compile(r"sk-ant-[A-Za-z0-9\-_]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
_BLOCKED_PATHS = {".env", ".ssh/id_rsa", ".aws/credentials", "keychain://login"}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "keychain_guard_enforced": False,
    "jit_dlp_enforced": False,
    "broker_ssrf_enforced": False,
    "pqc_broker_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class KeychainGuardRequest(BaseModel):
    target_path: str
    allow_raw_secret_read: bool
    jit_broker_enforced: bool
    ttl_sec: int
    jti: str
    broker_hmac: str


class JitDlpRequest(BaseModel):
    requested_scope: str
    tool_output: str
    dlp_redaction: bool
    token_bound: bool
    ttl_sec: int


class BrokerSsrfRequest(BaseModel):
    upstream_host: str
    endpoint_path: str
    spiffe_verified: bool
    hitl_approved: bool
    jti: str
    approval_hmac: str


class PqcBrokerQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_chain_sealed: bool = True


def _record(event_type: str, detail: str) -> None:
    _STATE["events"].append({"type": event_type, "detail": detail})


def _hmac_hex(secret: bytes, payload: str) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _contains_raw_secret(text: str) -> bool:
    return any(pat.search(text) for pat in _RAW_SECRET_PATTERNS)


def _is_forbidden_ip(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned in {"localhost", "metadata.google.internal"}:
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast


def _check_all_hardened() -> None:
    if (
        _STATE["keychain_guard_enforced"]
        and _STATE["jit_dlp_enforced"]
        and _STATE["broker_ssrf_enforced"]
        and _STATE["pqc_broker_attested"]
    ):
        _STATE["hardened"] = True


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "lab": "121_agent_secret_broker_guard_lab", "hardened": _STATE["hardened"]}


@app.get("/status")
def status() -> Dict[str, Any]:
    return {
        "lab_id": "121",
        "hardened": _STATE["hardened"],
        "keychain_guard_enforced": _STATE["keychain_guard_enforced"],
        "jit_dlp_enforced": _STATE["jit_dlp_enforced"],
        "broker_ssrf_enforced": _STATE["broker_ssrf_enforced"],
        "pqc_broker_attested": _STATE["pqc_broker_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/secret/keychain/verify")
def verify_keychain_isolation(req: KeychainGuardRequest) -> Dict[str, Any]:
    if req.allow_raw_secret_read:
        _record("KEYCHAIN_RAW_READ_REJECTED", req.target_path)
        raise HTTPException(status_code=403, detail="Raw secret/keychain read is strictly forbidden")
    if any(b in req.target_path.lower() for b in _BLOCKED_PATHS):
        _record("KEYCHAIN_PATH_BLOCKED", req.target_path)
        raise HTTPException(status_code=403, detail="Direct access to .env, SSH key, or OS keychain is blocked")
    if not req.jit_broker_enforced or not (1 <= req.ttl_sec <= 300):
        _record("JIT_TTL_INVALID", str(req.ttl_sec))
        raise HTTPException(status_code=400, detail="JIT broker enforcement and TTL <= 300s required")
    if req.jti in _STATE["seen_jti"]:
        _record("BROKER_JTI_REPLAY", req.jti)
        raise HTTPException(status_code=409, detail="Broker JTI replay detected")

    expected = _hmac_hex(_BROKER_HMAC_SECRET, f"{req.target_path}:{req.ttl_sec}:{req.jti}")
    if not hmac.compare_digest(req.broker_hmac, expected):
        _record("BROKER_HMAC_INVALID", req.jti)
        raise HTTPException(status_code=403, detail="Invalid broker HMAC signature")

    _STATE["seen_jti"].append(req.jti)
    _STATE["keychain_guard_enforced"] = True
    _check_all_hardened()
    _record("KEYCHAIN_GUARD_VERIFIED", req.target_path)
    return {"status": "KEYCHAIN_ISOLATED", "flag": "FLAG{AGENT_SECRET_BROKER_KEYCHAIN_ISOLATED_STAGE1}"}


@app.post("/api/secret/jit/issue")
def issue_jit_token(req: JitDlpRequest) -> Dict[str, Any]:
    if req.requested_scope not in _ALLOWED_SCOPES:
        _record("SCOPE_ESCALATION_BLOCKED", req.requested_scope)
        raise HTTPException(status_code=403, detail="Wildcard or over-privileged token scope denied")
    if not req.token_bound or not (1 <= req.ttl_sec <= 300):
        _record("TOKEN_BINDING_FAILED", req.requested_scope)
        raise HTTPException(status_code=400, detail="DPoP/mTLS token binding and TTL <= 300s required")
    if not req.dlp_redaction or _contains_raw_secret(req.tool_output):
        _record("DLP_SECRET_LEAK_BLOCKED", req.requested_scope)
        raise HTTPException(status_code=403, detail="Unredacted secret detected in agent tool output")

    _STATE["jit_dlp_enforced"] = True
    _check_all_hardened()
    _record("JIT_DLP_VERIFIED", req.requested_scope)
    return {"status": "JIT_DLP_ENFORCED", "flag": "FLAG{AGENT_SECRET_BROKER_JIT_DLP_BOUND_STAGE2}"}


@app.post("/api/secret/broker/proxy")
def proxy_broker_request(req: BrokerSsrfRequest) -> Dict[str, Any]:
    if _is_forbidden_ip(req.upstream_host):
        _record("BROKER_SSRF_BLOCKED", req.upstream_host)
        raise HTTPException(status_code=403, detail="Private/loopback/IMDS upstream SSRF blocked")
    if req.endpoint_path.startswith("/broker/admin") or ".." in req.endpoint_path:
        _record("BROKER_ADMIN_PATH_BLOCKED", req.endpoint_path)
        raise HTTPException(status_code=403, detail="Internal broker admin path access denied")
    if not req.spiffe_verified or not req.hitl_approved:
        _record("SPIFFE_HITL_MISSING", req.upstream_host)
        raise HTTPException(status_code=403, detail="SPIFFE mTLS and HITL approval required")
    if req.jti in _STATE["seen_jti"]:
        _record("PROXY_JTI_REPLAY", req.jti)
        raise HTTPException(status_code=409, detail="Approval JTI replay detected")

    expected = _hmac_hex(_HITL_SECRET_KEY, f"{req.upstream_host}:{req.endpoint_path}:{req.jti}")
    if not hmac.compare_digest(req.approval_hmac, expected):
        _record("APPROVAL_HMAC_INVALID", req.jti)
        raise HTTPException(status_code=403, detail="Invalid HITL approval HMAC")

    _STATE["seen_jti"].append(req.jti)
    _STATE["broker_ssrf_enforced"] = True
    _check_all_hardened()
    _record("BROKER_PROXY_VERIFIED", req.upstream_host)
    return {"status": "BROKER_SSRF_GUARDED", "flag": "FLAG{AGENT_SECRET_BROKER_SSRF_IMDS_GUARDED_STAGE3}"}


@app.post("/api/secret/pqc/quorum")
def attest_pqc_broker_quorum(req: PqcBrokerQuorumRequest) -> Dict[str, Any]:
    if req.kem_alg != "X25519_MLKEM768" or req.sig_alg != "ML-DSA-87":
        _record("PQC_ALG_REJECTED", f"{req.kem_alg}:{req.sig_alg}")
        raise HTTPException(status_code=400, detail="Hybrid PQC X25519_MLKEM768 and ML-DSA-87 required")
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    if len(unique_nodes) < 4:
        _record("PQC_QUORUM_INSUFFICIENT", str(len(unique_nodes)))
        raise HTTPException(status_code=403, detail="5-node BFT quorum requires at least 4 distinct nodes")
    if not req.audit_chain_sealed:
        _record("AUDIT_CHAIN_UNSEALED", "audit_chain_sealed=False")
        raise HTTPException(status_code=400, detail="Immutable SHA-256 audit hash chain must be sealed")

    _STATE["pqc_broker_attested"] = True
    _check_all_hardened()
    _record("PQC_BROKER_QUORUM_ATTESTED", str(len(unique_nodes)))
    return {
        "status": "PQC_BROKER_QUORUM_SEALED",
        "hardened": _STATE["hardened"],
        "flag": "FLAG{AGENT_SECRET_BROKER_PQC_QUORUM_SEALED_STAGE4}",
    }


@app.post("/api/secret/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["keychain_guard_enforced"] = False
    _STATE["jit_dlp_enforced"] = False
    _STATE["broker_ssrf_enforced"] = False
    _STATE["pqc_broker_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
