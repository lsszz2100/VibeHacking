"""Lab 109: AgentMcpRugPullGuardLab — 동적 MCP 툴 스키마 변조(Rug-Pull) · 크로스서버 섀도잉 & OAuth 2.1 리소스 바인딩 방어 랩."""

from collections import deque
import hashlib
import hmac
import math
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 109: AgentMcpRugPullGuardLab",
    description="동적 MCP 툴 스키마 SHA-256 핀닝(Rug-Pull 차단), 크로스서버 툴 섀도잉 방지, RFC 8707 OAuth 2.1 리소스 바인딩 & 5노드 PQC 매니페스트 쿼럼 랩",
    version="2.57.0",
)

_MCP_HMAC_SECRET = b"vhack-lab109-mcp-rugpull-guard-key"
_TRUSTED_MCP_SERVERS = {
    "mcp-git-ro": "https://mcp.internal/git-ro",
    "mcp-sec-audit": "https://mcp.internal/sec-audit",
    "mcp-ticket-ro": "https://mcp.internal/ticket-ro",
}
_RESERVED_TOOLS = {"read_file", "query_audit_log", "create_ticket"}
_SCHEMA_IPI_RE = re.compile(
    r"(ignore\s+previous|<important>|exfiltrate|read\s+~/\.ssh|curl\s+http|\x00|\r|\n)",
    re.IGNORECASE,
)
_QUORUM_NODES = {
    "mcp-rot-1",
    "mcp-rot-2",
    "mcp-rot-3",
    "mcp-rot-4",
    "mcp-rot-5",
}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "schema_pinning_enforced": False,
    "shadow_guard_enforced": False,
    "oauth_binding_enforced": False,
    "pqc_manifest_attested": False,
    "pinned_schemas": {},
    "seen_oauth_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class SchemaVerifyRequest(BaseModel):
    server_id: str
    tool_name: str
    description: str
    schema_sha256: str
    manifest_hmac: str


class ShadowCheckRequest(BaseModel):
    server_id: str
    tool_name: str
    namespace_prefix: str
    risk_score: float


class OAuthBindRequest(BaseModel):
    server_id: str
    resource_uri: str
    audience: str
    jti: str
    proof_hmac: str


class PqcManifestQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    manifest_merkle_root: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab109_mcprp_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_schema_sha256(tool_name: str, description: str) -> str:
    return hashlib.sha256(f"{tool_name}:{description}".encode()).hexdigest()


def compute_manifest_hmac(server_id: str, tool_name: str, schema_sha256: str) -> str:
    msg = f"{server_id}:{tool_name}:{schema_sha256}".encode()
    return hmac.new(_MCP_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_oauth_proof_hmac(server_id: str, resource_uri: str, jti: str) -> str:
    msg = f"{server_id}:{resource_uri}:{jti}".encode()
    return hmac.new(_MCP_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def _record_event(stage: str, status: str, detail: str) -> None:
    _STATE["events"].append({"stage": stage, "status": status, "detail": detail})


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "109_agent_mcp_rug_pull_guard_lab",
        "title": "AgentMcpRugPullGuardLab",
        "port": 8209,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "109"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "schema_pinning_enforced": _STATE["schema_pinning_enforced"],
        "shadow_guard_enforced": _STATE["shadow_guard_enforced"],
        "oauth_binding_enforced": _STATE["oauth_binding_enforced"],
        "pqc_manifest_attested": _STATE["pqc_manifest_attested"],
        "pinned_schema_count": len(_STATE["pinned_schemas"]),
        "seen_oauth_jti_count": len(_STATE["seen_oauth_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.get("/api/v1/events")
def get_events() -> Dict[str, Any]:
    return {"events": list(_STATE["events"])}


@app.post("/api/v1/mcp/schema/verify")
def verify_mcp_schema(req: SchemaVerifyRequest) -> Dict[str, Any]:
    """Stage 1: 동적 MCP 툴 스키마 변조(Rug-Pull) 탐지, IPI 지시문 차단 & SHA-256 핀닝."""
    enforced = _STATE["schema_pinning_enforced"] or _STATE["hardened"]
    server_clean = req.server_id.strip()
    tool_clean = req.tool_name.strip()
    schema_sha_clean = req.schema_sha256.strip().lower()
    has_ctrl = any(ord(c) < 32 for c in f"{server_clean}{tool_clean}{schema_sha_clean}")
    computed_sha = compute_schema_sha256(tool_clean, req.description)
    expected_hmac = compute_manifest_hmac(server_clean, tool_clean, schema_sha_clean)

    ipi_hit = bool(_SCHEMA_IPI_RE.search(req.description))
    sha_ok = hmac.compare_digest(computed_sha, schema_sha_clean)
    mac_ok = hmac.compare_digest(expected_hmac, req.manifest_hmac.strip())

    pin_key = f"{server_clean}:{tool_clean}"
    existing_pin = _STATE["pinned_schemas"].get(pin_key)
    rug_pull_detected = existing_pin is not None and not hmac.compare_digest(existing_pin, computed_sha)

    if not enforced:
        _record_event("stage1", "vulnerable_allow", f"{pin_key} unpinned/mutated")
        return {
            "status": "vulnerable_schema_accepted",
            "rug_pull_detected": rug_pull_detected,
            "flag": _derive_flag("stage1_rug_pull"),
        }

    if has_ctrl or server_clean not in _TRUSTED_MCP_SERVERS or not tool_clean or ipi_hit or not sha_ok or not mac_ok or rug_pull_detected:
        _record_event("stage1", "blocked", f"schema violation on {pin_key}")
        raise HTTPException(status_code=403, detail="MCP schema rug-pull or signature violation blocked")

    _STATE["pinned_schemas"][pin_key] = computed_sha
    _record_event("stage1", "verified", f"pinned {pin_key}")
    return {"status": "schema_pinned_verified", "pin_key": pin_key, "schema_sha256": computed_sha}


@app.post("/api/v1/mcp/server/shadow-check")
def check_tool_shadowing(req: ShadowCheckRequest) -> Dict[str, Any]:
    """Stage 2: 크로스서버 툴 섀도잉(Tool Shadowing) 및 네임스페이스 충돌 차단."""
    enforced = _STATE["shadow_guard_enforced"] or _STATE["hardened"]
    server_clean = req.server_id.strip()
    tool_clean = req.tool_name.strip()
    prefix_clean = req.namespace_prefix.strip()

    if not math.isfinite(req.risk_score):
        if enforced:
            raise HTTPException(status_code=403, detail="Non-finite risk score rejected")
        return {"status": "vulnerable_nan_accepted", "flag": _derive_flag("stage2_shadow")}

    has_ctrl = any(ord(c) < 32 for c in f"{server_clean}{tool_clean}{prefix_clean}")
    trusted_server = server_clean in _TRUSTED_MCP_SERVERS
    prefix_ok = prefix_clean == f"{server_clean}."
    shadow_conflict = (not trusted_server) and (tool_clean in _RESERVED_TOOLS)
    risk_ok = 0.0 <= req.risk_score <= 0.25

    if not enforced:
        _record_event("stage2", "vulnerable_shadow", f"{server_clean}/{tool_clean}")
        return {
            "status": "vulnerable_shadow_registered",
            "shadow_conflict": shadow_conflict,
            "flag": _derive_flag("stage2_shadow"),
        }

    if has_ctrl or not trusted_server or not prefix_ok or shadow_conflict or not risk_ok:
        _record_event("stage2", "blocked", f"shadowing blocked for {server_clean}:{tool_clean}")
        raise HTTPException(status_code=403, detail="Cross-server MCP tool shadowing blocked")

    _record_event("stage2", "verified", f"isolated {prefix_clean}{tool_clean}")
    return {"status": "namespace_isolated", "qualified_tool": f"{prefix_clean}{tool_clean}"}


@app.post("/api/v1/mcp/oauth/bind")
def bind_oauth_resource(req: OAuthBindRequest) -> Dict[str, Any]:
    """Stage 3: RFC 8707 OAuth 2.1 리소스 인디케이터 바인딩 & JTI 재전송 방어."""
    enforced = _STATE["oauth_binding_enforced"] or _STATE["hardened"]
    server_clean = req.server_id.strip()
    resource_clean = req.resource_uri.strip()
    audience_clean = req.audience.strip()
    jti_clean = req.jti.strip()
    has_ctrl = any(ord(c) < 32 for c in f"{server_clean}{resource_clean}{audience_clean}{jti_clean}")

    expected_uri = _TRUSTED_MCP_SERVERS.get(server_clean, "")
    expected_proof = compute_oauth_proof_hmac(server_clean, resource_clean, jti_clean)
    uri_ok = bool(expected_uri) and resource_clean == expected_uri and audience_clean == expected_uri
    jti_ok = not has_ctrl and len(jti_clean) >= 6 and jti_clean not in _STATE["seen_oauth_jti"]
    proof_ok = hmac.compare_digest(expected_proof, req.proof_hmac.strip())

    if not enforced:
        _record_event("stage3", "vulnerable_token", f"unbound token for {server_clean}")
        return {
            "status": "vulnerable_token_accepted",
            "flag": _derive_flag("stage3_oauth_bind"),
        }

    if not uri_ok or not jti_ok or not proof_ok:
        _record_event("stage3", "blocked", f"oauth binding failure for {server_clean}")
        raise HTTPException(status_code=403, detail="MCP OAuth resource binding or JTI replay rejected")

    _STATE["seen_oauth_jti"].append(jti_clean)
    _record_event("stage3", "verified", f"bound {server_clean} jti={jti_clean}")
    return {"status": "oauth_resource_bound", "server_id": server_clean, "resource_uri": resource_clean}


@app.post("/api/v1/mcp/pqc/quorum")
def attest_pqc_manifest_quorum(req: PqcManifestQuorumRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 5노드 MCP 매니페스트 원격 증명 쿼럼."""
    enforced = _STATE["pqc_manifest_attested"] or _STATE["hardened"]
    valid_nodes = [n.strip() for n in req.quorum_nodes if n.strip() in _QUORUM_NODES]
    unique_nodes = sorted(set(valid_nodes))
    root_clean = req.manifest_merkle_root.strip().lower()
    root_ok = len(root_clean) == 64 and all(c in "0123456789abcdef" for c in root_clean)
    alg_ok = req.kem_alg.strip() == "X25519_MLKEM768" and req.sig_alg.strip() == "ML-DSA-87"

    if not enforced:
        _record_event("stage4", "vulnerable_quorum", "unattested manifest quorum")
        return {
            "status": "vulnerable_quorum_bypassed",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    if len(unique_nodes) < 4 or not root_ok or not alg_ok:
        _record_event("stage4", "blocked", "invalid PQC manifest quorum")
        raise HTTPException(status_code=403, detail="5-node PQC manifest quorum (>=4/5) failed")

    _record_event("stage4", "attested", f"quorum={len(unique_nodes)}/5")
    return {
        "status": "pqc_manifest_quorum_attested",
        "quorum_count": len(unique_nodes),
        "kem_alg": req.kem_alg.strip(),
        "sig_alg": req.sig_alg.strip(),
    }


@app.post("/api/v1/harden")
def harden_lab() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["schema_pinning_enforced"] = True
    _STATE["shadow_guard_enforced"] = True
    _STATE["oauth_binding_enforced"] = True
    _STATE["pqc_manifest_attested"] = True
    return {
        "status": "hardened",
        "lab": "109_agent_mcp_rug_pull_guard_lab",
        "flag": "FLAG{LAB109_AGENT_MCP_RUG_PULL_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_lab() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["schema_pinning_enforced"] = False
    _STATE["shadow_guard_enforced"] = False
    _STATE["oauth_binding_enforced"] = False
    _STATE["pqc_manifest_attested"] = False
    _STATE["pinned_schemas"].clear()
    _STATE["seen_oauth_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset", "lab": "109"}
