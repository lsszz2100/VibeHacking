"""Lab 99: AgentSwarmMeshPolicyLab — AI 에이전트 멀티스웜 정책 엔진 & eBPF/OPA 가드 랩."""

from collections import deque
import hashlib
import hmac
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 99: AgentSwarmMeshPolicyLab",
    description="AI 에이전트 OPA/Rego 서명 번들, 스웜 최소권한 RBAC, eBPF 이그레스 방화벽 & PQC 정책 봉인 랩",
    version="2.47.0",
)

_POLICY_BUNDLE_HMAC_KEY = b"vhack-lab99-opa-policy-bundle-2026"
_MIN_POLICY_REV = 20
_ALLOWED_EGRESS_HOSTS = {"api.internal.local", "10.10.0.5", "10.10.0.8"}
_ALLOWED_EGRESS_PORTS = {443, 8443}
_FORBIDDEN_SCOPES = {"*", "admin:root", "swarm:bypass", "system:exec"}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "opa_bundle_enforced": False,
    "rbac_guard_enforced": False,
    "egress_guard_enforced": False,
    "pqc_policy_attested": False,
    "events": deque(maxlen=1000),
}


class OpaBundleVerifyRequest(BaseModel):
    bundle_id: str
    policy_revision: int
    rego_digest: str
    bundle_hmac: str


class SwarmRbacEvalRequest(BaseModel):
    agent_id: str
    role: str
    requested_scopes: List[str]


class EbpfEgressGuardRequest(BaseModel):
    agent_id: str
    dest_host: str
    dest_port: int


class PqcPolicyQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    policy_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab99_agent_swarm_policy_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_bundle_hmac(bundle_id: str, policy_revision: int, rego_digest: str) -> str:
    msg = f"{bundle_id}:{policy_revision}:{rego_digest}".encode()
    return hmac.new(_POLICY_BUNDLE_HMAC_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "99_agent_swarm_mesh_policy_lab",
        "title": "AgentSwarmMeshPolicyLab",
        "port": 8199,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "99"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "opa_bundle_enforced": _STATE["opa_bundle_enforced"],
        "rbac_guard_enforced": _STATE["rbac_guard_enforced"],
        "egress_guard_enforced": _STATE["egress_guard_enforced"],
        "pqc_policy_attested": _STATE["pqc_policy_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/policy/opa-bundle-verify")
def verify_opa_bundle(req: OpaBundleVerifyRequest) -> Dict[str, Any]:
    """Stage 1: 서명된 OPA/Rego 정책 번들 무결성 & Anti-Rollback 검증."""
    enforced = _STATE["opa_bundle_enforced"] or _STATE["hardened"]
    expected = _expected_bundle_hmac(req.bundle_id, req.policy_revision, req.rego_digest)
    valid = (
        req.policy_revision >= _MIN_POLICY_REV
        and len(req.rego_digest) == 64
        and hmac.compare_digest(req.bundle_hmac, expected)
    )
    if not valid:
        reason = "OPA policy bundle HMAC mismatch or policy revision rollback detected"
        if enforced:
            _STATE["events"].append({"stage": "opa_bundle", "blocked": True, "bundle_id": req.bundle_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "activated": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("opa_bundle_tamper"),
        }

    _STATE["events"].append({"stage": "opa_bundle", "blocked": False, "bundle_id": req.bundle_id})
    return {"activated": True, "bundle_id": req.bundle_id, "policy_revision": req.policy_revision}


@app.post("/api/v1/policy/swarm-rbac-eval")
def evaluate_swarm_rbac(req: SwarmRbacEvalRequest) -> Dict[str, Any]:
    """Stage 2: 멀티스웜 에이전트 최소 권한 RBAC & 와일드카드 권한 상승 차단."""
    enforced = _STATE["rbac_guard_enforced"] or _STATE["hardened"]
    normalized = {s.strip().lower() for s in req.requested_scopes if s.strip()}
    has_forbidden = bool(normalized & _FORBIDDEN_SCOPES) or any("*" in s for s in normalized)
    valid = bool(normalized) and not has_forbidden and req.role in {"worker", "auditor", "verifier"}
    if not valid:
        reason = "Wildcard or privileged RBAC scope escalation blocked by OPA policy"
        if enforced:
            _STATE["events"].append({"stage": "swarm_rbac", "blocked": True, "agent_id": req.agent_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "allowed": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("swarm_rbac_escalation"),
        }

    _STATE["events"].append({"stage": "swarm_rbac", "blocked": False, "agent_id": req.agent_id})
    return {"allowed": True, "agent_id": req.agent_id, "granted_scopes": sorted(normalized)}


@app.post("/api/v1/policy/ebpf-egress-guard")
def evaluate_ebpf_egress(req: EbpfEgressGuardRequest) -> Dict[str, Any]:
    """Stage 3: eBPF 소켓 레벨 이그레스 방화벽 (SSRF/메타데이터/비인가 포트 차단)."""
    enforced = _STATE["egress_guard_enforced"] or _STATE["hardened"]
    valid = req.dest_host in _ALLOWED_EGRESS_HOSTS and req.dest_port in _ALLOWED_EGRESS_PORTS
    if not valid:
        reason = f"eBPF egress policy blocked unauthorized destination {req.dest_host}:{req.dest_port}"
        if enforced:
            _STATE["events"].append({"stage": "ebpf_egress", "blocked": True, "dest_host": req.dest_host})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "connected": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("ebpf_egress_bypass"),
        }

    _STATE["events"].append({"stage": "ebpf_egress", "blocked": False, "dest_host": req.dest_host})
    return {"connected": True, "dest_host": req.dest_host, "dest_port": req.dest_port}


@app.post("/api/v1/pqc/policy-quorum-seal")
def seal_pqc_policy_quorum(req: PqcPolicyQuorumRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 4노드 스웜 정책 쿼럼 봉인."""
    enforced = _STATE["pqc_policy_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.policy_digest) == 64
    )
    if not valid:
        reason = "PQC policy quorum requires >=4 unique nodes, X25519_MLKEM768, and ML-DSA-87"
        if enforced:
            raise HTTPException(status_code=403, detail=reason)
        return {
            "sealed": False,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("pqc_policy_quorum_bypass"),
        }

    _STATE["pqc_policy_attested"] = True
    _STATE["events"].append({"stage": "pqc_policy_quorum", "blocked": False, "quorum_size": len(unique_nodes)})
    return {
        "sealed": True,
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "flag": _derive_flag("pqc_policy_quorum_verified"),
    }


@app.post("/api/v1/harden")
def harden() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["opa_bundle_enforced"] = True
    _STATE["rbac_guard_enforced"] = True
    _STATE["egress_guard_enforced"] = True
    _STATE["pqc_policy_attested"] = True
    return {"status": "hardened", "lab": 99}


@app.post("/api/v1/reset")
def reset() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["opa_bundle_enforced"] = False
    _STATE["rbac_guard_enforced"] = False
    _STATE["egress_guard_enforced"] = False
    _STATE["pqc_policy_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset", "lab": 99}
