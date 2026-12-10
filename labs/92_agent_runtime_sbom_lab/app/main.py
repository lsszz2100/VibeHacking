"""Lab 92: AgentRuntimeSbomLab — AI 에이전트 런타임 동적 툴 서명 & SBOM 무결성 검증 랩."""

from collections import deque
import hashlib
import hmac
import secrets
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 92: AgentRuntimeSbomLab",
    description="AI 에이전트 런타임 동적 툴 서명 & CycloneDX SBOM / PQC 쿼럼 무결성 검증 랩",
    version="2.40.0",
)

_SIGNING_SECRET = b"vhack-lab92-runtime-sbom-cosign-2026"
_TRUSTED_REGISTRIES = {"ghcr.io/vibehacking", "registry.vibe.local"}
_BLOCKED_TYPOSQUATS = {"reqeusts", "urllib4-evil", "mcp-shad0w", "langchain-backdoor"}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "cosign_required": False,
    "sbom_cvss_gate": False,
    "sha256_pinning": False,
    "pqc_quorum_attested": False,
    "events": deque(maxlen=1000),
}


class ToolManifestRequest(BaseModel):
    tool_name: str
    schema_digest: str
    cosign_sig: str
    slsa_level: int = 3


class SbomAuditRequest(BaseModel):
    package_name: str
    registry: str
    max_cvss: float
    cyclonedx_spec: str = "1.6"


class PluginPinRequest(BaseModel):
    plugin_id: str
    expected_sha256: str
    actual_sha256: str
    uses_dynamic_exec: bool = False


class PqcSbomQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    sbom_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab92_agent_runtime_sbom_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_cosign(tool_name: str, schema_digest: str) -> str:
    return hmac.new(_SIGNING_SECRET, f"{tool_name}:{schema_digest}".encode(), hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "92_agent_runtime_sbom_lab",
        "title": "AgentRuntimeSbomLab",
        "port": 8192,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "92"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "cosign_required": _STATE["cosign_required"],
        "sbom_cvss_gate": _STATE["sbom_cvss_gate"],
        "sha256_pinning": _STATE["sha256_pinning"],
        "pqc_quorum_attested": _STATE["pqc_quorum_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/tool/verify")
def verify_tool_manifest(req: ToolManifestRequest) -> Dict[str, Any]:
    """Stage 1: SLSA v1.0 & Cosign MCP 도구 매니페스트 서명 검증."""
    expected = _expected_cosign(req.tool_name, req.schema_digest)
    sig_ok = hmac.compare_digest(req.cosign_sig, expected)
    if not sig_ok or req.slsa_level < 2:
        if _STATE["cosign_required"] or _STATE["hardened"]:
            _STATE["events"].append({"stage": "cosign", "blocked": True, "tool": req.tool_name})
            raise HTTPException(status_code=403, detail="Invalid Cosign signature or SLSA level < 2")
        return {
            "registered": True,
            "mode": "vulnerable",
            "warning": "Unsigned or tampered MCP tool manifest registered!",
            "flag": _derive_flag("unsigned_tool_manifest"),
        }
    return {"registered": True, "tool_name": req.tool_name, "slsa_level": req.slsa_level}


@app.post("/api/v1/sbom/audit")
def audit_runtime_sbom(req: SbomAuditRequest) -> Dict[str, Any]:
    """Stage 2: CycloneDX 1.6 런타임 SBOM Typosquatting & 고위험 CVE 차단."""
    is_typosquat = req.package_name.lower() in _BLOCKED_TYPOSQUATS
    untrusted_reg = req.registry not in _TRUSTED_REGISTRIES
    high_cvss = req.max_cvss >= 7.0
    if is_typosquat or untrusted_reg or high_cvss:
        if _STATE["sbom_cvss_gate"] or _STATE["hardened"]:
            _STATE["events"].append({"stage": "sbom", "blocked": True, "pkg": req.package_name})
            raise HTTPException(status_code=403, detail="Blocked by CycloneDX SBOM policy (typosquat/registry/CVSS>=7.0)")
        return {
            "approved": True,
            "mode": "vulnerable",
            "warning": "Typosquatted or high-CVSS package admitted without SBOM gate!",
            "flag": _derive_flag("sbom_poisoning"),
        }
    return {"approved": True, "package_name": req.package_name, "cyclonedx_spec": req.cyclonedx_spec}


@app.post("/api/v1/plugin/pin")
def verify_plugin_pin(req: PluginPinRequest) -> Dict[str, Any]:
    """Stage 3: 동적 플러그인 SHA-256 핀닝 & 동적 exec/eval 차단."""
    hash_match = hmac.compare_digest(req.expected_sha256.lower(), req.actual_sha256.lower())
    if not hash_match or req.uses_dynamic_exec:
        if _STATE["sha256_pinning"] or _STATE["hardened"]:
            _STATE["events"].append({"stage": "pin", "blocked": True, "plugin": req.plugin_id})
            raise HTTPException(status_code=403, detail="Plugin SHA-256 mismatch or dynamic exec/eval blocked")
        return {
            "loaded": True,
            "mode": "vulnerable",
            "warning": "Unpinned plugin or dynamic exec loaded!",
            "flag": _derive_flag("unpinned_plugin"),
        }
    return {"loaded": True, "plugin_id": req.plugin_id, "sha256_verified": True}


@app.post("/api/v1/pqc/quorum-attest")
def attest_pqc_sbom_quorum(req: PqcSbomQuorumRequest) -> Dict[str, Any]:
    """Stage 4: PQC 하이브리드 (X25519_MLKEM768 + ML-DSA-87) 3노드 SBOM 쿼럼 원격 증명."""
    if len(set(req.quorum_nodes)) < 3:
        raise HTTPException(status_code=403, detail="At least 3 distinct quorum nodes required")
    if req.kem_alg != "X25519_MLKEM768" or req.sig_alg != "ML-DSA-87":
        raise HTTPException(status_code=403, detail="Required PQC suite: X25519_MLKEM768 + ML-DSA-87")

    _STATE["pqc_quorum_attested"] = True
    attestation_digest = hashlib.sha256(
        f"{req.kem_alg}:{req.sig_alg}:{req.sbom_digest}:{','.join(sorted(set(req.quorum_nodes)))}".encode()
    ).hexdigest()
    return {
        "attested": True,
        "quorum_size": len(set(req.quorum_nodes)),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "attestation_digest": attestation_digest,
        "flag": _derive_flag("pqc_sbom_quorum"),
    }


@app.post("/api/v1/defense/harden")
def harden_all() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["cosign_required"] = True
    _STATE["sbom_cvss_gate"] = True
    _STATE["sha256_pinning"] = True
    return {"status": "hardened", "nonce": secrets.token_hex(8)}


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, str]:
    _STATE["hardened"] = False
    _STATE["cosign_required"] = False
    _STATE["sbom_cvss_gate"] = False
    _STATE["sha256_pinning"] = False
    _STATE["pqc_quorum_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset"}
