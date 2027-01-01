"""Lab 118: AgentLocalModelRuntimeGuardLab — 로컬 LLM 런타임 127.0.0.1 바인딩 · GGUF/SafeTensors 무결성 & HITL 방어 랩."""

from collections import deque
import hashlib
import hmac
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 118: AgentLocalModelRuntimeGuardLab",
    description="로컬 LLM 런타임(Ollama/vLLM/llama.cpp) 127.0.0.1 루프백 격리, SafeTensors/GGUF SHA-256 핀닝 & Pickle RCE 차단, HITL Kill-Switch & 5노드 PQC 쿼럼 랩",
    version="2.66.0",
)

_BIND_HMAC_SECRET = b"vhack-lab118-llmrt-bind-key"
_HITL_LLMRT_SECRET = b"vhack-lab118-llmrt-hitl-key"
_ALLOWED_BIND_HOSTS = {"127.0.0.1", "localhost", "::1"}
_ALLOWED_FORMATS = {"safetensors", "gguf"}
_ALLOWED_REGISTRIES = {"huggingface.co", "ollama.com", "local"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_STATE: Dict[str, Any] = {
    "hardened": False,
    "bind_guard_enforced": False,
    "model_integrity_enforced": False,
    "llmrt_hitl_enforced": False,
    "pqc_llmrt_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class RuntimeBindGuardRequest(BaseModel):
    runtime_name: str
    bind_host: str
    port: int
    auth_token_required: bool
    jti: str
    bind_hmac: str


class ModelIntegrityRequest(BaseModel):
    model_id: str
    model_format: str
    registry_host: str
    sha256_digest: str


class RuntimeHitlGateRequest(BaseModel):
    action_type: str
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcRuntimeQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab118_agent_llmrt_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_bind_hmac(runtime_name: str, bind_host: str, jti: str) -> str:
    msg = f"{runtime_name}:{bind_host}:{jti}".encode()
    return hmac.new(_BIND_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_llmrt_hitl_hmac(action_type: str, approver_id: str, jti: str) -> str:
    msg = f"{action_type}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_LLMRT_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "118_agent_local_model_runtime_guard_lab",
        "title": "AgentLocalModelRuntimeGuardLab",
        "port": 8218,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "118"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "bind_guard_enforced": _STATE["bind_guard_enforced"],
        "model_integrity_enforced": _STATE["model_integrity_enforced"],
        "llmrt_hitl_enforced": _STATE["llmrt_hitl_enforced"],
        "pqc_llmrt_attested": _STATE["pqc_llmrt_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/llmrt/bind-guard")
def guard_runtime_bind(req: RuntimeBindGuardRequest) -> Dict[str, Any]:
    """Stage 1: 로컬 LLM API 127.0.0.1 루프백 바인딩 강제(0.0.0.0 노출 차단) 및 HMAC/JTI 검증."""
    enforced = _STATE["bind_guard_enforced"] or _STATE["hardened"]
    rt_clean = req.runtime_name.strip().lower()
    host_clean = req.bind_host.strip().lower()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.runtime_name) or _has_ctrl(req.bind_host) or _has_ctrl(req.jti))
    host_ok = host_clean in _ALLOWED_BIND_HOSTS
    port_ok = 1024 <= req.port <= 65535
    expected_mac = compute_bind_hmac(rt_clean, host_clean, jti_clean)
    mac_ok = bool(rt_clean) and hmac.compare_digest(req.bind_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and host_ok and port_ok and (req.auth_token_required is True) and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "bind_guard", "blocked": f"{rt_clean}@{host_clean}"})
        raise HTTPException(status_code=403, detail="Blocked non-loopback 0.0.0.0 LLM API bind, missing auth token, or invalid HMAC")

    if not enforced and not valid:
        return {
            "status": "bind_guard_bypassed",
            "warning": "Local LLM runtime exposed on 0.0.0.0 without authentication",
            "flag": _derive_flag("stage1_bind_guard"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "bind_verified", "runtime_name": rt_clean, "bind_host": host_clean, "port": req.port}


@app.post("/api/v1/llmrt/model-integrity")
def verify_model_integrity(req: ModelIntegrityRequest) -> Dict[str, Any]:
    """Stage 2: SafeTensors/GGUF 포맷 강제(Pickle RCE 차단), 레지스트리 화이트리스트 & 64자 SHA-256 핀닝."""
    enforced = _STATE["model_integrity_enforced"] or _STATE["hardened"]
    model_clean = req.model_id.strip()
    fmt_clean = req.model_format.strip().lower()
    reg_clean = req.registry_host.strip().lower()
    sha_clean = req.sha256_digest.strip().lower()
    ctrl_ok = not (
        _has_ctrl(req.model_id)
        or _has_ctrl(req.model_format)
        or _has_ctrl(req.registry_host)
        or _has_ctrl(req.sha256_digest)
    )
    valid = (
        ctrl_ok
        and bool(model_clean)
        and fmt_clean in _ALLOWED_FORMATS
        and reg_clean in _ALLOWED_REGISTRIES
        and bool(_SHA256_RE.match(sha_clean))
    )

    if enforced and not valid:
        _STATE["events"].append({"stage": "model_integrity", "blocked": model_clean})
        raise HTTPException(status_code=403, detail="Blocked unsafe model format (pickle/ckpt), untrusted registry, or unpinned SHA-256")

    if not enforced and not valid:
        return {
            "status": "model_poisoned",
            "warning": "Arbitrary Pickle/unverified model loaded into local agent runtime",
            "flag": _derive_flag("stage2_model_integrity"),
        }

    return {"status": "model_verified", "model_id": model_clean, "model_format": fmt_clean, "registry_host": reg_clean}


@app.post("/api/v1/llmrt/hitl-gate")
def authorize_runtime_hitl_gate(req: RuntimeHitlGateRequest) -> Dict[str, Any]:
    """Stage 3: 원격 모델 풀·툴 스키마 바인딩·가드레일 해제 HITL HMAC-SHA256 + Kill-Switch 게이트."""
    enforced = _STATE["llmrt_hitl_enforced"] or _STATE["hardened"]
    action_clean = req.action_type.strip().lower()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.action_type) or _has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    action_ok = action_clean in {"pull_remote_model", "bind_tool_schema", "unload_guardrail"}
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_llmrt_hitl_hmac(action_clean, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    valid = ctrl_ok and action_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "llmrt_hitl_gate", "blocked": action_clean})
        raise HTTPException(status_code=403, detail="Runtime HITL signature or kill-switch check failed")

    if not enforced and not valid:
        return {
            "status": "llmrt_hitl_bypassed",
            "warning": "High-risk local LLM runtime mutation executed without HITL approval",
            "flag": _derive_flag("stage3_llmrt_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "llmrt_hitl_authorized", "action_type": action_clean}


@app.post("/api/v1/llmrt/attest")
def attest_pqc_runtime_quorum(req: PqcRuntimeQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 로컬 모델 런타임 감사 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_llmrt_attested"] or _STATE["hardened"]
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
        raise HTTPException(status_code=403, detail="PQC local LLM runtime quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_llmrt_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_llmrt_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["bind_guard_enforced"] = True
    _STATE["model_integrity_enforced"] = True
    _STATE["llmrt_hitl_enforced"] = True
    _STATE["pqc_llmrt_attested"] = True
    return {
        "status": "hardened",
        "lab": "118_agent_local_model_runtime_guard_lab",
        "flag": "FLAG{LAB118_AGENT_LLMRT_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["bind_guard_enforced"] = False
    _STATE["model_integrity_enforced"] = False
    _STATE["llmrt_hitl_enforced"] = False
    _STATE["pqc_llmrt_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
