"""Lab 107: AgentLoraAdapterSupplyChainLab — AI 에이전트 LoRA 어댑터 무결성 & 가중치 제로 트러스트 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 107: AgentLoraAdapterSupplyChainLab",
    description="LoRA 어댑터 SafeTensors 서명·베이스 모델 핀닝, 병합 델타 백도어 이상치 차단, 멀티테넌트 어댑터 VRAM 격리 & 5노드 PQC 레지스트리 쿼럼 랩",
    version="2.55.0",
)

_LORA_SIGNING_SECRET = b"vhack-lab107-lora-adapter-signing-key"
_ALLOWED_FORMATS = {"safetensors"}
_MAX_LORA_RANK = 64
_MAX_LORA_ALPHA_SCALE = 2.0
_MAX_L2_DELTA = 5.0
_MAX_EVICTION_US = 100

_STATE: Dict[str, Any] = {
    "hardened": False,
    "adapter_sig_enforced": False,
    "merge_guard_enforced": False,
    "tenant_slot_enforced": False,
    "pqc_lora_attested": False,
    "events": deque(maxlen=1000),
}


class LoraAdapterVerifyRequest(BaseModel):
    adapter_id: str
    artifact_format: str
    base_model_sha256: str
    pinned_base_sha256: str
    signature_hmac: str


class LoraMergeGuardRequest(BaseModel):
    adapter_rank: int
    alpha_scale: float
    l2_norm_delta: float
    backdoor_trigger_score: float = 0.0


class LoraTenantIsolateRequest(BaseModel):
    prev_tenant: str
    next_tenant: str
    adapter_namespace: str
    shared_across_tenants: bool = False
    slot_zeroized: bool = True
    eviction_latency_us: int = 50


class PqcLoraQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    adapter_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab107_lora_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_adapter_hmac(adapter_id: str, artifact_format: str, base_model_sha256: str) -> str:
    msg = f"{adapter_id}:{artifact_format}:{base_model_sha256}".encode()
    return hmac.new(_LORA_SIGNING_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "107_agent_lora_supply_chain_lab",
        "title": "AgentLoraAdapterSupplyChainLab",
        "port": 8207,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "107"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "adapter_sig_enforced": _STATE["adapter_sig_enforced"],
        "merge_guard_enforced": _STATE["merge_guard_enforced"],
        "tenant_slot_enforced": _STATE["tenant_slot_enforced"],
        "pqc_lora_attested": _STATE["pqc_lora_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/lora/adapter/verify")
def verify_lora_adapter(req: LoraAdapterVerifyRequest) -> Dict[str, Any]:
    """Stage 1: SafeTensors 전용 포맷, 베이스 모델 SHA-256 핀닝 및 어댑터 HMAC-SHA256 서명 검증."""
    enforced = _STATE["adapter_sig_enforced"] or _STATE["hardened"]
    adapter_clean = req.adapter_id.strip()
    fmt_clean = req.artifact_format.strip().lower()
    base_clean = req.base_model_sha256.strip().lower()
    pinned_clean = req.pinned_base_sha256.strip().lower()
    ctrl_ok = not (_has_ctrl(req.adapter_id) or _has_ctrl(req.artifact_format) or _has_ctrl(req.base_model_sha256))
    fmt_ok = fmt_clean in _ALLOWED_FORMATS
    pin_ok = len(pinned_clean) >= 32 and hmac.compare_digest(base_clean, pinned_clean)
    expected_mac = compute_adapter_hmac(adapter_clean, fmt_clean, base_clean)
    mac_ok = bool(adapter_clean) and hmac.compare_digest(req.signature_hmac, expected_mac)
    valid = ctrl_ok and fmt_ok and pin_ok and mac_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "lora_verify", "blocked": adapter_clean})
        raise HTTPException(status_code=403, detail="Blocked unsigned or non-SafeTensors LoRA adapter")

    if not enforced and not valid:
        return {
            "status": "lora_supply_chain_compromised",
            "warning": "Untrusted pickle/unpinned LoRA adapter accepted",
            "flag": _derive_flag("stage1_lora_verify"),
        }

    return {"status": "lora_adapter_verified", "adapter_id": adapter_clean, "format": fmt_clean}


@app.post("/api/v1/lora/merge/guard")
def guard_lora_merge(req: LoraMergeGuardRequest) -> Dict[str, Any]:
    """Stage 2: LoRA 병합 Rank/Alpha 스케일·L2 노름 델타 상한 및 백도어 트리거 이상치 차단."""
    enforced = _STATE["merge_guard_enforced"] or _STATE["hardened"]
    rank_ok = 1 <= req.adapter_rank <= _MAX_LORA_RANK
    alpha_ok = math.isfinite(req.alpha_scale) and 0.0 < req.alpha_scale <= _MAX_LORA_ALPHA_SCALE
    delta_ok = math.isfinite(req.l2_norm_delta) and 0.0 < req.l2_norm_delta <= _MAX_L2_DELTA
    trigger_ok = math.isfinite(req.backdoor_trigger_score) and 0.0 <= req.backdoor_trigger_score < 0.35
    valid = rank_ok and alpha_ok and delta_ok and trigger_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "lora_merge", "rank": req.adapter_rank})
        raise HTTPException(status_code=403, detail="Blocked anomalous LoRA merge delta or backdoor trigger")

    if not enforced and not valid:
        return {
            "status": "lora_backdoor_merged",
            "warning": "Excessive rank/alpha scale or backdoor trigger weight merged",
            "flag": _derive_flag("stage2_lora_merge"),
        }

    return {"status": "lora_merge_safe", "adapter_rank": req.adapter_rank, "l2_norm_delta": req.l2_norm_delta}


@app.post("/api/v1/lora/tenant/isolate")
def isolate_lora_tenant(req: LoraTenantIsolateRequest) -> Dict[str, Any]:
    """Stage 3: 멀티테넌트 LoRA 어댑터 핫스왑 네임스페이스 격리 및 VRAM 슬롯 제로화 검증."""
    enforced = _STATE["tenant_slot_enforced"] or _STATE["hardened"]
    prev_clean = req.prev_tenant.strip()
    next_clean = req.next_tenant.strip()
    ctrl_ok = not (_has_ctrl(req.prev_tenant) or _has_ctrl(req.next_tenant) or _has_ctrl(req.adapter_namespace))
    switched = ctrl_ok and bool(prev_clean) and bool(next_clean) and prev_clean != next_clean
    ns_ok = bool(next_clean) and req.adapter_namespace == f"lora-{next_clean}"
    valid = (
        switched
        and ns_ok
        and (req.shared_across_tenants is False)
        and (req.slot_zeroized is True)
        and 0 <= req.eviction_latency_us <= _MAX_EVICTION_US
    )

    if enforced and not valid:
        _STATE["events"].append({"stage": "lora_tenant", "next_tenant": next_clean})
        raise HTTPException(status_code=403, detail="Cross-tenant LoRA adapter isolation or slot wipe failed")

    if not enforced and not valid:
        return {
            "status": "lora_tenant_bleed",
            "warning": "Residual LoRA adapter weights exposed across tenants",
            "flag": _derive_flag("stage3_lora_tenant"),
        }

    return {"status": "lora_tenant_isolated", "namespace": req.adapter_namespace}


@app.post("/api/v1/lora/attest")
def attest_pqc_lora_quorum(req: PqcLoraQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) LoRA 레지스트리 원격 증명(>=4/5)."""
    enforced = _STATE["pqc_lora_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.adapter_merkle_root.strip()) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC LoRA registry attestation quorum failed")

    if not enforced and not valid:
        return {
            "status": "unattested_lora_registry",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_lora_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["adapter_sig_enforced"] = True
    _STATE["merge_guard_enforced"] = True
    _STATE["tenant_slot_enforced"] = True
    _STATE["pqc_lora_attested"] = True
    return {
        "status": "hardened",
        "lab": "107_agent_lora_supply_chain_lab",
        "flag": "FLAG{LAB107_AGENT_LORA_SUPPLY_CHAIN_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["adapter_sig_enforced"] = False
    _STATE["merge_guard_enforced"] = False
    _STATE["tenant_slot_enforced"] = False
    _STATE["pqc_lora_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset"}
