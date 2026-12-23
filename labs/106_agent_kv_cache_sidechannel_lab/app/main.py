"""Lab 106: AgentKvCacheSidechannelLab — AI 에이전트 KV-Cache 테넌트 격리 & 추론 측채널 방어 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 106: AgentKvCacheSidechannelLab",
    description="멀티테넌트 KV-Cache 프리픽스 키 격리, 상수시간 타이밍 측채널 방어, HBM 제로화/투기적 디코딩 플러시 & 5노드 PQC 원격 증명 랩",
    version="2.54.0",
)

_KV_SALT_SECRET = b"vhack-lab106-kvcache-tenant-salt"

_STATE: Dict[str, Any] = {
    "hardened": False,
    "prefix_isolation_enforced": False,
    "timing_guard_enforced": False,
    "hbm_zeroize_enforced": False,
    "pqc_kv_attested": False,
    "events": deque(maxlen=1000),
}


class KvPrefixRequest(BaseModel):
    tenant_id: str
    cache_namespace: str
    prefix_hash: str
    prefix_salted_hmac: str
    shared_across_tenants: bool = False


class KvTimingRequest(BaseModel):
    jitter_ms: float
    padded_block_size: int
    constant_time_masking: bool


class HbmZeroizeRequest(BaseModel):
    prev_tenant: str
    next_tenant: str
    hbm_pages_zeroized: bool
    speculative_draft_flushed: bool
    eviction_latency_us: int


class PqcKvQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    kv_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab106_kvcache_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_kv_hmac(tenant_id: str, prefix_hash: str) -> str:
    msg = f"{tenant_id}:{prefix_hash}".encode()
    return hmac.new(_KV_SALT_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "106_agent_kv_cache_sidechannel_lab",
        "title": "AgentKvCacheSidechannelLab",
        "port": 8206,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "106"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "prefix_isolation_enforced": _STATE["prefix_isolation_enforced"],
        "timing_guard_enforced": _STATE["timing_guard_enforced"],
        "hbm_zeroize_enforced": _STATE["hbm_zeroize_enforced"],
        "pqc_kv_attested": _STATE["pqc_kv_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/kvcache/prefix/isolate")
def isolate_kv_prefix(req: KvPrefixRequest) -> Dict[str, Any]:
    """Stage 1: 테넌트 솔트 HMAC 바인딩 및 크로스-테넌트 KV 프리픽스 공유 차단."""
    enforced = _STATE["prefix_isolation_enforced"] or _STATE["hardened"]
    tenant_clean = req.tenant_id.strip()
    ctrl_ok = not (_has_ctrl(req.tenant_id) or _has_ctrl(req.cache_namespace) or _has_ctrl(req.prefix_hash))
    ns_ok = bool(tenant_clean) and req.cache_namespace == f"kv-{tenant_clean}"
    expected_mac = compute_kv_hmac(tenant_clean, req.prefix_hash)
    mac_ok = bool(req.prefix_hash.strip()) and hmac.compare_digest(req.prefix_salted_hmac, expected_mac)
    valid = ctrl_ok and ns_ok and mac_ok and (req.shared_across_tenants is False)

    if enforced and not valid:
        _STATE["events"].append({"stage": "kv_prefix", "blocked": req.tenant_id})
        raise HTTPException(status_code=403, detail="Blocked cross-tenant KV-Cache prefix sharing")

    if not enforced and not valid:
        return {
            "status": "kv_prefix_leaked",
            "warning": "Unsalted or cross-tenant KV-Cache prefix hit exposed",
            "flag": _derive_flag("stage1_kv_prefix"),
        }

    return {"status": "kv_prefix_isolated", "namespace": req.cache_namespace}


@app.post("/api/v1/kvcache/timing/guard")
def guard_kv_timing(req: KvTimingRequest) -> Dict[str, Any]:
    """Stage 2: 추론 지연 편차(<=2ms) 및 64토큰 블록 패딩 기반 타이밍 측채널 방어."""
    enforced = _STATE["timing_guard_enforced"] or _STATE["hardened"]
    jitter_ok = math.isfinite(req.jitter_ms) and 0.0 <= req.jitter_ms <= 2.0
    pad_ok = req.padded_block_size >= 64 and req.padded_block_size % 64 == 0
    valid = jitter_ok and pad_ok and (req.constant_time_masking is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "kv_timing", "jitter_ms": req.jitter_ms})
        raise HTTPException(status_code=403, detail="Blocked potential inference timing side-channel")

    if not enforced and not valid:
        return {
            "status": "timing_sidechannel_exposed",
            "warning": "Variable KV-hit latency leaks prompt prefix tokens",
            "flag": _derive_flag("stage2_kv_timing"),
        }

    return {"status": "timing_normalized", "padded_block_size": req.padded_block_size}


@app.post("/api/v1/kvcache/hbm/zeroize")
def zeroize_hbm_pages(req: HbmZeroizeRequest) -> Dict[str, Any]:
    """Stage 3: 테넌트 전환 시 HBM 페이지 제로화 및 투기적 디코딩 드래프트 플러시 검증."""
    enforced = _STATE["hbm_zeroize_enforced"] or _STATE["hardened"]
    prev_clean = req.prev_tenant.strip()
    next_clean = req.next_tenant.strip()
    ctrl_ok = not (_has_ctrl(req.prev_tenant) or _has_ctrl(req.next_tenant))
    switched = ctrl_ok and bool(prev_clean) and bool(next_clean) and prev_clean != next_clean
    valid = (
        switched
        and req.hbm_pages_zeroized is True
        and req.speculative_draft_flushed is True
        and 0 <= req.eviction_latency_us <= 50
    )

    if enforced and not valid:
        _STATE["events"].append({"stage": "hbm_zeroize", "next_tenant": req.next_tenant})
        raise HTTPException(status_code=403, detail="HBM zeroization or draft flush incomplete on tenant switch")

    if not enforced and not valid:
        return {
            "status": "stale_hbm_residue",
            "warning": "Residual KV tensors or speculative draft tokens exposed across tenants",
            "flag": _derive_flag("stage3_hbm_zeroize"),
        }

    return {"status": "hbm_zeroized", "eviction_latency_us": req.eviction_latency_us}


@app.post("/api/v1/kvcache/attest")
def attest_pqc_kv_quorum(req: PqcKvQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 기밀 KV-Cache 쿼럼 증명(>=4/5)."""
    enforced = _STATE["pqc_kv_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.kv_merkle_root.strip()) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC KV-Cache attestation quorum failed")

    if not enforced and not valid:
        return {
            "status": "unattested_kv_mesh",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_kv_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["prefix_isolation_enforced"] = True
    _STATE["timing_guard_enforced"] = True
    _STATE["hbm_zeroize_enforced"] = True
    _STATE["pqc_kv_attested"] = True
    return {
        "status": "hardened",
        "lab": "106_agent_kv_cache_sidechannel_lab",
        "flag": "FLAG{LAB106_AGENT_KV_CACHE_SIDECHANNEL_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["prefix_isolation_enforced"] = False
    _STATE["timing_guard_enforced"] = False
    _STATE["hbm_zeroize_enforced"] = False
    _STATE["pqc_kv_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset"}
