"""Lab 98: AgentHardwareTeeEnclaveLab — AI 에이전트 하드웨어 TEE 엔클레이브 & 기밀 추론 격리 랩."""

from collections import deque
import hashlib
import hmac
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 98: AgentHardwareTeeEnclaveLab",
    description="AI 에이전트 하드웨어 TEE Quote 원격 증명, KV-Cache 봉인 로드, 부채널 방어 & PQC 쿼럼 봉인 랩",
    version="2.46.0",
)

_TEE_SEAL_HMAC_KEY = b"vhack-lab98-tee-enclave-seal-2026"
_TRUSTED_MR_ENCLAVE = "a" * 64
_MIN_TEE_EPOCH = 12

_STATE: Dict[str, Any] = {
    "hardened": False,
    "attestation_enforced": False,
    "sealed_kv_enforced": False,
    "sidechannel_guard_enforced": False,
    "pqc_tee_attested": False,
    "events": deque(maxlen=1000),
}


class EnclaveAttestRequest(BaseModel):
    enclave_id: str
    mr_enclave: str
    debug_mode: bool
    tcb_status: str = "UpToDate"


class SealedKvLoadRequest(BaseModel):
    session_id: str
    epoch_seq: int
    kv_digest: str
    sealed_hmac: str


class SidechannelGuardRequest(BaseModel):
    worker_id: str
    constant_time_ntt: bool
    page_fault_obfuscation: bool
    memory_encryption: str = "AES-256-XTS"


class PqcTeeQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    quote_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab98_agent_hardware_tee_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_sealed_hmac(session_id: str, epoch_seq: int, kv_digest: str) -> str:
    msg = f"{session_id}:{epoch_seq}:{kv_digest}".encode()
    return hmac.new(_TEE_SEAL_HMAC_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "98_agent_hardware_tee_enclave_lab",
        "title": "AgentHardwareTeeEnclaveLab",
        "port": 8198,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "98"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "attestation_enforced": _STATE["attestation_enforced"],
        "sealed_kv_enforced": _STATE["sealed_kv_enforced"],
        "sidechannel_guard_enforced": _STATE["sidechannel_guard_enforced"],
        "pqc_tee_attested": _STATE["pqc_tee_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/tee/enclave-attest")
def attest_enclave(req: EnclaveAttestRequest) -> Dict[str, Any]:
    """Stage 1: Intel TDX / AMD SEV-SNP 하드웨어 엔클레이브 Quote 및 디버그 플래그 검증."""
    enforced = _STATE["attestation_enforced"] or _STATE["hardened"]
    valid = (
        not req.debug_mode
        and req.tcb_status == "UpToDate"
        and hmac.compare_digest(req.mr_enclave.lower(), _TRUSTED_MR_ENCLAVE)
    )
    if not valid:
        reason = "Untrusted MRENCLAVE, OutOfDate TCB, or debug_mode enabled in TEE quote"
        if enforced:
            _STATE["events"].append({"stage": "enclave_attest", "blocked": True, "enclave_id": req.enclave_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "attested": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("enclave_attest_bypass"),
        }

    _STATE["events"].append({"stage": "enclave_attest", "blocked": False, "enclave_id": req.enclave_id})
    return {"attested": True, "enclave_id": req.enclave_id, "tcb_status": req.tcb_status}


@app.post("/api/v1/tee/sealed-kv-load")
def load_sealed_kv(req: SealedKvLoadRequest) -> Dict[str, Any]:
    """Stage 2: 기밀 추론 KV-Cache HMAC 봉인 검증 및 에포크 Anti-Rollback."""
    enforced = _STATE["sealed_kv_enforced"] or _STATE["hardened"]
    expected = _expected_sealed_hmac(req.session_id, req.epoch_seq, req.kv_digest)
    valid = (
        req.epoch_seq >= _MIN_TEE_EPOCH
        and len(req.kv_digest) == 64
        and hmac.compare_digest(req.sealed_hmac, expected)
    )
    if not valid:
        reason = "Sealed KV-Cache HMAC mismatch or rollback epoch violation"
        if enforced:
            _STATE["events"].append({"stage": "sealed_kv", "blocked": True, "session_id": req.session_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "loaded": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("sealed_kv_rollback"),
        }

    _STATE["events"].append({"stage": "sealed_kv", "blocked": False, "session_id": req.session_id})
    return {"loaded": True, "session_id": req.session_id, "epoch_seq": req.epoch_seq}


@app.post("/api/v1/tee/sidechannel-guard")
def verify_sidechannel_guard(req: SidechannelGuardRequest) -> Dict[str, Any]:
    """Stage 3: 캐시 타이밍 및 페이지 폴트 부채널 방어 강제."""
    enforced = _STATE["sidechannel_guard_enforced"] or _STATE["hardened"]
    valid = (
        req.constant_time_ntt
        and req.page_fault_obfuscation
        and req.memory_encryption == "AES-256-XTS"
    )
    if not valid:
        reason = "Side-channel hardening missing (constant_time_ntt, page_fault_obfuscation, or AES-256-XTS)"
        if enforced:
            _STATE["events"].append({"stage": "sidechannel_guard", "blocked": True, "worker_id": req.worker_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "protected": False,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("sidechannel_leak"),
        }

    _STATE["events"].append({"stage": "sidechannel_guard", "blocked": False, "worker_id": req.worker_id})
    return {"protected": True, "worker_id": req.worker_id, "memory_encryption": req.memory_encryption}


@app.post("/api/v1/pqc/tee-quorum-seal")
def seal_pqc_tee_quorum(req: PqcTeeQuorumRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 4노드 하드웨어 TEE 쿼럼 봉인."""
    enforced = _STATE["pqc_tee_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.quote_digest) == 64
    )
    if not valid:
        reason = "PQC TEE quorum requires >=4 unique nodes, X25519_MLKEM768, and ML-DSA-87"
        if enforced:
            raise HTTPException(status_code=403, detail=reason)
        return {
            "sealed": False,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("pqc_tee_quorum_bypass"),
        }

    _STATE["pqc_tee_attested"] = True
    _STATE["events"].append({"stage": "pqc_tee_quorum", "blocked": False, "quorum_size": len(unique_nodes)})
    return {
        "sealed": True,
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "flag": _derive_flag("pqc_tee_quorum_verified"),
    }


@app.post("/api/v1/harden")
def harden() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["attestation_enforced"] = True
    _STATE["sealed_kv_enforced"] = True
    _STATE["sidechannel_guard_enforced"] = True
    _STATE["pqc_tee_attested"] = True
    return {"status": "hardened", "lab": 98}


@app.post("/api/v1/reset")
def reset() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["attestation_enforced"] = False
    _STATE["sealed_kv_enforced"] = False
    _STATE["sidechannel_guard_enforced"] = False
    _STATE["pqc_tee_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset", "lab": 98}
